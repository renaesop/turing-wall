"""A deliberately small, typed subset of CEL shared with the edge."""

import json
from dataclasses import dataclass

from lark import Lark, UnexpectedInput

_GRAMMAR = Lark(
    r"""
    start: clause ("&&" clause)*
    clause: CNAME "==" literal                    -> eq
          | CNAME "in" "[" literal ("," literal)* "]" -> member
          | CNAME "." OP "(" literal ")"        -> call
    OP: "startsWith" | "contains"
    ?literal: INT | STRING
    STRING: /"[^"\\\x00-\x1f]*"|'[^'\\\x00-\x1f]*'/
    %import common.CNAME
    %import common.INT
    %import common.WS
    %ignore WS
""",
    parser="lalr",
)
FIELDS = {"host", "client_ip", "asn", "country", "ja4", "ja4h", "method", "path", "path_template"}


@dataclass(frozen=True)
class Term:
    field: str
    op: str
    values: tuple

    def render(self):
        v = json.dumps(self.values if self.op == "in" else self.values[0], ensure_ascii=False)
        if self.op in ("==", "in"):
            return f"{self.field} {self.op} {v}"
        return f"{self.field}.{self.op}({v})"


@dataclass(frozen=True)
class Rule:
    terms: tuple[Term, ...]

    @property
    def expression(self):
        return " && ".join(t.render() for t in self.terms)

    def sql(self):
        parts, params = [], []
        for term in self.terms:
            col = f'"{term.field}"'
            if term.op == "==":
                parts.append(f"{col} = ?")
            elif term.op == "in":
                parts.append(f"{col} IN ({','.join('?' for _ in term.values)})")
            else:
                # POSITION treats % and _ as literals, like CEL.
                parts.append(
                    f"POSITION(? IN {col}) " + ("= 1" if term.op == "startsWith" else "> 0")
                )
            params.extend(term.values)
        return " AND ".join(parts), params


def parse(expression: str, *, mapping=None, host=None) -> Rule:
    if not isinstance(expression, str) or not 1 <= len(expression) <= 2048:
        raise ValueError("invalid CEL length")
    try:
        tree = _GRAMMAR.parse(expression)
    except UnexpectedInput as exc:
        raise ValueError("unsupported CEL") from exc
    if len(tree.children) > 10:
        raise ValueError("too many predicates")
    terms = []
    for node in tree.children:
        field, *args = node.children
        field = str(field)
        op = str(args.pop(0)) if node.data == "call" else {"member": "in", "eq": "=="}[node.data]
        if (
            field not in FIELDS
            or len(args) > 16
            or (op in ("contains", "startsWith") and field not in ("path", "path_template"))
        ):
            raise ValueError("unsupported field or operation")
        values = []
        for arg in args:
            if field == "asn":
                if arg.type != "INT" or not 0 < int(arg) < 2**32:
                    raise ValueError("expected a known ASN")
                val = int(arg)
            else:
                if arg.type != "STRING":
                    raise ValueError("expected string")
                val = arg[1:-1]
                if mapping:
                    val = mapping.restore(field, val)
                if (
                    not val
                    or len(val) > 512
                    or any(c in val for c in ('"', "\\", "\x00"))
                    or not val.isprintable()
                ):
                    raise ValueError("invalid literal")
            values.append(val)
        if host is not None and field == "host" and values != [host]:
            raise ValueError("wrong site")
        terms.append(Term(field, op, tuple(values)))
    fields = {t.field for t in terms}
    if len(fields & {"ja4", "ja4h", "asn", "path", "path_template"}) < 2 or not fields & {
        "ja4",
        "ja4h",
        "asn",
    }:
        raise ValueError("need a combination of fingerprint, ASN or path")
    if host is not None and "host" not in fields:
        return parse(
            f"host == {json.dumps(host, ensure_ascii=False)} && {Rule(tuple(terms)).expression}",
            host=host,
        )
    rule = Rule(tuple(terms))
    if len(rule.expression) > 2048:
        raise ValueError("restored rule too long")
    return rule
