import hashlib
import re
from pathlib import Path

VOCAB = set(Path(__file__).with_name("vocab.txt").read_text().split())
UUID = re.compile(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}")
HASH = re.compile(r"[a-fA-F0-9]{20,}")
SAFE_FP = re.compile(r"[a-zA-Z0-9_-]{1,80}")


def template(path):
    def segment(s):
        if (s.isascii() and s.isdecimal()) or "@" in s:
            return ":id"
        if UUID.fullmatch(s):
            return ":uuid"
        if HASH.fullmatch(s):
            return ":hash"
        return s

    return "/".join(segment(s) for s in path.split("?", 1)[0].split("/"))


class Mapping:
    """Scoped to one analysis window. Only opaque aliases leave the machine."""

    def __init__(self):
        self.forward = {}
        self.reverse = {}

    def alias(self, kind, value):
        key = (kind, value)
        if key not in self.forward:
            tag = (
                hashlib.sha256(value.encode()).hexdigest()[:12]
                if kind == "seg"
                else str(len(self.forward) + 1)
            )
            name = f"{kind}_{tag}"
            if name in self.reverse:
                raise ValueError("ambiguous alias")
            self.reverse[name] = key
            self.forward[key] = name
        return self.forward[key]

    def path(self, value):
        return "/".join(
            s if s in VOCAB or s in {"", ":id", ":uuid", ":hash"} else self.alias("seg", s)
            for s in template(value).split("/")
        )

    def restore(self, field, value):
        def resolve(kind, name):
            typ, raw = self.reverse.get(name, (None, None))
            if typ != kind:
                raise ValueError("unrecognized alias")
            return raw

        if field in {"host", "client_ip"}:
            return resolve("host" if field == "host" else "ip", value)
        if field in {"path", "path_template"}:
            return "/".join(
                resolve("seg", s) if s.startswith("seg_") else s for s in value.split("/")
            )
        return value
