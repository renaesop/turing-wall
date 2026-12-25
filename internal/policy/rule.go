package policy

import (
	"errors"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"cel.dev/cel-go/cel"
	pb "google.golang.org/genproto/googleapis/api/expr/v1alpha1"
)

var ErrRule = errors.New("invalid or unsupported CEL rule")

type term struct {
	field, op string
	values    []any
}
type Rule struct {
	terms      []term
	Expression string
}

func celEnv() *cel.Env {
	opts := []cel.EnvOption{cel.ClearMacros(), cel.Variable("asn", cel.IntType)}
	for _, name := range []string{"host", "client_ip", "country", "ja4", "ja4h", "method", "path", "path_template"} {
		opts = append(opts, cel.Variable(name, cel.StringType))
	}
	env, err := cel.NewEnv(opts...)
	if err != nil {
		panic(err)
	}
	return env
}

var env = celEnv()

func valid(s string) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= 512 && !strings.ContainsAny(s, "\"\\") && strings.IndexFunc(s, func(c rune) bool { return !unicode.IsPrint(c) }) < 0
}

func Parse(expr, host string, m *Mapping) (Rule, error) {
	if len(expr) == 0 || len(expr) > 2048 || strings.Contains(expr, "//") || strings.Contains(expr, `\`) {
		return Rule{}, ErrRule
	}
	ast, issues := env.Compile(expr)
	if issues.Err() != nil || ast.OutputType() != cel.BoolType {
		return Rule{}, ErrRule
	}
	var r Rule
	if err := r.visit(ast.Expr(), host, m); err != nil {
		return Rule{}, err
	}
	seen := map[string]bool{}
	for _, t := range r.terms {
		if t.field == "host" && (seen["host"] || len(t.values) != 1) {
			return Rule{}, ErrRule
		}
		seen[t.field] = true
	}
	dimensions := 0
	for _, f := range []string{"ja4", "ja4h", "asn", "path", "path_template"} {
		if seen[f] {
			dimensions++
		}
	}
	if dimensions < 2 || !(seen["ja4"] || seen["ja4h"] || seen["asn"]) {
		return Rule{}, ErrRule
	}
	if host != "" && !seen["host"] {
		if !valid(host) {
			return Rule{}, ErrRule
		}
		r.terms = append([]term{{"host", "==", []any{host}}}, r.terms...)
	}
	var clauses []string
	for _, t := range r.terms {
		var literals []string
		for _, v := range t.values {
			switch x := v.(type) {
			case int64:
				literals = append(literals, strconv.FormatInt(x, 10))
			case string:
				literals = append(literals, strconv.Quote(x))
			}
		}
		switch t.op {
		case "in":
			clauses = append(clauses, t.field+" in ["+strings.Join(literals, ", ")+"]")
		case "==":
			clauses = append(clauses, t.field+" == "+literals[0])
		default:
			clauses = append(clauses, t.field+"."+t.op+"("+literals[0]+")")
		}
	}
	r.Expression = strings.Join(clauses, " && ")
	if len(r.terms) > 10 || len(r.Expression) > 2048 {
		return Rule{}, ErrRule
	}
	return r, nil
}

func (r *Rule) visit(e *pb.Expr, host string, m *Mapping) error {
	c := e.GetCallExpr()
	if c == nil || len(r.terms) >= 10 {
		return ErrRule
	}
	var t term
	var args []*pb.Expr
	switch c.Function {
	case "_&&_":
		if len(c.Args) != 2 {
			return ErrRule
		}
		if err := r.visit(c.Args[0], host, m); err != nil {
			return err
		}
		return r.visit(c.Args[1], host, m)
	case "_==_", "@in":
		if len(c.Args) != 2 {
			return ErrRule
		}
		t.field = c.Args[0].GetIdentExpr().GetName()
		t.op = "=="
		args = c.Args[1:]
		if c.Function == "@in" {
			t.op = "in"
			args = c.Args[1].GetListExpr().GetElements()
		}
	case "contains", "startsWith":
		t.field = c.Target.GetIdentExpr().GetName()
		if (t.field != "path" && t.field != "path_template") || len(c.Args) != 1 {
			return ErrRule
		}
		t.op = c.Function
		args = c.Args
	default:
		return ErrRule
	}
	if t.field == "" || len(args) == 0 || len(args) > 16 {
		return ErrRule
	}
	for _, arg := range args {
		lit := arg.GetConstExpr()
		if t.field == "asn" {
			n := lit.GetInt64Value()
			if n <= 0 || n > math.MaxUint32 {
				return ErrRule
			}
			t.values = append(t.values, n)
		} else {
			v, err := m.restore(t.field, lit.GetStringValue())
			if err != nil || !valid(v) || (host != "" && t.field == "host" && (len(args) != 1 || v != host)) {
				return ErrRule
			}
			t.values = append(t.values, v)
		}
	}
	r.terms = append(r.terms, t)
	return nil
}

// SQL binds all values separately. Projecting a benchmark excludes unavailable fields.
func (r Rule) SQL(project bool) (string, []any) {
	var clauses []string
	var params []any
	for _, t := range r.terms {
		if project && t.field != "method" && t.field != "path" && t.field != "path_template" {
			continue
		}
		col := `"` + t.field + `"`
		switch t.op {
		case "==":
			clauses = append(clauses, col+" = ?")
		case "in":
			clauses = append(clauses, col+" IN (?"+strings.Repeat(",?", len(t.values)-1)+")")
		case "contains":
			clauses = append(clauses, "contains("+col+", ?)")
		case "startsWith":
			clauses = append(clauses, "starts_with("+col+", ?)")
		}
		params = append(params, t.values...)
	}
	return strings.Join(clauses, " AND "), params
}

// RequiredFields returns the inputs that must be observed to evaluate all
// predicates. Missing telemetry must never count as a successful negative.
func (r Rule) RequiredFields() []string {
	fields := []string{}
	seen := map[string]bool{}
	for _, t := range r.terms {
		if !seen[t.field] {
			fields = append(fields, t.field)
			seen[t.field] = true
		}
	}
	return fields
}
