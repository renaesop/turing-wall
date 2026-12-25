package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"sort"
	"sync/atomic"
	"time"

	"cel.dev/cel-go/cel"
	"github.com/caddyserver/caddy/v2"
	pb "google.golang.org/genproto/googleapis/api/expr/v1alpha1"
)

type rule struct {
	ID         string `json:"rule_id"`
	Action     string `json:"action"`
	Expression string `json:"expression"`
	Expires    int64  `json:"expires"`
	TTL        int64  `json:"ttl_seconds,omitempty"`
	program    cel.Program
}

type sample struct {
	Host, JA4    string
	ASN, Expires int64
}

type snapshot struct {
	Until   int64
	Rules   []rule
	Samples []sample
}

var applied atomic.Pointer[snapshot]
var idPattern = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")
var invalid = errors.New("invalid rule set")

type admin struct{}

func (admin) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "admin.api.turing_wall", New: func() caddy.Module { return new(admin) }}
}
func (admin) Routes() []caddy.AdminRoute {
	return []caddy.AdminRoute{{Pattern: "/turing-wall/rules", Handler: caddy.AdminHandlerFunc(replace)}}
}

func replace(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodPut {
		return caddy.APIError{HTTPStatus: 405, Err: invalid}
	}
	var next snapshot
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&next) != nil || decoder.Decode(new(any)) != io.EOF || next.compile(time.Now().Unix()) != nil {
		return caddy.APIError{HTTPStatus: 400, Err: invalid}
	}
	applied.Store(&next)
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(map[string]int{"count": len(next.Rules)})
}

func (s *snapshot) compile(now int64) error {
	if s.Until <= now || s.Until > now+95 || len(s.Rules) > 100 || len(s.Samples) > 20 {
		return invalid
	}
	for _, v := range s.Samples {
		if v.Expires <= now || v.Expires > now+300 || v.ASN <= 0 || v.JA4 == "" || v.Host == "" {
			return invalid
		}
	}
	if len(s.Rules) == 0 {
		return nil
	}
	opts := []cel.EnvOption{cel.ClearMacros(), cel.Variable("asn", cel.IntType)}
	for _, field := range []string{"host", "path", "path_template", "ja4", "ja4h", "client_ip", "method", "country"} {
		opts = append(opts, cel.Variable(field, cel.StringType))
	}
	env, err := cel.NewEnv(opts...)
	if err != nil {
		return err
	}
	order := map[string]int{"block": 3, "challenge": 2, "shadow": 1}
	sort.SliceStable(s.Rules, func(i, j int) bool { return order[s.Rules[i].Action] > order[s.Rules[j].Action] })
	ids := map[string]bool{}
	for i := range s.Rules {
		r := &s.Rules[i]
		if r.TTL != 0 {
			if r.Expires != 0 || r.TTL < 1 || r.TTL > 7200 {
				return invalid
			}
			r.Expires = now + r.TTL
			r.TTL = 0
		}
		if ids[r.ID] || !idPattern.MatchString(r.ID) || order[r.Action] == 0 || r.Expires <= now || len(r.Expression) > 8192 {
			return invalid
		}
		ids[r.ID] = true
		ast, issues := env.Compile(r.Expression)
		if issues.Err() != nil || ast.OutputType() != cel.BoolType {
			return invalid
		}
		fields := map[string]bool{}
		if !allowed(ast.Expr(), fields) || !fields["host"] {
			return invalid
		}
		count := 0
		for _, k := range []string{"ja4", "ja4h", "asn", "path", "path_template"} {
			if fields[k] {
				count++
			}
		}
		if count < 2 || !(fields["ja4"] || fields["ja4h"] || fields["asn"]) {
			return invalid
		}
		r.program, err = env.Program(ast)
		if err != nil {
			return err
		}
	}
	return nil
}

// Independently enforce the CEL subset at the admin boundary.
func allowed(expr *pb.Expr, fields map[string]bool) bool {
	c := expr.GetCallExpr()
	if c == nil {
		return false
	}
	var field string
	var vals []*pb.Expr
	switch c.Function {
	case "_&&_":
		return len(c.Args) == 2 && allowed(c.Args[0], fields) && allowed(c.Args[1], fields)
	case "_==_", "@in":
		if len(c.Args) != 2 {
			return false
		}
		field = c.Args[0].GetIdentExpr().GetName()
		vals = c.Args[1:]
		if c.Function == "@in" {
			vals = c.Args[1].GetListExpr().GetElements()
		}
	case "contains", "startsWith":
		field = c.Target.GetIdentExpr().GetName()
		if field != "path" && field != "path_template" {
			return false
		}
		vals = c.Args
	default:
		return false
	}
	if field == "" || len(vals) == 0 || len(vals) > 16 || field == "host" && (len(vals) != 1 || fields["host"]) {
		return false
	}
	for _, v := range vals {
		lit := v.GetConstExpr()
		if field == "asn" {
			if lit.GetInt64Value() <= 0 || lit.GetInt64Value() > 4294967295 {
				return false
			}
		} else if lit.GetStringValue() == "" {
			return false
		}
	}
	fields[field] = true
	return true
}

func (s *snapshot) match(now int64, attrs map[string]any) (string, string) {
	if s == nil || s.Until <= now {
		return "", ""
	}
	for _, r := range s.Rules {
		if r.Expires <= now {
			continue
		}
		v, _, err := r.program.Eval(attrs)
		if err == nil && v.Value() == true {
			return r.ID, r.Action
		}
	}
	return "", ""
}
