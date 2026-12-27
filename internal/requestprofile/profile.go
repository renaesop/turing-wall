// Package requestprofile learns a site-specific positive security model
// from an operator-approved stream of normal requests. It has no online update path.
package requestprofile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"
)

const (
	minSamples  = 1000
	minRoute    = 100
	maxRoutes   = 4096
	maxFields   = 256
	maxLayouts  = 8
	maxFeatures = 65536
	maxBytes    = 64 << 10
	maxFile     = 16 << 20
	rareLimit   = 5
)

// Input contains only the origin-form request target and, if present,
// a URL-encoded form. Never put files, cookies or other body types here.
type Input struct {
	Method string `json:"method"`
	Target string `json:"target"`
	Form   string `json:"form,omitempty"`
}

type alphabet [4]uint64

func (a *alphabet) add(c byte)          { a[c/64] |= uint64(1) << (c % 64) }
func (a alphabet) contains(c byte) bool { return a[c/64]&(uint64(1)<<(c%64)) != 0 }

type field struct {
	Count int      `json:"samples"`
	Seen  alphabet `json:"classes"`
}
type route struct {
	Count   int               `json:"samples"`
	Layouts map[string]bool   `json:"layouts"`
	Fields  map[string]*field `json:"fields"`
}

// A gram records three consecutive byte classes. Counts saturate at
// three. Values, personal identifiers and raw parameter names are not saved.
type grams map[uint32]uint8
type Profile struct {
	Shape       *ShapePolicy      `json:"shape,omitempty"`
	Calibration *Calibration      `json:"calibration,omitempty"`
	Version     int               `json:"version"`
	Samples     int               `json:"samples"`
	Paths       grams             `json:"paths"`
	Keys        grams             `json:"names"`
	Values      grams             `json:"values"`
	Routes      map[string]*route `json:"routes"`
	fieldCount  int
}

func New() *Profile {
	return &Profile{Version: 1, Paths: grams{}, Keys: grams{}, Values: grams{}, Routes: map[string]*route{}}
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:16])
}

func class(c byte) byte {
	switch {
	case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
		return 'a'
	case c >= '0' && c <= '9':
		return '0'
	case c >= 128:
		return 128
	default:
		return c
	}
}

// Boundary markers are distinct from all input classes. Reusing the same
// encoding during training and inference keeps the on-wire representation stable.
func (g grams) inspect(value string, train bool) int {
	const boundary = 256
	window := uint32(boundary)
	rare := 0
	for i := 0; i <= len(value); i++ {
		c := uint32(boundary)
		if i < len(value) {
			c = uint32(class(value[i]))
		}
		window = (window<<9 | c) & 0x7ffffff
		if i > 0 && g[window] < 3 {
			if train {
				g[window]++
			} else {
				rare++
			}
		}
	}
	return rare
}

type param struct{ key, name, value string }
type parsed struct {
	path, route, layout string
	fields              []param
}

func parse(x Input) (parsed, bool) {
	if x.Method == "" || len(x.Method) > 32 || !strings.HasPrefix(x.Target, "/") || len(x.Target)+len(x.Form) > maxBytes {
		return parsed{}, false
	}
	path, q, _ := strings.Cut(x.Target, "?")
	clean, err := url.PathUnescape(path)
	if err != nil {
		clean = path
	}
	p := parsed{path: clean, route: digest(x.Method + " " + path)}
	var names []string
	// Include location and multiplicity. Sorting makes the layout
	// independent of parameter order. Hash fixed-size keys before joining.
	for index, part := range []string{q, x.Form} {
		for pair := range strings.SplitSeq(part, "&") {
			if pair == "" {
				continue
			}
			if len(p.fields) >= maxFields {
				return parsed{}, false
			}
			name, value, _ := strings.Cut(pair, "=")
			name = decode(name)
			key := digest(string(byte(index)) + name)
			p.fields = append(p.fields, param{key, name, decode(value)})
			names = append(names, key)
		}
	}
	slices.Sort(names)
	p.layout = digest(strings.Join(names, ""))
	return p, true
}

func decode(s string) string {
	if v, err := url.QueryUnescape(s); err == nil {
		return v
	}
	return s
}

func (p *Profile) Observe(x Input) error {
	r, ok := parse(x)
	if !ok {
		return errors.New("invalid or oversized training request")
	}
	p.Samples++
	p.Paths.inspect(r.path, true)
	rt := p.Routes[r.route]
	if rt == nil && len(p.Routes) < maxRoutes {
		rt = &route{Layouts: map[string]bool{}, Fields: map[string]*field{}}
		p.Routes[r.route] = rt
	}
	if rt != nil {
		rt.Count++
		if len(rt.Layouts) <= maxLayouts {
			rt.Layouts[r.layout] = true
		}
		if len(rt.Layouts) > maxLayouts {
			rt = nil
		}
	}
	for _, f := range r.fields {
		p.Keys.inspect(f.name, true)
		p.Values.inspect(f.value, true)
		if p.Calibration != nil {
			p.Calibration.inspect(f.value, true)
		}
		if rt == nil {
			continue
		}
		v := rt.Fields[f.key]
		if v == nil {
			if p.fieldCount >= maxFeatures {
				return errors.New("too many distinct training fields")
			}
			p.fieldCount++
			v = &field{}
			rt.Fields[f.key] = v
		}
		v.Count++
		for i := 0; i < len(f.value); i++ {
			v.Seen.add(class(f.value[i]))
		}
	}
	if p.Calibration != nil && len(p.Calibration.Patterns) > maxFeatures {
		return errors.New("too many calibration patterns")
	}
	if len(p.Paths)+len(p.Keys)+len(p.Values) > maxFeatures {
		return errors.New("too many distinct training features")
	}
	return nil
}

// Finish drops sparse or highly variable routes. They can still be checked
// for unusual syntax without treating a previously unseen URL as an anomaly.
func (p *Profile) Finish() error {
	if p.Samples < minSamples {
		return errors.New("at least 1000 normal requests are required")
	}
	for id, r := range p.Routes {
		if r.Count < minRoute || len(r.Layouts) > maxLayouts {
			delete(p.Routes, id)
		}
	}
	return nil
}

// AddedParameter is advisory. It neither blocks a request nor makes the
// transaction eligible for a calibrated reduction in CRS enforcement.
const AddedParameter = "additional_parameter"

// Only a single new name may extend a known layout. An extra copy, a moved
// parameter, a missing name or a renamed field changes the original contract.
func (r parsed) extends(rt *route) bool {
	keys := make([]string, 0, len(r.fields))
	added := false
	for _, f := range r.fields {
		if rt.Fields[f.key] != nil {
			keys = append(keys, f.key)
			continue
		}
		if added || f.name == "" || rt.Fields[digest("\x00"+f.name)] != nil || rt.Fields[digest("\x01"+f.name)] != nil {
			return false
		}
		added = true
	}
	if !added {
		return false
	}
	slices.Sort(keys)
	return rt.Layouts[digest(strings.Join(keys, ""))]
}

// Match returns only a static reason, never request content. AddedParameter
// is observation-only. Oversized or unsupported data keeps CRS intact.
func (p *Profile) Match(x Input) string {
	reason, _ := p.Assess(x)
	return reason
}

// Assess distinguishes a supported, ordinary request from one outside the
// model's limits. Only the former can corroborate a familiar rule match.
func (p *Profile) Assess(x Input) (string, bool) {
	r, ok := parse(x)
	if !ok {
		return "", false
	}
	rt := p.Routes[r.route]
	extension := rt != nil && !rt.Layouts[r.layout]
	if extension && !r.extends(rt) {
		return "parameter_layout", true
	}
	// Keep path syntax separate from each name/value pair. Several weak
	// deviations in unrelated fields do not corroborate one another.
	maxNovel := 0
	rare := p.Paths.inspect(r.path, false)
	for _, f := range r.fields {
		if rt != nil {
			if v := rt.Fields[f.key]; v != nil && v.Count >= minRoute {
				for i := 0; i < len(f.value); i++ {
					if !v.Seen.contains(class(f.value[i])) {
						return "field_character_class", true
					}
				}
			}
		}
		if p.Calibration != nil {
			maxNovel = max(maxNovel, p.Calibration.inspect(f.value, false))
		}
		rare = max(rare, p.Keys.inspect(f.name, false)+p.Values.inspect(f.value, false))
	}
	if rare >= rareLimit {
		return "unusual_syntax", true
	}
	if maxNovel >= 8 {
		return "unseen_value_sequences", true
	}
	if extension {
		return AddedParameter, true
	}
	return "", true
}

func (p *Profile) Write(w io.Writer) error {
	if err := p.Finish(); err != nil {
		return err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if len(data) > maxFile {
		return errors.New("profile too large")
	}
	_, err = w.Write(data)
	return err
}

func Read(r io.Reader) (*Profile, error) {
	var p Profile
	limited := &io.LimitedReader{R: r, N: maxFile + 1}
	dec := json.NewDecoder(limited)
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil || dec.Decode(new(any)) != io.EOF || limited.N == 0 || !p.validCalibration() || !p.validShape() ||
		p.Samples < minSamples || len(p.Paths) == 0 || p.Keys == nil || p.Values == nil || p.Routes == nil ||
		len(p.Routes) > maxRoutes || len(p.Paths)+len(p.Keys)+len(p.Values) > maxFeatures {
		return nil, errors.New("invalid request profile")
	}
	for _, set := range []grams{p.Paths, p.Keys, p.Values} {
		for k, n := range set {
			if k > 0x7ffffff || n == 0 || n > 3 {
				return nil, errors.New("invalid syntax profile")
			}
		}
	}
	for _, rt := range p.Routes {
		if rt == nil || rt.Count < minRoute || rt.Count > p.Samples || len(rt.Layouts) == 0 || len(rt.Layouts) > maxLayouts || rt.Fields == nil {
			return nil, errors.New("invalid route profile")
		}
		p.fieldCount += len(rt.Fields)
		if p.fieldCount > maxFeatures {
			return nil, errors.New("too many profile fields")
		}
		for _, f := range rt.Fields {
			if f == nil || f.Count < 1 {
				return nil, errors.New("invalid field profile")
			}
		}
	}
	return &p, nil
}
