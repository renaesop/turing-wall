package requestprofile

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestGatewayShapeBounds(t *testing.T) {
	p, err := FitGatewayShapes(normalShapes(1000), normalShapes(1000))
	if err != nil {
		t.Fatal(err)
	}
	if p.GatewayDetector() == nil || p.Shape.CookieFit != 0 || p.Shape.Cutoff.Unseen != 5 {
		t.Fatal("invalid no-cookie model")
	}
	for i, mutate := range []func(*ShapePolicy){
		func(s *ShapePolicy) { s.Version++ },
		func(s *ShapePolicy) { s.CalibrationSamples = 999 },
		func(s *ShapePolicy) { s.CookieFit = 1000 },
		func(s *ShapePolicy) { s.Collisions = map[string]uint8{digest("token"): support} },
		func(s *ShapePolicy) { s.Collisions = map[string]uint8{"broken": headerSupport} },
		func(s *ShapePolicy) { s.Cutoff.Unseen = 4 },
		func(s *ShapePolicy) { s.Patterns[0] = nil },
		func(s *ShapePolicy) { s.Patterns = s.Patterns[:2] },
		func(s *ShapePolicy) { s.Patterns[2][mask5+1] = true },
	} {
		var b bytes.Buffer
		if err := p.Write(&b); err != nil {
			t.Fatal(err)
		}
		bad, err := Read(&b)
		if err != nil {
			t.Fatal(err)
		}
		mutate(bad.Shape)
		b.Reset()
		if err := json.NewEncoder(&b).Encode(bad); err != nil {
			t.Fatal(err)
		}
		if _, err = Read(&b); err == nil {
			t.Errorf("invalid policy %d accepted", i)
		}
	}
}
