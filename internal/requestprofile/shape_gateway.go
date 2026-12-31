package requestprofile

import "iter"

// ShapePolicy stores only class sequences and aggregate calibration evidence.
// The slice length is checked on load so truncated dictionaries fail closed.
type ShapePolicy struct {
	Collisions         map[string]uint8  `json:"collisions,omitempty"`
	Review             *HeaderReview     `json:"review,omitempty"`
	Encoding           GrammarSupport    `json:"accept_encoding,omitzero"`
	Language           GrammarSupport    `json:"accept_language,omitzero"`
	HeaderSignals      map[string]uint8  `json:"header_signals,omitempty"`
	Version            int               `json:"version"`
	CalibrationSamples int               `json:"calibration_samples"`
	CookieFit          int               `json:"cookie_fit"`
	CookieCalibration  int               `json:"cookie_calibration"`
	Patterns           []map[uint64]bool `json:"patterns"`
	Cutoff             ShapeScore        `json:"cutoff"`
}

// FitGatewayShapes fits the precision profile on both approved streams.
// The additional syntax dictionaries never see calibration samples during fit.
func FitGatewayShapes(fit, calibration iter.Seq2[Input, []string]) (*Profile, error) {
	return FitGatewayProfile(cookieStream(fit), cookieStream(calibration), false)
}

func (p *Profile) validShape() bool {
	s := p.Shape
	if s == nil {
		return true
	}
	if p.Version != CalibrationVersion || p.Calibration == nil || s.Version != 1 || len(s.Patterns) != len(shapeFields) || s.CalibrationSamples < minSamples || p.Samples-s.CalibrationSamples < minSamples {
		return false
	}
	if s.CookieFit != 0 || s.CookieCalibration != 0 {
		if min(s.CookieFit, s.CookieCalibration) < minSamples || s.CookieFit > p.Samples-s.CalibrationSamples || s.CookieCalibration > s.CalibrationSamples {
			return false
		}
	}
	fit := p.Samples - s.CalibrationSamples
	if !s.Encoding.valid(fit, s.CalibrationSamples) || !s.Language.valid(fit, s.CalibrationSamples) {
		return false
	}
	if !s.Review.valid(fit, s.CalibrationSamples) || !validHeaderSignals(s.HeaderSignals) || !validHeaderSignals(s.Collisions) {
		return false
	}
	if s.Cutoff.Contract || s.Cutoff.Unseen < 5 || s.Cutoff.Unseen > maxBytes {
		return false
	}
	total := 0
	for _, set := range s.Patterns {
		if set == nil {
			return false
		}
		total += len(set)
		for k, v := range set {
			if !v || k > mask5 {
				return false
			}
		}
	}
	return total <= maxFeatures
}

// GatewayDetector checks only the five independent syntax dictionaries.
// The existing profile evaluates the site contract separately.
func (p *Profile) GatewayDetector() *ShapeDetector {
	if p.Shape == nil {
		return nil
	}
	d := &ShapeDetector{cutoff: p.Shape.Cutoff}
	copy(d.patterns[:], p.Shape.Patterns)
	return d
}
