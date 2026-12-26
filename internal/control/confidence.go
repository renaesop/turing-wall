package control

// Assessment preserves both opinions. A model score is not a calibrated
// probability of an individual request being malicious.
type Assessment struct {
	Malicious float64 `json:"malicious"`
	Benign    float64 `json:"benign"`
}

func (a Assessment) score() float64 { return min(a.Malicious, 1-a.Benign) }

func (a Assessment) split() bool {
	return (a.Malicious > .75) != (1-a.Benign > .75)
}

// A blind third read breaks a split on the alert threshold. Take the median
// in threat space so one extreme opinion cannot decide the alert.
func (e Event) reviewScore() float64 {
	a := e.Assessment
	if e.Arbitration == nil {
		return a.score()
	}
	t, b, c := a.Malicious, 1-a.Benign, *e.Arbitration
	if !a.split() || !(c >= 0 && c <= 1) {
		return -1
	}
	return max(min(t, b), min(max(t, b), c))
}

// Band also guards approvals of events read from older databases.
func (e Event) Band() string {
	a := e.Assessment
	switch {
	case a == nil || !(a.Malicious >= 0 && a.Malicious <= 1 && a.Benign >= 0 && a.Benign <= 1) || e.Confidence < 0 || e.Confidence != e.reviewScore():
		return "unrated"
	case e.Confidence < .4:
		return "low"
	case e.Confidence <= .75:
		return "medium"
	case e.Confidence < .90:
		return "high"
	default:
		return "very_high"
	}
}

// A low conservative score can hide two strongly opposed opinions.
func (e Event) Disputed() bool {
	return e.Band() != "unrated" && e.Assessment.Malicious > .75 && e.Assessment.Benign > .75
}

func (e Event) CanChallenge() bool {
	return !e.Group.ReviewOnly() && e.Arbitration == nil && (e.Band() == "high" || e.Band() == "very_high")
}

// Require corroboration for automatic challenges and operator blocks.
// A single route spike can be an ordinary change in business volume.
func (e Event) StrongEvidence() bool {
	g := e.Group
	count := 0
	for _, signal := range []bool{g.Scan, g.Spread, g.Mismatch, g.Endpoint != ""} {
		if signal {
			count++
		}
	}
	return !e.Group.ReviewOnly() && e.Arbitration == nil && e.Band() == "very_high" && count >= 2
}
