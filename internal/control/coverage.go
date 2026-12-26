package control

// TimelineReport separates admission, score availability and alert exposure.
// Counts refer to group membership, never to individual rule decisions.
type TimelineReport struct {
	Recorded         bool   `json:"recorded_holdout"`
	Windows          int    `json:"windows"`
	Requests         Counts `json:"requests"`
	Selected         Stage  `json:"selected"`
	Failed           Stage  `json:"model_failed"`
	Scored           Stage  `json:"scored"`
	High             Stage  `json:"high"`
	LargestHighTrace int    `json:"largest_high_trace"`
}

type Stage struct {
	Groups int `json:"groups"`
	Counts
}

func (s *Stage) add(c Candidate) {
	s.Groups++
	s.Trace += c.Trace
	s.Normal += c.Normal
}

func (r *TimelineReport) Add(w WindowResult) {
	r.Windows++
	r.Requests.Trace += w.Trace
	r.Requests.Normal += w.Normal
	for _, c := range w.Candidates {
		r.Selected.add(c)
		if c.ModelFailed {
			r.Failed.add(c)
			// A failed tie-break leaves a provisional score. A later
			// drafting failure leaves the completed assessment intact.
			if c.Assessment == nil || c.Assessment.split() && c.Arbitration == nil {
				continue
			}
		}
		if c.Confidence == nil {
			continue
		}
		r.Scored.add(c)
		if c.Band == "high" || c.Band == "very_high" {
			r.High.add(c)
			r.LargestHighTrace = max(r.LargestHighTrace, c.Trace)
		}
	}
}
