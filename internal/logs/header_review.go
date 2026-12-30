package logs

// HeaderEvidence is a window of advisory observations. The ten-minute prior
// uses the same site, field, rule, support and evidence category. The inputs
// can describe different clients. No part of a request is a model prompt.
type HeaderEvidence struct {
	Host    string `json:"host"`
	Kind    string `json:"kind"`
	Field   string `json:"field"`
	Support string `json:"support"`
	Rule    int    `json:"rule"`
	N       int    `json:"n"`
	Denied  int    `json:"denied"`
	Prior   int    `json:"prior"`
	Novel   int    `json:"novel"`
	Risk    int    `json:"risk"`
}

func (s *Snapshot) HeaderGroups() ([]HeaderEvidence, error) {
	start := s.End - s.width
	// Use a closed vocabulary even for imported or mixed-version logs.
	return query[HeaderEvidence](s, `
 WITH parsed AS (
  SELECT host, status, ts >= ? AS active,
   try_cast(try_cast(header_review AS JSON) AS STRUCT(kind VARCHAR,field VARCHAR,support VARCHAR,"rule" INTEGER,risk INTEGER,unseen INTEGER,cutoff INTEGER)) AS h
  FROM logs WHERE ts>=? AND header_review IS NOT NULL AND length(header_review) <= 1024
 ), grouped AS (
 SELECT host,h.kind AS kind,h.field AS field,h.support AS support,h."rule" AS "rule",
  count(*) FILTER(active) AS n, count(*) FILTER(active AND status=403) AS denied,
  count(*) FILTER(NOT active) AS prior, count(*) FILTER(active AND h.unseen>h.cutoff) AS novel,
  max(h.risk) FILTER(active) AS risk
 FROM parsed WHERE h.kind IN ('novel','uncertain','familiar','corroborated','conflict')
  AND h.field IN ('cookie_name','cookie_value','user_agent','accept_language')
  AND h.support IN ('same_route','recurring_capture','none')
  AND h."rule" BETWEEN 0 AND 999999 AND h.risk BETWEEN 0 AND 100000
  AND h.cutoff BETWEEN 5 AND 65536 AND h.unseen BETWEEN 0 AND 65536
 GROUP BY ALL HAVING count(*) FILTER(active)>0)
 SELECT * FROM grouped ORDER BY (kind IN ('uncertain','conflict')) DESC,
 n DESC,host,kind,field,support,"rule" LIMIT 20`, start, start-600)
}
