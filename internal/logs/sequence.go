package logs

// A family can aggregate several clients. The order flags describe the
// template, never one identifiable session. Strict comparisons preserve ties.
type RouteSequence struct {
	Path                  string `json:"path_template"`
	FirstOffset           int64  `json:"first_offset"`
	LastOffset            int64  `json:"last_offset"`
	PriorReads            int    `json:"prior_reads"`
	PriorWrites           int    `json:"prior_writes"`
	PriorErrors           int    `json:"prior_errors"`
	Reads, Writes, Errors int
	ReadBeforeWrite       bool `json:"read_before_write"`
	WriteBeforeRead       bool `json:"write_before_read"`
	SuccessAfterError     bool `json:"success_after_error"`
}

func (g Group) ShowSequence() bool {
	return g.IsFamily() && (g.DirectoryWalk || g.MixedPaths > 0 && g.MixedStatusPaths > 0)
}

func (s *Snapshot) sequences(k Key) ([]RouteSequence, error) {
	cutoff := s.End - s.width
	return query[RouteSequence](s, `
 WITH series AS (
  SELECT path_template,ts,method,status,true AS live FROM review_window
   WHERE host=? AND ja4='' AND asn=? AND scope=?
  UNION ALL
  SELECT path_template,ts,method,status,false AS live FROM history
   WHERE host=? AND ja4='' AND asn=? AND ts>=? AND NOT "release"
    AND '`+FamilyPrefix+`'||sha256(split_part(path_template,'/',2))=?
 ), actions AS (
  SELECT *,method IN ('GET','HEAD') AS reading,
    method IN ('POST','PUT','PATCH','DELETE') AS writing
  FROM series
 )
 SELECT path_template, floor(min(ts)-?)::BIGINT AS first_offset,
    floor(max(ts)-?)::BIGINT AS last_offset,
    count(*) FILTER(WHERE NOT live AND reading) AS prior_reads,
    count(*) FILTER(WHERE NOT live AND writing) AS prior_writes,
    count(*) FILTER(WHERE NOT live AND status>=400) AS prior_errors,
    count(*) FILTER(WHERE live AND reading) AS reads,
    count(*) FILTER(WHERE live AND writing) AS writes,
    count(*) FILTER(WHERE live AND status>=400) AS errors,
    (min(ts) FILTER(WHERE reading)<max(ts) FILTER(WHERE writing)) IS TRUE AS read_before_write,
    (min(ts) FILTER(WHERE writing)<max(ts) FILTER(WHERE reading)) IS TRUE AS write_before_read,
    (min(ts) FILTER(WHERE status>=400)<max(ts) FILTER(WHERE status BETWEEN 200 AND 299)) IS TRUE AS success_after_error
 FROM actions GROUP BY path_template HAVING bool_or(live)
 ORDER BY (read_before_write OR write_before_read) DESC, success_after_error DESC,
    count(*) FILTER(WHERE live) DESC, path_template LIMIT 4`, k.Host, k.ASN, k.Scope, k.Host, k.ASN, cutoff-Lookback, k.Scope, cutoff, cutoff)
}

// FamilyHistory is context for a shortlisted family only. It cannot change
// selection, replay denominators, the current counts or the linked rate.
type FamilyHistory struct {
	Requests     int `json:"requests"`
	Routes       int `json:"routes"`
	Successes    int `json:"2xx"`
	Failures     int `json:"errors"`
	FailedRoutes int `json:"routes_with_errors"`
	ErrorWindows int `json:"windows_with_errors"`
	Writes       int `json:"writes"`
}

func (s *Snapshot) earlierFamily(k Key) (*FamilyHistory, error) {
	cutoff := s.End - s.width
	var h FamilyHistory
	err := s.db.QueryRow(`
	SELECT count(*),count(DISTINCT path_template),
	 count(*) FILTER(WHERE status BETWEEN 200 AND 299),
	 count(*) FILTER(WHERE status>=400),
	 count(DISTINCT path_template) FILTER(WHERE status>=400),
	 count(DISTINCT floor((ts-?)/?)) FILTER(WHERE status>=400),
	 count(*) FILTER(WHERE method IN ('POST','PUT','PATCH','DELETE'))
	FROM history WHERE host=? AND asn=? AND ja4='' AND NOT "release"
	AND ts>=? AND ts<? AND '`+FamilyPrefix+`'||sha256(split_part(path_template,'/',2))=?`,
		cutoff, s.width, k.Host, k.ASN, cutoff-3600, cutoff-Lookback, k.Scope).Scan(&h.Requests, &h.Routes, &h.Successes, &h.Failures, &h.FailedRoutes, &h.ErrorWindows, &h.Writes)
	if err != nil || h.Requests == 0 {
		return nil, err
	}
	return &h, nil
}
