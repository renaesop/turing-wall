package logs

import (
	"math"
	"strings"
)

// PathActivity describes one query-free path, never all users of a family.
type PathActivity struct {
	Requests, Writes, ReadErrors, WriteErrors, Read2xx, Write2xx int
}

type WriteSequence struct {
	Current, Prior            PathActivity
	Times                     map[string]int64
	Linked, PriorLinked, Peak int
}

// WriteSequence retains a single unambiguous path for a narrower manual
// review. A template may cover many concrete objects. Match the actual
// query-free path and its immediate parent before dropping both locally.
func (s *Snapshot) WriteSequence(k Key) (*WriteSequence, error) {
	if k.JA4 != "" || !strings.HasPrefix(k.Scope, FamilyPrefix) {
		return nil, nil
	}
	cut := s.End - s.width
	rows, err := s.db.Query(`
	WITH series AS (
	  SELECT path,ts,status,method IN ('GET','HEAD') AS reading,
	    method IN ('POST','PUT','PATCH','DELETE') AS writing
	  FROM review_window WHERE host=? AND asn=? AND ja4='' AND scope=? AND NOT "release"
	  UNION ALL
	  SELECT path,ts,status,method IN ('GET','HEAD'),method IN ('POST','PUT','PATCH','DELETE')
	  FROM history WHERE host=? AND asn=? AND ja4='' AND NOT "release" AND ts>=?
	    AND '`+FamilyPrefix+`'||sha256(split_part(path_template,'/',2))=?
	), points AS (
	  SELECT path,min(ts) FILTER(WHERE reading AND status>=400) AS failed,
	    min(ts) FILTER(WHERE status IN (401,403)) AS denied,
	    max(ts) FILTER(WHERE writing AND status BETWEEN 200 AND 299) AS last_write
	  FROM series GROUP BY path
	), target AS (
	  SELECT c.path,c.failed,p.denied
	  FROM points c JOIN points p ON p.path=regexp_replace(c.path,'[^/]+$','')
	  WHERE p.path<>'/' AND c.path<>p.path AND c.last_write>=?
	    AND c.last_write>c.failed AND c.last_write>p.denied
	  QUALIFY count(*) OVER()=1
	)
	SELECT ts,reading,writing,status,failed,denied
	FROM series JOIN target USING(path) ORDER BY ts`,
		k.Host, k.ASN, k.Scope, k.Host, k.ASN, cut-Lookback, k.Scope, cut)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	v := &WriteSequence{Times: map[string]int64{}}
	offset := func(ts float64) int64 { return int64(math.Floor(ts)) - cut }
	first := func(name string, t float64) {
		if _, ok := v.Times[name]; !ok {
			v.Times[name] = offset(t)
		}
	}
	var peak int
	var second int64
	for rows.Next() {
		var ts, failed, denied float64
		var reading, writing bool
		var status int
		if err = rows.Scan(&ts, &reading, &writing, &status, &failed, &denied); err != nil {
			return nil, err
		}
		first("first_parent_401_403", denied)
		first("first_failed_read", failed)
		current := ts >= float64(cut)
		a, linked := &v.Prior, &v.PriorLinked
		if current {
			a, linked = &v.Current, &v.Linked
		}
		a.Requests++
		ok := status/100 == 2
		switch {
		case writing:
			a.Writes++
			if status >= 400 {
				a.WriteErrors++
			}
			if !ok {
				continue
			}
			a.Write2xx++
			first("first_2xx_write", ts)
			v.Times["last_2xx_write"] = offset(ts)
			if ts > failed && ts > denied {
				(*linked)++
			}
			if current {
				if second != offset(ts) {
					second = offset(ts)
					peak = 0
				}
				peak++
				v.Peak = max(peak, v.Peak)
			}
		case reading && ok:
			first("first_2xx_read", ts)
			a.Read2xx++
		case reading && status >= 400:
			a.ReadErrors++
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if v.Linked == 0 {
		return nil, nil
	}
	return v, nil
}
