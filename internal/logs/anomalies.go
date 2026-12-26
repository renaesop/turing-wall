package logs

// No source or response labels enter the partition. An ASN may represent
// many clients. Partition routes within each site and ASN when JA4 is absent.
// Keep established routes together so routine traffic does not dilute
// new patterns. Use whole days relative to the start of the window.
const Established = "established"

const Isolated = "isolated"
const FamilyPrefix = "family:"
const Lookback = 600

// A route family is a shared first path segment with evidence of both
// reads and writes or of errors across related paths. Keep very large
// individual bursts separate. A path is never identified by origin labels.
const routeScopes = `
CREATE OR REPLACE TEMP TABLE review_routes AS
WITH bounds AS (SELECT ? AS cutoff, ? AS since, ? AS minimum),
routes AS (
 SELECT host,asn,method,path_template,count(*) n,
        bool_and(status BETWEEN 200 AND 299) AS successful
 FROM current_window WHERE ja4=''
 GROUP BY host,asn,method,path_template
), prior AS (
 SELECT host,asn,method,path_template,count(DISTINCT floor((ts-cutoff)/86400)) days_seen,
 count(*) history_count, count(*) FILTER(WHERE ts>=since AND NOT "release") recent_count
 FROM history JOIN routes USING(host,asn,method,path_template) CROSS JOIN bounds WHERE ja4='' AND NOT "release"
 GROUP BY host,asn,method,path_template
), families AS (
 SELECT host,asn,split_part(path_template,'/',2) AS root,
        count(*) AS family_n,count(DISTINCT path_template) AS paths,
        bool_or(status>=400) AS errors,
        bool_or(path_template='/'||split_part(path_template,'/',2)||'/' AND status BETWEEN 200 AND 299) AS directory_seen,
        bool_or(method IN ('POST','PUT','PATCH','DELETE')) AND bool_or(method IN ('GET','HEAD')) AS mixed_methods
 FROM logs CROSS JOIN bounds
 WHERE ts>=since AND ja4='' AND NOT "release"
 GROUP BY host,asn,root
), sizes AS (
 SELECT routes.*,prior.days_seen,prior.history_count,prior.recent_count,families.* EXCLUDE(host,asn),min(n) OVER(PARTITION BY routes.host,routes.asn) smallest,
        bool_or(days_seen>=3) OVER(PARTITION BY routes.host,routes.asn) AS has_history
 FROM routes LEFT JOIN prior USING(host,asn,method,path_template)
 LEFT JOIN families ON routes.host=families.host AND routes.asn=families.asn AND split_part(routes.path_template,'/',2)=families.root
)
SELECT host,asn,method,path_template,history_count,recent_count,days_seen,
        (directory_seen AND paths>=3 AND errors) AS directory_walk,
 CASE
 WHEN n<minimum AND days_seen>=3 THEN '` + Established + `'
 WHEN n<10*minimum AND root<>'' AND NOT starts_with(root,':') AND
      ((family_n>=minimum AND paths>1 AND (mixed_methods OR errors)) OR (directory_seen AND paths>=3 AND errors))
 THEN '` + FamilyPrefix + `'||sha256(root)
 WHEN n>=minimum OR (n>=2 AND recent_count+n>=minimum) THEN sha256(method||' '||path_template)
 WHEN has_history AND n=1 AND family_n=1 AND successful AND history_count IS NULL THEN '` + Isolated + `'
 ELSE '' END AS scope
FROM sizes CROSS JOIN bounds
WHERE smallest<minimum AND method<>''
`

const reviewWindow = `
CREATE OR REPLACE TEMP VIEW review_window AS
SELECT c.*,coalesce(r.scope,'') AS scope FROM current_window c
LEFT JOIN review_routes r ON c.ja4='' AND c.asn=r.asn AND
 c.host=r.host AND c.method=r.method AND c.path_template=r.path_template
`

// Scopes includes routes below the shortlist cutoff. Attribution must
// exclude them from the remaining host bucket even if they were not reviewed.
func (s *Snapshot) Scopes() (map[Key]string, error) {
	keys, err := query[struct {
		Host, Route, Scope string
		ASN                int64
	}](s, "SELECT host,asn,sha256(method||' '||path_template) AS route,scope FROM review_routes")
	if err != nil {
		return nil, err
	}
	result := make(map[Key]string, len(keys))
	for _, k := range keys {
		result[Key{Host: k.Host, ASN: k.ASN, Scope: k.Route}] = k.Scope
	}
	return result, nil
}

const anomalies = `
WITH params AS (SELECT ? AS cutoff,? AS since,? AS width,? AS minimum),
samples AS (
    SELECT l.*,coalesce(r.scope,'') AS scope, floor((?-ts)/86400)::INT AS age
    FROM logs l LEFT JOIN review_routes r ON l.ja4='' AND l.asn=r.asn AND
     l.host=r.host AND l.method=r.method AND l.path_template=r.path_template
    WHERE ts>=? AND ((?-ts) % 86400) < ?
), groups_by_day AS (
    SELECT host,ja4,asn,scope,age,count(*) n,avg((status IN (403,404))::INT) err,
        avg((status>=400)::INT) failure_rate,entropy(path_template) diversity,count(DISTINCT nullif(client_ip,'')) ips,
        bool_or("release") AS rollout, bool_and(status BETWEEN 200 AND 299) AS successful,
        bool_or(ja4 IN (SELECT unnest(?::VARCHAR[])) AND
                regexp_matches(ua,'Chrome/|Firefox/|Safari/')) AS mismatch
    FROM samples GROUP BY host,ja4,asn,scope,age
), base AS (
    SELECT host,ja4,asn,scope,avg(err) base_err,avg(failure_rate) base_failure_rate,avg(diversity) base_entropy,sum(n)/7 baseline,
        max(n) daily_peak
    FROM groups_by_day WHERE age>0 GROUP BY host,ja4,asn,scope
), signals AS (
    SELECT g.*,coalesce(b.base_failure_rate,0) base_failure_rate,coalesce(b.baseline,0) baseline,coalesce(b.base_err,0) base_err,coalesce(b.daily_peak,0) daily_peak,
    g.err>0.35 AND g.err>coalesce(b.base_err,0)+0.25 AS scan,
    g.diversity>3.0 AND g.diversity>coalesce(b.base_entropy,0)+1.5 AS spread
    FROM groups_by_day g LEFT JOIN base b USING(host,ja4,asn,scope) WHERE g.age=0
), traffic AS (
    SELECT host,sum(n) FILTER(WHERE age=0) site_total,
           sum(n) FILTER(WHERE age>0)/7 site_normal FROM groups_by_day GROUP BY host
), endpoints AS (
    SELECT host,path_template,count(*) FILTER(WHERE age=0) total,
        count(*) FILTER(WHERE age>0)/7 normal FROM samples GROUP BY host,path_template
    HAVING total>=? AND total>5*normal
), spikes AS (
    SELECT host,ja4,asn,scope,path_template,count(*) AS volume,normal,total,site_total,site_normal,
           bool_and(normal>=1 AND site_normal>0 AND site_total>5*site_normal
                    AND total*site_normal<=2*normal*site_total)
               OVER(PARTITION BY host,ja4,asn,scope) proportional
    FROM review_window JOIN endpoints USING(host,path_template) JOIN traffic USING(host)
    GROUP BY host,ja4,asn,scope,path_template,total,normal,site_total,site_normal
    HAVING volume>=total*0.5
    QUALIFY row_number() OVER(PARTITION BY host,ja4,asn,scope ORDER BY volume DESC,path_template)=1
), rates AS (
    SELECT host,ja4,asn,scope,max(per_second) peak,count(DISTINCT floor(ts)) active,
      (max(floor(ts))-min(floor(ts))+1)::BIGINT AS span,count(DISTINCT path_template) distinctroutes,
      count(*) FILTER (WHERE status BETWEEN 400 AND 499) clienterrors,
      count(*) FILTER (WHERE status>=500) servererrors,
      count(*) FILTER (WHERE method IN ('POST','PUT','PATCH','DELETE')) writes,
      first(method ORDER BY method_n DESC,method) AS dominant_method,max(method_n) AS method_count
    FROM (SELECT *,count(*) OVER(PARTITION BY host,ja4,asn,scope,floor(ts)) per_second,
      count(*) OVER(PARTITION BY host,ja4,asn,scope,method) method_n FROM review_window)
    GROUP BY host,ja4,asn,scope
), nearby AS (
    SELECT host,ja4,asn,
        count(DISTINCT path_template) FILTER(WHERE status BETWEEN 400 AND 499) neighboring_errors,
        count(*) FILTER(WHERE status>=500) neighboring_faults
    FROM logs CROSS JOIN params WHERE ts>=since AND NOT "release"
    GROUP BY host,ja4,asn
), anchors AS (
    SELECT DISTINCT host,ja4,asn,scope,path_template FROM review_window
    WHERE scope NOT IN ('` + Isolated + `','` + Established + `') AND NOT starts_with(scope,'` + FamilyPrefix + `')
), linked AS (
    -- Exact templates link across methods. A family links across siblings.
    SELECT h.*,a.scope FROM history h JOIN anchors a USING(host,ja4,asn,path_template)
    CROSS JOIN params WHERE ts>=since AND NOT "release"
    UNION ALL
    SELECT h.*,a.scope FROM history h
    JOIN (SELECT DISTINCT host,asn,scope FROM review_routes WHERE starts_with(scope,'` + FamilyPrefix + `')) a
    ON h.host=a.host AND h.asn=a.asn AND '` + FamilyPrefix + `'||sha256(split_part(h.path_template,'/',2))=a.scope
    CROSS JOIN params WHERE ts>=since AND h.ja4='' AND NOT "release"
), trail AS (
    SELECT host,ja4,asn,scope,count(*) prior_n,
       count(DISTINCT floor((ts-cutoff)/width)) prior_windows,
       count(*) FILTER(WHERE status BETWEEN 400 AND 499) prior_4xx,
       count(*) FILTER(WHERE status>=500) prior_5xx,
       count(*) FILTER(WHERE method IN ('POST','PUT','PATCH','DELETE')) prior_writes,
       count(DISTINCT path_template) prior_paths
    FROM linked CROSS JOIN params GROUP BY host,ja4,asn,scope
), activity AS (
    SELECT host,ja4,asn,scope,path_template,ts,status,method FROM linked
    UNION ALL
    SELECT host,ja4,asn,scope,path_template,ts,status,method FROM review_window
), milestones AS (
    -- Aggregate first. Joining individual requests would multiply evidence.
    SELECT host,ja4,asn,scope,path_template,
       min(ts) FILTER(WHERE status>=400) failed,
       min(ts) FILTER(WHERE status IN (401,403)) denied,
       min(ts) FILTER(WHERE status>=400 AND method IN ('GET','HEAD')) failed_read,
       max(ts) FILTER(WHERE status BETWEEN 200 AND 299) succeeded,
       count(DISTINCT floor((ts-cutoff)/width)) FILTER(WHERE ts<cutoff AND status>=400) failure_windows,
       bool_or(method IN ('GET','HEAD')) reads,bool_or(method IN ('POST','PUT','PATCH','DELETE')) writes
    FROM activity CROSS JOIN params GROUP BY host,ja4,asn,scope,path_template
), transitions AS (
    SELECT host,ja4,asn,scope,count(*) FILTER(WHERE failed IS NOT NULL AND succeeded IS NOT NULL) recovered_paths,
      count(*) FILTER(WHERE reads AND writes) mixed_paths,
      count(*) FILTER(WHERE failed<succeeded AND succeeded>=cutoff) resumed_paths,
      count(*) FILTER(WHERE denied<succeeded AND succeeded>=cutoff) denied_then_ok,
      max(failure_windows) prior_failure_windows,count(*)=1 single_template
    FROM milestones CROSS JOIN params GROUP BY host,ja4,asn,scope
), followups AS (
    -- Link a child only to its immediate, non-root directory. Ties have no order.
    SELECT a.host,a.ja4,a.asn,a.scope,
       count(*) FILTER(WHERE a.ts>m.failed_read) writes_after_failed_read,
       count(*) FILTER(WHERE a.ts>parent.denied) writes_after_parent_denial,
       count(*) FILTER(WHERE a.ts>parent.denied AND a.ts>m.failed_read AND a.ts>=cutoff) current_linked_writes
    FROM activity a JOIN milestones m USING(host,ja4,asn,scope,path_template)
    LEFT JOIN milestones parent ON a.host=parent.host AND a.ja4=parent.ja4 AND a.asn=parent.asn
       AND a.scope=parent.scope AND parent.path_template<>'/'
       AND parent.path_template=regexp_replace(a.path_template,'[^/]+$','')
       AND parent.path_template<>a.path_template
    CROSS JOIN params
    WHERE a.method IN ('POST','PUT','PATCH','DELETE') AND a.status BETWEEN 200 AND 299
    GROUP BY a.host,a.ja4,a.asn,a.scope
), scored AS (
SELECT s.*,p.path_template AS endpoint,p.volume,p.normal,p.total AS route_total,
       p.site_total,p.site_normal,p.proportional, t.peak,t.active,t.span,t.distinctroutes,t.clienterrors,
       t.dominant_method,t.method_count,t.servererrors,t.writes,
       coalesce(h.prior_n,0) AS prior_n,coalesce(h.prior_windows,0) AS prior_windows,
       coalesce(h.prior_4xx,0) AS prior_4xx,coalesce(h.prior_5xx,0) AS prior_5xx,
       coalesce(h.prior_writes,0) AS prior_writes,coalesce(h.prior_paths,0) AS prior_paths,
       x.resumed_paths,x.denied_then_ok,x.prior_failure_windows,x.single_template,
       coalesce(f.writes_after_failed_read,0) writes_after_failed_read,
       coalesce(f.writes_after_parent_denial,0) writes_after_parent_denial,
       coalesce(f.current_linked_writes,0) current_linked_writes,
       x.recovered_paths,x.mixed_paths,d.scope IS NOT NULL AS directory_walk,b.neighboring_errors,b.neighboring_faults,
       coalesce(r.history_count,0) AS history_count,
       coalesce(r.recent_count,0) AS recent_count,coalesce(r.days_seen,0) AS days_seen, width AS window_seconds,
       round(40*err+15*spread::INT+25*mismatch::INT+20*(volume IS NOT NULL)::INT
       +least(20,log2(n))-least(10,ips/n*10),2) score
FROM signals s JOIN rates t USING(host,ja4,asn,scope)
LEFT JOIN spikes p USING(host,ja4,asn,scope)
LEFT JOIN (SELECT * FROM review_routes WHERE length(scope)=64) r USING(host,asn,scope)
LEFT JOIN (SELECT DISTINCT host,asn,scope FROM review_routes WHERE directory_walk AND starts_with(scope,'` + FamilyPrefix + `')) d USING(host,asn,scope)
LEFT JOIN trail h USING(host,ja4,asn,scope)
LEFT JOIN followups f USING(host,ja4,asn,scope)
JOIN transitions x USING(host,ja4,asn,scope) JOIN nearby b USING(host,ja4,asn) CROSS JOIN params
WHERE NOT rollout
), evidence AS (
 -- A single non-2xx or a few errors across a large cohort are commonplace.
 -- Compare like-for-like 4xx/5xx fractions, separate from the 403/404 scan.
 SELECT s.*,
    failure_rate>=base_failure_rate+0.10 AS excess_errors,
    (clienterrors+servererrors+prior_4xx+prior_5xx)/(n+prior_n)>=base_failure_rate+0.10 AS excess_linked
 FROM scored s
), qualified AS (
 SELECT s.*,
  n>=10*minimum AND distinctroutes=1 AND length(scope)=64 AS compact,
  n>=minimum AND (scan OR mismatch OR volume IS NOT NULL OR
    (spread AND (peak>=5 OR (clienterrors+servererrors>=3 AND excess_errors)))) AS standard,
  -- Keep the rate test for broad groups. A quiet continuation must link
  -- directly to a single route with failures in multiple prior slots.
  n>=2 AND prior_windows>0 AND n+prior_n>=minimum AND
    ((n<minimum AND baseline=0 AND single_template AND resumed_paths=1
       AND prior_failure_windows>=2 AND prior_4xx>0 AND prior_5xx>0) OR
     (clienterrors+servererrors+prior_4xx+prior_5xx>=3 AND excess_linked) OR
     (mixed_paths>0 AND writes+prior_writes>=3 AND (baseline=0 OR excess_linked)) OR
     (writes>=2 AND prior_writes>=2 AND baseline=0) OR
     (peak>=3 AND n>=5 AND baseline=0) OR
     (n>=5 AND prior_windows>=2 AND recovered_paths>0 AND neighboring_errors>=3 AND excess_linked)) AS recurring,
  n>=3 AND (
    directory_walk OR
    (clienterrors+servererrors>=3 AND distinctroutes>=3 AND excess_errors) OR
    (mixed_paths>0 AND writes>=3 AND baseline=0) OR
    (distinctroutes>=3 AND n>=5 AND clienterrors>=2 AND peak>=3 AND excess_errors)
  ) AS cluster
 FROM evidence s CROSS JOIN params
)
SELECT * FROM qualified WHERE standard OR recurring OR cluster
ORDER BY score DESC,n DESC,host,ja4,asn,scope LIMIT 500
`
