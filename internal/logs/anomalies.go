package logs

// No source or response labels enter the partition. For groups without
// network or fingerprint identity, separate busy routes from sparse ones.
// Keep established routes together so routine traffic does not dilute
// new patterns. Use whole days relative to the start of the window.
const Established = "established"

const routeScopes = `
CREATE OR REPLACE TEMP TABLE review_routes AS
WITH routes AS (
 SELECT host,method,path_template,count(*) n
 FROM current_window WHERE ja4='' AND asn=0
 GROUP BY host,method,path_template
), sizes AS (
 SELECT *,min(n) OVER(PARTITION BY host) smallest FROM routes
), prior AS (
 SELECT host,method,path_template,count(DISTINCT floor((ts-?)/86400)) days_seen,
 count(*) history_count, count(*) FILTER(WHERE ts>=?) recent_count
 FROM history JOIN routes USING(host,method,path_template)
 GROUP BY host,method,path_template
)
SELECT host,method,path_template,history_count,recent_count,days_seen,
 CASE WHEN n>=? THEN sha256(method||' '||path_template) ELSE '` + Established + `' END AS scope
FROM sizes LEFT JOIN prior USING(host,method,path_template)
WHERE smallest<? AND method<>'' AND (n>=? OR days_seen>=3)
`

const reviewWindow = `
CREATE OR REPLACE TEMP VIEW review_window AS
SELECT c.*,coalesce(r.scope,'') AS scope FROM current_window c
LEFT JOIN review_routes r ON c.ja4='' AND c.asn=0 AND
 c.host=r.host AND c.method=r.method AND c.path_template=r.path_template
`

// Scopes includes routes below the shortlist cutoff. Attribution must
// exclude them from the remaining host bucket even if they were not reviewed.
func (s *Snapshot) Scopes() (map[Key]string, error) {
	keys, err := query[struct{ Host, Route, Scope string }](s, "SELECT host,sha256(method||' '||path_template) AS route,scope FROM review_routes")
	if err != nil {
		return nil, err
	}
	result := make(map[Key]string, len(keys))
	for _, k := range keys {
		result[Key{Host: k.Host, Scope: k.Route}] = k.Scope
	}
	return result, nil
}

const anomalies = `
WITH samples AS (
    SELECT l.*,coalesce(r.scope,'') AS scope, floor((?-ts)/86400)::INT AS age
    FROM logs l LEFT JOIN review_routes r ON l.ja4='' AND l.asn=0 AND
     l.host=r.host AND l.method=r.method AND l.path_template=r.path_template
    WHERE ts>=? AND ((?-ts) % 86400) < ?
), groups_by_day AS (
    SELECT host,ja4,asn,scope,age,count(*) n,avg((status IN (403,404))::INT) err,
        entropy(path_template) diversity,count(DISTINCT nullif(client_ip,'')) ips,
        bool_or("release") AS rollout, bool_and(status BETWEEN 200 AND 299) AS successful,
        bool_or(ja4 IN (SELECT unnest(?::VARCHAR[])) AND
                regexp_matches(ua,'Chrome/|Firefox/|Safari/')) AS mismatch
    FROM samples GROUP BY host,ja4,asn,scope,age
), base AS (
    SELECT host,ja4,asn,scope,avg(err) base_err,avg(diversity) base_entropy,sum(n)/7 baseline,
        max(n) daily_peak
    FROM groups_by_day WHERE age>0 GROUP BY host,ja4,asn,scope
), signals AS (
    SELECT g.*,coalesce(b.baseline,0) baseline,coalesce(b.base_err,0) base_err,coalesce(b.daily_peak,0) daily_peak,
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
      first(method ORDER BY method_n DESC,method) AS dominant_method,max(method_n) AS method_count
    FROM (SELECT *,count(*) OVER(PARTITION BY host,ja4,asn,scope,floor(ts)) per_second,
      count(*) OVER(PARTITION BY host,ja4,asn,scope,method) method_n FROM review_window)
    GROUP BY host,ja4,asn,scope
)
SELECT s.*,p.path_template AS endpoint,p.volume,p.normal,p.total AS route_total,
       p.site_total,p.site_normal,p.proportional, t.peak,t.active,t.span,t.distinctroutes,t.clienterrors,
       t.dominant_method,t.method_count,coalesce(r.history_count,0) AS history_count,
       coalesce(r.recent_count,0) AS recent_count,coalesce(r.days_seen,0) AS days_seen, ? AS window_seconds,
       round(40*err+15*spread::INT+25*mismatch::INT+20*(volume IS NOT NULL)::INT
       +least(20,log2(n))-least(10,ips/n*10),2) score
FROM signals s JOIN rates t USING(host,ja4,asn,scope)
LEFT JOIN spikes p USING(host,ja4,asn,scope) LEFT JOIN (SELECT * FROM review_routes WHERE scope<>'` + Established + `') r USING(host,scope)
WHERE n>=? AND NOT rollout AND (scan OR mismatch OR volume IS NOT NULL OR
 (spread AND (NOT successful OR t.peak>=5 OR baseline=0 OR ja4<>'' OR asn<>0)))
ORDER BY score DESC,n DESC,host,ja4,asn,scope LIMIT 500
`
