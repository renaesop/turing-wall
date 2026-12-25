package logs

const anomalies = `
WITH samples AS (
    SELECT *,floor((?-ts)/86400)::INT AS age
    FROM logs WHERE ts>=? AND ((?-ts) % 86400) < 600
), groups_by_day AS (
    SELECT host,ja4,asn,age,count(*) n,avg((status IN (403,404))::INT) err,
        entropy(path_template) diversity,count(DISTINCT nullif(client_ip,'')) ips,
        bool_or("release") AS rollout, bool_and(status BETWEEN 200 AND 299) AS successful,
        bool_or(ja4 IN (SELECT unnest(?::VARCHAR[])) AND
                regexp_matches(ua,'Chrome/|Firefox/|Safari/')) AS mismatch
    FROM samples GROUP BY host,ja4,asn,age
), base AS (
    SELECT host,ja4,asn,avg(err) base_err,avg(diversity) base_entropy,sum(n)/7 baseline
    FROM groups_by_day WHERE age>0 GROUP BY host,ja4,asn
), signals AS (
    SELECT g.*,coalesce(b.baseline,0) baseline,coalesce(b.base_err,0) base_err,
    g.err>0.35 AND g.err>coalesce(b.base_err,0)+0.25 AS scan,
    g.diversity>3.0 AND g.diversity>coalesce(b.base_entropy,0)+1.5 AS spread
    FROM groups_by_day g LEFT JOIN base b USING(host,ja4,asn) WHERE g.age=0
), traffic AS (
    SELECT host,sum(n) FILTER(WHERE age=0) site_total,
           sum(n) FILTER(WHERE age>0)/7 site_normal FROM groups_by_day GROUP BY host
), endpoints AS (
    SELECT host,path_template,count(*) FILTER(WHERE age=0) total,
        count(*) FILTER(WHERE age>0)/7 normal FROM samples GROUP BY host,path_template
    HAVING total>=? AND total>5*normal
), spikes AS (
    SELECT host,ja4,asn,path_template,count(*) AS volume,normal,total,site_total,site_normal,
           bool_and(normal>=1 AND site_normal>0 AND site_total>5*site_normal
                    AND total*site_normal<=2*normal*site_total)
               OVER(PARTITION BY host,ja4,asn) proportional
    FROM current_window JOIN endpoints USING(host,path_template) JOIN traffic USING(host)
    GROUP BY host,ja4,asn,path_template,total,normal,site_total,site_normal
    HAVING volume>=total*0.5
    QUALIFY row_number() OVER(PARTITION BY host,ja4,asn ORDER BY volume DESC,path_template)=1
)
SELECT s.*,p.path_template AS endpoint,p.volume,p.normal,p.total AS route_total,
       p.site_total,p.site_normal,p.proportional,
       round(40*err+15*spread::INT+25*mismatch::INT+20*(volume IS NOT NULL)::INT
       +least(20,log2(n))-least(10,ips/n*10),2) score
FROM signals s LEFT JOIN spikes p USING(host,ja4,asn)
WHERE n>=? AND NOT rollout AND (scan OR spread OR mismatch OR volume IS NOT NULL)
ORDER BY score DESC,n DESC,host,ja4,asn LIMIT 500
`
