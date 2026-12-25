"""Read a consistent snapshot of local, flat access logs. All times are UTC."""

import tempfile
from pathlib import Path

import duckdb

from turing_wall.core.privacy import template

DAY = 86400
WINDOW = 600
KEY = "host,ja4,asn"
COLUMNS = {
    "ts": "VARCHAR",
    "host": "VARCHAR",
    "client_ip": "VARCHAR",
    "asn": "UINTEGER",
    "country": "VARCHAR",
    "ja4": "VARCHAR",
    "ja4h": "VARCHAR",
    "method": "VARCHAR",
    "path": "VARCHAR",
    "path_template": "VARCHAR",
    "status": "USMALLINT",
    "ua": "VARCHAR",
    "matched_rule": "VARCHAR",
    "action": "VARCHAR",
    "release": "BOOLEAN",
}


def rows(result):
    keys = [c[0] for c in result.description]
    return [dict(zip(keys, row, strict=False)) for row in result.fetchall()]


class Logs:
    def __init__(self, directory: Path, end: int, *, recent=False):
        self.end = end
        self.start = end - WINDOW
        self.temp = tempfile.TemporaryDirectory(prefix="tw-spill-")
        self.db = duckdb.connect(
            config={"threads": 2, "memory_limit": "768MB", "temp_directory": self.temp.name}
        )
        self.db.execute("SET TimeZone='UTC'")
        self.db.create_function("normalize_route", template, ["VARCHAR"], "VARCHAR")
        files = [
            f
            for f in directory.iterdir()
            if f.is_file()
            and not f.is_symlink()
            and f.stat().st_size
            and (not recent or f.stat().st_mtime >= end - 2100)
        ]
        # Project exactly the approved columns. No inference of request bodies or nested secrets.
        self.db.execute(
            "CREATE TEMP TABLE raw(" + ",".join(f'"{k}" {v}' for k, v in COLUMNS.items()) + ")"
        )
        jsons = [str(p) for p in files if p.suffix in {".jsonl", ".json", ".ndjson"}]
        parquet = [str(p) for p in files if p.suffix == ".parquet"]
        if jsons:
            self.db.execute(
                """INSERT INTO raw SELECT * FROM read_json(?,columns="""
                + str(COLUMNS)
                + """,
                format='newline_delimited',ignore_errors=true,maximum_object_size=1048576)""",
                [jsons],
            )
        if parquet:
            source = self.db.read_parquet(parquet, union_by_name=True)
            cols = ",".join(f'"{c}"' for c in COLUMNS if c in source.columns)
            self.db.execute(f"INSERT INTO raw BY NAME SELECT {cols} FROM source")
        self.db.execute(
            """
            CREATE TEMP TABLE logs AS
            WITH src AS (SELECT coalesce(try_cast(ts AS DOUBLE),epoch(try_cast(ts AS TIMESTAMPTZ))) t,
                * EXCLUDE(ts,path), split_part(path,'?',1) path FROM raw)
            SELECT t AS ts,host,coalesce(ja4,'') ja4,coalesce(asn,0) AS "asn",
                coalesce(client_ip,'') client_ip,coalesce(ja4h,'') ja4h,coalesce(country,'') country,
                coalesce(method,'') AS "method",path,
                coalesce(nullif(split_part(path_template,'?',1),''),normalize_route(path)) path_template,
                status,left(coalesce(ua,''),100) ua,matched_rule,action,coalesce(release,false) AS "release"
            FROM src WHERE t>=? AND t<? AND host<>'' AND path IS NOT NULL AND status BETWEEN 100 AND 599
        """,
            [end - 2100 if recent else self.start - 28 * DAY, end],
        )
        self.db.execute("DROP TABLE raw")
        self.db.execute(
            f"CREATE TEMP VIEW current_window AS SELECT * FROM logs WHERE ts>={int(self.start)}"
        )
        self.db.execute(
            f"CREATE TEMP VIEW history AS SELECT * FROM logs WHERE ts>={int(self.start - 7 * DAY)} AND ts<{int(self.start)}"
        )

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.db.close()
        self.temp.cleanup()

    def query(self, sql, *args):
        return rows(self.db.execute(sql, list(args)))

    def profile(self, days=7):
        sites = self.query(
            """SELECT host,min(ts) AS oldest,max(ts) AS newest,
                count(DISTINCT floor((ts-?)/86400)) FILTER(WHERE ts>=? AND ts<?) AS days,
                count(*) AS requests FROM logs GROUP BY host""",
            self.start,
            self.start - days * DAY,
            self.start,
        )
        routes = self.query("""
            SELECT host,path_template,count(*)/604800.0 qps,avg((status between 400 and 499)::INT) errors
            FROM history GROUP BY host,path_template
            QUALIFY row_number() OVER(PARTITION BY host ORDER BY count(*) DESC,path_template)<=20
            ORDER BY host,qps DESC""")
        frequent = self.query(
            f"""SELECT {KEY},count(*) n,avg((status between 200 and 299)::INT) success
             FROM history WHERE ja4<>'' GROUP BY {KEY}
             HAVING count(DISTINCT floor((ts-?)/86400))=7 AND success>0.95 ORDER BY n DESC""",
            self.start,
        )
        return dict(sites=sites, routes=routes, frequent=frequent)

    def query_anomalies(self, minimum=20, script_ja4=()):
        # Each historical bucket is the same ten minutes on a preceding day.
        script = list(filter(None, script_ja4))
        return self.query(
            """
        WITH samples AS (
            SELECT *,floor((?-ts)/86400)::INT AS age
            FROM logs WHERE ts>=? AND ((?-ts) % 86400) < 600
        ), groups_by_day AS (
            SELECT host,ja4,asn,age,count(*) n,avg((status IN (403,404))::INT) err,
                entropy(path_template) diversity,count(DISTINCT client_ip) ips,
                bool_or("release") AS rollout,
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
        ), endpoints AS (
            SELECT host,path_template,count(*) FILTER(WHERE age=0) total,
                count(*) FILTER(WHERE age>0)/7 normal FROM samples GROUP BY host,path_template
            HAVING total>=? AND total>5*normal
        ), spikes AS (
            SELECT host,ja4,asn,path_template,count(*) AS volume,normal
            FROM current_window JOIN endpoints USING(host,path_template)
            GROUP BY host,ja4,asn,path_template,total,normal
            HAVING volume>=total*0.5
            QUALIFY row_number() OVER(PARTITION BY host,ja4,asn ORDER BY volume DESC,path_template)=1
        )
        SELECT s.*,p.path_template AS endpoint,p.volume,p.normal,
               round(40*err+15*spread::INT+25*mismatch::INT+20*(volume IS NOT NULL)::INT
               +least(20,log2(n))-least(10,ips/n*10),2) score
        FROM signals s LEFT JOIN spikes p USING(host,ja4,asn)
        WHERE n>=? AND NOT rollout AND (scan OR spread OR mismatch OR volume IS NOT NULL)
        ORDER BY score DESC,n DESC,host,ja4,asn LIMIT 500
        """,
            self.end - 0.000001,
            self.start - 7 * DAY,
            self.end - 0.000001,
            script,
            minimum,
            minimum,
        )

    @staticmethod
    def selector(group):
        return [group[k] for k in ("host", "ja4", "asn")]

    def evidence(self, group):
        args = self.selector(group)
        where = " FROM current_window WHERE host=? AND ja4=? AND asn=? "
        paths = self.query(
            """SELECT path_template,count(*) AS n,min(ts) AS first_seen"""
            + where
            + " GROUP BY path_template ORDER BY n DESC,first_seen LIMIT 20",
            *args,
        )
        paths.sort(key=lambda r: r["first_seen"])
        statuses = self.query(
            "SELECT status,count(*) n" + where + "GROUP BY status ORDER BY n DESC LIMIT 12", *args
        )
        peers = self.query(
            "SELECT client_ip,country,ja4h,count(*) n"
            + where
            + "GROUP BY client_ip,country,ja4h ORDER BY n DESC LIMIT 4",
            *args,
        )
        return dict(paths=paths, statuses=statuses, peers=peers)

    def replay_rule(self, rule, group):
        query, params = rule.sql()

        def stats(table, where, args):
            return self.db.execute(
                f"SELECT count(*),count(*) FILTER(WHERE {query}) FROM {table} WHERE {where}",
                params + args,
            ).fetchone()

        # Treat all earlier requests as potentially benign. Do not dilute FP across sites.
        count, hit = stats("history", "host=?", [group["host"]])
        total, covered = stats("current_window", "host=? AND ja4=? AND asn=?", self.selector(group))
        return dict(
            history=count,
            fp_hits=hit,
            cluster=total,
            tp_hits=covered,
            fp=hit / count if count else None,
            tp=covered / total if total else None,
            passed=bool(count and total and hit * 10000 < count and covered * 10 > total * 7),
        )

    def trends(self):
        return self.query(
            """SELECT floor(ts/3600)::BIGINT AS hour,
                count(*) FILTER (WHERE action='challenge') AS challenges,
                count(*) FILTER (WHERE action='block') AS blocks FROM logs
                WHERE ts>=? GROUP BY hour ORDER BY hour""",
            self.end - DAY,
        )

    def health(self):
        hits = self.query(
            """SELECT matched_rule,max(ts) last_hit,count(*) hits FROM logs
                      WHERE matched_rule<>'' AND ts>=? GROUP BY matched_rule""",
            self.end - 1800,
        )
        unhealthy = self.query(
            """SELECT host FROM logs WHERE ts>=? AND coalesce(action,'') NOT IN ('block','challenge')
                GROUP BY host HAVING count(*)>=20 AND avg((status>=500)::INT)>=0.05""",
            self.end - 300,
        )
        return {h["matched_rule"]: h for h in hits}, {h["host"] for h in unhealthy}
