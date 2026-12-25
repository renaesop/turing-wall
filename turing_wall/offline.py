"""Offline metadata evaluation only. No network traffic, approvals or rule writes."""

import argparse
import hashlib
import json
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import duckdb

from turing_wall.adapters.storage import WINDOW, Logs
from turing_wall.core.cel import Rule, parse
from turing_wall.core.privacy import template

# OriginalDataSets at msudol/Web-Application-Attack-Datasets, commit 424c6e1.
SPLITS = {
    "normalTrafficTraining.txt": "d51de812d9201ef2b173b6ae3e3e740c309047ac85545c06c51d6fb1ddbc1e63",
    "normalTrafficTest.txt": "f05dfc312d5d14fd1ed8371de27a9e4deab3dc09265f5d7f9df2643df8385089",
    "xml_train.txt": "b4e85e85a315eb522f5175e11ed0d35d0e0aab5cd41c4618102b624772692a86",
    "xml_test.txt": "f1b79ffbe51b271a55545fb4caf1f4edd97e3514a835ade64f875245a9bb4116",
}


def normal_requests(file):
    csic = file.name.startswith("normal")
    valid = csic
    with file.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != SPLITS[file.name]:
            raise ValueError("unexpected dataset revision")
        stream.seek(0)
        for line in stream:
            if not csic and line.startswith(b"class:"):
                valid = line.strip() == b"class: Valid"
                continue
            if not valid:
                continue
            match = re.fullmatch(rb"(GET|POST|PUT) (.+) HTTP/1\.[01]", line.strip())
            if match:
                path = urlsplit(match[2].decode("latin1")).path
                yield match[1].decode(), path, template(path)
                valid = csic


def benchmark(root, expression=None):
    # Project a rule onto known fields to measure overlap, never invent TLS or ASN.
    terms = []
    if expression:
        terms = [
            term
            for term in parse(expression).terms
            if term.field in ("method", "path", "path_template")
        ]
        if not terms:
            raise ValueError("no comparable fields")

    where, params = Rule(tuple(terms)).sql()
    output = {}
    with duckdb.connect() as db:
        for name in SPLITS:
            records = list(normal_requests(root / name))
            db.execute(
                """CREATE OR REPLACE TEMP TABLE normal AS
                SELECT unnest(?) AS method,unnest(?) AS path,unnest(?) AS path_template""",
                list(zip(*records, strict=False)),
            )
            n, paths = db.execute("SELECT count(*),count(DISTINCT path) FROM normal").fetchone()
            metrics = {"normal": n, "unique_paths": paths}
            if terms:
                hits = db.execute(f"SELECT count(*) FROM normal WHERE {where}", params).fetchone()[
                    0
                ]
                metrics.update(projected_hits=hits, projected_rate=hits / n)
            output[name] = metrics
    return output


def zeek(file):
    # JSON Zeek http.log as shipped in AIR-DS-2026-001. Isolate this run from production.
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        first = last = None
        n = skipped = 0
        with file.open("rb") as stream, (root / "input.jsonl").open("w") as out:
            for line in stream:
                try:
                    r = json.loads(line)
                    ts = float(r["ts"])
                    status = int(r["status_code"])
                    host = r["host"]
                    path = urlsplit(r["uri"]).path
                    if not host or not path or not 100 <= status <= 599:
                        raise ValueError()
                    row = dict(
                        ts=ts,
                        host=host,
                        client_ip=r["id.orig_h"],
                        path=path,
                        method=r["method"],
                        status=status,
                        ja4=r.get("ja4", ""),
                        asn=r.get("asn", 0),
                    )
                except (KeyError, TypeError, ValueError):
                    skipped += 1
                    continue
                n += 1
                first = min(ts, first) if first is not None else ts
                last = max(ts, last) if last is not None else ts
                print(json.dumps(row), file=out)
        if not n:
            raise ValueError("no usable HTTP metadata")
        windows = []
        end = int(first) + WINDOW
        while end <= last:
            with Logs(root, end) as db:
                clusters = db.query_anomalies()
                windows.append(
                    dict(
                        end=end,
                        requests=db.query("SELECT count(*) n FROM current_window")[0]["n"],
                        candidates=len(clusters),
                        missing_ja4=sum(not c["ja4"] for c in clusters),
                    )
                )
            end += WINDOW
        return dict(usable=n, skipped=skipped, span_seconds=int(last - first), full_windows=windows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--normal", type=Path)
    group.add_argument("--zeek", type=Path)
    parser.add_argument("--expression")
    args = parser.parse_args()
    print(
        json.dumps(
            zeek(args.zeek) if args.zeek else benchmark(args.normal, args.expression), indent=2
        )
    )


if __name__ == "__main__":
    main()
