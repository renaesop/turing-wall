"""Run the actual Caddy + Coraza binary with a local TLS origin fixture."""

import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx

from turing_wall.adapters.gateway import Caddy
from turing_wall.core.cel import parse


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"origin")


def check(binary, root):
    origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ],
        cwd=root,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    config = (
        Path("gateway/Caddyfile").read_text().replace("route {", "tls cert.pem key.pem\n\troute {")
    )
    env = dict(
        os.environ,
        SITE_ADDRESS="https://localhost:18443",
        UPSTREAM="127.0.0.1:" + str(origin.server_port),
        CADDY_LISTEN="127.0.0.1:12019",
        LOG_DIR=str(root / "logs"),
        XDG_DATA_HOME=str(root),
        XDG_CONFIG_HOME=str(root),
    )
    (root / "Caddyfile").write_text(
        config.replace("admin {", "auto_https disable_redirects\n\tadmin {")
    )
    proc = subprocess.Popen([binary, "run", "--config", "Caddyfile"], cwd=root, env=env)
    try:
        gateway = Caddy("http://127.0.0.1:12019")
        for _ in range(80):
            if proc.poll() is not None:
                raise RuntimeError("Caddy exited")
            try:
                gateway.sync([], int(time.time()), [])
                break
            except httpx.ConnectError:
                time.sleep(0.1)
        ctx = ssl.create_default_context(cafile=str(root / "cert.pem"))
        with httpx.Client(
            base_url="https://localhost:18443", verify=ctx, trust_env=False
        ) as client:
            for _ in range(80):
                try:
                    assert client.get("/api/12?key=hidden").text == "origin"
                    break
                except httpx.ConnectError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("Caddy failed to serve TLS")
            for _ in range(30):
                files = list((root / "logs").glob("*.jsonl"))
                if files and files[0].stat().st_size:
                    break
                time.sleep(0.1)
            line = files[0].read_text().splitlines()[0]
            row = json.loads(line)
            assert (
                "hidden" not in line
                and row["path_template"] == "/api/:id"
                and row["ja4"].startswith("t")
            ), row
            expr = parse(f"""ja4 == '{row["ja4"]}' && path.startsWith('/api/')""", host=row["host"])
            now = int(time.time())
            for action, expected in [("shadow", 200), ("challenge", 429), ("block", 403)]:
                gateway.sync(
                    [dict(id="test", expires=now + 60, action=action, expression=expr.expression)],
                    now,
                    [],
                )
                assert client.get("/api/12").status_code == expected
                assert client.get("/health").status_code == 200
            gateway.sync([], now, [])
            assert client.get("/api/12").text == "origin"
            print(
                "Passed TLS fingerprint, metadata, shadow, challenge, block, scoped match and rollback."
            )
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        origin.shutdown()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(str(Path(sys.argv[1]).resolve()), Path(tmp))
