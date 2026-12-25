import json
import time

import duckdb
import httpx
import pytest
from fastapi.testclient import TestClient

from turing_wall.adapters.llm import Reviewer
from turing_wall.adapters.storage import DAY, Logs
from turing_wall.config import Settings
from turing_wall.control import Control
from turing_wall.core.cel import parse
from turing_wall.core.privacy import Mapping, template
from turing_wall.offline import zeek
from turing_wall.web import create_app

NOW = int(time.time())
HOST = "private.example.test"
GROUP = {"host": HOST, "ja4": "signal", "asn": 64512}
TOKEN = "x" * 28
RULE = 'ja4 == "signal" && asn in [64512, 64513] && path.startsWith("/api/")'


def request(ts, **kwargs):
    return dict(
        {
            "host": HOST,
            "ts": ts,
            "path": "/api/phoenix/login?private=secret",
            "ja4": "signal",
            "asn": 64512,
            "status": 403,
            "client_ip": "192.0.2.1",
            "method": "POST",
        },
        **kwargs,
    )


def write_logs(cfg, *records):
    cfg.log_dir.mkdir(exist_ok=True)
    with (cfg.log_dir / "input.jsonl").open("a") as f:
        for r in records:
            print(json.dumps(r), file=f)


@pytest.fixture
def cfg(tmp_path):
    return Settings(
        _env_file=None,
        admin_token=TOKEN,
        log_dir=tmp_path / "logs",
        state_db=tmp_path / "control.sqlite",
        llm_base_url="http://model.test/v1",
    )


@pytest.fixture
def live(cfg, monkeypatch):
    write_logs(
        cfg,
        *(request(NOW - i * DAY - 100, ja4="regular", status=200) for i in range(1, 8)),
        *(request(NOW - i) for i in range(1, 81)),
    )
    wall = Control(cfg)
    sent = []
    monkeypatch.setattr(wall.gateway, "sync", lambda rules, *_: sent.append(rules))

    def evaluate(summary, routes):
        for raw in [HOST, "192.0.2.1", "phoenix", "secret"]:
            assert raw not in summary + routes
        return dict(red="异常", ops="非发版", confidence=0.98, draft=RULE)

    monkeypatch.setattr(wall.reviewer, "evaluate", evaluate)
    wall.scan(NOW)
    return wall, sent


@pytest.mark.parametrize(
    "text",
    [
        "client_ip == '10.0.0.1'",
        'path.startsWith("/")',
        'ja4=="a" && path.matches(".+")',
        RULE + " || true",
        RULE + " && asn == '1'",
        RULE + " && asn == 0",
        RULE + " && headers == 'a'",
        RULE + " && path.contains('')",
        RULE + " && host == 'other.test'",
        RULE + " // comment",
    ],
)
def test_reject(text):
    with pytest.raises(ValueError):
        parse(text, host=HOST)


def test_alias_and_ast():
    m = Mapping()
    assert (
        template("/u/12/61b7cdaa-3277-4f57-bfa2-927f182b9897/abcd1111222233334455/a@b.com?x=1")
        == "/u/:id/:uuid/:hash/:id"
    )
    masked = m.path("/api/private_name%/42?x=5")
    assert "private_name" not in masked
    rule = parse(
        f"host == '{m.alias('host', HOST)}' && ja4 == 'abc' && path_template.contains('{masked}')",
        host=HOST,
        mapping=m,
    )
    sql, params = rule.sql()
    assert "private_name" not in sql and params[-1] == "/api/private_name%/:id"
    assert parse(rule.expression) == rule


def test_thresholds_and_parquet(cfg):
    cfg.log_dir.mkdir()
    with duckdb.connect() as db:
        db.sql(
            """SELECT ? AS ts,? AS host, IF(i=0,'signal','regular') ja4,64512 AS "asn",200 status,'/api/' AS path
          FROM range(10000) t(i)""",
            params=[NOW - 700, HOST],
        ).write_parquet(str(cfg.log_dir / "base.parquet"))
    write_logs(cfg, *(request(NOW - 20, path="/api/" if i < 7 else "/") for i in range(10)))
    with Logs(cfg.log_dir, NOW) as logs:
        result = logs.replay_rule(parse(RULE), GROUP)
        assert result["fp"] == 0.0001 and result["tp"] == 0.7 and not result["passed"]
    write_logs(cfg, request(NOW - 620, ja4="other"), request(NOW - 10))
    with Logs(cfg.log_dir, NOW) as logs:
        assert logs.replay_rule(parse(RULE), GROUP)["passed"]


def test_cold_fail_open(cfg):
    wall = Control(cfg)
    write_logs(cfg, *(request(NOW - 100) for _ in range(50)))
    cfg.llm_base_url = ""
    wall.scan(NOW)
    assert wall.mode(NOW) == "shadow"
    assert wall.state.events()[0]["status"] == "alert"
    with pytest.raises(ValueError):
        wall.change_mode("autonomous", NOW)
    with pytest.raises(ValueError):
        wall.decide(wall.state.events()[0]["id"], "block", NOW)


def test_review_revoke(live):
    wall, sent = live
    assert wall.mode(NOW) == "review" and not sent
    event = wall.state.events()[0]
    assert event["replay"]["passed"] and event["replay"]["history"] == 7
    assert wall.state.get("profile")["frequent"][0]["ja4"] == "regular"
    with pytest.raises(ValueError):
        wall.decide(event["id"], "block", NOW, auto=True)
    wall.decide(event["id"], "block", NOW)
    assert sent[-1][0]["action"] == "block"
    wall.manage(event["id"], "extend", NOW)
    assert sent[-1][0]["expires"] == NOW + 14400
    wall.manage(event["id"], "revoke", NOW)
    assert sent[-1] == []


@pytest.mark.parametrize("offset,reason", [(1801, "idle"), (7200, "expired"), (20, "origin_5xx")])
def test_retire(live, offset, reason):
    wall, sent = live
    wall.change_mode("autonomous", NOW)
    id = wall.state.events()[0]["id"]
    wall.decide(id, "challenge", NOW, auto=True)
    if offset == 20:
        write_logs(wall.cfg, *(request(NOW + 1, status=503) for _ in range(20)))
    wall.maintain(NOW + offset)
    assert not sent[-1]
    assert wall.state.rows("select * from audit where operation=?", reason)


def test_gateway_failure(live, monkeypatch):
    wall, _ = live

    def down(*args):
        raise httpx.ConnectError("offline")

    monkeypatch.setattr(wall.gateway, "sync", down)
    with pytest.raises(ValueError):
        wall.decide(wall.state.events()[0]["id"], "challenge", NOW)
    assert not wall.state.rules() and not wall.state.get("gateway")["ok"]


def test_web(live):
    wall, _ = live
    app = create_app(wall.cfg, workers=False)
    with TestClient(app) as client:
        assert client.get("/").status_code == 401
        client.auth = ("admin", TOKEN)
        for path in ["/", "/triage", "/rules", "/profile"]:
            assert client.get(path).status_code == 200
        assert client.post("/actions/emergency/all").status_code == 403
        client.headers.update({"HX-Request": "true"})
        event = wall.state.events()[0]
        assert client.post("/actions/benign/" + event["id"]).status_code == 200
        assert "人工标记" in client.get("/profile").text


def test_openai(live, monkeypatch):
    wall, _ = live

    def answer(url, **args):
        assert url.endswith("/v1/chat/completions")
        schema = args["json"]["response_format"]["json_schema"]
        assert schema["strict"]
        ops = "良性概率" in args["json"]["messages"][0]["content"]
        obj = (
            {"probability": 0.01 if ops else 0.99, "reason": "evidence"}
            if schema["name"] == "Verdict"
            else {"expression": RULE}
        )
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={"choices": [{"message": {"content": json.dumps(obj)}}]},
        )

    monkeypatch.setattr(httpx, "post", answer)
    assert Reviewer(wall.cfg).evaluate("{}", "[]")["draft"] == RULE


def test_zeek(tmp_path):
    file = tmp_path / "http.log"
    file.write_text(
        "".join(
            json.dumps(
                {
                    "ts": i + 1,
                    "host": "web.test",
                    "uri": "/a?secret=1",
                    "status_code": 401,
                    "method": "GET",
                    "id.orig_h": "192.0.2.1",
                }
            )
            + "\n"
            for i in range(602)
        )
    )
    result = zeek(file)
    assert result["full_windows"][0]["missing_ja4"] == 1


def test_auto_never_blocks(live):
    wall, sent = live
    wall.change_mode("autonomous", NOW)
    wall.scan(NOW + 1)
    assert sent[-1][0]["action"] == "challenge"
    wall.clear(NOW + 2)
    assert not sent[-1] and wall.mode(NOW + 2) == "shadow"


def test_sparse_history_stays_locked(cfg):
    wall = Control(cfg)
    write_logs(cfg, *(request(NOW - i * DAY - 170) for i in range(2, 10)), request(NOW - 1))
    with Logs(cfg.log_dir, NOW) as logs:
        wall.state.set("profile", logs.profile())
    assert wall.mode(NOW) == "shadow"


def test_business_filter_and_mismatch(cfg):
    write_logs(
        cfg,
        *(request(NOW - i, release=True) for i in range(1, 30)),
        *(request(NOW - i, ja4="script", status=200, ua="Chrome/100") for i in range(1, 30)),
    )
    with Logs(cfg.log_dir, NOW) as logs:
        result = logs.query_anomalies(script_ja4=["script"])
        assert len(result) == 1 and result[0]["mismatch"] and result[0]["ja4"] == "script"


def test_unapproved_override(live):
    wall, sent = live
    event = wall.state.events()[0]
    wall.decide(event["id"], "benign", NOW)
    wall.scan(NOW + 1)
    assert len(wall.state.events()) == 1
    wall.override(GROUP, False, NOW + 1)
    wall.scan(NOW + 2)
    assert len(wall.state.events()) == 2 and not sent
