import hashlib
import json
import logging
import threading
import time

from turing_wall.adapters.gateway import Caddy
from turing_wall.adapters.llm import Reviewer, notify, summarize
from turing_wall.adapters.state import State
from turing_wall.adapters.storage import DAY, WINDOW, Logs
from turing_wall.core.cel import parse
from turing_wall.core.privacy import Mapping

log = logging.getLogger(__name__)
TTL = 7200
EMPTY = {"sites": [], "frequent": [], "routes": []}


def identity(group):
    return group["host"], group["ja4"], group["asn"]


class Control:
    def __init__(self, cfg):
        self.cfg = cfg
        cfg.log_dir.mkdir(parents=True, exist_ok=True)
        self.state = State(cfg.state_db)
        self.gateway = Caddy(cfg.caddy_admin)
        self.reviewer = Reviewer(cfg)
        self.lock = threading.RLock()
        self.scan_lock = threading.Lock()

    def ready(self, now, host=None):
        return any(
            (not host or site["host"] == host)
            and site["newest"] - site["oldest"] >= self.cfg.shadow_days * DAY
            and now - site["newest"] <= 2 * WINDOW
            and site["days"] >= self.cfg.shadow_days
            for site in self.state.get("profile", EMPTY)["sites"]
        )

    def mode(self, now, host=None):
        return self.state.get("mode", "review") if self.ready(now, host) else "shadow"

    def change_mode(self, mode, now):
        with self.lock:
            if mode not in {"shadow", "review", "autonomous"}:
                raise ValueError("模式无效")
            if mode != "shadow" and not self.ready(now):
                raise ValueError("基线未就绪")
            self.state.set("mode", mode)
            self.state.audit(now, "mode", mode)
            if mode == "shadow":
                self.clear(now, "shadow")

    def clear(self, now, reason="emergency"):
        with self.lock:
            with self.state.connect() as db:
                db.execute("DELETE FROM rules")
                db.execute(
                    "UPDATE events SET status='withdrawn' WHERE status IN ('active','pending')"
                )
                db.execute("INSERT OR REPLACE INTO kv VALUES('mode',?)", (json.dumps("shadow"),))
                db.execute("DELETE FROM kv WHERE k='samples'")
                db.execute("INSERT INTO audit VALUES(?,?,?)", (now, reason, "*"))
            self.sync(now)

    def sync(self, now):
        with self.lock:
            try:
                active = [
                    r
                    for r in self.state.rules()
                    if r["action"] == "shadow" or self.mode(now, r["host"]) != "shadow"
                ]
                samples = [
                    s
                    for s in self.state.get("samples", [])
                    if s["expires"] > now and self.cfg.sampling_enabled
                ]
                self.gateway.sync(active, now, samples)
            except Exception as exc:
                self.state.set("gateway", {"ok": False, "ts": now, "error": type(exc).__name__})
                return False
            self.state.set("gateway", {"ok": True, "ts": now})
            return True

    def override(self, group, benign, now):
        if not group["ja4"]:
            raise ValueError("缺少指纹，不能加入良性基线")
        with self.lock, self.state.connect() as db:
            db.execute(
                "INSERT OR REPLACE INTO overrides VALUES(?,?,?,?)", (*identity(group), benign)
            )
            db.execute(
                "INSERT INTO audit VALUES(?,?,?)",
                (now, "benign" if benign else "remove", str(identity(group))),
            )

    def decide(self, id, action, now, *, auto=False):
        with self.lock:
            event = self.state.event(id)
            group = event["group"]
            mode = self.mode(now, group["host"])
            if event["status"] not in {"pending", "alert"}:
                raise ValueError("该事件已处理")
            if action == "benign":
                self.override(group, True, now)
                with self.state.connect() as db:
                    db.execute("UPDATE events SET status='benign' WHERE id=?", (id,))
                return
            if (
                action not in {"challenge", "block", "shadow"}
                or event["status"] != "pending"
                or not event.get("replay", {}).get("passed")
                or now - event["ts"] > WINDOW * 2
                or (mode == "shadow" and action != "shadow")
                or (
                    auto and (action == "block" or (action == "challenge" and mode != "autonomous"))
                )
            ):
                raise ValueError("回放未通过、审批超时或当前模式禁止下发")
            rule = parse(event["expression"], host=group["host"])
            if len(self.state.rules()) >= 100:
                raise ValueError("已达临时规则上限")
            with self.state.connect() as db:
                cursor = db.execute(
                    """INSERT OR IGNORE INTO rules(id,action,created,expires,host,expression)
                    VALUES(?,?,?,?,?,?)""",
                    (id, action, now, now + TTL, group["host"], rule.expression),
                )
                if not cursor.rowcount:
                    raise ValueError("相同规则已存在")
                db.execute("UPDATE events SET status='active' WHERE id=?", (id,))
                db.execute(
                    "INSERT INTO audit VALUES(?,?,?)",
                    (now, ("auto/" if auto else "manual/") + action, id),
                )
            if not self.sync(now):
                self.retire(id, "sync_failed", now)
                self.sync(now)
                raise ValueError("网关未确认，已取消下发")

    def retire(self, id, reason, now):
        with self.state.connect() as db:
            if not db.execute("DELETE FROM rules WHERE id=?", (id,)).rowcount:
                raise ValueError("规则不存在")
            db.execute("UPDATE events SET status=? WHERE id=?", (reason, id))
            db.execute("INSERT INTO audit VALUES(?,?,?)", (now, reason, id))

    def manage(self, id, op, now):
        with self.lock:
            if op == "revoke":
                self.retire(id, "revoked", now)
            elif op == "extend":
                with self.state.connect() as db:
                    if not db.execute(
                        "UPDATE rules SET expires=expires+? WHERE id=? AND expires>?",
                        (TTL, id, now),
                    ).rowcount:
                        raise ValueError("规则已过期")
                    db.execute("INSERT INTO audit VALUES(?,?,?)", (now, "extend", id))
            else:
                raise ValueError("操作无效")
            self.sync(now)

    def maintain(self, now):
        hits, bad = {}, set()
        if self.state.rules():
            with Logs(self.cfg.log_dir, now, recent=True) as logs:
                hits, bad = logs.health()
        with self.lock:
            if any(r["host"] in bad for r in self.state.rules()):
                self.clear(now, "origin_5xx")
                return
            for r in self.state.rules():
                hit = hits.get(r["id"], {})
                if now >= r["expires"]:
                    self.retire(r["id"], "expired", now)
                elif r["created"] <= now - 1800 and not hit:
                    self.retire(r["id"], "idle", now)
                elif r["action"] != "shadow" and not self.ready(now, r["host"]):
                    self.retire(r["id"], "cold", now)
                elif hit:
                    with self.state.connect() as db:
                        db.execute(
                            "UPDATE rules SET hits=?,last_hit=? WHERE id=?",
                            (hit["hits"], hit["last_hit"], r["id"]),
                        )
            self.sync(now)

    def analyze(self, logs, profile, group, mapping):
        now = logs.end
        id = hashlib.sha256(json.dumps([now, *identity(group)]).encode()).hexdigest()[:20]
        evidence = logs.evidence(group)
        summary, routes = summarize(group, evidence, profile, mapping)
        event = dict(
            id=id,
            ts=now,
            group=group,
            summary=summary,
            paths=evidence["paths"],
            reason="未配置模型，仅统计告警",
        )
        if self.cfg.llm_base_url:
            try:
                result = self.reviewer.evaluate(summary, routes)
                event.update(result)
                event["reason"] = "双视角置信度不足，仅告警"
                if result.get("draft") and result["confidence"] > 0.75:
                    rule = parse(result["draft"], mapping=mapping, host=group["host"])
                    event["replay"] = logs.replay_rule(rule, group)
                    if event["replay"]["passed"] and self.ready(now, group["host"]):
                        event.update(expression=rule.expression, reason="已通过回放")
                    else:
                        event["reason"] = "回放未通过或站点冷启动，仅告警"
            except ValueError:
                event["reason"] = "模型输出不符合规则约束"
            except Exception as exc:
                event["reason"] = "模型不可用，仅告警"
                self.state.audit(now, "model_error", type(exc).__name__)
        if "expression" not in event:
            event.pop("draft", None)
        return event

    def scan(self, end):
        with self.scan_lock, Logs(self.cfg.log_dir, end) as logs:
            profile = logs.profile(self.cfg.shadow_days)
            self.state.set("profile", profile)
            self.state.set("trends", logs.trends())
            benign = {identity(g) for g in profile["frequent"]}
            for g in self.state.overrides():
                (benign.add if g["benign"] else benign.discard)(identity(g))
            groups = logs.query_anomalies(self.cfg.min_requests, self.cfg.script_ja4.split(","))
            selected = [g for g in groups if identity(g) not in benign][: self.cfg.top_n]
            if self.cfg.sampling_enabled:
                samples = [
                    dict(host=g["host"], ja4=g["ja4"], asn=g["asn"], expires=end + 300)
                    for g in selected
                    if g["ja4"] and g["asn"]
                ]
                self.state.set("samples", samples)
            mapping = Mapping()
            for group in selected:
                event = self.analyze(logs, profile, group, mapping)
                pending = "expression" in event
                with self.state.connect() as db:
                    if not db.execute(
                        "INSERT OR IGNORE INTO events VALUES(?,?,?,?)",
                        (event["id"], end, json.dumps(event), "pending" if pending else "alert"),
                    ).rowcount:
                        continue
                now = int(time.time())
                mode = self.mode(now, group["host"])
                if pending and mode in {"autonomous", "shadow"}:
                    try:
                        self.decide(
                            event["id"],
                            "challenge" if mode == "autonomous" else "shadow",
                            now,
                            auto=True,
                        )
                    except ValueError:
                        self.state.audit(now, "skipped", event["id"])
                try:
                    notify(self.cfg, event)
                except Exception as exc:
                    self.state.audit(end, "webhook_error", type(exc).__name__)
            self.state.set("last_scan", end)
            with self.state.connect() as db:
                db.execute("DELETE FROM events WHERE ts<? AND status!='active'", (end - 14 * DAY,))
                db.execute(
                    "UPDATE events SET status='stale' WHERE status='pending' AND ts<?",
                    (end - WINDOW * 2,),
                )

    def run(self, stop, analysis):
        while not stop.is_set():
            now = int(time.time())
            end = now // WINDOW * WINDOW
            try:
                if not analysis:
                    self.maintain(now)
                elif self.state.get("last_scan") != end:
                    self.scan(end)
            except Exception as exc:
                log.error("Background task failed: %s", type(exc).__name__)
                self.state.audit(
                    now, "scan_error" if analysis else "monitor_error", type(exc).__name__
                )
            stop.wait(15 if analysis else 30)
