import base64
import hashlib
import secrets
import threading
import time
from collections import Counter
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from turing_wall.config import Settings
from turing_wall.control import DAY, EMPTY, Control, identity

ROOT = Path(__file__).parent
PAGES = {"overview": "防护总览", "triage": "研判审批", "rules": "临时规则", "profile": "站点画像"}
templates = Jinja2Templates(directory=ROOT / "templates")
templates.env.filters["stamp"] = lambda x: (
    datetime.fromtimestamp(x, UTC).strftime("%m-%d %H:%M") if x else "—"
)


def create_app(config=None, *, workers=True):
    cfg = config or Settings()
    token = cfg.admin_token.get_secret_value()
    if len(token) < 24:
        raise ValueError("ADMIN_TOKEN 至少需要 24 个字符，请先执行 make init")
    basic = base64.b64encode(f"admin:{token}".encode()).decode()
    control = Control(cfg)
    state = control.state

    @asynccontextmanager
    async def lifespan(app):
        stop = threading.Event()
        if workers:
            for job in (False, True):
                threading.Thread(target=control.run, args=(stop, job), daemon=True).start()
        yield
        stop.set()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.control = control

    @app.middleware("http")
    async def auth(request: Request, call_next):
        if request.url.path != "/healthz":
            header = request.headers.get("Authorization", "").encode()
            if not (
                secrets.compare_digest(header, f"Basic {basic}".encode())
                or secrets.compare_digest(header, f"Bearer {token}".encode())
            ):
                return PlainTextResponse(
                    "请使用 admin 和 ADMIN_TOKEN 登录",
                    401,
                    {"WWW-Authenticate": 'Basic realm="Turing Wall"'},
                )
            if request.method == "POST" and not (
                header.startswith(b"Bearer ") or request.headers.get("HX-Request") == "true"
            ):
                return PlainTextResponse("缺少请求验证", 403)
        response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; style-src 'self' 'unsafe-inline'",
            }
        )
        return response

    app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")

    @app.get("/healthz")
    def health():
        return {"ok": True}

    @app.post("/actions/{op}/{target}")
    def action(op: str, target: str):
        now = int(time.time())
        try:
            if op == "mode":
                control.change_mode(target, now)
            elif op == "emergency" and target == "all":
                control.clear(now)
            elif op in {"challenge", "block", "benign"}:
                control.decide(target, op, now)
            elif op in {"extend", "revoke"}:
                control.manage(target, op, now)
            elif op == "remove":
                groups = state.get("profile", EMPTY)["frequent"] + state.overrides()

                match = next(
                    (
                        g
                        for g in groups
                        if hashlib.sha256(repr(identity(g)).encode()).hexdigest() == target
                    ),
                    None,
                )
                if match is None:
                    raise ValueError("指纹不存在")
                control.override(match, False, now)
            else:
                return PlainTextResponse("操作无效", 404)
        except ValueError as exc:
            return PlainTextResponse(str(exc), 409)
        return PlainTextResponse("OK", headers={"HX-Refresh": "true"})

    @app.get("/")
    @app.get("/{page}")
    def view(request: Request, page: str = "overview", id: str = ""):
        if page not in PAGES:
            return PlainTextResponse("Not found", 404)
        now = int(time.time())
        profile = state.get("profile", EMPTY)
        events = state.events()
        current = next(
            (e for e in events if e["id"] == id), events[0] if events and not id else None
        )
        if id and not current:
            try:
                current = state.event(id)
            except ValueError:
                return PlainTextResponse("事件不存在", 404)
        active = state.rules()
        gateway = state.get("gateway", {})
        good = gateway.get("ok") and now - gateway["ts"] < 90
        counts = Counter(
            r["ts"] // 3600 for r in state.rows("SELECT ts FROM events WHERE ts>=?", now - DAY)
        )
        trends = {t["hour"]: t for t in state.get("trends", [])}
        chart = []
        for hour in range(now // 3600 - 23, now // 3600 + 1):
            row = trends.get(hour, {})
            chart.append(
                dict(
                    hour=hour % 24,
                    clusters=counts[hour],
                    actions=row.get("challenges", 0) + row.get("blocks", 0),
                )
            )
        peak = max(1, max(max(r["clusters"], r["actions"]) for r in chart))
        benign = {identity(g): g for g in profile["frequent"]}
        for g in state.overrides():
            if g["benign"]:
                benign[identity(g)] = g
            else:
                benign.pop(identity(g), None)

        for g in benign.values():
            g["key"] = hashlib.sha256(repr(identity(g)).encode()).hexdigest()
        days = min(cfg.shadow_days, max((s["days"] for s in profile["sites"]), default=0))
        ctx = dict(
            page=page,
            pages=PAGES,
            mode=control.mode(now),
            ready=control.ready(now),
            days=days,
            total=cfg.shadow_days,
            events=events,
            current=current,
            active=active,
            chart=chart,
            peak=peak,
            clusters=sum(counts.values()),
            hits=sum(c["actions"] for c in chart),
            benign=benign.values(),
            profile=profile,
            good=good,
            last_scan=state.get("last_scan"),
            audit=state.rows("SELECT * FROM audit ORDER BY rowid DESC LIMIT 10"),
            now=now,
            llm=bool(cfg.llm_base_url),
            can_approve=current
            and control.mode(now, current["group"]["host"]) != "shadow"
            and current["status"] == "pending"
            and now - current["ts"] <= 1200,
        )
        return templates.TemplateResponse(request=request, name="index.html", context=ctx)

    return app
