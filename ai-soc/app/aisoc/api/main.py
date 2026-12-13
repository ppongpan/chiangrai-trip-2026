"""Web dashboard + REST API"""
import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool

from .. import db, posture
from ..ai.gateway import gateway
from ..common import jsonable
from ..config import settings
from ..normalize import normalize, parse_fortios_syslog
from ..reporting import report
from ..soar import engine as soar

logging.basicConfig(level=logging.INFO)
templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
security = HTTPBasic()


@asynccontextmanager
async def lifespan(_app):
    db.wait_for_db()
    db.init_schema()
    yield


app = FastAPI(title="AI-SOC for FortiAnalyzer", lifespan=lifespan)


def auth(c: HTTPBasicCredentials = Depends(security)) -> str:
    if not settings.admin_password:
        raise HTTPException(503, "ต้องตั้งค่า ADMIN_PASSWORD ในไฟล์ .env ก่อน")
    ok = secrets.compare_digest(c.username.encode(), settings.admin_user.encode()) and \
        secrets.compare_digest(c.password.encode(), settings.admin_password.encode())
    if not ok:
        raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Basic"})
    return c.username


def require_json(request: Request):
    if request.method == "POST" and "application/json" not in request.headers.get("content-type", ""):
        raise HTTPException(415, "ต้องส่งเป็น application/json")


@app.get("/api/health")
def health():
    db.one("SELECT 1 AS ok")
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, user: str = Depends(auth)):
    ctx = {
        "user": user,
        "sev": db.query("SELECT severity, max(sev_num) AS s, count(*) AS n FROM alerts "
                        "WHERE created_at >= now() - interval '24 hours' GROUP BY 1 ORDER BY s DESC"),
        "events24": (db.one("SELECT count(*) AS n FROM events WHERE ts >= now() - interval '24 hours'") or {})["n"],
        "alerts": db.query("SELECT * FROM alerts ORDER BY (status='closed'), sev_num DESC, id DESC LIMIT 100"),
        "pending": db.query("SELECT * FROM actions WHERE status='pending_approval' ORDER BY id DESC"),
        "actions": db.query("SELECT * FROM actions WHERE status<>'pending_approval' ORDER BY id DESC LIMIT 30"),
        "reports": db.query("SELECT id, created_at, title, summary->>'score' AS score FROM reports ORDER BY id DESC LIMIT 20"),
        "s": settings,
    }
    return templates.TemplateResponse(request, "dashboard.html", ctx)


@app.get("/api/alerts")
def list_alerts(status: str | None = None, limit: int = 100, _=Depends(auth)):
    if status:
        return jsonable(db.query("SELECT * FROM alerts WHERE status=%s ORDER BY id DESC LIMIT %s", (status, limit)))
    return jsonable(db.query("SELECT * FROM alerts ORDER BY id DESC LIMIT %s", (limit,)))


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: int, _=Depends(auth)):
    a = db.one("SELECT * FROM alerts WHERE id=%s", (alert_id,))
    if not a:
        raise HTTPException(404)
    return jsonable(a)


@app.post("/api/alerts/{alert_id}/status", dependencies=[Depends(require_json)])
def set_status(alert_id: int, body: dict = Body(...), user: str = Depends(auth)):
    st = body.get("status")
    fb = body.get("feedback")
    if st not in ("new", "triaged", "investigating", "closed"):
        raise HTTPException(400, "invalid status")
    if fb not in (None, "true_positive", "false_positive", "benign"):
        raise HTTPException(400, "invalid feedback")
    db.execute("UPDATE alerts SET status=%s, feedback=COALESCE(%s, feedback), note=COALESCE(%s, note), "
               "updated_at=now() WHERE id=%s", (st, fb, f"{user}: {body.get('note')}" if body.get("note") else None, alert_id))
    return {"ok": True}


@app.get("/api/actions")
def list_actions(_=Depends(auth)):
    return jsonable(db.query("SELECT * FROM actions ORDER BY id DESC LIMIT 200"))


@app.post("/api/actions/{action_id}/{op}", dependencies=[Depends(require_json)])
async def action_op(action_id: int, op: str, user: str = Depends(auth)):
    fn = {"approve": soar.approve, "reject": soar.reject, "unblock": soar.unblock}.get(op)
    if not fn:
        raise HTTPException(404)
    return await run_in_threadpool(fn, action_id, user)


@app.post("/api/reports/generate", dependencies=[Depends(require_json)])
async def gen_report(body: dict = Body(default={}), _=Depends(auth)):
    hours = max(1, min(24 * 31, int(body.get("hours", 24))))
    return {"id": await run_in_threadpool(report.generate, hours)}


@app.get("/reports/{report_id}", response_class=HTMLResponse)
def view_report(report_id: int, _=Depends(auth)):
    r = db.one("SELECT html FROM reports WHERE id=%s", (report_id,))
    if not r:
        raise HTTPException(404)
    return HTMLResponse(r["html"])


@app.get("/api/posture")
async def get_posture(_=Depends(auth)):
    return jsonable(await run_in_threadpool(posture.assess))


@app.get("/api/llm/status")
def llm_status(_=Depends(auth)):
    return gateway().status()


@app.post("/api/ingest")
def ingest(body: dict = Body(...), x_ingest_token: str = Header(default="")):
    """รับ log จากแหล่งอื่นผ่าน HTTP: {"logs": [ {..FortiOS fields..} | "raw syslog line" ]}"""
    if not settings.ingest_token or not secrets.compare_digest(x_ingest_token, settings.ingest_token):
        raise HTTPException(401)
    rows = []
    for x in (body.get("logs") or [])[:10000]:
        kv = parse_fortios_syslog(x) if isinstance(x, str) else x
        if isinstance(kv, dict) and kv:
            rows.append(normalize(kv, "http"))
    db.insert_events(rows)
    return {"accepted": len(rows)}
