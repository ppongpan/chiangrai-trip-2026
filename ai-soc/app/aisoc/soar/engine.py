"""SOAR: ตัดสินใจและดำเนินการตอบสนอง (บล็อก IP) พร้อม approval gate, allowlist, TTL และ audit log

หลักการ: AI "เสนอ" ได้อย่างเดียว การลงมือจริงต้องผ่านเงื่อนไขของระบบ
  - auto block เฉพาะเมื่อ SOAR_AUTO_BLOCK=true + severity critical + AI true_positive
    + confidence >= SOAR_AUTO_BLOCK_MIN_CONFIDENCE + ไม่พบ prompt injection
  - กรณีอื่นสร้างรายการ pending_approval ให้คนกดอนุมัติ
  - ห้ามบล็อก IP ภายใน / IP ใน SOAR_NEVER_BLOCK
  - SOAR_DRY_RUN=true (ค่าเริ่มต้น) จะไม่ยิงคำสั่งไป FortiGate จริง
"""
import logging
from datetime import datetime, timedelta, timezone

from .. import db
from ..common import in_networks, is_internal, parse_ip, sev_num
from ..config import settings
from .fortigate import FortiGate

log = logging.getLogger("aisoc.soar")
ACTIVE = ("pending_approval", "approved", "executed", "dry_run", "unblock_failed")


def can_block(ip) -> tuple[bool, str]:
    a = parse_ip(ip)
    if not a:
        return False, "ไม่ใช่ IP"
    if a.version != 4:
        return False, "รองรับเฉพาะ IPv4"
    if is_internal(ip):
        return False, "เป็น IP ภายใน"
    if in_networks(ip, settings.soar_never_block):
        return False, "อยู่ใน SOAR_NEVER_BLOCK"
    return True, ""


def consider(alert: dict) -> int | None:
    ip = alert.get("srcip")
    if (alert.get("sev_num") or 0) < sev_num(settings.soar_min_severity):
        return None
    ok, _ = can_block(ip)
    if not ok:
        return None
    if db.one("SELECT id FROM actions WHERE action_type='block_ip' AND target=%s AND status = ANY(%s)",
              (ip, list(ACTIVE))):
        return None
    ai = alert.get("ai") or {}
    if ai.get("verdict") == "false_positive":
        return None
    auto = (settings.soar_auto_block and alert["sev_num"] >= 5 and ai.get("verdict") == "true_positive"
            and int(ai.get("confidence") or 0) >= settings.soar_auto_min_conf and not ai.get("injection_suspected"))
    reason = f"alert #{alert['id']} {alert['rule_id']}: {alert['title']}"
    row = db.one("INSERT INTO actions(alert_id, action_type, target, status, reason, decided_by, detail) "
                 "VALUES (%s,'block_ip',%s,%s,%s,%s,%s) RETURNING id",
                 (alert["id"], ip, "approved" if auto else "pending_approval", reason[:500],
                  "auto-policy" if auto else None,
                  db.J({"ai_verdict": ai.get("verdict"), "ai_confidence": ai.get("confidence")})))
    if auto:
        execute(row["id"])
    return row["id"]


def execute(action_id: int) -> dict:
    a = db.one("SELECT * FROM actions WHERE id=%s", (action_id,))
    if not a or a["status"] not in ("approved", "pending_approval"):
        return {"error": "สถานะ action ไม่ถูกต้อง"}
    ok, why = can_block(a["target"])
    if not ok:
        db.execute("UPDATE actions SET status='rejected', detail=detail || %s, updated_at=now() WHERE id=%s",
                   (db.J({"error": why}), action_id))
        return {"error": why}
    expires = datetime.now(timezone.utc) + timedelta(hours=settings.soar_block_ttl_hours)
    if settings.soar_dry_run or not settings.fgt_enabled:
        db.execute("UPDATE actions SET status='dry_run', expires_at=%s, updated_at=now() WHERE id=%s",
                   (expires, action_id))
        log.warning("[DRY-RUN] block %s (action #%s)", a["target"], action_id)
        return {"status": "dry_run"}
    try:
        res = FortiGate().block_ip(a["target"], f"AI-SOC action #{action_id}: {a['reason'] or ''}")
        db.execute("UPDATE actions SET status='executed', expires_at=%s, detail=detail || %s, updated_at=now() "
                   "WHERE id=%s", (expires, db.J({"result": res}), action_id))
        log.warning("BLOCKED %s on FortiGate (action #%s)", a["target"], action_id)
        return {"status": "executed", **res}
    except Exception as e:  # noqa: BLE001
        db.execute("UPDATE actions SET status='failed', detail=detail || %s, updated_at=now() WHERE id=%s",
                   (db.J({"error": str(e)[:500]}), action_id))
        log.error("block %s failed: %s", a["target"], e)
        return {"error": str(e)}


def approve(action_id: int, user: str) -> dict:
    n = db.execute("UPDATE actions SET status='approved', decided_by=%s, updated_at=now() "
                   "WHERE id=%s AND status='pending_approval'", (user, action_id))
    if not n:
        return {"error": "ไม่พบรายการที่รออนุมัติ"}
    return execute(action_id)


def reject(action_id: int, user: str) -> dict:
    n = db.execute("UPDATE actions SET status='rejected', decided_by=%s, updated_at=now() "
                   "WHERE id=%s AND status='pending_approval'", (user, action_id))
    return {"status": "rejected"} if n else {"error": "ไม่พบรายการที่รออนุมัติ"}


MAX_UNBLOCK_ATTEMPTS = 3


def unblock(action_id: int, user: str, final_status: str = "released") -> dict:
    a = db.one("SELECT * FROM actions WHERE id=%s AND status IN ('executed','dry_run','unblock_failed')",
               (action_id,))
    if not a:
        return {"error": "ไม่พบรายการที่บล็อกอยู่"}
    try:
        if a["status"] in ("executed", "unblock_failed"):
            FortiGate().unblock_ip(a["target"])
    except Exception as e:  # noqa: BLE001
        attempts = int((a.get("detail") or {}).get("unblock_attempts", 0)) + 1
        # ลองซ้ำได้จำกัดครั้ง แล้วหยุดเพื่อให้คนตรวจ แทนการวนลองทุก 5 นาทีไม่รู้จบ
        status = "unblock_failed" if attempts >= MAX_UNBLOCK_ATTEMPTS else a["status"]
        db.execute("UPDATE actions SET status=%s, detail=detail || %s, updated_at=now() WHERE id=%s",
                   (status, db.J({"unblock_attempts": attempts, "unblock_error": str(e)[:300]}), action_id))
        return {"error": str(e)}
    db.execute("UPDATE actions SET status=%s, decided_by=%s, updated_at=now() WHERE id=%s",
               (final_status, user, action_id))
    return {"status": final_status}


def expire() -> int:
    """ปลดบล็อกอัตโนมัติเมื่อครบ TTL"""
    rows = db.query("SELECT id FROM actions WHERE status IN ('executed','dry_run') AND expires_at < now()")
    for r in rows:
        unblock(r["id"], "ttl-expire", final_status="expired")
    return len(rows)
