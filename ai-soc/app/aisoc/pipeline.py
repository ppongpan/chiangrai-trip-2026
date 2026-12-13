"""ขั้นตอนหลังเกิด alert ใหม่: enrich -> AI triage -> SOAR -> แจ้งเตือน"""
import logging

from . import db, notify
from .ai.triage import triage
from .common import sev_name, sev_num
from .config import settings
from .enrich import enrich_ip
from .soar import engine as soar

log = logging.getLogger("aisoc.pipeline")


def process_alert(alert_id: int) -> None:
    # claim แบบ atomic: alert แต่ละตัวผ่าน pipeline ได้ครั้งเดียว (กันประมวลผล/แจ้งเตือนซ้ำ)
    a = db.one("UPDATE alerts SET processed_at=now() WHERE id=%s AND processed_at IS NULL RETURNING *",
               (alert_id,))
    if not a:
        return
    en = enrich_ip(a.get("srcip"))
    if en:
        db.execute("UPDATE alerts SET enrichment=%s WHERE id=%s", (db.J(en), alert_id))
        a["enrichment"] = en

    if settings.ai_enabled and (a["sev_num"] or 0) >= sev_num(settings.ai_min_severity):
        ai = triage(a)
        new_sev = a["sev_num"]
        if "error" not in ai:
            new_sev = max(new_sev, sev_num(ai.get("severity")))  # AI เพิ่มความรุนแรงได้ แต่ลดไม่ได้
        db.execute("UPDATE alerts SET ai=%s, sev_num=%s, severity=%s, status=CASE WHEN status='new' "
                   "THEN 'triaged' ELSE status END, updated_at=now() WHERE id=%s",
                   (db.J(ai), new_sev, sev_name(new_sev), alert_id))
        a = db.one("SELECT * FROM alerts WHERE id=%s", (alert_id,))

    action_id = None
    try:
        action_id = soar.consider(a)
    except Exception as e:  # noqa: BLE001
        log.exception("SOAR failed for alert %s: %s", alert_id, e)

    if notify.notify_alert(a, action_id):
        db.execute("UPDATE alerts SET notified=true WHERE id=%s", (alert_id,))
