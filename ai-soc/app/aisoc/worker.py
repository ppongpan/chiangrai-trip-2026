"""Worker: เก็บ log (FAZ API / syslog / demo), รัน detection, AI triage, SOAR, รายงาน ตามตารางเวลา"""
import logging
import os
import signal
import sys
from datetime import datetime, timezone

from apscheduler.schedulers.blocking import BlockingScheduler

from . import db
from .collectors import demo, faz, syslog
from .config import settings
from .detection import engine
from .pipeline import process_alert
from .reporting import report
from .soar import engine as soar

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("aisoc.worker")


def detect_job(rules):
    for aid in engine.run(rules):
        try:
            process_alert(aid)
        except Exception as e:  # noqa: BLE001
            log.exception("process alert %s failed: %s", aid, e)
    # alert ที่นำเข้าจาก FAZ Event Handler และยังไม่ผ่าน pipeline
    for r in db.query("SELECT id FROM alerts WHERE rule_id LIKE 'faz:%' AND processed_at IS NULL "
                      "ORDER BY id LIMIT 50"):
        try:
            process_alert(r["id"])
        except Exception as e:  # noqa: BLE001
            log.exception("process alert %s failed: %s", r["id"], e)


def retention_job():
    n = db.execute("DELETE FROM events WHERE ts < now() - make_interval(days => %s)", (settings.retention_days,))
    log.info("retention: deleted %s events", n)


def main():
    db.wait_for_db()
    db.init_schema()
    rules = engine.load_rules()
    log.info("loaded %d rules; FAZ=%s syslog=%s demo=%s AI=%s dry_run=%s auto_block=%s",
             len(rules), settings.faz_enabled, settings.syslog_enabled, settings.demo_mode,
             settings.ai_enabled, settings.soar_dry_run, settings.soar_auto_block)
    if settings.syslog_enabled:
        syslog.start()

    s = BlockingScheduler(timezone=settings.tz, job_defaults={"coalesce": True, "max_instances": 1})
    if settings.faz_enabled:
        s.add_job(faz.poll, "interval", seconds=settings.faz_poll_seconds, id="faz", next_run_time=_now())
    if settings.demo_mode:
        s.add_job(demo.tick, "interval", seconds=60, id="demo", next_run_time=_now())
    s.add_job(detect_job, "interval", args=[rules], seconds=settings.detection_interval, id="detect")
    s.add_job(soar.expire, "interval", minutes=5, id="soar-expire")
    s.add_job(report.generate, "cron", hour=settings.report_hour, minute=0, id="daily-report")
    s.add_job(retention_job, "cron", hour=3, minute=30, id="retention")
    signal.signal(signal.SIGTERM, lambda *_: (s.shutdown(wait=False), sys.exit(0)))
    s.start()


def _now():
    return datetime.now(timezone.utc)


if __name__ == "__main__":
    main()
