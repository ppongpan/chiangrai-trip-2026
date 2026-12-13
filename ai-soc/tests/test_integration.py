"""ทดสอบ detection + SOAR กับ PostgreSQL จริง (ข้ามถ้าไม่ได้ตั้ง TEST_DATABASE_URL)"""
import os

import pytest

pytestmark = pytest.mark.skipif(not os.getenv("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL not set")


@pytest.fixture(scope="module")
def setup():
    from aisoc import config
    config.settings.database_url = os.environ["TEST_DATABASE_URL"]
    config.settings.ai_enabled = False
    from aisoc import db
    db.init_schema()
    db.execute("TRUNCATE events, alerts, actions, reports, kv RESTART IDENTITY CASCADE")
    from aisoc.collectors import demo
    demo.tick(); demo.tick(); demo.tick()
    return db


def test_detection_finds_demo_attacks(setup):
    from aisoc.detection import engine
    ids = engine.run(engine.load_rules())
    rules = {r["rule_id"] for r in setup.query("SELECT rule_id FROM alerts")}
    for expected in ("vpn_bruteforce", "bruteforce_then_success", "port_scan",
                     "ips_critical_not_blocked", "c2_beaconing"):
        assert expected in rules, (expected, rules)
    assert ids
    # รันซ้ำต้องไม่สร้าง alert ซ้ำ (dedup)
    assert engine.run(engine.load_rules()) == []


def test_pipeline_creates_pending_block_and_dry_run(setup):
    from aisoc.pipeline import process_alert
    from aisoc.soar import engine as soar
    a = setup.one("SELECT id FROM alerts WHERE rule_id='bruteforce_then_success'")
    process_alert(a["id"])
    act = setup.one("SELECT * FROM actions WHERE target='203.0.113.45'")
    assert act and act["status"] == "pending_approval"
    assert soar.approve(act["id"], "tester")["status"] == "dry_run"
    # beacon มาจาก IP ภายใน -> ห้ามบล็อก
    b = setup.one("SELECT * FROM alerts WHERE rule_id='c2_beaconing'")
    process_alert(b["id"])
    assert not setup.one("SELECT 1 AS x FROM actions WHERE target=%s", (b["srcip"],))


def test_report_and_posture(setup):
    from aisoc.reporting import report
    rid = report.generate(24)
    html = setup.one("SELECT html FROM reports WHERE id=%s", (rid,))["html"]
    assert "รายงานความปลอดภัย" in html and "MITRE" in html


def test_closed_alert_is_not_recreated(setup):
    from aisoc.detection import engine
    setup.execute("UPDATE alerts SET status='closed' WHERE rule_id='port_scan'")
    before = setup.one("SELECT count(*) AS n FROM alerts")["n"]
    engine.run(engine.load_rules())
    assert setup.one("SELECT count(*) AS n FROM alerts")["n"] == before


def test_alert_processed_only_once(setup, monkeypatch):
    from aisoc import notify, pipeline
    calls = []
    monkeypatch.setattr(notify, "send", lambda *a, **k: calls.append(1))
    row = setup.one("INSERT INTO alerts(rule_id,title,severity,sev_num,dedup_key) "
                    "VALUES ('faz:test','FAZ test','critical',5,'faz:t1') RETURNING id")
    pipeline.process_alert(row["id"])
    pipeline.process_alert(row["id"])
    from aisoc import worker
    worker.detect_job([])
    assert len(calls) == 1


def test_unblock_retry_is_bounded(setup, monkeypatch):
    from aisoc.soar import engine as soar

    class Broken:
        def unblock_ip(self, ip):
            raise RuntimeError("fgt down")
    monkeypatch.setattr(soar, "FortiGate", Broken)
    a = setup.one("INSERT INTO actions(action_type,target,status,expires_at,detail) VALUES "
                  "('block_ip','198.51.100.250','executed', now() - interval '1 minute', '{}') RETURNING id")
    for _ in range(5):
        soar.expire()
    r = setup.one("SELECT status, detail FROM actions WHERE id=%s", (a["id"],))
    assert r["status"] == "unblock_failed" and r["detail"]["unblock_attempts"] == soar.MAX_UNBLOCK_ATTEMPTS
