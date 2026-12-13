"""ประเมินการป้องกัน (Defense Posture): config hygiene + detection coverage + effectiveness -> คะแนน 0-100"""
import logging
import os

import yaml

from . import db
from .config import settings
from .soar.fortigate import FortiGate

log = logging.getLogger("aisoc.posture")
WEIGHT = {"critical": 20, "high": 10, "medium": 5, "low": 2}
BLOCKED_ACTIONS = ("dropped", "blocked", "reset", "reset_client", "reset_server", "clear_session")
# technique ที่องค์กรทั่วไปควรตรวจจับได้ (ใช้วัด coverage ของ rule)
KEY_TECHNIQUES = {
    "T1190": "Exploit Public-Facing Application", "T1133": "External Remote Services (VPN)",
    "T1110": "Brute Force", "T1078": "Valid Accounts", "T1046": "Network Service Discovery",
    "T1071": "Application Layer Protocol (C2)", "T1071.004": "DNS C2/Tunneling", "T1204": "User Execution (Malware)",
    "T1098": "Account Manipulation", "T1048": "Exfiltration Over Alternative Protocol",
    "T1021": "Remote Services (Lateral Movement)", "T1566": "Phishing", "T1486": "Data Encrypted for Impact",
}


def _names(lst) -> set:
    return {str(x.get("name", "")).lower() for x in (lst or [])}


def config_findings() -> tuple[list, dict]:
    if not settings.fgt_enabled:
        return [], {"note": "ยังไม่ได้ตั้งค่า FortiGate API จึงข้ามการตรวจ config"}
    f, info = [], {}
    fgt = FortiGate()
    try:
        info = fgt.system_status()
    except Exception as e:  # noqa: BLE001
        info = {"error": str(e)[:200]}
    try:
        wan = set()
        for i in fgt.interfaces():
            acc = str(i.get("allowaccess", "")).split()
            if i.get("role") == "wan":
                wan.add(i.get("name"))
                bad = [x for x in acc if x in ("http", "https", "ssh", "telnet", "snmp", "fgfm")]
                if "telnet" in acc or "http" in acc:
                    f.append({"severity": "critical", "item": f"Interface {i['name']} (WAN) เปิด {', '.join(bad)}",
                              "fix": "ปิด telnet/http บน WAN ทันที, จัดการผ่าน VPN หรือ trusted host เท่านั้น"})
                elif bad:
                    f.append({"severity": "high", "item": f"Interface {i['name']} (WAN) เปิด admin access: {', '.join(bad)}",
                              "fix": "ปิด admin access จาก WAN หรือจำกัดด้วย trusted hosts + MFA"})
        for p in fgt.policies():
            if p.get("status") == "disable" or p.get("action") != "accept":
                continue
            pid = f"Policy {p.get('policyid')} ({p.get('name') or '-'})"
            any_src, any_dst = "all" in _names(p.get("srcaddr")), "all" in _names(p.get("dstaddr"))
            any_svc = "all" in _names(p.get("service"))
            from_wan = bool(_names(p.get("srcintf")) & {w.lower() for w in wan if w}) or "wan" in str(p.get("srcintf")).lower()
            if any_src and any_dst and any_svc:
                f.append({"severity": "high" if from_wan else "medium", "item": f"{pid} อนุญาต any → any ทุกบริการ",
                          "fix": "จำกัด source/destination/service ให้เฉพาะที่จำเป็น"})
            if from_wan and not p.get("ips-sensor"):
                f.append({"severity": "high", "item": f"{pid} รับ traffic จาก WAN แต่ไม่มี IPS profile",
                          "fix": "ผูก IPS sensor ที่ตั้ง action เป็น block สำหรับ severity high/critical"})
            if p.get("logtraffic") == "disable":
                f.append({"severity": "low", "item": f"{pid} ปิดการเก็บ log",
                          "fix": "ตั้ง logtraffic เป็น all หรืออย่างน้อย utm"})
    except Exception as e:  # noqa: BLE001
        f.append({"severity": "low", "item": f"อ่าน config FortiGate ไม่สำเร็จ: {str(e)[:150]}", "fix": "ตรวจสิทธิ์ API token"})
    return f, info


def coverage() -> dict:
    with open(os.path.join(settings.config_dir, "rules.yaml"), encoding="utf-8") as fh:
        rules = (yaml.safe_load(fh) or {}).get("rules", [])
    covered = {t for r in rules if r.get("enabled", True) for t in r.get("mitre", [])}
    base_cov = {t.split(".")[0] for t in covered}
    rows = []
    for t, name in KEY_TECHNIQUES.items():
        ok = t in covered or (("." not in t) and t in base_cov)
        rows.append({"technique": t, "name": name, "covered": ok})
    pct = round(100 * sum(r["covered"] for r in rows) / len(rows))
    return {"percent": pct, "techniques": rows}


def effectiveness(days: int = 7) -> dict:
    r = db.one("SELECT count(*) AS total, count(*) FILTER (WHERE action = ANY(%s)) AS blocked, "
               "count(*) FILTER (WHERE sev_num >= 4 AND NOT (COALESCE(action,'') = ANY(%s))) AS high_passed "
               "FROM events WHERE category='ips' AND ts >= now() - make_interval(days => %s)",
               (list(BLOCKED_ACTIONS), list(BLOCKED_ACTIONS), days)) or {}
    a = db.one("SELECT count(*) AS alerts, count(*) FILTER (WHERE sev_num >= 5) AS critical, "
               "count(*) FILTER (WHERE feedback='false_positive') AS fp, "
               "count(*) FILTER (WHERE feedback IS NOT NULL) AS reviewed "
               "FROM alerts WHERE created_at >= now() - make_interval(days => %s)", (days,)) or {}
    total = r.get("total") or 0
    return {"days": days, "ips_events": total, "ips_blocked": r.get("blocked") or 0,
            "ips_block_rate": round(100 * (r.get("blocked") or 0) / total, 1) if total else None,
            "ips_high_not_blocked": r.get("high_passed") or 0, "alerts": a.get("alerts") or 0,
            "critical_alerts": a.get("critical") or 0,
            "false_positive_rate": round(100 * (a.get("fp") or 0) / a["reviewed"], 1) if a.get("reviewed") else None}


def assess() -> dict:
    findings, info = config_findings()
    cov = coverage()
    eff = effectiveness()
    score = 100 - sum(WEIGHT.get(x["severity"], 0) for x in findings)
    score -= min(20, eff["ips_high_not_blocked"] * 2)
    score -= min(15, eff["critical_alerts"] * 3)
    score -= round((100 - cov["percent"]) * 0.2)
    score = max(0, min(100, score))
    grade = "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 55 else "D" if score >= 40 else "F"
    return {"score": score, "grade": grade, "device": info, "findings": findings, "coverage": cov, "effectiveness": eff}
