"""Behavioral detection: จับการโจมตีที่ signature จับไม่ได้ (เช่น malware/AI agent ที่เปลี่ยนรูปตลอด)"""
import math
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone

from .. import db
from ..common import is_internal


def _dt(epoch: float) -> datetime:
    return datetime.fromtimestamp(epoch, timezone.utc)


def beaconing(rule: dict) -> list[dict]:
    """เครื่องภายในติดต่อปลายทางภายนอกเป็นจังหวะสม่ำเสมอผิดธรรมชาติ (C2 beacon)
    วัดจาก coefficient of variation (stdev/mean) ของช่วงห่างระหว่าง connection"""
    window = int(rule.get("window", 3600))
    min_count = int(rule.get("min_count", 12))
    cv_max = float(rule.get("cv_max", 0.15))
    min_interval = float(rule.get("min_interval", 10))
    exclude_ports = [int(p) for p in rule.get("exclude_ports", [53, 123])]
    rows = db.query(
        "SELECT srcip, dstip, dstport, count(*) AS n, array_agg(extract(epoch FROM ts) ORDER BY ts) AS t "
        "FROM events e WHERE e.category='traffic' AND e.ts >= now() - make_interval(secs => %s) "
        "AND e.srcip IS NOT NULL AND e.dstip IS NOT NULL AND COALESCE(e.dstport,0) <> ALL(%s) "
        "GROUP BY 1,2,3 HAVING count(*) >= %s ORDER BY n DESC LIMIT 2000",
        (window, exclude_ports, min_count))
    hits = []
    for r in rows:
        if not is_internal(r["srcip"]) or is_internal(r["dstip"]):
            continue
        ts = [float(x) for x in r["t"]]
        iv = [b - a for a, b in zip(ts, ts[1:]) if b - a > 0.5]
        if len(iv) < min_count - 2:
            continue
        mean = statistics.mean(iv)
        cv = statistics.pstdev(iv) / mean if mean else 1
        if mean >= min_interval and cv <= cv_max:
            hits.append({
                "group_value": f"{r['srcip']}->{r['dstip']}:{r['dstport']}", "count": r["n"],
                "first_seen": _dt(ts[0]), "last_seen": _dt(ts[-1]), "srcip": r["srcip"], "dstip": r["dstip"],
                "extra": {"mean_interval_sec": round(mean, 1), "cv": round(cv, 3), "connections": r["n"]},
                "samples": [{"srcip": r["srcip"], "dstip": r["dstip"], "dstport": r["dstport"],
                             "intervals_sec": [round(x, 1) for x in iv[-15:]]}],
            })
    return hits


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def dns_tunnel(rule: dict) -> list[dict]:
    """DNS tunneling / DGA: subdomain ไม่ซ้ำจำนวนมาก + entropy สูงไปยังโดเมนเดียว"""
    window = int(rule.get("window", 900))
    min_unique = int(rule.get("min_unique", 50))
    min_entropy = float(rule.get("min_entropy", 3.5))
    rows = db.query(
        "SELECT srcip, raw->>'qname' AS q, ts FROM events e WHERE e.category='dns' "
        "AND e.ts >= now() - make_interval(secs => %s) AND raw ? 'qname' LIMIT 100000", (window,))
    groups: dict = defaultdict(lambda: {"labels": set(), "first": None, "last": None})
    for r in rows:
        q = (r["q"] or "").rstrip(".").lower()
        parts = q.split(".")
        if len(parts) < 3:
            continue
        g = groups[(r["srcip"], ".".join(parts[-2:]))]
        g["labels"].add(parts[0])
        g["first"] = min(g["first"] or r["ts"], r["ts"])
        g["last"] = max(g["last"] or r["ts"], r["ts"])
    hits = []
    for (src, dom), g in groups.items():
        labels = g["labels"]
        if len(labels) < min_unique:
            continue
        avg_e = statistics.mean(entropy(x) for x in labels)
        avg_len = statistics.mean(len(x) for x in labels)
        if avg_e >= min_entropy or avg_len >= 30:
            hits.append({"group_value": f"{src}->{dom}", "count": len(labels), "first_seen": g["first"],
                         "last_seen": g["last"], "srcip": src,
                         "extra": {"domain": dom, "unique_subdomains": len(labels),
                                   "avg_entropy": round(avg_e, 2), "avg_label_len": round(avg_len, 1)},
                         "samples": [{"srcip": src, "domain": dom, "examples": sorted(labels)[:10]}]})
    return hits
