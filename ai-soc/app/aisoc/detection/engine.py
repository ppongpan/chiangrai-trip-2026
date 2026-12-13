"""Detection engine (SIEM): รัน rule จาก config/rules.yaml กับ events ใน PostgreSQL

ประเภท rule:
  match      - เจอ event ที่ตรงเงื่อนไข (เท่ากับ threshold ที่ 1)
  threshold  - จำนวน event >= threshold ภายใน window จัดกลุ่มตาม group_by
  distinct   - จำนวนค่าไม่ซ้ำของฟิลด์ distinct >= threshold (เช่น port scan)
  sequence   - เกิด first ครบ threshold แล้วตามด้วย then (เช่น brute force แล้ว login สำเร็จ)
  beaconing / dns_tunnel - behavioral detection (ดู behavior.py)
"""
import logging
import os
import re
from collections import defaultdict

import yaml

from .. import db
from ..common import jsonable, sev_name, sev_num
from ..config import settings
from . import behavior

log = logging.getLogger("aisoc.detect")

COLUMNS = {"category", "subtype", "action", "outcome", "sev_num", "srcip", "dstip", "dstport",
           "user_name", "devname", "msg", "source"}
NUMERIC = {"sev_num", "dstport"}
SAMPLE_COLS = "e.ts, e.category, e.subtype, e.action, e.outcome, e.sev_num, e.srcip, e.dstip, e.dstport, " \
              "e.user_name, e.devname, e.msg, e.raw"


def field_expr(field: str, alias: str = "e"):
    if field in COLUMNS:
        return f"{alias}.{field}", []
    if not re.fullmatch(r"[\w\-]+", field):
        raise ValueError(f"invalid field {field!r}")
    return f"({alias}.raw->>%s)", [field]


def build_where(filt: dict | None, alias: str = "e"):
    parts, params = [], []
    for field, spec in (filt or {}).items():
        expr, p = field_expr(field, alias)
        num = field in NUMERIC
        cast = (lambda v: int(v)) if num else (lambda v: str(v))
        ops = spec if isinstance(spec, dict) else ({"in": spec} if isinstance(spec, list) else {"eq": spec})
        for op, val in ops.items():
            if op in ("gte", "lte", "gt", "lt"):
                e = expr if num else f"({expr})::numeric"
                parts.append(f"{e} {dict(gte='>=', lte='<=', gt='>', lt='<')[op]} %s")
                params += p + [val]
            elif op == "eq":
                parts.append(f"{expr} = %s")
                params += p + [cast(val)]
            elif op == "ne":
                parts.append(f"{expr} IS DISTINCT FROM %s")
                params += p + [cast(val)]
            elif op == "in":
                parts.append(f"{expr} = ANY(%s)")
                params += p + [[cast(v) for v in val]]
            elif op == "not_in":
                parts.append(f"COALESCE({expr} <> ALL(%s), true)")
                params += p + [[cast(v) for v in val]]
            elif op == "like":
                parts.append(f"{expr} ILIKE %s")
                params += p + [val]
            elif op == "not_like":
                parts.append(f"COALESCE({expr} NOT ILIKE %s, true)")
                params += p + [val]
            elif op == "exists":
                parts.append(f"{expr} IS {'NOT ' if val else ''}NULL")
                params += p
            else:
                raise ValueError(f"unknown operator {op}")
    return (" AND ".join(parts) or "TRUE"), params


WINDOW = "e.ts >= now() - make_interval(secs => %s)"


def load_rules(path: str | None = None) -> list[dict]:
    path = path or os.path.join(settings.config_dir, "rules.yaml")
    with open(path, encoding="utf-8") as f:
        rules = [r for r in (yaml.safe_load(f) or {}).get("rules", []) if r.get("enabled", True)]
    if settings.honeytoken_ips:
        rules.append({"id": "honeytoken_ip", "type": "match", "severity": "critical", "group_by": "srcip",
                      "title": "มีการเข้าถึง Honeypot/Honeytoken IP จาก {group}", "mitre": ["T1046", "T1021"],
                      "window": 300, "filter": {"dstip": settings.honeytoken_ips}})
    if settings.honeytoken_users:
        rules.append({"id": "honeytoken_user", "type": "match", "severity": "critical", "group_by": "srcip",
                      "title": "มีการใช้บัญชีล่อ (honeytoken) จาก {group}", "mitre": ["T1078"],
                      "window": 300, "filter": {"user_name": settings.honeytoken_users}})
    return rules


def _hits_threshold(rule):
    where, wp = build_where(rule.get("filter"))
    g, gp = field_expr(rule.get("group_by", "srcip"))
    sql = (f"SELECT {g} AS g, count(*) AS n, min(e.ts) AS first_seen, max(e.ts) AS last_seen "
           f"FROM events e WHERE {WINDOW} AND {where} AND {g} IS NOT NULL "
           f"GROUP BY 1 HAVING count(*) >= %s ORDER BY n DESC LIMIT 200")
    thr = 1 if rule["type"] == "match" else int(rule.get("threshold", 1))
    rows = db.query(sql, gp + [rule.get("window", 300)] + wp + gp + [thr])
    return [{"group_value": r["g"], "count": r["n"], "first_seen": r["first_seen"],
             "last_seen": r["last_seen"], "extra": {}} for r in rows]


def _hits_distinct(rule):
    where, wp = build_where(rule.get("filter"))
    g, gp = field_expr(rule.get("group_by", "srcip"))
    d, dp = field_expr(rule["distinct"])
    sql = (f"SELECT {g} AS g, count(DISTINCT {d}) AS n, count(*) AS total, "
           f"(array_agg(DISTINCT {d}))[1:20] AS sample_values, min(e.ts) AS first_seen, max(e.ts) AS last_seen "
           f"FROM events e WHERE {WINDOW} AND {where} AND {g} IS NOT NULL "
           f"GROUP BY 1 HAVING count(DISTINCT {d}) >= %s ORDER BY n DESC LIMIT 200")
    rows = db.query(sql, gp + dp + dp + [rule.get("window", 300)] + wp + gp + dp + [int(rule["threshold"])])
    return [{"group_value": r["g"], "count": r["n"], "first_seen": r["first_seen"], "last_seen": r["last_seen"],
             "extra": {"distinct_field": rule["distinct"], "distinct_count": r["n"], "total_events": r["total"],
                       "sample_values": [str(x) for x in (r["sample_values"] or [])]}} for r in rows]


def _hits_sequence(rule):
    fw, fp = build_where(rule["first"].get("filter"), "a")
    tw, tp = build_where(rule["then"].get("filter"), "b")
    gb = rule.get("group_by", "srcip")
    ga, gap = field_expr(gb, "a")
    gbx, gbp = field_expr(gb, "b")
    win = rule.get("window", 900)
    sql = (f"WITH f AS (SELECT {ga} AS g, count(*) AS n, min(a.ts) AS first_seen FROM events a "
           f"WHERE a.ts >= now() - make_interval(secs => %s) AND {fw} AND {ga} IS NOT NULL "
           f"GROUP BY 1 HAVING count(*) >= %s) "
           f"SELECT f.g, f.n, f.first_seen, min(b.ts) AS last_seen FROM f JOIN events b ON {gbx} = f.g "
           f"WHERE b.ts > f.first_seen AND b.ts >= now() - make_interval(secs => %s) AND {tw} "
           f"GROUP BY f.g, f.n, f.first_seen LIMIT 200")
    rows = db.query(sql, gap + [win] + fp + gap + [int(rule["first"].get("threshold", 1))] + gbp + [win] + tp)
    return [{"group_value": r["g"], "count": r["n"], "first_seen": r["first_seen"], "last_seen": r["last_seen"],
             "extra": {"failed_before_success": r["n"]}} for r in rows]


def _samples(rule, group_value, limit=15):
    g, gp = field_expr(rule.get("group_by", "srcip"))
    filters = [rule["first"].get("filter"), rule["then"].get("filter")] if rule["type"] == "sequence" \
        else [rule.get("filter")]
    out = []
    for flt in filters:
        where, wp = build_where(flt)
        out += db.query(f"SELECT {SAMPLE_COLS} FROM events e WHERE {WINDOW} AND {where} AND {g} = %s "
                        f"ORDER BY e.ts DESC LIMIT %s",
                        [rule.get("window", 300)] + wp + gp + [str(group_value), limit])
    for s in out:  # ตัด raw ให้สั้นลง
        s["raw"] = {k: v for k, v in (s.get("raw") or {}).items()
                    if k in ("attack", "url", "hostname", "reason", "msg", "logdesc", "service", "app",
                             "qname", "virus", "ref", "agent", "policyid", "srccountry", "dstcountry")}
    return jsonable(out)


def upsert_alert(rule: dict, hit: dict, samples=None):
    """สร้าง alert ใหม่หรืออัปเดต alert เดิม (ภายใน suppress window) - คืน (id, is_new)"""
    dedup = f"{rule['id']}|{hit['group_value']}"
    suppress = int(rule.get("suppress", 3600))
    # รวม alert ที่ปิดแล้วด้วย: ถ้า analyst ปิดไปแล้ว ห้ามสร้างซ้ำจาก event ชุดเดิมในรอบถัดไป
    ex = db.one("SELECT id FROM alerts WHERE dedup_key=%s "
                "AND created_at >= now() - make_interval(secs => %s) ORDER BY id DESC LIMIT 1", (dedup, suppress))
    if ex:
        db.execute("UPDATE alerts SET count=GREATEST(count,%s), last_seen=GREATEST(last_seen,%s), updated_at=now() "
                   "WHERE id=%s", (hit["count"], hit["last_seen"], ex["id"]))
        return ex["id"], False
    if samples is None:
        samples = _samples(rule, hit["group_value"])
    gf = rule.get("group_by", "srcip")
    first = samples[0] if samples else {}
    srcip = hit.get("srcip") or (hit["group_value"] if gf == "srcip" else first.get("srcip"))
    dstip = hit.get("dstip") or (hit["group_value"] if gf == "dstip" else first.get("dstip"))
    user = hit["group_value"] if gf == "user_name" else first.get("user_name")
    fmt = defaultdict(str, group=hit["group_value"], count=hit["count"], **hit.get("extra", {}))
    sv = sev_num(rule.get("severity", "medium"))
    row = db.one(
        "INSERT INTO alerts(rule_id,title,severity,sev_num,mitre,group_field,group_value,srcip,dstip,user_name,"
        "count,first_seen,last_seen,evidence,dedup_key) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
        "RETURNING id",
        (rule["id"], rule.get("title", rule["id"]).format_map(fmt)[:300], sev_name(sv), sv,
         db.J(rule.get("mitre", [])), gf, str(hit["group_value"]), srcip, dstip, user, hit["count"],
         hit["first_seen"], hit["last_seen"],
         db.J({"description": rule.get("description", ""), "window_seconds": rule.get("window"),
               "stats": hit.get("extra", {}), "samples": samples}), dedup))
    return row["id"], True


RUNNERS = {"match": _hits_threshold, "threshold": _hits_threshold, "distinct": _hits_distinct,
           "sequence": _hits_sequence, "beaconing": behavior.beaconing, "dns_tunnel": behavior.dns_tunnel}


def run(rules: list[dict]) -> list[int]:
    new_ids = []
    for rule in rules:
        fn = RUNNERS.get(rule.get("type"))
        if not fn:
            log.warning("unknown rule type %s (%s)", rule.get("type"), rule.get("id"))
            continue
        try:
            for hit in fn(rule):
                aid, is_new = upsert_alert(rule, hit, hit.pop("samples", None))
                if is_new:
                    new_ids.append(aid)
                    log.info("ALERT #%s %s %s", aid, rule["id"], hit["group_value"])
        except Exception as e:  # noqa: BLE001
            log.exception("rule %s failed: %s", rule.get("id"), e)
    return new_ids
