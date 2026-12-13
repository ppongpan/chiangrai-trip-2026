"""แปลง log FortiOS/FortiAnalyzer ให้เป็นรูปแบบกลาง (normalized event)"""
import hashlib
import json
import re
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from .common import sev_num
from .config import settings

KV_RE = re.compile(r'([A-Za-z_][\w\-]*)=("(?:[^"\\]|\\.)*"|\S*)')
PRI_RE = re.compile(r"^<\d+>")

LOGTYPE = {"attack": "ips", "ips": "ips", "virus": "virus", "webfilter": "webfilter",
           "app-ctrl": "app-ctrl", "dns": "dns", "traffic": "traffic", "event": "event",
           "anomaly": "anomaly", "emailfilter": "emailfilter", "waf": "waf"}
UTM_SUB = {"ips": "ips", "virus": "virus", "webfilter": "webfilter", "app-ctrl": "app-ctrl",
           "dns": "dns", "anomaly": "anomaly", "emailfilter": "emailfilter", "waf": "waf"}


def parse_fortios_syslog(line: str) -> dict:
    line = PRI_RE.sub("", line.strip())
    out = {}
    for k, v in KV_RE.findall(line):
        if len(v) >= 2 and v.startswith('"') and v.endswith('"'):
            v = v[1:-1].replace('\\"', '"')
        out[k] = v
    return out


def _ts(r: dict) -> datetime:
    for k in ("eventtime", "itime", "dtime"):
        v = r.get(k)
        if v in (None, ""):
            continue
        try:
            n = float(v)
        except (TypeError, ValueError):
            continue
        if n > 1e17:
            n /= 1e9
        elif n > 1e14:
            n /= 1e6
        elif n > 1e11:
            n /= 1e3
        if n > 1e9:
            return datetime.fromtimestamp(n, timezone.utc)
    d, t = r.get("date"), r.get("time")
    if d and t:
        try:
            return datetime.strptime(f"{d} {t}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=ZoneInfo(settings.tz))
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _clean(v):
    if v in (None, "", "N/A", "n/a", "-"):
        return None
    return str(v)


def _port(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def normalize(raw: dict, source: str, logtype_hint: str | None = None) -> dict:
    r = {str(k).lower(): v for k, v in raw.items()}
    typ = str(r.get("type") or logtype_hint or "").lower()
    sub = str(r.get("subtype") or "").lower()
    if typ == "utm":
        category = UTM_SUB.get(sub, sub or "utm")
    else:
        category = LOGTYPE.get(typ, typ or "unknown")

    if category in ("ips", "anomaly", "virus", "waf") and r.get("severity"):
        sev = sev_num(r.get("severity"))
    else:
        sev = sev_num(r.get("level") or r.get("crlevel") or r.get("severity"))

    act = str(r.get("action") or "").lower()
    st = str(r.get("status") or r.get("result") or "").lower()
    if "fail" in act or "fail" in st or st == "deny" and category == "event":
        outcome = "failure"
    elif st == "success" or act in ("tunnel-up", "ssl-login-success"):
        outcome = "success"
    else:
        outcome = None

    user = None
    for k in ("user", "unauthuser", "srcuser", "dstuser", "xauthuser"):
        user = _clean(r.get(k))
        if user:
            break

    msg = None
    for k in ("msg", "attack", "logdesc", "virus", "qname"):
        msg = _clean(r.get(k))
        if msg:
            break

    uid = None
    if source == "faz":
        uid = hashlib.md5(json.dumps(raw, sort_keys=True, default=str).encode()).hexdigest()

    return {
        "ts": _ts(r),
        "source": source,
        "category": category,
        "subtype": sub or None,
        "action": act or None,
        "outcome": outcome,
        "sev_num": sev,
        "srcip": _clean(r.get("srcip") or r.get("remip")),
        "dstip": _clean(r.get("dstip") or r.get("locip")),
        "dstport": _port(r.get("dstport")),
        "user_name": user,
        "devname": _clean(r.get("devname")),
        "msg": msg[:1000] if msg else None,
        "uid": uid,
        "raw": raw,
    }
