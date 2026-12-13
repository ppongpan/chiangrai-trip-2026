"""Threat intelligence enrichment (AbuseIPDB - ใช้เมื่อกำหนด ABUSEIPDB_API_KEY)"""
import logging
from datetime import datetime, timedelta, timezone

import httpx

from . import db
from .common import is_internal, parse_ip
from .config import settings

log = logging.getLogger("aisoc.enrich")


def enrich_ip(ip) -> dict:
    if not ip or not parse_ip(ip) or is_internal(ip):
        return {}
    out = {"ip": ip}
    if not settings.abuseipdb_key:
        return out
    key = f"abuse:{ip}"
    cached = db.kv_get(key)
    if cached and datetime.fromisoformat(cached["at"]) > datetime.now(timezone.utc) - timedelta(hours=24):
        return cached["data"]
    try:
        r = httpx.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
                      headers={"Key": settings.abuseipdb_key, "Accept": "application/json"}, timeout=10)
        r.raise_for_status()
        d = r.json().get("data", {})
        out.update({"abuse_score": d.get("abuseConfidenceScore"), "country": d.get("countryCode"),
                    "isp": d.get("isp"), "usage_type": d.get("usageType"),
                    "total_reports": d.get("totalReports"), "is_tor": d.get("isTor")})
        db.kv_set(key, {"at": datetime.now(timezone.utc).isoformat(), "data": out})
    except Exception as e:  # noqa: BLE001
        log.warning("AbuseIPDB lookup failed for %s: %s", ip, e)
    return out
