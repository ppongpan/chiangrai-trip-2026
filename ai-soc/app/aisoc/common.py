import ipaddress
import json
from datetime import date, datetime
from decimal import Decimal

from .config import settings

SEV_NUM = {
    "debug": 0, "information": 1, "info": 1, "notice": 1, "notification": 1,
    "low": 2, "warning": 3, "medium": 3, "high": 4, "error": 4,
    "critical": 5, "alert": 5, "emergency": 5,
}
SEV_NAME = {0: "info", 1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical"}


def sev_num(v) -> int:
    if v is None:
        return 1
    if isinstance(v, (int, float)):
        return max(0, min(5, int(v)))
    s = str(v).strip().lower()
    if s.isdigit():
        return max(0, min(5, int(s)))
    return SEV_NUM.get(s, 1)


def sev_name(n: int) -> str:
    return SEV_NAME.get(int(n or 1), "info")


def parse_ip(ip):
    try:
        return ipaddress.ip_address(str(ip).strip())
    except (ValueError, TypeError):
        return None


def in_networks(ip, networks) -> bool:
    a = parse_ip(ip)
    return bool(a) and any(a in n for n in networks if a.version == n.version)


def is_internal(ip) -> bool:
    return in_networks(ip, settings.internal_networks)


def jsonable(obj):
    """แปลง datetime/Decimal ให้เก็บลง JSONB ได้"""
    return json.loads(json.dumps(obj, default=_default, ensure_ascii=False))


def _default(o):
    if isinstance(o, (datetime, date)):
        return o.isoformat()
    if isinstance(o, Decimal):
        return float(o)
    return str(o)
