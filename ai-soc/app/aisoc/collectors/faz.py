"""FortiAnalyzer JSON-RPC collector

- ยืนยันตัวตนด้วย API key (Bearer) หรือ user/password (session)
- ดึง log ด้วย logsearch task: add -> poll get -> delete
- ดึง alert จาก Event Management ของ FAZ
หมายเหตุ: รายละเอียด API ต่างกันเล็กน้อยตามเวอร์ชัน FAZ ให้ตรวจกับ API reference ของเวอร์ชันที่ใช้
"""
import logging
import time
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import httpx

from .. import db
from ..common import jsonable, sev_name, sev_num
from ..config import settings
from ..normalize import normalize

log = logging.getLogger("aisoc.faz")

# ระดับความรุนแรงของ FAZ event (ตัวเลข) - ตรวจสอบกับเวอร์ชันที่ใช้
FAZ_ALERT_SEV = {0: 5, 1: 4, 2: 3, 3: 2, 4: 1}


class FAZError(RuntimeError):
    pass


class FAZClient:
    def __init__(self) -> None:
        self.url = f"{settings.faz_url}/jsonrpc"
        self.session = None
        self._id = 0
        headers = {"Content-Type": "application/json"}
        if settings.faz_api_key:
            headers["Authorization"] = f"Bearer {settings.faz_api_key}"
        self.http = httpx.Client(verify=settings.faz_verify_tls, timeout=60, headers=headers)

    def _call(self, method: str, params: list) -> dict:
        self._id += 1
        body = {"id": self._id, "jsonrpc": "1.0", "method": method, "params": params}
        if self.session:
            body["session"] = self.session
        r = self.http.post(self.url, json=body)
        r.raise_for_status()
        return r.json()

    @staticmethod
    def _result(resp: dict):
        res = resp.get("result")
        if isinstance(res, list):
            res = res[0] if res else {}
        res = res or {}
        status = res.get("status") if isinstance(res, dict) else None
        if isinstance(status, dict) and status.get("code", 0) != 0:
            raise FAZError(f"FAZ error {status.get('code')}: {status.get('message')}")
        if isinstance(res, dict) and "data" in res and "status" in res:
            return res["data"]
        return res

    def login(self) -> None:
        if settings.faz_api_key or self.session:
            return
        resp = self._call("exec", [{"url": "/sys/login/user",
                                    "data": {"user": settings.faz_user, "passwd": settings.faz_password}}])
        self._result(resp)
        self.session = resp.get("session")
        if not self.session:
            raise FAZError("login failed: no session")

    def logout(self) -> None:
        if self.session:
            try:
                self._call("exec", [{"url": "/sys/logout"}])
            except Exception:  # noqa: BLE001
                pass
            self.session = None

    def search_logs(self, logtype: str, start: str, end: str, flt: str = "", limit: int = 5000) -> list[dict]:
        base = f"/logview/adom/{settings.faz_adom}/logsearch"
        p = {"url": base, "apiver": 3, "logtype": logtype, "time-order": "asc",
             "device": [{"devid": settings.faz_device}],
             "time-range": {"start": start, "end": end}}
        if flt:
            p["filter"] = flt
        res = self._result(self._call("add", [p]))
        tid = res.get("tid") if isinstance(res, dict) else None
        if not tid:
            raise FAZError(f"logsearch: no tid ({res})")
        out: list[dict] = []
        try:
            offset, page, deadline = 0, 1000, time.time() + 120
            while len(out) < limit:
                r = self._result(self._call("get", [{"url": f"{base}/{tid}", "apiver": 3,
                                                     "offset": offset, "limit": page}]))
                pct = int(r.get("percentage", 100) or 0)
                data = r.get("data") or []
                if pct < 100 and not data:
                    if time.time() > deadline:
                        raise FAZError("logsearch timeout")
                    time.sleep(1)
                    continue
                out.extend(data)
                offset += len(data)
                total = r.get("total-count") or r.get("return-lines")
                if len(data) < page and pct >= 100:
                    break
                if total and offset >= int(total) and pct >= 100:
                    break
                if not data:
                    time.sleep(1)
                    if time.time() > deadline:
                        break
        finally:
            try:
                self._call("delete", [{"url": f"{base}/{tid}", "apiver": 3}])
            except Exception:  # noqa: BLE001
                pass
        return out[:limit]

    def get_alerts(self, start: str, end: str) -> list[dict]:
        res = self._result(self._call("get", [{
            "url": f"/eventmgmt/adom/{settings.faz_adom}/alerts", "apiver": 3,
            "time-range": {"start": start, "end": end}, "limit": 500}]))
        if isinstance(res, dict):
            return res.get("data") or []
        return res or []


def _fmt(dt: datetime) -> str:
    return dt.astimezone(ZoneInfo(settings.tz)).strftime("%Y-%m-%d %H:%M:%S")


def poll() -> int:
    """ดึง log ใหม่จาก FAZ ทุก logtype โดยใช้ checkpoint + overlap 60 วินาที (กันซ้ำด้วย uid)"""
    if not settings.faz_enabled or not settings.faz_url:
        return 0
    client = FAZClient()
    now = datetime.now(timezone.utc)
    total = 0
    try:
        client.login()
        for lt in settings.faz_logtypes:
            key = f"faz:last:{lt}"
            last = db.kv_get(key)
            start = (datetime.fromisoformat(last) - timedelta(seconds=60)) if last else \
                now - timedelta(minutes=settings.faz_initial_lookback)
            flt = settings.faz_traffic_filter if lt == "traffic" else ""
            try:
                logs = client.search_logs(lt, _fmt(start), _fmt(now), flt, settings.faz_max_logs)
            except Exception as e:  # noqa: BLE001
                log.error("FAZ logsearch %s failed: %s", lt, e)
                continue
            rows = [normalize(x, "faz", lt) for x in logs]
            db.insert_events(rows)
            db.kv_set(key, now.isoformat())
            total += len(rows)
            log.info("FAZ %s: %d logs", lt, len(rows))
        if settings.faz_fetch_alerts:
            total += _import_alerts(client, now)
    finally:
        client.logout()
    return total


def _import_alerts(client: FAZClient, now: datetime) -> int:
    last = db.kv_get("faz:last:alerts")
    start = datetime.fromisoformat(last) - timedelta(seconds=60) if last else now - timedelta(hours=1)
    try:
        alerts = client.get_alerts(_fmt(start), _fmt(now))
    except Exception as e:  # noqa: BLE001
        log.error("FAZ alerts failed: %s", e)
        return 0
    n = 0
    for a in alerts:
        aid = a.get("alertid") or a.get("id")
        key = f"faz:{aid}"
        if aid is None or db.one("SELECT id FROM alerts WHERE dedup_key=%s", (key,)):
            continue
        s = a.get("severity")
        sv = FAZ_ALERT_SEV.get(s, 3) if isinstance(s, int) else sev_num(s)
        db.execute(
            "INSERT INTO alerts(rule_id,title,severity,sev_num,mitre,group_field,group_value,srcip,dstip,"
            "user_name,count,first_seen,last_seen,evidence,dedup_key) VALUES "
            "(%s,%s,%s,%s,%s,'faz',%s,%s,%s,%s,%s,now(),now(),%s,%s)",
            ("faz:" + str(a.get("triggername") or a.get("eventtype") or "event"),
             str(a.get("subject") or a.get("triggername") or "FortiAnalyzer event")[:300],
             sev_name(sv), sv, db.J([]), str(aid), a.get("srcip") or a.get("epip"), a.get("dstip"),
             a.get("user") or a.get("euid"), int(a.get("logcount") or 1), db.J({"faz_alert": jsonable(a)}), key))
        n += 1
    db.kv_set("faz:last:alerts", now.isoformat())
    return n
