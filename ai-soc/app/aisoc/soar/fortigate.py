"""FortiGate REST API client (ใช้บล็อก IP และอ่าน config สำหรับประเมิน posture)

การบล็อก: สร้าง address object "aisoc-<ip>" แล้วเพิ่มเข้า Address Group (FGT_BLOCK_GROUP)
ซึ่งต้องผูกกับ deny policy ไว้ล่วงหน้า (ดู README)
"""
import httpx

from ..config import settings


class FortiGateError(RuntimeError):
    pass


class FortiGate:
    def __init__(self) -> None:
        if not settings.fgt_enabled:
            raise FortiGateError("FortiGate API ยังไม่ได้ตั้งค่า (FGT_URL / FGT_API_TOKEN)")
        self.http = httpx.Client(base_url=settings.fgt_url, verify=settings.fgt_verify_tls, timeout=30,
                                 headers={"Authorization": f"Bearer {settings.fgt_token}"})
        self.vdom = settings.fgt_vdom

    def _req(self, method: str, path: str, json=None, ok_codes=()):
        r = self.http.request(method, path, params={"vdom": self.vdom}, json=json)
        if r.status_code in ok_codes:
            return None
        if r.status_code >= 400:
            raise FortiGateError(f"{method} {path} -> HTTP {r.status_code}: {r.text[:300]}")
        return r.json() if r.content else None

    def get(self, path: str):
        return (self._req("GET", path) or {}).get("results")

    @staticmethod
    def obj_name(ip: str) -> str:
        return f"aisoc-{ip}"

    def block_ip(self, ip: str, comment: str = "") -> dict:
        name = self.obj_name(ip)
        exists = self._req("GET", f"/api/v2/cmdb/firewall/address/{name}", ok_codes=(404,))
        if not exists:
            self._req("POST", "/api/v2/cmdb/firewall/address",
                      {"name": name, "type": "ipmask", "subnet": f"{ip} 255.255.255.255",
                       "comment": comment[:250]})
        grp = settings.fgt_block_group
        members = self.get(f"/api/v2/cmdb/firewall/addrgrp/{grp}") or [{}]
        names = {m.get("name") for m in members[0].get("member", [])}
        if name not in names:
            self._req("POST", f"/api/v2/cmdb/firewall/addrgrp/{grp}/member", {"name": name})
        return {"address": name, "group": grp}

    def unblock_ip(self, ip: str) -> dict:
        name = self.obj_name(ip)
        grp = settings.fgt_block_group
        self._req("DELETE", f"/api/v2/cmdb/firewall/addrgrp/{grp}/member/{name}", ok_codes=(404,))
        self._req("DELETE", f"/api/v2/cmdb/firewall/address/{name}", ok_codes=(404,))
        return {"address": name, "group": grp}

    def system_status(self) -> dict:
        r = self._req("GET", "/api/v2/monitor/system/status") or {}
        return {"version": r.get("version"), "build": r.get("build"), "serial": r.get("serial"),
                **(r.get("results") or {})}

    def policies(self) -> list:
        return self.get("/api/v2/cmdb/firewall/policy") or []

    def interfaces(self) -> list:
        return self.get("/api/v2/cmdb/system/interface") or []
