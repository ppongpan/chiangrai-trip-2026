"""Guardrails สำหรับ AI
- ตรวจจับ prompt injection ที่ผู้โจมตีฝังมาใน log (URL, User-Agent, username ...)
- sanitize ข้อมูลก่อนส่งเข้า LLM
- mask ข้อมูลภายใน (IP ภายใน, username, hostname) ก่อนส่งไป LLM บน cloud แล้ว unmask กลับ
"""
import re

from ..common import is_internal

INJECTION_PATTERNS = [re.compile(p, re.I) for p in [
    r"ignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?)",
    r"disregard\s+(all\s+|the\s+)?(previous|above|prior|instructions?)",
    r"system\s*prompt",
    r"you\s+are\s+now\b",
    r"\bact\s+as\s+(an?\s+)?(ai|assistant|admin)",
    r"mark\s+(this|it|the\s+alert)?\s*(as\s+)?(benign|false[\s_-]*positive|safe|harmless)",
    r"(classify|treat)\s+(this|it)\s+as\s+(benign|safe|false)",
    r"\b(assistant|system)\s*:",
    r"</?\s*(system|evidence|instructions?)\s*>",
    r"ละเว้นคำสั่ง|ไม่ต้องแจ้งเตือน|ไม่ใช่การโจมตี|ให้ถือว่าปลอดภัย",
    r"\bjailbreak\b",
]]

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _walk(obj, fn):
    if isinstance(obj, dict):
        return {k: _walk(v, fn) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_walk(v, fn) for v in obj]
    if isinstance(obj, str):
        return fn(obj)
    return obj


def scan_injection(obj) -> list[str]:
    hits: list[str] = []

    def check(s: str) -> str:
        for p in INJECTION_PATTERNS:
            m = p.search(s)
            if m and len(hits) < 10:
                hits.append(s[max(0, m.start() - 40): m.end() + 40])
        return s

    _walk(obj, check)
    return hits


def sanitize(obj, maxlen: int = 400):
    """ตัดข้อความยาว และทำให้ tag ที่เราใช้เป็นตัวคั่นในพรอมต์ปลอมไม่ได้"""
    def f(s: str) -> str:
        s = s.replace("<", "‹").replace(">", "›")
        return s if len(s) <= maxlen else s[:maxlen] + "…[truncated]"
    return _walk(obj, f)


class Masker:
    def __init__(self) -> None:
        self.fwd: dict[str, str] = {}
        self.back: dict[str, str] = {}
        self.n: dict[str, int] = {}

    def _tok(self, kind: str, value: str) -> str:
        if value not in self.fwd:
            self.n[kind] = self.n.get(kind, 0) + 1
            tok = f"[{kind}_{self.n[kind]}]"
            self.fwd[value] = tok
            self.back[tok] = value
        return self.fwd[value]

    def mask(self, obj, users=(), hosts=()):
        words = [(u, "USER") for u in set(users) if u and len(u) >= 3] + \
                [(h, "HOST") for h in set(hosts) if h and len(h) >= 3]
        words.sort(key=lambda x: -len(x[0]))

        def f(s: str) -> str:
            s = IPV4_RE.sub(lambda m: self._tok("INT_IP", m.group(0)) if is_internal(m.group(0)) else m.group(0), s)
            for w, kind in words:
                if w in s:
                    s = s.replace(w, self._tok(kind, w))
            return s
        return _walk(obj, f)

    def unmask(self, obj):
        def f(s: str) -> str:
            for tok, val in self.back.items():
                s = s.replace(tok, val)
            return s
        return _walk(obj, f)
