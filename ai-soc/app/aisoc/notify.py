"""แจ้งเตือนผ่าน LINE Messaging API / Telegram / Webhook (Teams, Slack, Discord) / Email"""
import logging
import smtplib
from email.message import EmailMessage

import httpx

from .common import sev_num
from .config import settings

log = logging.getLogger("aisoc.notify")
ICON = {5: "🚨", 4: "🔴", 3: "🟠", 2: "🟡", 1: "🔵"}


def format_alert(a: dict, action_id: int | None = None) -> str:
    ai = a.get("ai") or {}
    lines = [f"{ICON.get(a.get('sev_num') or 1, '🔵')} [{(a.get('severity') or '').upper()}] {a['title']}",
             f"Rule: {a['rule_id']} | MITRE: {', '.join(a.get('mitre') or []) or '-'} | ครั้ง: {a.get('count')}",
             f"Src: {a.get('srcip') or '-'} → Dst: {a.get('dstip') or '-'}"
             + (f" | User: {a['user_name']}" if a.get("user_name") else "")]
    en = a.get("enrichment") or {}
    if en.get("abuse_score") is not None:
        lines.append(f"Threat Intel: AbuseIPDB {en['abuse_score']}% ({en.get('country') or '?'}, {en.get('isp') or '-'})")
    if ai.get("summary_th"):
        lines.append(f"\n🤖 AI ({ai.get('provider')}): {ai.get('verdict')} {ai.get('confidence')}%")
        lines.append(ai["summary_th"])
        if ai.get("recommended_actions"):
            lines.append("แนะนำ: " + " / ".join(ai["recommended_actions"][:3]))
    elif ai.get("error"):
        lines.append("\n🤖 AI วิเคราะห์ไม่สำเร็จ (ใช้ผลจาก rule)")
    if ai.get("injection_suspected"):
        lines.append("⚠️ พบความพยายามหลอก AI (prompt injection) ใน log")
    if action_id:
        lines.append(f"\n⏳ รออนุมัติบล็อก IP {a.get('srcip')} (action #{action_id})")
    lines.append(f"\n{settings.public_url}/#alert-{a['id']}")
    return "\n".join(lines)


def send(text: str, subject: str = "AI-SOC Alert") -> None:
    if settings.line_token and settings.line_to:
        _try("LINE", lambda: httpx.post("https://api.line.me/v2/bot/message/push", timeout=15,
                                        headers={"Authorization": f"Bearer {settings.line_token}"},
                                        json={"to": settings.line_to,
                                              "messages": [{"type": "text", "text": text[:4900]}]}))
    if settings.telegram_token and settings.telegram_chat:
        _try("Telegram", lambda: httpx.post(f"https://api.telegram.org/bot{settings.telegram_token}/sendMessage",
                                            timeout=15, json={"chat_id": settings.telegram_chat, "text": text[:4000]}))
    if settings.webhook_url:
        _try("Webhook", lambda: httpx.post(settings.webhook_url, timeout=15, json={"text": text, "content": text[:1900]}))
    if settings.smtp_host and settings.smtp_to:
        _try("Email", lambda: _email(subject, text))


def _email(subject: str, text: str):
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, settings.smtp_from or settings.smtp_user, ", ".join(settings.smtp_to)
    msg.set_content(text)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20) as s:
        s.starttls()
        if settings.smtp_user:
            s.login(settings.smtp_user, settings.smtp_password)
        s.send_message(msg)


def _try(name, fn):
    try:
        r = fn()
        if hasattr(r, "raise_for_status"):
            r.raise_for_status()
    except Exception as e:  # noqa: BLE001
        log.warning("notify via %s failed: %s", name, e)


def notify_alert(a: dict, action_id: int | None = None) -> bool:
    if (a.get("sev_num") or 0) < sev_num(settings.notify_min_severity):
        return False
    send(format_alert(a, action_id), subject=f"[AI-SOC][{(a.get('severity') or '').upper()}] {a['title']}")
    return True
