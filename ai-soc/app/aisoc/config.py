"""การตั้งค่าทั้งหมดอ่านจาก environment variables (ไฟล์ .env ของ docker compose)"""
import ipaddress
import os


def _s(name: str, default: str = "") -> str:
    v = os.getenv(name)
    return default if v is None else v.strip()


def _b(name: str, default: bool = False) -> bool:
    v = os.getenv(name)
    if v is None or v.strip() == "":
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _i(name: str, default: int) -> int:
    v = os.getenv(name)
    return int(v) if v not in (None, "") else default


def _list(name: str, default: str = "") -> list[str]:
    return [x.strip() for x in _s(name, default).split(",") if x.strip()]


def _nets(values: list[str]):
    out = []
    for v in values:
        try:
            out.append(ipaddress.ip_network(v, strict=False))
        except ValueError:
            pass
    return out


class Settings:
    def __init__(self) -> None:
        self.database_url = _s("DATABASE_URL", "postgresql://aisoc:aisoc@localhost:5432/aisoc")
        self.tz = _s("TZ", "Asia/Bangkok")
        self.config_dir = _s("AISOC_CONFIG_DIR", "/app/config")
        self.public_url = _s("PUBLIC_URL", "http://localhost:8080").rstrip("/")

        # Web / API
        self.admin_user = _s("ADMIN_USER", "admin")
        self.admin_password = _s("ADMIN_PASSWORD")
        self.ingest_token = _s("INGEST_TOKEN")

        # FortiAnalyzer
        self.faz_enabled = _b("FAZ_ENABLED")
        self.faz_url = _s("FAZ_URL").rstrip("/")
        self.faz_api_key = _s("FAZ_API_KEY")
        self.faz_user = _s("FAZ_USER")
        self.faz_password = _s("FAZ_PASSWORD")
        self.faz_adom = _s("FAZ_ADOM", "root")
        self.faz_device = _s("FAZ_DEVICE", "All_FortiGate")
        self.faz_verify_tls = _b("FAZ_VERIFY_TLS", True)
        self.faz_poll_seconds = _i("FAZ_POLL_SECONDS", 120)
        self.faz_logtypes = _list("FAZ_LOGTYPES", "event,attack,virus,traffic")
        self.faz_traffic_filter = _s("FAZ_TRAFFIC_FILTER")
        self.faz_max_logs = _i("FAZ_MAX_LOGS_PER_POLL", 5000)
        self.faz_fetch_alerts = _b("FAZ_FETCH_ALERTS", True)
        self.faz_initial_lookback = _i("FAZ_INITIAL_LOOKBACK_MINUTES", 15)

        # Syslog
        self.syslog_enabled = _b("SYSLOG_ENABLED", True)
        self.syslog_port = _i("SYSLOG_PORT", 5514)

        # Detection
        self.demo_mode = _b("DEMO_MODE")
        self.detection_interval = _i("DETECTION_INTERVAL", 60)
        self.internal_networks = _nets(_list(
            "INTERNAL_NETWORKS", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,169.254.0.0/16"))
        self.honeytoken_ips = _list("HONEYTOKEN_IPS")
        self.honeytoken_users = _list("HONEYTOKEN_USERS")
        self.retention_days = _i("RETENTION_DAYS", 30)

        # AI
        self.ai_enabled = _b("AI_ENABLED", True)
        self.ai_min_severity = _s("AI_MIN_SEVERITY", "medium")

        # Threat intel
        self.abuseipdb_key = _s("ABUSEIPDB_API_KEY")

        # FortiGate (SOAR + posture)
        self.fgt_url = _s("FGT_URL").rstrip("/")
        self.fgt_token = _s("FGT_API_TOKEN")
        self.fgt_vdom = _s("FGT_VDOM", "root")
        self.fgt_verify_tls = _b("FGT_VERIFY_TLS", True)
        self.fgt_block_group = _s("FGT_BLOCK_GROUP", "AISOC-Blocklist")

        # SOAR
        self.soar_dry_run = _b("SOAR_DRY_RUN", True)
        self.soar_auto_block = _b("SOAR_AUTO_BLOCK", False)
        self.soar_auto_min_conf = _i("SOAR_AUTO_BLOCK_MIN_CONFIDENCE", 90)
        self.soar_block_ttl_hours = _i("SOAR_BLOCK_TTL_HOURS", 24)
        self.soar_min_severity = _s("SOAR_MIN_SEVERITY", "high")
        self.soar_never_block = _nets(_list("SOAR_NEVER_BLOCK"))

        # Notification
        self.notify_min_severity = _s("NOTIFY_MIN_SEVERITY", "high")
        self.line_token = _s("LINE_CHANNEL_TOKEN")
        self.line_to = _s("LINE_TO")
        self.telegram_token = _s("TELEGRAM_BOT_TOKEN")
        self.telegram_chat = _s("TELEGRAM_CHAT_ID")
        self.webhook_url = _s("WEBHOOK_URL")
        self.smtp_host = _s("SMTP_HOST")
        self.smtp_port = _i("SMTP_PORT", 587)
        self.smtp_user = _s("SMTP_USER")
        self.smtp_password = _s("SMTP_PASSWORD")
        self.smtp_from = _s("SMTP_FROM")
        self.smtp_to = _list("SMTP_TO")

        # Report
        self.report_hour = _i("REPORT_HOUR", 7)

    @property
    def fgt_enabled(self) -> bool:
        return bool(self.fgt_url and self.fgt_token)


settings = Settings()
