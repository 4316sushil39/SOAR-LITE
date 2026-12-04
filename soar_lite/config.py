"""Configuration settings for SOAR Lite.

Loads settings from environment variables or a .env file.
"""

from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env file from project root if present
_env_path = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(dotenv_path=_env_path, override=True)

# Also load from Streamlit secrets if running in Streamlit Cloud
try:
    import streamlit as st
    for _k, _v in getattr(st, "secrets", {}).items():
        if isinstance(_v, str) and _k not in os.environ:
            os.environ[_k] = _v
except Exception:
    pass


class Settings:
    """Application settings for database, network containment, and threat intel."""

    # Supabase Configuration
    SUPABASE_URL: str = os.getenv("SUPABASE_URL", "").strip()
    SUPABASE_KEY: str = os.getenv("SUPABASE_KEY", "").strip()
    SUPABASE_SERVICE_ROLE_KEY: str = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()

    # Local fallback SQLite database path (used when Supabase is not configured)
    SQLITE_DB_PATH: Path = Path(os.getenv("SQLITE_DB_PATH", str(Path(__file__).resolve().parent.parent / "soar_lite.db")))

    # Network Containment Options
    ENABLE_FIREWALL_BLOCK: bool = os.getenv("ENABLE_FIREWALL_BLOCK", "true").lower() in ("1", "true", "yes")
    ENABLE_HOSTS_BLOCK: bool = os.getenv("ENABLE_HOSTS_BLOCK", "true").lower() in ("1", "true", "yes")
    SAFE_MANAGEMENT_PORTS: list[int] = [22, 80, 443, 8000, 8501]

    # Webhook Notifications (Slack, Microsoft Teams, Discord, SIEM)
    ALERT_WEBHOOK_URL: str = os.getenv("ALERT_WEBHOOK_URL", "").strip()

    # Threat Intelligence API keys
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    MALWAREBAZAAR_API_KEY: str = os.getenv("MALWAREBAZAAR_API_KEY", "").strip()
    ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    OTX_API_KEY: str = os.getenv("OTX_API_KEY", "").strip()
    NVD_API_KEY: str = os.getenv("NVD_API_KEY", "").strip()

    # Telegram Alert Configuration
    TELEGRAM_BOT_TOKEN: str = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    TELEGRAM_CHAT_ID: str = os.getenv("TELEGRAM_CHAT_ID", "").strip()

    # Email Alert Configuration
    SMTP_SERVER: str = os.getenv("SMTP_SERVER", "smtp.gmail.com").strip()
    SMTP_PORT: int = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USER: str = os.getenv("SMTP_USER", "").strip()
    SMTP_PASSWORD: str = os.getenv("SMTP_PASSWORD", "").strip()
    ALERT_EMAIL_TO: str = os.getenv("ALERT_EMAIL_TO", "").strip()

    # Cloud Agent & Per-Device Authentication Settings
    DEVICE_ID: str = os.getenv("DEVICE_ID", "").strip()
    DEVICE_API_KEY: str = os.getenv("DEVICE_API_KEY", "").strip()
    CLOUD_SYNC_INTERVAL: int = int(os.getenv("CLOUD_SYNC_INTERVAL", "15"))
    CLOUD_VIEW_ONLY: bool = os.getenv("CLOUD_VIEW_ONLY", "").strip().lower() in ("1", "true", "yes")

    # Path to YAML config
    CONFIG_YAML_PATH: Path = Path(__file__).resolve().parent.parent / "config.yaml"
    YAML_CONFIG: dict = {}

    @classmethod
    def load_yaml(cls) -> dict:
        try:
            import yaml
            if cls.CONFIG_YAML_PATH.exists():
                with open(cls.CONFIG_YAML_PATH, "r", encoding="utf-8") as f:
                    cls.YAML_CONFIG = yaml.safe_load(f) or {}
                    return cls.YAML_CONFIG
        except Exception:
            pass
        return {}

    @classmethod
    def is_supabase_configured(cls) -> bool:
        if bool(os.getenv("PYTEST_CURRENT_TEST")):
            return False
        url = (os.getenv("SUPABASE_URL") if "SUPABASE_URL" in os.environ else cls.SUPABASE_URL) or ""
        key = (os.getenv("SUPABASE_KEY") if "SUPABASE_KEY" in os.environ else cls.SUPABASE_KEY) or ""
        return bool(url.strip() and key.strip())

    @classmethod
    def reload(cls) -> None:
        """Reload settings from .env file and environment."""
        _env = Path(__file__).resolve().parent.parent / ".env"
        load_dotenv(dotenv_path=_env, override=True)
        try:
            import streamlit as st
            for _k, _v in getattr(st, "secrets", {}).items():
                if isinstance(_v, str) and _k not in os.environ:
                    os.environ[_k] = _v
        except Exception:
            pass
        cls.SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip()
        cls.SUPABASE_KEY = os.getenv("SUPABASE_KEY", "").strip()
        cls.SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
        cls.SQLITE_DB_PATH = Path(os.getenv("SQLITE_DB_PATH", str(Path(__file__).resolve().parent.parent / "soar_lite.db")))
        cls.ALERT_WEBHOOK_URL = os.getenv("ALERT_WEBHOOK_URL", "").strip()
        cls.VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
        cls.MALWAREBAZAAR_API_KEY = os.getenv("MALWAREBAZAAR_API_KEY", "").strip()
        cls.ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        cls.OTX_API_KEY = os.getenv("OTX_API_KEY", "").strip()
        cls.NVD_API_KEY = os.getenv("NVD_API_KEY", "").strip()
        cls.TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
        cls.TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
        cls.SMTP_SERVER = os.getenv("SMTP_SERVER", "smtp.gmail.com").strip()
        cls.SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
        cls.SMTP_USER = os.getenv("SMTP_USER", "").strip()
        cls.SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "").strip()
        cls.ALERT_EMAIL_TO = os.getenv("ALERT_EMAIL_TO", "").strip()
        cls.DEVICE_ID = os.getenv("DEVICE_ID", "").strip()
        cls.DEVICE_API_KEY = os.getenv("DEVICE_API_KEY", "").strip()
        cls.CLOUD_SYNC_INTERVAL = int(os.getenv("CLOUD_SYNC_INTERVAL", "15"))
        cls.CLOUD_VIEW_ONLY = os.getenv("CLOUD_VIEW_ONLY", "").strip().lower() in ("1", "true", "yes")
        cls.load_yaml()

    @classmethod
    def get_device_id(cls) -> str:
        """Resolve current device ID from env, config.yaml, or hostname."""
        if cls.DEVICE_ID:
            return cls.DEVICE_ID
        yaml_dev = cls.YAML_CONFIG.get("device", {}).get("id")
        if yaml_dev:
            return str(yaml_dev).strip()
        import socket
        return socket.gethostname()

    @classmethod
    def get_device_api_key(cls) -> str:
        """Resolve per-device API key from env, config.yaml, or deterministic machine fingerprint."""
        if cls.DEVICE_API_KEY:
            return cls.DEVICE_API_KEY
        yaml_key = cls.YAML_CONFIG.get("device", {}).get("api_key")
        if yaml_key:
            return str(yaml_key).strip()
        # Fallback to persistent deterministic device key from machine identity
        import hashlib
        import socket
        import uuid
        dev_id = cls.get_device_id()
        mac = str(uuid.getnode())
        return f"soar-dev-{hashlib.sha256((dev_id + mac).encode('utf-8')).hexdigest()[:16]}"


settings = Settings()
settings.load_yaml()
