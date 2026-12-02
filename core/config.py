# Uras AKAS | urasakas.com
"""
Faedra Pro - Configuration Loader
Author: Uras AKAS | urasakas.com
"""

import os
import warnings
from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml
from pydantic import BaseModel, Field


class AppConfig(BaseModel):
    name: str = "Faedra Pro"
    version: str = "10.0.0"
    author: str = "Uras AKAS | urasakas.com"
    safe_mode: bool = True          # backward compat — api_server.py tarafından kullanılır
    teaching_mode: bool = False     # yeni flag — CLI'dan --teaching ile açılır
    operator: str = "Uras AKAS | urasakas.com"


class PathsConfig(BaseModel):
    data_dir: str = "data"
    assets_dir: str = "data/assets"
    reports_dir: str = "data/reports"
    logs_dir: str = "data/logs"
    db_path: str = "data/db/faedra.db"


class ScanConfig(BaseModel):
    timeout: int = 300
    max_concurrent: int = 10
    rate_limit_delay: float = 0.5
    user_agent: str = "FaedraPro/3.1 (+https://urasakas.com; authorized-security-research)"
    respect_robots: bool = True
    module_timeout: int = 1800          # hard per-module time budget (seconds)
    # Extra headers sent with every target request, e.g. the identification
    # header many bug bounty programs require: {"X-Bug-Bounty": "your-handle"}
    extra_headers: Dict[str, str] = Field(default_factory=dict)
    audit_log: bool = True              # JSONL log of every outbound target request


class NotificationConfig(BaseModel):
    enabled: bool = False
    discord_webhook: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    slack_webhook: str = ""


class ApisConfig(BaseModel):
    shodan: str = ""
    censys_api_id: str = ""
    censys_api_secret: str = ""
    securitytrails: str = ""
    openai_compatible: str = ""


class StealthConfig(BaseModel):
    enabled: bool = True
    randomize_ua: bool = True
    proxy: Optional[str] = None
    max_requests_per_second: float = 5.0


class FaedraConfig(BaseModel):
    app: AppConfig = Field(default_factory=AppConfig)
    paths: PathsConfig = Field(default_factory=PathsConfig)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    modules: Dict[str, bool] = Field(default_factory=dict)
    profiles: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    notification: NotificationConfig = Field(default_factory=NotificationConfig)
    apis: ApisConfig = Field(default_factory=ApisConfig)
    stealth: StealthConfig = Field(default_factory=StealthConfig)


_ENV_OVERRIDES = {
    "FAEDRA_DISCORD_WEBHOOK": ("notification", "discord_webhook"),
    "FAEDRA_TELEGRAM_BOT_TOKEN": ("notification", "telegram_bot_token"),
    "FAEDRA_TELEGRAM_CHAT_ID": ("notification", "telegram_chat_id"),
    "FAEDRA_SLACK_WEBHOOK": ("notification", "slack_webhook"),
    "FAEDRA_SHODAN_KEY": ("apis", "shodan"),
    "FAEDRA_PROXY": ("stealth", "proxy"),
    "FAEDRA_OPERATOR": ("app", "operator"),
}


def load_config(path: str | Path = "config/default.yaml") -> FaedraConfig:
    """Load YAML config; secrets can be supplied via FAEDRA_* env vars instead of the file."""
    path = Path(path)
    data: Dict[str, Any] = {}
    if path.exists():
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
    unknown = set(data) - set(FaedraConfig.model_fields)
    if unknown:
        warnings.warn(f"Unknown top-level config keys ignored: {sorted(unknown)}", stacklevel=2)
    for env, (section, key) in _ENV_OVERRIDES.items():
        value = os.environ.get(env, "").strip()
        if value:
            data.setdefault(section, {})
            data[section] = {**(data[section] or {}), key: value}
            if section == "notification" and env != "FAEDRA_PROXY":
                data[section]["enabled"] = True
    # Trendyol HackerOne identification header. Never guess or hard-code the handle.
    h1_username = os.environ.get("FAEDRA_H1_USERNAME", "").strip()
    if h1_username:
        if not all(ch.isalnum() or ch in "-_" for ch in h1_username):
            raise ValueError("FAEDRA_H1_USERNAME may contain only letters, digits, '-' and '_'")
        data.setdefault("scan", {})
        headers = dict(data["scan"].get("extra_headers") or {})
        headers["X-Bug-Bounty"] = f"hackerone-{h1_username}"
        data["scan"]["extra_headers"] = headers
    return FaedraConfig(**data)


def get_profile_modules(config: FaedraConfig, profile: str) -> List[str]:
    prof = config.profiles.get(profile, {})
    return list(prof.get("modules", []))
