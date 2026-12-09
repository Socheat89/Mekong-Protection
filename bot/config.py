"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv


def _parse_int_set(raw: str) -> set[int]:
    result: set[int] = set()
    for part in raw.split(","):
        cleaned = part.strip()
        if cleaned.lstrip("-").isdigit():
            result.add(int(cleaned))
    return result


@dataclass(slots=True)
class Settings:
    bot_token: str
    admin_ids: set[int] = field(default_factory=set)
    default_lang: str = "km"
    db_path: Path = Path("data/mekong_protection.db")
    virustotal_api_key: str = ""
    google_safe_browsing_key: str = ""
    group_warning_delete_seconds: int = 60
    webhook_url: str = ""
    webhook_secret: str = ""
    port: int = 8080

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> "Settings":
        load_dotenv(dotenv_path=env_file)
        default_lang = os.getenv("DEFAULT_LANG", "km").strip().lower()
        if default_lang not in ("km", "en"):
            default_lang = "km"

        delete_secs_raw = os.getenv("GROUP_WARNING_DELETE_SECONDS", "60").strip()
        try:
            delete_secs = max(0, int(delete_secs_raw))
        except ValueError:
            delete_secs = 60

        port_raw = os.getenv("PORT", "8080").strip()
        try:
            port = int(port_raw)
        except ValueError:
            port = 8080

        webhook_url = (
            os.getenv("WEBHOOK_URL", "").strip()
            or os.getenv("RENDER_EXTERNAL_URL", "").strip()
        )

        return cls(
            bot_token=os.getenv("BOT_TOKEN", "").strip(),
            admin_ids=_parse_int_set(os.getenv("ADMIN_IDS", "")),
            default_lang=default_lang,
            db_path=Path(os.getenv("DB_PATH", "data/mekong_protection.db").strip()),
            virustotal_api_key=os.getenv("VIRUSTOTAL_API_KEY", "").strip(),
            google_safe_browsing_key=os.getenv("GOOGLE_SAFE_BROWSING_KEY", "").strip(),
            group_warning_delete_seconds=delete_secs,
            webhook_url=webhook_url,
            webhook_secret=os.getenv("WEBHOOK_SECRET", "").strip(),
            port=port,
        )
