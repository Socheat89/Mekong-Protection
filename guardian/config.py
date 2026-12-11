"""Configuration for the Personal Account Auto-Shield (Telethon MTProto)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv


def _parse_bool(raw: str, default: bool) -> bool:
    val = raw.strip().lower()
    if not val:
        return default
    return val in ("1", "true", "yes", "on")


def _parse_int_set(raw: str) -> set[int]:
    out: set[int] = set()
    for part in raw.split(","):
        cleaned = part.strip()
        if cleaned.lstrip("-").isdigit():
            out.add(int(cleaned))
    return out


@dataclass(slots=True)
class GuardianSettings:
    api_id: int
    api_hash: str
    session_name: str = "data/mekong_guardian"
    session_string: str = ""
    bot_token: str = ""
    owner_chat_id: int = 0
    default_lang: str = "km"
    db_path: Path = Path("data/mekong_protection.db")
    virustotal_api_key: str = ""
    google_safe_browsing_key: str = ""
    auto_delete: bool = True
    auto_block_strangers: bool = False
    scan_contacts: bool = True
    monitor_sessions: bool = True
    session_check_seconds: int = 60
    auto_terminate_unknown_sessions: bool = False
    trusted_user_ids: set[int] = field(default_factory=set)

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> "GuardianSettings":
        load_dotenv(dotenv_path=env_file)

        api_id_raw = os.getenv("TELEGRAM_API_ID", "0").strip()
        try:
            api_id = int(api_id_raw)
        except ValueError:
            api_id = 0

        owner_raw = os.getenv("OWNER_CHAT_ID", "0").strip()
        try:
            owner_chat_id = int(owner_raw)
        except ValueError:
            owner_chat_id = 0

        check_raw = os.getenv("GUARDIAN_SESSION_CHECK_SECONDS", "60").strip()
        try:
            check_secs = max(15, int(check_raw))
        except ValueError:
            check_secs = 60

        lang = os.getenv("DEFAULT_LANG", "km").strip().lower()
        if lang not in ("km", "en"):
            lang = "km"

        return cls(
            api_id=api_id,
            api_hash=os.getenv("TELEGRAM_API_HASH", "").strip(),
            session_name=os.getenv("TELEGRAM_SESSION_NAME", "data/mekong_guardian").strip(),
            session_string=os.getenv("TELEGRAM_SESSION_STRING", "").strip(),
            bot_token=os.getenv("BOT_TOKEN", "").strip(),
            owner_chat_id=owner_chat_id,
            default_lang=lang,
            db_path=Path(os.getenv("DB_PATH", "data/mekong_protection.db").strip()),
            virustotal_api_key=os.getenv("VIRUSTOTAL_API_KEY", "").strip(),
            google_safe_browsing_key=os.getenv("GOOGLE_SAFE_BROWSING_KEY", "").strip(),
            auto_delete=_parse_bool(os.getenv("GUARDIAN_AUTO_DELETE", "true"), True),
            auto_block_strangers=_parse_bool(
                os.getenv("GUARDIAN_AUTO_BLOCK_STRANGERS", "false"), False
            ),
            scan_contacts=_parse_bool(os.getenv("GUARDIAN_SCAN_CONTACTS", "true"), True),
            monitor_sessions=_parse_bool(os.getenv("GUARDIAN_MONITOR_SESSIONS", "true"), True),
            session_check_seconds=check_secs,
            auto_terminate_unknown_sessions=_parse_bool(
                os.getenv("GUARDIAN_AUTO_TERMINATE_UNKNOWN_SESSIONS", "false"), False
            ),
            trusted_user_ids=_parse_int_set(os.getenv("GUARDIAN_TRUSTED_IDS", "")),
        )
