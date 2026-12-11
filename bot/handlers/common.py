"""Shared utilities and service accessors for handlers."""

from __future__ import annotations

import asyncio
import html
import logging
import time
from dataclasses import dataclass
from typing import Any

from telegram import (
    Bot,
    Chat,
    Message,
    MessageEntity,
    MessageOriginHiddenUser,
    MessageOriginUser,
)
from telegram.ext import ContextTypes

from bot.config import Settings
from bot.database import Database
from bot.i18n import t
from bot.scanners import FileScanner, ScamDetector, UrlScanner, extract_urls

logger = logging.getLogger(__name__)

ADMIN_CACHE_TTL = 300.0  # 5 minutes


@dataclass(slots=True)
class Services:
    settings: Settings
    db: Database
    url_scanner: UrlScanner
    file_scanner: FileScanner
    scam_detector: ScamDetector


def get_services(context: ContextTypes.DEFAULT_TYPE) -> Services:
    return context.bot_data["services"]


def esc(value: str | None) -> str:
    return html.escape(value or "", quote=True)


def risk_badge(lang: str, risk_level: str) -> str:
    mapping = {
        "SAFE": "risk_safe",
        "SUSPICIOUS": "risk_suspicious",
        "DANGEROUS": "risk_dangerous",
    }
    return t(lang, mapping.get(risk_level, "risk_suspicious"))


def is_group_chat(chat: Chat | None) -> bool:
    return chat is not None and chat.type in (Chat.GROUP, Chat.SUPERGROUP)


def is_forwarded_from_deleted(message: Message) -> bool:
    """Return True if the message appears to be forwarded from a Deleted Account."""
    origin = getattr(message, "forward_origin", None)
    if origin is None:
        return False
    if isinstance(origin, MessageOriginHiddenUser):
        name = (origin.sender_user_name or "").strip().lower()
        return name in ("deleted account", "")
    if isinstance(origin, MessageOriginUser) and origin.sender_user:
        first = (origin.sender_user.first_name or "").strip().lower()
        return first in ("deleted account", "")
    # Fallback for duck-typed test doubles
    sender_name = getattr(origin, "sender_user_name", None)
    if isinstance(sender_name, str) and sender_name.strip().lower() == "deleted account":
        return True
    sender_user = getattr(origin, "sender_user", None)
    if sender_user is not None:
        first = (getattr(sender_user, "first_name", "") or "").strip().lower()
        if first in ("deleted account", ""):
            return True
    return False


def extract_message_urls(message: Message) -> list[str]:
    """Extract URLs from both message text/caption and hidden text_link entities."""
    text = message.text or message.caption or ""
    entities = list(message.entities or ()) + list(message.caption_entities or ())
    extra: list[str] = []
    for ent in entities:
        if ent.type == MessageEntity.TEXT_LINK and ent.url:
            extra.append(ent.url)
        elif ent.type == MessageEntity.URL and text:
            extra.append(text[ent.offset : ent.offset + ent.length])
    return extract_urls(text, extra_urls=extra)


async def get_group_admins(
    bot: Bot,
    chat_id: int,
    bot_data: dict[str, Any],
    force_refresh: bool = False,
) -> tuple[set[int], list[tuple[str, str]]]:
    """Return (admin_user_ids, [(full_name, username), ...]) with 5-minute caching."""
    cache: dict[int, tuple[float, set[int], list[tuple[str, str]]]] = bot_data.setdefault(
        "admin_cache", {}
    )
    now = time.monotonic()
    cached = cache.get(chat_id)
    if not force_refresh and cached and (now - cached[0]) < ADMIN_CACHE_TTL:
        return cached[1], cached[2]

    admin_ids: set[int] = set()
    profiles: list[tuple[str, str]] = []
    try:
        admins = await bot.get_chat_administrators(chat_id)
        for member in admins:
            user = member.user
            admin_ids.add(user.id)
            if not user.is_bot:
                profiles.append((user.full_name or "", user.username or ""))
        cache[chat_id] = (now, admin_ids, profiles)
    except Exception as exc:
        logger.warning("Failed to fetch admins for chat %s: %s", chat_id, exc)
        if cached:
            return cached[1], cached[2]
    return admin_ids, profiles


async def is_chat_admin(bot: Bot, chat_id: int, user_id: int, bot_data: dict[str, Any]) -> bool:
    admin_ids, _ = await get_group_admins(bot, chat_id, bot_data)
    if user_id in admin_ids:
        return True
    # Refresh once in case admin status changed recently
    admin_ids, _ = await get_group_admins(bot, chat_id, bot_data, force_refresh=True)
    return user_id in admin_ids


def schedule_delete(bot: Bot, chat_id: int, message_id: int, delay_seconds: int) -> None:
    """Auto-delete a bot warning message after delay_seconds without blocking."""
    if delay_seconds <= 0:
        return

    async def _worker() -> None:
        await asyncio.sleep(delay_seconds)
        try:
            await bot.delete_message(chat_id=chat_id, message_id=message_id)
        except Exception:
            pass

    asyncio.create_task(_worker())
