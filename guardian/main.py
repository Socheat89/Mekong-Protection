"""Entry point for Mekong Protection Personal Account Auto-Shield (MTProto)."""

from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path

from telethon import TelegramClient, events
from telethon.sessions import StringSession

from bot.database import Database
from bot.scanners import FileScanner, ScamDetector, UrlScanner
from guardian.config import GuardianSettings
from guardian.notifier import AlertNotifier
from guardian.session_monitor import SessionMonitor
from guardian.shield import PersonalShield

logging.basicConfig(
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    level=logging.INFO,
)
logging.getLogger("telethon").setLevel(logging.WARNING)
logging.getLogger("httpx").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)


async def run_guardian(settings: GuardianSettings) -> None:
    if not settings.api_id or not settings.api_hash:
        logger.error(
            "Missing TELEGRAM_API_ID or TELEGRAM_API_HASH! "
            "Get them at https://my.telegram.org and set them in .env."
        )
        sys.exit(1)

    db = Database(db_path=settings.db_path, default_lang=settings.default_lang)
    await db.init()

    if settings.session_string:
        session = StringSession(settings.session_string)
    else:
        session_path = Path(settings.session_name)
        session_path.parent.mkdir(parents=True, exist_ok=True)
        session = str(session_path)

    client = TelegramClient(session, settings.api_id, settings.api_hash)
    if settings.session_string:
        await client.connect()
        if not await client.is_user_authorized():
            await client.disconnect()
            await db.close()
            raise RuntimeError(
                "TELEGRAM_SESSION_STRING is invalid or revoked. "
                "Run `python -m guardian.login` locally to generate a new session string."
            )
    else:
        await client.start()

    me = await client.get_me()
    owner_chat_id = settings.owner_chat_id or int(me.id)

    notifier = AlertNotifier(
        client=client,
        bot_token=settings.bot_token,
        owner_chat_id=owner_chat_id,
    )
    url_scanner = UrlScanner(
        db=db,
        virustotal_api_key=settings.virustotal_api_key,
        google_safe_browsing_key=settings.google_safe_browsing_key,
    )
    file_scanner = FileScanner(virustotal_api_key=settings.virustotal_api_key)
    scam_detector = ScamDetector()

    shield = PersonalShield(
        settings=settings,
        db=db,
        url_scanner=url_scanner,
        file_scanner=file_scanner,
        scam_detector=scam_detector,
        notifier=notifier,
    )

    @client.on(events.NewMessage(incoming=True, func=lambda e: e.is_private))
    async def on_private_message(event: events.NewMessage.Event) -> None:
        try:
            await shield.handle_telethon_event(event)
        except Exception as exc:
            logger.exception("Error handling incoming DM event: %s", exc)

    monitor_task: asyncio.Task[None] | None = None
    if settings.monitor_sessions:
        monitor = SessionMonitor(client=client, settings=settings, notifier=notifier)
        monitor_task = asyncio.create_task(monitor.run_forever())

    startup_msg = (
        "🛡️ <b>Mekong Personal Auto-Shield កំពុងដំណើរការហើយ!</b>\n\n"
        f"• លុបឯកសារ/លីង Hack ដោយស្វ័យប្រវត្តិ៖ <b>{'ON' if settings.auto_delete else 'OFF'}</b>\n"
        f"• Block ជនប្លែកមុខបោកប្រាស់ស្វ័យប្រវត្តិ៖ <b>{'ON' if settings.auto_block_strangers else 'OFF'}</b>\n"
        f"• តាមដានការ Login ថ្មី (Active Sessions)៖ <b>{'ON' if settings.monitor_sessions else 'OFF'}</b>"
        if settings.default_lang == "km"
        else "🛡️ <b>Mekong Personal Auto-Shield is now ACTIVE!</b>\n\n"
        f"• Auto-delete hacking files & phishing links: <b>{'ON' if settings.auto_delete else 'OFF'}</b>\n"
        f"• Auto-block unknown attackers: <b>{'ON' if settings.auto_block_strangers else 'OFF'}</b>\n"
        f"• Active Session intrusion monitor: <b>{'ON' if settings.monitor_sessions else 'OFF'}</b>"
    )
    await notifier.send_alert(startup_msg)
    logger.info(
        "Mekong Personal Auto-Shield active for %s (@%s, id=%s).",
        me.first_name,
        me.username,
        me.id,
    )

    try:
        await client.run_until_disconnected()
    finally:
        if monitor_task is not None:
            monitor_task.cancel()
        await client.disconnect()
        await db.close()
        logger.info("Mekong Personal Auto-Shield stopped cleanly.")


def main() -> None:
    settings = GuardianSettings.from_env()
    try:
        asyncio.run(run_guardian(settings))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
