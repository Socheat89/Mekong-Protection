"""Application entry point for Mekong Protection Telegram Bot."""

from __future__ import annotations

import logging
import sys

from telegram import BotCommand, Update
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    ChatMemberHandler,
    CommandHandler,
    MessageHandler,
    filters,
)

from bot.config import Settings
from bot.database import Database
from bot.handlers.audit_handlers import audit_callback, audit_command, emergency_command
from bot.handlers.common import Services
from bot.handlers.group_handlers import (
    bot_membership_handler,
    group_message_shield,
    group_panel_callback,
    protect_command,
    whitelist_command,
)
from bot.handlers.scam_handlers import (
    check_command,
    report_command,
    stats_command,
    verify_scam_command,
)
from bot.handlers.scanner_handlers import private_message_scanner, scan_command
from bot.handlers.start import help_command, lang_command, menu_callback, start_command
from bot.scanners import FileScanner, ScamDetector, UrlScanner

logging.basicConfig(
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    level=logging.INFO,
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)


def build_application(settings: Settings) -> Application:
    """Build and wire the python-telegram-bot Application."""
    db = Database(db_path=settings.db_path, default_lang=settings.default_lang)
    url_scanner = UrlScanner(
        db=db,
        virustotal_api_key=settings.virustotal_api_key,
        google_safe_browsing_key=settings.google_safe_browsing_key,
    )
    file_scanner = FileScanner(virustotal_api_key=settings.virustotal_api_key)
    scam_detector = ScamDetector()

    async def post_init(app: Application) -> None:
        await db.init()
        app.bot_data["services"] = Services(
            settings=settings,
            db=db,
            url_scanner=url_scanner,
            file_scanner=file_scanner,
            scam_detector=scam_detector,
        )
        await app.bot.set_my_commands(
            [
                BotCommand("start", "បើកផ្ទាំងមេ / Main menu"),
                BotCommand("scan", "ស្កេនលីង / Scan a URL"),
                BotCommand("audit", "ពិនិត្យសុវត្ថិភាពគណនី / Account security audit"),
                BotCommand("emergency", "សង្គ្រោះបន្ទាន់ / Hacked account recovery"),
                BotCommand("check", "ពិនិត្យជនបោកប្រាស់ / Check scam database"),
                BotCommand("report", "រាយការណ៍ជនបោកប្រាស់ / Report a scammer"),
                BotCommand("protect", "កំណត់ការការពារ Group / Group security panel"),
                BotCommand("whitelist", "គ្រប់គ្រង Whitelist / Manage group whitelist"),
                BotCommand("lang", "ប្ដូរភាសា / Switch Khmer or English"),
                BotCommand("help", "ជំនួយ / Commands list"),
            ]
        )
        logger.info("Mekong Protection Bot initialized (DB: %s)", settings.db_path)

    async def post_shutdown(app: Application) -> None:
        await db.close()
        logger.info("Mekong Protection Bot shut down cleanly.")

    app = (
        Application.builder()
        .token(settings.bot_token)
        .post_init(post_init)
        .post_shutdown(post_shutdown)
        .build()
    )

    # Core commands
    app.add_handler(CommandHandler("start", start_command))
    app.add_handler(CommandHandler("help", help_command))
    app.add_handler(CommandHandler("lang", lang_command))

    # Security audit & emergency
    app.add_handler(CommandHandler("audit", audit_command))
    app.add_handler(CommandHandler("emergency", emergency_command))

    # URL / Scam DB commands
    app.add_handler(CommandHandler("scan", scan_command))
    app.add_handler(CommandHandler("check", check_command))
    app.add_handler(CommandHandler("report", report_command))
    app.add_handler(CommandHandler("verify_scam", verify_scam_command))
    app.add_handler(CommandHandler("stats", stats_command))

    # Group protection commands & membership
    app.add_handler(CommandHandler("protect", protect_command))
    app.add_handler(CommandHandler("whitelist", whitelist_command))
    app.add_handler(ChatMemberHandler(bot_membership_handler, ChatMemberHandler.MY_CHAT_MEMBER))

    # Inline button callbacks
    app.add_handler(CallbackQueryHandler(menu_callback, pattern=r"^menu:"))
    app.add_handler(CallbackQueryHandler(audit_callback, pattern=r"^audit:"))
    app.add_handler(CallbackQueryHandler(group_panel_callback, pattern=r"^grp:"))

    # Automatic DM scanner (non-command text, captions, forwarded messages, documents)
    app.add_handler(
        MessageHandler(
            filters.ChatType.PRIVATE & ~filters.COMMAND & (filters.TEXT | filters.Document.ALL | filters.CAPTION),
            private_message_scanner,
        )
    )

    # Automatic Group/Supergroup shield
    app.add_handler(
        MessageHandler(
            filters.ChatType.GROUPS & ~filters.COMMAND & (filters.TEXT | filters.Document.ALL | filters.CAPTION),
            group_message_shield,
        )
    )

    return app


def main() -> None:
    settings = Settings.from_env()
    if not settings.bot_token or settings.bot_token == "your_telegram_bot_token_here":
        logger.error(
            "Missing BOT_TOKEN! Copy .env.example to .env and set BOT_TOKEN from @BotFather."
        )
        sys.exit(1)

    app = build_application(settings)
    if settings.webhook_url:
        full_webhook = f"{settings.webhook_url.rstrip('/')}/webhook"
        logger.info(
            "Starting Mekong Protection Bot in WEBHOOK mode on port %s (%s)...",
            settings.port,
            full_webhook,
        )
        app.run_webhook(
            listen="0.0.0.0",
            port=settings.port,
            url_path="webhook",
            webhook_url=full_webhook,
            secret_token=settings.webhook_secret or None,
            allowed_updates=Update.ALL_TYPES,
        )
    else:
        logger.info("Starting Mekong Protection Bot in POLLING mode...")
        app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
