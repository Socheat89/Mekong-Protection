"""Unified cloud/Render runner: runs Telegram Bot (webhook) + Personal Account Auto-Shield in one service."""

from __future__ import annotations

import asyncio
import json
import logging
import signal
import sys
from typing import Any

import tornado.httpserver
import tornado.web
from telegram import Update
from telegram.ext import Application

from bot.config import Settings
from bot.main import build_application
from guardian.config import GuardianSettings
from guardian.main import run_guardian

logging.basicConfig(
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    level=logging.INFO,
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("telethon").setLevel(logging.WARNING)
logging.getLogger("tornado.access").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)


class HealthHandler(tornado.web.RequestHandler):
    """Healthcheck endpoint for Render and external uptime monitors."""

    def initialize(self, state: dict[str, Any]) -> None:
        self.state = state

    def get(self) -> None:
        self.set_header("Content-Type", "application/json")
        self.write(
            json.dumps(
                {
                    "status": "ok",
                    "service": "mekong-protection",
                    "bot_active": bool(self.state.get("bot_active")),
                    "guardian_active": bool(self.state.get("guardian_active")),
                }
            )
        )


class WebhookHandler(tornado.web.RequestHandler):
    """Receives Telegram Bot API webhook updates and pushes them into PTB's update_queue."""

    def initialize(self, ptb_app: Application | None, secret_token: str) -> None:
        self.ptb_app = ptb_app
        self.secret_token = secret_token

    async def post(self) -> None:
        if self.ptb_app is None:
            self.set_status(503)
            self.write({"error": "bot_not_configured"})
            return

        if self.secret_token:
            received = self.request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
            if received != self.secret_token:
                self.set_status(403)
                self.write({"error": "invalid_secret"})
                return

        try:
            data = json.loads(self.request.body.decode("utf-8"))
            update_keys = [k for k in data.keys() if k != "update_id"]
            logger.info("Webhook received update_id=%s types=%s", data.get("update_id"), update_keys)
            update = Update.de_json(data=data, bot=self.ptb_app.bot)
            if update is not None:
                await self.ptb_app.update_queue.put(update)
        except Exception as exc:
            logger.warning("Failed to process webhook update: %s", exc)
            self.set_status(400)
            self.write({"error": "bad_payload"})
            return

        self.set_status(200)
        self.write({"ok": True})


def make_tornado_app(
    ptb_app: Application | None,
    secret_token: str,
    state: dict[str, Any],
) -> tornado.web.Application:
    return tornado.web.Application(
        [
            (r"/", HealthHandler, {"state": state}),
            (r"/health", HealthHandler, {"state": state}),
            (r"/webhook", WebhookHandler, {"ptb_app": ptb_app, "secret_token": secret_token}),
        ]
    )


async def run_unified_server() -> None:
    bot_settings = Settings.from_env()
    guardian_settings = GuardianSettings.from_env()

    has_bot = bool(
        bot_settings.bot_token and bot_settings.bot_token != "your_telegram_bot_token_here"
    )
    has_guardian = bool(
        guardian_settings.api_id
        and guardian_settings.api_hash
        and guardian_settings.session_string
    )

    if not has_bot and not has_guardian:
        logger.error(
            "Neither BOT_TOKEN nor Personal Auto-Shield credentials "
            "(TELEGRAM_API_ID, TELEGRAM_API_HASH, TELEGRAM_SESSION_STRING) are set!"
        )
        sys.exit(1)

    state: dict[str, Any] = {"bot_active": False, "guardian_active": False}
    ptb_app: Application | None = None
    using_polling = False

    if has_bot:
        ptb_app = build_application(bot_settings)
        await ptb_app.initialize()
        if ptb_app.post_init is not None:
            await ptb_app.post_init(ptb_app)
        await ptb_app.start()

    # Start Tornado HTTP server BEFORE registering webhook so Render & Telegram
    # can hit /health and /webhook immediately.
    web_app = make_tornado_app(ptb_app, bot_settings.webhook_secret, state)
    http_server = tornado.httpserver.HTTPServer(web_app)
    http_server.listen(bot_settings.port, address="0.0.0.0")
    logger.info("HTTP server listening on 0.0.0.0:%s (/health, /webhook)", bot_settings.port)

    if has_bot and ptb_app is not None:
        if bot_settings.webhook_url:
            webhook_endpoint = f"{bot_settings.webhook_url.rstrip('/')}/webhook"
            await ptb_app.bot.set_webhook(
                url=webhook_endpoint,
                secret_token=bot_settings.webhook_secret or None,
                allowed_updates=Update.ALL_TYPES,
            )
            logger.info("Telegram Bot webhook registered at %s", webhook_endpoint)
        else:
            await ptb_app.updater.start_polling(allowed_updates=Update.ALL_TYPES)
            using_polling = True
            logger.info("Telegram Bot started in POLLING mode.")
        state["bot_active"] = True

    guardian_task: asyncio.Task[None] | None = None
    if has_guardian:
        async def _guardian_runner() -> None:
            state["guardian_active"] = True
            try:
                await run_guardian(guardian_settings)
            except Exception as exc:
                logger.exception("Personal Account Auto-Shield stopped with error: %s", exc)
            finally:
                state["guardian_active"] = False

        guardian_task = asyncio.create_task(_guardian_runner())
        logger.info("Personal Account Auto-Shield task launched alongside HTTP server.")
    else:
        logger.info(
            "Personal Account Auto-Shield skipped (set TELEGRAM_API_ID, TELEGRAM_API_HASH, "
            "and TELEGRAM_SESSION_STRING to enable automatic DM protection)."
        )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except NotImplementedError:
                # Windows event loops do not support add_signal_handler
                pass

    try:
        await stop_event.wait()
    except asyncio.CancelledError:
        pass
    finally:
        logger.info("Shutting down Mekong Protection unified server...")
        http_server.stop()
        if guardian_task is not None:
            guardian_task.cancel()
            try:
                await guardian_task
            except asyncio.CancelledError:
                pass
        if ptb_app is not None:
            if using_polling and ptb_app.updater:
                await ptb_app.updater.stop()
            await ptb_app.stop()
            await ptb_app.shutdown()
            if ptb_app.post_shutdown is not None:
                await ptb_app.post_shutdown(ptb_app)


def main() -> None:
    try:
        asyncio.run(run_unified_server())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
