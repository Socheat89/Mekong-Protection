"""Real-time Active Session Monitor for detecting unauthorized Telegram account logins."""

from __future__ import annotations

import asyncio
import html
import logging
from typing import Any

from guardian.config import GuardianSettings
from guardian.notifier import AlertNotifier

logger = logging.getLogger(__name__)


def _esc(val: str | None) -> str:
    return html.escape(val or "", quote=True)


class SessionMonitor:
    """Polls GetAuthorizationsRequest to detect new unknown devices logging into your account."""

    def __init__(
        self,
        client: Any,
        settings: GuardianSettings,
        notifier: AlertNotifier,
    ) -> None:
        self.client = client
        self.settings = settings
        self.notifier = notifier
        self.known_hashes: set[int] = set()
        self._initialized = False

    async def check_once(self) -> list[Any]:
        """Inspect active sessions and alert (or terminate) newly detected unknown sessions."""
        from telethon.tl.functions.account import (
            GetAuthorizationsRequest,
            ResetAuthorizationRequest,
        )

        res = await self.client(GetAuthorizationsRequest())
        auths = list(getattr(res, "authorizations", []) or [])

        if not self._initialized:
            self.known_hashes = {int(a.hash) for a in auths}
            self._initialized = True
            logger.info("SessionMonitor initialized with %d known session(s).", len(self.known_hashes))
            return []

        new_sessions: list[Any] = []
        for auth in auths:
            auth_hash = int(auth.hash)
            if auth_hash in self.known_hashes or getattr(auth, "current", False):
                continue

            new_sessions.append(auth)
            terminated = False
            if self.settings.auto_terminate_unknown_sessions:
                try:
                    await self.client(ResetAuthorizationRequest(hash=auth_hash))
                    terminated = True
                except Exception as exc:
                    logger.warning("Could not auto-terminate session %s: %s", auth_hash, exc)

            if not terminated:
                self.known_hashes.add(auth_hash)

            alert = self._format_session_alert(auth, terminated=terminated)
            await self.notifier.send_alert(alert)

        return new_sessions

    def _format_session_alert(self, auth: Any, terminated: bool) -> str:
        device = _esc(getattr(auth, "device_model", "Unknown Device"))
        platform = _esc(getattr(auth, "platform", "Unknown"))
        app_name = _esc(getattr(auth, "app_name", "Telegram"))
        ip = _esc(getattr(auth, "ip", "Unknown IP"))
        country = _esc(getattr(auth, "country", "Unknown"))

        if self.settings.default_lang == "km":
            status = (
                "⚡ <b>បានផ្ដាច់ Session នោះចេញដោយស្វ័យប្រវត្តិហើយ!</b>"
                if terminated
                else "❗ <b>បើមិនមែនជាអ្នកទេ សូមចូល Settings → Devices ដើម្បី Terminate ភ្លាមៗ!</b>"
            )
            return (
                "🚨 <b>រកឃើញឧបករណ៍ថ្មី Login ចូលគណនី Telegram របស់អ្នក!</b>\n\n"
                f"📱 ឧបករណ៍៖ <b>{device}</b> ({platform})\n"
                f"🧩 កម្មវិធី៖ {app_name}\n"
                f"🌍 ទីតាំង / IP៖ {country} (<code>{ip}</code>)\n\n"
                f"{status}"
            )

        status = (
            "⚡ <b>This unknown session was automatically terminated!</b>"
            if terminated
            else "❗ <b>If this wasn't you, go to Settings → Devices and terminate it immediately!</b>"
        )
        return (
            "🚨 <b>New Active Session Detected on Your Telegram Account!</b>\n\n"
            f"📱 Device: <b>{device}</b> ({platform})\n"
            f"🧩 App: {app_name}\n"
            f"🌍 Location / IP: {country} (<code>{ip}</code>)\n\n"
            f"{status}"
        )

    async def run_forever(self) -> None:
        while True:
            try:
                await self.check_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("SessionMonitor error: %s", exc)
            await asyncio.sleep(self.settings.session_check_seconds)
