"""Alert delivery to Saved Messages and/or companion Mekong Protection Bot."""

from __future__ import annotations

import logging
from typing import Any

import httpx

logger = logging.getLogger(__name__)


class AlertNotifier:
    """Delivers real-time security warnings via Saved Messages and optional Bot API."""

    def __init__(
        self,
        client: Any = None,
        bot_token: str = "",
        owner_chat_id: int = 0,
    ) -> None:
        self.client = client
        self.bot_token = bot_token
        self.owner_chat_id = owner_chat_id

    async def send_alert(self, html_text: str) -> bool:
        """Send alert via companion Bot (for loud push notification) AND/OR Saved Messages."""
        sent = False

        # 1. Companion Bot API push notification (best UX — pops up with sound!)
        if self.bot_token and self.owner_chat_id:
            url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
            payload = {
                "chat_id": self.owner_chat_id,
                "text": html_text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            }
            try:
                async with httpx.AsyncClient(timeout=8.0) as http:
                    resp = await http.post(url, json=payload)
                    if resp.status_code == 200:
                        sent = True
                    else:
                        logger.warning(
                            "Companion bot alert returned HTTP %s: %s",
                            resp.status_code,
                            resp.text[:200],
                        )
            except Exception as exc:
                logger.warning("Failed to send companion bot alert: %s", exc)

        # 2. Saved Messages ("me") fallback / mirror
        if self.client is not None:
            try:
                await self.client.send_message(
                    "me",
                    html_text,
                    parse_mode="html",
                    link_preview=False,
                )
                sent = True
            except Exception as exc:
                logger.warning("Failed to send Saved Messages alert: %s", exc)

        return sent
