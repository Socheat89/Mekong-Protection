"""Interactive login helper to generate TELEGRAM_SESSION_STRING for Personal Account Shield."""

from __future__ import annotations

import asyncio
import sys

from telethon import TelegramClient
from telethon.sessions import StringSession

from guardian.config import GuardianSettings


async def _run_login() -> None:
    settings = GuardianSettings.from_env()
    api_id = settings.api_id
    api_hash = settings.api_hash

    if not api_id:
        raw_id = input("Enter TELEGRAM_API_ID (from https://my.telegram.org): ").strip()
        if not raw_id.isdigit():
            print("Invalid API ID.")
            sys.exit(1)
        api_id = int(raw_id)

    if not api_hash:
        api_hash = input("Enter TELEGRAM_API_HASH (from https://my.telegram.org): ").strip()
        if not api_hash:
            print("Invalid API Hash.")
            sys.exit(1)

    async with TelegramClient(StringSession(), api_id, api_hash) as client:
        me = await client.get_me()
        session_str = client.session.save()

        print("\n" + "=" * 64)
        print(f"Login successful as: {me.first_name} (@{me.username or 'no_username'})")
        print(f"OWNER_CHAT_ID={me.id}")
        print(f"TELEGRAM_SESSION_STRING={session_str}")
        print("=" * 64)
        print(
            "\nSECURITY WARNING: Keep TELEGRAM_SESSION_STRING strictly private!\n"
            "Paste it into your local .env or your cloud host's secret Environment Variables.\n"
            "NEVER commit it to GitHub!"
        )


def main() -> None:
    asyncio.run(_run_login())


if __name__ == "__main__":
    main()
