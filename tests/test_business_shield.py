"""Unit tests for Telegram Business / Chat Automation Multi-User Auto-Shield."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from bot.config import Settings
from bot.database import Database
from bot.handlers.business_handlers import (
    business_connection_handler,
    business_message_shield,
)
from bot.handlers.common import Services
from bot.scanners import FileScanner, ScamDetector, UrlScanner


class FakeBot:
    def __init__(self, live_connection=None) -> None:
        self.username = "MekongProtectionBot"
        self.sent_messages: list[dict] = []
        self.deleted_business_calls: list[tuple[str, list[int]]] = []
        self.live_connection = live_connection

    async def send_message(self, **kwargs):
        self.sent_messages.append(kwargs)
        return SimpleNamespace(message_id=999)

    async def delete_business_messages(self, business_connection_id: str, message_ids: list[int]):
        self.deleted_business_calls.append((business_connection_id, list(message_ids)))
        return True

    async def get_business_connection(self, business_connection_id: str):
        return self.live_connection


async def _make_context(fake_bot: FakeBot, lang: str = "km"):
    db = Database(":memory:", default_lang=lang)
    await db.init()
    svc = Services(
        settings=Settings(bot_token="123:TEST", default_lang=lang),
        db=db,
        url_scanner=UrlScanner(db=db, enable_network=False),
        file_scanner=FileScanner(enable_network=False),
        scam_detector=ScamDetector(),
    )
    context = SimpleNamespace(bot=fake_bot, bot_data={"services": svc})
    return context, db


def _make_biz_conn(
    conn_id: str = "bc_001",
    owner_id: int = 10001,
    owner_chat_id: int = 10001,
    is_enabled: bool = True,
    can_delete_all: bool = True,
    can_reply: bool = True,
):
    return SimpleNamespace(
        id=conn_id,
        user=SimpleNamespace(id=owner_id, username="owner_user", full_name="Owner"),
        user_chat_id=owner_chat_id,
        is_enabled=is_enabled,
        rights=SimpleNamespace(
            can_delete_all_messages=can_delete_all,
            can_reply=can_reply,
        ),
    )


def _make_biz_msg_update(
    *,
    conn_id: str = "bc_001",
    message_id: int = 55,
    sender_id: int = 888001,
    sender_username: str = "scammer_x",
    sender_name: str = "Hacker",
    text: str = "",
    file_name: str = "",
    mime_type: str = "",
):
    doc = (
        SimpleNamespace(file_name=file_name, mime_type=mime_type)
        if (file_name or mime_type)
        else None
    )
    msg = SimpleNamespace(
        business_connection_id=conn_id,
        message_id=message_id,
        chat=SimpleNamespace(id=sender_id),
        from_user=SimpleNamespace(
            id=sender_id,
            username=sender_username,
            full_name=sender_name,
            is_bot=False,
        ),
        text=text,
        caption="",
        entities=[],
        caption_entities=[],
        document=doc,
    )
    return SimpleNamespace(business_message=msg, edited_business_message=None)


@pytest.mark.asyncio
async def test_khmer_lure_zip_forwarded_from_deleted_auto_deleted():
    bot = FakeBot()
    context, db = await _make_context(bot, lang="km")
    try:
        await business_connection_handler(
            SimpleNamespace(business_connection=_make_biz_conn()), context
        )
        bot.sent_messages.clear()

        upd = _make_biz_msg_update(
            message_id=88,
            file_name="សេចក្តីជូនដំណឹងទា_ឆ្នាំ_២០២៧_08.zip",
            mime_type="application/zip",
        )
        upd.business_message.forward_origin = SimpleNamespace(
            sender_user_name="Deleted Account"
        )
        await business_message_shield(upd, context)

        assert bot.deleted_business_calls == [("bc_001", [88])]
        assert len(bot.sent_messages) == 1
        assert "បានលុបសារ/ឯកសារ Hack ដោយស្វ័យប្រវត្តិ" in bot.sent_messages[0]["text"]
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_connect_and_auto_delete_hacking_apk():
    bot = FakeBot()
    context, db = await _make_context(bot, lang="km")
    try:
        # 1. User connects bot in Chat Automation
        conn_update = SimpleNamespace(business_connection=_make_biz_conn())
        await business_connection_handler(conn_update, context)
        assert len(bot.sent_messages) == 1
        assert "Chat Automation Auto-Shield" in bot.sent_messages[0]["text"]

        # 2. Attacker sends disguised APK file to that user's private chat
        atk_update = _make_biz_msg_update(
            message_id=77,
            file_name="Wedding_Invitation.pdf.apk",
            mime_type="application/vnd.android.package-archive",
        )
        await business_message_shield(atk_update, context)

        # Message was auto-deleted via delete_business_messages!
        assert bot.deleted_business_calls == [("bc_001", [77])]

        # Owner received instant Khmer alert!
        assert len(bot.sent_messages) == 2
        alert = bot.sent_messages[1]
        assert alert["chat_id"] == 10001
        assert "បានលុបសារ/ឯកសារ Hack ដោយស្វ័យប្រវត្តិ" in alert["text"]
        assert "Wedding_Invitation.pdf.apk" in alert["text"]

        # Blocked counter incremented
        rec = await db.get_business_connection("bc_001")
        assert rec is not None and rec.threats_blocked == 1
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_owner_outgoing_message_is_never_deleted():
    bot = FakeBot()
    context, db = await _make_context(bot)
    try:
        await business_connection_handler(
            SimpleNamespace(business_connection=_make_biz_conn(owner_id=10001)), context
        )
        bot.sent_messages.clear()

        # Owner themselves sends a message/file
        own_update = _make_biz_msg_update(
            sender_id=10001,
            file_name="my_app.apk",
            text="Here is my own APK",
        )
        await business_message_shield(own_update, context)
        assert bot.deleted_business_calls == []
        assert bot.sent_messages == []
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_missing_delete_permission_warns_owner_without_deleting():
    bot = FakeBot()
    context, db = await _make_context(bot, lang="km")
    try:
        await business_connection_handler(
            SimpleNamespace(business_connection=_make_biz_conn(can_delete_all=False)),
            context,
        )
        bot.sent_messages.clear()

        atk_update = _make_biz_msg_update(
            text="Verify your account here: https://telegram-verify-login.xyz/auth"
        )
        await business_message_shield(atk_update, context)
        assert bot.deleted_business_calls == []
        assert len(bot.sent_messages) == 1
        assert "ខ្វះសិទ្ធិ Delete Messages" in bot.sent_messages[0]["text"]
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_restores_connection_after_render_restart():
    live = _make_biz_conn(conn_id="bc_restart", owner_id=20002, owner_chat_id=20002)
    bot = FakeBot(live_connection=live)
    context, db = await _make_context(bot, lang="en")
    try:
        # DB does NOT have bc_restart yet (simulates Render ephemeral disk reset)
        atk_update = _make_biz_msg_update(
            conn_id="bc_restart",
            message_id=303,
            text="Please send me your 5-digit Telegram login code immediately!",
        )
        await business_message_shield(atk_update, context)

        # Restored connection via get_business_connection and auto-deleted!
        assert bot.deleted_business_calls == [("bc_restart", [303])]
        assert len(bot.sent_messages) == 1
        assert bot.sent_messages[0]["chat_id"] == 20002
        assert "Auto-Deleted" in bot.sent_messages[0]["text"]
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_khmer_zwsp_and_strict_block_archives():
    bot = FakeBot()
    context, db = await _make_context(bot, lang="km")
    try:
        await business_connection_handler(
            SimpleNamespace(business_connection=_make_biz_conn()), context
        )
        bot.sent_messages.clear()

        # 1. Khmer filename with Zero-Width Space (\u200b) -> still detected & auto-deleted!
        upd_zwsp = _make_biz_msg_update(
            message_id=401,
            file_name="សេចក្តី\u200bជូន\u200bដំណឹង_២០២៧.zip",
            mime_type="application/zip",
        )
        await business_message_shield(upd_zwsp, context)
        assert bot.deleted_business_calls == [("bc_001", [401])]

        # 2. Strict block_archives blocks even a neutral filename ZIP!
        await db.update_business_setting("bc_001", "block_archives", True)
        upd_neutral = _make_biz_msg_update(
            message_id=402,
            file_name="random_file_123.zip",
            mime_type="application/zip",
        )
        await business_message_shield(upd_neutral, context)
        assert bot.deleted_business_calls == [("bc_001", [401]), ("bc_001", [402])]
        assert len(context.bot_data["recent_biz_events"][10001]) == 2
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_ios_stale_permission_refreshes_and_suspicious_has_delete_button():
    live_granted = _make_biz_conn(conn_id="bc_ios", owner_id=30003, owner_chat_id=30003, can_delete_all=True)
    bot = FakeBot(live_connection=live_granted)
    context, db = await _make_context(bot, lang="km")
    try:
        # Initially connected on iPhone WITHOUT Delete Received Messages
        await business_connection_handler(
            SimpleNamespace(
                business_connection=_make_biz_conn(
                    conn_id="bc_ios", owner_id=30003, owner_chat_id=30003, can_delete_all=False
                )
            ),
            context,
        )
        bot.sent_messages.clear()

        # Later user enabled Delete Received Messages on iPhone -> live refresh kicks in and auto-deletes!
        atk = _make_biz_msg_update(
            conn_id="bc_ios",
            message_id=501,
            file_name="fake_app.apk",
        )
        await business_message_shield(atk, context)
        assert bot.deleted_business_calls == [("bc_ios", [501])]

        # Suspicious neutral archive (block_archives=False) warns with 1-tap Delete button
        bot.sent_messages.clear()
        sus = _make_biz_msg_update(
            conn_id="bc_ios",
            message_id=502,
            file_name="notes_2026.zip",
            mime_type="application/zip",
        )
        await business_message_shield(sus, context)
        assert len(bot.sent_messages) == 1
        kb = bot.sent_messages[0]["reply_markup"]
        callbacks = [btn.callback_data for row in kb.inline_keyboard for btn in row]
        assert "biz:del:502:bc_ios" in callbacks
    finally:
        await db.close()
