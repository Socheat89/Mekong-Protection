"""Telegram Business / Chat Automation Multi-User Auto-Shield handlers."""

from __future__ import annotations

import logging
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.constants import ParseMode
from telegram.ext import ContextTypes

from bot.database import BusinessConnectionRecord
from bot.handlers.common import (
    esc,
    extract_message_urls,
    get_services,
    is_forwarded_from_deleted,
)
from bot.i18n import t
from bot.scanners.file_scanner import ARCHIVE_EXTENSIONS

logger = logging.getLogger(__name__)

MAX_ZIP_INSPECT_BYTES = 20 * 1024 * 1024  # 20 MB Telegram Bot API limit


def _record_recent_event(
    bot_data: dict, owner_user_id: int, summary: str
) -> None:
    store = bot_data.setdefault("recent_biz_events", {})
    buf = store.get(owner_user_id)
    if buf is None:
        buf = deque(maxlen=8)
        store[owner_user_id] = buf
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
    buf.appendleft(f"[{ts}] {summary}")


def _icon(val: bool) -> str:
    return "✅" if val else "❌"


def build_shield_panel(
    lang: str, record: BusinessConnectionRecord
) -> tuple[str, InlineKeyboardMarkup]:
    conn_status = t(lang, "biz_status_on" if record.is_enabled else "biz_status_off")
    delete_perm = t(lang, "biz_perm_ok" if record.can_delete_all else "biz_perm_missing")
    text = t(
        lang,
        "biz_panel_title",
        conn_status=conn_status,
        delete_perm=delete_perm,
        blocked=record.threats_blocked,
    )
    if lang == "km":
        buttons = [
            [
                InlineKeyboardButton(
                    f"{_icon(record.auto_delete)} លុបឯកសារ/លីង Hack ស្វ័យប្រវត្តិ",
                    callback_data=f"biz:toggle:auto_delete:{record.connection_id}",
                )
            ],
            [
                InlineKeyboardButton(
                    f"{_icon(record.block_archives)} ប្លុកឯកសារ ZIP/RAR/7Z ទាំងអស់",
                    callback_data=f"biz:toggle:block_archives:{record.connection_id}",
                )
            ],
            [
                InlineKeyboardButton(
                    f"{_icon(record.warn_sender)} ផ្ញើសារព្រមានក្នុង Chat នោះដែរ",
                    callback_data=f"biz:toggle:warn_sender:{record.connection_id}",
                )
            ],
            [
                InlineKeyboardButton(
                    "🔎 មើលកំណត់ត្រាចុងក្រោយ (Activity)",
                    callback_data=f"biz:logs:{record.connection_id}",
                )
            ],
            [InlineKeyboardButton(t(lang, "btn_back_menu"), callback_data="menu:home")],
        ]
    else:
        buttons = [
            [
                InlineKeyboardButton(
                    f"{_icon(record.auto_delete)} Auto-Delete Hacking Files & Phishing",
                    callback_data=f"biz:toggle:auto_delete:{record.connection_id}",
                )
            ],
            [
                InlineKeyboardButton(
                    f"{_icon(record.block_archives)} Strict: Block ALL ZIP/RAR/7Z Archives",
                    callback_data=f"biz:toggle:block_archives:{record.connection_id}",
                )
            ],
            [
                InlineKeyboardButton(
                    f"{_icon(record.warn_sender)} Also Reply Warning in Sender Chat",
                    callback_data=f"biz:toggle:warn_sender:{record.connection_id}",
                )
            ],
            [
                InlineKeyboardButton(
                    "🔎 View Recent Activity Logs",
                    callback_data=f"biz:logs:{record.connection_id}",
                )
            ],
            [InlineKeyboardButton(t(lang, "btn_back_menu"), callback_data="menu:home")],
        ]
    return text, InlineKeyboardMarkup(buttons)


async def business_connection_handler(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    """Handle users connecting/updating/disconnecting this bot in Telegram Chat Automation."""
    conn = update.business_connection
    if conn is None or conn.user is None:
        return

    svc = get_services(context)
    user = conn.user
    await svc.db.ensure_user(user.id, user.username or "")
    lang = await svc.db.get_user_lang(user.id)

    rights = conn.rights
    can_delete_all = bool(rights and rights.can_delete_all_messages)
    can_reply = bool(rights and rights.can_reply)

    record = await svc.db.upsert_business_connection(
        connection_id=conn.id,
        owner_user_id=user.id,
        owner_chat_id=conn.user_chat_id,
        is_enabled=bool(conn.is_enabled),
        can_delete_all=can_delete_all,
        can_reply=can_reply,
    )
    logger.info(
        "BusinessConnection updated: conn=%s owner=%s enabled=%s can_delete_all=%s can_reply=%s",
        record.connection_id,
        record.owner_user_id,
        record.is_enabled,
        record.can_delete_all,
        record.can_reply,
    )

    try:
        if record.is_enabled:
            delete_perm = t(lang, "biz_perm_ok" if record.can_delete_all else "biz_perm_missing")
            _, markup = build_shield_panel(lang, record)
            await context.bot.send_message(
                chat_id=conn.user_chat_id,
                text=t(lang, "biz_connected", delete_perm=delete_perm),
                parse_mode=ParseMode.HTML,
                reply_markup=markup,
            )
        else:
            await context.bot.send_message(
                chat_id=conn.user_chat_id,
                text=t(lang, "biz_disconnected"),
                parse_mode=ParseMode.HTML,
            )
    except Exception as exc:
        logger.warning("Failed to notify user %s about business connection: %s", user.id, exc)


async def shield_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Open user's Chat Automation Auto-Shield settings or setup guide."""
    if not update.effective_message or not update.effective_user:
        return
    svc = get_services(context)
    user_id = update.effective_user.id
    lang = await svc.db.get_user_lang(user_id)

    record = await svc.db.get_business_connection_by_owner(user_id)
    if record is None:
        bot_username = getattr(context.bot, "username", None) or "MekongProtectionBot"
        await update.effective_message.reply_text(
            t(lang, "chat_auto_guide", bot_username=esc(bot_username)),
            parse_mode=ParseMode.HTML,
        )
        return

    # Refresh live permissions from Telegram in case user just toggled Delete Messages
    try:
        live = await context.bot.get_business_connection(record.connection_id)
        if live and live.user:
            rights = live.rights
            record = await svc.db.upsert_business_connection(
                connection_id=live.id,
                owner_user_id=live.user.id,
                owner_chat_id=live.user_chat_id,
                is_enabled=bool(live.is_enabled),
                can_delete_all=bool(rights and rights.can_delete_all_messages),
                can_reply=bool(rights and rights.can_reply),
            )
    except Exception:
        pass

    text, markup = build_shield_panel(lang, record)
    await update.effective_message.reply_text(
        text, parse_mode=ParseMode.HTML, reply_markup=markup
    )


async def shield_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if not query or not update.effective_user:
        return
    await query.answer()

    svc = get_services(context)
    lang = await svc.db.get_user_lang(update.effective_user.id)

    # Formats:
    # - biz:toggle:<field>:<connection_id>
    # - biz:logs:<connection_id>
    # - biz:panel:<connection_id>
    # - biz:del:<message_id>:<connection_id>
    parts = (query.data or "").split(":", 3)
    if len(parts) < 3:
        return

    action = parts[1]
    if action == "del" and len(parts) == 4:
        try:
            msg_id = int(parts[2])
        except ValueError:
            return
        conn_id = parts[3]
        record = await svc.db.get_business_connection(conn_id)
        if record is None or record.owner_user_id != update.effective_user.id:
            return
        try:
            ok = bool(
                await context.bot.delete_business_messages(
                    business_connection_id=conn_id,
                    message_ids=[msg_id],
                )
            )
            if ok:
                await svc.db.increment_business_blocked(conn_id)
                done_note = (
                    "\n\n✅ <b>បានលុបសារនេះចេញពីប្រអប់សាររបស់អ្នកហើយ!</b>"
                    if lang == "km"
                    else "\n\n✅ <b>Message deleted from your private chat!</b>"
                )
                old_html = query.message.text_html if query.message else ""
                await query.edit_message_text(
                    old_html + done_note,
                    parse_mode=ParseMode.HTML,
                    disable_web_page_preview=True,
                )
            else:
                fail_msg = (
                    "❌ មិនអាចលុបសារនេះបានទេ (សូមពិនិត្យសិទ្ធិ Delete Received Messages ក្នុង Chat Automation)"
                    if lang == "km"
                    else "❌ Could not delete message (check Delete Received Messages permission in Chat Automation)"
                )
                await query.answer(fail_msg, show_alert=True)
        except Exception as exc:
            err_msg = (
                f"❌ លុបមិនបានទេ៖ {str(exc)[:120]}"
                if lang == "km"
                else f"❌ Delete failed: {str(exc)[:120]}"
            )
            await query.answer(err_msg, show_alert=True)
        return

    if action == "logs":
        conn_id = parts[2]
        record = await svc.db.get_business_connection(conn_id)
        if record is None or record.owner_user_id != update.effective_user.id:
            return
        events = list(
            context.bot_data.get("recent_biz_events", {}).get(update.effective_user.id, [])
        )
        if events:
            body = "\n".join(f"• <code>{esc(line)}</code>" for line in events)
        else:
            body = (
                "<i>មិនទាន់ទទួលបានសារ Chat Automation ថ្មីណាមួយនៅឡើយទេ។\n"
                "(ចំណាំ៖ Bot ត្រួតពិនិត្យតែសារថ្មីដែលអ្នកដទៃផ្ញើចូលមក មិនពិនិត្យសារចាស់ ឬសារដែលអ្នកផ្ញើខ្លួនឯងទេ!)</i>"
                if lang == "km"
                else "<i>No incoming Chat Automation messages received yet.\n"
                "(Note: Bot only inspects NEW incoming messages from other people, not older messages or your own outgoing messages.)</i>"
            )
        title = (
            "🔎 <b>កំណត់ត្រាសកម្មភាព Chat Automation ចុងក្រោយ៖</b>\n\n"
            if lang == "km"
            else "🔎 <b>Recent Chat Automation Activity:</b>\n\n"
        )
        back_label = "⬅️ ត្រឡប់ទៅផ្ទាំង /shield" if lang == "km" else "⬅️ Back to /shield"
        kb = InlineKeyboardMarkup(
            [[InlineKeyboardButton(back_label, callback_data=f"biz:panel:{conn_id}")]]
        )
        await query.edit_message_text(title + body, parse_mode=ParseMode.HTML, reply_markup=kb)
        return

    if action == "panel":
        conn_id = parts[2]
        record = await svc.db.get_business_connection(conn_id)
        if record is None or record.owner_user_id != update.effective_user.id:
            return
        text, markup = build_shield_panel(lang, record)
        await query.edit_message_text(text, parse_mode=ParseMode.HTML, reply_markup=markup)
        return

    if len(parts) != 4 or action != "toggle":
        return

    field_name = parts[2]
    conn_id = parts[3]
    record = await svc.db.get_business_connection(conn_id)
    if record is None or record.owner_user_id != update.effective_user.id:
        return

    if field_name in ("auto_delete", "warn_sender", "block_archives"):
        current_val = bool(getattr(record, field_name))
        updated = await svc.db.update_business_setting(conn_id, field_name, not current_val)
        if updated is not None:
            text, markup = build_shield_panel(lang, updated)
            await query.edit_message_text(
                text, parse_mode=ParseMode.HTML, reply_markup=markup
            )


async def _resolve_connection(
    context: ContextTypes.DEFAULT_TYPE, connection_id: str
) -> BusinessConnectionRecord | None:
    """Fetch business connection from DB, or restore via Telegram API if DB was reset."""
    svc = get_services(context)
    record = await svc.db.get_business_connection(connection_id)
    if record is not None:
        return record

    try:
        live = await context.bot.get_business_connection(connection_id)
        if live and live.user:
            rights = live.rights
            return await svc.db.upsert_business_connection(
                connection_id=live.id,
                owner_user_id=live.user.id,
                owner_chat_id=live.user_chat_id,
                is_enabled=bool(live.is_enabled),
                can_delete_all=bool(rights and rights.can_delete_all_messages),
                can_reply=bool(rights and rights.can_reply),
            )
    except Exception as exc:
        logger.warning("Could not restore business connection %s: %s", connection_id, exc)
    return None


async def business_message_shield(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    """Automatically inspect incoming DMs for any user connected via Chat Automation."""
    message = update.business_message or update.edited_business_message
    if message is None or not message.business_connection_id:
        return

    sender = message.from_user
    if sender is None or sender.is_bot:
        return

    conn_id = message.business_connection_id
    record = await _resolve_connection(context, conn_id)
    if record is None or not record.is_enabled:
        return

    # Never scan or delete messages sent by the account owner themselves!
    if sender.id == record.owner_user_id:
        _record_recent_event(
            context.bot_data,
            record.owner_user_id,
            f"SKIPPED own outgoing msg#{message.message_id}",
        )
        return

    svc = get_services(context)
    lang = await svc.db.get_user_lang(record.owner_user_id)

    highest_level = "SAFE"
    highest_score = 0
    category = ""
    target = ""
    reasons_km: list[str] = []
    reasons_en: list[str] = []

    def _merge(
        level: str,
        score: int,
        cat: str,
        tgt: str,
        r_km: list[str],
        r_en: list[str],
    ) -> None:
        nonlocal highest_level, highest_score, category, target
        reasons_km.extend(r_km)
        reasons_en.extend(r_en)
        if score > highest_score:
            highest_score = score
            category = cat
            target = tgt
        if level == "DANGEROUS":
            highest_level = "DANGEROUS"
        elif level == "SUSPICIOUS" and highest_level != "DANGEROUS":
            highest_level = "SUSPICIOUS"

    # 1. Check sender against Scam Database
    candidates = [str(sender.id)]
    if sender.username:
        candidates.insert(0, f"@{sender.username}")
    for cand in candidates:
        scam_rec = await svc.db.lookup_scam(cand)
        if scam_rec is not None:
            sc = 95 if scam_rec.verified else 75
            lvl = "DANGEROUS" if scam_rec.verified or scam_rec.reports_count >= 2 else "SUSPICIOUS"
            _merge(
                lvl,
                sc,
                "Known Scammer Account",
                scam_rec.value,
                [f"អ្នកផ្ញើស្ថិតក្នុងបញ្ជីជនបោកប្រាស់ ({scam_rec.reports_count} របាយការណ៍): {scam_rec.reason or 'Scam'}"],
                [f"Sender is in our scam database ({scam_rec.reports_count} reports): {scam_rec.reason or 'Scam'}"],
            )
            break

    # 2. Scan attached file / document (.apk, .exe, RLO spoof, double extension, ZIP lures/payloads)
    if message.document:
        doc = message.document
        file_bytes: bytes | None = None
        fname_lower = (doc.file_name or "").lower()
        fsize = getattr(doc, "file_size", None) or 0
        if (
            fname_lower.endswith(".zip")
            and 0 < fsize <= MAX_ZIP_INSPECT_BYTES
            and hasattr(context.bot, "get_file")
        ):
            try:
                tg_file = await context.bot.get_file(doc.file_id)
                file_bytes = bytes(await tg_file.download_as_bytearray())
            except Exception as exc:
                logger.warning("Could not download ZIP for inner inspection: %s", exc)

        f_res = await svc.file_scanner.scan(
            file_name=doc.file_name or "unnamed",
            mime_type=doc.mime_type or "",
            file_bytes=file_bytes,
            is_forwarded_from_deleted=is_forwarded_from_deleted(message),
        )
        ext = Path(doc.file_name or "").suffix.lower()
        if record.block_archives and ext in ARCHIVE_EXTENSIONS and f_res.risk_level != "DANGEROUS":
            _merge(
                "DANGEROUS",
                80,
                "Blocked Archive File (Strict Mode)",
                f_res.file_name,
                [f"បានប្លុកឯកសារបង្ហាប់ ({ext}) តាមការកំណត់ Strict Archive Blocker របស់អ្នក"],
                [f"Blocked archive file ({ext}) by your Strict Archive Blocker setting"],
            )
        elif f_res.risk_level in ("DANGEROUS", "SUSPICIOUS"):
            _merge(
                f_res.risk_level,
                f_res.score,
                "Malicious File / Hacking Payload",
                f_res.file_name,
                f_res.reasons_km,
                f_res.reasons_en,
            )

    # 3. Scan URLs & hidden text links
    urls = extract_message_urls(message)
    for url in urls[:4]:
        u_res = await svc.url_scanner.scan(url)
        if u_res.risk_level in ("DANGEROUS", "SUSPICIOUS"):
            _merge(
                u_res.risk_level,
                u_res.score,
                "Phishing / Malicious Link",
                u_res.url,
                u_res.reasons_km,
                u_res.reasons_en,
            )

    # 4. Scan message text for OTP theft / fake suspension / vote / APK lure scams
    text = message.text or message.caption or ""
    if text:
        s_res = svc.scam_detector.analyze_message(text, has_url=bool(urls))
        if s_res.risk_level in ("DANGEROUS", "SUSPICIOUS"):
            _merge(
                s_res.risk_level,
                s_res.score,
                "Account-Takeover / Scam Message",
                text[:100],
                s_res.reasons_km,
                s_res.reasons_en,
            )

    if highest_level == "SAFE":
        doc_name = message.document.file_name if message.document else ""
        preview = doc_name or (text[:30] if text else "media")
        _record_recent_event(
            context.bot_data,
            record.owner_user_id,
            f"SAFE from {sender.full_name} ({preview})",
        )
        return

    # Auto-delete dangerous messages directly from the user's private chat via Business Bot API!
    deleted = False
    delete_err = ""
    if highest_level == "DANGEROUS" and record.auto_delete:
        # Refresh live rights if DB previously cached can_delete_all=False (common on iOS
        # when a user turns on "Delete Received Messages" AFTER connecting the bot!)
        if not record.can_delete_all and hasattr(context.bot, "get_business_connection"):
            try:
                live = await context.bot.get_business_connection(conn_id)
                if live and live.user:
                    rights = live.rights
                    record = await svc.db.upsert_business_connection(
                        connection_id=live.id,
                        owner_user_id=live.user.id,
                        owner_chat_id=live.user_chat_id,
                        is_enabled=bool(live.is_enabled),
                        can_delete_all=bool(rights and rights.can_delete_all_messages),
                        can_reply=bool(rights and rights.can_reply),
                    )
            except Exception as exc:
                logger.warning("Failed to refresh live business connection %s: %s", conn_id, exc)

        if record.can_delete_all:
            try:
                deleted = bool(
                    await context.bot.delete_business_messages(
                        business_connection_id=conn_id,
                        message_ids=[message.message_id],
                    )
                )
            except Exception as exc:
                delete_err = str(exc)[:100]
                logger.warning(
                    "Failed to delete business message %s (conn=%s): %s",
                    message.message_id,
                    conn_id,
                    exc,
                )

    if deleted:
        await svc.db.increment_business_blocked(conn_id)

    _record_recent_event(
        context.bot_data,
        record.owner_user_id,
        f"{highest_level}({highest_score}) deleted={deleted} target={target[:35]}"
        + (f" err={delete_err}" if delete_err else ""),
    )

    logger.info(
        "Business shield processed msg=%s conn=%s sender=%s risk=%s score=%s deleted=%s can_delete_all=%s target=%s",
        message.message_id,
        conn_id,
        sender.id,
        highest_level,
        highest_score,
        deleted,
        record.can_delete_all,
        target[:80],
    )

    await svc.db.log_scan(
        chat_id=record.owner_chat_id,
        user_id=sender.id,
        scan_type="chat_automation",
        target=target or category,
        risk_level=highest_level,
        score=min(100, highest_score),
    )

    # Optional: notify inside the business chat if owner enabled warn_sender
    if deleted and record.warn_sender and record.can_reply:
        try:
            await context.bot.send_message(
                chat_id=message.chat.id,
                business_connection_id=conn_id,
                text=t(lang, "biz_chat_warning", category=category),
            )
        except Exception as exc:
            logger.warning("Could not send warning in business chat: %s", exc)

    # Always alert the account owner privately in their chat with the Bot!
    sender_label = esc(sender.full_name or "Unknown")
    if sender.username:
        sender_label += f" (@{esc(sender.username)})"
    sender_label += f" [<code>{sender.id}</code>]"

    reasons_list = list(dict.fromkeys(reasons_km if lang == "km" else reasons_en))[:4]
    reasons_block = "\n".join(f"  ↳ {esc(r)}" for r in reasons_list)

    if deleted:
        header = t(lang, "biz_alert_header_deleted")
        action = t(lang, "biz_action_deleted")
    elif delete_err:
        header = t(lang, "biz_alert_header_warn")
        action = (
            f"⚠️ លុបស្វ័យប្រវត្តិមិនជោគជ័យ (<code>{esc(delete_err)}</code>) — សូមពិនិត្យសិទ្ធិ Delete Received Messages ក្នុង Chat Automation ហើយលុបដោយដៃ!"
            if lang == "km"
            else f"⚠️ Auto-delete failed (<code>{esc(delete_err)}</code>) — check Delete Received Messages permission in Chat Automation and delete manually!"
        )
    elif highest_level == "DANGEROUS" and record.auto_delete and not record.can_delete_all:
        header = t(lang, "biz_alert_header_warn")
        action = t(lang, "biz_action_no_perm")
    else:
        header = t(lang, "biz_alert_header_warn")
        action = t(lang, "biz_action_warn_only")

    alert_text = t(
        lang,
        "biz_threat_alert",
        header=header,
        sender=sender_label,
        category=esc(category),
        score=min(100, highest_score),
        target=esc(target[:160]),
        reasons=reasons_block,
        action=action,
    )
    kb_rows: list[list[InlineKeyboardButton]] = []
    if not deleted and len(f"biz:del:{message.message_id}:{conn_id}".encode("utf-8")) <= 64:
        del_label = (
            "🗑️ លុបសារនេះឥឡូវ (Delete Now)" if lang == "km" else "🗑️ Delete This Message Now"
        )
        kb_rows.append(
            [
                InlineKeyboardButton(
                    del_label, callback_data=f"biz:del:{message.message_id}:{conn_id}"
                )
            ]
        )
    kb_rows.append([InlineKeyboardButton(t(lang, "btn_emergency"), callback_data="menu:emergency")])
    keyboard = InlineKeyboardMarkup(kb_rows)
    try:
        await context.bot.send_message(
            chat_id=record.owner_chat_id,
            text=alert_text,
            parse_mode=ParseMode.HTML,
            disable_web_page_preview=True,
            reply_markup=keyboard,
        )
    except Exception as exc:
        logger.warning("Failed to send business shield alert to owner %s: %s", record.owner_chat_id, exc)
