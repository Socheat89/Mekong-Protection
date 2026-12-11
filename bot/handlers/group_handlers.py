"""Group & Supergroup protection handlers (/protect, /whitelist, auto-shield)."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from telegram import (
    ChatMember,
    ChatPermissions,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Update,
)
from telegram.constants import ParseMode
from telegram.ext import ContextTypes

from bot.database import GroupSettings
from bot.handlers.common import (
    esc,
    extract_message_urls,
    get_group_admins,
    get_services,
    is_chat_admin,
    is_forwarded_from_deleted,
    is_group_chat,
    schedule_delete,
)
from bot.i18n import t

logger = logging.getLogger(__name__)

ACTION_CYCLE = ["delete_warn", "mute", "ban"]


def _state_icon(enabled: bool) -> str:
    return "✅" if enabled else "❌"


def _build_group_panel(group: GroupSettings) -> tuple[str, InlineKeyboardMarkup]:
    lang = group.lang
    action_label = t(lang, f"action_{group.action_mode}")
    if lang == "km":
        buttons = [
            [
                InlineKeyboardButton(
                    f"{_state_icon(group.anti_phishing)} ការពារលីង Phishing",
                    callback_data="grp:toggle:anti_phishing",
                )
            ],
            [
                InlineKeyboardButton(
                    f"{_state_icon(group.block_dangerous_files)} ប្លុកឯកសារ APK/EXE គ្រោះថ្នាក់",
                    callback_data="grp:toggle:block_dangerous_files",
                )
            ],
            [
                InlineKeyboardButton(
                    f"{_state_icon(group.anti_impersonator)} ចាប់ជនក្លែងបន្លំ Admin",
                    callback_data="grp:toggle:anti_impersonator",
                )
            ],
            [
                InlineKeyboardButton(
                    f"{_state_icon(group.anti_scam_text)} ទប់ស្កាត់សារបោកយក OTP/Scam",
                    callback_data="grp:toggle:anti_scam_text",
                )
            ],
            [
                InlineKeyboardButton(
                    f"⚡ វិធានការ៖ {action_label}",
                    callback_data="grp:mode",
                )
            ],
            [
                InlineKeyboardButton(
                    "🌐 ប្ដូរភាសា Group (EN)",
                    callback_data="grp:lang",
                )
            ],
        ]
    else:
        buttons = [
            [
                InlineKeyboardButton(
                    f"{_state_icon(group.anti_phishing)} Anti-Phishing Links",
                    callback_data="grp:toggle:anti_phishing",
                )
            ],
            [
                InlineKeyboardButton(
                    f"{_state_icon(group.block_dangerous_files)} Block Dangerous APK/EXE Files",
                    callback_data="grp:toggle:block_dangerous_files",
                )
            ],
            [
                InlineKeyboardButton(
                    f"{_state_icon(group.anti_impersonator)} Anti-Impersonator (Fake Admin)",
                    callback_data="grp:toggle:anti_impersonator",
                )
            ],
            [
                InlineKeyboardButton(
                    f"{_state_icon(group.anti_scam_text)} Anti-OTP / Scam Messages",
                    callback_data="grp:toggle:anti_scam_text",
                )
            ],
            [
                InlineKeyboardButton(
                    f"⚡ Action: {action_label}",
                    callback_data="grp:mode",
                )
            ],
            [
                InlineKeyboardButton(
                    "🌐 Switch Group Language (KM)",
                    callback_data="grp:lang",
                )
            ],
        ]

    title_text = t(
        lang,
        "group_panel_title",
        title=esc(group.title or str(group.chat_id)),
        blocked=group.threats_blocked,
    )
    return title_text, InlineKeyboardMarkup(buttons)


async def protect_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_message or not update.effective_user:
        return
    svc = get_services(context)
    if not is_group_chat(update.effective_chat):
        lang = await svc.db.get_user_lang(update.effective_user.id)
        await update.effective_message.reply_text(
            t(lang, "group_only"), parse_mode=ParseMode.HTML
        )
        return

    chat_id = update.effective_chat.id
    group = await svc.db.get_group(chat_id, update.effective_chat.title or "")

    if not await is_chat_admin(context.bot, chat_id, update.effective_user.id, context.bot_data):
        await update.effective_message.reply_text(
            t(group.lang, "admin_only"), parse_mode=ParseMode.HTML
        )
        return

    text, markup = _build_group_panel(group)
    await update.effective_message.reply_text(
        text, parse_mode=ParseMode.HTML, reply_markup=markup
    )


async def group_panel_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if not query or not update.effective_chat or not update.effective_user:
        return

    svc = get_services(context)
    chat_id = update.effective_chat.id
    group = await svc.db.get_group(chat_id, update.effective_chat.title or "")

    if not await is_chat_admin(context.bot, chat_id, update.effective_user.id, context.bot_data):
        await query.answer(t(group.lang, "admin_only"), show_alert=True)
        return

    await query.answer()
    parts = (query.data or "").split(":")
    if len(parts) < 2:
        return

    action = parts[1]
    if action == "toggle" and len(parts) == 3:
        field_name = parts[2]
        if hasattr(group, field_name):
            current_val = bool(getattr(group, field_name))
            group = await svc.db.update_group_setting(chat_id, field_name, not current_val)
    elif action == "mode":
        idx = ACTION_CYCLE.index(group.action_mode) if group.action_mode in ACTION_CYCLE else 0
        next_mode = ACTION_CYCLE[(idx + 1) % len(ACTION_CYCLE)]
        group = await svc.db.update_group_setting(chat_id, "action_mode", next_mode)
    elif action == "lang":
        next_lang = "en" if group.lang == "km" else "km"
        group = await svc.db.update_group_setting(chat_id, "lang", next_lang)

    text, markup = _build_group_panel(group)
    await query.edit_message_text(text, parse_mode=ParseMode.HTML, reply_markup=markup)


async def whitelist_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_message or not update.effective_user:
        return
    svc = get_services(context)
    if not is_group_chat(update.effective_chat):
        lang = await svc.db.get_user_lang(update.effective_user.id)
        await update.effective_message.reply_text(
            t(lang, "group_only"), parse_mode=ParseMode.HTML
        )
        return

    chat_id = update.effective_chat.id
    group = await svc.db.get_group(chat_id, update.effective_chat.title or "")

    if not await is_chat_admin(context.bot, chat_id, update.effective_user.id, context.bot_data):
        await update.effective_message.reply_text(
            t(group.lang, "admin_only"), parse_mode=ParseMode.HTML
        )
        return

    args = context.args or []
    if not args:
        await update.effective_message.reply_text(
            t(group.lang, "whitelist_usage"), parse_mode=ParseMode.HTML
        )
        return

    sub = args[0].lower()
    domains = list(group.whitelist_domains)

    if sub == "list":
        if not domains:
            await update.effective_message.reply_text(
                t(group.lang, "whitelist_empty"), parse_mode=ParseMode.HTML
            )
            return
        items = "\n".join(f"• <code>{esc(d)}</code>" for d in sorted(domains))
        await update.effective_message.reply_text(
            t(group.lang, "whitelist_list", items=items), parse_mode=ParseMode.HTML
        )
        return

    if sub in ("add", "remove") and len(args) >= 2:
        raw_domain = args[1].strip().lower()
        raw_domain = raw_domain.replace("https://", "").replace("http://", "").split("/")[0].lstrip("www.")
        if sub == "add":
            if raw_domain and raw_domain not in domains:
                domains.append(raw_domain)
                await svc.db.update_group_setting(chat_id, "whitelist_domains", domains)
            await update.effective_message.reply_text(
                t(group.lang, "whitelist_added", domain=esc(raw_domain)),
                parse_mode=ParseMode.HTML,
            )
        else:
            if raw_domain in domains:
                domains.remove(raw_domain)
                await svc.db.update_group_setting(chat_id, "whitelist_domains", domains)
            await update.effective_message.reply_text(
                t(group.lang, "whitelist_removed", domain=esc(raw_domain)),
                parse_mode=ParseMode.HTML,
            )
        return

    await update.effective_message.reply_text(
        t(group.lang, "whitelist_usage"), parse_mode=ParseMode.HTML
    )


async def bot_membership_handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Greet a group when the bot is newly added."""
    chat_member = update.my_chat_member
    if not chat_member or not is_group_chat(chat_member.chat):
        return
    old_status = chat_member.old_chat_member.status
    new_status = chat_member.new_chat_member.status
    was_out = old_status in (ChatMember.LEFT, ChatMember.BANNED)
    is_in = new_status in (ChatMember.MEMBER, ChatMember.ADMINISTRATOR)
    if was_out and is_in:
        svc = get_services(context)
        group = await svc.db.get_group(chat_member.chat.id, chat_member.chat.title or "")
        try:
            await context.bot.send_message(
                chat_id=chat_member.chat.id,
                text=t(group.lang, "group_welcome"),
                parse_mode=ParseMode.HTML,
            )
        except Exception as exc:
            logger.warning("Could not send group welcome message: %s", exc)


async def group_message_shield(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Inspect incoming group messages and remove phishing links, malicious files, scams, or impersonators."""
    message = update.effective_message
    chat = update.effective_chat
    sender = update.effective_user
    if not message or not chat or not sender or sender.is_bot:
        return
    if not is_group_chat(chat):
        return

    svc = get_services(context)
    group = await svc.db.get_group(chat.id, chat.title or "")

    # Skip verified group admins
    admin_ids, admin_profiles = await get_group_admins(context.bot, chat.id, context.bot_data)
    if sender.id in admin_ids:
        return

    threat_category = ""
    threat_reason = ""
    scan_type = ""
    scan_target = ""
    scan_score = 0

    # 1. Check Anti-Impersonator (Fake Admin / Fake Telegram Support)
    if group.anti_impersonator:
        imp = svc.scam_detector.detect_impersonator(
            sender_name=sender.full_name or "",
            sender_username=sender.username or "",
            admin_profiles=admin_profiles,
        )
        if imp.is_impersonator:
            threat_category = "Impersonator / Fake Admin"
            threat_reason = imp.reason_km if group.lang == "km" else imp.reason_en
            scan_type = "impersonator"
            scan_target = f"{sender.full_name} (@{sender.username})"
            scan_score = 95

    # 2. Check Dangerous Documents / APKs / EXEs / Lure ZIPs
    if not threat_category and group.block_dangerous_files and message.document:
        doc = message.document
        f_res = await svc.file_scanner.scan(
            file_name=doc.file_name or "unnamed",
            mime_type=doc.mime_type or "",
            is_forwarded_from_deleted=is_forwarded_from_deleted(message),
        )
        if f_res.risk_level == "DANGEROUS":
            threat_category = "Dangerous File / Malware"
            reasons = f_res.reasons(group.lang)
            threat_reason = reasons[0] if reasons else f_res.file_name
            scan_type = "group_file"
            scan_target = f_res.file_name
            scan_score = f_res.score

    # 3. Check Phishing / Malicious URLs
    urls = extract_message_urls(message)
    if not threat_category and group.anti_phishing and urls:
        for url in urls[:4]:
            u_res = await svc.url_scanner.scan(url, whitelist_domains=group.whitelist_domains)
            if u_res.risk_level == "DANGEROUS":
                threat_category = "Phishing / Malicious Link"
                reasons = u_res.reasons(group.lang)
                threat_reason = reasons[0] if reasons else u_res.domain
                scan_type = "group_url"
                scan_target = u_res.url
                scan_score = u_res.score
                break

    # 4. Check OTP Theft / Scam Text
    text = message.text or message.caption or ""
    if not threat_category and group.anti_scam_text and text:
        s_res = svc.scam_detector.analyze_message(text, has_url=bool(urls))
        if s_res.risk_level == "DANGEROUS":
            threat_category = "Scam / OTP Phishing"
            reasons = s_res.reasons(group.lang)
            threat_reason = reasons[0] if reasons else "Scam pattern"
            scan_type = "group_scam"
            scan_target = text[:120]
            scan_score = s_res.score

    if not threat_category:
        return

    # Enforce configured action
    try:
        await message.delete()
    except Exception as exc:
        logger.warning("Cannot delete threat message in chat %s (missing admin rights?): %s", chat.id, exc)
        return

    await svc.db.increment_group_blocked(chat.id)
    await svc.db.log_scan(
        chat_id=chat.id,
        user_id=sender.id,
        scan_type=scan_type,
        target=scan_target,
        risk_level="DANGEROUS",
        score=scan_score,
    )

    action_key = "action_delete_warn"
    if group.action_mode == "mute":
        try:
            until = datetime.now(timezone.utc) + timedelta(hours=1)
            await context.bot.restrict_chat_member(
                chat_id=chat.id,
                user_id=sender.id,
                permissions=ChatPermissions(can_send_messages=False),
                until_date=until,
            )
            action_key = "action_mute"
        except Exception as exc:
            logger.warning("Failed to mute user %s in chat %s: %s", sender.id, chat.id, exc)
    elif group.action_mode == "ban":
        try:
            await context.bot.ban_chat_member(chat_id=chat.id, user_id=sender.id)
            action_key = "action_ban"
        except Exception as exc:
            logger.warning("Failed to ban user %s in chat %s: %s", sender.id, chat.id, exc)

    user_display = esc(sender.full_name)
    if sender.username:
        user_display += f" (@{esc(sender.username)})"

    warn_text = t(
        group.lang,
        "group_threat_deleted",
        user=user_display,
        category=esc(threat_category),
        reason=esc(threat_reason),
        action=t(group.lang, action_key),
    )
    try:
        warn_msg = await context.bot.send_message(
            chat_id=chat.id,
            text=warn_text,
            parse_mode=ParseMode.HTML,
        )
        schedule_delete(
            context.bot,
            chat.id,
            warn_msg.message_id,
            svc.settings.group_warning_delete_seconds,
        )
    except Exception as exc:
        logger.warning("Could not post group warning in chat %s: %s", chat.id, exc)
