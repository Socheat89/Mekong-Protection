"""Scam database lookup, community reporting, and super-admin moderation handlers."""

from __future__ import annotations

from telegram import Update
from telegram.constants import ParseMode
from telegram.ext import ContextTypes

from bot.handlers.common import esc, get_services, is_group_chat
from bot.i18n import t


async def _lang_for(update: Update, context: ContextTypes.DEFAULT_TYPE) -> str:
    svc = get_services(context)
    if is_group_chat(update.effective_chat):
        grp = await svc.db.get_group(update.effective_chat.id, update.effective_chat.title or "")
        return grp.lang
    if update.effective_user:
        return await svc.db.get_user_lang(update.effective_user.id)
    return svc.settings.default_lang


async def check_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_message:
        return
    svc = get_services(context)
    lang = await _lang_for(update, context)

    if not context.args:
        await update.effective_message.reply_text(
            t(lang, "check_usage"), parse_mode=ParseMode.HTML
        )
        return

    target = context.args[0].strip()
    record = await svc.db.lookup_scam(target)
    if record is None:
        await update.effective_message.reply_text(
            t(lang, "check_clean", target=esc(target)), parse_mode=ParseMode.HTML
        )
        return

    status = t(lang, "status_verified" if record.verified else "status_community")
    await update.effective_message.reply_text(
        t(
            lang,
            "check_found",
            value=esc(record.value),
            entity_type=esc(record.entity_type),
            status=status,
            count=record.reports_count,
            reason=esc(record.reason or "—"),
        ),
        parse_mode=ParseMode.HTML,
    )


async def report_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_message or not update.effective_user:
        return
    svc = get_services(context)
    lang = await _lang_for(update, context)

    if not context.args or len(context.args) < 2:
        await update.effective_message.reply_text(
            t(lang, "report_usage"), parse_mode=ParseMode.HTML
        )
        return

    target = context.args[0].strip()
    reason = " ".join(context.args[1:]).strip()
    is_super_admin = update.effective_user.id in svc.settings.admin_ids

    record = await svc.db.report_scam(
        raw_value=target,
        reason=reason,
        reported_by=update.effective_user.id,
        verified=is_super_admin,
    )
    await update.effective_message.reply_text(
        t(
            lang,
            "report_saved",
            value=esc(record.value),
            count=record.reports_count,
            reason=esc(record.reason),
        ),
        parse_mode=ParseMode.HTML,
    )


async def verify_scam_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_message or not update.effective_user:
        return
    svc = get_services(context)
    lang = await _lang_for(update, context)

    if update.effective_user.id not in svc.settings.admin_ids:
        await update.effective_message.reply_text(
            t(lang, "admin_only"), parse_mode=ParseMode.HTML
        )
        return

    if not context.args:
        await update.effective_message.reply_text(
            t(lang, "verify_usage"), parse_mode=ParseMode.HTML
        )
        return

    target = context.args[0].strip()
    record = await svc.db.verify_scam(target, verified=True)
    if record is None:
        await update.effective_message.reply_text(
            t(lang, "verify_not_found", value=esc(target)), parse_mode=ParseMode.HTML
        )
        return

    await update.effective_message.reply_text(
        t(lang, "verify_done", value=esc(record.value)), parse_mode=ParseMode.HTML
    )


async def stats_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_message or not update.effective_user:
        return
    svc = get_services(context)
    lang = await _lang_for(update, context)

    if svc.settings.admin_ids and update.effective_user.id not in svc.settings.admin_ids:
        await update.effective_message.reply_text(
            t(lang, "admin_only"), parse_mode=ParseMode.HTML
        )
        return

    stats = await svc.db.get_stats()
    await update.effective_message.reply_text(
        t(lang, "stats_text", **stats), parse_mode=ParseMode.HTML
    )
