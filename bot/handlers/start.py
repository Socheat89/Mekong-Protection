"""Main menu, /start, /help, and /lang handlers."""

from __future__ import annotations

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.constants import ParseMode
from telegram.ext import ContextTypes

from bot.handlers.audit_handlers import send_audit_question
from bot.handlers.common import get_services, is_group_chat
from bot.i18n import t


def build_main_menu(lang: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(t(lang, "btn_chat_auto"), callback_data="menu:chat_auto"),
            ],
            [
                InlineKeyboardButton(t(lang, "btn_audit"), callback_data="menu:audit"),
            ],
            [
                InlineKeyboardButton(t(lang, "btn_emergency"), callback_data="menu:emergency"),
            ],
            [
                InlineKeyboardButton(t(lang, "btn_scan_tip"), callback_data="menu:scan_tip"),
                InlineKeyboardButton(t(lang, "btn_group_guide"), callback_data="menu:group_guide"),
            ],
            [
                InlineKeyboardButton(t(lang, "btn_switch_lang"), callback_data="menu:lang"),
            ],
        ]
    )


def build_back_keyboard(lang: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [[InlineKeyboardButton(t(lang, "btn_back_menu"), callback_data="menu:home")]]
    )


async def _resolve_lang(update: Update, context: ContextTypes.DEFAULT_TYPE) -> str:
    svc = get_services(context)
    if is_group_chat(update.effective_chat):
        group = await svc.db.get_group(
            update.effective_chat.id, update.effective_chat.title or ""
        )
        return group.lang
    if update.effective_user:
        user = await svc.db.ensure_user(
            update.effective_user.id, update.effective_user.username or ""
        )
        return str(user["lang"])
    return svc.settings.default_lang


async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_message:
        return
    lang = await _resolve_lang(update, context)
    if is_group_chat(update.effective_chat):
        await update.effective_message.reply_text(
            t(lang, "group_welcome"), parse_mode=ParseMode.HTML
        )
        return

    await update.effective_message.reply_text(
        t(lang, "welcome"),
        parse_mode=ParseMode.HTML,
        reply_markup=build_main_menu(lang),
    )


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_message:
        return
    lang = await _resolve_lang(update, context)
    await update.effective_message.reply_text(
        t(lang, "help"),
        parse_mode=ParseMode.HTML,
    )


async def lang_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_message or not update.effective_user:
        return
    svc = get_services(context)
    if is_group_chat(update.effective_chat):
        group = await svc.db.get_group(
            update.effective_chat.id, update.effective_chat.title or ""
        )
        new_lang = "en" if group.lang == "km" else "km"
        await svc.db.update_group_setting(update.effective_chat.id, "lang", new_lang)
    else:
        current = await svc.db.get_user_lang(update.effective_user.id)
        new_lang = "en" if current == "km" else "km"
        await svc.db.set_user_lang(update.effective_user.id, new_lang)

    await update.effective_message.reply_text(
        t(new_lang, "lang_updated"),
        parse_mode=ParseMode.HTML,
    )


async def menu_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if not query or not update.effective_user:
        return
    await query.answer()

    svc = get_services(context)
    lang = await svc.db.get_user_lang(update.effective_user.id)
    action = (query.data or "").split(":", 1)[-1]

    if action == "home":
        await query.edit_message_text(
            t(lang, "welcome"),
            parse_mode=ParseMode.HTML,
            reply_markup=build_main_menu(lang),
        )
    elif action == "lang":
        new_lang = "en" if lang == "km" else "km"
        await svc.db.set_user_lang(update.effective_user.id, new_lang)
        await query.edit_message_text(
            t(new_lang, "welcome"),
            parse_mode=ParseMode.HTML,
            reply_markup=build_main_menu(new_lang),
        )
    elif action == "emergency":
        await query.edit_message_text(
            t(lang, "emergency_guide"),
            parse_mode=ParseMode.HTML,
            reply_markup=build_back_keyboard(lang),
        )
    elif action == "scan_tip":
        await query.edit_message_text(
            t(lang, "scan_tip"),
            parse_mode=ParseMode.HTML,
            reply_markup=build_back_keyboard(lang),
        )
    elif action == "group_guide":
        await query.edit_message_text(
            t(lang, "group_guide"),
            parse_mode=ParseMode.HTML,
            reply_markup=build_back_keyboard(lang),
        )
    elif action == "chat_auto":
        bot_username = getattr(context.bot, "username", None) or "MekongProtectionBot"
        await query.edit_message_text(
            t(lang, "chat_auto_guide", bot_username=bot_username),
            parse_mode=ParseMode.HTML,
            reply_markup=build_back_keyboard(lang),
        )
    elif action == "audit":
        context.user_data["audit_answers"] = {}
        await send_audit_question(query, lang, index=0, is_first=True)
