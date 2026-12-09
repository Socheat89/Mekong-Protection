"""Interactive Telegram Account Security Audit & Emergency Recovery Guide."""

from __future__ import annotations

from telegram import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.constants import ParseMode
from telegram.ext import ContextTypes

from bot.handlers.common import get_services
from bot.i18n import AUDIT_QUESTIONS, t


def _audit_keyboard(lang: str, index: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(t(lang, "btn_yes"), callback_data=f"audit:{index}:yes"),
                InlineKeyboardButton(t(lang, "btn_no"), callback_data=f"audit:{index}:no"),
            ]
        ]
    )


async def send_audit_question(
    query: CallbackQuery,
    lang: str,
    index: int,
    is_first: bool = False,
) -> None:
    q = AUDIT_QUESTIONS[index]
    q_text = q["km"] if lang == "km" else q["en"]
    body = t(lang, "audit_intro", question=q_text) if is_first else q_text
    await query.edit_message_text(
        body,
        parse_mode=ParseMode.HTML,
        reply_markup=_audit_keyboard(lang, index),
    )


async def audit_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_message or not update.effective_user:
        return
    svc = get_services(context)
    lang = await svc.db.get_user_lang(update.effective_user.id)
    context.user_data["audit_answers"] = {}

    q_text = AUDIT_QUESTIONS[0]["km"] if lang == "km" else AUDIT_QUESTIONS[0]["en"]
    await update.effective_message.reply_text(
        t(lang, "audit_intro", question=q_text),
        parse_mode=ParseMode.HTML,
        reply_markup=_audit_keyboard(lang, 0),
    )


async def emergency_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_message or not update.effective_user:
        return
    svc = get_services(context)
    lang = await svc.db.get_user_lang(update.effective_user.id)
    await update.effective_message.reply_text(
        t(lang, "emergency_guide"),
        parse_mode=ParseMode.HTML,
    )


async def audit_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if not query or not update.effective_user:
        return
    await query.answer()

    svc = get_services(context)
    lang = await svc.db.get_user_lang(update.effective_user.id)

    parts = (query.data or "").split(":")
    if len(parts) != 3:
        return
    try:
        idx = int(parts[1])
    except ValueError:
        return
    ans_yes = parts[2] == "yes"

    answers: dict[str, bool] = context.user_data.setdefault("audit_answers", {})
    if 0 <= idx < len(AUDIT_QUESTIONS):
        answers[AUDIT_QUESTIONS[idx]["id"]] = ans_yes

    next_idx = idx + 1
    if next_idx < len(AUDIT_QUESTIONS):
        await send_audit_question(query, lang, index=next_idx, is_first=False)
        return

    # Compute final score & personalized recommendations
    score = 0
    tips: list[str] = []
    tip_key = "tip_km" if lang == "km" else "tip_en"
    for item in AUDIT_QUESTIONS:
        if answers.get(item["id"], False):
            score += int(item["weight"])
        else:
            tips.append(f"• {item[tip_key]}")

    await svc.db.save_audit_result(update.effective_user.id, score, answers)

    if score >= 85:
        grade = t(lang, "audit_grade_high")
    elif score >= 55:
        grade = t(lang, "audit_grade_mid")
    else:
        grade = t(lang, "audit_grade_low")

    if not tips:
        rec_block = t(lang, "audit_all_good")
    else:
        rec_block = t(lang, "audit_rec_header") + "\n".join(tips)

    result_text = t(
        lang,
        "audit_result",
        score=score,
        grade=grade,
        recommendations=rec_block,
    )
    keyboard = InlineKeyboardMarkup(
        [
            [InlineKeyboardButton(t(lang, "btn_emergency"), callback_data="menu:emergency")],
            [InlineKeyboardButton(t(lang, "btn_back_menu"), callback_data="menu:home")],
        ]
    )
    await query.edit_message_text(
        result_text,
        parse_mode=ParseMode.HTML,
        reply_markup=keyboard,
    )
