"""Private chat scanning handlers (/scan, links, documents/APKs, forwarded messages)."""

from __future__ import annotations

import logging

from telegram import (
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    MessageOriginUser,
    Update,
)
from telegram.constants import ParseMode
from telegram.ext import ContextTypes

from bot.handlers.common import (
    esc,
    extract_message_urls,
    get_services,
    is_forwarded_from_deleted,
    risk_badge,
)
from bot.i18n import t

logger = logging.getLogger(__name__)

MAX_HASH_DOWNLOAD_BYTES = 20 * 1024 * 1024  # 20 MB Telegram Bot API download cap


def _threat_keyboard(lang: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [[InlineKeyboardButton(t(lang, "btn_emergency"), callback_data="menu:emergency")]]
    )


async def scan_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_message or not update.effective_user:
        return
    svc = get_services(context)
    lang = await svc.db.get_user_lang(update.effective_user.id)

    raw_text = " ".join(context.args).strip() if context.args else ""
    urls = extract_message_urls(update.effective_message)
    if not urls and raw_text:
        from bot.scanners import extract_urls

        urls = extract_urls(raw_text)

    if not urls:
        await update.effective_message.reply_text(
            t(lang, "scan_usage"), parse_mode=ParseMode.HTML
        )
        return

    status_msg = await update.effective_message.reply_text(
        t(lang, "scanning"), parse_mode=ParseMode.HTML
    )

    sections: list[str] = []
    highest_risk = "SAFE"
    for url in urls[:5]:
        res = await svc.url_scanner.scan(url)
        await svc.db.increment_user_scan(update.effective_user.id)
        await svc.db.log_scan(
            chat_id=update.effective_chat.id,
            user_id=update.effective_user.id,
            scan_type="url",
            target=res.url,
            risk_level=res.risk_level,
            score=res.score,
        )
        if res.risk_level == "DANGEROUS":
            highest_risk = "DANGEROUS"
        elif res.risk_level == "SUSPICIOUS" and highest_risk != "DANGEROUS":
            highest_risk = "SUSPICIOUS"

        lines = [
            f"{t(lang, 'url_report_title')}",
            f"• URL: <code>{esc(res.url)}</code>",
        ]
        if res.expanded_url:
            lines.append(f"• Destination: <code>{esc(res.expanded_url)}</code>")
        lines.append(f"• Risk: <b>{risk_badge(lang, res.risk_level)}</b> ({res.score}/100)")
        for reason in res.reasons(lang):
            lines.append(f"  ↳ {esc(reason)}")
        sections.append("\n".join(lines))

    keyboard = _threat_keyboard(lang) if highest_risk in ("SUSPICIOUS", "DANGEROUS") else None
    await status_msg.edit_text(
        "\n\n".join(sections),
        parse_mode=ParseMode.HTML,
        disable_web_page_preview=True,
        reply_markup=keyboard,
    )


async def private_message_scanner(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Automatically scan any forwarded message, link, or document sent to the bot in DM."""
    message = update.effective_message
    user = update.effective_user
    if not message or not user:
        return

    svc = get_services(context)
    lang = await svc.db.get_user_lang(user.id)

    sections: list[str] = []
    highest_risk = "SAFE"

    def _bump(level: str) -> None:
        nonlocal highest_risk
        if level == "DANGEROUS":
            highest_risk = "DANGEROUS"
        elif level == "SUSPICIOUS" and highest_risk != "DANGEROUS":
            highest_risk = "SUSPICIOUS"

    # 1. Check forwarded original sender against Scam Database
    origin = message.forward_origin
    if isinstance(origin, MessageOriginUser) and origin.sender_user:
        fwd_user = origin.sender_user
        candidates = [str(fwd_user.id)]
        if fwd_user.username:
            candidates.insert(0, f"@{fwd_user.username}")
        for cand in candidates:
            rec = await svc.db.lookup_scam(cand)
            if rec is not None:
                _bump("DANGEROUS")
                status = t(lang, "status_verified" if rec.verified else "status_community")
                sections.append(
                    t(
                        lang,
                        "forwarded_scammer_alert",
                        value=esc(rec.value),
                        status=status,
                        count=rec.reports_count,
                        reason=esc(rec.reason or "—"),
                    )
                )
                break

    # 2. Scan attached document / APK / EXE / ZIP
    if message.document:
        doc = message.document
        file_bytes: bytes | None = None
        is_zip = (doc.file_name or "").lower().endswith(".zip")
        if (
            (svc.settings.virustotal_api_key or is_zip)
            and doc.file_size
            and doc.file_size <= MAX_HASH_DOWNLOAD_BYTES
        ):
            try:
                tg_file = await context.bot.get_file(doc.file_id)
                raw_buf = await tg_file.download_as_bytearray()
                file_bytes = bytes(raw_buf)
            except Exception as exc:
                logger.warning("Could not download file for inspection: %s", exc)

        f_res = await svc.file_scanner.scan(
            file_name=doc.file_name or "unnamed",
            mime_type=doc.mime_type or "",
            file_bytes=file_bytes,
            is_forwarded_from_deleted=is_forwarded_from_deleted(message),
        )
        await svc.db.increment_user_scan(user.id)
        await svc.db.log_scan(
            chat_id=update.effective_chat.id,
            user_id=user.id,
            scan_type="file",
            target=f_res.file_name,
            risk_level=f_res.risk_level,
            score=f_res.score,
        )
        _bump(f_res.risk_level)

        f_lines = [
            t(lang, "file_report_title"),
            f"• File: <code>{esc(f_res.file_name)}</code>",
            f"• Risk: <b>{risk_badge(lang, f_res.risk_level)}</b> ({f_res.score}/100)",
        ]
        if f_res.sha256:
            f_lines.append(f"• SHA-256: <code>{f_res.sha256[:16]}...</code>")
        for reason in f_res.reasons(lang):
            f_lines.append(f"  ↳ {esc(reason)}")
        sections.append("\n".join(f_lines))

    # 3. Scan URLs inside text/caption/entities
    urls = extract_message_urls(message)
    for url in urls[:4]:
        u_res = await svc.url_scanner.scan(url)
        await svc.db.increment_user_scan(user.id)
        await svc.db.log_scan(
            chat_id=update.effective_chat.id,
            user_id=user.id,
            scan_type="url",
            target=u_res.url,
            risk_level=u_res.risk_level,
            score=u_res.score,
        )
        _bump(u_res.risk_level)

        u_lines = [
            t(lang, "url_report_title"),
            f"• URL: <code>{esc(u_res.url)}</code>",
        ]
        if u_res.expanded_url:
            u_lines.append(f"• Destination: <code>{esc(u_res.expanded_url)}</code>")
        u_lines.append(f"• Risk: <b>{risk_badge(lang, u_res.risk_level)}</b> ({u_res.score}/100)")
        for reason in u_res.reasons(lang):
            u_lines.append(f"  ↳ {esc(reason)}")
        sections.append("\n".join(u_lines))

    # 4. Scan message text for social engineering / OTP / phishing scams
    text = message.text or message.caption or ""
    if text:
        s_res = svc.scam_detector.analyze_message(text, has_url=bool(urls))
        if s_res.score > 0:
            await svc.db.increment_user_scan(user.id)
            await svc.db.log_scan(
                chat_id=update.effective_chat.id,
                user_id=user.id,
                scan_type="scam_text",
                target=text[:120],
                risk_level=s_res.risk_level,
                score=s_res.score,
            )
            _bump(s_res.risk_level)
            s_lines = [
                t(lang, "scam_msg_title"),
                f"• Risk: <b>{risk_badge(lang, s_res.risk_level)}</b> ({s_res.score}/100)",
            ]
            for reason in s_res.reasons(lang):
                s_lines.append(f"  ↳ {esc(reason)}")
            sections.append("\n".join(s_lines))

    if not sections:
        await message.reply_text(
            t(lang, "no_threat_found"),
            parse_mode=ParseMode.HTML,
        )
        return

    keyboard = _threat_keyboard(lang) if highest_risk in ("SUSPICIOUS", "DANGEROUS") else None
    await message.reply_text(
        "\n\n".join(sections),
        parse_mode=ParseMode.HTML,
        disable_web_page_preview=True,
        reply_markup=keyboard,
    )
