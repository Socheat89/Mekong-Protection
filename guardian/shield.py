"""Real-time DM Auto-Shield for Personal Telegram Accounts."""

from __future__ import annotations

import html
import logging
from dataclasses import dataclass, field
from typing import Any, Iterable

from bot.database import Database
from bot.scanners import FileScanner, ScamDetector, UrlScanner, extract_urls
from guardian.config import GuardianSettings
from guardian.notifier import AlertNotifier

logger = logging.getLogger(__name__)

TELEGRAM_SERVICE_USER_ID = 777000


@dataclass(slots=True)
class ThreatDecision:
    risk_level: str  # SAFE | SUSPICIOUS | DANGEROUS
    should_delete: bool
    category: str = ""
    target: str = ""
    score: int = 0
    reasons_km: list[str] = field(default_factory=list)
    reasons_en: list[str] = field(default_factory=list)

    def reasons(self, lang: str) -> list[str]:
        return self.reasons_km if lang == "km" else self.reasons_en


def _esc(val: str | None) -> str:
    return html.escape(val or "", quote=True)


class PersonalShield:
    """Evaluates incoming DMs, auto-deletes threats, optionally blocks strangers, and warns the owner."""

    def __init__(
        self,
        settings: GuardianSettings,
        db: Database,
        url_scanner: UrlScanner,
        file_scanner: FileScanner,
        scam_detector: ScamDetector,
        notifier: AlertNotifier,
    ) -> None:
        self.settings = settings
        self.db = db
        self.url_scanner = url_scanner
        self.file_scanner = file_scanner
        self.scam_detector = scam_detector
        self.notifier = notifier

    async def evaluate_message(
        self,
        *,
        text: str = "",
        extra_urls: Iterable[str] | None = None,
        file_name: str = "",
        mime_type: str = "",
        sender_id: int = 0,
        sender_username: str = "",
    ) -> ThreatDecision:
        """Analyze an incoming DM and decide whether to auto-delete and/or warn."""
        highest_score = 0
        highest_level = "SAFE"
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
            nonlocal highest_score, highest_level, category, target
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
        candidates: list[str] = []
        if sender_username:
            candidates.append(f"@{sender_username}")
        if sender_id:
            candidates.append(str(sender_id))
        for cand in candidates:
            rec = await self.db.lookup_scam(cand)
            if rec is not None:
                sc = 95 if rec.verified else 75
                lvl = "DANGEROUS" if rec.verified or rec.reports_count >= 2 else "SUSPICIOUS"
                _merge(
                    lvl,
                    sc,
                    "Known Scammer Account",
                    rec.value,
                    [f"អ្នកផ្ញើស្ថិតក្នុងបញ្ជីជនបោកប្រាស់ ({rec.reports_count} របាយការណ៍): {rec.reason or 'Scam'}"],
                    [f"Sender is in the scam database ({rec.reports_count} reports): {rec.reason or 'Scam'}"],
                )
                break

        # 2. Scan attached file / document (APK, EXE, RLO spoof, double extension, MIME mismatch)
        if file_name or mime_type:
            f_res = await self.file_scanner.scan(file_name=file_name or "unnamed", mime_type=mime_type)
            if f_res.risk_level in ("DANGEROUS", "SUSPICIOUS"):
                _merge(
                    f_res.risk_level,
                    f_res.score,
                    "Malicious File / Hacking Payload",
                    f_res.file_name,
                    f_res.reasons_km,
                    f_res.reasons_en,
                )

        # 3. Scan URLs (including hidden formatted text links)
        urls = extract_urls(text, extra_urls=extra_urls)
        for url in urls[:4]:
            u_res = await self.url_scanner.scan(url)
            if u_res.risk_level in ("DANGEROUS", "SUSPICIOUS"):
                _merge(
                    u_res.risk_level,
                    u_res.score,
                    "Phishing / Malicious Link",
                    u_res.url,
                    u_res.reasons_km,
                    u_res.reasons_en,
                )

        # 4. Scan text for OTP theft, fake suspension, vote scam, APK lure, seed theft
        if text:
            s_res = self.scam_detector.analyze_message(text, has_url=bool(urls))
            if s_res.risk_level in ("DANGEROUS", "SUSPICIOUS"):
                _merge(
                    s_res.risk_level,
                    s_res.score,
                    "Account-Takeover / Scam Message",
                    text[:100],
                    s_res.reasons_km,
                    s_res.reasons_en,
                )

        should_delete = self.settings.auto_delete and highest_level == "DANGEROUS"
        return ThreatDecision(
            risk_level=highest_level,
            should_delete=should_delete,
            category=category,
            target=target,
            score=min(100, highest_score),
            reasons_km=list(dict.fromkeys(reasons_km)),
            reasons_en=list(dict.fromkeys(reasons_en)),
        )

    def format_dm_alert(
        self,
        decision: ThreatDecision,
        sender_name: str,
        sender_username: str,
        sender_id: int,
        is_contact: bool,
        deleted: bool,
        blocked: bool,
    ) -> str:
        lang = self.settings.default_lang
        sender_label = _esc(sender_name or "Unknown")
        if sender_username:
            sender_label += f" (@{_esc(sender_username)})"
        sender_label += f" [<code>{sender_id}</code>]"

        reasons_block = "\n".join(f"  ↳ {_esc(r)}" for r in decision.reasons(lang)[:4])

        if lang == "km":
            header = (
                "🛡️ <b>Mekong Personal Shield — បានលុបសារគ្រោះថ្នាក់ដោយស្វ័យប្រវត្តិ!</b>"
                if deleted
                else "⚠️ <b>Mekong Personal Shield — ព្រមានសារគួរឱ្យសង្ស័យ!</b>"
            )
            actions: list[str] = []
            if deleted:
                actions.append("🗑️ បានលុបសារចេញពីប្រអប់សារដោយស្វ័យប្រវត្តិ")
            else:
                actions.append("👀 មិនទាន់លុបទេ (សូមពិនិត្យដោយប្រុងប្រយ័ត្នមុនបើក)")
            if blocked:
                actions.append("🚫 បាន Block ជនបោកប្រាស់នេះដោយស្វ័យប្រវត្តិ")

            contact_note = ""
            if is_contact:
                contact_note = (
                    "\n\n⚠️ <b>ចំណាំសំខាន់៖</b> អ្នកផ្ញើនេះស្ថិតក្នុង Contact របស់អ្នក — "
                    "<b>គណនីរបស់មិត្តភក្តិអ្នកអាចត្រូវបានគេ Hack!</b> សូមទាក់ទងប្រាប់គាត់តាមទូរស័ព្ទ។"
                )

            return (
                f"{header}\n\n"
                f"👤 អ្នកផ្ញើ៖ {sender_label}\n"
                f"🚨 ប្រភេទគ្រោះថ្នាក់៖ <b>{_esc(decision.category)}</b> ({decision.score}/100)\n"
                f"🎯 គោលដៅ៖ <code>{_esc(decision.target[:160])}</code>\n"
                f"🔎 មូលហេតុ៖\n{reasons_block}\n\n"
                f"⚡ វិធានការ៖ {' | '.join(actions)}"
                f"{contact_note}"
            )

        header = (
            "🛡️ <b>Mekong Personal Shield — Threat Auto-Deleted!</b>"
            if deleted
            else "⚠️ <b>Mekong Personal Shield — Suspicious Message Warning!</b>"
        )
        actions = []
        if deleted:
            actions.append("🗑️ Auto-deleted from your inbox")
        else:
            actions.append("👀 Kept for review (do NOT open blindly)")
        if blocked:
            actions.append("🚫 Attacker auto-blocked")

        contact_note = ""
        if is_contact:
            contact_note = (
                "\n\n⚠️ <b>Important:</b> This sender is in your Contacts — "
                "<b>your friend's account may be compromised!</b> Warn them via another channel."
            )

        return (
            f"{header}\n\n"
            f"👤 Sender: {sender_label}\n"
            f"🚨 Threat: <b>{_esc(decision.category)}</b> ({decision.score}/100)\n"
            f"🎯 Target: <code>{_esc(decision.target[:160])}</code>\n"
            f"🔎 Details:\n{reasons_block}\n\n"
            f"⚡ Action: {' | '.join(actions)}"
            f"{contact_note}"
        )

    def format_telegram_service_alert(self, text: str) -> str | None:
        """Return an urgent alert if official Telegram (777000) reports a login code or new login."""
        lower = text.lower()
        is_login_code = "login code" in lower or "web login code" in lower
        is_new_login = "new login" in lower or "logged into your account" in lower
        if not (is_login_code or is_new_login):
            return None

        if self.settings.default_lang == "km":
            if is_login_code:
                return (
                    "🚨 <b>ព្រមានសុវត្ថិភាពគណនី (Telegram Login Code)!</b>\n\n"
                    "មានការស្នើសុំលេខកូដ Login ចូលគណនី Telegram របស់អ្នក។\n"
                    "❗ <b>ប្រសិនបើមិនមែនជាអ្នកទេ៖</b> កុំប្រាប់លេខកូដឱ្យអ្នកណាទាំងអស់ ហើយពិនិត្យ <code>Settings → Devices</code> ភ្លាម!"
                )
            return (
                "🚨 <b>ព្រមានបន្ទាន់៖ មានឧបករណ៍ថ្មី Login ចូលគណនី Telegram របស់អ្នក!</b>\n\n"
                f"<code>{_esc(text[:350])}</code>\n\n"
                "❗ បើមិនមែនជាអ្នកទេ សូមចូល <code>Settings → Devices → Terminate All Other Sessions</code> ភ្លាមៗ!"
            )

        if is_login_code:
            return (
                "🚨 <b>Account Security Alert (Login Code Requested)!</b>\n\n"
                "Someone requested a Telegram login code for your account.\n"
                "❗ <b>If this wasn't you:</b> Never share the code and inspect <code>Settings → Devices</code> immediately!"
            )
        return (
            "🚨 <b>URGENT: New Login Detected on Your Telegram Account!</b>\n\n"
            f"<code>{_esc(text[:350])}</code>\n\n"
            "❗ If this wasn't you, go to <code>Settings → Devices → Terminate All Other Sessions</code> immediately!"
        )

    async def handle_telethon_event(self, event: Any) -> ThreatDecision | None:
        """Process a Telethon NewMessage(incoming=True, func=is_private) event."""
        message = event.message
        sender = await event.get_sender()
        if sender is None:
            return None

        sender_id = int(getattr(sender, "id", 0) or 0)
        sender_username = getattr(sender, "username", "") or ""
        first = getattr(sender, "first_name", "") or ""
        last = getattr(sender, "last_name", "") or ""
        sender_name = f"{first} {last}".strip() or sender_username or str(sender_id)
        is_contact = bool(getattr(sender, "contact", False))
        is_bot = bool(getattr(sender, "bot", False))

        # Handle official Telegram Service Notifications (777000) — never delete, only alert!
        if sender_id == TELEGRAM_SERVICE_USER_ID:
            alert = self.format_telegram_service_alert(message.raw_text or "")
            if alert:
                await self.notifier.send_alert(alert)
            return None

        # Skip trusted users or bots (e.g. our own Mekong Protection Bot!)
        if sender_id in self.settings.trusted_user_ids or is_bot:
            return None

        if is_contact and not self.settings.scan_contacts:
            return None

        # Extract hidden text_url entities from Telethon message
        extra_urls: list[str] = []
        for ent in getattr(message, "entities", None) or []:
            ent_url = getattr(ent, "url", None)
            if ent_url:
                extra_urls.append(ent_url)

        # Extract attached document metadata
        file_name = ""
        mime_type = ""
        doc = getattr(message, "document", None)
        if doc is not None:
            mime_type = getattr(doc, "mime_type", "") or ""
            for attr in getattr(doc, "attributes", None) or []:
                fname = getattr(attr, "file_name", None)
                if fname:
                    file_name = fname
                    break
            if not file_name:
                file_name = getattr(getattr(message, "file", None), "name", "") or ""

        decision = await self.evaluate_message(
            text=message.raw_text or "",
            extra_urls=extra_urls,
            file_name=file_name,
            mime_type=mime_type,
            sender_id=sender_id,
            sender_username=sender_username,
        )

        if decision.risk_level == "SAFE":
            return decision

        deleted = False
        if decision.should_delete:
            try:
                await event.delete()
                deleted = True
            except Exception as exc:
                logger.warning("Failed to auto-delete DM threat from %s: %s", sender_id, exc)

        blocked = False
        if (
            decision.risk_level == "DANGEROUS"
            and self.settings.auto_block_strangers
            and not is_contact
        ):
            try:
                from telethon.tl.functions.contacts import BlockRequest

                await event.client(BlockRequest(id=sender_id))
                blocked = True
            except Exception as exc:
                logger.warning("Failed to block attacker %s: %s", sender_id, exc)

        await self.db.log_scan(
            chat_id=sender_id,
            user_id=sender_id,
            scan_type="personal_shield",
            target=decision.target or decision.category,
            risk_level=decision.risk_level,
            score=decision.score,
        )

        alert_text = self.format_dm_alert(
            decision=decision,
            sender_name=sender_name,
            sender_username=sender_username,
            sender_id=sender_id,
            is_contact=is_contact,
            deleted=deleted,
            blocked=blocked,
        )
        await self.notifier.send_alert(alert_text)
        return decision
