"""Social-engineering scam text analyzer & group admin impersonator detector."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Iterable

# Common Cyrillic/Greek homoglyphs mapped to ASCII equivalents
CONFUSABLES_MAP = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "ɡ": "g",
        "ո": "n",
        "ν": "v",
        "α": "a",
        "ο": "o",
        "ρ": "p",
        "ε": "e",
        "і": "i",
        "０": "0",
        "１": "1",
    }
)

INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

OFFICIAL_IMPERSONATION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\btelegram\s*(support|security|admin|service|verify|notification|team|official)\b", re.I),
    re.compile(r"\b(support|security)\s*telegram\b", re.I),
    re.compile(r"តេលេក្រាម\s*(ផ្លូវការ|សុវត្ថិភាព|ជំនួយការ)"),
)


@dataclass(slots=True)
class ScamPattern:
    code: str
    weight: int
    patterns: tuple[re.Pattern[str], ...]
    reason_km: str
    reason_en: str


SCAM_PATTERNS: tuple[ScamPattern, ...] = (
    ScamPattern(
        code="otp_theft",
        weight=75,
        patterns=(
            re.compile(
                r"(send|share|give|tell|forward)\s+(me\s+)?(your\s+|the\s+)?(?:(?:5[\s-]?digit|telegram|login|verification|security|sms)\s+)*(code|otp)\b",
                re.I,
            ),
            re.compile(r"(ផ្ញើ|ប្រាប់|ផ្ដល់|សុំ).{0,25}(លេខកូដ|កូដ\s*5\s*ខ្ទង់|កូដ\s*otp|កូដ\s*telegram|កូដបញ្ជាក់)", re.I),
            re.compile(r"(លេខកូដ|កូដ\s*otp|កូដ\s*5\s*ខ្ទង់).{0,25}(ផ្ញើមក|ប្រាប់ខ្ញុំ|ផ្ញើឱ្យ)", re.I),
        ),
        reason_km="សង្ស័យល្បិចបោកសុំលេខកូដ OTP 5 ខ្ទង់ ដើម្បីលួចចូលគណនី Telegram",
        reason_en="Suspected OTP / 5-digit Telegram login code theft attempt",
    ),
    ScamPattern(
        code="fake_suspension",
        weight=65,
        patterns=(
            re.compile(r"(account|telegram).{0,30}(will be|has been|going to be).{0,20}(suspend|ban|delet|block|restrict|terminat)", re.I),
            re.compile(r"(verify|confirm)\s+your\s+(telegram\s+)?account\s+(within|immediately|now|to avoid)", re.I),
            re.compile(r"(គណនី|telegram).{0,25}(នឹងត្រូវ|ជិតត្រូវ|ត្រូវបាន).{0,20}(បិទ|លុប|ផ្អាក|រឹតបន្តឹង)", re.I),
            re.compile(r"(បញ្ជាក់គណនី|បញ្ជាក់អត្តសញ្ញាណ).{0,25}(បន្ទាន់|ភ្លាម|ក្នុងរយៈពេល)", re.I),
        ),
        reason_km="សារគំរាមក្លែងក្លាយថាគណនីនឹងត្រូវបិទ/លុប ដើម្បីបង្ខំឱ្យចុចលីង Phishing",
        reason_en="Fake account suspension/deletion threat commonly used in phishing",
    ),
    ScamPattern(
        code="fake_vote",
        weight=45,
        patterns=(
            re.compile(r"(please\s+)?vote\s+for\s+(my|me|this|her|him)", re.I),
            re.compile(r"(ជួយ)?បោះឆ្នោត(ឱ្យ|ជួយ|គាំទ្រ)", re.I),
            re.compile(r"ចុចលីង.{0,20}បោះឆ្នោត", re.I),
        ),
        reason_km="ល្បិចបោកឱ្យចុចលីង «ជួយបោះឆ្នោត» (Vote Scam) ដែលប្រើសម្រាប់លួចគណនី Telegram",
        reason_en="Classic 'Vote for my contest' phishing lure used to hijack Telegram accounts",
    ),
    ScamPattern(
        code="fake_premium_gift",
        weight=50,
        patterns=(
            re.compile(r"(free|claim|received)\s+(a\s+)?telegram\s+premium", re.I),
            re.compile(r"(telegram\s+premium).{0,20}(ហ្វ្រី|ឥតគិតថ្លៃ|រង្វាន់|អំណោយ)", re.I),
            re.compile(r"(ទទួលបាន|ឈ្នះ).{0,20}(telegram\s+premium|អំណោយ\s*premium)", re.I),
        ),
        reason_km="ល្បិចបោកប្រាស់ផ្ដល់ Telegram Premium ហ្វ្រី/អំណោយក្លែងក្លាយ",
        reason_en="Fake free Telegram Premium / gift phishing lure",
    ),
    ScamPattern(
        code="apk_lure",
        weight=55,
        patterns=(
            re.compile(r"(install|download|open)\s+(this|the)\s+apk", re.I),
            re.compile(r"(ដំឡើង|ទាញយក|ចុចបើក).{0,20}(apk|កម្មវិធីនេះ|app\s*នេះ)", re.I),
        ),
        reason_km="សារបញ្ចុះបញ្ចូលឱ្យដំឡើងឯកសារ .apk ដែលអាចជាមេរោគលួចគណនី និងធនាគារ",
        reason_en="Message urges installing an APK file, a common banking/Telegram trojan vector",
    ),
    ScamPattern(
        code="seed_phrase_theft",
        weight=80,
        patterns=(
            re.compile(r"(enter|send|verify|sync|connect)\s+(your\s+)?(seed\s*phrase|recovery\s*phrase|12\s*words|24\s*words|private\s*key)", re.I),
            re.compile(r"(បញ្ចូល|ផ្ញើ).{0,20}(seed\s*phrase|12\s*ពាក្យ|24\s*ពាក្យ|private\s*key)", re.I),
        ),
        reason_km="ប៉ុនប៉ងលួច Seed Phrase / Private Key កាបូប Crypto/TON",
        reason_en="Attempt to steal crypto/TON wallet seed phrase or private key",
    ),
)


@dataclass(slots=True)
class MessageScamResult:
    risk_level: str  # SAFE | SUSPICIOUS | DANGEROUS
    score: int
    matched_codes: list[str] = field(default_factory=list)
    reasons_km: list[str] = field(default_factory=list)
    reasons_en: list[str] = field(default_factory=list)

    def reasons(self, lang: str) -> list[str]:
        return self.reasons_km if lang == "km" else self.reasons_en


@dataclass(slots=True)
class ImpersonationResult:
    is_impersonator: bool
    matched_admin: str = ""
    reason_km: str = ""
    reason_en: str = ""


def normalize_identity(text: str) -> str:
    """Normalize names/usernames by removing zero-width chars and mapping homoglyphs."""
    if not text:
        return ""
    cleaned = INVISIBLE_CHARS_RE.sub("", text)
    cleaned = unicodedata.normalize("NFKC", cleaned).lower().strip()
    cleaned = cleaned.translate(CONFUSABLES_MAP)
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned


class ScamDetector:
    """Detects social-engineering scam texts and fake admin impersonators."""

    def analyze_message(self, text: str, has_url: bool = False) -> MessageScamResult:
        if not text or len(text.strip()) < 4:
            return MessageScamResult(risk_level="SAFE", score=0)

        score = 0
        codes: list[str] = []
        reasons_km: list[str] = []
        reasons_en: list[str] = []

        for rule in SCAM_PATTERNS:
            if any(p.search(text) for p in rule.patterns):
                score += rule.weight
                codes.append(rule.code)
                reasons_km.append(rule.reason_km)
                reasons_en.append(rule.reason_en)

        # Combine scam lure + URL boosts confidence
        if has_url and score > 0:
            score += 20

        final_score = min(100, score)
        if final_score >= 65:
            risk_level = "DANGEROUS"
        elif final_score >= 35:
            risk_level = "SUSPICIOUS"
        else:
            risk_level = "SAFE"

        return MessageScamResult(
            risk_level=risk_level,
            score=final_score,
            matched_codes=codes,
            reasons_km=reasons_km,
            reasons_en=reasons_en,
        )

    def detect_impersonator(
        self,
        sender_name: str,
        sender_username: str,
        admin_profiles: Iterable[tuple[str, str]],
    ) -> ImpersonationResult:
        """
        Check whether a non-admin sender is impersonating Telegram Official or a Group Admin.
        admin_profiles: iterable of (full_name, username) for verified group admins.
        """
        norm_name = normalize_identity(sender_name)
        norm_user = normalize_identity(sender_username).lstrip("@")

        # 1. Impersonating official Telegram Support/Security
        for pattern in OFFICIAL_IMPERSONATION_PATTERNS:
            if pattern.search(norm_name) or pattern.search(norm_user):
                return ImpersonationResult(
                    is_impersonator=True,
                    matched_admin="Telegram Official",
                    reason_km="ប្រើឈ្មោះក្លែងបន្លំជា Telegram Support/Security ផ្លូវការ",
                    reason_en="Impersonates official Telegram Support/Security",
                )

        # 2. Impersonating an existing Group Admin
        for admin_name, admin_user in admin_profiles:
            norm_admin_name = normalize_identity(admin_name)
            norm_admin_user = normalize_identity(admin_user).lstrip("@")

            # Exact or near-identical display name match (require >= 4 chars to avoid short-name false positives)
            if len(norm_admin_name) >= 4 and len(norm_name) >= 4:
                sim = SequenceMatcher(None, norm_name, norm_admin_name).ratio()
                if sim >= 0.90:
                    return ImpersonationResult(
                        is_impersonator=True,
                        matched_admin=admin_name,
                        reason_km=f"ឈ្មោះគណនីក្លែងបន្លំស្រដៀងនឹង Admin «{admin_name}»",
                        reason_en=f"Display name closely impersonates Group Admin '{admin_name}'",
                    )

            # Typosquatted admin username (e.g., admin_sok -> admin_s0k or admin_sokk)
            if len(norm_admin_user) >= 5 and len(norm_user) >= 5 and norm_user != norm_admin_user:
                sim_u = SequenceMatcher(None, norm_user, norm_admin_user).ratio()
                if sim_u >= 0.88:
                    return ImpersonationResult(
                        is_impersonator=True,
                        matched_admin=f"@{admin_user}",
                        reason_km=f"Username (@{sender_username}) ក្លែងបន្លំស្រដៀងនឹង Admin @{admin_user}",
                        reason_en=f"Username (@{sender_username}) closely mimics Admin @{admin_user}",
                    )

        return ImpersonationResult(is_impersonator=False)
