"""File & document threat scanner (APK, EXE, spoofed extensions, RLO, VirusTotal hash)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

import httpx

DANGEROUS_EXTENSIONS: set[str] = {
    ".apk",
    ".xapk",
    ".apkm",
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".msi",
    ".ps1",
    ".hta",
    ".jar",
    ".com",
    ".pif",
    ".lnk",
    ".reg",
    ".dll",
    ".sh",
}

MEDIUM_RISK_EXTENSIONS: set[str] = {
    ".zip",
    ".rar",
    ".7z",
    ".iso",
    ".img",
    ".docm",
    ".xlsm",
    ".pptm",
    ".chm",
    ".html",
    ".htm",
    ".svg",
}

DECOY_EXTENSIONS: set[str] = {
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".webp",
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".mp4",
    ".mp3",
    ".txt",
}

DANGEROUS_MIME_TYPES: set[str] = {
    "application/vnd.android.package-archive",
    "application/x-msdownload",
    "application/x-dosexec",
    "application/x-msdos-program",
    "application/x-executable",
    "application/x-sh",
    "application/x-bat",
    "application/hta",
}

BIDI_CONTROL_CHARS: set[str] = {
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",  # Right-to-Left Override (classic filename spoofing attack)
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
}

LURE_KEYWORDS: tuple[str, ...] = (
    "telegram",
    "update",
    "video",
    "photo",
    "picture",
    "invoice",
    "receipt",
    "salary",
    "bonus",
    "gift",
    "premium",
    "bank",
    "aba",
    "acleda",
    "wedding",
    "invitation",
)


@dataclass(slots=True)
class FileScanResult:
    file_name: str
    mime_type: str
    risk_level: str  # SAFE | SUSPICIOUS | DANGEROUS
    score: int
    sha256: str = ""
    reasons_km: list[str] = field(default_factory=list)
    reasons_en: list[str] = field(default_factory=list)

    def reasons(self, lang: str) -> list[str]:
        return self.reasons_km if lang == "km" else self.reasons_en


class FileScanner:
    """Inspects Telegram documents for malware indicators and filename spoofing."""

    def __init__(self, virustotal_api_key: str = "", enable_network: bool = True) -> None:
        self.virustotal_api_key = virustotal_api_key
        self.enable_network = enable_network

    async def scan(
        self,
        file_name: str,
        mime_type: str = "",
        file_bytes: bytes | None = None,
    ) -> FileScanResult:
        name = file_name or "unknown"
        mime = (mime_type or "").lower().strip()
        score = 0
        reasons_km: list[str] = []
        reasons_en: list[str] = []

        # 1. Bidirectional Unicode (RLO) spoofing attack
        if any(ch in BIDI_CONTROL_CHARS for ch in name):
            score += 95
            reasons_km.append(
                "រកឃើញការលួចបន្លំឈ្មោះឯកសារដោយអក្សរបញ្ច្រាស Unicode (RLO Spoofing Attack)"
            )
            reasons_en.append(
                "Detected Unicode Right-to-Left Override (RLO) filename spoofing attack"
            )

        clean_name = "".join(ch for ch in name if ch not in BIDI_CONTROL_CHARS)
        suffixes = [s.lower() for s in Path(clean_name).suffixes]
        final_ext = suffixes[-1] if suffixes else ""

        # 2. Dangerous executable / APK extension
        if final_ext in DANGEROUS_EXTENSIONS:
            score += 85
            if final_ext in (".apk", ".xapk", ".apkm"):
                reasons_km.append(
                    f"ឯកសារដំឡើង Android ({final_ext}) — ជនបោកប្រាស់តែងប្រើដើម្បីលួចលេខកូដ OTP និងគ្រប់គ្រងទូរស័ព្ទ!"
                )
                reasons_en.append(
                    f"Android package ({final_ext}) — commonly used by attackers to steal OTPs and hijack devices!"
                )
            else:
                reasons_km.append(
                    f"ឯកសារប្រភេទកម្មវិធីដំណើរការគ្រោះថ្នាក់ ({final_ext}) អាចផ្ទុកមេរោគលួចទិន្នន័យ"
                )
                reasons_en.append(
                    f"High-risk executable/script file ({final_ext}) that can carry malware or stealers"
                )

        # 3. Double extension spoofing (e.g. photo.jpg.apk or invoice.pdf.exe)
        if len(suffixes) >= 2 and suffixes[-2] in DECOY_EXTENSIONS and final_ext in DANGEROUS_EXTENSIONS:
            score = max(score, 95)
            reasons_km.append(
                f"ប្រើកន្ទុយឯកសារពីរជាន់ ({suffixes[-2]}{final_ext}) ដើម្បីបន្លំជារូបភាព ឬឯកសារធម្មតា"
            )
            reasons_en.append(
                f"Uses double-extension spoofing ({suffixes[-2]}{final_ext}) to disguise malware as a harmless file"
            )

        # 4. Dangerous MIME type or MIME mismatch
        if mime in DANGEROUS_MIME_TYPES:
            score = max(score, 85)
            if final_ext in DECOY_EXTENSIONS:
                score = 95
                reasons_km.append(
                    f"ប្រភេទឯកសារពិត ({mime}) មិនត្រូវនឹងឈ្មោះឯកសារ ({final_ext}) — សង្ស័យក្លែងបន្លំ!"
                )
                reasons_en.append(
                    f"Actual file MIME type ({mime}) mismatches extension ({final_ext}) — likely disguised malware!"
                )
            elif not reasons_km:
                reasons_km.append(f"ប្រភេទឯកសារគ្រោះថ្នាក់ ({mime})")
                reasons_en.append(f"Dangerous executable MIME type ({mime})")

        # 5. Medium-risk archive / macro document
        if final_ext in MEDIUM_RISK_EXTENSIONS:
            lower_name = clean_name.lower()
            has_lure = any(kw in lower_name for kw in LURE_KEYWORDS)
            score += 45 if has_lure else 30
            reasons_km.append(
                f"ឯកសារប្រភេទ {final_ext} អាចលាក់មេរោគ ឬ Macro ខាងក្នុង — សូមស្កេនឱ្យច្បាស់មុនបើក"
            )
            reasons_en.append(
                f"File type {final_ext} can hide malware or malicious macros — verify sender before opening"
            )

        # 6. SHA-256 & optional VirusTotal file hash check
        sha256 = ""
        if file_bytes:
            sha256 = hashlib.sha256(file_bytes).hexdigest()
            if self.enable_network and self.virustotal_api_key:
                vt_hits = await self._check_virustotal_hash(sha256)
                if vt_hits is not None and vt_hits > 0:
                    score = max(score, 95 if vt_hits >= 2 else 75)
                    reasons_km.append(f"VirusTotal រកឃើញមេរោគដោយម៉ាស៊ីនស្កេន {vt_hits}")
                    reasons_en.append(f"Flagged as malware by {vt_hits} VirusTotal security vendors")

        final_score = min(100, score)
        if final_score >= 65:
            risk_level = "DANGEROUS"
        elif final_score >= 30:
            risk_level = "SUSPICIOUS"
        else:
            risk_level = "SAFE"

        return FileScanResult(
            file_name=name,
            mime_type=mime,
            risk_level=risk_level,
            score=final_score,
            sha256=sha256,
            reasons_km=reasons_km,
            reasons_en=reasons_en,
        )

    async def _check_virustotal_hash(self, sha256: str) -> int | None:
        endpoint = f"https://www.virustotal.com/api/v3/files/{sha256}"
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.get(endpoint, headers={"x-apikey": self.virustotal_api_key})
                if resp.status_code != 200:
                    return None
                stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return int(stats.get("malicious", 0))
        except Exception:
            return None
