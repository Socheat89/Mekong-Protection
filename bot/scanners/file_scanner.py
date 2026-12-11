"""File & document threat scanner (APK, EXE, spoofed extensions, RLO, ZIP inspection, VirusTotal hash)."""

from __future__ import annotations

import hashlib
import io
import zipfile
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

ARCHIVE_EXTENSIONS: set[str] = {
    ".zip",
    ".zipx",
    ".rar",
    ".7z",
    ".iso",
    ".img",
    ".tar",
    ".gz",
    ".tgz",
    ".bz2",
    ".xz",
    ".cab",
    ".z",
}

MEDIUM_RISK_EXTENSIONS: set[str] = ARCHIVE_EXTENSIONS | {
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

ZERO_WIDTH_CHARS: set[str] = {
    "\u200b",  # Zero-Width Space (very common in Khmer typing!)
    "\u200c",
    "\u200d",
    "\ufeff",
}

# English & Khmer social-engineering filename lures commonly used in malware ZIP/APK drops
LURE_KEYWORDS: tuple[str, ...] = (
    # English lures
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
    "announcement",
    "notice",
    "order",
    "court",
    "ministry",
    "tax",
    "payment",
    "statement",
    # Khmer official / government / bank / personal lures (both ដ & ត subscript spellings)
    "សេចក្តីជូនដំណឹង",
    "សេចក្ដីជូនដំណឹង",
    "ជូនដំណឹង",
    "សេចក្តីសម្រេច",
    "សេចក្ដីសម្រេច",
    "សេចក្តីប្រកាស",
    "សេចក្ដីប្រកាស",
    "ប្រកាស",
    "លិខិត",
    "ក្រសួង",
    "តុលាការ",
    "ដីកា",
    "នគរបាល",
    "បញ្ជីឈ្មោះ",
    "សំណុំរឿង",
    "អញ្ជើញ",
    "ធនាគារ",
    "វិក្កយបត្រ",
    "រូបភាព",
    "វីដេអូ",
    "ប្រាក់ខែ",
    "ពន្ធដារ",
    "កិច្ចសន្យា",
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


def inspect_zip_contents(file_bytes: bytes) -> list[str]:
    """Safely read filenames inside a ZIP archive without extracting anything."""
    dangerous_entries: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
            for entry in zf.namelist()[:200]:
                if entry.endswith("/"):
                    continue
                if any(ch in BIDI_CONTROL_CHARS for ch in entry):
                    dangerous_entries.append(entry)
                    continue
                suffixes = [s.lower() for s in Path(entry).suffixes]
                if suffixes and suffixes[-1] in DANGEROUS_EXTENSIONS:
                    dangerous_entries.append(entry)
    except Exception:
        return []
    return dangerous_entries


class FileScanner:
    """Inspects Telegram documents for malware indicators, spoofed names, and malicious ZIP payloads."""

    def __init__(self, virustotal_api_key: str = "", enable_network: bool = True) -> None:
        self.virustotal_api_key = virustotal_api_key
        self.enable_network = enable_network

    async def scan(
        self,
        file_name: str,
        mime_type: str = "",
        file_bytes: bytes | None = None,
        is_forwarded_from_deleted: bool = False,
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

        # 5. Archive / macro document analysis (including Khmer official lures & Deleted Account forwards!)
        is_archive = final_ext in ARCHIVE_EXTENSIONS or mime in (
            "application/zip",
            "application/x-zip-compressed",
            "application/x-rar-compressed",
            "application/vnd.rar",
            "application/x-7z-compressed",
        )
        if final_ext in MEDIUM_RISK_EXTENSIONS or is_archive:
            # Strip Khmer zero-width spaces (\u200b) and spaces/underscores so lures always match!
            lower_name = "".join(ch for ch in clean_name.lower() if ch not in ZERO_WIDTH_CHARS)
            compact_name = lower_name.replace(" ", "").replace("_", "").replace("-", "")
            matched_lures = [
                kw for kw in LURE_KEYWORDS if kw in lower_name or kw in compact_name
            ]
            score += 30
            reasons_km.append(
                f"ឯកសារប្រភេទ {final_ext or 'archive'} អាចលាក់មេរោគ (.exe/.lnk/.apk) ខាងក្នុង"
            )
            reasons_en.append(
                f"Archive/macro file ({final_ext or 'archive'}) can conceal malware payloads inside"
            )

            if matched_lures:
                # Khmer official announcement / invoice / wedding / bank lure inside archive = high-confidence malware drop!
                score += 40
                lure_sample = ", ".join(matched_lures[:2])
                reasons_km.append(
                    f"ឈ្មោះឯកសារបញ្ឆោតបែបផ្លូវការ/បោកប្រាស់ ({lure_sample}) — ជាល្បិចផ្ញើមេរោគបង្កប់ក្នុង ZIP/RAR!"
                )
                reasons_en.append(
                    f"Uses social-engineering lure filename ({lure_sample}) — common malware archive drop!"
                )

            if is_forwarded_from_deleted:
                score += 40
                reasons_km.append(
                    "ឯកសារត្រូវបាន Forward មកពីគណនីដែលបានលុប (Deleted Account) — ហានិភ័យមេរោគខ្ពស់បំផុត!"
                )
                reasons_en.append(
                    "Archive was forwarded from a Deleted Account — strong indicator of a malware campaign!"
                )

        # 6. Inspect ZIP interior filenames if bytes are available
        sha256 = ""
        if file_bytes:
            if is_archive and (final_ext == ".zip" or file_bytes[:2] == b"PK"):
                bad_inner = inspect_zip_contents(file_bytes)
                if bad_inner:
                    score = max(score, 98)
                    sample = ", ".join(Path(p).name for p in bad_inner[:3])
                    reasons_km.append(
                        f"រកឃើញឯកសារមេរោគលាក់ខាងក្នុង ZIP៖ {sample}"
                    )
                    reasons_en.append(
                        f"Found dangerous executable payload hidden inside ZIP: {sample}"
                    )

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
