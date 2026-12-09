"""Multi-layer URL & phishing threat scanner."""

from __future__ import annotations

import base64
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urlparse

import httpx

from bot.database import Database

URL_REGEX = re.compile(
    r"(?:(?:https?://)|(?:www\.))[^\s<>'\"()\[\]{}]+|"
    r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|org|net|xyz|top|tk|ml|ga|cf|gq|click|vip|icu|cfd|sbs|info|biz|me|io|co|kh|app|site|online|shop|live|cc|gg|ly|to|zip|mov)(?:/[^\s<>'\"()\[\]{}]*)?",
    re.IGNORECASE,
)

OFFICIAL_DOMAINS: set[str] = {
    "telegram.org",
    "t.me",
    "telegram.me",
    "telegra.ph",
    "fragment.com",
    "ton.org",
    "google.com",
    "youtube.com",
    "youtu.be",
    "github.com",
    "apple.com",
    "microsoft.com",
    "ababank.com",
    "acledabank.com.kh",
    "wingbank.com.kh",
    "nbc.gov.kh",
    "gov.kh",
}

BRAND_TARGETS: dict[str, set[str]] = {
    "telegram": {"telegram.org", "t.me", "telegram.me", "telegra.ph", "tdesktop.com"},
    "telegrm": {"telegram.org"},
    "telgram": {"telegram.org"},
    "t-me": {"t.me"},
    "tg-login": {"telegram.org"},
    "tg-verify": {"telegram.org"},
    "fragment": {"fragment.com"},
    "ababank": {"ababank.com"},
    "aba-pay": {"ababank.com"},
    "acleda": {"acledabank.com.kh"},
    "wingbank": {"wingbank.com.kh"},
    "bakong": {"bakong.nbc.gov.kh", "nbc.gov.kh"},
    "khqr": {"bakong.nbc.gov.kh", "nbc.gov.kh"},
    "binance": {"binance.com"},
    "metamask": {"metamask.io"},
}

SUSPICIOUS_TLDS: set[str] = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "click",
    "zip",
    "mov",
    "icu",
    "vip",
    "cfd",
    "sbs",
    "buzz",
    "work",
    "rest",
    "fit",
    "loan",
    "cam",
}

URL_SHORTENERS: set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "rebrand.ly",
    "ow.ly",
    "buff.ly",
    "goo.gl",
    "tiny.cc",
    "s.id",
    "v.gd",
}

PHISHING_PATH_KEYWORDS: tuple[str, ...] = (
    "login",
    "verify",
    "verification",
    "auth",
    "signin",
    "sign-in",
    "account",
    "suspend",
    "unlock",
    "confirm",
    "premium",
    "gift",
    "claim",
    "airdrop",
    "vote",
    "contest",
    "wallet",
    "seed",
    "recovery",
    "otp",
    "code",
    "web-telegram",
)


@dataclass(slots=True)
class UrlScanResult:
    url: str
    domain: str
    risk_level: str  # SAFE | SUSPICIOUS | DANGEROUS
    score: int
    reasons_km: list[str] = field(default_factory=list)
    reasons_en: list[str] = field(default_factory=list)
    expanded_url: str | None = None
    whitelisted: bool = False

    def reasons(self, lang: str) -> list[str]:
        return self.reasons_km if lang == "km" else self.reasons_en


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_url(raw: str) -> str:
    cleaned = raw.strip().rstrip(".,;:!?)\"'”’>")
    if not re.match(r"^https?://", cleaned, re.IGNORECASE):
        cleaned = "https://" + cleaned
    return cleaned


def _domain_matches(host: str, trusted: str) -> bool:
    return host == trusted or host.endswith("." + trusted)


def _is_private_or_local_host(host: str) -> bool:
    if host in ("localhost", "127.0.0.1", "::1") or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


def extract_urls(text: str, extra_urls: Iterable[str] | None = None) -> list[str]:
    """Extract unique URLs from raw text and optional Telegram entity URLs."""
    found: list[str] = []
    seen: set[str] = set()

    def _add(candidate: str) -> None:
        normalized = _normalize_url(candidate)
        parsed = urlparse(normalized)
        if not parsed.netloc:
            return
        key = normalized.lower()
        if key not in seen:
            seen.add(key)
            found.append(normalized)

    if extra_urls:
        for u in extra_urls:
            if u:
                _add(u)

    if text:
        for match in URL_REGEX.finditer(text):
            token = match.group(0)
            # Ignore email addresses like user@domain.com
            start = match.start()
            if start > 0 and text[start - 1] == "@":
                continue
            _add(token)

    return found


class UrlScanner:
    """Heuristic + local DB + optional VirusTotal / Google Safe Browsing scanner."""

    def __init__(
        self,
        db: Database | None = None,
        virustotal_api_key: str = "",
        google_safe_browsing_key: str = "",
        enable_network: bool = True,
    ) -> None:
        self.db = db
        self.virustotal_api_key = virustotal_api_key
        self.google_safe_browsing_key = google_safe_browsing_key
        self.enable_network = enable_network

    async def scan(
        self,
        raw_url: str,
        whitelist_domains: Iterable[str] | None = None,
    ) -> UrlScanResult:
        url = _normalize_url(raw_url)
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().strip(".")
        path_and_query = f"{parsed.path}?{parsed.query}".lower()
        wl = {d.lower().lstrip("www.") for d in (whitelist_domains or []) if d}

        if not host:
            return UrlScanResult(
                url=url,
                domain="",
                risk_level="SUSPICIOUS",
                score=40,
                reasons_km=["ទម្រង់លីងមិនត្រឹមត្រូវ"],
                reasons_en=["Malformed URL"],
            )

        if any(_domain_matches(host, d) for d in wl):
            return UrlScanResult(
                url=url,
                domain=host,
                risk_level="SAFE",
                score=0,
                reasons_km=["Domain ស្ថិតក្នុង Whitelist របស់ Group"],
                reasons_en=["Domain is in the group's whitelist"],
                whitelisted=True,
            )

        score = 0
        reasons_km: list[str] = []
        reasons_en: list[str] = []
        expanded_url: str | None = None

        # 1. URL shortener detection & safe expansion
        if host in URL_SHORTENERS:
            score += 25
            reasons_km.append(f"ប្រើលីងបង្រួម ({host}) ដែលលាក់អាសយដ្ឋានពិតប្រាកដ")
            reasons_en.append(f"Uses URL shortener ({host}) which hides the real destination")
            if self.enable_network:
                expanded = await self._expand_short_url(url)
                if expanded and expanded != url:
                    expanded_url = expanded
                    exp_result = await self.scan(expanded, whitelist_domains=wl)
                    score = max(score, exp_result.score)
                    reasons_km.extend(exp_result.reasons_km)
                    reasons_en.extend(exp_result.reasons_en)
                    return UrlScanResult(
                        url=url,
                        domain=host,
                        risk_level=self._score_to_level(score),
                        score=min(100, score),
                        reasons_km=self._dedupe(reasons_km),
                        reasons_en=self._dedupe(reasons_en),
                        expanded_url=expanded_url,
                    )

        # 2. Local Scam Database check
        if self.db is not None:
            record = await self.db.lookup_scam(host)
            if record is not None:
                boost = 95 if record.verified else 75
                score = max(score, boost)
                reasons_km.append(
                    f"Domain នេះមានក្នុងបញ្ជីជនបោកប្រាស់ ({record.reports_count} របាយការណ៍): {record.reason or 'Scam/Phishing'}"
                )
                reasons_en.append(
                    f"Domain listed in scam database ({record.reports_count} reports): {record.reason or 'Scam/Phishing'}"
                )

        # 3. Official domain fast-path (still watch for credential @ spoofing)
        if "@" in parsed.netloc:
            score += 75
            reasons_km.append("មានសញ្ញា '@' ក្នុងលីង ដើម្បីបន្លំឈ្មោះគេហទំព័រ (URL Spoofing)")
            reasons_en.append("Contains '@' credential masking to spoof the real domain")

        is_official = any(_domain_matches(host, d) for d in OFFICIAL_DOMAINS) and "@" not in parsed.netloc
        if is_official and score == 0:
            return UrlScanResult(
                url=url,
                domain=host,
                risk_level="SAFE",
                score=0,
                reasons_km=["គេហទំព័រផ្លូវការដែលទុកចិត្តបាន"],
                reasons_en=["Recognized official domain"],
            )

        # 4. IP address URL check
        is_ip = False
        try:
            ipaddress.ip_address(host.strip("[]"))
            is_ip = True
        except ValueError:
            is_ip = False

        if is_ip:
            score += 55
            reasons_km.append("លីងប្រើ IP Address ផ្ទាល់ជំនួសឱ្យ Domain ផ្លូវការ")
            reasons_en.append("URL uses a raw IP address instead of a legitimate domain")

        # 5. Punycode / IDN Homograph attack
        if "xn--" in host:
            score += 60
            reasons_km.append("ប្រើអក្សរ Punycode (xn--) ដែលអាចបន្លំអក្សរស្រដៀងគេហទំព័រផ្លូវការ")
            reasons_en.append("Uses Punycode (IDN homograph) which can mimic legitimate domains")

        # 6. Brand impersonation / phishing keyword in non-official domain
        host_compact = host.replace(".", "").replace("-", "")
        for brand, allowed_domains in BRAND_TARGETS.items():
            if any(_domain_matches(host, d) for d in allowed_domains):
                continue
            brand_compact = brand.replace("-", "")
            if brand in host or brand_compact in host_compact:
                score += 75
                reasons_km.append(
                    f"បន្លំឈ្មោះម៉ាក/សេវាកម្ម '{brand}' លើ Domain មិនផ្លូវការ ({host})"
                )
                reasons_en.append(
                    f"Impersonates '{brand}' on an unofficial domain ({host})"
                )
                break

        # 7. Typosquatting check against core Telegram & bank domains
        labels = host.split(".")
        base_domain = ".".join(labels[-2:]) if len(labels) >= 2 else host
        core_targets = ("telegram.org", "fragment.com", "ababank.com")
        for target in core_targets:
            if base_domain != target and _levenshtein(base_domain, target) in (1, 2):
                score += 75
                reasons_km.append(f"ឈ្មោះ Domain ស្រដៀងនឹង {target} (Typosquatting Phishing)")
                reasons_en.append(f"Domain closely mimics {target} (typosquatting phishing)")
                break

        # 8. Suspicious TLD
        tld = labels[-1] if len(labels) >= 2 else ""
        if tld in SUSPICIOUS_TLDS:
            score += 25
            reasons_km.append(f"ប្រើកន្ទុយ Domain ហានិភ័យខ្ពស់ (.{tld})")
            reasons_en.append(f"Uses high-risk TLD (.{tld})")

        # 9. Excessive subdomains (e.g., telegram.org.verify.login.evil.com)
        if len(labels) >= 4 and not is_ip:
            score += 20
            reasons_km.append("មាន Subdomain ច្រើនជាន់ខុសប្រក្រតី ដើម្បីបន្លំភ្នែកអ្នកប្រើ")
            reasons_en.append("Has unusually deep subdomains often used to disguise phishing")

        # 10. Suspicious phishing path keywords on non-official domain
        matched_paths = [kw for kw in PHISHING_PATH_KEYWORDS if kw in path_and_query or kw in host]
        if matched_paths and not is_official:
            score += 20 if len(matched_paths) == 1 else 35
            joined = ", ".join(matched_paths[:3])
            reasons_km.append(f"មានពាក្យគន្លឹះ Phishing ក្នុងលីង ({joined})")
            reasons_en.append(f"Contains phishing-related keywords ({joined})")

        # 11. Direct APK/EXE download link
        if re.search(r"\.(apk|exe|scr|bat|msi|vbs|ps1)(?:$|\?)", parsed.path, re.IGNORECASE):
            score += 70
            reasons_km.append("លីងទាញយកឯកសារកម្មវិធីគ្រោះថ្នាក់ដោយផ្ទាល់ (APK/EXE)")
            reasons_en.append("Direct download link to an executable/APK file")

        # 12. Optional cloud threat intel APIs
        if self.enable_network:
            if self.virustotal_api_key:
                vt_hits = await self._check_virustotal_url(url)
                if vt_hits is not None and vt_hits > 0:
                    score = max(score, 90 if vt_hits >= 2 else 65)
                    reasons_km.append(f"VirusTotal រកឃើញថាគ្រោះថ្នាក់ដោយម៉ាស៊ីនស្កេន {vt_hits}")
                    reasons_en.append(f"Flagged by {vt_hits} VirusTotal security vendors")

            if self.google_safe_browsing_key:
                gsb_threats = await self._check_google_safe_browsing(url)
                if gsb_threats:
                    score = max(score, 95)
                    threats_str = ", ".join(gsb_threats)
                    reasons_km.append(f"Google Safe Browsing ព្រមាន៖ {threats_str}")
                    reasons_en.append(f"Google Safe Browsing alert: {threats_str}")

        final_score = min(100, score)
        return UrlScanResult(
            url=url,
            domain=host,
            risk_level=self._score_to_level(final_score),
            score=final_score,
            reasons_km=self._dedupe(reasons_km),
            reasons_en=self._dedupe(reasons_en),
            expanded_url=expanded_url,
        )

    @staticmethod
    def _score_to_level(score: int) -> str:
        if score >= 65:
            return "DANGEROUS"
        if score >= 30:
            return "SUSPICIOUS"
        return "SAFE"

    @staticmethod
    def _dedupe(items: list[str]) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for item in items:
            if item not in seen:
                seen.add(item)
                out.append(item)
        return out

    async def _expand_short_url(self, url: str) -> str | None:
        """Safely follow up to 3 redirects while blocking private/loopback IPs."""
        current = url
        try:
            async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
                for _ in range(3):
                    parsed = urlparse(current)
                    host = (parsed.hostname or "").lower()
                    if not host or _is_private_or_local_host(host):
                        return None
                    resp = await client.head(current, headers={"User-Agent": "MekongProtectionBot/1.0"})
                    if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                        loc = resp.headers["location"].strip()
                        if loc.startswith("/"):
                            current = f"{parsed.scheme}://{parsed.netloc}{loc}"
                        else:
                            current = loc
                    else:
                        break
            return current if current != url else None
        except Exception:
            return None

    async def _check_virustotal_url(self, url: str) -> int | None:
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.get(endpoint, headers={"x-apikey": self.virustotal_api_key})
                if resp.status_code != 200:
                    return None
                stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return int(stats.get("malicious", 0)) + int(stats.get("phishing", 0))
        except Exception:
            return None

    async def _check_google_safe_browsing(self, url: str) -> list[str]:
        endpoint = (
            "https://safebrowsing.googleapis.com/v4/threatMatches:find"
            f"?key={self.google_safe_browsing_key}"
        )
        payload = {
            "client": {"clientId": "mekong-protection-bot", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.post(endpoint, json=payload)
                if resp.status_code != 200:
                    return []
                matches = resp.json().get("matches", [])
                return sorted({m.get("threatType", "THREAT") for m in matches})
        except Exception:
            return []
