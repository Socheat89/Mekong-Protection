"""Unit tests for the URL & phishing scanner."""

import pytest

from bot.database import Database
from bot.scanners.url_scanner import UrlScanner, extract_urls


def test_extract_urls_and_ignore_emails():
    text = "Contact support@example.com or visit https://t.me/test and fake-tg.xyz/login!"
    urls = extract_urls(text, extra_urls=["https://hidden-phish.top/verify"])
    assert "https://hidden-phish.top/verify" in urls
    assert "https://t.me/test" in urls
    assert "https://fake-tg.xyz/login" in urls
    assert all("example.com" not in u for u in urls)


@pytest.mark.asyncio
async def test_official_domains_are_safe():
    scanner = UrlScanner(enable_network=False)
    for url in (
        "https://telegram.org/faq",
        "https://t.me/telegram",
        "https://www.ababank.com/en/",
        "https://www.acledabank.com.kh/",
    ):
        res = await scanner.scan(url)
        assert res.risk_level == "SAFE", f"Expected SAFE for {url}, got {res}"
        assert res.score == 0


@pytest.mark.asyncio
async def test_telegram_and_bank_phishing_detected():
    scanner = UrlScanner(enable_network=False)
    phishing_urls = [
        "https://telegram-verify-account.xyz/login",
        "https://telgram.org/auth",
        "https://ababank-khqr-verify.top/confirm",
        "http://45.12.34.56/telegram/login",
        "https://telegram.org@evil-stealer.xyz/otp",
        "https://xn--telegrm-9za.com/verify",
        "https://random-cdn.site/downloads/telegram_update.apk",
    ]
    for url in phishing_urls:
        res = await scanner.scan(url)
        assert res.risk_level == "DANGEROUS", f"Expected DANGEROUS for {url}, got {res}"
        assert res.score >= 65
        assert res.reasons("km")
        assert res.reasons("en")


@pytest.mark.asyncio
async def test_whitelist_overrides_group_blocks():
    scanner = UrlScanner(enable_network=False)
    res = await scanner.scan("https://portal.mycompany.xyz/login", whitelist_domains=["mycompany.xyz"])
    assert res.risk_level == "SAFE"
    assert res.whitelisted is True


@pytest.mark.asyncio
async def test_local_scam_db_flags_domain():
    db = Database(":memory:")
    await db.init()
    try:
        await db.report_scam("evil-contest.com", "Fake vote phishing", reported_by=101, verified=True)
        scanner = UrlScanner(db=db, enable_network=False)
        res = await scanner.scan("https://evil-contest.com/vote/123")
        assert res.risk_level == "DANGEROUS"
        assert res.score >= 90
    finally:
        await db.close()
