"""Unit tests for the file & document malware scanner."""

import pytest

from bot.scanners.file_scanner import FileScanner


@pytest.mark.asyncio
async def test_clean_pdf_is_safe():
    scanner = FileScanner(enable_network=False)
    res = await scanner.scan("report_2026.pdf", mime_type="application/pdf")
    assert res.risk_level == "SAFE"
    assert res.score == 0


@pytest.mark.asyncio
async def test_apk_and_double_extension_dangerous():
    scanner = FileScanner(enable_network=False)
    res_apk = await scanner.scan("Wedding_Invitation.apk")
    assert res_apk.risk_level == "DANGEROUS"
    assert res_apk.score >= 80

    res_double = await scanner.scan("photo.jpg.apk")
    assert res_double.risk_level == "DANGEROUS"
    assert res_double.score >= 95
    assert len(res_double.reasons("km")) >= 2


@pytest.mark.asyncio
async def test_rlo_unicode_spoofing_detected():
    scanner = FileScanner(enable_network=False)
    spoofed_name = "invoice_\u202egpj.exe"
    res = await scanner.scan(spoofed_name)
    assert res.risk_level == "DANGEROUS"
    assert res.score >= 95


@pytest.mark.asyncio
async def test_mime_mismatch_detected():
    scanner = FileScanner(enable_network=False)
    res = await scanner.scan(
        "salary_slip.pdf",
        mime_type="application/vnd.android.package-archive",
    )
    assert res.risk_level == "DANGEROUS"
    assert res.score >= 90


@pytest.mark.asyncio
async def test_archive_with_lure_is_suspicious():
    scanner = FileScanner(enable_network=False)
    res = await scanner.scan("telegram_premium_gift.zip", mime_type="application/zip")
    assert res.risk_level == "SUSPICIOUS"
    assert 30 <= res.score < 65
