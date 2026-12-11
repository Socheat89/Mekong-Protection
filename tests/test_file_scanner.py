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
async def test_plain_archive_is_suspicious_while_lure_and_payload_zips_are_dangerous():
    import io
    import zipfile

    scanner = FileScanner(enable_network=False)

    # Neutral plain archive -> SUSPICIOUS (warns, does not auto-delete)
    res_plain = await scanner.scan("project_backup_2026.zip", mime_type="application/zip")
    assert res_plain.risk_level == "SUSPICIOUS"
    assert 30 <= res_plain.score < 65

    # Real-world Khmer official-announcement malware ZIP -> DANGEROUS (auto-deleted!)
    res_khmer = await scanner.scan(
        "សេចក្តីជូនដំណឹងទា_ឆ្នាំ_២០២៧_08.zip",
        mime_type="application/zip",
        is_forwarded_from_deleted=True,
    )
    assert res_khmer.risk_level == "DANGEROUS"
    assert res_khmer.score >= 90

    # Neutral ZIP forwarded from Deleted Account -> DANGEROUS
    res_del = await scanner.scan(
        "files_01.zip",
        mime_type="application/zip",
        is_forwarded_from_deleted=True,
    )
    assert res_del.risk_level == "DANGEROUS"
    assert res_del.score >= 70

    # ZIP containing hidden executable payload inside -> DANGEROUS (98)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("readme.txt", "hello")
        zf.writestr("announcement.pdf.exe", "MZ_FAKE_PAYLOAD")
    res_inner = await scanner.scan(
        "archive.zip",
        mime_type="application/zip",
        file_bytes=buf.getvalue(),
    )
    assert res_inner.risk_level == "DANGEROUS"
    assert res_inner.score >= 95
    assert any("announcement.pdf.exe" in r for r in res_inner.reasons("en"))
