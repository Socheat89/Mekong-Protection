"""Unit tests for SQLite persistence layer."""

import pytest

from bot.database import Database


@pytest.mark.asyncio
async def test_user_and_audit_persistence():
    db = Database(":memory:", default_lang="km")
    await db.init()
    try:
        lang = await db.get_user_lang(1001)
        assert lang == "km"

        await db.set_user_lang(1001, "en")
        assert await db.get_user_lang(1001) == "en"

        await db.save_audit_result(1001, 85, {"two_fa": True, "phone_privacy": True})
        user = await db.ensure_user(1001, "alice")
        assert user["audit_score"] == 85
        assert user["username"] == "alice"
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_group_settings_and_scam_reports():
    db = Database(":memory:", default_lang="km")
    await db.init()
    try:
        grp = await db.get_group(-10012345, "Test Security Group")
        assert grp.anti_phishing is True
        assert grp.action_mode == "delete_warn"

        grp = await db.update_group_setting(-10012345, "action_mode", "mute")
        grp = await db.update_group_setting(-10012345, "whitelist_domains", ["example.org"])
        assert grp.action_mode == "mute"
        assert grp.whitelist_domains == ["example.org"]

        rec1 = await db.report_scam("@bad_scammer", "OTP theft", reported_by=1001)
        assert rec1.reports_count == 1
        assert rec1.verified is False

        rec2 = await db.report_scam("bad_scammer", "Second report", reported_by=1002)
        assert rec2.reports_count == 2

        verified = await db.verify_scam("@bad_scammer", True)
        assert verified is not None and verified.verified is True

        await db.log_scan(-10012345, 1001, "url", "https://evil.xyz", "DANGEROUS", 90)
        stats = await db.get_stats()
        assert stats["groups"] == 1
        assert stats["verified_scams"] == 1
        assert stats["dangerous_scans"] == 1
    finally:
        await db.close()
