"""Unit tests for social-engineering scam analysis and impersonator detection."""

from bot.scanners.scam_detector import ScamDetector


def test_khmer_and_english_otp_scam_detected():
    detector = ScamDetector()

    res_km = detector.analyze_message("សួស្តីបង ជួយផ្ញើលេខកូដ 5 ខ្ទង់ Telegram មកខ្ញុំបន្តិចបានអត់?")
    assert res_km.risk_level == "DANGEROUS"
    assert "otp_theft" in res_km.matched_codes

    res_en = detector.analyze_message("Please send me the 5-digit Telegram login code right now")
    assert res_en.risk_level == "DANGEROUS"
    assert "otp_theft" in res_en.matched_codes


def test_vote_and_suspension_scams_with_url():
    detector = ScamDetector()

    res_vote = detector.analyze_message("ជួយបោះឆ្នោតឱ្យក្មួយខ្ញុំផងបង ចុចលីងនេះ", has_url=True)
    assert res_vote.risk_level == "DANGEROUS"
    assert "fake_vote" in res_vote.matched_codes

    res_susp = detector.analyze_message(
        "Your Telegram account will be suspended within 24 hours. Verify your account immediately!",
        has_url=True,
    )
    assert res_susp.risk_level == "DANGEROUS"
    assert "fake_suspension" in res_susp.matched_codes


def test_normal_conversation_is_safe():
    detector = ScamDetector()
    res = detector.analyze_message("សួស្តីអ្នកទាំងអស់គ្នា ថ្ងៃនេះប្រជុំម៉ោង 3 រសៀលណា!")
    assert res.risk_level == "SAFE"
    assert res.score == 0


def test_group_admin_impersonation_and_homoglyphs():
    detector = ScamDetector()
    admins = [("Sokha Admin", "sokha_official")]

    # Exact display name impersonation
    res1 = detector.detect_impersonator("Sokha Admin", "random_scammer", admins)
    assert res1.is_impersonator is True

    # Cyrillic homoglyph 'а' and 'о' impersonation
    res2 = detector.detect_impersonator("S\u043ekh\u0430 \u0410dmin", "fake123", admins)
    assert res2.is_impersonator is True

    # Typosquatted username
    res3 = detector.detect_impersonator("Random User", "sokha_officia1", admins)
    assert res3.is_impersonator is True

    # Fake Telegram Support
    res4 = detector.detect_impersonator("Telegram Support", "tg_help_desk", admins)
    assert res4.is_impersonator is True

    # Legitimate normal member
    res5 = detector.detect_impersonator("Dara Chan", "dara_chan99", admins)
    assert res5.is_impersonator is False
