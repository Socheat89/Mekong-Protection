"""Unit tests for the Personal Account Auto-Shield (DM auto-delete, alert, & session monitor)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from bot.database import Database
from bot.scanners import FileScanner, ScamDetector, UrlScanner
from guardian.config import GuardianSettings
from guardian.session_monitor import SessionMonitor
from guardian.shield import TELEGRAM_SERVICE_USER_ID, PersonalShield


class FakeNotifier:
    def __init__(self) -> None:
        self.alerts: list[str] = []

    async def send_alert(self, html_text: str) -> bool:
        self.alerts.append(html_text)
        return True


class FakeTelethonClient:
    def __init__(self, authorizations_batches: list[list[SimpleNamespace]] | None = None) -> None:
        self.requests: list[object] = []
        self._batches = list(authorizations_batches or [])

    async def __call__(self, request: object):
        self.requests.append(request)
        req_name = type(request).__name__
        if req_name == "GetAuthorizationsRequest":
            batch = self._batches.pop(0) if self._batches else []
            return SimpleNamespace(authorizations=batch)
        return True


class FakeEvent:
    def __init__(
        self,
        *,
        text: str = "",
        file_name: str = "",
        mime_type: str = "",
        sender_id: int = 555001,
        sender_username: str = "hacker_xyz",
        first_name: str = "Unknown",
        is_contact: bool = False,
        is_bot: bool = False,
        entities: list[object] | None = None,
        client: FakeTelethonClient | None = None,
    ) -> None:
        doc = None
        if file_name or mime_type:
            doc = SimpleNamespace(
                mime_type=mime_type,
                attributes=[SimpleNamespace(file_name=file_name)] if file_name else [],
            )
        self.message = SimpleNamespace(
            raw_text=text,
            document=doc,
            entities=entities or [],
            file=SimpleNamespace(name=file_name) if file_name else None,
        )
        self._sender = SimpleNamespace(
            id=sender_id,
            username=sender_username,
            first_name=first_name,
            last_name="",
            contact=is_contact,
            bot=is_bot,
        )
        self.client = client or FakeTelethonClient()
        self.deleted = False

    async def get_sender(self):
        return self._sender

    async def delete(self):
        self.deleted = True


async def _make_shield(
    *,
    auto_delete: bool = True,
    auto_block_strangers: bool = False,
    trusted_user_ids: set[int] | None = None,
    lang: str = "km",
) -> tuple[PersonalShield, Database, FakeNotifier]:
    db = Database(":memory:", default_lang=lang)
    await db.init()
    settings = GuardianSettings(
        api_id=12345,
        api_hash="testhash",
        default_lang=lang,
        auto_delete=auto_delete,
        auto_block_strangers=auto_block_strangers,
        trusted_user_ids=trusted_user_ids or set(),
    )
    notifier = FakeNotifier()
    shield = PersonalShield(
        settings=settings,
        db=db,
        url_scanner=UrlScanner(db=db, enable_network=False),
        file_scanner=FileScanner(enable_network=False),
        scam_detector=ScamDetector(),
        notifier=notifier,
    )
    return shield, db, notifier


@pytest.mark.asyncio
async def test_apk_file_auto_deleted_and_warns_contact_compromised():
    shield, db, notifier = await _make_shield(auto_delete=True, auto_block_strangers=True)
    try:
        event = FakeEvent(
            text="មើលរូបការបងផង",
            file_name="Wedding_Photo.jpg.apk",
            mime_type="application/vnd.android.package-archive",
            sender_id=9001,
            sender_username="my_friend",
            first_name="Sokha",
            is_contact=True,
        )
        decision = await shield.handle_telethon_event(event)
        assert decision is not None
        assert decision.risk_level == "DANGEROUS"
        assert event.deleted is True
        # Contacts must NEVER be auto-blocked even when auto_block_strangers=True
        assert not event.client.requests
        assert len(notifier.alerts) == 1
        assert "បានលុបសារគ្រោះថ្នាក់ដោយស្វ័យប្រវត្តិ" in notifier.alerts[0]
        assert "អាចត្រូវបានគេ Hack" in notifier.alerts[0]
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_phishing_link_from_stranger_deleted_and_blocked():
    shield, db, notifier = await _make_shield(
        auto_delete=True, auto_block_strangers=True, lang="en"
    )
    try:
        event = FakeEvent(
            text="Verify your account now: https://telegram-verify-account.xyz/login",
            sender_id=8888,
            sender_username="fake_support",
            is_contact=False,
        )
        decision = await shield.handle_telethon_event(event)
        assert decision is not None
        assert decision.risk_level == "DANGEROUS"
        assert event.deleted is True
        assert any(type(req).__name__ == "BlockRequest" for req in event.client.requests)
        assert len(notifier.alerts) == 1
        assert "Auto-Deleted" in notifier.alerts[0]
        assert "auto-blocked" in notifier.alerts[0]
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_suspicious_zip_warns_without_deleting():
    shield, db, notifier = await _make_shield(auto_delete=True)
    try:
        event = FakeEvent(
            file_name="project_backup_2026.zip",
            mime_type="application/zip",
            sender_id=7771,
        )
        decision = await shield.handle_telethon_event(event)
        assert decision is not None
        assert decision.risk_level == "SUSPICIOUS"
        assert event.deleted is False
        assert len(notifier.alerts) == 1
        assert "ព្រមានសារគួរឱ្យសង្ស័យ" in notifier.alerts[0]
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_normal_dm_and_trusted_user_untouched():
    shield, db, notifier = await _make_shield(trusted_user_ids={4242})
    try:
        safe_event = FakeEvent(text="សួស្តីបង ថ្ងៃនេះញ៉ាំបាយនៅ?", sender_id=1010)
        res = await shield.handle_telethon_event(safe_event)
        assert res is not None and res.risk_level == "SAFE"
        assert safe_event.deleted is False
        assert not notifier.alerts

        trusted_event = FakeEvent(file_name="internal_build.apk", sender_id=4242)
        res_trusted = await shield.handle_telethon_event(trusted_event)
        assert res_trusted is None
        assert trusted_event.deleted is False
        assert not notifier.alerts
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_official_telegram_777000_login_alert_never_deleted():
    shield, db, notifier = await _make_shield(auto_delete=True)
    try:
        svc_event = FakeEvent(
            text="Login code: 54321. Do not give this code to anyone.",
            sender_id=TELEGRAM_SERVICE_USER_ID,
            first_name="Telegram",
        )
        await shield.handle_telethon_event(svc_event)
        assert svc_event.deleted is False
        assert len(notifier.alerts) == 1
        assert "Login Code" in notifier.alerts[0]
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_session_monitor_detects_and_auto_terminates_intruder():
    known = SimpleNamespace(
        hash=0,
        current=True,
        device_model="iPhone 16",
        platform="iOS",
        app_name="Telegram iOS",
        ip="1.2.3.4",
        country="Cambodia",
    )
    intruder = SimpleNamespace(
        hash=99887766,
        current=False,
        device_model="Chrome 130",
        platform="Windows",
        app_name="Telegram Web",
        ip="185.10.20.30",
        country="Unknown",
    )
    client = FakeTelethonClient(authorizations_batches=[[known], [known, intruder]])
    notifier = FakeNotifier()
    settings = GuardianSettings(
        api_id=12345,
        api_hash="testhash",
        default_lang="km",
        auto_terminate_unknown_sessions=True,
    )
    monitor = SessionMonitor(client=client, settings=settings, notifier=notifier)

    # First check initializes baseline
    assert await monitor.check_once() == []
    assert not notifier.alerts

    # Second check spots the intruder and terminates it
    found = await monitor.check_once()
    assert len(found) == 1
    assert any(type(r).__name__ == "ResetAuthorizationRequest" for r in client.requests)
    assert len(notifier.alerts) == 1
    assert "Chrome 130" in notifier.alerts[0]
    assert "ផ្ដាច់ Session" in notifier.alerts[0]
