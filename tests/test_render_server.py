"""Integration tests for the unified Render HTTP healthcheck & webhook server."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import httpx
import pytest
import tornado.httpserver
import tornado.netutil

from bot.render_server import make_tornado_app


@pytest.mark.asyncio
async def test_health_and_webhook_endpoints():
    queue: asyncio.Queue = asyncio.Queue()
    fake_ptb = SimpleNamespace(bot=None, update_queue=queue)
    state = {"bot_active": True, "guardian_active": True}

    app = make_tornado_app(ptb_app=fake_ptb, secret_token="super-secret-123", state=state)
    sockets = tornado.netutil.bind_sockets(0, address="127.0.0.1")
    port = sockets[0].getsockname()[1]
    server = tornado.httpserver.HTTPServer(app)
    server.add_sockets(sockets)

    base = f"http://127.0.0.1:{port}"
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            # 1. Health endpoints
            r_health = await client.get(f"{base}/health")
            assert r_health.status_code == 200
            body = r_health.json()
            assert body["status"] == "ok"
            assert body["bot_active"] is True
            assert body["guardian_active"] is True

            r_root = await client.get(f"{base}/")
            assert r_root.status_code == 200

            # 2. Webhook rejects missing/wrong secret token
            r_forbid = await client.post(
                f"{base}/webhook",
                json={"update_id": 100},
                headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"},
            )
            assert r_forbid.status_code == 403
            assert queue.empty()

            # 3. Webhook accepts valid secret token and enqueues Update
            r_ok = await client.post(
                f"{base}/webhook",
                json={"update_id": 123456},
                headers={"X-Telegram-Bot-Api-Secret-Token": "super-secret-123"},
            )
            assert r_ok.status_code == 200
            assert r_ok.json()["ok"] is True
            queued_update = await asyncio.wait_for(queue.get(), timeout=2.0)
            assert queued_update.update_id == 123456
    finally:
        server.stop()
        await server.close_all_connections()


@pytest.mark.asyncio
async def test_application_post_init_initializes_services_and_db(monkeypatch):
    from pathlib import Path
    from bot.config import Settings
    from bot.main import build_application

    app = build_application(Settings(bot_token="123456:TESTTOKEN", db_path=Path(":memory:")))

    async def fake_set_my_commands(*args, **kwargs):
        return True

    monkeypatch.setattr(type(app.bot), "set_my_commands", fake_set_my_commands)

    assert "services" not in app.bot_data
    assert app.post_init is not None
    await app.post_init(app)
    assert "services" in app.bot_data
    svc = app.bot_data["services"]
    assert await svc.db.get_user_lang(999) == "km"

    assert app.post_shutdown is not None
    await app.post_shutdown(app)
