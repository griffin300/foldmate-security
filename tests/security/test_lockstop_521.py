"""LOCKSTOP (the Mac session's finding, 2026-10-31): a direct PC command (desktop_command waiting
for its script) isn't a managed job, so turning lockdown on, Lock & stop, and the tray's Lock and
Exit (command_jobs.stop_all_now() only) left it running to its timeout. Each now also stops the
commands running now (Desktop.stop_commands_now, as a Wallet unlock already did). Since 520 a
stopped command keeps its Undo journal. Recorded stops only; no PowerShell runs."""

from __future__ import annotations

import contextlib

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell import lockdown
from bot_shell.secure_store import EncryptedStore
from bot_shell.web import ORIGIN, create_app


@pytest.fixture(autouse=True)
def lockdown_off():
    lockdown._active = False
    yield
    lockdown._active = False
    lockdown._listeners.clear()


def host(tmp_path, monkeypatch):
    from bot_shell.desktop_service import Desktop
    from bot_shell.manager import Manager
    from bot_shell.router import InferenceQueue, Router

    stops: list[str] = []
    monkeypatch.setattr(Desktop, "stop_commands_now", lambda self: stops.append("direct"))
    store = EncryptedStore(tmp_path / "state.enc", AESGCM.generate_key(bit_length=256))
    manager = Manager(store, Router(store, [], InferenceQueue()))
    desktop = Desktop(store)
    monkeypatch.setattr(desktop.command_jobs, "stop_all_now", lambda: stops.append("jobs"))
    app = create_app(store, "key", manager=manager, desktop=desktop, request_shutdown=lambda: None)
    return store, app, stops


def sign_in(client) -> dict[str, str]:
    csrf = client.post("/api/unlock", json={"key": "key"}, headers={"Origin": ORIGIN}).json()[
        "csrf"
    ]
    return {"Origin": ORIGIN, "X-CSRF-Token": csrf}


def test_lockdown_on_stops_the_direct_commands_too(tmp_path, monkeypatch):
    store, app, stops = host(tmp_path, monkeypatch)
    with TestClient(app, base_url=ORIGIN) as client:
        headers = sign_in(client)
        stops.clear()
        assert client.post("/api/lockdown", json={"on": True}, headers=headers).status_code == 200
        assert "direct" in stops and "jobs" in stops
        stops.clear()
        assert client.post("/api/lockdown", json={"on": False}, headers=headers).status_code == 200
        assert stops == []  # Turning it off stops nothing.
    store.close()


def test_lock_and_stop_stops_the_direct_commands_too(tmp_path, monkeypatch):
    store, app, stops = host(tmp_path, monkeypatch)
    with TestClient(app, base_url=ORIGIN) as client:
        headers = sign_in(client)
        stops.clear()
        locked = client.post("/api/lock", json={"confirm_stop": True}, headers=headers)
        assert locked.status_code == 200
        assert "direct" in stops and "jobs" in stops
    store.close()


@pytest.mark.parametrize("action", ["lock", "quit"])
def test_the_trays_lock_and_exit_stop_the_direct_commands_too(tmp_path, monkeypatch, action):
    store, app, stops = host(tmp_path, monkeypatch)
    with TestClient(app, base_url=ORIGIN) as client:
        sign_in(client)
        stops.clear()
        # A later step may be refused in this embedded host (no backend to shut down); the
        # stops come first either way.
        with contextlib.suppress(Exception):
            client.portal.call(getattr(app.state.tray, action))
        assert "direct" in stops and "jobs" in stops
    store.close()
