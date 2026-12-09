"""Local-only lockdown (bot_shell/lockdown.py, the user's request 2026-10-02): off by default, kept
in the encrypted profile and honoured at the next start, switched on the PC only, listeners told
(a failing one never undoes the switch), and each refusal a plain, keyed message. The egress
paths' own refusals are tested in test_lockdown_egress.py."""

from __future__ import annotations

import asyncio

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell import lockdown
from bot_shell.secure_store import EncryptedStore
from bot_shell.web import ORIGIN, create_app
from tests.security.test_desktop_control import unlock


@pytest.fixture
def made(tmp_path):
    key = AESGCM.generate_key(bit_length=256)
    store = EncryptedStore(tmp_path / "lock.enc", key)
    yield store
    lockdown._active = False  # Process-wide state: never leak into another test.
    lockdown._listeners.clear()


def test_off_by_default_switched_on_the_pc_only_and_kept_for_the_next_start(made):
    app = create_app(made, "key")
    with TestClient(app, base_url=ORIGIN) as client:
        assert client.post("/api/lockdown", json={"on": True}).status_code in {401, 403}
        headers = unlock(client)
        assert client.get("/api/state").json()["local_lockdown"] is False
        assert lockdown.active() is False
        for bad in ({}, {"on": "yes"}, {"on": True, "extra": 1}):
            assert client.post("/api/lockdown", json=bad, headers=headers).status_code == 400
        view = client.post("/api/lockdown", json={"on": True}, headers=headers).json()
        assert view == {"local_lockdown": True} and lockdown.active()
        assert client.get("/api/state").json()["local_lockdown"] is True
    lockdown._active = False  # As after a restart: only the saved choice remains.
    create_app(made, "key")
    assert lockdown.active() is True  # Honoured before anything connects.
    restarted = create_app(made, "key")
    with TestClient(restarted, base_url=ORIGIN) as client:
        headers = unlock(client)
        view = client.post("/api/lockdown", json={"on": False}, headers=headers).json()
        assert view == {"local_lockdown": False}
    assert lockdown.saved(made) is False


async def test_listeners_follow_and_a_failing_one_never_undoes_the_switch(made):
    seen: list[bool] = []

    async def services(on: bool) -> None:
        seen.append(on)

    def broken(on: bool) -> None:
        raise RuntimeError("compose stop failed")

    remove = lockdown.on_change(services)
    lockdown.on_change(broken)
    view = await lockdown.change(made, True)
    assert seen == [True] and lockdown.active()
    assert view["local_lockdown"] is True and view["problems"] == ["compose stop failed"]
    remove()
    await lockdown.change(made, False)
    assert seen == [True]  # Removed: not told again.


async def test_a_quick_on_then_off_runs_their_listeners_in_turn_never_interleaved(made):
    seen: list[str] = []
    stopped = asyncio.Event()

    async def services(on: bool) -> None:
        seen.append(f"start {on}")
        if on:
            await stopped.wait()  # Stopping the private web stack takes a while.
        seen.append(f"end {on}")

    lockdown.on_change(services)
    turning_on = asyncio.create_task(lockdown.change(made, True))
    await asyncio.sleep(0)
    assert lockdown.active() and seen == ["start True"]  # In force at once.
    turning_off = asyncio.create_task(lockdown.change(made, False))
    await asyncio.sleep(0)
    assert not lockdown.active() and seen == ["start True"]  # Its listeners wait their turn.
    stopped.set()
    await asyncio.gather(turning_on, turning_off)
    assert seen == ["start True", "end True", "start False", "end False"]
    assert lockdown.saved(made) is False


@pytest.mark.parametrize("feature", sorted(lockdown.REFUSALS))
def test_each_refusal_is_keyed_and_says_lockdown_is_on(made, feature):
    lockdown.refuse(feature)  # Off: nothing.
    lockdown._active = True
    with pytest.raises(lockdown.LockdownError) as refused:
        lockdown.refuse(feature)
    assert "Local-only lockdown is on" in str(refused.value)
    assert refused.value.key == f"lockdown.{feature}" and refused.value.code == "local_lockdown"


def test_a_refusal_reaches_the_page_with_its_code_and_key(made):
    app = create_app(made, "key")

    @app.get("/api/test-lockdown-refusal")
    async def probe() -> dict:
        lockdown.refuse("downloads")
        return {}

    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        client.post("/api/lockdown", json={"on": True}, headers=headers)
        refused = client.get("/api/test-lockdown-refusal", headers=headers)
        body = refused.json()
        assert refused.status_code >= 400 and body["code"] == "local_lockdown"
        assert body["key"] == "lockdown.downloads" and "downloads are off" in body["detail"]
