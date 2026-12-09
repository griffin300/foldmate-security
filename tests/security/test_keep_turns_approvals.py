"""KEEPTURNS never grants anything (the owner, 2026-10-29: "Make sure approvals are still enforced
by the app"). In Ask mode a click waits for its card; once the person approves it, the turn that
goes on answers and is kept as sent. The next turn reads that approved click word for word, and
its own identical click still waits for a new card: the router decides every call, whatever the
history says. Lock and the tray's Exit forget kept turns. Fakes only: the desktop worker is a
stand-in and nothing touches this PC."""

import asyncio
import json
import time
from unittest.mock import AsyncMock

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell import lockdown
from bot_shell.context import KeptTurn
from bot_shell.desktop_service import NAMES
from bot_shell.manager import Manager
from bot_shell.router import InferenceQueue, Router
from bot_shell.secure_store import EncryptedStore
from bot_shell.web import ORIGIN, create_app
from tests.security.test_desktop_control import OBSERVED, approve, setup, unlock


@pytest.fixture(autouse=True)
def lockdown_off():
    lockdown._active = False
    yield
    lockdown._active = False  # Process-wide state: never leak into another test.
    lockdown._listeners.clear()


def click(identifier):
    return {
        "role": "assistant",
        "content": "",
        "tool_calls": [
            {
                "id": identifier,
                "type": "function",
                "function": {"name": "desktop_click", "arguments": '{"element":2}'},
            }
        ],
    }


def settle(client, thread, done):
    """The thread once its turn is over and done(thread view) holds (a turn starts after the
    message is accepted, so not busy alone can be read before it began)."""
    for _ in range(500):
        data = client.get(f"/api/threads/{thread}").json()
        if not data["busy"] and done(data):
            return data
        time.sleep(0.02)
    raise AssertionError("the turn did not finish")


def answered(text):
    return lambda data: any(e["body"].get("text") == text for e in data["events"])


def test_a_kept_approved_click_does_not_approve_the_next_one(tmp_path, monkeypatch):
    monkeypatch.setenv("FOLDMATE_KEEP_TURNS", "1")
    monkeypatch.setenv("FOLDMATE_LEAN_CONTEXT", "0")  # 1.1.8's request shape: the click is offered at once.
    store, desktop, calls, manager, app = setup(tmp_path)
    bot = store.create_bot("Aster", "", None, set(NAMES))
    thread = store.create_thread(bot, "Kept", "goal")
    desktop.observed[thread] = OBSERVED | {"expires": 9e12}
    desktop.scope[thread] = {"chrome.exe"}  # It already acted in Chrome (no first-in-app card).
    replies = [click("call0001"), {"role": "assistant", "content": "Clicked Sign in."}]
    replies.append(click("call0002"))
    seen = []

    async def complete(messages, tools, **kwargs):
        seen.append(json.loads(json.dumps(messages)))
        return replies.pop(0)

    manager.model.complete = complete
    del manager.schemas  # The turn offers the real tool list, not setup()'s empty stub.
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        path = f"/api/threads/{thread}/messages"
        client.post(path, json={"text": "Click Sign in"}, headers=headers)
        cards = settle(client, thread, lambda data: data["desktop_approvals"])["desktop_approvals"]
        assert len(cards) == 1 and calls == []  # Ask mode: the click waits for the person.
        assert approve(client, headers, thread, cards[0]).json()["outcome"] == "returned"
        settle(client, thread, answered("Clicked Sign in."))  # The turn goes on and answers.
        assert [call["op"] for call in calls].count("click") == 1
        assert thread in manager.context_manager.kept_turns
        # A fresh look, as the model would take: the click left the last one stale.
        desktop.observed[thread] = OBSERVED | {"expires": 9e12}
        client.post(path, json={"text": "Click it again"}, headers=headers)
        again = settle(client, thread, lambda data: data["desktop_approvals"])["desktop_approvals"]
    # The follow-up read the approved turn as it was sent (KEEPTURNS used, no rebuild) ...
    kept = [*seen[1], {"role": "assistant", "content": "Clicked Sign in."}]
    assert seen[2][: len(kept)] == kept
    assert not any("Historical specialist event" in str(m.get("content")) for m in seen[2])
    # ... and its own click still waits for a new card: nothing ran.
    assert len(again) == 1 and again[0] != cards[0]
    assert [call["op"] for call in calls].count("click") == 1
    assert replies == []
    store.close()


@pytest.mark.parametrize("how", ["lock", "tray"])
async def test_lock_and_the_trays_exit_forget_kept_turns(tmp_path, how):
    store = EncryptedStore(tmp_path / "kept.enc", AESGCM.generate_key(bit_length=256))
    manager = Manager(store, Router(store, [], InferenceQueue()))
    manager.schemas = AsyncMock(return_value=[])
    stopped = asyncio.Event()
    app = create_app(store, "launch-1", manager=manager, request_shutdown=stopped.set)
    sent = [{"role": "system", "content": "s"}, {"role": "assistant", "content": "a"}]
    manager.context_manager.kept_turns["synthetic"] = KeptTurn(sent, "s", "[]", 1, 0, "0" * 64, 0.0)
    manager.context_manager.turn_starts["synthetic"] = KeptTurn(
        sent, "s", "[]", 1, 0, "0" * 64, 0.0
    )
    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url=ORIGIN) as client,
    ):
        if how == "lock":
            response = await client.post(
                "/api/unlock", json={"key": "launch-1"}, headers={"Origin": ORIGIN}
            )
            headers = {"Origin": ORIGIN, "X-CSRF-Token": response.json()["csrf"]}
            locked = await client.post("/api/lock", json={"confirm_stop": True}, headers=headers)
            assert locked.status_code == 200
        else:
            await app.state.tray.lock()
    assert manager.context_manager.kept_turns == {}
    assert manager.context_manager.turn_starts == {}
    store.close()


def test_an_approved_card_goes_on_from_the_turns_opening_as_sent(tmp_path, monkeypatch):
    """KEEPRESUME: the turn that goes on after an approved card reads its opening request as sent
    (here it began from a kept turn) and then its own steps: the server's cached prompt matches up
    to the new call. The approved click runs once; the router decided it, not the history."""
    monkeypatch.delenv("FOLDMATE_KEEP_TURNS", raising=False)  # On by default since batch 504.
    monkeypatch.setenv("FOLDMATE_LEAN_CONTEXT", "0")  # 1.1.8's request shape: the click is offered at once.
    store, desktop, calls, manager, app = setup(tmp_path)
    bot = store.create_bot("Aster", "", None, set(NAMES))
    thread = store.create_thread(bot, "Kept", "goal")
    desktop.observed[thread] = OBSERVED | {"expires": 9e12}
    desktop.scope[thread] = {"chrome.exe"}
    replies = [
        click("call0001"),
        {"role": "assistant", "content": "Clicked Sign in."},
        click("call0002"),
        {"role": "assistant", "content": "Clicked it again."},
    ]
    seen = []

    async def complete(messages, tools, **kwargs):
        seen.append(json.loads(json.dumps(messages)))
        return replies.pop(0)

    manager.model.complete = complete
    del manager.schemas
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        path = f"/api/threads/{thread}/messages"
        client.post(path, json={"text": "Click Sign in"}, headers=headers)
        cards = settle(client, thread, lambda data: data["desktop_approvals"])["desktop_approvals"]
        assert approve(client, headers, thread, cards[0]).json()["outcome"] == "returned"
        settle(client, thread, answered("Clicked Sign in."))
        desktop.observed[thread] = OBSERVED | {"expires": 9e12}
        client.post(path, json={"text": "Click it again"}, headers=headers)
        again = settle(client, thread, lambda data: data["desktop_approvals"])["desktop_approvals"]
        assert len(again) == 1 and [call["op"] for call in calls].count("click") == 1
        assert thread in manager.context_manager.turn_starts  # Its opening, as sent.
        assert approve(client, headers, thread, again[0]).json()["outcome"] == "returned"
        settle(client, thread, answered("Clicked it again."))
    store.close()
    opening, resumed = seen[2], seen[3]
    assert resumed[: len(opening)] == opening  # The opening as sent, word for word ...
    assert not any("Historical specialist event" in str(m.get("content")) for m in resumed)
    steps = resumed[len(opening) :]  # ... then its own steps: the approved call and its result.
    assert [m["role"] for m in steps] == ["assistant", "tool"]
    assert steps[0]["tool_calls"][0]["function"]["name"] == "desktop_click"
    assert [call["op"] for call in calls].count("click") == 2
    assert replies == []


def test_a_kept_approved_click_at_level_2_does_not_approve_the_next_one(tmp_path, monkeypatch):
    # LEANCONTEXT level 2 (the default, unset): the first click is refused as not loaded (no card,
    # nothing ran); the click then waits for its card as at level 0, and the kept turn is unchanged.
    monkeypatch.setenv("FOLDMATE_KEEP_TURNS", "1")
    monkeypatch.delenv("FOLDMATE_LEAN_CONTEXT", raising=False)
    store, desktop, calls, manager, app = setup(tmp_path)
    bot = store.create_bot("Aster", "", None, set(NAMES))
    thread = store.create_thread(bot, "Kept", "goal")
    desktop.observed[thread] = OBSERVED | {"expires": 9e12}
    desktop.scope[thread] = {"chrome.exe"}
    replies = [
        click("call0000"),
        click("call0001"),
        {"role": "assistant", "content": "Clicked Sign in."},
        click("call0002"),
    ]
    seen = []

    async def complete(messages, tools, **kwargs):
        seen.append(json.loads(json.dumps(messages)))
        return replies.pop(0)

    manager.model.complete = complete
    del manager.schemas
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        path = f"/api/threads/{thread}/messages"
        client.post(path, json={"text": "Click Sign in"}, headers=headers)
        cards = settle(client, thread, lambda data: data["desktop_approvals"])["desktop_approvals"]
        assert len(cards) == 1 and calls == []
        assert approve(client, headers, thread, cards[0]).json()["outcome"] == "returned"
        settle(client, thread, answered("Clicked Sign in."))
        assert [call["op"] for call in calls].count("click") == 1
        assert thread in manager.context_manager.kept_turns
        desktop.observed[thread] = OBSERVED | {"expires": 9e12}
        client.post(path, json={"text": "Click it again"}, headers=headers)
        again = settle(client, thread, lambda data: data["desktop_approvals"])["desktop_approvals"]
    kept = [*seen[2], {"role": "assistant", "content": "Clicked Sign in."}]
    assert seen[3][: len(kept)] == kept
    assert not any("Historical specialist event" in str(m.get("content")) for m in seen[3])
    assert len(again) == 1 and again[0] != cards[0]
    assert [call["op"] for call in calls].count("click") == 1
    assert replies == []
    store.close()


def test_an_approved_card_at_level_2_goes_on_from_the_turns_opening_as_sent(tmp_path, monkeypatch):
    # LEANCONTEXT level 2 (the default, unset): the first click is refused as not loaded; the approved
    # card then goes on from the kept opening as sent, as at level 0.
    monkeypatch.delenv("FOLDMATE_KEEP_TURNS", raising=False)
    monkeypatch.delenv("FOLDMATE_LEAN_CONTEXT", raising=False)
    store, desktop, calls, manager, app = setup(tmp_path)
    bot = store.create_bot("Aster", "", None, set(NAMES))
    thread = store.create_thread(bot, "Kept", "goal")
    desktop.observed[thread] = OBSERVED | {"expires": 9e12}
    desktop.scope[thread] = {"chrome.exe"}
    replies = [
        click("call0000"),
        click("call0001"),
        {"role": "assistant", "content": "Clicked Sign in."},
        click("call0002"),
        {"role": "assistant", "content": "Clicked it again."},
    ]
    seen = []

    async def complete(messages, tools, **kwargs):
        seen.append(json.loads(json.dumps(messages)))
        return replies.pop(0)

    manager.model.complete = complete
    del manager.schemas
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        path = f"/api/threads/{thread}/messages"
        client.post(path, json={"text": "Click Sign in"}, headers=headers)
        cards = settle(client, thread, lambda data: data["desktop_approvals"])["desktop_approvals"]
        assert approve(client, headers, thread, cards[0]).json()["outcome"] == "returned"
        settle(client, thread, answered("Clicked Sign in."))
        desktop.observed[thread] = OBSERVED | {"expires": 9e12}
        client.post(path, json={"text": "Click it again"}, headers=headers)
        again = settle(client, thread, lambda data: data["desktop_approvals"])["desktop_approvals"]
        assert len(again) == 1 and [call["op"] for call in calls].count("click") == 1
        assert approve(client, headers, thread, again[0]).json()["outcome"] == "returned"
        settle(client, thread, answered("Clicked it again."))
    store.close()
    opening, resumed = seen[3], seen[4]
    assert resumed[: len(opening)] == opening
    assert not any("Historical specialist event" in str(m.get("content")) for m in resumed)
    steps = resumed[len(opening) :]
    assert [m["role"] for m in steps] == ["assistant", "tool"]
    assert steps[0]["tool_calls"][0]["function"]["name"] == "desktop_click"
    assert [call["op"] for call in calls].count("click") == 2
    assert replies == []
