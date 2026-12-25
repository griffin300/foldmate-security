"""Per-conversation approval modes. Mocked helpers only; nothing touches this PC or network."""

import json
import time

import pytest
import respx
from fastapi.testclient import TestClient

from bot_shell import approval_modes
from bot_shell.desktop_service import NAMES
from bot_shell.router import Tool
from bot_shell.web import ORIGIN
from tests.security.test_desktop_control import OBSERVED, setup, unlock


def events(store, thread, kind):
    with store.db() as db:
        return [
            json.loads(row[0])
            for row in db.execute(
                "SELECT body FROM events WHERE thread_id=? AND kind=?", (thread, kind)
            )
        ]


def test_mode_is_set_only_by_the_person_with_confirmation_for_full_access(tmp_path):
    store, desktop, calls, manager, app = setup(tmp_path)
    bot = store.create_bot("Aster", "", None, set(NAMES))
    thread = store.create_thread(bot, "Modes", "goal")
    path = f"/api/threads/{thread}/approval-mode"
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        assert client.get(f"/api/threads/{thread}").json()["approval_mode"] == "ask"
        assert (
            client.post(path, json={"mode": "auto"}, headers={"Origin": ORIGIN}).status_code == 403
        )
        assert client.post(path, json={"mode": "full"}, headers=headers).status_code == 400
        assert client.post(path, json={"mode": "root"}, headers=headers).status_code == 409
        assert client.post(
            path, json={"mode": "full", "confirm": True}, headers=headers
        ).json() == {"mode": "full"}
        assert client.get(f"/api/threads/{thread}").json()["approval_mode"] == "full"
        said = events(store, thread, "notice")[-1]
        assert said["text"] == "Approval mode set to Full access."  # Keyed since batch 273.
        assert said["key"] == "notice.approval_mode_set"
        assert said["vars"] == {"mode": "Full access", "mode_id": "full"}
        other = store.create_thread(bot, "Other", "goal")
        assert approval_modes.mode(store, other) == "ask"  # Per conversation only.
        client.post(path, json={"mode": "ask"}, headers=headers)
        assert approval_modes.mode(store, thread) == "ask"
    store.close()


def test_router_asks_or_auto_approves_by_mode_and_records_it(tmp_path):
    store, desktop, calls, manager, app = setup(tmp_path)
    router = manager.router
    bot = store.create_bot("Aster", "", None, set(NAMES))
    thread = store.create_thread(bot, "Modes", "goal")
    desktop.observed[thread] = OBSERVED | {"expires": 9e12}
    desktop.scope[thread] = {"chrome.exe"}  # It already acted in Chrome (no first-in-app card).
    with TestClient(app, base_url=ORIGIN) as client:
        unlock(client)
        dispatch = lambda name, args: client.portal.call(router.dispatch, thread, name, args)  # noqa: E731
        assert dispatch("desktop_click", {"element": 2})["status"] == "approval_required"
        approval_modes.set_mode(store, thread, "auto")
        assert dispatch("desktop_observe", {})["status"] == "returned"
        assert dispatch("desktop_click", {"element": 2})["status"] == "approval_required"
        approval_modes.set_mode(store, thread, "full")
        result = dispatch("desktop_click", {"element": 2})
        # Full access reads the screen without a card, so the click comes back with
        # screen_after (audit B5, 2026-10-02).
        assert result["status"] == "returned"
        assert [call["op"] for call in calls][-2:] == ["click", "observe"]
        recorded = [e["text"] for e in events(store, thread, "decision") if e.get("auto_approved")]
        assert recorded == [
            "Auto-approved (Approve for me): desktop_observe {}",
            'Auto-approved (Full access): desktop_click {"element":2}',
        ]
    store.close()


def test_mode_rules_for_coding_and_browser():
    class FakeStore:
        def __init__(self, value):
            self.value = value

    for value, edit, delete, navigate, form in [
        ("ask", None, None, None, None),
        ("auto", "Approve for me", "Approve for me", None, None),  # A deletion as an edit is (2026-12-22): `rm` ran already.
        ("full", "Full access", "Full access", "Full access", None),
    ]:
        original = approval_modes.mode, approval_modes.phone_turn
        approval_modes.mode = lambda store, thread, value=value: value
        approval_modes.phone_turn = lambda store, thread: False
        try:
            assert approval_modes.allows_coding(None, "t", "edit") == edit
            assert approval_modes.allows_coding(None, "t", "execute") == edit
            assert approval_modes.allows_coding(None, "t", "delete") == delete
            assert approval_modes.allows_coding(None, "t", "network") == ("Full access" if value == "full" else None)
            assert approval_modes.allows_browser(None, "t", "navigate") == navigate
            assert approval_modes.allows_browser(None, "t", "submit_form") == form
            # The owner, 2026-12-05: in Full access only payments ask; a private form still does.
            assert approval_modes.allows_browser(None, "t", "capture_screenshot") == navigate
            assert approval_modes.allows_browser(None, "t", "open_account") == navigate
        finally:
            approval_modes.mode, approval_modes.phone_turn = original


@pytest.mark.parametrize("action,auto", [("navigate", True), ("submit_form", False)])
def test_full_access_continues_browser_steps_but_never_private_forms(tmp_path, action, auto):
    store, desktop, calls, manager, app = setup(tmp_path)
    continued = []

    async def browser_continue(thread, args):
        continued.append(args)
        return {"status": "done"}

    manager.router.tools = dict(manager.router.tools) | {
        "browser_continue": Tool("browser_continue", "browser", browser_continue, approval=False)
    }
    replies = ["approval", "answered"]

    async def reply(thread):
        if replies and replies[0] == "approval":
            # This turn's browser step asks for approval (bound during the turn, as in real use).
            store.append(
                thread,
                "specialist",
                {
                    "tool": "browser_navigate",
                    "response": {
                        "status": "returned",
                        "result": {"status": "approval_required", "approval_id": "approval-1"},
                    },
                },
            )
            store.bind_handle(thread, "browser_approval", "approval-1")
        return replies.pop(0) if replies else "answered"

    manager.reply = reply
    bot = store.create_bot("Aster", "", None, {"browser_continue"})
    thread = store.create_thread(bot, "Browse", "goal")
    approval_modes.set_mode(store, thread, "full")
    with respx.mock(assert_all_called=False) as routes:
        routes.post("http://127.0.0.1:8088/admin/browser/review").respond(
            200, json={"intent": {"action": action}, "message": "m", "csrf": "c"}
        )
        decide = routes.post("http://127.0.0.1:8088/admin/browser/decide").respond(303)
        with TestClient(app, base_url=ORIGIN) as client:
            headers = unlock(client)
            client.post(f"/api/threads/{thread}/messages", json={"text": "go"}, headers=headers)
            for _ in range(200):
                if not client.get(f"/api/threads/{thread}").json()["busy"]:
                    break
                time.sleep(0.02)
    assert decide.call_count == (1 if auto else 0)
    assert continued == ([{"approval_id": "approval-1"}] if auto else [])
    texts = [e["text"] for e in events(store, thread, "decision") if e.get("auto_approved")]
    assert texts == ([f"Auto-approved (Full access): browser {action}"] if auto else [])
    assert bool(replies) is (not auto)  # A private form stops the turn for the person.
    store.close()


def test_full_access_never_approves_a_card_an_earlier_turn_left(tmp_path):
    """Inspector's review of deploy 80, M2: a navigate card a phone turn left pending is the
    person's to answer. A later PC turn in Full access ends without approving it."""
    store, desktop, calls, manager, app = setup(tmp_path)
    continued = []

    async def browser_continue(thread, args):
        continued.append(args)
        return {"status": "done"}

    manager.router.tools = dict(manager.router.tools) | {
        "browser_continue": Tool("browser_continue", "browser", browser_continue, approval=False)
    }

    async def reply(thread):
        return "answered"

    manager.reply = reply
    bot = store.create_bot("Aster", "", None, {"browser_continue"})
    thread = store.create_thread(bot, "Browse", "goal")
    approval_modes.set_mode(store, thread, "full")
    store.append(thread, "user", {"text": "open my orders", "phone": True})
    store.append(
        thread,
        "specialist",
        {
            "tool": "browser_navigate",
            "response": {"result": {"status": "approval_required", "approval_id": "old-card"}},
        },
    )
    store.bind_handle(thread, "browser_approval", "old-card")
    with respx.mock(assert_all_called=False) as routes:
        routes.post("http://127.0.0.1:8088/admin/browser/review").respond(
            200, json={"intent": {"action": "navigate"}, "message": "m", "csrf": "c"}
        )
        decide = routes.post("http://127.0.0.1:8088/admin/browser/decide").respond(303)
        with TestClient(app, base_url=ORIGIN) as client:
            headers = unlock(client)
            client.post(f"/api/threads/{thread}/messages", json={"text": "go"}, headers=headers)
            for _ in range(200):
                if not client.get(f"/api/threads/{thread}").json()["busy"]:
                    break
                time.sleep(0.02)
    assert decide.call_count == 0 and continued == []
    assert not [e for e in events(store, thread, "decision") if e.get("auto_approved")]
    store.close()
