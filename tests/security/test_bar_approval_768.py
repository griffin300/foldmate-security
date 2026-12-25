"""The chat bar's approval contract, approval badge and Ask my notes (W768; Codex's BAR-01, BAR-06 and the
bar's permissions badge), through the real create_app and the real desktop service:
- a bar card says inline / choices / allow_typed / scope_options / target, from an allowlist of card kinds;
  a card the bar can't show in full (a command, a purchase, a hand-over without choices, an unknown tool)
  is inline False and its decision is refused (409) before anything runs;
- the bar's decision of a hand-over choice saves exactly what main chat's saves for the same choice; a
  decision without the choice, with a stale version or with an unoffered scope saves nothing;
- the badge is the approval mode main chat shows for the bar's conversation; changing it in the bar goes
  through main chat's own helper and checks (confirm for Full access, the chat's own rules, lockdown);
- Ask my notes is a bar turn with the attached notebook's tools, attached before the first turn, and is
  refused with a coded error before anything runs when it can't be used.

Synthetic profiles and a scripted turn; no desktop action, no model, no network."""

from __future__ import annotations

import asyncio
import contextlib
from unittest.mock import AsyncMock

import pytest

from bot_shell import approval_modes, lockdown, notebooks
from bot_shell.desktop_service import HAND_OVER, Desktop
from bot_shell.lens import bar_decision
from bot_shell.manager import Manager
from bot_shell.router import InferenceQueue, Router
from bot_shell.web import ORIGIN, create_app
from tests.security.test_bar_tools_615 import bar_page, ready, tool_host
from tests.security.test_lens import Host, events, store  # noqa: F401

OPTIONS = ["Option A", "Option B"]


def desktop_host(store):  # noqa: F811
    """create_app with the real desktop service (its tools registered) and a bot that may use them."""
    service = Desktop(store)
    service.worker = AsyncMock(side_effect=AssertionError("No desktop work in this test"))
    host = Host.__new__(Host)
    host.store, host.seeing, host.service = store, True, service
    host.bot = store.create_bot("Synthetic bot", "Synthetic guidance", None, {"desktop_observe", HAND_OVER})
    host.manager = Manager(store, Router(store, [], InferenceQueue()))
    host.app = create_app(store, "launch-1", manager=host.manager, desktop=service)
    host.assist, host.lens = host.app.state.assist, host.app.state.lens
    host.assist.model_ready = ready
    return host


def hand_over(store, thread):  # noqa: F811
    return store.queue(thread, HAND_OVER, {"reason": "Which fixture option?", "options": OPTIONS}, approval=True, ttl=900)


async def rested(store, thread):  # noqa: F811
    """The turn an answered card started has ended (no model here: at once, but not in no time). Until then the
    conversation is working, and its next card's answer is refused as any message would be."""
    for _ in range(400):
        with store.db() as db:
            row = db.execute("SELECT value FROM shell_meta WHERE key=?", ("turn:" + thread,)).fetchone()
        if row is None or row[0] != "running":
            return
        await asyncio.sleep(0.05)
    raise AssertionError("the turn never ended")


def test_bar_decision_refuses_what_it_cannot_check():
    card = {
        "version": "v1",
        "choices": [{"value": "Option A", "label": "Option A"}, {"value": "Option B", "label": "Option B"}],
        "allow_typed": True,
        "scope_options": [{"value": "once"}],
    }
    assert bar_decision(card, {"version": "v1", "choice": "Option B"}, True) == ("Option B", False)
    assert bar_decision(card, {"version": "v1", "answer": " Maybe "}, True) == ("Maybe", False)
    assert bar_decision(card, {"version": "v1"}, False) == (None, False)
    for payload, code in [
        ({"approve": True, "version": "v1"}, "choice_required"),  # A missing choice is never an approval.
        ({"approve": True, "version": "v1", "choice": "Option C"}, "choice_required"),
        ({"approve": True, "version": "v0", "choice": "Option A"}, "stale"),  # The card changed.
        ({"approve": True, "choice": "Option A"}, "stale"),  # No version: nothing to check it against.
        ({"approve": True, "version": "v1", "choice": "Option A", "scope": "task"}, "scope_refused"),
        ({"approve": False, "version": "v1", "choice": "Option A"}, "invalid"),
    ]:
        with pytest.raises(Exception) as refused:
            bar_decision(card, payload, payload["approve"])
        assert refused.value.code == code, payload


async def test_the_bar_card_contract_is_an_allowlist_with_main_chats_scopes(store):  # noqa: F811
    host = desktop_host(store)
    thread = store.create_thread(host.bot, "Synthetic", "")
    choice = hand_over(store, thread)
    observe = store.queue(thread, "desktop_observe", {"reason": "Look"}, approval=True, ttl=900)
    command = store.queue(thread, "desktop_command", {"command": "Get-Date"}, approval=True, ttl=900)
    launch = store.queue(thread, "desktop_launch", {"app": "Calc"}, approval=True, ttl=900)
    contract = {call: host.service.bar_contract(thread, call, host.service.review(thread, call)) for call in (choice, observe, command, launch)}
    assert contract[choice]["inline"] is True and contract[choice]["allow_typed"] is True
    assert [row["value"] for row in contract[choice]["choices"]] == OPTIONS
    assert [row["value"] for row in contract[choice]["scope_options"]] == ["once"]
    assert contract[observe]["inline"] is True
    # Lead: approving a screen-reading step always starts the 10-minute screen session (as main chat), so it
    # offers no "once" that would grant more than it names.
    assert [row["value"] for row in contract[observe]["scope_options"]] == ["screen", "task"]
    assert contract[observe]["scope_options"][0]["label_vars"] == {"minutes": "10"}  # main chat's 10 minutes.
    assert contract[command]["inline"] is False and contract[command]["scope_options"] == []  # PowerShell.
    assert contract[launch]["inline"] is False  # Not in the allowlist: opening apps stays in Foldmate's window.


async def test_a_hand_over_choice_saves_the_same_from_the_bar_and_main_chat(store, monkeypatch):  # noqa: F811
    host = desktop_host(store)
    thread = store.create_thread(host.bot, "Synthetic decision", "")
    from_bar, from_main = hand_over(store, thread), hand_over(store, thread)
    bar, page, headers = await bar_page(host)
    host.lens.sessions[bar].thread = thread
    async with contextlib.aclosing(page):
        cards = {card["call_id"]: card for card in (await page.get(f"/api/lens/task/{bar}")).json()["cards"]}
        card = cards[from_bar]
        assert card["inline"] is True and card["choices"][1]["value"] == "Option B" and card["allow_typed"] is True
        decide = lambda payload: page.post("/api/lens/task/decide", json={"id": bar} | payload, headers=headers)  # noqa: E731
        # Without the choice: refused, nothing decided, the card still waits.
        refused = await decide({"call": from_bar, "approve": True, "version": card["version"]})
        assert refused.status_code == 409 and refused.json() == {"code": "choice_required"}
        assert store.call(thread, from_bar)["state"] == "pending"
        # A stale version: refused the same way.
        stale = await decide({"call": from_bar, "approve": True, "version": "old", "choice": "Option B"})
        assert stale.status_code == 409 and stale.json() == {"code": "stale"}
        assert store.call(thread, from_bar)["state"] == "pending"
        # The choice: saved as main chat saves it.
        done = await decide({"call": from_bar, "approve": True, "version": card["version"], "choice": "Option B"})
        assert done.status_code == 200, done.text
        await rested(store, thread)
        async with host.client() as main:
            unlocked = await main.post("/api/unlock", json={"key": "launch-1"}, headers={"Origin": ORIGIN})
            main_headers = {"Origin": ORIGIN, "X-CSRF-Token": unlocked.json()["csrf"]}
            shown = (await main.get(f"/api/threads/{thread}/desktop-approvals/{from_main}")).json()
            # Main chat too (W768's open item): approved without its answer, nothing is saved and the card stays.
            bare = await main.post(
                f"/api/threads/{thread}/desktop-approvals/{from_main}",
                json={"approve": True, "version": shown["version"]},
                headers=main_headers,
            )
            assert bare.status_code in (400, 409) and store.call(thread, from_main)["state"] == "pending"
            answered = await main.post(
                f"/api/threads/{thread}/desktop-approvals/{from_main}",
                json={"approve": True, "version": shown["version"], "choice": "Option B"},
                headers=main_headers,
            )
            assert answered.status_code == 200, answered.text
    specialist = [row["body"] for row in store.events(thread) if row["kind"] == "specialist" and row["body"].get("tool") == HAND_OVER]
    assert [body["response"]["result"]["choice"] for body in specialist] == ["Option B", "Option B"]
    assert [body["response"]["result"]["person_done"] for body in specialist] == [True, True]
    host.service.worker.assert_not_awaited()  # Neither surface ran a step on the desktop.


async def test_the_badge_is_main_chats_mode_and_changes_through_its_checks(store, monkeypatch):  # noqa: F811
    host = Host(store)
    bar, page, headers = await bar_page(host)
    thread = store.create_thread(host.bot, "Bar chat", "")
    session = host.lens.sessions[bar]
    async with contextlib.aclosing(page):
        # No conversation yet: the bot's default, which a new chat starts in; a pick waits for the chat (main
        # chat's pending pick), Full access only with its confirmation, and applies once the chat exists.
        described = (await page.get(f"/api/lens/session/{bar}?turns=0")).json()
        assert described["approval"]["mode"] == "ask" and described["approval"]["can_change"] is True
        early = await page.post("/api/lens/bar/approval", json={"id": bar, "mode": "full"}, headers=headers)
        assert early.status_code == 400 and early.json()["code"] == "confirm" and session.approval_pending is None
        early = await page.post("/api/lens/bar/approval", json={"id": bar, "mode": "auto"}, headers=headers)
        assert early.status_code == 200 and early.json()["approval"]["mode"] == "auto"
        assert approval_modes.mode(store, thread) == "ask"  # Nothing stored until the chat exists.
        session.saved_thread = thread
        host.lens.bar_apply_pending(session, thread)  # As the bar's first answer makes its chat.
        assert approval_modes.mode(store, thread) == "auto" and session.approval_pending is None
        described = (await page.get(f"/api/lens/session/{bar}?turns=0")).json()["approval"]
        assert described["mode"] == approval_modes.mode(store, thread) == "auto"  # main chat's mode.
        assert described["label"] == "Approve for me" and described["can_change"] is True
        assert [choice["value"] for choice in described["choices"]] == ["ask", "auto", "full"]
        # Full access needs the confirmation, as main chat's route does.
        bare = await page.post("/api/lens/bar/approval", json={"id": bar, "mode": "full"}, headers=headers)
        assert bare.status_code == 400 and bare.json()["code"] == "confirm"
        assert approval_modes.mode(store, thread) == "auto"
        changed = await page.post("/api/lens/bar/approval", json={"id": bar, "mode": "full", "confirm": True}, headers=headers)
        assert changed.status_code == 200 and changed.json()["approval"]["mode"] == "full"
        assert approval_modes.mode(store, thread) == "full"  # Visible in main chat: the same stored mode.
        bogus = await page.post("/api/lens/bar/approval", json={"id": bar, "mode": "bogus"}, headers=headers)
        assert bogus.status_code == 409 and bogus.json()["code"] == "refused"
        # Lockdown refuses the change; the badge says why.
        lockdown._active = True
        try:
            locked = await page.post("/api/lens/bar/approval", json={"id": bar, "mode": "ask"}, headers=headers)
            assert locked.status_code == 409 and locked.json() == {"code": "lockdown"}
            assert (await page.get(f"/api/lens/session/{bar}?turns=0")).json()["approval"]["reason"] == "lockdown"
        finally:
            lockdown._active = False
        # A Code project's automation runs only what was listed for it: its badge can't change, and a pick is refused.
        monkeypatch.setattr(approval_modes, "automated", lambda _store, found: found == thread)
        monkeypatch.setattr(approval_modes, "code_run", lambda _store, found: found == thread)
        view = (await page.get(f"/api/lens/session/{bar}?turns=0")).json()["approval"]
        assert view["mode"] == "ask" and view["can_change"] is False and view["reason"] == "automation"
        automated = await page.post("/api/lens/bar/approval", json={"id": bar, "mode": "auto"}, headers=headers)
        assert automated.status_code == 409 and automated.json()["code"] == "refused"


def notes_host(store):  # noqa: F811
    """tool_host's manager, with the notebook tools the real host registers (web.py's router)."""
    host = tool_host(store)
    host.manager = Manager(store, Router(store, notebooks.tools(store), InferenceQueue()))
    host.app = create_app(store, "launch-1", manager=host.manager)
    host.assist, host.lens = host.app.state.assist, host.app.state.lens
    return host


async def test_ask_my_notes_is_a_bar_turn_with_the_notebook_tools_and_refused_when_unusable(store, tmp_path):  # noqa: F811
    host = notes_host(store)
    router = host.manager.router
    offered, attached_at_reply = [], []

    async def reply(thread, speaker=None):  # The manager's turn, scripted: what it was offered, then its answer.
        offered.append(sorted(tool["name"] for tool in router.available(thread)))
        attached_at_reply.append(notebooks.attached(store, thread) is not None)
        store.append(thread, "assistant", {"text": "Your note says the fact."})
        return "answered"

    host.manager.reply = reply
    host.assist.model_ready = ready
    vault = tmp_path / "vault"
    vault.mkdir()
    bar, page, headers = await bar_page(host)
    async with contextlib.aclosing(page):
        assert (await page.get(f"/api/lens/session/{bar}?turns=0")).json()["ask_notes"] == {
            "on": False, "available": False, "reason": "no_notebook",
        }
        notebooks.add(store, str(vault), "Vault", private_home=tmp_path / "profile", now=lambda: 1.0)
        on = await page.post("/api/lens/bar/notebook", json={"id": bar, "on": True}, headers=headers)
        assert on.status_code == 200
        assert (await page.get(f"/api/lens/session/{bar}?turns=0")).json()["ask_notes"] == {
            "on": True, "available": True, "reason": None,
        }
        found = events((await page.post("/api/lens/ask", json={"id": bar, "question": "What does my note say?"}, headers=headers)).text)
        assert found[-2:] == [("replace", {"text": "Your note says the fact."}), ("done", {"chars": 24})]
        assert attached_at_reply == [True]  # Attached before the turn's first step.
        assert offered == [["notes_edit", "notes_read", "notes_search"]]  # Only the notebook's tools.
        # Not usable (a cloud model is not offered notebook tools): refused before anything runs.
        host.lens.sessions[bar].choice = {"kind": "cloud", "provider": "p", "model": "m"}
        refused = events((await page.post("/api/lens/ask", json={"id": bar, "question": "Again"}, headers=headers)).text)
        assert refused[-1] == ("error", {"code": "notes", "reason": "cloud"})
        assert len(offered) == 1
        host.lens.sessions[bar].choice = {"kind": "local"}
        lockdown._active = True
        try:
            locked = events((await page.post("/api/lens/ask", json={"id": bar, "question": "Again"}, headers=headers)).text)
            assert locked[-1] == ("error", {"code": "notes", "reason": "lockdown"})
        finally:
            lockdown._active = False
        assert len(offered) == 1
