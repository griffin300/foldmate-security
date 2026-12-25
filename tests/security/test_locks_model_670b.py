"""Locks and the model (670b, the lead, 2026-11-04): a closed locked chat, its own lock or one in a closed
folder, is never read by the model through the history tools, a reference chip, the team brief or an
agent's answer to its parent. Empty Trash keeps closed locked chats and deletes the rest. A bot with closed
locked chats is not deleted until they are opened. Synthetic stores only; no network, no model."""

from __future__ import annotations

import asyncio
import json

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell import (
    agents,
    agents_web,
    chat_reference,
    folders,
    history,
    locks,
    retention,
    team_brief,
    trash,
)
from bot_shell.secure_store import EncryptedStore
from bot_shell.store import StateError
from bot_shell.web import ORIGIN
from tests.security.test_bot_storage import app_for
from tests.security.test_bot_storage import state as bot_state
from tests.security.test_bot_storage import unlock as storage_unlock
from tests.security.test_command_gates_psfixb import setup as host_setup
from tests.security.test_command_gates_psfixb import unlock
from tests.security.test_team_brief_06 import NOW, agent, pending_call

PASSWORD = "synthetic model words"  # noqa: S105 -- a synthetic test value
SECRET = "OTHER-SECRET"  # noqa: S105 -- a canary, not a secret
SHUT = "That chat is locked. Open it with the password for your chats first."


def make(store, bot, title: str, text: str = SECRET) -> str:
    thread = store.create_thread(bot, title, "goal")
    store.append(thread, "user", {"text": f"{text} words"})
    return thread


def user_event(store, thread: str) -> int:
    with store.db() as db:
        return db.execute(
            "SELECT id FROM events WHERE thread_id=? AND kind='user' ORDER BY id LIMIT 1", (thread,)
        ).fetchone()[0]


def lock_by(store, view, thread: str, how: str) -> str | None:
    """Locks a chat by its own lock ("own") or by a folder it is in ("folder"); returns the folder."""
    if how == "own":
        locks.lock_chat(store, thread)
        view.close_chat(thread)
        return None
    folder = folders.create(store, "chat", "Trips")["id"]
    folders.assign(store, [thread], folder)
    locks.lock_folder(store, folder)
    view.close_folder(folder)
    return folder


def open_by(view, thread: str, how: str, folder: str | None) -> None:
    if how == "own":
        view.open_chat(thread, PASSWORD)
    else:
        view.open_folder(folder, PASSWORD)


def referencing(store, bot, other: str) -> str:
    thread = store.create_thread(bot, "Asking", "goal")
    store.append(
        thread,
        "user",
        {
            "text": "What did I write there?",
            "references": [{"chat": other, "title": "Other plans"}],
        },
    )
    return thread


@pytest.mark.parametrize("how", ["own", "folder"])
def test_history_read_and_search_never_read_a_locked_referenced_chat(tmp_path, how):
    store, _desktop, _manager, app = host_setup(tmp_path)
    view = app.state.locks
    bot = store.create_bot("Aster", "", None, set())
    locks.set_password(store, PASSWORD)
    other = make(store, bot, "Other plans")
    thread = referencing(store, bot, other)
    event = user_event(store, other)
    history.GATES[store] = lambda _thread: None  # The turn runs (Manager.reference_gate lets it).
    tools = {tool.name: tool for tool in history.tools(store)}

    def read(args):
        return asyncio.run(tools["history_read"].handler(thread, args))

    def search(args):
        return asyncio.run(tools["history_search"].handler(thread, args))

    assert SECRET in read({"event_id": event, "chat": other})["text"]  # Open: the model reads it.
    folder = lock_by(store, view, other, how)
    for call in (
        lambda: read({"event_id": event, "chat": other}),
        lambda: search({"query": SECRET, "chat": other}),
    ):
        with pytest.raises(StateError) as refused:
            call()
        assert str(refused.value) == SHUT
    assert search({"query": SECRET})["hits"] == []  # Its own conversation: no other chat is read.
    open_by(view, other, how, folder)
    assert SECRET in read({"event_id": event, "chat": other})["text"]


@pytest.mark.parametrize("how", ["own", "folder"])
def test_reference_chips_refuse_a_locked_chat_at_attach_send_and_read(tmp_path, how):
    store, _desktop, _manager, app = host_setup(tmp_path)
    view = app.state.locks
    bot = store.create_bot("Aster", "", None, set())
    locks.set_password(store, PASSWORD)
    other = make(store, bot, "Other plans")
    thread = referencing(store, bot, other)
    gate = lambda _thread: None  # noqa: E731 -- the turn runs
    attached = chat_reference.reference_for(store, thread, other)
    assert SECRET in attached["text"] and attached["name"] == "Chat: Other plans"
    kept = chat_reference.message_references(store, thread, [other])
    assert kept == [{"chat": other, "title": "Other plans"}]
    folder = lock_by(store, view, other, how)
    with pytest.raises(StateError) as refused:
        chat_reference.reference_for(store, thread, other)
    assert str(refused.value) == SHUT
    assert chat_reference.message_references(store, thread, [other]) == []  # Left out of the send.
    with pytest.raises(StateError) as refused:
        chat_reference.readable(store, thread, other, gate)  # Referenced, locked since: no read.
    assert str(refused.value) == SHUT
    open_by(view, other, how, folder)
    assert chat_reference.readable(store, thread, other, gate) == other


def test_empty_trash_keeps_closed_locked_chats_and_deletes_the_rest(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    view = app.state.locks
    bot = store.create_bot("Aster", "", None, set())
    locks.set_password(store, PASSWORD)
    plain = make(store, bot, "Plain")
    own = make(store, bot, "Own lock")
    inside = make(store, bot, "Folder chat")
    folder = folders.create(store, "chat", "Trips")["id"]
    folders.assign(store, [inside], folder)
    locks.lock_chat(store, own)
    locks.lock_folder(store, folder)
    for thread in (plain, own, inside):
        with store.maintenance(), store.db() as db:  # type: ignore[attr-defined]
            retention.Retention.move_to_trash(db, thread)
    view.close_chat(own)
    view.close_folder(folder)
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        response = client.post("/api/trash/empty", json={"confirm": True, "ids": [item["id"] for item in client.get("/api/trash", headers=headers).json()["items"]]}, headers=headers)
        assert response.status_code == 200
        assert response.json()["deleted"] == 1 and response.json()["kept_locked"] == 2
        with store.db() as db:
            assert set(trash.identifiers(db, trash.EVERYTHING)) == {own, inside}
        # One closed locked chat still goes for good only once it is open.
        refused = client.post(f"/api/trash/{own}/delete", json={"confirm": True}, headers=headers)
        assert refused.status_code == 409
        view.open_chat(own, PASSWORD)
        view.open_folder(folder, PASSWORD)
        emptied = client.post("/api/trash/empty", json={"confirm": True, "ids": [item["id"] for item in client.get("/api/trash", headers=headers).json()["items"]]}, headers=headers)
        assert emptied.json()["deleted"] == 2 and emptied.json()["kept_locked"] == 0
        with store.db() as db:
            assert trash.identifiers(db, trash.EVERYTHING) == []


def test_deleting_a_bot_with_closed_locked_chats_waits_until_they_are_opened(tmp_path):
    store, _, bot, _, _ = bot_state(tmp_path)
    app, _ = app_for(store)
    view = app.state.locks
    locks.set_password(store, PASSWORD)
    own = store.create_thread(bot, "Own lock chat", "goal")
    locks.lock_chat(store, own)
    inside = store.create_thread(bot, "Folder chat", "goal")
    folder = folders.create(store, "chat", "Trips")["id"]
    folders.assign(store, [inside], folder)
    locks.lock_folder(store, folder)
    trashed = store.create_thread(bot, "Trashed chat", "goal")
    locks.lock_chat(store, trashed)
    with store.maintenance(), store.db() as db:  # type: ignore[attr-defined]
        retention.Retention.move_to_trash(db, trashed)
    body = {"confirm_name": "Fixture bot", "delete_saved_sessions": True}
    with TestClient(app, base_url=ORIGIN) as client:
        headers = storage_unlock(client)
        refused = client.post(f"/api/bots/{bot}/delete", json=body, headers=headers)
        assert refused.status_code == 409 and "locked chats (3)" in refused.text
        assert store.thread(own)["bot_id"] == bot and store.thread(inside)["bot_id"] == bot
        view.open_chat(own, PASSWORD)
        view.open_folder(folder, PASSWORD)
        view.open_chat(trashed, PASSWORD)
        deleted = client.post(f"/api/bots/{bot}/delete", json=body, headers=headers)
        assert deleted.status_code == 200


def test_the_team_brief_names_no_closed_locked_chat_or_agent_result(tmp_path):
    store, _, bot, _, _ = bot_state(tmp_path)
    locks.set_password(store, PASSWORD)
    asker = store.create_thread(bot, "Asker", "")
    waiting = store.create_thread(bot, "Tax forms", "")
    pending_call(store, waiting, "c1", NOW + 600)
    found = team_brief.snapshot(store, asker, NOW)
    assert found["chats_waiting_for_approval"] == ["Tax forms"]
    locks.lock_chat(store, waiting)
    found = team_brief.snapshot(store, asker, NOW)
    assert found["chats_waiting_for_approval"] == []
    assert "Tax forms" not in json.dumps(found)
    worker = agent(
        store,
        bot,
        "Clerk",
        created=NOW,
        last={
            "task": "t",
            "at": NOW,
            "status": "done",
            "detail": None,
            "result": "SECRET RESULT",
            "finished": NOW,
        },
    )
    locks.lock_chat(store, worker["thread"])
    found = team_brief.snapshot(store, asker, NOW)
    assert "SECRET RESULT" not in json.dumps(found)
    clerk = next(item for item in found["agents"] if item["name"] == "Clerk")
    assert clerk["status"] == "locked"


def test_an_agent_answer_from_a_locked_agent_chat_is_not_posted_to_its_parent(tmp_path):
    store = EncryptedStore(tmp_path / "answer.enc", AESGCM.generate_key(bit_length=256))
    try:
        bot = store.create_bot("Fixture", "", None, set())
        trip = store.create_thread(bot, "Trip planning", "")
        made = agents.create(
            store,
            {"bot": bot, "name": "Scout", "mission": "Mission of Scout", "parent": trip},
            lambda bot_id, name, goal: store.create_thread(bot_id, name, goal),
        )
        task = agents.add_task(store, made["id"], "Check the fares", agents.PARENT)
        agents.set_state(
            store,
            made["id"],
            last={
                "task": task["id"],
                "at": 0,
                "status": "done",
                "detail": None,
                "result": "SECRET ANSWER",
                "finished": 0,
            },
        )
        assert agents_web._title(store, made["thread"]) != ""
        locks.set_password(store, PASSWORD)
        locks.lock_chat(store, made["thread"])
        assert agents_web._title(store, made["thread"]) == ""  # Its title is not named either.
        runner = agents_web.AgentRunner(
            store,
            send=lambda *args: None,
            busy=lambda _: False,
            outcome=lambda _: None,
            detail=lambda _: None,
            stop=lambda _: None,
            cloud=lambda _: False,
            turns=lambda: 0,
            local_free=lambda: True,
            locked=lambda: False,
            closing=lambda: False,
            new_thread=lambda *args: "never-used",
        )
        runner.tell_parent(
            made["id"], {"task": task["id"], "thread": made["thread"], "started": 0, "after": 0}
        )
        (item,) = agents.inbox(store)
        assert item["parent"] == trip
        assert "SECRET ANSWER" not in item["text"] and "isn't shared" in item["text"]
    finally:
        store.close()
