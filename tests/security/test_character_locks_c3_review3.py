"""Locked companions (C3), the third security review (2026-11-13): a closed companion's replies in another bot's
room stay hidden from the room's exports, Export all, search and a chat referencing the room (one data-layer rule,
locks.withheld_reply); a due automation for a closed companion ends missed and moves on; editing an open companion
keeps it open; /api/state blanks its counts and cloud link; a restore carries the lock password's set.

Each leak check here comes from the reviewer's probe (V12/c3locks-review3). Synthetic stores, a fake model and fake
clocks only; no network, no GPU, no real profile."""

from __future__ import annotations

import asyncio
import io
import json
import sqlite3
import zipfile

import pytest
from fastapi.testclient import TestClient

from bot_shell import automations, characters, chat_reference, folders, history, locks, recovery_state, room_records
from bot_shell.room_records import Room
from bot_shell.store import StateError
from bot_shell.web import ORIGIN
from tests.security.test_character_locks_c3 import NAME, PASSWORD, PERSONA
from tests.security.test_command_gates_psfixb import setup as host_setup
from tests.security.test_command_gates_psfixb import unlock

REPLY = "MARKER-R3-ROOM-REPLY words the companion said in another bot's room"
OWN = "MARKER-R3-OWN-CHAT words in the companion's own chat"


@pytest.fixture
def world(tmp_path):
    store, _desktop, manager, app = host_setup(tmp_path)
    owner = store.create_bot("Plain", "You are Plain.", None, set())
    comp = characters.create(store, NAME, PERSONA, None, set())
    room = store.create_thread(owner, "Room chat", "goal")
    first = store.append(room, "user", {"text": "hello"})
    room_records.write(store, room, Room((owner, comp), (owner, comp), "", first))
    reply = store.append(room, "assistant", {"text": REPLY, "author_bot": comp, "author_name": NAME})
    own = store.create_thread(comp, "Own chat", "goal")
    store.append(own, "user", {"text": OWN})
    other = store.create_thread(owner, "Other", "goal")
    locks.set_password(store, PASSWORD)
    locks.lock_character(store, comp)
    yield {"store": store, "app": app, "owner": owner, "comp": comp, "room": room, "own": own, "other": other,
           "reply": reply}
    history.GATES.pop(store, None)


def hits(body: bytes, comp: str) -> list[str]:
    return [m for m in (REPLY[:20], OWN[:20], NAME, PERSONA[:20], comp) if m.encode() in body]


# ---- R3-1: the room's text exports ----------------------------------------------------------------------------


@pytest.mark.parametrize("suffix", ["export", "export.md", "export.html", "export.txt", "trace/export"])
def test_the_rooms_exports_hold_nothing_of_the_closed_companion(world, suffix):
    with TestClient(world["app"], base_url=ORIGIN) as client:
        headers = unlock(client)
        got = client.get(f"/api/threads/{world['room']}/{suffix}", headers=headers)
        assert got.status_code == 200, got.text
        assert hits(got.content, world["comp"]) == []
        if suffix in ("export.md", "export.html", "export.txt"):
            assert b"Locked companion" in got.content and b"hello" in got.content  # Its turn, never its words.
            world["app"].state.locks.open_character(world["comp"], PASSWORD)  # Opened: the export is whole again.
            opened = client.get(f"/api/threads/{world['room']}/{suffix}", headers=headers)
            assert REPLY[:20].encode() in opened.content and NAME.encode() in opened.content


def test_the_rule_blanks_only_a_closed_companions_reply():
    shut = {"c" * 32}
    body = {"text": "words", "reasoning": "r", "author_bot": "c" * 32, "author_name": "Name", "stats": {"n": 1}}
    assert locks.withheld_reply("assistant", body, shut) == {
        "author_bot": "c" * 32, "stats": {"n": 1}, "text": "", "author_name": locks.SHUT_NAME
    }
    assert locks.withheld_reply("assistant", body, set()) is body
    assert locks.withheld_reply("user", body, shut) is body
    assert locks.withheld_reply("assistant", body | {"author_bot": "d" * 32}, shut)["text"] == "words"


# ---- R3-2: Export all chats -----------------------------------------------------------------------------------


def test_export_all_holds_nothing_of_the_closed_companion(world):
    with TestClient(world["app"], base_url=ORIGIN) as client:
        headers = unlock(client)
        got = client.get("/api/chats/export.zip", headers=headers)
    assert got.status_code == 200 and got.content[:2] == b"PK"
    with zipfile.ZipFile(io.BytesIO(got.content)) as archive:
        names = archive.namelist()
        found = [(name, h) for name in names for h in hits(archive.read(name), world["comp"])]
    assert found == [] and any("Room chat" in name for name in names)


# ---- R3-3: search -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("query", ["MARKER-R3-ROOM", "MARKER-R3-OWN", "marker-r3-room-reply words"])
def test_search_never_finds_the_closed_companions_room_reply(world, query):
    with TestClient(world["app"], base_url=ORIGIN) as client:
        headers = unlock(client)
        got = client.get("/api/search", params={"q": query}, headers=headers)
        assert got.status_code == 200 and got.json()["results"] == [] and hits(got.content, world["comp"]) == []
        if query == "MARKER-R3-ROOM":
            world["app"].state.locks.open_character(world["comp"], PASSWORD)
            opened = client.get("/api/search", params={"q": query}, headers=headers).json()["results"]
            assert [item["thread"] for item in opened] == [world["room"]]  # Opened, it is found again.


# ---- R3-4: a chat referencing the room ----------------------------------------------------------------------


def test_a_reference_to_the_room_holds_nothing_of_the_closed_companion(world):
    store = world["store"]
    attached = chat_reference.reference_for(store, world["other"], world["room"])
    assert "hello" in attached["text"] and hits(json.dumps(attached).encode(), world["comp"]) == []
    with pytest.raises(StateError):  # Its own chat stays refused, as before.
        chat_reference.referable(store, world["other"], world["own"])


def test_history_tools_never_read_the_closed_companions_reply_through_a_reference(world):
    store, other, room = world["store"], world["other"], world["room"]
    store.append(other, "user", {"text": "Compare", "references": [{"chat": room, "title": "Room chat"}]})
    history.GATES[store] = lambda thread: None
    tools = {item.name: item for item in history.tools(store)}
    found = asyncio.run(tools["history_search"].handler(other, {"query": "MARKER-R3-ROOM", "chat": room}))
    assert found["hits"] == []
    with pytest.raises(StateError, match="not available in that chat"):
        asyncio.run(tools["history_read"].handler(other, {"event_id": world["reply"], "chat": room}))
    hello = asyncio.run(tools["history_search"].handler(other, {"query": "hello", "chat": room}))
    assert len(hello["hits"]) == 1  # The person's own words in the room are still read.


# ---- R3-6: a due automation for a closed companion -------------------------------------------------------------


def test_a_due_run_for_a_closed_companion_ends_missed_and_its_next_time_moves_on(tmp_path, monkeypatch):
    from datetime import UTC, datetime

    from tests.security.test_bot_storage import state as bot_state

    start = datetime(2026, 10, 1, 8, 0, tzinfo=UTC).timestamp()
    clock = {"at": start}
    monkeypatch.setattr(automations, "now", lambda: clock["at"])
    monkeypatch.setattr(automations, "ZONE", UTC)
    store, *_ = bot_state(tmp_path)
    companion = characters.create(store, NAME, PERSONA, None, set())
    locks.set_password(store, PASSWORD)
    made = automations.save(
        store, {"name": "Brief", "bot_id": companion, "prompt": "Morning brief", "schedule": {"kind": "daily", "time": "09:00"}}
    )
    scheduler = automations.Scheduler(store)
    locks.lock_character(store, companion)
    clock["at"] = start + 3600 + 30  # 09:00:30, due.
    scheduler.tick()
    saved = automations.record(store, made["id"])
    last = saved.get("last") or {}
    assert last.get("status") == "missed" and last.get("detail") == automations.NOT_RUN_LOCKED
    assert NAME not in json.dumps(last) and saved["next"] > clock["at"]  # Tomorrow's time, not today's.
    assert made["id"] not in scheduler.pending
    locks.unlock_character(store, companion)  # Opened for good a minute later: nothing fires late.
    clock["at"] += 60
    scheduler.tick()
    assert made["id"] not in scheduler.pending
    assert (automations.record(store, made["id"]).get("last") or {}).get("status") == "missed"
    store.close()


# ---- R3-7: editing an open companion keeps it open ---------------------------------------------------------------


def test_requests_to_an_open_companions_own_routes_restart_its_idle_clock(tmp_path):
    from tests.security.test_bot_storage import state as bot_state

    store, *_ = bot_state(tmp_path)
    companion = characters.create(store, NAME, PERSONA, None, set())
    locks.set_password(store, PASSWORD)
    locks.set_options(store, {"idle_minutes": 1, "on_switch": False})
    locks.lock_character(store, companion)
    clock = {"at": 1000.0}
    view = locks.Locks(store, clock=lambda: clock["at"])
    view.open_character(companion, PASSWORD)
    clock["at"] = 1050.0
    assert view.refusal(f"/api/characters/{companion}/card") is None  # The Companions tab saves its card.
    clock["at"] = 1100.0
    assert view.refusal(f"/api/bots/{companion}/prompt") is None  # And its persona.
    clock["at"] = 1150.0
    assert companion in view.opened_characters()  # 50 s after the last edit: still open.
    view.refusal(f"/api/bots/{companion}/prompt", background=True)  # Sent while the window is hidden.
    clock["at"] = 1161.0
    assert companion not in view.opened_characters()  # A hidden window's request never counted.
    view.refusal(f"/api/characters/{companion}/card")  # Past its time: a request never opens it again.
    assert companion not in view.opened_characters()
    other = store.create_bot("Plain", "", None, set())
    view.open_character(companion, PASSWORD)
    clock["at"] = 1200.0
    view.refusal(f"/api/bots/{other}/prompt")  # Another bot's route is not its activity.
    clock["at"] = 1222.0
    assert companion not in view.opened_characters()
    store.close()


# ---- R3-8: its /api/state row ------------------------------------------------------------------------------------


def test_a_closed_companions_state_row_has_no_counts_or_cloud_link(world):
    with TestClient(world["app"], base_url=ORIGIN) as client:
        headers = unlock(client)
        bots = client.get("/api/state", headers=headers).json()["bots"]
        row = next(item for item in bots if item.get("locked"))
        assert (row["chats"], row["archived"], row["cloud"], row["code_cloud"]) == (0, 0, None, None)
        world["app"].state.locks.open_character(world["comp"], PASSWORD)
        opened = next(item for item in client.get("/api/state", headers=headers).json()["bots"]
                      if item["id"] == world["comp"])
        assert opened["chats"] == 1  # Opened: its own chat counts again.


# ---- R3-5: a restore carries the lock password's set -----------------------------------------------------------


def restore(store, project):
    with store.guard:
        snapshot = store.connection.serialize()
    restored, counts, _bots, _images = recovery_state.sanitize(snapshot, {project}, set(), set())
    db = sqlite3.connect(":memory:")
    db.deserialize(restored)
    rows = dict(db.execute("SELECT key, value FROM shell_meta").fetchall())
    db.close()
    return rows, counts


@pytest.fixture
def backed_up(tmp_path):
    from tests.security.test_bot_storage import state as bot_state

    store, _key, _bot, project, _thread = bot_state(tmp_path)
    plain = store.create_bot("Plain", "", None, set())
    companion = characters.create(store, NAME, PERSONA, None, set())
    own = store.create_thread(companion, "Its chat", "goal")
    mine = store.create_thread(plain, "Locked chat", "goal")
    filed = store.create_thread(plain, "In a locked folder", "goal")
    folder = folders.create(store, "chat", "Private")["id"]
    folders.assign(store, [filed], folder)
    code = locks.set_password(store, PASSWORD)
    locks.set_options(store, {"idle_minutes": 5, "on_switch": True})
    locks.lock_character(store, companion)
    locks.lock_chat(store, mine)
    locks.lock_folder(store, folder)
    with store.db() as db:  # A lock record whose chat is gone.
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (locks.CHAT + "e" * 32, "on"))
    yield {"store": store, "project": project, "companion": companion, "own": own, "mine": mine, "code": code}
    store.close()


def test_a_restore_keeps_the_lock_set_the_folders_lock_included(backed_up):
    """1.1.77: folders come back, so their locks do too (recovery_settings.py)."""
    store, companion, mine = backed_up["store"], backed_up["companion"], backed_up["mine"]
    with store.db() as db:
        saved = db.execute("SELECT value FROM shell_meta WHERE key=?", (locks.KEY,)).fetchone()[0]
    rows, counts = restore(store, backed_up["project"])
    assert rows[locks.KEY] == saved and json.loads(rows[locks.OPTIONS]) == {"idle_minutes": 5, "on_switch": True}
    assert rows[locks.CHARACTER + companion] == "on" and rows[locks.CHAT + mine] == "on"
    (folder,) = [key[len(locks.FOLDER) :] for key in rows if key.startswith(locks.FOLDER)]
    assert folder in [value for key, value in rows.items() if key.startswith(folders.MEMBER)] and locks.CHAT + "e" * 32 not in rows
    assert "unlocked_chats" not in counts and "unlocked_companions" not in counts  # Only the lock of a chat that is gone stayed out.


def test_a_restore_drops_the_whole_set_when_the_password_record_fails_its_checks(backed_up):
    store = backed_up["store"]
    with store.db() as db:
        record = json.loads(db.execute("SELECT value FROM shell_meta WHERE key=?", (locks.KEY,)).fetchone()[0])
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (locks.KEY, json.dumps(record | {"hash": "zz"})))
    rows, counts = restore(store, backed_up["project"])
    assert not [key for key in rows if key.startswith("lock")]
    # Its own chat, the locked chat and the folder's chat; and the companion.
    assert (counts["unlocked_chats"], counts["unlocked_companions"]) == (3, 1)


def test_a_restore_with_every_lock_record_kept_says_nothing(backed_up):
    store = backed_up["store"]
    with store.db() as db:
        db.execute("DELETE FROM shell_meta WHERE key LIKE 'locked-folder:%' OR key=?", (locks.CHAT + "e" * 32,))
    rows, counts = restore(store, backed_up["project"])
    assert locks.KEY in rows and "unlocked_chats" not in counts and "unlocked_companions" not in counts


def test_the_restored_password_and_recovery_code_still_open_the_restored_profile(backed_up, tmp_path):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from bot_shell.secure_store import EncryptedStore

    rows, _counts = restore(backed_up["store"], backed_up["project"])
    copy = EncryptedStore(tmp_path / "copy.enc", AESGCM.generate_key(bit_length=256))
    with copy.db() as db:
        db.executemany("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", [(k, v) for k, v in rows.items() if k == locks.KEY])
    assert locks.verify(copy, PASSWORD) and locks._recovery_ok(copy, backed_up["code"])
    copy.close()


def test_the_restore_screen_shows_the_unlocked_count_in_one_line():
    from pathlib import Path

    source = (Path(recovery_state.__file__).parent / "ui" / "recovery.js").read_text(encoding="utf-8")
    line = next(item for item in source.splitlines() if "recovery.locks_dropped" in item)
    assert "result.unlocked_chats" in line and "result.unlocked_companions" in line and 'T("recovery.locks_dropped"' in line
