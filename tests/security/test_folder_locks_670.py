"""Locked folders (LOCKS, the owner, 2026-11-04: "Add a locked folder and chat feature to the folders
and chats on the sidebar"). A folder's lock covers every chat inside it, at any depth, exactly as a
locked chat: the same refusals, hidden titles and phone 423. One password opens the folder (and the
folders it is inside) until Lock now or quit, and the wrong-password waits are the chats' own. Moves,
renames, deletes and Trash that would take a chat out from under a closed folder are refused.
Synthetic store and profile; no network, no GPU, no real profile."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from bot_shell import folder_talk, folders, locks, retention, trash, workspaces
from bot_shell.store import StateError
from bot_shell.web import ORIGIN
from tests.security.test_command_gates_psfixb import setup as host_setup
from tests.security.test_command_gates_psfixb import unlock
from tests.security.test_desktop_control import unlock as phone_unlock
from tests.security.test_remote_access import ALL, Phone, build, enable, pair

PASSWORD = "synthetic folder words"  # noqa: S105 -- a synthetic test value
CANARY = "CANARY-FOLDER-LOCKED"


def make(store, bot, title: str, text: str = CANARY) -> str:
    thread = store.create_thread(bot, title, "goal")
    store.append(thread, "user", {"text": f"{text} words"})
    return thread


def named(rows, name: str) -> dict:
    return next(row for row in rows if row["name"] == name)


def test_a_folder_lock_covers_every_chat_inside_it_at_any_depth(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    view = app.state.locks
    bot = store.create_bot("Aster", "", None, set())
    locks.set_password(store, PASSWORD)
    work = folders.create(store, "chat", "Work")["id"]
    clients = folders.create(store, "chat", "Clients", work)["id"]
    acme = folders.create(store, "chat", "Acme", clients)["id"]
    deep, top, outside = make(store, bot, "Deep"), make(store, bot, "Top"), make(store, bot, "Out")
    folders.assign(store, [deep], acme)
    folders.assign(store, [top], work)
    assert not locks.locked(store, deep)
    locks.lock_folder(store, work)
    view.close_folder(work)
    assert locks.locked(store, deep) and locks.locked(store, top)
    assert not locks.locked(store, outside)
    assert view.chat_closed(deep) and view.chat_closed(top) and not view.chat_closed(outside)
    assert locks.closed(store, deep)
    assert locks.locked_ids(store) == {deep, top}
    with pytest.raises(StateError, match="isn't right"):
        view.open_folder(work, "wrong words")
    assert view.chat_closed(deep)
    view.open_folder(acme, PASSWORD)  # The folder inside: its password opens the ones above too.
    assert not view.chat_closed(deep) and not view.chat_closed(top)
    assert locks.locked(store, deep)  # Still locked; open until Lock now or quit.
    view.close_folder(work)  # Lock now closes the folder, the folders inside it and their chats.
    assert view.chat_closed(deep) and view.chat_closed(top)
    view.open_folder(work, PASSWORD)
    locks.lock_folder(store, acme)  # A lock of its own on the folder inside.
    view.close_folder(acme)
    assert view.chat_closed(deep) and not view.chat_closed(top)
    shown = locks.hide_titles(store, [{"id": deep, "title": "T"}, {"id": top, "title": "U"}])
    assert shown == [{"id": deep, "title": "", "locked": True}, {"id": top, "title": "U"}]


def test_a_chat_with_its_own_lock_stays_closed_while_its_folder_is_open(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    view = app.state.locks
    bot = store.create_bot("Aster", "", None, set())
    locks.set_password(store, PASSWORD)
    work = folders.create(store, "chat", "Work")["id"]
    thread = make(store, bot, "Own lock")
    folders.assign(store, [thread], work)
    locks.lock_folder(store, work)
    locks.lock_chat(store, thread)
    view.close_folder(work)
    view.open_folder(work, PASSWORD)
    assert view.chat_closed(thread)  # Its own lock is still shut.
    view.open_chat(thread, PASSWORD)
    assert not view.chat_closed(thread)
    view.close_folder(work)  # Lock now: the folder closes, and so does the chat in it.
    assert view.chat_closed(thread)
    assert locks.locked(store, thread)


def test_folder_and_chat_unlocks_share_the_wrong_password_waits(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    view = app.state.locks
    bot = store.create_bot("Aster", "", None, set())
    locks.set_password(store, PASSWORD)
    work = folders.create(store, "chat", "Work")["id"]
    thread = make(store, bot, "A chat")
    folders.assign(store, [thread], work)
    locks.lock_folder(store, work)
    view.close_folder(work)
    for _ in range(locks.FREE_TRIES - 1):
        with pytest.raises(StateError, match="isn't right"):
            view.open_folder(work, "wrong words")
    with pytest.raises(StateError, match="isn't right"):
        view.open_chat(thread, "wrong words")  # The chat's own unlock counts the same tries.
    with pytest.raises(StateError, match="Too many tries"):
        view.open_folder(work, PASSWORD)  # Even the right one waits.


def test_a_chat_in_a_closed_folder_is_refused_on_every_route_like_a_locked_chat(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    bot = store.create_bot("Aster", "", None, set())
    thread = make(store, bot, "Secret plans")
    other = make(store, bot, "Open plans", "OPEN-TEXT")
    work = folders.create(store, "chat", "Work")["id"]
    folders.assign(store, [thread], work)
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        no_password = client.post(f"/api/folders/{work}/lock", json={}, headers=headers)
        assert no_password.status_code == 409 and "Set a password for your chats first" in no_password.text
        client.post("/api/locks/password", json={"password": PASSWORD}, headers=headers)
        locked = client.post(f"/api/folders/{work}/lock", json={}, headers=headers)
        assert (
            locked.status_code == 200
            and named(locked.json()["folders"]["chat"], "Work")["locked"] is True
        )
        for path in (
            f"/api/threads/{thread}",
            f"/api/threads/{thread}/export.txt",
            f"/api/threads/{thread}/live",
        ):
            refused = client.get(path, headers=headers)
            assert refused.status_code == 423 and refused.json()["code"] == "chat_locked", path
        for path, body in (
            (f"/api/threads/{thread}/messages", {"text": "hi"}),
            (f"/api/threads/{thread}/archive", {}),
            (f"/api/threads/{thread}/delete", {"confirm": True}),
            (f"/api/threads/{thread}/pin", {}),
        ):
            refused = client.post(path, json=body, headers=headers)
            assert refused.status_code == 423 and refused.json()["code"] == "chat_locked", path
        assert store.thread(thread)  # Not deleted, archived or pinned.
        state = client.get("/api/state", headers=headers)
        assert CANARY not in state.text
        row = next(item for item in state.json()["threads"] if item["id"] == thread)
        assert row["locked"] is True and row["open"] is False and row["title"] == ""
        assert named(state.json()["folders"]["chat"], "Work")["open"] is False
        found = client.get("/api/search?q=CANARY", headers=headers).json()["results"]
        assert thread not in [item["thread"] for item in found]
        assert CANARY not in client.get("/api/chats/export.zip", headers=headers).text
        assert client.post("/api/chats/export/count", json={}, headers=headers).json() == {
            "chats": 1, "locked": 1
        }
        moved = client.post(
            "/api/folders/assign", json={"threads": [thread], "folder": None}, headers=headers
        )
        assert moved.status_code == 409 and "locked" in moved.text
        assert folders.thread_folders(store)[thread]["folder"] == work
        opened = client.post(
            f"/api/folders/{work}/unlock", json={"password": PASSWORD}, headers=headers
        )
        assert opened.status_code == 200 and opened.json()["open"] is True
        assert CANARY in client.get(f"/api/threads/{thread}", headers=headers).text
        assert client.post("/api/chats/export/count", json={}, headers=headers).json() == {
            "chats": 2
        }
        assert other and client.get(f"/api/threads/{other}", headers=headers).status_code == 200
        client.post(f"/api/folders/{work}/lock", json={}, headers=headers)  # Lock now.
        assert client.get(f"/api/threads/{thread}", headers=headers).status_code == 423
        # Remove lock needs the password, even while the folder is open.
        bad = client.post(
            f"/api/folders/{work}/unlock",
            json={"password": "wrong words", "remove": True},
            headers=headers,
        )
        assert bad.status_code == 409 and locks.locked(store, thread)
        good = client.post(
            f"/api/folders/{work}/unlock",
            json={"password": PASSWORD, "remove": True},
            headers=headers,
        )
        assert good.status_code == 200
        assert named(good.json()["folders"]["chat"], "Work")["locked"] is False
        assert client.get(f"/api/threads/{thread}", headers=headers).status_code == 200


def test_moves_renames_and_deletes_that_would_escape_a_closed_folder_are_refused(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    view = app.state.locks
    bot = store.create_bot("Aster", "", None, set())
    locks.set_password(store, PASSWORD)
    work = folders.create(store, "chat", "Work")["id"]
    sub = folders.create(store, "chat", "Clients", work)["id"]
    home = folders.create(store, "chat", "Home")["id"]
    inside, outside = make(store, bot, "Inside"), make(store, bot, "Outside")
    folders.assign(store, [inside], sub)
    locks.lock_folder(store, work)
    view.close_folder(work)
    for call in (
        lambda: folders.assign(store, [inside], home),  # Out of the closed folder.
        lambda: folders.assign(store, [inside], None),  # To the top level.
        lambda: folders.move(store, sub, home),  # The folder takes its chats out.
        lambda: folders.move(store, sub, None),
        lambda: folders.rename(store, work, "Renamed"),  # A closed folder needs it open.
        lambda: folders.rename(store, sub, "Renamed"),  # Inside a closed one, too.
        lambda: folders.delete(store, work),
        lambda: folders.delete(store, sub),
        lambda: folders.create(store, "chat", "Kid", work),  # Nothing made inside it.
    ):
        with pytest.raises(StateError, match="locked"):
            call()
    with pytest.raises(StateError, match="locked"):
        folders.assign(store, [inside], home)
    assert folders.thread_folders(store)[inside]["folder"] == sub
    folders.assign(store, [inside], sub)  # Moving within the closed folder is no escape.
    folders.move(store, home, work)  # A folder moving in locks what is inside it.
    assert locks.locked(store, make_chat_in(store, bot, home))
    folders.assign(store, [outside], work)  # A chat moving in is locked too.
    assert locks.locked(store, outside) and view.chat_closed(outside)
    view.open_folder(work, PASSWORD)
    folders.assign(store, [inside], home)
    folders.rename(store, work, "Renamed")
    folders.delete(store, work)
    with store.db() as db:
        assert "locked-folder:" + work not in [
            row[0]
            for row in db.execute("SELECT key FROM shell_meta WHERE key LIKE 'locked-folder:%'")
        ]
    assert not locks.locked(store, inside)


def make_chat_in(store, bot, folder):
    thread = make(store, bot, "Moved in")
    folders.assign(store, [thread], folder)
    return thread


def test_a_locked_folder_hides_its_chats_in_the_folder_listing_and_keeps_its_name(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    view = app.state.locks
    locks.set_password(store, PASSWORD)
    work = folders.create(store, "chat", "Work")["id"]
    sub = folders.create(store, "chat", "Clients", work)["id"]
    flat = locks.folder_listing(store)["chat"]
    assert named(flat, "Work")["locked"] is False and named(flat, "Work")["open"] is True
    locks.lock_folder(store, work)
    view.close_folder(work)
    listing = locks.folder_listing(store)["chat"]
    assert named(listing, "Work")["locked"] and not named(listing, "Work")["open"]
    assert named(listing, "Clients")["open"] is False  # Shut by the folder above it.
    assert sub in {row["id"] for row in listing}
    view.open_folder(work, PASSWORD)
    listing = locks.folder_listing(store)["chat"]
    assert named(listing, "Work")["open"] is True and named(listing, "Clients")["open"] is True
    assert named(listing, "Clients")["locked"] is False


def test_a_trashed_chat_keeps_its_folders_lock_in_trash(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    view = app.state.locks
    bot = store.create_bot("Aster", "", None, set())
    locks.set_password(store, PASSWORD)
    work = folders.create(store, "chat", "Work")["id"]
    thread = make(store, bot, "Trashed plans")
    folders.assign(store, [thread], work)
    with store.maintenance(), store.db() as db:  # type: ignore[attr-defined]
        retention.Retention.move_to_trash(db, thread)
    locks.lock_folder(store, work)
    view.close_folder(work)
    assert locks.locked(store, thread) and locks.closed(store, thread)
    with store.db() as db:
        items = locks.hide_titles(store, trash.listing(db))
    assert next(item for item in items if item["id"] == thread)["title"] == ""
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        refused = client.post(
            f"/api/trash/{thread}/delete", json={"confirm": True}, headers=headers
        )
        assert refused.status_code == 409
        emptied = client.post("/api/trash/empty", json={"confirm": True, "ids": [item["id"] for item in client.get("/api/trash", headers=headers).json()["items"]]}, headers=headers)
        assert emptied.status_code == 200 and emptied.json()["kept_locked"] == 1
        assert emptied.json()["deleted"] == 0  # A closed locked chat stays in Trash (670b).
        with store.db() as db:
            assert thread in trash.identifiers(db, trash.EVERYTHING)
        view.open_folder(work, PASSWORD)
        gone = client.post(f"/api/trash/{thread}/delete", json={"confirm": True}, headers=headers)
        assert gone.status_code == 200
        with store.db() as db:
            assert thread not in trash.identifiers(db, trash.EVERYTHING)


def test_remove_password_takes_the_folder_locks_off(tmp_path):
    store, _desktop, _manager, _app = host_setup(tmp_path)
    bot = store.create_bot("Aster", "", None, set())
    locks.set_password(store, PASSWORD)
    work = folders.create(store, "chat", "Work")["id"]
    thread = make(store, bot, "Plans")
    folders.assign(store, [thread], work)
    locks.lock_folder(store, work)
    assert locks.locked(store, thread)
    locks.remove_password(store, PASSWORD)
    assert not locks.locked(store, thread) and not locks.closed(store, thread)
    with pytest.raises(StateError, match="Set a password for your chats first"):
        locks.lock_folder(store, work)


def test_a_folder_lock_needs_a_password_and_a_real_folder(tmp_path):
    store, _desktop, _manager, _app = host_setup(tmp_path)
    work = folders.create(store, "chat", "Work")["id"]
    with pytest.raises(StateError, match="Set a password for your chats first"):
        locks.lock_folder(store, work)
    locks.set_password(store, PASSWORD)
    with pytest.raises(StateError, match="no longer exists"):
        locks.lock_folder(store, "0123456789ab")


def test_the_folder_talk_leaves_a_chat_in_a_closed_folder_out(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    view = app.state.locks
    bot = store.create_bot("Aster", "", None, set())
    locks.set_password(store, PASSWORD)
    work = folders.create(store, "chat", "Trip")["id"]
    planner = make(store, bot, "Planner")
    writer = make(store, bot, "Writer")
    folders.assign(store, [planner, writer], work)
    assert folder_talk.mates(store, writer) == [(planner, "Planner")]
    locks.lock_folder(store, work)
    view.close_folder(work)
    assert folder_talk.mates(store, writer) == [] and folder_talk.mates(store, planner) == []
    assert "Planner" not in folder_talk.guidance(store, writer)


def test_a_paired_phone_gets_423_for_a_chat_in_a_closed_folder(tmp_path):
    h = build(tmp_path)
    client = TestClient(h.app, base_url=ORIGIN)
    client.__enter__()
    try:
        headers = phone_unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        h.device = pair(client, headers, phone, [h.bot], caps=[*ALL, "documents"])
        locks.set_password(h.store, PASSWORD)
        work = folders.create(h.store, "chat", "Trip")["id"]
        folders.assign(h.store, [h.thread], work)
        locks.lock_folder(h.store, work)
        locks.VIEWS[h.store].close_folder(work)
        read = phone.get(f"/api/threads/{h.thread}")
        assert read.status_code == 423 and read.json()["code"] == "chat_locked", read.text
        sent = phone.post(
            f"/api/threads/{h.thread}/messages", {"text": "hi"}, rid="folder-lock-0001"
        )
        assert sent.status_code == 423 and sent.json()["code"] == "chat_locked", sent.text
        with h.store.db() as db:
            users = db.execute(
                "SELECT COUNT(*) FROM events WHERE thread_id=? AND kind='user'", (h.thread,)
            ).fetchone()[0]
        assert users == 0
        row = next(
            item for item in phone.get("/api/session").json()["threads"] if item["id"] == h.thread
        )
        assert row["title"] == "" and row["locked"] is True
        assert row["goal"] == ""  # Nothing of the chat but its id, its row and a lock mark.
    finally:
        client.__exit__(None, None, None)
        h.store.close()


def test_a_code_folder_locks_its_sessions_the_same_way(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    view = app.state.locks
    bot = store.create_bot("Aster", "", None, set())
    locks.set_password(store, PASSWORD)
    repos = folders.create(store, "code", "Repos")["id"]
    session = make(store, bot, "Code session")
    workspaces.mark_thread(store, session, "code")
    folders.assign(store, [session], repos)
    locks.lock_folder(store, repos)
    view.close_folder(repos)
    assert locks.locked(store, session) and view.chat_closed(session)
    assert named(locks.folder_listing(store)["code"], "Repos")["open"] is False
    with pytest.raises(StateError, match="locked"):
        folders.assign(store, [session], None)
    view.open_folder(repos, PASSWORD)
    assert not view.chat_closed(session)
    assert named(locks.folder_listing(store)["code"], "Repos")["open"] is True
