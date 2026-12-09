"""CH67 review (1.1.67, chat): Branch and Duplicate of a locked chat make an unlocked copy.

A locked chat (LOCKS, locks.py) hides its title wherever chats are listed and serves nothing of itself until the lock
password opens it. Opened for this run, its reply's "Branch from here" or the sidebar's Duplicate (chat_web.branch /
duplicate -> copy_conversation) copies every message into a new chat that has no lock: listed by its title ("Branch ·
<title>", "<title> (copy)") and readable by anyone at this PC once the original locks again, with no password.
copy_conversation keeps the folder (a locked folder still covers the copy) but not the chat's own lock record.
Synthetic store, chats and lock password; no page, no model.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from bot_shell import locks
from bot_shell.web import ORIGIN
from tests.security.test_command_gates_psfixb import setup as host_setup
from tests.security.test_command_gates_psfixb import unlock
from tests.security.test_locks_zdr_foldertalk_512 import PASSWORD


def locked_open_chat(client, headers, store, bot):
    thread = store.create_thread(bot, "Private plans", "goal")
    store.append(thread, "user", {"text": "The private words."})
    reply = store.append(thread, "assistant", {"text": "A private answer."})
    assert client.post("/api/locks/password", json={"password": PASSWORD}, headers=headers).status_code == 200
    assert client.post(f"/api/threads/{thread}/lock", json={}, headers=headers).json() == {"locked": True}
    opened = client.post(f"/api/threads/{thread}/unlock", json={"password": PASSWORD}, headers=headers)
    assert opened.status_code == 200 and opened.json()["open"] is True
    return thread, reply


def test_a_branch_of_a_locked_chat_is_locked_too(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    bot = store.create_bot("Aster", "", None, set())
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        thread, reply = locked_open_chat(client, headers, store, bot)
        made = client.post(f"/api/threads/{thread}/branch", json={"event": reply}, headers=headers)
        assert made.status_code == 200, made.text
        copy = made.json()["id"]
        assert client.post("/api/locks/close", json={}, headers=headers).status_code == 200  # Lock now.
        assert locks.locked(store, copy), "the branch has no lock"
        read = client.get(f"/api/threads/{copy}", headers=headers)
        assert read.status_code != 200 or "private words" not in read.text, "the branch is read without the password"
    store.close()


def test_a_duplicate_of_a_locked_chat_is_locked_too(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    bot = store.create_bot("Aster", "", None, set())
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        thread, _reply = locked_open_chat(client, headers, store, bot)
        made = client.post(f"/api/threads/{thread}/duplicate", json={}, headers=headers)
        assert made.status_code == 200, made.text
        copy = made.json()["id"]
        assert client.post("/api/locks/close", json={}, headers=headers).status_code == 200
        assert locks.locked(store, copy), "the duplicate has no lock"
    store.close()


def test_the_copy_opens_with_its_open_source_and_closes_with_lock_now(tmp_path):
    # The fix (1.1.67): the copy is locked, and open in this run as its source is (the same password opened it).
    store, _desktop, _manager, app = host_setup(tmp_path)
    bot = store.create_bot("Aster", "", None, set())
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        thread, reply = locked_open_chat(client, headers, store, bot)
        copy = client.post(f"/api/threads/{thread}/branch", json={"event": reply}, headers=headers).json()["id"]
        read = client.get(f"/api/threads/{copy}", headers=headers)
        assert read.status_code == 200 and "private words" in read.text  # Opened with its source.
        assert client.post("/api/locks/close", json={}, headers=headers).status_code == 200
        assert client.get(f"/api/threads/{copy}", headers=headers).status_code == 423
        listed = client.get("/api/state", headers=headers).json()["threads"]
        row = next(item for item in listed if item["id"] == copy)
        assert row["title"] == "" and row["locked"] is True  # Its title is hidden like its source's.
    store.close()


def test_control_a_copy_of_an_unlocked_chat_has_no_lock(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    bot = store.create_bot("Aster", "", None, set())
    thread = store.create_thread(bot, "Plain plans", "goal")
    store.append(thread, "user", {"text": "Plain words."})
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        copy = client.post(f"/api/threads/{thread}/duplicate", json={}, headers=headers).json()["id"]
        assert not locks.locked(store, copy)
    store.close()


def test_control_the_original_itself_is_closed_after_lock_now(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    bot = store.create_bot("Aster", "", None, set())
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        thread, _reply = locked_open_chat(client, headers, store, bot)
        assert client.post("/api/locks/close", json={}, headers=headers).status_code == 200
        assert client.get(f"/api/threads/{thread}", headers=headers).status_code != 200
    store.close()
