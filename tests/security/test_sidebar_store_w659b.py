"""W659b: the sidebar lists the 200 newest chats plus every filed or pinned one, whatever its age,
and pages older chats in 200 at a time; Ctrl+K's search runs off the event loop; a chat switch's
selection is in the profile at once and on disk a moment later. Synthetic profiles only."""

from __future__ import annotations

import json
import threading
import time
from unittest.mock import AsyncMock

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell import chat_web, folders, secure_store
from bot_shell.manager import Manager
from bot_shell.router import InferenceQueue, Router
from bot_shell.secure_store import EncryptedStore
from bot_shell.web import ORIGIN, create_app
from tests.security.test_desktop_control import unlock


def profile(tmp_path, chats=300):
    store = EncryptedStore(tmp_path / "chats.enc", AESGCM.generate_key(bit_length=256))
    bot = store.create_bot("Aster", "", None, set())
    made = []
    with store.batch():
        for index in range(chats):  # Chat 0 is the oldest.
            thread = store.create_thread(bot, f"Chat {index:03d}", "goal")
            store.append(thread, "user", {"text": f"question {index}"})
            made.append(thread)
    return store, bot, made


def app_for(store):
    manager = Manager(store, Router(store, [], InferenceQueue()))
    manager.schemas = AsyncMock(return_value=[])
    return create_app(store, "key", manager=manager)


def test_old_filed_and_pinned_chats_show_and_older_ones_page_in(tmp_path):
    store, _, made = profile(tmp_path)
    folder = folders.create(store, "chat", "Taxes")["id"]
    folders.assign(store, [made[0]], folder)  # The oldest chat, far past the 200 newest.
    with store.db() as db:
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,'1')", ("pinned:" + made[1],))
    with TestClient(app_for(store), base_url=ORIGIN) as client:
        headers = unlock(client)
        first = client.get("/api/state", headers=headers).json()
        ids = [row["id"] for row in first["threads"]]
        assert ids[:200] == made[:99:-1]  # The 200 newest, newest first, as before.
        assert ids[200:] == [made[0], made[1]] or ids[200:] == [made[1], made[0]]
        filed = next(row for row in first["threads"] if row["id"] == made[0])
        assert filed["folder"] == folder and filed["folder_name"] == "Taxes"
        assert next(row for row in first["threads"] if row["id"] == made[1])["pinned"] is True
        assert first["threads_more"] is True
        more = client.get("/api/state?threads=400", headers=headers).json()
        assert sorted(row["id"] for row in more["threads"]) == sorted(made)
        assert len(more["threads"]) == 300 and more["threads_more"] is False
        # A nonsense limit is the first page; a huge one is capped.
        assert len(client.get("/api/state?threads=x", headers=headers).json()["threads"]) == 202
        assert client.get("/api/state?threads=99999999", headers=headers).status_code == 200
    store.close()


def test_a_slow_search_never_holds_other_requests(tmp_path, monkeypatch):
    """Through a real server: two requests at once, the first one's search held for 1.5 s."""
    import socket

    import uvicorn

    from bot_shell import web

    store, _, _ = profile(tmp_path, chats=3)
    started = threading.Event()

    def slow(store_, query, limit=30, skip=frozenset()):  # skip: the closed locked chats (9f955db).
        with store_.db():  # A long scan holds the profile, as a real one does.
            started.set()
            time.sleep(1.5)
        return []

    monkeypatch.setattr(chat_web, "search", slow)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    monkeypatch.setattr(web, "PORT", port)
    monkeypatch.setattr(web, "ORIGIN", origin)
    server = uvicorn.Server(
        uvicorn.Config(app_for(store), host="127.0.0.1", port=port, log_level="error", ws="none")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        client = httpx.Client(base_url=origin, timeout=20, headers={"Origin": origin})
        csrf = client.post("/api/unlock", json={"key": "key"}).json()["csrf"]
        client.headers["x-csrf-token"] = csrf
        result: dict = {}
        searching = threading.Thread(
            target=lambda: result.update(found=client.get("/api/search?q=question").json())
        )
        searching.start()
        assert started.wait(5)
        began = time.monotonic()
        # The event loop answers (the heartbeat, a reply's live stream, the page's files); a
        # request that reads the profile itself still waits for it.
        assert client.get("/health").json()["status"] == "ready"
        assert time.monotonic() - began < 0.75  # Not after the search's 1.5 s.
        searching.join(10)
        assert result["found"] == {"results": []}
    finally:
        server.should_exit = True
        thread.join(10)
        store.close()


def test_a_switch_is_saved_at_once_in_memory_and_to_disk_a_moment_later(tmp_path, monkeypatch):
    monkeypatch.setattr(secure_store, "LAZY_SAVE", 0.3)
    store, bot, made = profile(tmp_path, chats=3)
    key = store.cipher
    writes = []
    real = secure_store.atomic_write
    monkeypatch.setattr(
        secure_store, "atomic_write", lambda path, data: (writes.append(path), real(path, data))
    )
    with TestClient(app_for(store), base_url=ORIGIN) as client:
        headers = unlock(client)
        writes.clear()  # The host's own start.
        for thread in made:
            body = {"bot_id": bot, "thread_id": thread}
            assert client.post("/api/selection", json=body, headers=headers).status_code == 200
        assert writes == []  # Three switches, no disk write on their path.
        state = client.get("/api/state", headers=headers).json()
        assert state["selection"] == {"bot_id": bot, "thread_id": made[-1]}  # Readers see it now.
        deadline = time.monotonic() + 5
        while not writes and time.monotonic() < deadline:
            time.sleep(0.02)
        assert len(writes) == 1  # The three coalesced into one write.
    saved = store.path.read_bytes()
    offset = len(secure_store.MAGIC)
    plain = key.decrypt(saved[offset : offset + 12], saved[offset + 12 :], secure_store.MAGIC)
    assert json.dumps({"bot_id": bot, "thread_id": made[-1]}).encode() in plain
    store.close()


def test_a_lazy_write_rides_on_the_next_save_and_close_writes_one_left(tmp_path):
    store, bot, made = profile(tmp_path, chats=2)
    before = store.path.read_bytes()
    with store.lazy(), store.db() as db:
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES ('selection',?)", ("lazy-one",))
    assert store.path.read_bytes() == before and store.pending is True
    store.append(made[0], "user", {"text": "an ordinary write saves everything"})
    assert store.pending is False and store.lazy_timer is not None
    store.flush()  # Nothing left: the timer's own run writes nothing more.
    assert store.lazy_timer is None
    with store.lazy(), store.db() as db:
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES ('selection',?)", ("lazy-two",))
    path, cipher = store.path, store.cipher
    store.close()  # Writes what is left.
    saved = path.read_bytes()
    offset = len(secure_store.MAGIC)
    plain = cipher.decrypt(saved[offset : offset + 12], saved[offset + 12 :], secure_store.MAGIC)
    assert b"lazy-two" in plain and b"an ordinary write saves everything" in plain
