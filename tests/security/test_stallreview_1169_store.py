"""STALL review (1.1.69, independent reviewer): failing tests for the defects found in 2e289501's store changes.

Each test states what secure_store.py / store.py say they do, then checks it. Synthetic profiles only.
"""

from __future__ import annotations

import threading
import time

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell import secure_store
from bot_shell.secure_store import EncryptedStore, StorageQuotaError
from bot_shell.store import Store


@pytest.fixture
def saved(tmp_path):
    key = AESGCM.generate_key(bit_length=256)
    store = EncryptedStore(tmp_path / "state.enc", key)
    bot = store.create_bot("Aster", "", None, set())
    thread = store.create_thread(bot, "A chat", "goal")
    yield store, key, thread
    store.close()


def texts(store: Store, thread: str) -> list[str]:
    import json

    with store.db() as db:
        rows = db.execute(
            "SELECT body FROM events WHERE thread_id=? AND kind='user' ORDER BY id", (thread,)
        ).fetchall()
    return [json.loads(row[0]).get("text") for row in rows]


def on_disk_texts(store: EncryptedStore, key: bytes, thread: str) -> list[str]:
    again = EncryptedStore(store.path, key)
    try:
        return texts(again, thread)
    finally:
        again.close()


def on_disk_meta(store: EncryptedStore, key: bytes, name: str):
    again = EncryptedStore(store.path, key)
    try:
        with again.db() as db:
            return db.execute("SELECT value FROM shell_meta WHERE key=?", (name,)).fetchone()
    finally:
        again.close()


# ---- 1. a reader waits for the disk while a durable write waits behind the timer's write -------------------------
def test_a_read_does_not_wait_while_a_durable_write_waits_for_the_timers_write(saved, monkeypatch):
    """secure_store.py write() holds ``disk`` while the caller holds ``guard`` (db() takes guard first), so a
    durable write that meets a timer's write on its way blocks every reader and writer until that write ends.
    The commit's claim ("the timer's write runs outside the store's lock; it kept every reader and writer
    waiting") holds only while no durable write arrives during it."""
    store, key, thread = saved
    monkeypatch.setattr(secure_store, "LAZY_SAVE", 0.05)
    started, release = threading.Event(), threading.Event()
    real = EncryptedStore.save
    main = threading.current_thread()

    def slow(self, snapshot):
        if threading.current_thread() is not main:
            started.set()
            assert release.wait(10)
        real(self, snapshot)

    monkeypatch.setattr(EncryptedStore, "save", slow)
    with store.deferred():
        store.append(thread, "user", {"text": "deferred"})
    assert started.wait(5)  # The timer's write is on its way, from its own thread.
    writer = threading.Thread(target=lambda: store.append(thread, "user", {"text": "durable"}), daemon=True)
    writer.start()
    time.sleep(0.2)  # The durable write is now waiting for the disk while it holds the guard.
    seen: dict[str, list[str]] = {}
    reader = threading.Thread(target=lambda: seen.update(texts=texts(store, thread)), daemon=True)
    reader.start()
    reader.join(1.0)
    waited = reader.is_alive()
    release.set()
    writer.join(10)
    reader.join(10)
    assert not waited, "a read waited for the disk while a durable write held the store's lock"
    assert seen["texts"] == ["deferred", "durable"]


# ---- 2. a failed snapshot clears pending: the deferred write is never written -------------------------------------
class _FailingSnapshot:
    """Wraps the connection; serialize() fails once, as a memory error under pressure would."""

    def __init__(self, inner):
        self._inner = inner
        self.fail = False

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def __enter__(self):
        return self._inner.__enter__()

    def __exit__(self, *exc):
        return self._inner.__exit__(*exc)

    def serialize(self):
        if self.fail:
            self.fail = False
            raise MemoryError("injected: snapshot could not be copied")
        return self._inner.serialize()


def test_a_deferred_write_whose_snapshot_fails_is_not_dropped_silently(saved):
    """flush() sets ``pending`` False before serialize() (secure_store.py ~401). If the copy fails, nothing is
    written, nothing is retried, no timer is left, and the store is not poisoned: the committed reply is then in
    memory only, and a close() (or any later flush) leaves it there. Expected: the write is still on disk after
    close, or the store is marked as unable to save."""
    store, key, thread = saved
    inner = store.connection
    proxy = _FailingSnapshot(inner)
    store.connection = proxy
    with store.deferred():
        store.append(thread, "user", {"text": "deferred one"})
    proxy.fail = True
    with pytest.raises(MemoryError):
        store.flush()
    store.connection = inner
    store.close()
    assert on_disk_texts(store, key, thread) == ["deferred one"]


# ---- 3. a durable record inside a batch inside a deferred context ------------------------------------------------
def test_a_durable_record_outside_a_deferred_context_is_on_disk_at_once(saved):
    """Control: Store.durable() written with no deferred context commits and is saved at once."""
    store, key, thread = saved
    with Store.durable(), store.db() as db:
        db.execute("INSERT INTO shell_meta VALUES (?,?)", ("stage-control", b"x"))
    assert on_disk_meta(store, key, "stage-control") is not None


def test_a_durable_record_inside_a_batch_inside_a_deferred_context_is_on_disk_at_once(saved):
    """Store.durable()'s docstring: inside a deferred context these writes are saved as they commit all the same.
    secure_store.py batch() exit (~357-366) reads DEFERRED at the exit and saves nothing it wrote itself, so a
    durable record written in a batch that sits in a deferred context stays pending until the timer or the next
    save. The record is the image stage journal that must be on disk before its file is written (image_artifacts)."""
    store, key, thread = saved
    with store.deferred(), store.batch():
        with Store.durable(), store.db() as db:
            db.execute("INSERT INTO shell_meta VALUES (?,?)", ("stage-nested", b"x"))
    assert on_disk_meta(store, key, "stage-nested") is not None


# ---- 4. a schema statement is held to the limit like any write ----------------------------------------------------
@pytest.mark.xfail(
    strict=True,
    reason="STALLREVIEW F4, left as it is (the lead, 2026-12-02): no schema statement runs in a db() body outside "
    "start-up, a profile it grows stays under the hard limit it can be opened at, and an explicit BEGIN on every "
    "call would change nested calls and cost every read two more statements",
)
def test_a_schema_statement_over_the_limit_is_refused_like_a_row_write(saved, monkeypatch):
    """db() checks the quota before the commit only when a transaction is open (secure_store.py ~421). A CREATE
    TABLE ... AS SELECT runs in autocommit (no implicit BEGIN before DDL), so it is committed and only the hard
    ceiling (MAX_STATE + RECOVERY_RESERVE) is checked afterwards: a profile can grow past MAX_STATE by a schema
    statement, which the same amount of rows could not do. Latent: no production body runs DDL."""
    store, key, thread = saved
    monkeypatch.setattr(secure_store, "MAX_STATE", store.allocated + 50_000)
    with pytest.raises(StorageQuotaError):  # Control: the same size of rows is refused.
        with store.db() as db:
            db.execute("INSERT INTO shell_meta VALUES (?,?)", ("blob", b"\x01" * 220_000))
    with pytest.raises(StorageQuotaError):
        with store.db() as db:
            db.execute(
                "CREATE TABLE big AS WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<260) "
                "SELECT randomblob(1000) AS b FROM c"
            )
    assert store.allocated <= secure_store.MAX_STATE
