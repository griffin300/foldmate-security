"""STALL (1.1.69, lead): fewer whole-profile saves on the host's event loop, with the same guarantees.

Measured 2026-12-02 on a synthetic profile: every write serialized, encrypted and fsynced the whole profile on the
caller's thread (about 2 ms a MB: 140 ms at 64 MB, 370 ms at 200 MB); a plain reply made three of them on the event
loop and one silent video idle prompt nine, so a paired phone's requests and the page stood still meanwhile.

- A snapshot of the whole profile is taken only when it is written. The quota is checked before the commit (SQLite's
  own page counts), so a write over it is rolled back by SQLite itself, exactly, and no copy of the profile is kept in
  memory to go back to.
- Store.deferred(): a context whose writes are committed and checked at once, and reach the disk with the next save or
  LAZY_SAVE seconds later, written outside the store's lock and never after a newer snapshot.

Synthetic profiles only."""

from __future__ import annotations

import asyncio
import json
import random
import threading
import time

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell import secure_store
from bot_shell.secure_store import EncryptedStore, StorageQuotaError
from bot_shell.store import DEFERRED, Store


@pytest.fixture
def saved(tmp_path, monkeypatch):
    key = AESGCM.generate_key(bit_length=256)
    store = EncryptedStore(tmp_path / "state.enc", key)
    writes: list[str] = []
    real = secure_store.atomic_write

    def counted(path, content):
        if path == store.path:
            writes.append(threading.current_thread().name)
        real(path, content)

    monkeypatch.setattr(secure_store, "atomic_write", counted)
    bot = store.create_bot("Aster", "", None, set())
    thread = store.create_thread(bot, "A chat", "goal")
    writes.clear()
    yield store, key, writes, thread
    store.close()


def texts(store: Store, thread: str) -> list[str]:
    with store.db() as db:
        rows = db.execute("SELECT body FROM events WHERE thread_id=? AND kind='user' ORDER BY id", (thread,)).fetchall()
    return [json.loads(row[0]).get("text") for row in rows]


def on_disk(store: EncryptedStore, key: bytes, thread: str) -> list[str]:
    """What a fresh start reads from the file."""
    again = EncryptedStore(store.path, key)
    try:
        return texts(again, thread)
    finally:
        again.close()


def wait_for(check, seconds: float = 5.0) -> None:
    deadline = time.monotonic() + seconds
    while not check():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.01)


# ---- deferred writes ---------------------------------------------------------------------------------------------
def test_a_deferred_write_is_committed_at_once_and_on_disk_with_the_next_save(saved):
    store, key, writes, thread = saved
    with store.deferred():
        assert DEFERRED.get() is True
        store.append(thread, "user", {"text": "deferred one"})
        store.append(thread, "user", {"text": "deferred two"})
    assert DEFERRED.get() is False
    assert texts(store, thread) == ["deferred one", "deferred two"]  # Readers see them now.
    assert writes == [] and store.pending is True and on_disk(store, key, thread) == []
    store.append(thread, "user", {"text": "an ordinary write"})  # Saved as it commits, with what waited.
    assert len(writes) == 1 and store.pending is False
    assert on_disk(store, key, thread) == ["deferred one", "deferred two", "an ordinary write"]


def test_the_timer_writes_what_waits_from_its_own_thread_and_close_writes_what_is_left(saved, monkeypatch):
    store, key, writes, thread = saved
    monkeypatch.setattr(secure_store, "LAZY_SAVE", 0.2)
    with store.deferred():
        store.append(thread, "user", {"text": "for the timer"})
    assert writes == []
    wait_for(lambda: len(writes) == 1)
    assert writes[0] != threading.current_thread().name  # Never the caller's thread.
    store.flush()  # Nothing waits; it returns once the timer's write on its way is in the file.
    assert len(writes) == 1 and store.lazy_timer is None
    assert on_disk(store, key, thread) == ["for the timer"]
    monkeypatch.setattr(secure_store, "LAZY_SAVE", 60.0)
    with store.deferred():
        store.append(thread, "user", {"text": "for close"})
    store.flush()  # As the host's own close does first; the store's close() writes what is left too (below).
    assert on_disk(store, key, thread) == ["for the timer", "for close"]


def test_close_writes_what_is_left(tmp_path, monkeypatch):
    monkeypatch.setattr(secure_store, "LAZY_SAVE", 3600.0)
    key = AESGCM.generate_key(bit_length=256)
    store = EncryptedStore(tmp_path / "state.enc", key)
    bot = store.create_bot("Aster", "", None, set())
    thread = store.create_thread(bot, "A chat", "goal")
    with store.deferred():
        store.append(thread, "user", {"text": "left for close"})
    assert store.pending is True
    path = store.path
    store.close()
    again = EncryptedStore(path, key)
    try:
        assert texts(again, thread) == ["left for close"]
    finally:
        again.close()


def test_a_deferred_batch_waits_too_and_an_ordinary_batch_still_writes_once_at_its_end(saved):
    store, key, writes, thread = saved
    with store.deferred(), store.batch():
        store.append(thread, "user", {"text": "one"})
        store.append(thread, "user", {"text": "two"})
    assert writes == [] and store.pending is True
    with store.batch():
        store.append(thread, "user", {"text": "three"})
        store.append(thread, "user", {"text": "four"})
        assert writes == []
    assert len(writes) == 1 and store.pending is False
    assert on_disk(store, key, thread) == ["one", "two", "three", "four"]


def test_a_batch_that_wrote_nothing_leaves_what_waited_to_the_timer(saved):
    """A reply's words wait for the next save; a batch around reads only (the next request's) is not that save."""
    store, key, writes, thread = saved
    with store.deferred():
        store.append(thread, "user", {"text": "waiting"})
    with store.batch():
        assert texts(store, thread) == ["waiting"]
    assert writes == [] and store.pending is True and store.lazy_timer is not None
    with store.batch():  # One that writes takes what waited with it.
        store.append(thread, "user", {"text": "batched"})
    assert len(writes) == 1 and store.pending is False
    assert on_disk(store, key, thread) == ["waiting", "batched"]


def test_a_worker_thread_and_a_task_inherit_the_context_and_another_context_does_not(saved):
    store, key, writes, thread = saved

    async def main():
        with store.deferred():
            await asyncio.to_thread(store.append, thread, "user", {"text": "from a worker thread"})
            await asyncio.create_task(asyncio.to_thread(store.append, thread, "user", {"text": "from a task"}))
        assert writes == []
        await asyncio.to_thread(store.append, thread, "user", {"text": "outside"})
        assert len(writes) == 1

    asyncio.run(main())
    assert on_disk(store, key, thread) == ["from a worker thread", "from a task", "outside"]


# ---- never an older snapshot after a newer one --------------------------------------------------------------------
def test_a_snapshot_a_newer_one_replaced_is_not_written(saved):
    store, key, writes, thread = saved
    store.append(thread, "user", {"text": "first"})
    older, older_number = store.connection.serialize(), store.sequence
    store.append(thread, "user", {"text": "second"})
    assert len(writes) == 2 and store.written == store.sequence
    store.write(older, older_number)  # As a timer's write that lost the race would.
    assert len(writes) == 2 and on_disk(store, key, thread) == ["first", "second"]


def test_a_slow_timer_write_never_overwrites_the_write_that_followed_it(saved, monkeypatch):
    store, key, writes, thread = saved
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
    assert started.wait(5)  # The timer's write is on its way, outside the guard:
    assert texts(store, thread) == ["deferred"]  # a read doesn't wait for it,
    with store.deferred():
        store.append(thread, "user", {"text": "committed meanwhile"})  # nor does a write that waits for the disk.
    done = threading.Event()

    def durable():
        store.append(thread, "user", {"text": "durable after"})
        done.set()

    worker = threading.Thread(target=durable)
    worker.start()
    time.sleep(0.2)
    assert not done.is_set()  # One snapshot on its way at a time: the durable write waits its turn.
    release.set()
    worker.join(10)
    assert done.is_set()
    wait_for(lambda: store.lazy_timer is None)
    store.flush()
    assert on_disk(store, key, thread) == ["deferred", "committed meanwhile", "durable after"]


# ---- LANDED: flush() returns once a write on its way is in the file ------------------------------------------------
def gated_write(store, monkeypatch):
    """The store's write held between its snapshot (taken, the guard released) and the disk lock: where a flush() from
    another thread saw neither ``pending`` nor a held ``disk`` and returned with the write not yet in the file."""
    reached, release = threading.Event(), threading.Event()
    real = store.write

    def held(snapshot, sequence):
        reached.set()
        assert release.wait(10)
        real(snapshot, sequence)

    monkeypatch.setattr(store, "write", held)
    return reached, release


def test_flush_waits_for_a_snapshot_another_thread_has_not_brought_to_the_disk_yet(saved, monkeypatch):
    store, key, writes, thread = saved
    with store.deferred():
        store.append(thread, "user", {"text": "the message"})  # Waits for the next save, as a sent message does.
    reached, release = gated_write(store, monkeypatch)
    worker = threading.Thread(target=lambda: store.append(thread, "user", {"text": "another chat's record"}))
    worker.start()
    assert reached.wait(5)  # Its snapshot holds the message too; nothing "waits" any more, and the disk lock is free.
    assert not store.pending and not store.disk.locked() and store.taken > store.written
    flushed = threading.Event()
    flusher = threading.Thread(target=lambda: (store.flush(), flushed.set()))
    flusher.start()
    time.sleep(0.3)
    assert not flushed.is_set() and writes == []  # Not in the file: flush() has not said it is.
    assert texts(store, thread) == ["the message", "another chat's record"]  # Readers go on meanwhile.
    release.set()
    flusher.join(10)
    worker.join(10)
    assert flushed.is_set() and len(writes) == 1 and store.written == store.taken == store.sequence
    assert on_disk(store, key, thread) == ["the message", "another chat's record"]


def test_flush_returns_when_the_write_it_waited_for_fails(saved, monkeypatch):
    store, key, writes, thread = saved
    reached, release = gated_write(store, monkeypatch)

    def refused(snapshot):
        store.poisoned = True
        raise secure_store.StorageWriteError("Synthetic full disk")

    monkeypatch.setattr(store, "save", refused)
    failed: list[BaseException] = []

    def write():
        try:
            store.append(thread, "user", {"text": "never saved"})
        except secure_store.StorageWriteError as exc:
            failed.append(exc)

    worker = threading.Thread(target=write)
    worker.start()
    assert reached.wait(5)
    flushed = threading.Event()
    flusher = threading.Thread(target=lambda: (store.flush(), flushed.set()))
    flusher.start()
    time.sleep(0.2)
    assert not flushed.is_set()
    release.set()
    flusher.join(10)
    worker.join(10)
    assert flushed.is_set() and failed and store.poisoned  # The caller of flush() reads ``poisoned`` (saved_off_loop).
    assert on_disk(store, key, thread) == []


def test_flush_writes_from_memory_when_a_taken_snapshot_never_arrives(saved, monkeypatch):
    store, key, writes, thread = saved
    monkeypatch.setattr(secure_store, "LANDING_WAIT", 0.2)
    real = store.write
    dropped: list[int] = []

    def lost(snapshot, sequence):
        if not dropped:
            dropped.append(sequence)  # As a thread stopped between its snapshot and the disk.
            return
        real(snapshot, sequence)

    monkeypatch.setattr(store, "write", lost)
    store.append(thread, "user", {"text": "taken, never written"})
    assert writes == [] and store.taken > store.written and not store.pending
    began = time.monotonic()
    store.flush()
    assert 0.15 < time.monotonic() - began < 5
    assert len(writes) == 1 and store.written == store.sequence
    assert on_disk(store, key, thread) == ["taken, never written"]


def test_flush_with_nothing_on_its_way_returns_at_once(saved):
    store, key, writes, thread = saved
    store.append(thread, "user", {"text": "saved as it commits"})
    began = time.monotonic()
    for _ in range(200):
        store.flush()
    assert time.monotonic() - began < 1 and len(writes) == 1


# ---- the quota: checked before the commit, undone exactly ----------------------------------------------------------
def test_no_copy_of_the_profile_is_kept_and_a_batch_serializes_once(saved):
    store, key, writes, thread = saved
    assert not hasattr(store, "last_snapshot") and not hasattr(store, "unsaved")

    class Counting:
        def __init__(self, real):
            self.real, self.serialized = real, 0

        def serialize(self, *args, **kwargs):
            self.serialized += 1
            return self.real.serialize(*args, **kwargs)

        def __enter__(self):
            return self.real.__enter__()

        def __exit__(self, *exc):
            return self.real.__exit__(*exc)

        def __getattr__(self, name):
            return getattr(self.real, name)

    counting = Counting(store.connection)
    store.connection = counting  # type: ignore[assignment]
    try:
        with store.batch():
            for index in range(6):
                store.append(thread, "user", {"text": f"in a batch {index}"})
            assert counting.serialized == 0
        assert counting.serialized == 1 and len(writes) == 1
        with store.deferred():
            for index in range(6):
                store.append(thread, "user", {"text": f"deferred {index}"})
        assert counting.serialized == 1  # None until something is written.
        store.events(thread)
        assert counting.serialized == 1  # A read never takes one.
        store.append(thread, "user", {"text": "durable"})
        assert counting.serialized == 2
    finally:
        store.connection = counting.real


@pytest.mark.parametrize("how", ["plain", "batch", "deferred", "lazy"])
def test_a_write_over_the_quota_is_undone_exactly_and_the_store_goes_on(saved, monkeypatch, how):
    store, key, writes, thread = saved
    store.append(thread, "user", {"text": "kept before"})
    monkeypatch.setattr(secure_store, "MAX_STATE", store.allocated + 24 * 1024)
    monkeypatch.setattr(secure_store, "RECOVERY_RESERVE", 0)
    before = (store.allocated, store.used, store.sequence, len(writes))
    context = {"plain": None, "batch": store.batch, "deferred": store.deferred, "lazy": store.lazy}[how]

    def too_big():
        with pytest.raises(StorageQuotaError):
            store.append(thread, "user", {"text": "x" * 60_000})

    if context is None:
        too_big()
    else:
        with context():
            too_big()
    assert not store.poisoned and not store.connection.in_transaction
    assert (store.allocated, store.used, store.sequence, len(writes)) == before  # Nothing of it was accepted.
    assert store.sizes() == before[:2] and len(store.connection.serialize()) == before[0]
    assert texts(store, thread) == ["kept before"]
    store.append(thread, "user", {"text": "kept after"})  # A write that fits goes on as ever.
    assert on_disk(store, key, thread) == ["kept before", "kept after"]
    assert store.path.stat().st_size <= secure_store.MAX_STATE + 128


def test_over_the_limit_a_write_that_shrinks_is_taken_and_one_that_grows_is_not(saved, monkeypatch):
    store, key, writes, thread = saved
    for index in range(40):
        store.append(thread, "user", {"text": f"{index:02d} " + "y" * 4000})
    monkeypatch.setattr(secure_store, "MAX_STATE", store.allocated - 8 * 1024)  # Already over, as after a limit change.
    monkeypatch.setattr(secure_store, "RECOVERY_RESERVE", 64 * 1024)
    with pytest.raises(StorageQuotaError):
        store.append(thread, "user", {"text": "z" * 30_000})
    with store.db() as db:  # Deleting is how the person gets out of it.
        db.execute("DELETE FROM events WHERE thread_id=? AND id IN (SELECT id FROM events WHERE thread_id=? LIMIT 10)", (thread, thread))
    assert len(texts(store, thread)) == 30 and len(on_disk(store, key, thread)) == 30
    with store.maintenance():  # Host recovery and cleanup may use the reserve; never past it.
        store.append(thread, "user", {"text": "a recovery note"})
        with pytest.raises(StorageQuotaError):
            for _ in range(4):
                store.append(thread, "user", {"text": "w" * 60_000})
    assert not store.poisoned and "a recovery note" in texts(store, thread)
    assert store.allocated <= secure_store.MAX_STATE + secure_store.RECOVERY_RESERVE
    assert on_disk(store, key, thread) == texts(store, thread)


# ---- many threads at once ------------------------------------------------------------------------------------------
def test_writers_readers_and_the_timer_together_never_hang_and_the_file_ends_as_memory_has_it(tmp_path, monkeypatch):
    """STALLFIX (1.1.69): durable, deferred, lazy and batched writers, a flusher and readers on one store for a moment.
    No thread hangs (the guard is always taken before the disk lock, and a write waits for the disk without the
    guard), none fails, a write saved as it commits is in the file when its call returns (checked from the writer's
    own thread, while the others go on), and after close a fresh start reads exactly what memory held."""
    monkeypatch.setattr(secure_store, "LAZY_SAVE", 0.02)
    key = AESGCM.generate_key(bit_length=256)
    store = EncryptedStore(tmp_path / "state.enc", key)
    bot = store.create_bot("Aster", "", None, set())
    thread = store.create_thread(bot, "A chat", "goal")
    stop, errors = threading.Event(), []
    offset = len(secure_store.MAGIC)

    def in_file(text: str) -> bool:
        data = store.path.read_bytes()
        plain = store.cipher.decrypt(data[offset : offset + 12], data[offset + 12 :], secure_store.MAGIC)
        return text.encode() in plain

    def durable():
        count = 0
        while not stop.is_set():
            text = f"zzq-durable-{count}"
            store.append(thread, "user", {"text": text})
            if count % 7 == 0 and not in_file(text):
                errors.append(f"{text} was not in the file when its write returned")
            count += 1
            time.sleep(0.002)

    def deferred():
        count = 0
        while not stop.is_set():
            with store.deferred():
                store.append(thread, "user", {"text": f"zzq-deferred-{count}"})
            count += 1
            time.sleep(0.001)

    def lazy():
        count = 0
        while not stop.is_set():
            with store.lazy():
                store.append(thread, "user", {"text": f"zzq-lazy-{count}"})
            count += 1
            time.sleep(0.003)

    def batched():
        count = 0
        while not stop.is_set():
            with store.batch():
                store.append(thread, "user", {"text": f"zzq-batch-{count}-a"})
                with store.deferred():
                    store.append(thread, "user", {"text": f"zzq-batch-{count}-b"})
            if count % 5 == 0 and not in_file(f"zzq-batch-{count}-b"):
                errors.append(f"batch {count} was not in the file when it ended")
            count += 1
            time.sleep(0.003)

    def sender():
        # LANDED: a message's route commits in a deferred context, then asks for the save and answers "sent" on its
        # word: whatever the other threads are doing, the message is in the file once flush() has returned.
        count = 0
        while not stop.is_set():
            text = f"zzq-sent-{count}"
            with store.deferred():
                store.append(thread, "user", {"text": text})
            store.flush()
            if count % 3 == 0 and not in_file(text):
                errors.append(f"{text} was not in the file when flush() returned")
            count += 1
            time.sleep(0.002)

    def flusher():
        while not stop.is_set():
            store.flush()
            time.sleep(0.004)

    def reader():
        while not stop.is_set():
            texts(store, thread)

    def guarded(work):
        def run():
            try:
                work()
            except Exception as exc:  # Anything a thread raises fails the test below.
                errors.append(f"{work.__name__}: {exc!r}")

        return run

    workers = [threading.Thread(target=guarded(work), daemon=True) for work in (durable, deferred, lazy, batched, sender, sender, flusher, reader, reader)]
    for worker in workers:
        worker.start()
    time.sleep(1.5)
    stop.set()
    for worker in workers:
        worker.join(20)
    assert not [worker for worker in workers if worker.is_alive()], "a thread is still waiting: a deadlock"
    assert errors == []
    held = texts(store, thread)
    assert len(held) > 50 and not store.poisoned
    path = store.path
    store.close()
    again = EncryptedStore(path, key)
    try:
        assert texts(again, thread) == held
    finally:
        again.close()


# ---- READSTAT: a read costs no question to the disk -----------------------------------------------------------------
def test_a_read_never_asks_the_disk_whether_the_file_is_there(saved, monkeypatch):
    """READSTAT (1.1.69): db() asked the disk whether the saved file exists on every call, reads too. That stat was
    nearly the whole cost of a read (108 of about 115 microseconds, measured 2026-12-02; 6 without it), hundreds of
    times a turn and a poll. The store remembers it now."""
    store, key, writes, thread = saved
    asked: list[object] = []
    kind = type(store.path)
    real = kind.exists
    monkeypatch.setattr(kind, "exists", lambda self, *a, **k: (asked.append(self), real(self, *a, **k))[1])
    for _ in range(50):
        with store.db() as db:
            db.execute("SELECT 1").fetchone()
    assert texts(store, thread) == []
    assert store.path not in asked and writes == [] and store.on_disk is True
    store.append(thread, "user", {"text": "a write"})  # Writes go on as ever.
    assert len(writes) == 1 and store.path not in asked


def test_a_new_profile_is_written_at_its_first_use_and_an_opened_one_only_when_it_changes(tmp_path, monkeypatch):
    key = AESGCM.generate_key(bit_length=256)
    path = tmp_path / "new.enc"
    writes: list[int] = []
    real = secure_store.atomic_write
    monkeypatch.setattr(secure_store, "atomic_write", lambda target, content: (writes.append(1), real(target, content))[1])
    store = EncryptedStore(path, key)
    assert path.exists() and store.on_disk is True and writes  # Made with its tables: written.
    store.close()
    writes.clear()
    again = EncryptedStore(path, key)
    try:
        assert again.on_disk is True
        with again.db() as db:
            db.execute("SELECT 1").fetchone()
        assert writes == []  # Opened and read: nothing to write.
        bot = again.create_bot("Aster", "", None, set())
        assert bot and len(writes) == 1
    finally:
        again.close()


# ---- memory and the file agree, whatever the order ------------------------------------------------------------------
@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5, 6])
def test_any_order_of_writes_leaves_the_file_as_memory_has_it(tmp_path, monkeypatch, seed):
    """Random plain, lazy, deferred and batched writes, deletes, writes over the quota and flushes: after every write
    saved as it commits, a fresh start reads exactly what memory holds; what waits is what was deferred since."""
    rng = random.Random(seed)  # noqa: S311 -- a repeatable order of writes, nothing secret.
    key = AESGCM.generate_key(bit_length=256)
    store = EncryptedStore(tmp_path / "state.enc", key)
    monkeypatch.setattr(secure_store, "LAZY_SAVE", 3600.0)  # Only this test's own flushes and saves write.
    try:
        bot = store.create_bot("Aster", "", None, set())
        thread = store.create_thread(bot, "A chat", "goal")
        monkeypatch.setattr(secure_store, "MAX_STATE", store.allocated + 400 * 1024)
        monkeypatch.setattr(secure_store, "RECOVERY_RESERVE", 0)
        model: list[str] = []  # What memory must hold.
        durable: list[str] = []  # What the file must hold.
        count = 0

        def add(size: int) -> None:
            nonlocal count
            count += 1
            text = f"{count:04d} " + "t" * size
            try:
                store.append(thread, "user", {"text": text})
            except StorageQuotaError:
                assert store.allocated + size > secure_store.MAX_STATE - 16 * 1024  # Only near the limit.
            else:
                model.append(text)

        def remove() -> None:
            if not model:
                return
            gone = rng.choice(model)
            with store.db() as db:
                db.execute("DELETE FROM events WHERE thread_id=? AND json_extract(body,'$.text')=?", (thread, gone))
            model.remove(gone)

        for _ in range(60):
            step = rng.choice(["plain", "plain", "lazy", "deferred", "deferred", "batch", "deferred batch", "big", "delete",
                               "deferred delete", "flush"])
            size = rng.choice([10, 200, 3000, 12_000])
            waits = False
            if step == "plain":
                add(size)
            elif step == "big":
                add(60_000)  # An event's own bound is 64 KB.
            elif step == "lazy":
                with store.lazy():
                    add(size)
                waits = True
            elif step == "deferred":
                with store.deferred():
                    add(size)
                waits = True
            elif step == "batch":
                with store.batch():
                    for _ in range(rng.randint(1, 4)):
                        add(size)
            elif step == "deferred batch":
                with store.deferred(), store.batch():
                    for _ in range(rng.randint(1, 4)):
                        add(size)
                waits = True
            elif step == "delete":
                remove()
            elif step == "deferred delete":
                with store.deferred():
                    remove()
                waits = True
            else:
                store.flush()
            assert texts(store, thread) == model and not store.poisoned
            if not waits:
                # A write saved as it commits, a batch's end or a flush: everything accepted so far is in the file.
                # (A write that changed nothing, or was refused, leaves what waits waiting.)
                if not store.pending:
                    durable = list(model)
            assert on_disk(store, key, thread) == durable, step
            assert store.path.stat().st_size <= secure_store.MAX_STATE + 128
        store.flush()
        assert on_disk(store, key, thread) == model  # A flush writes what waited; so does close (below).
        with store.deferred():
            add(200)
    finally:
        path = store.path
        store.close()
    again = EncryptedStore(path, key)
    try:
        assert texts(again, thread) == model
    finally:
        again.close()
