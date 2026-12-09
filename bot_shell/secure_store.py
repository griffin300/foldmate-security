"""Encrypted local shell state: in-memory SQLite + atomic AES-GCM snapshots.

The production key is protected by current-user Windows DPAPI (on macOS: a wrapping key in
the person's login Keychain, batch 294). There is no
plaintext SQLite journal or automatic plaintext memory export. This protects
saved files, not malware, an unlocked Windows session, RAM, swap or backups.
"""

from __future__ import annotations

import base64
import contextlib
import ctypes
import os
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
import weakref
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path
from typing import Any, ClassVar

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from bot_shell import i18n
from bot_shell.store import DEFERRED, StateError, Store

MAGIC = b"PRM-BOT-STATE-1\x00"
# 2026-11-12: the chat history's room, not a quota on pictures or documents. The whole profile is one in-memory
# database, serialized and re-encrypted on every save: 0.10 s at 64 MiB, 0.36 s at 256 MiB, 1.49 s at 1 GiB here.
MAX_STATE = 256 * 1024 * 1024
TURN_RESERVE = 4 * 1024 * 1024
RECOVERY_RESERVE = 2 * 1024 * 1024
# lazy(): seconds before UI-only state (which chat is open) is written to disk on its own (W659b).
LAZY_SAVE = 2.0
# flush(): seconds it waits for a snapshot another thread took for the file before it writes one itself.
LANDING_WAIT = 30.0


class StorageQuotaError(StateError):
    """A rejected write; the prior encrypted state remains usable."""


class StorageWriteError(StateError):
    """An uncertain persistence failure; do not dispatch or replay actions."""


class Blob(ctypes.Structure):
    _fields_: ClassVar[list[tuple[str, Any]]] = [
        ("size", wintypes.DWORD),
        ("data", ctypes.POINTER(ctypes.c_ubyte)),
    ]


# macOS (Mac step 2, batch 294): one AES-256 wrapping key per user, kept as a generic password
# in the login Keychain and only ever read or written through /usr/bin/security. Tests patch
# PLATFORM and SECURITY, never sys.platform or the real Keychain.
PLATFORM = sys.platform
KEYCHAIN_SERVICE = "Foldmate"
KEYCHAIN_ACCOUNT = "storage-wrapping-key"
KEYCHAIN_MAGIC = b"FOLDMATE-KEYCHAIN-1\x00"
NOT_FOUND, DUPLICATE = 44, 45  # errSecItemNotFound, errSecDuplicateItem
_KEYCHAIN_LOCK = threading.Lock()


def run_security(arguments: list[str], stdin: str | None = None) -> tuple[int, str]:
    """/usr/bin/security with these words (and stdin): its exit code and output."""
    try:
        done = subprocess.run(  # noqa: S603 -- the system tool, fixed words
            ["/usr/bin/security", *arguments],
            input=stdin,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return done.returncode, done.stdout[:4096]


SECURITY: Callable[[list[str], str | None], tuple[int, str]] = run_security


def _read_wrapping_key() -> tuple[int, bytes | None]:
    code, out = SECURITY(
        ["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", KEYCHAIN_ACCOUNT, "-w"], None
    )
    if code != 0:
        return code, None
    try:
        key = base64.urlsafe_b64decode(out.strip() + "=" * (-len(out.strip()) % 4))
    except ValueError:
        return code, None
    return code, key if len(key) == 32 else None


def keychain_key() -> bytes:
    """The wrapping key, made once. It's written through security's own prompt on stdin
    (never on a command line another process could read), without replacing an existing
    one: two first starts at once keep the first key, and both use it."""
    with _KEYCHAIN_LOCK:
        code, key = _read_wrapping_key()
        if key is not None:
            return key
        if code != NOT_FOUND:
            raise StateError("macOS's Keychain could not unlock Foldmate's storage")
        new = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
        SECURITY(
            ["-i"],
            f"add-generic-password -s {KEYCHAIN_SERVICE} -a {KEYCHAIN_ACCOUNT} -w {new}\n",
        )
        # Decided by the re-read alone: the one that's there now, whoever wrote it, since
        # security -i's exit code for a duplicate isn't documented.
        _, key = _read_wrapping_key()
        if key is None:
            raise StateError("macOS's Keychain could not hold Foldmate's storage key")
        return key


def keychain_protect(data: bytes, *, decrypt: bool = False) -> bytes:
    """dpapi() on macOS: AES-GCM under the Keychain's wrapping key (its own magic, a
    random nonce, the ciphertext). What it protects keeps its own formats."""
    key = AESGCM(keychain_key())
    if not decrypt:
        nonce = secrets.token_bytes(12)
        return KEYCHAIN_MAGIC + nonce + key.encrypt(nonce, data, KEYCHAIN_MAGIC)
    start = len(KEYCHAIN_MAGIC)
    if not data.startswith(KEYCHAIN_MAGIC) or len(data) < start + 12 + 16:
        raise StateError("macOS could not unlock Foldmate's storage")
    try:
        return key.decrypt(data[start : start + 12], data[start + 12 :], KEYCHAIN_MAGIC)
    except InvalidTag:
        raise StateError("macOS could not unlock Foldmate's storage") from None


def dpapi(data: bytes, *, decrypt: bool = False) -> bytes:
    if PLATFORM == "darwin":
        return keychain_protect(data, decrypt=decrypt)
    if os.name != "nt":
        raise StateError("Production shell storage currently requires Windows user protection")
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    raw = ctypes.create_string_buffer(data)
    source = Blob(len(data), ctypes.cast(raw, ctypes.POINTER(ctypes.c_ubyte)))
    target = Blob()
    function = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    function.argtypes = [
        ctypes.POINTER(Blob),
        ctypes.c_void_p,
        ctypes.POINTER(Blob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(Blob),
    ]
    function.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    # UI_FORBIDDEN; explicitly NOT LOCAL_MACHINE, so protection is user-scoped.
    if not function(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target)):
        raise StateError("Windows could not unlock Foldmate's storage")
    try:
        return ctypes.string_at(target.data, target.size)
    finally:
        kernel.LocalFree(target.data)


# One writer per file at a time, so a retry below can't let an older write land last.
_WRITING: dict[str, threading.Lock] = {}
_WRITING_LOCK = threading.Lock()


def atomic_write(path: Path, content: bytes) -> None:
    if path.is_symlink() or path.resolve() != path.absolute():
        raise StateError("Local state files cannot be redirected")
    with _WRITING_LOCK:
        writing = _WRITING.setdefault(str(path.absolute()).lower(), threading.Lock())
    with writing:
        _write_replace(path, content)


def _write_replace(path: Path, content: bytes) -> None:
    temporary = path.with_name(path.name + "." + secrets.token_hex(8) + ".tmp")
    try:
        with temporary.open("xb") as out:
            out.write(content)
            out.flush()
            os.fsync(out.fileno())
        for attempt, pause in enumerate((0.02, 0.05, 0.1, 0.2, 0.4, 0.7, 0)):
            try:
                os.replace(temporary, path)
                break
            except PermissionError:
                # Windows refuses to replace a file another reader has open for a moment
                # (more pollers read profiles now): wait briefly and try again.
                # A virus scan of a large file can take a moment: about 1.5 s in all.
                if attempt == 6:
                    raise
                time.sleep(pause)
    finally:
        temporary.unlink(missing_ok=True)


def local_key(directory: Path) -> bytes:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "state-key.dpapi"
    if path.exists():
        wrapped = path.read_bytes()
        if len(wrapped) > 16384:
            raise StateError("Invalid protected state key")
        key = dpapi(wrapped, decrypt=True)
        if len(key) != 32:
            raise StateError("Invalid state key")
        return key
    if (directory / "state.enc").exists():
        raise StateError("The protected key is missing; existing encrypted state was not replaced")
    key = AESGCM.generate_key(bit_length=256)
    atomic_write(path, dpapi(key))
    return key


class EncryptedStore(Store):
    def __init__(self, path: Path, key: bytes) -> None:
        self.guard = threading.RLock()
        self._volatile_reads: weakref.WeakSet[Any] = weakref.WeakSet()
        self.cipher = AESGCM(key)
        # Kept command output's files (command_log.py) are encrypted under a key derived from this
        # one, with its own label. Held in memory only: never written, never the raw key.
        self.output_key = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=b"foldmate command output v1"
        ).derive(key)
        self.connection = sqlite3.connect(":memory:", check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.poisoned = False
        self.maintenance_depth = 1
        # batch(): its depth. ``pending``: accepted writes not yet on their way to the disk (a batch's until it
        # ends; a lazy or deferred write's until the next save or the timer).
        self.batch_depth = 0
        # Whether the open batch accepted a write that is saved as it commits (not in a deferred context): then its
        # end writes; a batch of deferred writes only, or one that wrote nothing, leaves what waits to the timer.
        self.batch_durable = False
        self.pending = False
        # lazy(): its depth, and the timer that writes what it left pending.
        self.lazy_depth = 0
        self.lazy_timer: threading.Timer | None = None
        # STALL (1.1.69): a snapshot of the whole profile is taken only when it is written (before: at every write,
        # and the last one kept in memory as the place a write over the quota went back to; the quota is checked
        # before the commit now, see db()). One snapshot is on its way to the file at a time, and never an older
        # one after a newer: each accepted write is counted under the guard (``sequence``), ``written`` is the
        # count the file holds, read and set under ``disk``. The timer's write holds ``disk`` only, so the host's
        # event loop reads and commits meanwhile.
        self.disk = threading.Lock()
        self.sequence = 0
        self.written = 0
        # LANDED (1.1.69): a snapshot leaves the guard before it reaches the disk lock (STALLFIX, so readers go on);
        # in between, neither ``pending`` nor ``disk`` showed it, and a flush() from another thread returned with
        # that write not yet in the file (a message answered as sent a moment early). ``taken``: the number of the
        # newest snapshot taken for the file, set under the guard; flush() waits on ``landed`` until the file
        # holds it (``written``), or the store is poisoned.
        self.taken = 0
        self.landed = threading.Condition(self.disk)
        # READSTAT (1.1.69): whether the saved file is there, as this store last knew (read at start, set by every
        # write). db() asked the disk on EVERY call, reads too: a stat of the profile's path was nearly the whole cost
        # of a read (about 110 of 120 microseconds, measured 2026-12-02), hundreds of times a turn and a poll.
        self.on_disk = path.exists()
        if self.on_disk:
            if path.stat().st_size > MAX_STATE + RECOVERY_RESERVE + 128:
                self.connection.close()
                raise StateError("Saved state exceeds its size limit")
            data = path.read_bytes()
            try:
                if not data.startswith(MAGIC):
                    raise ValueError
                offset = len(MAGIC)
                plain = self.cipher.decrypt(data[offset : offset + 12], data[offset + 12 :], MAGIC)
                self.connection.deserialize(plain)
            except (InvalidTag, ValueError, sqlite3.DatabaseError):
                self.connection.close()
                raise StateError(
                    "Saved bot state could not be verified; it was not overwritten"
                ) from None
        self.settle()
        try:
            super().__init__(path)
        except BaseException:
            self.connection.close()
            raise
        finally:
            self.maintenance_depth = 0

    def settle(self) -> None:
        """Connection settings and the cached figures, after opening or loading a snapshot back
        (loading one can reset per-database settings). Nothing else changes the database outside
        db() and reclaim, which refresh the figures themselves (the fork's performance audit,
        2026-10-02: six PRAGMA reads per transaction were most of a poll). A change seen by
        neither total_changes nor schema_version (a bare PRAGMA user_version) isn't saved by
        itself; nothing does that."""
        db = self.connection
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA temp_store=MEMORY")
        db.execute("PRAGMA secure_delete=ON")
        self.measure()

    def measure(self) -> None:
        db = self.connection
        self.schema = db.execute("PRAGMA schema_version").fetchone()[0]
        self.page_size = int(db.execute("PRAGMA page_size").fetchone()[0])
        self.allocated, self.used = self.sizes()

    def sizes(self) -> tuple[int, int]:
        """The database's size in bytes (what a snapshot of it is long) and how much of that is in use. Inside a
        write's transaction: as they will be once it commits (SQLite counts the transaction's own pages; a rollback
        puts both back exactly)."""
        db = self.connection
        allocated = int(db.execute("PRAGMA page_count").fetchone()[0]) * self.page_size
        return allocated, allocated - int(db.execute("PRAGMA freelist_count").fetchone()[0]) * self.page_size

    @staticmethod
    def over_quota(allocated: int, used: int, old_allocated: int, old_used: int, reserve: bool) -> bool:
        """Whether a write that leaves the profile ``allocated`` bytes long is refused: over the limit and its
        recovery reserve always; over the limit (with the reserve only for maintenance) unless it shrinks."""
        ceiling = MAX_STATE + (RECOVERY_RESERVE if reserve else 0)
        shrinking = allocated <= old_allocated and used <= old_used
        return allocated > MAX_STATE + RECOVERY_RESERVE or (allocated > ceiling and not shrinking)

    def save(self, snapshot: bytes) -> None:
        """Encrypt and replace the saved state; a failure poisons the store."""
        try:
            nonce = secrets.token_bytes(12)
            atomic_write(self.path, MAGIC + nonce + self.cipher.encrypt(nonce, snapshot, MAGIC))
        except BaseException as exc:
            self.poisoned = True
            if isinstance(exc, OSError | ValueError):
                raise StorageWriteError(
                    "Encrypted storage could not be saved. No action should be retried automatically. Check free disk space and access, then restart Foldmate; saved data was not reset."
                ) from None
            raise

    def write(self, snapshot: bytes, sequence: int) -> None:
        """save(), one at a time and in order (STALL, 1.1.69): a snapshot that a newer one has already replaced in the
        file is not written (the timer's write runs outside the guard, so a later write can reach the disk first)."""
        with self.disk:
            try:
                if sequence <= self.written:
                    return
                self.save(snapshot)
                self.written = sequence
                self.on_disk = True
            finally:
                self.landed.notify_all()  # In the file, or poisoned: a waiting flush() looks again.

    @contextmanager
    def batch(self) -> Iterator[None]:
        """Several transactions written to disk as one encrypted snapshot, at the outermost exit
        (the fork's performance audit: each write re-encrypts the whole profile). Each still
        commits and passes the quota check on its own. What a batch holds is lost on a crash
        until it exits, so a batch never spans an action with effects outside Foldmate: the
        router's batch ends before the tool runs."""
        outgoing: list[tuple[bytes, int]] = []
        try:
            with self.guard:
                if not self.batch_depth:
                    self.batch_durable = False
                self.batch_depth += 1
                try:
                    yield
                finally:
                    self.batch_depth -= 1
                    if not self.batch_depth and self.pending:
                        if self.poisoned:  # Poisoned until reopened: nothing more is saved.
                            self.pending = False
                        elif not self.batch_durable:
                            # STALL (1.1.69): a batch of deferred writes waits for the next save or the timer, as
                            # single deferred writes do (Store.deferred); so does what waited before a batch that
                            # wrote nothing itself (a reply's words never become a save on the path of the next
                            # read). STALLFIX: decided by its writes, not by the context its end is in: a
                            # Store.durable() record inside it is written now.
                            self.save_later()
                        else:
                            outgoing.append(self.snapshot())
        finally:
            # STALLFIX (the review's F1): written after the guard is released (when this thread holds it no further
            # up): a write that waits for the timer's on the disk no longer keeps every reader waiting with it.
            if outgoing:
                self.write(*outgoing[0])

    def snapshot(self) -> tuple[bytes, int]:
        """What is to be written now, and its number; with the guard held. Nothing waits once it is taken (STALLFIX,
        the review's F2: ``pending`` was cleared before the copy, so a copy that failed dropped what waited)."""
        taken = self.connection.serialize()
        self.pending = False
        self.taken = self.sequence
        return taken, self.sequence

    @contextmanager
    def lazy(self) -> Iterator[None]:
        """UI-only state (which chat is open): committed and checked now like any write, but
        written to disk by the next save, a batch's end, close(), or LAZY_SAVE seconds later
        from a timer thread. A chat switch rewrote the whole encrypted profile on the request's
        path (W659b: 13 ms of a 6 MB profile, 9 of them the disk write). A crash in those
        seconds forgets only that choice; never use it for anything else."""
        with self.guard:
            self.lazy_depth += 1
            try:
                yield
            finally:
                self.lazy_depth -= 1

    def save_later(self) -> None:
        if self.lazy_timer is None:
            self.lazy_timer = threading.Timer(LAZY_SAVE, self.flush)
            self.lazy_timer.daemon = True
            self.lazy_timer.start()

    def flush(self) -> None:
        """Write what lazy() or a deferred write left waiting; when it returns, everything accepted is in the file,
        except from inside an open batch, whose own end writes (then this writes nothing). STALL (1.1.69): the
        snapshot is taken under the guard and written outside it (the timer's write of a large profile kept every
        reader and writer waiting for it); write() never puts it after a newer one."""
        with self.guard:
            timer, self.lazy_timer = self.lazy_timer, None
            if timer is not None and timer is not threading.current_thread():
                timer.cancel()
            waiting = bool(self.pending and not self.batch_depth and not self.poisoned)
            if waiting:
                try:
                    snapshot, sequence = self.snapshot()
                except BaseException:
                    self.save_later()  # STALLFIX (F2): still waiting; asked again in a moment.
                    raise
            target = self.taken
        if not waiting:
            # A write on its way is in the file before this returns: the timer's, and (LANDED) one whose snapshot
            # another thread took and has not brought to the disk lock yet.
            with self.landed:
                if self.landed.wait_for(lambda: self.written >= target or self.poisoned, LANDING_WAIT):
                    return
            # It never arrived (its thread stopped between the two): written from memory by this call.
            with self.guard:
                if self.poisoned or self.batch_depth:
                    return
                snapshot, sequence = self.snapshot()
        with contextlib.suppress(StateError):  # Poisons the store; the next use says so.
            self.write(snapshot, sequence)

    @contextmanager
    def db(self) -> Iterator[sqlite3.Connection]:
        outgoing: tuple[bytes, int] | None = None
        with self.guard:
            if self.poisoned:
                raise StateError("Storage is unavailable; restart after checking disk access")
            db = self.connection
            changed = db.total_changes
            schema = self.schema
            old_allocated, old_used = self.allocated, self.used
            body_finished = False
            try:
                with db:
                    yield db
                    if db.in_transaction and self.over_quota(
                        *self.sizes(), old_allocated, old_used, bool(self.maintenance_depth)
                    ):
                        # STALL (1.1.69): checked before the commit, so SQLite itself undoes exactly this write
                        # (the raise rolls the transaction back). Before, the write was committed, a snapshot of
                        # the whole profile taken to measure it, and the last snapshot loaded back.
                        raise i18n.error(
                            StorageQuotaError,
                            "storage.chat_full",
                            "Chat storage is full. This write was not saved. Delete old conversations in Storage & cleanup, then try again. Earlier saved data is still available.",
                        )
                    body_finished = True
            except BaseException as exc:
                if body_finished:
                    self.poisoned = True
                    if isinstance(exc, sqlite3.Error):
                        raise StorageWriteError(
                            "The local commit could not be verified. Restart Foldmate and inspect saved results before retrying an action."
                        ) from None
                raise
            if (
                changed != db.total_changes
                or schema != db.execute("PRAGMA schema_version").fetchone()[0]
                or not self.on_disk  # A new profile's first use writes it (READSTAT: remembered, not asked of the disk).
            ):
                allocated, used = self.sizes()
                if allocated > MAX_STATE + RECOVERY_RESERVE:
                    # Past what a profile may be opened at, by a change that committed outside a transaction (a
                    # schema statement; ordinary writes were checked before their commit above). It can't be undone
                    # here and is never written: the saved profile stays as it was until a restart.
                    self.poisoned = True
                    raise i18n.error(
                        StorageQuotaError,
                        "storage.chat_full",
                        "Chat storage is full. This write was not saved. Delete old conversations in Storage & cleanup, then try again. Earlier saved data is still available.",
                    )
                self.sequence += 1
                self.schema = db.execute("PRAGMA schema_version").fetchone()[0]
                self.allocated, self.used = allocated, used
                if self.batch_depth:
                    # Written when the outermost batch exits, unless every write in it was a deferred context's.
                    self.pending = True
                    self.batch_durable = self.batch_durable or not DEFERRED.get()
                elif self.lazy_depth or DEFERRED.get():
                    # Written by the next save, or the timer (lazy; STALL: a deferred context's writes, Store.deferred).
                    self.pending = True
                    self.save_later()
                else:
                    # Serialized only after SQLite commits: a deserialized database can otherwise serialize an
                    # older backing buffer. A lazy or deferred write's state is in this snapshot too.
                    outgoing = self.snapshot()
        if outgoing is not None:
            # STALLFIX (the review's F1): written after the guard is released (when this thread holds it no further
            # up). The caller still returns only once this snapshot, or a newer one, is in the file.
            self.write(*outgoing)

    @contextmanager
    def maintenance(self) -> Iterator[None]:
        """Bounded reserve for host recovery/cleanup, never a model capability."""
        with self.guard:
            self.maintenance_depth += 1
            try:
                yield
            finally:
                self.maintenance_depth -= 1

    def storage_status(self) -> dict[str, Any]:
        with self.db() as db:
            page_size = int(db.execute("PRAGMA page_size").fetchone()[0])
            allocated = int(db.execute("PRAGMA page_count").fetchone()[0]) * page_size
            reusable = int(db.execute("PRAGMA freelist_count").fetchone()[0]) * page_size
        used = allocated - reusable
        return {
            "used_bytes": used,
            "allocated_bytes": allocated,
            "reusable_bytes": reusable,
            "limit_bytes": MAX_STATE,
            "reserve_bytes": min(TURN_RESERVE, MAX_STATE // 8),
            "recovery_reserve_bytes": RECOVERY_RESERVE,
            "near_limit": used >= MAX_STATE - min(TURN_RESERVE, MAX_STATE // 8),
            "encrypted": True,
        }

    def require_turn_space(self) -> None:
        state = self.storage_status()
        if state["near_limit"]:
            raise StorageQuotaError(
                "Chat storage is nearly full. Export/delete old conversations in Storage before starting another turn. Space is reserved for finishing already-running work; saved data was not reset."
            )

    def reclaim(self) -> dict[str, Any]:
        """Compact SQLite in RAM only; never VACUUM INTO a plaintext disk file."""
        with self.guard:
            if self.poisoned or self.connection.in_transaction:
                raise StateError("Storage cannot be compacted during an active or failed write")
            self.connection.execute("VACUUM")
            self.measure()
            snapshot = self.connection.serialize()
            if len(snapshot) > MAX_STATE:
                raise StorageQuotaError("Saved chat data still exceeds its limit")
            try:
                nonce = secrets.token_bytes(12)
                self.sequence += 1
                with self.disk:  # After a timer's write on its way; nothing older goes after this (STALL).
                    atomic_write(self.path, MAGIC + nonce + self.cipher.encrypt(nonce, snapshot, MAGIC))
                    self.written = self.sequence
                    self.on_disk = True
                    self.landed.notify_all()
                self.pending = False
            except OSError:
                # VACUUM changes allocation, not logical records. The existing
                # saved snapshot still contains the same committed data.
                raise StorageWriteError(
                    "Disk space could not be reclaimed. Saved conversations were not deleted by compaction; check disk space and access."
                ) from None
        return self.storage_status()

    def memory_file(self, bot_id: str) -> Path:
        self.bot(bot_id)
        return self.path.parent / "memory" / (bot_id + ".md.encrypted")

    def set_memory(self, bot_id: str, text: str, why: str = "edited") -> Path:
        if len(text.encode()) > 16000:
            raise StateError("Bot memory exceeds its bound")
        target = self.memory_file(bot_id)
        with self.db() as db:
            self._write_memory(db, bot_id, text, why)  # Its Undo history too (store.py).
        try:
            target.parent.mkdir(exist_ok=True)
            nonce = secrets.token_bytes(12)
            atomic_write(
                target, MAGIC + nonce + self.cipher.encrypt(nonce, text.encode(), bot_id.encode())
            )
        except OSError:
            raise StorageWriteError(
                "Bot memory is saved in encrypted chat state, but its encrypted mirror could not be updated. Check disk space and access."
            ) from None
        return target

    def close(self) -> None:
        with self.guard:
            self.flush()
            with self.disk:  # STALL: a timer's write on its way finishes before the store closes.
                pass
            for reads in list(self._volatile_reads):
                reads.clear()
            self._volatile_reads.clear()
            self.connection.close()
