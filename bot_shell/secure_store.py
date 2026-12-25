"""Encrypted local shell state: in-memory SQLite + atomic AES-GCM snapshots.

The production key is protected by current-user Windows DPAPI (on macOS: a wrapping key in
the person's login Keychain, batch 294). There is no
plaintext SQLite journal or automatic plaintext memory export. This protects
saved files, not malware, an unlocked Windows session, RAM, swap or backups.
"""

from __future__ import annotations

import base64
import contextlib
import errno
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
import weakref
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from bot_shell import i18n, user_lock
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
    changed = user_lock.protect(data, decrypt=decrypt)
    if changed is None:
        raise StateError("Windows could not unlock Foldmate's storage")
    return changed


# What a write that never finished (the power went, the process was ended) leaves beside its file: _write_replace's own
# name, exactly. Only one from before this process is ever removed (sweep_unfinished): a newer one may be mid-write.
UNFINISHED = r"\.[a-f0-9]{16}\.tmp"
PROCESS_STARTED = time.time()
# One writer per file at a time, so a retry below can't let an older write land last.
_WRITING: dict[str, threading.Lock] = {}
_WRITING_LOCK = threading.Lock()
# How long a write waits between its tries while another program has the old file open (Windows refuses to replace it),
# in seconds: a poller's read is over at once, a virus scan of a large file can take a moment. About 1.5 s in all, and
# about 10 s for the profile itself (_PROFILES: each open EncryptedStore's file): once its save fails the message is
# lost and nothing works before a restart, and it is the largest file, so scans and backup programs hold it longest.
WRITE_PAUSES = (0.02, 0.05, 0.1, 0.2, 0.4, 0.7)
PROFILE_PAUSES = (*WRITE_PAUSES, 1.0, 1.5, 2.0, 2.0, 2.0)
_PROFILES: set[str] = set()


def file_key(path: Path) -> str:
    return str(path.absolute()).lower()


def atomic_write(path: Path, content: bytes) -> None:
    if path.is_symlink() or path.resolve() != path.absolute():
        raise StateError("Local state files cannot be redirected")
    with _WRITING_LOCK:
        writing = _WRITING.setdefault(file_key(path), threading.Lock())
    with writing:
        _write_replace(path, content)


def _write_replace(path: Path, content: bytes) -> None:
    temporary = path.with_name(path.name + "." + secrets.token_hex(8) + ".tmp")
    try:
        with temporary.open("xb") as out:
            out.write(content)
            out.flush()
            os.fsync(out.fileno())
        for pause in (*(PROFILE_PAUSES if file_key(path) in _PROFILES else WRITE_PAUSES), None):
            try:
                os.replace(temporary, path)
                break
            except PermissionError:  # Held by another program; anything else, a full disk too, fails at once.
                if pause is None:
                    raise
                time.sleep(pause)
    finally:
        discard(temporary)


UNREADABLE = ".unreadable"


def set_aside(path: Path) -> None:
    """A small state file that can't be read (empty, cut short or zeros after a power cut) counts as gone: it goes on as
    ``<name>.unreadable``, the last one only. It costs what it held, and never the part of the app that reads it (1.1.77)."""
    with contextlib.suppress(OSError):
        os.replace(path, path.with_name(path.name + UNREADABLE))


DPAPI_HEAD = bytes.fromhex("01000000d08c9ddf0115d1118c7a00c04fc297eb")  # Its version and Windows' own provider.
SEAL_LEAST = 28  # A nonce and a tag: nothing sealed is shorter.


def cut_short(sealed: bytes) -> bool:
    """Whether a sealed file is what a power cut leaves: nothing, zeros (all of it or its end), or less than the lengths that
    Windows wrote into it say. Anything else may be whole and sealed for another Windows user: that one is never moved."""
    if len(sealed) < SEAL_LEAST or sealed.endswith(bytes(16)):
        return True
    if not sealed.startswith(DPAPI_HEAD):
        return False
    at = 44  # Version, provider, the master key's version and name, flags.
    for before in (0, 8, 0, 8, 0, 0):  # Description, salt, two keys, data, signature; the cipher and the hash stand between.
        at += before
        if len(sealed) < at + 4:
            return True
        at += 4 + int.from_bytes(sealed[at : at + 4], "little")
    return len(sealed) < at


def read_sealed(path: Path, magic: bytes, unseal: Callable[..., bytes], limit: int) -> Any:
    """The JSON in one of the small files sealed for this Windows user. None where there is none; one a power cut damaged is
    set aside first. A whole one that can't be opened here (another Windows user's), one that holds something else, one that
    another program holds, or that is too large to be one of these, stays where it is and is the caller's to refuse: counted
    as gone, its keys would be lost to the person who can open it, and a deleted bot's would stay in it unseen."""
    if not path.exists():
        return None
    if path.stat().st_size > limit:
        raise ValueError("too large")
    sealed = path.read_bytes()
    try:
        plain = unseal(sealed, decrypt=True)
    except Exception:
        if not cut_short(sealed):
            raise
        unseal(unseal(b"whole"), decrypt=True)  # Raises where nothing can be unsealed now: then the file isn't what is wrong.
        set_aside(path)
        return None
    if not plain.startswith(magic):
        raise ValueError("another file")
    return json.loads(plain[len(magic) :])


def write_synced(path: Path, content: bytes) -> None:
    """A staged copy that is on the disk before it takes the real file's place: without that, a power cut right after the
    rename leaves zeros under the real name."""
    with path.open("wb") as out:
        out.write(content)
        out.flush()
        os.fsync(out.fileno())


def discard(temporary: Path) -> None:
    """Remove a write's temporary. One another program has open for a moment is tried again, then left for the next
    start's sweep: it never turns a saved file into a failure, nor hides why a save failed."""
    for pause in (0.02, 0.1, 0.3, 0):
        try:
            temporary.unlink(missing_ok=True)
            return
        except OSError:
            time.sleep(pause)


def sweep_unfinished(folder: Path, names: str, since: float = 0) -> int:
    """At a start: remove what earlier processes' unfinished writes left in this folder, for files of these names (a
    pattern). A link, a folder, every other name and one written before ``since`` stay."""
    gone = 0
    with contextlib.suppress(OSError):
        if folder.is_symlink() or folder.is_junction():
            return 0
        for entry in list(os.scandir(folder)):
            with contextlib.suppress(OSError):  # Held by another program: the next start's.
                if (
                    re.fullmatch(f"(?:{names}){UNFINISHED}", entry.name)
                    and entry.is_file(follow_symlinks=False)
                    and since <= entry.stat(follow_symlinks=False).st_mtime < PROCESS_STARTED
                ):
                    os.unlink(entry.path)
                    gone += 1
    return gone


# A finished copy's move into place: how long to wait before each further try, about 13 s in all.
MOVE_PAUSES = (0.05, 0.1, 0.2, 0.4, 0.8, 1.5, 2.5, 3.5, 4.0)


def move_tries(source: Path, target: Path) -> Iterator[float]:
    """Rename a finished file or folder into place, ending once it is there. Windows refuses while another program has a
    file in it open, as an antivirus scan of a new file does for a moment (_write_replace, above): each refusal yields the
    seconds to wait before the next try, so the caller waits its own way and can stop between two tries (nothing was moved
    then). The last refusal is raised. Never over anything: Windows can refuse an existing target with the same error."""
    for pause in (*MOVE_PAUSES, None):
        try:
            source.rename(target)
            return
        except PermissionError:
            if os.path.lexists(target):
                raise FileExistsError(errno.EEXIST, "Already there", str(target)) from None
            if pause is None:
                raise
        yield pause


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
    opened_from_copy: float | None = None  # kept_copy.py: when the copy was written that this profile had to be opened from.
    copy_replaced = ""  # And what was wrong with the file itself: "damaged" (put aside) or "gone".

    def __init__(self, path: Path, key: bytes) -> None:
        _PROFILES.add(file_key(path))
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
                raise i18n.error(
                    StorageWriteError,
                    "error.storage_save_failed",
                    "Foldmate couldn't save to the disk. Check that the drive has free space, then restart Foldmate. What was saved before is still there.",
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
                raise i18n.error(
                    StateError,
                    "error.storage_stopped",
                    "Foldmate can't save any more because the disk refused a write. Check that the drive has free space, then restart Foldmate.",
                )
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
                        raise i18n.error(
                            StorageWriteError,
                            "error.storage_unsure",
                            "Foldmate couldn't confirm that the last change was saved. Restart Foldmate and check the last result before you repeat anything.",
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
            raise i18n.error(
                StorageQuotaError,
                "error.storage_nearly_full",
                "Chat storage is nearly full, so nothing new can start. Delete old conversations in Storage & cleanup or empty the Trash, then try again.",
            )

    def reclaim(self) -> dict[str, Any]:
        """Compact SQLite in RAM only; never VACUUM INTO a plaintext disk file."""
        with self.guard:
            if self.poisoned or self.connection.in_transaction:
                raise i18n.error(
                    StateError,
                    "error.storage_busy",
                    "Foldmate is still saving. Try again in a moment; if this stays, restart Foldmate.",
                )
            self.connection.execute("VACUUM")
            self.measure()
            snapshot = self.connection.serialize()
            if len(snapshot) > MAX_STATE:
                raise i18n.error(
                    StorageQuotaError,
                    "error.storage_still_full",
                    "Your chats still take more room than Foldmate can keep. Delete more old conversations in Storage & cleanup, then try again.",
                )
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
                raise i18n.error(
                    StorageWriteError,
                    "error.storage_not_freed",
                    "The space couldn't be freed. No conversation was deleted; check that the drive has free space, then try again.",
                ) from None
        return self.storage_status()

    def memory_file(self, bot_id: str) -> Path:
        self.bot(bot_id)
        return self.path.parent / "memory" / (bot_id + ".md.encrypted")

    def set_memory(self, bot_id: str, text: str, why: str = "edited") -> Path:
        if len(text.encode()) > 16000:
            raise i18n.error(
                StateError,
                "error.memory_too_long",
                "Bot memory holds 16 KB of text at most. Shorten it, then save again.",
            )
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
            raise i18n.error(
                StorageWriteError,
                "error.memory_copy_failed",
                "Bot memory is saved, but its second copy couldn't be written. Check that the drive has free space, then save it again.",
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
