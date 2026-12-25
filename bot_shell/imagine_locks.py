"""Locked Imagine folders (C3, the owner 2026-11-12: "add the lock feature to imagine content (folders within
library) and the content within these folders is also encrypted").

Nothing is encrypted by default: Imagine's gallery stays ordinary files in the person's Pictures folder, so other apps
can open them. Locking is the person's choice, per library folder (the library's "projects"; the sidebar calls them
folders), and it needs the app's one lock password (bot_shell/locks.py) to be set.

- **Lock folder** moves every item of the folder (its picture, video or sound, its sidecar, its poster and the derived
  files named after it, such as Draw's sketch) out of the Pictures folder into ``<profile>/imagine-locked/``, sealed,
  and removes the plain files. The folder's record (its name, its items, their favourites and the other folders they
  were in) moves out of ``library.json`` into the encrypted profile (shell_meta ``imagine-locked:<folder>``).
- **While closed** its name reads as "Locked folder", its count is hidden and its items are nowhere: the gallery
  readers (feeds, search, pickers, editors, the MCP server, the phone, chat tools, export) read the Pictures folder,
  where they no longer are, and the in-memory job records and caches that named them are cleared at lock time.
- **Open** asks for the lock password (Locks.check, with its growing waits) and lasts for this run, until Lock now,
  quit, or Locks.close_all (the lock options' idle rule can call ``close_all``; ``last_used`` says when each open
  folder was last read). Only the PC window sees an open folder: no phone or MCP route reads this store.
- **Remove lock** puts the files back into the gallery and the folder back into the library.

Sealing (one file each, named by a random id, never by the item): MAGIC, then the chunk size, the plain size and a
random 8-byte nonce prefix; then the plain bytes in CHUNK pieces, each AES-256-GCM with the nonce prefix + the chunk's
index, and the header, the file id, the index and a last-chunk flag as associated data. So a piece read alone (an HTTP
range of a video) is verified alone, and a truncated, reordered, swapped or re-keyed file fails closed. The key is
derived from the profile's own key (HKDF over EncryptedStore.output_key with its own label, as browser_person.py
does); the lock password is only a screen, so a forgotten password replaced with its recovery code loses nothing.
Private is different (1.1.77): its files are sealed for a key pair of its own (imagine_vault.py, MAGIC_PRIVATE), whose
secret half only Imagine's own password opens, once one is set.

Moves are journaled (shell_meta ``imagine-locked-stage:<folder>``, the image_artifacts "image-stage:" way) and
finished or undone at the next start; files no record names are deleted then. Nothing here is logged.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import re
import secrets
import stat
import struct
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator
from datetime import datetime
from pathlib import Path
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from bot_shell import disk_floor, i18n, imagine_private, imagine_vault, imagine_videoprojects, locks
from bot_shell import imagine_features as shell
from bot_shell.imagine import IMAGE_ID, SIDECAR_LIMIT, ImagineError, keyed_error, plain_file
from bot_shell.store import StateError, encode

MAGIC = b"FOLDMATE-IMAGINE-LOCKED-2\x00"
MAGIC_PRIVATE = b"FOLDMATE-IMAGINE-LOCKED-3\x00"  # Sealed for Private's key pair: a one-time public half follows the header.
HEADER = struct.Struct("!IQ8s")  # chunk size, plain size, nonce prefix
HEADER_SIZE = len(MAGIC) + HEADER.size
PRIVATE_HEADER_SIZE = HEADER_SIZE + imagine_vault.PUBLIC
CHUNK = 1024 * 1024
TAG = 16
MAX_PLAIN = 1 << 40  # One sealed file at most (1 TiB): a bound for a damaged header, not a quota.
INFO = b"foldmate imagine locked folders v1"
FOLDER = "imagine-locked"
SUFFIX = ".fmil"
RECORD = "imagine-locked:"
STAGE = "imagine-locked-stage:"
VERSION = 1
FILE_ID = re.compile(r"[a-f0-9]{32}")
BLOB = re.compile(r"([a-f0-9]{32})\.fmil")
PROJECT_ID = re.compile(r"p[0-9a-f]{12}")
# The built-in Private folder (the owner, 2026-12-23; bot_shell/imagine_private.py): always there, always sealed, first in the
# library's list. It opens with a click unless the person set Imagine's own password (imagine_vault.py); it can't be renamed,
# deleted or unlocked into the gallery as a whole. What it takes in needs no password: only looking in does.
PRIVATE = "p" + "0" * 12
ASK = "imagine-private-ask"  # Only from builds before 1.1.77 was out: Private asked for the chats' password. See asks().
GONE = "imagine-private-gone"  # Deleted sealed files another program still held open: removed at the next start, never kept.
PRIVATE_ITEMS = 200000  # Not a limit anyone meets: a bound for a damaged record.
MAX_FOLDERS = 500  # Locked folders at most (the library has 200 projects at most; this leaves room).
ORPHANS = "imagine-locked-orphans"  # Sealed files no record names: kept here ORPHAN_DAYS before they go.
ORPHAN_DAYS = 30
YOUNG_SECONDS = 24 * 3600  # A sealed file younger than this is never treated as an orphan.
ANY_FILE_ID = re.compile(r"[a-f0-9]{32}")
# Saved projects that copy an item's text (a Studio clip's prompt, name, transcript; a storyboard shot's prompt, which
# its still was made from; a video project's clip names and its picture): that goes at lock time. Pipelines name items too (a step's start picture) but their
# prompts are the person's own recipe, not a copy, and an image step needs one to load: counted, never rewritten.
STORIES = "stories"
PROJECT_DIRS = ("studio-projects", STORIES, "video-editor/projects")
COUNTED_DIRS = (*PROJECT_DIRS, "pipelines")
PROJECT_JSON_LIMIT = 16 * 1024 * 1024
# Foldmate's own caches made from gallery items, at lock time (review 2). Finished previews that don't say what they
# were made from (the storyboard's motion previews) are emptied: nothing runs in them. A render job's work folder goes
# only once nothing has written in it for WORK_IDLE_SECONDS (a running job's is left for the next lock or start).
# Never touched: the person's finished exports (video-editor/downloads, studio-encode, exports) and the video editor's
# previews of the person's own uploads (video-editor/previews), which no gallery item made.
PREVIEW_CACHES = ("story-previews",)
WORK_DIRS = ("story-work", "video-editor/work")
WORK_IDLE_SECONDS = 15 * 60
TEXT_KEYS = frozenset({"prompt", "label", "title", "name", "transcript", "caption", "text", "negative", "lyrics"})
PART = re.compile(r"[a-z0-9]{1,10}(?:\.[a-z0-9]{1,10})?")  # What follows "<item id>." in a gallery file's name.
ITEMS_LIMIT = 10000  # One folder's items at most (the library's bulk limit).
NO_STORE = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
LOCKING = ".locking"  # A plain file renamed out of the gallery's sight while its folder is being locked.
UNSEALING = ".part"  # A plain file being written back into the gallery.


class SealError(StateError):
    """A sealed file that failed verification: nothing of it is served."""


class Pieces:
    """A sealed file's plain bytes as a source to seal again (seal reads it as a file)."""

    def __init__(self, sealed: Sealed) -> None:
        self.pieces, self.left = sealed.pieces(), b""

    def read(self, size: int) -> bytes:
        if not self.left:
            self.left = next(self.pieces, b"")
        data, self.left = self.left[:size], self.left[size:]
        return data


def derive_key(material: bytes) -> bytes:
    """The key for locked Imagine folders, derived from the profile's own key with its own label."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=INFO).derive(material)


def file_key(key: bytes, file_id: str) -> bytes:
    """Each sealed file's own key (HKDF over the folders' key, the file id as info): the random nonce prefix is then
    never shared by two files under one key (review C3-6)."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=INFO + b" file " + file_id.encode("ascii")).derive(key)


def chunks_of(size: int) -> int:
    return max(1, -(-size // CHUNK))


def sealed_size(size: int, head: int = HEADER_SIZE) -> int:
    return head + size + TAG * chunks_of(size)


def _aad(header: bytes, file_id: str, index: int, last: bool) -> bytes:
    return header + file_id.encode("ascii") + struct.pack("!Q?", index, last)


def seal(key: bytes | imagine_vault.Vault, file_id: str, source: BinaryIO, size: int, out: BinaryIO) -> str:
    """``size`` bytes of ``source`` sealed into ``out`` (with Private's ``Vault``: for its key pair); returns the plain bytes'
    SHA-256. A source that is shorter or longer than ``size`` (it changed while being read) raises SealError."""
    if not FILE_ID.fullmatch(file_id) or not 0 <= size <= MAX_PLAIN:
        raise SealError("Invalid sealed file")
    prefix = secrets.token_bytes(8)
    if isinstance(key, imagine_vault.Vault):
        own, half = key.fresh(file_id)
        header = MAGIC_PRIVATE + HEADER.pack(CHUNK, size, prefix) + half
    else:
        own, header = file_key(key, file_id), MAGIC + HEADER.pack(CHUNK, size, prefix)
    out.write(header)
    cipher, digest, done = AESGCM(own), hashlib.sha256(), 0
    count = chunks_of(size)
    for index in range(count):
        want = min(CHUNK, size - done)
        data = _read_exactly(source, want)
        digest.update(data)
        done += len(data)
        out.write(
            cipher.encrypt(prefix + struct.pack("!I", index), data, _aad(header, file_id, index, index == count - 1))
        )
    if source.read(1):
        raise SealError("The file changed while it was being sealed")
    return digest.hexdigest()


def _read_exactly(source: BinaryIO, want: int) -> bytes:
    parts, left = [], want
    while left:
        data = source.read(left)
        if not data:
            raise SealError("The file changed while it was being sealed")
        parts.append(data)
        left -= len(data)
    return b"".join(parts)


class Sealed:
    """One sealed file opened for reading: its header checked, its length exactly what the header says."""

    def __init__(self, key: bytes | imagine_vault.Vault, file_id: str, path: Path) -> None:
        if not FILE_ID.fullmatch(file_id):
            raise SealError("Invalid sealed file")
        self.file_id = file_id
        if not plain_file(path):
            raise SealError("Sealed file is missing or redirected")
        self.handle = path.open("rb")
        try:
            head = self.handle.read(HEADER_SIZE)
            vault = key if isinstance(key, imagine_vault.Vault) else None
            self.private = vault is not None and head.startswith(MAGIC_PRIVATE)
            if self.private:
                head += self.handle.read(imagine_vault.PUBLIC)
            self.head = PRIVATE_HEADER_SIZE if self.private else HEADER_SIZE
            if len(head) != self.head or not (self.private or head.startswith(MAGIC)):
                raise SealError("Sealed file could not be verified")
            chunk, size, self.prefix = HEADER.unpack(head[len(MAGIC) : HEADER_SIZE])
            try:
                own = vault.key_of(file_id, head[HEADER_SIZE:]) if vault is not None and self.private else file_key(vault.legacy if vault is not None else key, file_id)  # type: ignore[arg-type]
            except StateError as exc:
                raise SealError(str(exc)) from None
            self.cipher = AESGCM(own)
            if chunk != CHUNK or size > MAX_PLAIN:
                raise SealError("Sealed file could not be verified")
            if os.fstat(self.handle.fileno()).st_size != sealed_size(size, self.head):
                raise SealError("Sealed file could not be verified")
            self.header, self.size, self.count = head, size, chunks_of(size)
        except BaseException:
            self.handle.close()
            raise

    def __enter__(self) -> Sealed:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self.handle.close()

    def chunk(self, index: int) -> bytes:
        if not 0 <= index < self.count:
            raise SealError("Sealed file could not be verified")
        plain = CHUNK if index < self.count - 1 else self.size - CHUNK * (self.count - 1)
        self.handle.seek(self.head + index * (CHUNK + TAG))
        data = self.handle.read(plain + TAG)
        try:
            return self.cipher.decrypt(
                self.prefix + struct.pack("!I", index),
                data,
                _aad(self.header, self.file_id, index, index == self.count - 1),
            )
        except (InvalidTag, ValueError):
            raise SealError("Sealed file could not be verified") from None

    def pieces(self, start: int = 0, end: int | None = None) -> Iterator[bytes]:
        """The plain bytes from ``start`` to ``end`` (inclusive), one chunk at a time."""
        last = self.size - 1 if end is None else min(end, self.size - 1)
        if self.size == 0:
            self.chunk(0)  # An empty file is still authenticated.
            return
        if not 0 <= start <= last:
            return
        for index in range(start // CHUNK, last // CHUNK + 1):
            data = self.chunk(index)
            base = index * CHUNK
            yield data[max(0, start - base) : last - base + 1]

    def read_all(self, limit: int) -> bytes:
        if self.size > limit:
            raise SealError("Sealed file is larger than expected")
        return b"".join(self.pieces())


SAY: dict[str, Callable[[], Exception]] = {
    # Each refusal is one plain sentence with one next step (literal templates: scripts/i18n_check.py reads them).
    "need_password": lambda: i18n.error(ImagineError, "imagine.locked_need_password_privacy", "Set a password for your chats first, in Privacy & security."),
    "unknown": lambda: i18n.error(ImagineError, "imagine.locked_unknown", "That folder is gone. Reload the library."),
    "unavailable": lambda: i18n.error(ImagineError, "imagine.locked_unavailable", "Locked folders need Foldmate's encrypted profile, which isn't open here."),
    "busy": lambda: i18n.error(ImagineError, "imagine.locked_busy", "Another lock or move is still running. Wait for it to finish, then try again."),
    "failed": lambda: i18n.error(ImagineError, "imagine.locked_failed", "The folder couldn't be locked, so nothing was moved. Try again."),
    "link": lambda: i18n.error(ImagineError, "imagine.locked_link", "A file in this folder is a link, so the folder wasn't locked. Move that picture out first."),
    "one_folder": lambda: i18n.error(ImagineError, "imagine.locked_one_folder", "A picture can be in one locked folder at a time. Move it instead of copying it."),
    "unseal_conflict": lambda: i18n.error(ImagineError, "imagine.locked_unseal_conflict", "A file with the same name is already in the Pictures folder, so that picture stayed locked."),
    "confirm": lambda: i18n.error(ImagineError, "imagine.locked_confirm", "Confirm locking this folder first."),
    "move_out_first": lambda: i18n.error(ImagineError, "imagine.locked_move_out_first", "This picture is in a locked folder. Move it out of the locked folder first."),
    "damaged": lambda: i18n.error(ImagineError, "imagine.locked_damaged", "A locked file couldn't be verified, so it wasn't opened."),
    "too_many": lambda: i18n.error(ImagineError, "imagine.locked_too_many", "There are already 500 locked folders. Remove a lock first."),
    "confirm_start_over": lambda: i18n.error(ImagineError, "imagine.private_confirm", "Confirm deleting everything in Private first."),
    "request": lambda: i18n.error(ImagineError, "imagine.library_err_request", "That library request isn't valid"),
}


def _say(name: str) -> ImagineError:
    return keyed_error(SAY[name]())


class Closed(ImagineError):
    """A closed locked folder: the page asks for the lock password."""


def closed_error() -> Closed:
    error = i18n.error(Closed, "imagine.locked_closed", "This folder is locked. Open it with the password for your chats first.")
    error.code = "imagine_locked"  # type: ignore[attr-defined]
    assert isinstance(error, Closed)
    return error


def private_closed() -> Closed:
    error = i18n.error(Closed, "imagine.private_closed", "Private is locked. Open it with its password first.")
    error.code = "imagine_locked"  # type: ignore[attr-defined]
    assert isinstance(error, Closed)
    return error


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _sha_of(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as file:
            while data := file.read(CHUNK):
                digest.update(data)
        return digest.hexdigest()
    except OSError:
        return None


class LockedFolders:
    """Locked folders over one Imagine service and its library, for one encrypted profile."""

    PRIVATE = PRIVATE

    def __init__(self, service: Any, library: Any, store: Any, *, clock: Callable[[], float] = time.monotonic) -> None:
        self.service, self.library, self.store, self.clock = service, library, store, clock
        self.moving = threading.Lock()  # One lock, remove or move at a time (taken before library.lock).
        self.state = threading.Lock()  # The open set and the caches below (taken last, held briefly).
        self.last_used: dict[str, float] = {}  # Open folders: when each was last read (the idle rule's clock).
        self.listings: dict[str, dict[str, dict[str, Any]]] = {}  # Open folders' items, decrypted, in memory.
        self.hidden_cache: frozenset[str] | None = None
        self.private_cache: dict[str, dict[str, Any]] | None = None  # Private's items (private_entries).
        self.ask_cache: bool | None = None
        self.on_change: list[Callable[[set[str]], None]] = []  # Clears in-memory records naming items now locked.
        # Each journaled step names itself here (a test seam: a hard stop there leaves what a crash would).
        self.step: Callable[[str], None] = lambda name: None
        material = getattr(store, "output_key", None)
        self.key = derive_key(material) if isinstance(material, bytes) and len(material) == 32 else None
        self.vault = imagine_vault.Vault(store, self.key, clock) if self.key is not None else None
        self.on_open: list[Callable[[], None]] = []  # What waited for Private to be opened (the queue's private jobs).
        self.settling: threading.Timer | None = None

    def key_for(self, pid: Any) -> Any:
        """What a folder's files are sealed with: Private's own key pair, or the key every other locked folder has."""
        return self.vault if pid == PRIVATE else self.key

    @contextlib.contextmanager
    def busy(self) -> Iterator[None]:
        """One change at a time; a second one is refused at once rather than left waiting."""
        if not self.moving.acquire(timeout=0.5):
            raise _say("busy")
        try:
            yield
        finally:
            self.moving.release()

    # ---- where things are -------------------------------------------------------------------------------------------
    @property
    def root(self) -> Path:
        if self.key is None:
            raise _say("unavailable")
        root = Path(self.store.path).parent.absolute() / FOLDER
        root.mkdir(exist_ok=True)
        info = root.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or root.resolve() != root
        ):
            raise SealError("Locked folder storage cannot be redirected")
        return root

    def blob(self, file_id: str) -> Path:
        if not FILE_ID.fullmatch(file_id):
            raise SealError("Invalid sealed file")
        return self.root / (file_id + SUFFIX)

    def gallery(self) -> Path:
        folder = Path(getattr(self.service, "plain_gallery", self.service.gallery)()).absolute()
        if folder.is_symlink() or (folder.exists() and folder.resolve() != folder):
            raise SealError("The gallery folder cannot be redirected")
        return folder

    # ---- records ----------------------------------------------------------------------------------------------------
    def rows(self, prefix: str) -> list[tuple[str, str]]:
        """Every saved row under ``prefix`` (no LIMIT: a cap hides rows, and the start-up sweep must see them all)."""
        end = prefix[:-1] + chr(ord(prefix[-1]) + 1)
        with self.store.db() as db:
            return [(str(key), str(value)) for key, value in
                    db.execute("SELECT key, value FROM shell_meta WHERE key>=? AND key<?", (prefix, end)).fetchall()]

    def records(self) -> dict[str, dict[str, Any]]:
        found = {}
        for key, value in self.rows(RECORD):
            pid = key[len(RECORD) :]
            record = _checked_record(value)
            if PROJECT_ID.fullmatch(pid) and record is not None:
                found[pid] = record
        return found

    def damaged(self) -> set[str]:
        """Locked folders whose record can't be read (a damaged entry, a newer version): shown, never dropped."""
        return {key[len(RECORD) :] for key, value in self.rows(RECORD)
                if PROJECT_ID.fullmatch(key[len(RECORD) :]) and key != RECORD + PRIVATE and _checked_record(value) is None}

    def record(self, pid: str) -> dict[str, Any] | None:
        if not isinstance(pid, str) or not PROJECT_ID.fullmatch(pid):
            return None
        with self.store.db() as db:
            row = db.execute("SELECT value FROM shell_meta WHERE key=?", (RECORD + pid,)).fetchone()
        if row is None and pid == PRIVATE and self.key is not None:
            return {"v": VERSION, "name": "Private", "created_at": "", "locked_at": _now(), "items": {}}  # Always there.
        return _checked_record(row[0]) if row is not None else None

    # ---- Private ----------------------------------------------------------------------------------------------------
    def private_entries(self) -> dict[str, dict[str, Any]]:
        """Private's items as its record names them (which sealed file is which); read once, until something changes."""
        with self.state:
            if self.private_cache is not None:
                return self.private_cache
        record = self.record(PRIVATE)
        found = record["items"] if record is not None else {}
        with self.state:
            self.private_cache = found
        return found

    def asks(self) -> bool:
        """Whether Private opens with Imagine's own password (once the person set one)."""
        return self.vault is not None and (self.vault.has_password() or self.legacy())

    def legacy(self) -> bool:
        """A profile from a build before 1.1.77 was out, where Private asked for the chats' password: that one opens it once
        more, and is Imagine's own from then on (open)."""
        with self.state:
            if self.ask_cache is not None:
                return self.ask_cache
        with self.store.db() as db:
            row = db.execute("SELECT value FROM shell_meta WHERE key=?", (ASK,)).fetchone()
        try:
            on = row is not None and json.loads(row[0]).get("on") is True
        except (TypeError, ValueError, AttributeError):
            on = True  # A damaged entry keeps the door shut.
        on = on and locks.has_password(self.store)
        with self.state:
            self.ask_cache = on
        return on

    def _forget_legacy(self) -> None:
        with self.store.db() as db:
            db.execute("DELETE FROM shell_meta WHERE key=?", (ASK,))
        with self.state:
            self.ask_cache = False

    def _chat_password(self, password: Any) -> None:
        view = locks.VIEWS.get(self.store)
        if view is None:
            raise _say("unavailable")
        view.check(password)

    def _vault(self) -> imagine_vault.Vault:
        if self.vault is None:
            raise _say("unavailable")
        return self.vault

    def set_password(self, data: Any) -> dict[str, Any]:
        """Imagine's own password, new or changed (then with the current one). Setting it shuts Private."""
        if not isinstance(data, dict) or set(data) - {"password", "current"}:
            raise _say("request")
        vault = self._vault()
        if not vault.has_password() and self.legacy():
            imagine_vault.Vault.fits(data.get("password"))
            self._chat_password(data.get("current"))
        code = vault.set(data.get("password"), data.get("current"))
        self._forget_legacy()
        self.upgrade()
        self.close(PRIVATE)
        return self.private_view() | {"recovery": code}

    def remove_password(self, data: Any) -> dict[str, Any]:
        """No password for Private: it opens with a click again, as encrypted as before."""
        if not isinstance(data, dict) or set(data) != {"current"}:
            raise _say("request")
        vault = self._vault()
        if vault.has_password():
            vault.turn_off(data["current"])
        elif self.legacy():
            self._chat_password(data["current"])
        self._forget_legacy()
        self._opened()
        return self.private_view()

    def recover_password(self, data: Any) -> dict[str, Any]:
        """Forgotten: the recovery code sets a new one, and nothing is lost. Returns the next code."""
        if not isinstance(data, dict) or set(data) != {"code", "password"}:
            raise _say("request")
        code = self._vault().recover(data["code"], data["password"])
        self.close(PRIVATE)
        return self.private_view() | {"recovery": code}

    def start_over(self, data: Any) -> dict[str, Any]:
        """Forgotten, and no recovery code: everything in Private is deleted for good, and it is new and without a password."""
        if not isinstance(data, dict) or data != {"confirm": True}:
            raise _say("confirm_start_over")
        vault = self._vault()
        private = imagine_private.of(self.service)
        with self.busy():
            record = self.record(PRIVATE)
            gone = [part["f"] for entry in (record or {"items": {}})["items"].values() for part in entry["files"].values()]
            with self.store.db() as db:
                db.execute("DELETE FROM shell_meta WHERE key IN (?,?)", (RECORD + PRIVATE, STAGE + PRIVATE))
            vault.start_over()
            self._erase(gone)
            if private is not None:
                private.erase()
        self._forget_legacy()
        self.close(PRIVATE)
        self.changed()
        return self.private_view()

    def upgrade(self) -> None:
        """Private's files from builds before 1.1.77 was out (sealed with the folders' key), sealed for its own pair."""
        if self.vault is None:
            return
        with self.moving:
            record = self.record(PRIVATE)
            old: list[str] = []
            for entry in (record or {"items": {}})["items"].values():
                for name, part in entry["files"].items():
                    path = self.blob(part["f"])
                    with contextlib.suppress(OSError, StateError):  # A drive too full for it too: next time.
                        with path.open("rb") as handle:
                            if not handle.read(len(MAGIC)).startswith(MAGIC):
                                continue
                        entry["files"][name] = self._reseal(part, self.key, self.vault)
                        old.append(part["f"])
            if old and record is not None:
                self._save_record(PRIVATE, record)
                self.changed(PRIVATE)
                self._erase(old)
        private = imagine_private.of(self.service)
        if private is not None:
            private.upgrade()

    def _reseal(self, part: dict[str, Any], old: Any, new: Any) -> dict[str, Any]:
        """One sealed file again for another folder's key, under a new name; it was never a plain file on the way."""
        fresh = part | {"f": secrets.token_hex(16)}
        target = self.blob(fresh["f"])
        disk_floor.require_room(self.root, sealed_size(part["n"], PRIVATE_HEADER_SIZE))
        try:
            with Sealed(old, part["f"], self.blob(part["f"])) as sealed, target.open("xb") as out:
                seal(new, fresh["f"], Pieces(sealed), sealed.size, out)  # type: ignore[arg-type]
                out.flush()
                os.fsync(out.fileno())
        except BaseException:
            with contextlib.suppress(OSError):
                target.unlink()
            raise
        return fresh

    def needed(self) -> bool:
        """Private work still runs or waits: it may read what it was given, also when Private was shut meanwhile."""
        private = imagine_private.of(self.service)
        queue = getattr(self.service, "imagine_queue", None)
        entries = [*getattr(queue, "items", ()), getattr(queue, "current", None)]
        return bool(private is not None and private.live) or any(isinstance(each, dict) and each.get("private") for each in entries)

    def settle(self) -> None:
        """Private is shut: its secret half leaves the memory, once no work of the person's needs it any more."""
        if self.vault is None or not self.vault.has_password() or self.vault.secret is None:
            return
        with self.state:
            if PRIVATE in self.last_used:
                return
        if not self.needed():
            self.vault.forget()
            return
        with self.state:
            if self.settling is not None and self.settling.is_alive():
                return
            self.settling = threading.Timer(20, self.settle)
            self.settling.daemon = True
            self.settling.start()

    def _opened(self) -> None:
        for each in self.on_open:
            with contextlib.suppress(Exception):
                each()

    def private_view(self) -> dict[str, Any]:
        """For Settings and the page: whether it asks for its password, is open, and (only then) how many things are in it."""
        opened = self.is_open(PRIVATE)
        return {"id": PRIVATE, "asks": self.asks(), "open": opened, "password": self.asks(),
                "count": tiles(self.private_entries()) if opened else None}

    def seal_stream(self, file_id: str, source: BinaryIO, size: int, out: BinaryIO) -> str:
        """A feature's own file sealed with the folders' key (imagine_private's twins)."""
        if self.key is None:
            raise _say("unavailable")
        return seal(self.vault or self.key, file_id, source, size, out)

    def unsealed(self, file_id: str, path: Path) -> Sealed:
        if self.key is None:
            raise _say("unavailable")
        return Sealed(self.vault or self.key, file_id, path)

    def write_plain(self, part: dict[str, Any], target: Path) -> None:
        """One sealed file decrypted to ``target`` (a private room's), checked as it is written."""
        staged = target.with_name(f".{secrets.token_hex(8)}.new")
        try:
            with Sealed(self.vault, part["f"], self.blob(part["f"])) as sealed, staged.open("xb") as out:
                for piece in sealed.pieces():
                    out.write(piece)
            os.replace(staged, target)
        finally:
            with contextlib.suppress(OSError):
                staged.unlink()

    def adopt(self, image_id: str, files: dict[str, Path]) -> bool:
        """What a private run just saved (its plain files, in a room), sealed into Private; each plain file goes once its
        sealed copy is read back and the record names it. A crash before that leaves the plain files to the room's clean-up
        and the sealed ones to the orphans' sweep. False: not a whole item yet (its sidecar isn't written)."""
        from bot_shell.imagine_library import EXTENSIONS, KINDS, map_of

        if self.key is None or not IMAGE_ID.fullmatch(image_id):
            return False
        with self.moving:  # Waits: a result is never refused.
            record = self.record(PRIVATE)
            if record is None:
                raise _say("damaged")
            entry = record["items"].get(image_id)
            if entry is None:
                side_path = files.get("json")
                if side_path is None:
                    return False
                side = json.loads(side_path.read_text(encoding="utf-8"))
                kind = side.get("kind", "image")
                kind = kind if kind in KINDS else "image"
                ext = side.get("ext", EXTENSIONS[kind][0])
                if side.get("app") != "foldmate-imagine" or ext not in EXTENSIONS[kind] or ext not in files:
                    return False
                entry = {"kind": kind, "ext": ext, "main": ext, "files": {}, "fav": False, "also": []}
                if (source := map_of(side.get("options"))) in record["items"]:
                    entry["of"] = source  # A material's map: part of its tile, as in the Library.
            old, written = [], []
            try:
                for name, path in files.items():
                    if not PART.fullmatch(name) or not plain_file(path):
                        continue
                    part = {"f": secrets.token_hex(16), "n": path.stat().st_size}
                    target = self.blob(part["f"])  # The free-space floor was asked before the run (imagine_private.ask_room).
                    written.append(target)
                    with path.open("rb") as incoming, target.open("xb") as out:
                        part["h"] = seal(self.vault, part["f"], incoming, part["n"], out)
                        out.flush()
                        os.fsync(out.fileno())
                    with Sealed(self.vault, part["f"], target) as check:
                        digest = hashlib.sha256()
                        for piece in check.pieces():
                            digest.update(piece)
                        if digest.hexdigest() != part["h"]:
                            raise SealError("Sealed copy didn't match")
                    if name in entry["files"]:
                        old.append(entry["files"][name]["f"])
                    entry["files"][name] = part
                    self.step("private-sealed")
                record["items"][image_id] = entry
                self._save_record(PRIVATE, record)
            except BaseException:
                for path in written:
                    with contextlib.suppress(OSError):
                        path.unlink()
                self.changed(PRIVATE)
                raise
            self.changed(PRIVATE)
            self.step("private-recorded")
            for path in files.values():
                with contextlib.suppress(OSError):
                    path.unlink()
            self._erase(old)
            self.step("private-plain-gone")
        return True

    def _save_record(self, pid: str, record: dict[str, Any]) -> None:
        with self.store.db() as db:
            db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (RECORD + pid, encode(record)))

    def _erase(self, file_ids: list[str]) -> None:
        """Sealed files deleted for good; one another program holds open goes at the next start (GONE)."""
        left = []
        for file_id in file_ids:
            try:
                self.blob(file_id).unlink(missing_ok=True)
            except OSError:
                left.append(file_id)
        if left:
            with self.store.db() as db:
                row = db.execute("SELECT value FROM shell_meta WHERE key=?", (GONE,)).fetchone()
                known = ANY_FILE_ID.findall(row[0]) if row is not None else []
                db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (GONE, encode({"files": sorted({*known, *left})})))

    def _erase_rest(self) -> None:
        with self.store.db() as db:
            row = db.execute("SELECT value FROM shell_meta WHERE key=?", (GONE,)).fetchone()
            if row is not None:
                db.execute("DELETE FROM shell_meta WHERE key=?", (GONE,))
        if row is not None:
            self._erase(ANY_FILE_ID.findall(row[0]))

    def side(self, image_id: str) -> tuple[dict[str, Any], set[str]] | None:
        """A private item's sidecar and the names of its files, read from the sealed copies (never written out)."""
        entry = self.private_entries().get(image_id)
        part = entry["files"].get("json") if entry is not None else None
        if part is None:
            return None
        try:
            with Sealed(self.vault, part["f"], self.blob(part["f"])) as sealed:
                found = json.loads(sealed.read_all(SIDECAR_LIMIT))
        except (SealError, OSError, ValueError):
            return None
        return (found, set(entry["files"])) if isinstance(found, dict) else None

    def stages(self) -> dict[str, dict[str, Any]]:
        found = {}
        for key, value in self.rows(STAGE):
            try:
                stage = json.loads(value)
            except (TypeError, ValueError):
                stage = None
            found[key[len(STAGE) :]] = stage if isinstance(stage, dict) else {}
        return found

    def is_locked(self, pid: Any) -> bool:
        if pid == PRIVATE:
            return self.key is not None
        return isinstance(pid, str) and PROJECT_ID.fullmatch(pid) is not None and bool(self.rows(RECORD + pid))

    def hidden(self) -> frozenset[str]:
        """Every item in a locked folder, open or closed (a gallery item naming one as its source leaves it out)."""
        with self.state:
            if self.hidden_cache is not None:
                return self.hidden_cache
        found = frozenset(item for _key, value in self.rows(RECORD) for item in IMAGE_ID.findall(value))
        with self.state:
            self.hidden_cache = found
        return found

    def changed(self, pid: str | None = None) -> None:
        with self.state:
            self.hidden_cache = self.private_cache = None
            if pid is None:
                self.listings.clear()
            else:
                self.listings.pop(pid, None)

    # ---- open, close ------------------------------------------------------------------------------------------------
    def idle(self) -> None:
        """The lock options' idle rule (Locks.settings["idle_minutes"]): an open folder not used for that long closes,
        as Locks.sweep closes chats and chat folders. Memory only."""
        view = locks.VIEWS.get(self.store)
        minutes = (getattr(view, "settings", None) or {}).get("idle_minutes") if view is not None else 0
        if not minutes:
            return
        with self.state:
            now = self.clock()
            for pid in [each for each, used in self.last_used.items() if now - used >= minutes * 60]:
                self.last_used.pop(pid, None)
                self.listings.pop(pid, None)

    def is_open(self, pid: Any) -> bool:
        if pid == PRIVATE and self.key is not None and not self.asks():
            return True
        self.idle()
        with self.state:
            found = isinstance(pid, str) and pid in self.last_used
        if pid == PRIVATE and not found:
            self.settle()
        return found

    def touch(self, pid: str) -> None:
        with self.state:
            if pid in self.last_used:
                self.last_used[pid] = self.clock()

    def require_open(self, pid: Any) -> dict[str, Any]:
        record = self.record(pid)
        if record is None:
            raise _say("damaged" if self.is_locked(pid) else "unknown")
        if not self.is_open(pid):
            raise private_closed() if pid == PRIVATE else closed_error()
        self.touch(pid)
        return record

    def open(self, pid: Any, password: Any) -> dict[str, Any]:
        """The lock password opens the folder for this run (the same tries and waits as chats)."""
        if not self.is_locked(pid):
            raise _say("unknown")
        view = locks.VIEWS.get(self.store)
        if view is None:
            raise _say("unavailable")
        view.loaded()  # The lock options (idle minutes), read here too: after a restart nothing else may read them.
        if pid != PRIVATE:
            view.check(password)
        elif self._vault().has_password():
            self._vault().open(password)
        elif self.legacy():  # The chats' password, once: it is Imagine's own from here on.
            view.check(password)
            self._vault().set(password)
            self._forget_legacy()
        with self.state:
            self.last_used[pid] = self.clock()
        if pid == PRIVATE:
            self.upgrade()
            self._opened()
        return self.view()

    def close(self, pid: Any) -> dict[str, Any]:
        with self.state:
            self.last_used.pop(pid, None)
            self.listings.pop(pid, None)
        if pid == PRIVATE:
            self.settle()
        return self.view()

    def close_all(self) -> None:
        """Lock now for every open folder: the place an idle rule closes them too."""
        with self.state:
            self.last_used.clear()
            self.listings.clear()
        self.settle()

    def view(self) -> dict[str, Any]:
        return {"folders": self.stubs()}

    def stubs(self) -> list[dict[str, Any]]:
        """The library's list of locked folders: a closed one with no name, no count and no date."""
        shown = []
        if self.key is not None:  # First, always there, also empty; its name is the page's own word.
            opened = self.is_open(PRIVATE)
            shown.append({"id": PRIVATE, "name": "Private", "private": True, "locked": True, "open": opened, "asks": self.asks(),
                          "count": tiles(self.private_entries()) if opened else None, "created_at": ""})
        shown += [{"id": pid, "name": "", "locked": True, "open": False, "count": None, "created_at": "", "damaged": True}
                  for pid in sorted(self.damaged())]
        for pid, record in sorted(self.records().items()):
            if pid == PRIVATE:
                continue
            if self.is_open(pid):
                shown.append(
                    {"id": pid, "name": record["name"], "locked": True, "open": True,
                     "count": tiles(record["items"]), "created_at": record["created_at"]}
                )
            else:
                shown.append({"id": pid, "name": "", "locked": True, "open": False, "count": None, "created_at": ""})
        return shown

    # ---- reading an open folder -------------------------------------------------------------------------------------
    def items(self, pid: str) -> dict[str, dict[str, Any]]:
        """An open folder's items as the library lists them (decrypted sidecars, in memory only)."""
        from bot_shell.imagine_library import item_from_side

        record = self.require_open(pid)
        with self.state:
            cached = self.listings.get(pid)
        if cached is not None:
            return cached
        rows: dict[str, dict[str, Any]] = {}
        for image_id, entry in record["items"].items():
            side_file = entry["files"].get("json")
            if side_file is None or entry["main"] not in entry["files"]:
                continue
            try:
                with Sealed(self.key_for(pid), side_file["f"], self.blob(side_file["f"])) as sealed:
                    side = json.loads(sealed.read_all(SIDECAR_LIMIT))
            except (SealError, OSError, ValueError):
                continue  # A missing or damaged file is left out; it is never shown as something else.
            if not isinstance(side, dict):
                continue
            row = item_from_side(side, image_id, poster="poster.png" in entry["files"])
            if row is None:
                continue
            row["locked"] = pid
            if pid == PRIVATE:
                row["private"] = True
            row["src"] = f"/api/imagine/locked/{pid}/items/{image_id}/file"
            if row.get("poster"):
                row["poster_src"] = f"/api/imagine/locked/{pid}/items/{image_id}/poster"
            rows[image_id] = row
        with self.state:
            if pid in self.last_used or pid == PRIVATE:
                self.listings[pid] = rows
        return rows

    def query(self, spec: Any, offset: int, limit: int) -> dict[str, Any]:
        from bot_shell.imagine_library import days_of

        pid = spec.project
        record = self.require_open(pid)
        items = {image_id: row for image_id, row in self.items(pid).items() if record["items"].get(image_id, {}).get("of") not in record["items"]}
        state = {
            "favourites": sorted(image_id for image_id, entry in record["items"].items() if entry["fav"]),
            "members": {image_id: [pid] for image_id in items},
        }
        rows = self.library.matching(spec, items, state)
        favourite = set(state["favourites"])
        maps = Counter(entry.get("of") for entry in record["items"].values())
        page = [
            {**{key: value for key, value in row.items() if not key.startswith("_")},
             "favourite": row["id"] in favourite, "projects": [pid], **({"maps": maps[row["id"]]} if maps[row["id"]] else {})}
            for row in rows[offset : offset + limit]
        ]
        return {
            "items": page,
            "total": len(rows),
            "offset": offset,
            "limit": limit,
            "sort": spec.sort,
            "facets": self.library.facets(items),
            "days": days_of(rows) if spec.sort != "favourites" else [],
            "locked": True,
        }

    def ids(self, spec: Any, offset: int, limit: int) -> dict[str, Any]:
        found = self.query(spec, 0, 10_000_000)["items"]
        return {"ids": [row["id"] for row in found[offset : offset + limit]], "total": len(found)}

    def where(self, image_id: Any) -> str | None:
        """The locked folder an item is in, or None."""
        if not isinstance(image_id, str) or not IMAGE_ID.fullmatch(image_id):
            return None
        for pid, record in self.records().items():
            if image_id in record["items"]:
                return pid
        return None

    def owners(self) -> dict[str, str]:
        """Every sealed item and the locked folder it is in."""
        return {image_id: pid for pid, record in self.records().items() for image_id in record["items"]}

    def grouped(self, ids: list[str]) -> tuple[list[str], dict[str, list[str]], list[str]]:
        """(the gallery's ids, an open locked folder's ids by folder, a closed one's ids). A closed folder's ids are
        answered as the library answers an id it doesn't know: never as locked."""
        owners = self.owners()
        plain, opened, shut = [], {}, []
        for image_id in ids:
            pid = owners.get(image_id)
            if pid is None:
                plain.append(image_id)
            elif self.is_open(pid):
                opened.setdefault(pid, []).append(image_id)
            else:
                shut.append(image_id)
        return plain, opened, shut

    def split(self, ids: list[str], act: Callable[[str, list[str]], int]) -> tuple[list[str], int]:
        """The library's bulk call: an open locked folder's ids done here; the rest (closed ones too) go back."""
        plain, opened, shut = self.grouped(ids)
        done = sum(act(pid, mine) for pid, mine in opened.items())
        return plain + shut, done

    def split_export(self, ids: list[str], folder: Path) -> tuple[list[str], tuple[list[str], list[str]]]:
        plain, opened, shut = self.grouped(ids)
        copied: list[str] = []
        skipped: list[str] = []
        for pid, mine in opened.items():
            made, missed = self.export(pid, mine, folder)
            copied += made
            skipped += missed
        return plain + shut, (copied, skipped)

    def route_move(
        self, ids: list[str], target: Any, source: Any, copy: bool
    ) -> tuple[list[str], dict[str, Any]]:
        """The library's move or copy, where a locked folder is involved; returns the ids left for the library."""
        plain, opened, shut = self.grouped(ids)
        outcome: dict[str, Any] = {"changed": 0, "skipped": []}

        def add(result: dict[str, Any]) -> None:
            outcome["changed"] += result["changed"]
            outcome["skipped"] += result["skipped"]

        if isinstance(target, str) and self.is_locked(target):
            if target != PRIVATE:  # Putting something into Private never asks; looking in does.
                self.require_open(target)  # Closed: asked for the password, whatever the ids are.
            if plain:
                add(self.move_in(target, plain, copy=copy, source=source if isinstance(source, str) else None))
            for pid, mine in opened.items():
                if pid == target:
                    outcome["changed"] += len(mine)
                else:
                    add(self.move_out(pid, mine, target, copy=copy))
            outcome["skipped"] += shut
            return [], outcome
        for pid, mine in opened.items():
            add(self.move_out(pid, mine, target if isinstance(target, str) else None, copy=copy))
        return plain + shut, outcome

    def open_item(self, image_id: Any) -> bool:
        """An item in an OPEN locked folder (its tools say "move it out first"); a closed one's is never named."""
        pid = self.where(image_id)
        return pid is not None and self.is_open(pid)

    def stream(self, pid: str, image_id: str, part: str, header: str | None) -> Response:
        """One item's file (``part`` "file" or "poster"), decrypted a chunk at a time, with one HTTP range."""
        from bot_shell.imagine_features import EXTENSIONS

        record = self.require_open(pid)
        entry = record["items"].get(image_id) if IMAGE_ID.fullmatch(image_id) else None
        if entry is None:
            raise HTTPException(404, "Unknown picture")
        name = entry["main"] if part == "file" else "poster.png"
        found = entry["files"].get(name)
        if found is None:
            raise HTTPException(404, "Unknown picture")
        media = "image/png" if part == "poster" else EXTENSIONS.get(entry["kind"], {}).get(entry["ext"])
        if media is None:
            raise HTTPException(404, "Unknown picture")
        try:
            sealed = Sealed(self.key_for(pid), found["f"], self.blob(found["f"]))
        except (SealError, OSError):
            raise HTTPException(404, "Unknown picture") from None
        size = sealed.size
        start, end, status = 0, size - 1, 200
        if header:
            wanted = re.fullmatch(r"bytes=(\d{0,19})-(\d{0,19})", header.strip())
            if wanted is None or wanted.group(1) == wanted.group(2) == "":
                sealed.close()
                return Response(status_code=416, headers=NO_STORE | {"Content-Range": f"bytes */{size}"})
            if wanted.group(1) == "":
                start, end = max(0, size - int(wanted.group(2))), size - 1
            else:
                start = int(wanted.group(1))
                end = min(int(wanted.group(2)), size - 1) if wanted.group(2) else size - 1
            if start >= size or start > end:
                sealed.close()
                return Response(status_code=416, headers=NO_STORE | {"Content-Range": f"bytes */{size}"})
            status = 206
        try:
            first = next(sealed.pieces(start, end), b"")  # Fails closed before any byte is sent.
        except SealError:
            sealed.close()
            raise HTTPException(404, "Unknown picture") from None
        headers = NO_STORE | {
            "Accept-Ranges": "bytes",
            "Content-Length": str(end - start + 1 if size else 0),
            "Content-Security-Policy": "default-src 'none'",
        }
        if status == 206:
            headers["Content-Range"] = f"bytes {start}-{end}/{size}"

        def body() -> Iterator[bytes]:
            try:
                if not size:
                    return
                yield first
                after = (start // CHUNK + 1) * CHUNK
                if after <= end:
                    for piece in sealed.pieces(after, end):
                        if not self.is_open(pid):
                            return  # Lock now while it plays: nothing more is sent.
                        yield piece
            finally:
                sealed.close()

        return StreamingResponse(body(), status_code=status, media_type=media, headers=headers)

    # ---- the gallery's files ----------------------------------------------------------------------------------------
    def gallery_files(self, ids: set[str]) -> dict[str, list[str]]:
        """Each item's files in the gallery (the part after "<id>."), from one folder listing."""
        found: dict[str, list[str]] = {image_id: [] for image_id in ids}
        folder = self.gallery()
        try:
            with os.scandir(folder) as scan:
                for entry in scan:
                    stem, dot, rest = entry.name.partition(".")
                    if dot and stem in found and PART.fullmatch(rest):
                        found[stem].append(rest)
        except FileNotFoundError:
            pass
        return found

    def _side_of(self, image_id: str) -> tuple[str, str] | None:
        """(kind, ext) from an item's sidecar in the gallery, or None for one that isn't Foldmate's own."""
        from bot_shell.imagine_library import EXTENSIONS, KINDS

        side = self.service.read_json(self.gallery() / (image_id + ".json"), SIDECAR_LIMIT)
        if side.get("app") != "foldmate-imagine" or side.get("version") != 1:
            return None
        kind = side.get("kind", "image")
        kind = kind if kind in KINDS else "image"
        ext = side.get("ext", EXTENSIONS[kind][0])
        return (kind, ext) if ext in EXTENSIONS[kind] else None

    # ---- sealing (lock, move in) ------------------------------------------------------------------------------------
    def lock(self, pid: Any, data: Any) -> dict[str, Any]:
        """Lock folder: the person's confirmed click, with a lock password set."""
        if not isinstance(data, dict) or data.get("confirm") is not True or set(data) != {"confirm"}:
            raise _say("confirm")
        if not locks.has_password(self.store):
            raise _say("need_password")
        if self.key is None:
            raise _say("unavailable")
        if not isinstance(pid, str) or not PROJECT_ID.fullmatch(pid) or pid == PRIVATE:
            raise _say("unknown")
        with self.busy():
            with self.library.lock:
                state = self.library.load()
                project = next((each for each in state["projects"] if each["id"] == pid), None)
                if project is None or self.is_locked(pid):
                    raise _say("unknown")
                if len(self.rows(RECORD)) >= MAX_FOLDERS:
                    raise _say("too_many")
                items = self.library.refresh()
                ids = [image_id for image_id, names in state["members"].items() if pid in names and image_id in items]
                meta = {
                    image_id: {"fav": image_id in state["favourites"],
                               "also": sorted(name for name in state["members"][image_id] if name != pid)}
                    for image_id in ids
                }
                maps = maps_meta(ids, items, state)
                ids, meta = [*ids, *maps], meta | maps
            record = {"v": VERSION, "name": project["name"], "created_at": project.get("created_at") or "",
                      "locked_at": _now(), "items": {}}
            self._seal(pid, record, ids, meta, new=True, project=project)
        with self.state:
            self.last_used.pop(pid, None)  # Locking closes it.
        return self.view()

    def move_in(self, pid: str, ids: list[str], *, copy: bool, source: str | None = None) -> dict[str, Any]:
        """Gallery items into an open locked folder: sealed at once (the lock wins over the other folders they stay
        in: a copy, or a move from one folder, remembers those for when the lock comes off)."""
        with self.busy():
            record = self.record(pid) if pid == PRIVATE else self.require_open(pid)
            if record is None:
                raise _say("damaged")
            with self.library.lock:
                state = self.library.load()
                items = self.library.refresh()
                found = [image_id for image_id in ids if image_id in items]
                meta = {
                    image_id: {"fav": image_id in state["favourites"],
                               "also": sorted(set(state["members"].get(image_id, [])) - {source})
                               if copy or source else []}
                    for image_id in found
                }
                maps = maps_meta(found, items, state)
            if found:
                self._seal(pid, record, [*found, *maps], meta | maps, new=False, project=None)
        return {"changed": len(found), "skipped": [image_id for image_id in ids if image_id not in found]}

    def _seal(
        self,
        pid: str,
        record: dict[str, Any],
        ids: list[str],
        meta: dict[str, dict[str, Any]],
        *,
        new: bool,
        project: dict[str, Any] | None,
    ) -> None:
        """Seal these gallery items into ``record`` (journaled: see recover)."""
        root, folder = self.root, self.gallery()
        files = self.gallery_files(set(ids))
        plan: dict[str, dict[str, Any]] = {}
        total = 0
        for image_id in ids:
            side = self._side_of(image_id)
            names = files.get(image_id) or []
            if side is None or f"{side[1]}" not in names or "json" not in names:
                continue  # Not one of Foldmate's own complete items: it stays where it is.
            kind, ext = side
            parts = {}
            for name in names:
                path = folder / f"{image_id}.{name}"
                if not plain_file(path):
                    raise _say("link")
                size = path.stat().st_size
                total += sealed_size(size, PRIVATE_HEADER_SIZE)
                parts[name] = {"f": secrets.token_hex(16), "n": size}
            plan[image_id] = {"kind": kind, "ext": ext, "main": ext, "files": parts}
        if len(record["items"]) + len(plan) > (PRIVATE_ITEMS if pid == PRIVATE else ITEMS_LIMIT):
            raise keyed_error(i18n.error(ImagineError, "imagine.library_err_bulk", "Choose at most 10,000 pictures at once"))
        disk_floor.require_room(root, total)
        stage = {"op": "seal", "phase": "copying", "new": new, "project": project, "plan": plan}
        self._write_stage(pid, stage)
        written: list[Path] = []
        moved: list[tuple[Path, Path]] = []
        try:
            for image_id, entry in plan.items():
                for name, part in entry["files"].items():
                    source = folder / f"{image_id}.{name}"
                    target = self.blob(part["f"])
                    written.append(target)
                    with source.open("rb") as incoming, target.open("xb") as out:
                        part["h"] = seal(self.key_for(pid), part["f"], incoming, part["n"], out)
                        out.flush()
                        os.fsync(out.fileno())
                    with Sealed(self.key_for(pid), part["f"], target) as check:  # Read back before the plain file goes.
                        digest = hashlib.sha256()
                        for piece in check.pieces():
                            digest.update(piece)
                        if check.size != part["n"] or digest.hexdigest() != part["h"]:
                            raise SealError("Sealed copy didn't match")
                    self.step("sealed")
            self._write_stage(pid, stage)  # With each file's digest, for the plain files' removal below.
            # Out of the gallery's sight first: a file another program holds open stops the lock here, undone.
            for image_id, entry in plan.items():
                for name, part in entry["files"].items():
                    source = folder / f"{image_id}.{name}"
                    hidden = folder / f".{part['f']}{LOCKING}"
                    os.rename(source, hidden)
                    moved.append((hidden, source))
                    self.step("hidden")
        except Exception as exc:  # A hard stop (a crash) skips this: the journal undoes it at the next start.
            for hidden, source in reversed(moved):
                with contextlib.suppress(OSError):
                    os.rename(hidden, source)
            for path in written:
                with contextlib.suppress(OSError):
                    path.unlink()
            self._drop_stage(pid)
            if isinstance(exc, ImagineError):
                raise
            if isinstance(exc, OSError | StateError):
                raise _say("failed") from None
            raise
        for image_id, entry in plan.items():
            record["items"][image_id] = entry | meta.get(image_id, {"fav": False, "also": []})
        stage["phase"] = "removing"
        with self.store.db() as db:  # The record and the stage's next phase in one write.
            db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (RECORD + pid, encode(record)))
            db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (STAGE + pid, encode(stage)))
        self.changed(pid)
        self.step("committed")
        self._finish_seal(pid, stage)

    def _finish_seal(self, pid: str, stage: dict[str, Any]) -> None:
        """After the record is saved: the library forgets the items (and the folder), the plain files go."""
        plan = stage.get("plan") if isinstance(stage.get("plan"), dict) else {}
        plan = {image_id: entry for image_id, entry in plan.items()
                if isinstance(image_id, str) and IMAGE_ID.fullmatch(image_id) and isinstance(entry, dict)}
        gone = set(plan)
        with self.library.lock:
            state = self.library.load()
            if stage.get("new"):
                state["projects"] = [each for each in state["projects"] if each["id"] != pid]
                # An item added to the folder while it was being sealed stayed plain: it leaves the folder, so nothing
                # plain is ever a member of a locked folder (review C3-4).
                for image_id, names in list(state["members"].items()):
                    if pid in names:
                        kept = [name for name in names if name != pid]
                        if kept:
                            state["members"][image_id] = kept
                        else:
                            state["members"].pop(image_id, None)
            state["favourites"] = [x for x in state["favourites"] if x not in gone]
            for image_id in gone:
                state["members"].pop(image_id, None)
            self.library.save(state)
        self.step("library")
        folder = self.gallery()
        for image_id, entry in plan.items():
            for name, part in (entry.get("files") or {}).items():
                if not isinstance(part, dict) or not FILE_ID.fullmatch(str(part.get("f"))):
                    continue
                hidden = folder / f".{part['f']}{LOCKING}"
                with contextlib.suppress(OSError):
                    if plain_file(hidden):
                        hidden.unlink()
                source = folder / f"{image_id}.{name}"
                # A crash before the rename: the plain file is still under its own name. It goes only when it is
                # exactly what was sealed.
                if PART.fullmatch(str(name)) and plain_file(source) and _sha_of(source) == part.get("h"):
                    with contextlib.suppress(OSError):
                        source.unlink()
        with self.library.lock:
            self.library.refresh()  # The search index forgets them (library-index.json is rewritten).
        with contextlib.suppress(Exception):
            self.service.gallery_kinds.forget(gone)
        self._forget(gone)
        self.scrub_saved(gone, pid)
        self._drop_stage(pid)

    def _forget(self, gone: set[str]) -> None:
        if not gone:
            return
        from bot_shell.phone_imagine_convert import forget

        for image_id in gone:
            with contextlib.suppress(Exception):
                forget(self.service, image_id)  # The phone's playable copy, if one was made.
        for hook in list(self.on_change):
            with contextlib.suppress(Exception):
                hook(gone)

    # ---- unsealing (remove lock, move out) --------------------------------------------------------------------------
    def forget_damaged(self, pid: Any, data: Any) -> dict[str, Any]:
        """A damaged folder's way out (review 4): with the password and a confirmation, its record goes and every
        sealed file it names moves to the orphans folder, kept ORPHAN_DAYS. Only for a damaged record."""
        if not isinstance(data, dict) or set(data) != {"password", "confirm"} or data["confirm"] is not True:
            raise _say("request")
        if pid not in self.damaged():
            raise _say("unknown")
        view = locks.VIEWS.get(self.store)
        if view is None:
            raise _say("unavailable")
        view.check(data["password"])
        with self.busy():
            raw = "".join(value for _key, value in self.rows(RECORD + pid))
            orphans = Path(self.store.path).parent.absolute() / ORPHANS
            orphans.mkdir(exist_ok=True)
            if orphans.is_symlink() or orphans.resolve() != orphans:
                raise SealError("Locked folder storage cannot be redirected")
            for file_id in set(ANY_FILE_ID.findall(raw)):
                source = self.root / (file_id + SUFFIX)
                if plain_file(source):
                    os.replace(source, orphans / source.name)
                    os.utime(orphans / source.name)
            with self.store.db() as db:
                db.execute("DELETE FROM shell_meta WHERE key=?", (RECORD + pid,))
            self.changed()
        return self.view()

    def remove(self, pid: Any, data: Any) -> dict[str, Any]:
        """Remove lock: the password, then every file back into the gallery and the folder back into the library."""
        if not isinstance(data, dict) or set(data) - {"password"}:
            raise _say("request")
        record = self.record(pid)
        if record is None or pid == PRIVATE:
            raise _say("unknown")
        view = locks.VIEWS.get(self.store)
        if view is None:
            raise _say("unavailable")
        view.check(data.get("password"))
        with self.state:
            self.last_used[pid] = self.clock()
        project = {"id": pid, "name": record["name"], "created_at": record["created_at"]}
        left = self._unseal(pid, list(record["items"]), lambda image_id, entry: sorted({*entry["also"]} | (set() if "of" in entry else {pid})),
                            drop=True, project=project)
        return self.view() | {"kept": left}

    def move_out(self, pid: str, ids: list[str], target: str | None, *, copy: bool) -> dict[str, Any]:
        """From an open locked folder: into a plain folder (or none), into another open locked folder, or a copy."""
        self.require_open(pid)
        if target is not None and self.is_locked(target):
            if copy:
                raise _say("one_folder")
            with self.busy():
                record, other = self.require_open(pid), self.record(target) if target == PRIVATE else self.require_open(target)
                if other is None:
                    raise _say("damaged")
                found = [image_id for image_id in ids if image_id in record["items"]]
                old: list[str] = []
                for image_id in with_maps(record, found):  # The sealed files stay as they are, unless Private's own key is on one side.
                    entry = record["items"].pop(image_id)
                    if PRIVATE in (pid, target):
                        old += [part["f"] for part in entry["files"].values()]
                        entry = entry | {"files": {name: self._reseal(part, self.key_for(pid), self.key_for(target)) for name, part in entry["files"].items()}}
                    other["items"][image_id] = entry
                with self.store.db() as db:
                    db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (RECORD + pid, encode(record)))
                    db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (RECORD + target, encode(other)))
                self.changed()
                self._erase(old)
        elif copy and target is not None:
            with self.busy():  # The lock wins: the item stays sealed; the other folder has it again once the lock is off.
                record = self.require_open(pid)
                found = [image_id for image_id in ids if image_id in record["items"]]
                for image_id in found:
                    entry = record["items"][image_id]
                    entry["also"] = sorted({*entry["also"], target})
                with self.store.db() as db:
                    db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (RECORD + pid, encode(record)))
        else:
            record = self.record(pid) or {"items": {}}
            found = [image_id for image_id in ids if image_id in record["items"]]
            left = self._unseal(
                pid, with_maps(record, found),
                lambda image_id, entry: sorted({*entry["also"], target}) if target and "of" not in entry else list(entry["also"]),
                drop=False, project=None,
            )
            found = [image_id for image_id in found if image_id not in left]
        return {"changed": len(found), "skipped": [image_id for image_id in ids if image_id not in found]}

    def _unseal(
        self,
        pid: str,
        ids: list[str],
        members: Callable[[str, dict[str, Any]], list[str]],
        *,
        drop: bool,
        project: dict[str, Any] | None,
    ) -> list[str]:
        """These items back into the gallery (journaled: see recover). Returns the ids that stayed locked."""
        with self.busy():
            record = self.record(pid)
            if record is None:
                raise _say("unknown")
            folder = self.gallery()
            folder.mkdir(parents=True, exist_ok=True)
            existing = self.gallery_files(set(ids))
            chosen, kept, lost = [], [], []
            for image_id in ids:
                entry = record["items"].get(image_id)
                if entry is None:
                    continue
                if not all(plain_file(self.blob(part["f"])) for part in entry["files"].values()):
                    lost.append(image_id)  # Its sealed files are gone (a restored backup holds none): nothing to put back.
                    continue
                if existing.get(image_id):
                    kept.append(image_id)  # Something of that name is in the gallery already: it stays locked.
                    continue
                chosen.append(image_id)
            disk_floor.require_room(folder, sum(part["n"] for image_id in chosen for part in record["items"][image_id]["files"].values()))
            restore = {
                image_id: {"members": members(image_id, record["items"][image_id]), "fav": record["items"][image_id]["fav"]}
                for image_id in chosen
            }
            stage = {"op": "unseal", "phase": "writing", "drop": drop and not kept, "project": project if drop and not kept else None,
                     "items": {image_id: record["items"][image_id] for image_id in chosen}, "restore": restore}
            self._write_stage(pid, stage)
            written: list[Path] = []
            try:
                for image_id in chosen:
                    for name, part in record["items"][image_id]["files"].items():
                        temporary = folder / f".{part['f']}{UNSEALING}"
                        final = folder / f"{image_id}.{name}"
                        written.append(temporary)
                        with Sealed(self.key_for(pid), part["f"], self.blob(part["f"])) as sealed, temporary.open("xb") as out:
                            digest = hashlib.sha256()
                            for piece in sealed.pieces():
                                digest.update(piece)
                                out.write(piece)
                            out.flush()
                            os.fsync(out.fileno())
                        if digest.hexdigest() != part["h"]:
                            raise SealError("Sealed file could not be verified")
                        if os.path.lexists(final):
                            raise _say("unseal_conflict")
                        self.step("written")
                        os.rename(temporary, final)
                        written[-1] = final
                        self.step("placed")
            except Exception as exc:  # A hard stop (a crash) skips this: the journal undoes it at the next start.
                for path in written:
                    with contextlib.suppress(OSError):
                        path.unlink()
                self._drop_stage(pid)
                if isinstance(exc, ImagineError):
                    raise
                if isinstance(exc, OSError | StateError):
                    raise _say("damaged") from None
                raise
            for image_id in chosen + lost:
                record["items"].pop(image_id, None)
            stage["phase"] = "cleaning"
            with self.store.db() as db:
                if stage["drop"]:
                    db.execute("DELETE FROM shell_meta WHERE key=?", (RECORD + pid,))
                else:
                    db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (RECORD + pid, encode(record)))
                db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (STAGE + pid, encode(stage)))
            self.changed()
            if stage["drop"]:
                with self.state:
                    self.last_used.pop(pid, None)
            self.step("committed")
            self._finish_unseal(pid, stage)
            return kept

    def _finish_unseal(self, pid: str, stage: dict[str, Any]) -> None:
        restore = stage.get("restore") if isinstance(stage.get("restore"), dict) else {}
        project = stage.get("project") if isinstance(stage.get("project"), dict) else None
        with self.library.lock:
            state = self.library.load()
            known = {each["id"] for each in state["projects"]}
            if project is not None and project.get("id") not in known and isinstance(project.get("name"), str):
                state["projects"].append(
                    {"id": project["id"], "name": project["name"][:80] or "Folder", "created_at": project.get("created_at") or ""}
                )
                known.add(project["id"])
            locked_now = set(self.records())
            for image_id, back in restore.items():
                if not isinstance(back, dict):
                    continue
                names = sorted({name for name in back.get("members") or [] if name in known and name not in locked_now})
                if names:
                    state["members"][image_id] = names
                if back.get("fav") is True and image_id not in state["favourites"]:
                    state["favourites"] = sorted({*state["favourites"], image_id})
            self.library.save(state)
            self.library.refresh()
        self.step("library")
        items = stage.get("items") if isinstance(stage.get("items"), dict) else {}
        for entry in items.values():
            for part in (entry.get("files") or {}).values() if isinstance(entry, dict) else ():
                with contextlib.suppress(OSError, StateError):
                    if isinstance(part, dict) and FILE_ID.fullmatch(str(part.get("f"))):
                        self.blob(part["f"]).unlink(missing_ok=True)
        self._drop_stage(pid)

    # ---- the rest of an open folder's actions -----------------------------------------------------------------------
    def favourite(self, pid: str, ids: list[str], value: bool) -> int:
        with self.busy():
            record = self.require_open(pid)
            changed = 0
            for image_id in ids:
                entry = record["items"].get(image_id)
                if entry is not None:
                    entry["fav"] = value
                    changed += 1
            with self.store.db() as db:
                db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (RECORD + pid, encode(record)))
        return changed

    def delete(self, pid: str, ids: list[str]) -> list[str]:
        """Deleting from an open locked folder: the record first, then the sealed files (a file another reader holds
        open goes at the next start)."""
        with self.busy():
            record = self.require_open(pid)
            gone = [image_id for image_id in ids if image_id in record["items"]]
            entries = [record["items"].pop(image_id) for image_id in with_maps(record, gone)]
            with self.store.db() as db:
                db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (RECORD + pid, encode(record)))
            self.changed()
            self._erase([part["f"] for entry in entries for part in entry["files"].values()])
        return gone

    def rename(self, pid: str, name: str) -> dict[str, Any]:
        with self.busy():
            record = self.require_open(pid)
            if pid == PRIVATE:
                raise _say("unknown")
            record["name"] = name
            with self.store.db() as db:
                db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (RECORD + pid, encode(record)))
        return {"id": pid, "name": name, "created_at": record["created_at"], "locked": True}

    def delete_folder(self, pid: str, also: bool) -> dict[str, Any]:
        """Deleting an open locked folder, as for any folder: its pictures go back to the gallery unless the person
        also deleted them."""
        record = self.require_open(pid)
        if pid == PRIVATE:
            raise _say("unknown")
        ids = list(record["items"])
        if also:
            with self.busy():  # The record goes in the same section as its files: no move-in lands between (C3-3).
                record = self.require_open(pid)
                ids = list(record["items"])
                with self.store.db() as db:
                    db.execute("DELETE FROM shell_meta WHERE key=?", (RECORD + pid,))
                self.close(pid)
                self.changed()
                for entry in record["items"].values():
                    for part in entry["files"].values():
                        with contextlib.suppress(OSError):
                            self.blob(part["f"]).unlink(missing_ok=True)
            return {"deleted": True, "images_deleted": len(ids)}
        kept = self._unseal(pid, ids, lambda image_id, entry: list(entry["also"]), drop=True, project=None)
        if kept:  # Pictures that couldn't go back keep their (now nameless) folder, still locked.
            return {"deleted": False, "images_deleted": 0, "kept": kept}
        self.close(pid)
        return {"deleted": True, "images_deleted": 0}

    def export(self, pid: str, ids: list[str], folder: Path) -> tuple[list[str], list[str]]:
        """Plain copies into the folder the person picked: their own act. Nothing is overwritten."""
        record = self.require_open(pid)
        copied, skipped = [], []
        for image_id in ids:
            entry = record["items"].get(image_id)
            if entry is None:
                skipped.append(image_id)
                continue
            names = [entry["main"], "json", *(["poster.png"] if "poster.png" in entry["files"] else [])]
            made: list[Path] = []
            try:
                for name in names:
                    part = entry["files"][name]
                    target = folder / f"{image_id}.{name}"
                    if os.path.lexists(target):
                        raise FileExistsError(name)
                    with Sealed(self.key_for(pid), part["f"], self.blob(part["f"])) as sealed, target.open("xb") as out:
                        # 1.1.64 (BUG3-27): counted as made once it exists, so a failure mid-write (a damaged seal, a
                        # full disk) removes the partial file; it was left under its final name and every later
                        # export skipped it as already there.
                        made.append(target)
                        for piece in sealed.pieces():
                            out.write(piece)
            except (OSError, KeyError, StateError):
                for path in made:
                    with contextlib.suppress(OSError):
                        path.unlink()
                skipped.append(image_id)
                continue
            copied.append(image_id)
        return copied, skipped

    # ---- storage ----------------------------------------------------------------------------------------------------
    def usage(self) -> dict[str, Any]:
        """One line for Storage: the sealed files' bytes, with no folder's name or count."""
        total = 0
        with contextlib.suppress(OSError, StateError):
            with os.scandir(self.root) as scan:
                for entry in scan:
                    if BLOB.fullmatch(entry.name):
                        with contextlib.suppress(OSError):
                            total += entry.stat(follow_symlinks=False).st_size
        return {"bytes": total}

    # ---- journal ----------------------------------------------------------------------------------------------------
    def _write_stage(self, pid: str, stage: dict[str, Any]) -> None:
        with self.store.db() as db:
            db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (STAGE + pid, encode(stage)))

    def _drop_stage(self, pid: str) -> None:
        with self.store.db() as db:
            db.execute("DELETE FROM shell_meta WHERE key=?", (STAGE + pid,))

    def recover(self) -> None:
        """At start: every move a crash interrupted is finished or undone; sealed files no record names are set aside
        (sweep_orphans)."""
        if self.key is None:
            return
        with self.moving:
            kept: set[str] = set()
            for pid, stage in self.stages().items():
                op, phase = stage.get("op"), stage.get("phase")
                try:
                    if op == "seal" and phase == "removing":
                        self._finish_seal(pid, stage)
                    elif op == "seal":
                        self._undo_seal(stage)
                    elif op == "unseal" and phase == "cleaning":
                        self._finish_unseal(pid, stage)
                    elif op == "unseal":
                        self._undo_unseal(stage)
                    self._drop_stage(pid)
                except Exception:  # Kept for the next start, with every file it names.
                    kept |= set(re.findall(r'"f": ?"([a-f0-9]{32})"', json.dumps(stage)))
            self.sweep_orphans(kept)
            with contextlib.suppress(OSError, StateError):
                self._erase_rest()
            if self.rows(RECORD):
                with contextlib.suppress(OSError):
                    self.clean_caches()  # What a job running at the last lock left behind.
        self.changed()

    def sweep_orphans(self, kept: set[str] | None = None) -> int:
        """Sealed files no record names move to ORPHANS (never deleted at once), and orphans older than ORPHAN_DAYS
        go. Fails safe (review C3-1): every record and journal row is read, unpaged; a file named anywhere in their
        raw text is kept; nothing moves at all when any row can't be read or has a version this build doesn't know;
        a file younger than a day stays."""
        record_rows, stage_rows = self.rows(RECORD), self.rows(STAGE)
        for _key, value in record_rows:
            if _checked_record(value) is None:
                return 0  # A damaged or newer record: its files may be any of these.
        for _key, value in stage_rows:
            try:
                if not isinstance(json.loads(value), dict):
                    return 0
            except (TypeError, ValueError):
                return 0
        named = set(kept or ()) | {
            found for _key, value in record_rows + stage_rows for found in ANY_FILE_ID.findall(value)
        }
        orphans = Path(self.store.path).parent.absolute() / ORPHANS
        moved, now = 0, time.time()
        with contextlib.suppress(OSError, StateError):
            with os.scandir(self.root) as scan:
                for entry in scan:
                    found = BLOB.fullmatch(entry.name)
                    if not found or found.group(1) in named:
                        continue
                    info = entry.stat(follow_symlinks=False)
                    if not stat.S_ISREG(info.st_mode) or now - info.st_mtime < YOUNG_SECONDS:
                        continue
                    orphans.mkdir(exist_ok=True)
                    if orphans.is_symlink() or orphans.resolve() != orphans:
                        return moved
                    target = orphans / entry.name
                    with contextlib.suppress(OSError):
                        os.replace(entry.path, target)
                        os.utime(target)  # Its 30 days start now.
                        moved += 1
        with contextlib.suppress(OSError):
            if orphans.is_dir() and not orphans.is_symlink():
                with os.scandir(orphans) as scan:
                    for entry in scan:
                        if BLOB.fullmatch(entry.name) and entry.is_file(follow_symlinks=False):
                            if now - entry.stat(follow_symlinks=False).st_mtime >= ORPHAN_DAYS * 86400:
                                with contextlib.suppress(OSError):
                                    os.unlink(entry.path)
        return moved

    # ---- what was made from the items before the lock ---------------------------------------------------------------
    def project_files(self, dirs: tuple[str, ...] = PROJECT_DIRS) -> list[Path]:
        root = Path(self.service.root)
        found = []
        for name in dirs:
            folder = root / name
            if not folder.is_dir() or folder.is_symlink():
                continue
            for path in folder.rglob("*.json"):
                if plain_file(path) and path.stat().st_size <= PROJECT_JSON_LIMIT:
                    found.append(path)
        return found

    def trashed_files(self) -> list[Path]:
        """The projects that wait in Imagine's Trash (imagine_trash.py): one that comes back tells no more than the others."""
        from bot_shell import imagine_trash

        folder = imagine_trash.home(self.service)
        return [path for path in folder.glob("i*/*.json") if path.name != imagine_trash.ENTRY and plain_file(path) and path.stat().st_size <= PROJECT_JSON_LIMIT] if folder.is_dir() else []

    def projects_using(self, ids: set[str]) -> int:
        """How many saved projects name one of these items (the lock's confirmation says so)."""
        count = 0
        for path in self.project_files(COUNTED_DIRS):
            with contextlib.suppress(OSError, UnicodeError):
                text = path.read_text(encoding="utf-8")
                if any(image_id in text for image_id in ids):
                    count += 1
        return count

    def prompts_of(self, pid: str, ids: set[str]) -> set[str]:
        """The prompts of these locked items, from their sealed sidecars; one that can't be read has none."""
        found, record = set(), self.record(pid) or {"items": {}}
        for image_id in ids:
            with contextlib.suppress(SealError, OSError, ValueError, KeyError, AttributeError):
                part = record["items"][image_id]["files"]["json"]
                with Sealed(self.key_for(pid), part["f"], self.blob(part["f"])) as sealed:
                    found.add(str(json.loads(sealed.read_all(SIDECAR_LIMIT)).get("prompt") or "").strip())
        return found

    def scrub_saved(self, gone: set[str], pid: str) -> None:
        """At lock time: saved projects keep each clip that names a locked item (its id too: the editors show it as
        missing), with its copied prompt, name and transcript emptied, nothing else rewritten; Foldmate's own caches
        made from items go (clean_caches). Exports the person already made stay, here and elsewhere. A storyboard's shot
        keeps its description, which the person typed there and nothing brought back, unless it is the locked picture's own
        prompt (gives_away); with Move to Private, one click that asks nothing, it keeps that too."""
        if not gone:
            return
        from bot_shell import imagine_trash

        for path in [*self.project_files(), *self.trashed_files()]:
            with contextlib.suppress(OSError, ValueError, UnicodeError, RecursionError):
                text = path.read_text(encoding="utf-8")
                if not any(image_id in text for image_id in gone):
                    continue
                value = json.loads(text)
                own = None
                if path.parent.name == STORIES or imagine_trash.kind_of(path) == "storyboard":
                    own = set() if pid == PRIVATE else self.prompts_of(pid, {image_id for image_id in gone if image_id in text})
                if imagine_videoprojects.forget(value, gone) | mark(value, gone, drop=False, own=own):
                    from bot_shell.secure_store import atomic_write

                    atomic_write(path, json.dumps(value, ensure_ascii=False).encode("utf-8"))
        self.clean_caches()

    def clean_caches(self) -> None:
        """PREVIEW_CACHES emptied; in WORK_DIRS, each job folder no one has written in for WORK_IDLE_SECONDS removed."""
        root, now = Path(self.service.root), time.time()

        def remove(folder: Path) -> None:
            for path in sorted(folder.rglob("*"), key=lambda each: len(each.parts), reverse=True):
                with contextlib.suppress(OSError):
                    if path.is_symlink():
                        continue
                    if path.is_file():
                        path.unlink()
                    elif path.is_dir():
                        path.rmdir()

        for name in PREVIEW_CACHES:
            folder = root / name
            if folder.is_dir() and not folder.is_symlink():
                remove(folder)
        for name in WORK_DIRS:
            folder = root / name
            if not folder.is_dir() or folder.is_symlink():
                continue
            for job in folder.iterdir():
                with contextlib.suppress(OSError):
                    if job.is_symlink() or not job.is_dir():
                        continue
                    newest = max([job.stat().st_mtime, *(each.stat().st_mtime for each in job.rglob("*"))])
                    if now - newest < WORK_IDLE_SECONDS:
                        continue  # A job still writing here: left for the next lock or start.
                    remove(job)
                    job.rmdir()

    def _undo_seal(self, stage: dict[str, Any]) -> None:
        """A lock that stopped before its record was saved: the plain files come back under their names."""
        folder = self.gallery()
        plan = stage.get("plan") if isinstance(stage.get("plan"), dict) else {}
        for image_id, entry in plan.items():
            if not isinstance(image_id, str) or not IMAGE_ID.fullmatch(image_id):
                continue  # Only ids that can be the gallery's own name a file there (review C3-6).
            for name, part in (entry.get("files") or {}).items() if isinstance(entry, dict) else ():
                if not isinstance(part, dict) or not FILE_ID.fullmatch(str(part.get("f"))) or not PART.fullmatch(str(name)):
                    continue
                hidden, source = folder / f".{part['f']}{LOCKING}", folder / f"{image_id}.{name}"
                with contextlib.suppress(OSError):
                    if plain_file(hidden) and not os.path.lexists(source):
                        os.rename(hidden, source)
                with contextlib.suppress(OSError, StateError):
                    self.blob(part["f"]).unlink(missing_ok=True)

    def _undo_unseal(self, stage: dict[str, Any]) -> None:
        """Files back into the gallery that a crash interrupted: the lock still holds, so they go again."""
        folder = self.gallery()
        items = stage.get("items") if isinstance(stage.get("items"), dict) else {}
        for image_id, entry in items.items():
            if not isinstance(image_id, str) or not IMAGE_ID.fullmatch(image_id) or not isinstance(entry, dict):
                continue
            for name, part in (entry.get("files") or {}).items():
                if not isinstance(part, dict) or not FILE_ID.fullmatch(str(part.get("f"))) or not PART.fullmatch(str(name)):
                    continue
                temporary, final = folder / f".{part['f']}{UNSEALING}", folder / f"{image_id}.{name}"
                with contextlib.suppress(OSError):
                    if plain_file(temporary):
                        temporary.unlink()
                if plain_file(final) and _sha_of(final) == part.get("h"):
                    with contextlib.suppress(OSError):
                        final.unlink()


# A material's own maps (height, normal, roughness and so on) are part of its one tile in the Library, so they go into a locked
# folder and out of it with the material; the entry of one that came along says what it is ``of``. One the person put in the
# folder themselves has no "of", and is a tile there as it was in the Library.
def maps_meta(ids: list[str], items: dict[str, Any], state: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The maps that go with these gallery items, as _seal takes an item's meta."""
    from bot_shell.imagine_library import maps_of

    return {image_id: {"fav": image_id in state["favourites"], "also": sorted(state["members"].get(image_id, [])), "of": source}
            for image_id, source in maps_of(ids, items).items()}


def with_maps(record: dict[str, Any], ids: list[str]) -> list[str]:
    """These items of a locked folder and the maps that came with them."""
    found = list(dict.fromkeys(ids))
    for image_id in found:  # It grows as it goes: a map's own maps too.
        found += [each for each, entry in record["items"].items() if entry.get("of") == image_id and each not in found]
    return found


def tiles(items: dict[str, dict[str, Any]]) -> int:
    """How many of a locked folder's items it shows."""
    return sum(1 for entry in items.values() if entry.get("of") not in items)


def blank(value: Any) -> None:
    """Every copied text (TEXT_KEYS) in a record, at any depth, emptied."""
    if isinstance(value, list):
        for each in value:
            blank(each)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key in TEXT_KEYS and isinstance(item, str):
                value[key] = ""
            else:
                blank(item)


def gives_away(said: str, prompts: set[str]) -> bool:
    """Whether a description is one of these prompts: word for word, or whole inside one that a style put its own words
    around ("a pier at dawn" in "a pier at dawn, 35 mm film"). A word or two alone say nothing about a prompt they are in."""
    return said in prompts or (len(said) >= 12 and any(said in prompt for prompt in prompts))


def mark(value: Any, gone: set[str], *, drop: bool, own: set[str] | None = None) -> bool:
    """Every dict (at any depth) that names a locked item: its copied text (TEXT_KEYS) emptied, and what is said in a locked
    sound (its transcript); with ``drop`` the ids go too (the queue). Without it (a person's saved project) nothing else
    changes and no key is ever added: the projects' own loaders refuse unknown keys, and the id staying lets the item work
    there again once the lock is off. ``own`` (a storyboard, whose prompts the person typed): a prompt goes only when it
    gives one of these away."""

    def names(item: Any) -> bool:
        if isinstance(item, str):
            return item in gone or (item[:2] in ("g:", "u:") and item[2:] in gone)
        return isinstance(item, list) and any(names(each) for each in item)

    changed = False
    if isinstance(value, list):
        for each in value:
            changed |= mark(each, gone, drop=drop, own=own)
        return changed
    if not isinstance(value, dict):
        return False
    # It names one itself, or through a settings object of its own (a pipeline step's options: {"start": "g:<id>"}).
    if any(names(item) or (isinstance(item, dict) and any(names(each) for each in item.values()))
           for item in value.values()):
        for key in list(value):
            item = value[key]
            if key in TEXT_KEYS and isinstance(item, str) and item:
                if key == "prompt" and own is not None and not gives_away(item.strip(), own):
                    continue
                value[key] = ""
                changed = True
            elif key == "transcript" and isinstance(item, dict) and names(item.get("item")):
                value[key] = None  # As a clip without one: it can be made again once the sound is back.
                changed = True
            elif drop and isinstance(item, str) and names(item):
                value[key] = None
                changed = True
            elif drop and isinstance(item, list) and any(names(each) for each in item if isinstance(each, str)):
                value[key] = [each for each in item if not (isinstance(each, str) and names(each))]
                changed = True
    for item in list(value.values()):
        if isinstance(item, dict | list):
            changed |= mark(item, gone, drop=drop, own=own)
    return changed


def _checked_record(value: Any) -> dict[str, Any] | None:
    """A saved record, its shape checked (anything else reads as no record)."""
    try:
        record = json.loads(value)
    except (TypeError, ValueError):
        return None
    if not isinstance(record, dict) or record.get("v") != VERSION or not isinstance(record.get("items"), dict):
        return None
    if not isinstance(record.get("name"), str) or not isinstance(record.get("created_at"), str):
        return None
    for image_id, entry in record["items"].items():
        if not isinstance(image_id, str) or not IMAGE_ID.fullmatch(image_id) or not isinstance(entry, dict):
            return None
        files = entry.get("files")
        if not isinstance(files, dict) or not all(
            isinstance(name, str) and PART.fullmatch(name) and isinstance(part, dict)
            and isinstance(part.get("f"), str) and FILE_ID.fullmatch(part["f"])
            and type(part.get("n")) is int and isinstance(part.get("h"), str)
            for name, part in files.items()
        ):
            return None
        if not isinstance(entry.get("main"), str) or not isinstance(entry.get("kind"), str):
            return None
        entry["fav"] = entry.get("fav") is True
        if "of" in entry and not (isinstance(entry["of"], str) and IMAGE_ID.fullmatch(entry["of"])):
            del entry["of"]
        entry["also"] = [x for x in entry.get("also") or [] if isinstance(x, str) and PROJECT_ID.fullmatch(x)]
    return record


def get_folders(service: Any) -> LockedFolders | None:
    """The one LockedFolders of a service (made when the routes are installed with an encrypted profile)."""
    found = getattr(service, "imagine_locked", None)
    return found if isinstance(found, LockedFolders) else None


def usage(service: Any) -> dict[str, Any] | None:
    folders = get_folders(service)
    return folders.usage() if folders is not None and folders.key is not None else None


# Every locked folders object, by store: what Locks' Lock now and the password's removal reach.
def _register(store: Any, folders: LockedFolders) -> None:
    locks.CLOSERS.setdefault(store, []).append(folders.close_all)

    def guard() -> None:
        if any(key != RECORD + PRIVATE for key, _value in folders.rows(RECORD)):
            raise i18n.error(
                StateError,
                "imagine.locked_remove_first",
                "Remove the lock from your locked Imagine folders first, then remove the password.",
            )

    locks.GUARDS.setdefault(store, []).append(guard)


def scrubber(service: Any, app: FastAPI) -> Callable[[set[str]], None]:
    """Clears in-memory records that name items now locked: finished jobs and their previews, the queue's finished
    list and pending entries, and the chat bar's runs. A record with nothing else left goes."""

    def clean(record: Any) -> bool:
        """True when the record named a hidden item and names nothing now."""
        images = record.get("images") if isinstance(record, dict) else None
        if not isinstance(images, list) or not any(each in gone_now for each in images):
            return False
        record["images"] = [each for each in images if each not in gone_now]
        return not record["images"]

    gone_now: set[str] = set()

    def scrub(gone: set[str]) -> None:
        gone_now.clear()
        gone_now.update(gone)
        with service.lock:
            for job_id, job in list(service.jobs.items()):
                if clean(job) and job.get("status") in ("done", "failed", "cancelled"):
                    service.jobs.pop(job_id, None)
                    service.previews.pop(job_id, None)
        queue = getattr(service, "imagine_queue", None)
        if queue is not None:
            for entry in [*queue.items, *([queue.current] if queue.current is not None else [])]:
                if mark(entry, gone_now, drop=True):
                    blank(entry)  # The whole record's text: its label is the locked item's prompt too.
            kept = [view for view in queue.finished if not clean(view)]
            queue.finished.clear()
            queue.finished.extend(kept)
            queue.ended = {key: entry for key, entry in getattr(queue, "ended", {}).items() if not mark(entry, gone_now, drop=True)}  # No Try again for one that named it.
            for record in [*getattr(queue, "runs", {}).values(), *getattr(queue, "plots", {}).values()]:
                if mark(record, gone_now, drop=True):
                    blank(record)
            with contextlib.suppress(Exception):
                queue.save()  # queue.json too, not only memory (review C3-2).
        phone = getattr(getattr(app.state, "operations", None), "phone_imagine", None)
        thumbs = getattr(phone, "thumbs", None)
        if callable(getattr(thumbs, "clear", None)):
            thumbs.clear()  # The phone's small pictures, in memory: made again from what is still in the gallery.
        quick = getattr(app.state, "imagine_quick", None)
        runs = getattr(quick, "runs", None)
        if isinstance(runs, dict):
            for run_id, run in list(runs.items()):
                if clean(run):
                    runs.pop(run_id, None)
        gone_now.clear()

    return scrub


def install_routes(app: FastAPI, service: Any, hooks: shell.Hooks) -> None:
    """Routes under /api/imagine/locked: the PC window only (the phone's and the MCP server's listeners have none)."""
    from bot_shell.imagine_library import clean_name, get_library

    store = hooks.store
    if store is None or not isinstance(getattr(store, "output_key", None), bytes):
        return  # No encrypted profile: no locked folders (a test host, the recovery screen).
    library = get_library(service)
    folders = LockedFolders(service, library, store)
    service.imagine_locked = folders
    private = imagine_private.Private(service, folders)  # service.gallery() is its room's inside a private run.
    private.clean()
    library.locked = folders
    service.hidden_ids = folders.hidden
    service.locked_open = folders.open_item
    folders.on_change.append(scrubber(service, app))
    _register(store, folders)
    folders.recover()

    def keyed(exc: ImagineError) -> JSONResponse:
        status = 423 if isinstance(exc, Closed) else 409
        extra = {"code": "imagine_locked"} if isinstance(exc, Closed) else {}
        return JSONResponse({"detail": str(exc), **i18n.keyed(exc), **extra}, status_code=status, headers=NO_STORE)

    def known(pid: str) -> str:
        if not PROJECT_ID.fullmatch(pid):
            raise HTTPException(404, "That folder no longer exists")
        return pid

    async def run(call: Callable[[], Any]) -> Any:
        try:
            return await asyncio.to_thread(call)
        except ImagineError as exc:
            return keyed(exc)
        except StateError as exc:  # The password's own refusals (wrong, or too many tries).
            return JSONResponse({"detail": str(exc), **i18n.keyed(exc)}, status_code=409, headers=NO_STORE)

    @app.get("/api/imagine/locked")
    async def listing(request: Request) -> Any:
        hooks.authorize(request)
        return await run(folders.view)

    @app.post("/api/imagine/locked/close")
    async def close_all(request: Request) -> Any:
        hooks.authorize(request)
        await hooks.body(request)
        folders.close_all()
        return folders.view()

    @app.get("/api/imagine/private")
    async def private_state(request: Request) -> Any:
        hooks.authorize(request)
        return await run(folders.private_view)

    @app.post("/api/imagine/private/password")
    async def private_password(request: Request) -> Any:
        """Imagine's own password, set or changed: {"password", "current"}; the answer has the recovery code."""
        hooks.authorize(request)
        data = await hooks.body(request)
        return await run(lambda: folders.set_password(data))

    @app.post("/api/imagine/private/password/remove")
    async def private_password_remove(request: Request) -> Any:
        hooks.authorize(request)
        data = await hooks.body(request)
        return await run(lambda: folders.remove_password(data))

    @app.post("/api/imagine/private/password/recover")
    async def private_password_recover(request: Request) -> Any:
        """Forgotten: {"code": the recovery code, "password": the new one}."""
        hooks.authorize(request)
        data = await hooks.body(request)
        return await run(lambda: folders.recover_password(data))

    @app.post("/api/imagine/private/start-over")
    async def private_start_over(request: Request) -> Any:
        """Forgotten with no recovery code: {"confirm": true} deletes everything in Private."""
        hooks.authorize(request)
        data = await hooks.body(request)
        return await run(lambda: folders.start_over(data))

    def drafts() -> Any:
        """Private's own keep of unsaved work (imagine_private.Private.draft_*); looking in it needs Private open."""
        private = imagine_private.of(service)
        if private is None:
            raise _say("unavailable")
        return private

    @app.get("/api/imagine/private/drafts")
    async def private_drafts(request: Request) -> Any:
        hooks.authorize(request)
        if not folders.is_open(PRIVATE):
            return keyed(private_closed())
        return JSONResponse({"names": await asyncio.to_thread(drafts().draft_names)}, headers=NO_STORE)

    @app.get("/api/imagine/private/draft")
    async def private_draft(request: Request, name: str) -> Any:
        hooks.authorize(request)
        if not folders.is_open(PRIVATE):
            return keyed(private_closed())
        found = await asyncio.to_thread(drafts().draft_get, name)
        if found is None:
            raise HTTPException(404, "Not found")
        return Response(found, media_type="application/octet-stream", headers=NO_STORE)

    @app.post("/api/imagine/private/draft")
    async def private_draft_keep(request: Request, name: str) -> Any:
        """Unsaved private work, as its raw bytes, taken in while Private is shut too; an empty body lets it go, once it is open."""
        hooks.authorize(request)
        if not 0 < len(name) <= 300:
            raise HTTPException(400, "Invalid request")
        data = await request.body()
        if not data and not folders.is_open(PRIVATE):
            return keyed(private_closed())
        await asyncio.to_thread(drafts().draft_put, name, data) if data else await asyncio.to_thread(drafts().draft_drop, name)
        return JSONResponse({"kept": bool(data)}, headers=NO_STORE)

    @app.get("/api/imagine/locked/{pid}/check")
    async def check(request: Request, pid: str) -> Any:
        """What Lock folder will touch, for its confirmation: how many saved projects use its pictures."""
        hooks.authorize(request)
        known(pid)

        def count() -> dict[str, Any]:
            with library.lock:
                state = library.load()
            ids = {image_id for image_id, names in state["members"].items() if pid in names}
            return {"projects": folders.projects_using(ids) if ids else 0}

        return await run(count)

    @app.post("/api/imagine/locked/{pid}/lock")
    async def lock(request: Request, pid: str) -> Any:
        hooks.authorize(request)
        data = await hooks.body(request)
        return await run(lambda: folders.lock(known(pid), data))

    @app.post("/api/imagine/locked/{pid}/open")
    async def open_folder(request: Request, pid: str) -> Any:
        hooks.authorize(request)
        data = await hooks.body(request)
        if not isinstance(data, dict) or set(data) != {"password"}:
            raise HTTPException(400, "Type the lock password")
        return await run(lambda: folders.open(known(pid), data["password"]))

    @app.post("/api/imagine/locked/{pid}/close")
    async def close(request: Request, pid: str) -> Any:
        hooks.authorize(request)
        await hooks.body(request)
        return folders.close(known(pid))

    @app.post("/api/imagine/locked/{pid}/remove")
    async def remove(request: Request, pid: str) -> Any:
        hooks.authorize(request)
        data = await hooks.body(request)
        return await run(lambda: folders.remove(known(pid), data))

    @app.post("/api/imagine/locked/{pid}/rename")
    async def rename(request: Request, pid: str) -> Any:
        hooks.authorize(request)
        data = await hooks.body(request)
        return await run(lambda: folders.rename(known(pid), clean_name(data.get("name"))))

    @app.post("/api/imagine/locked/{pid}/forget")
    async def forget_damaged(request: Request, pid: str) -> Any:
        hooks.authorize(request)
        data = await hooks.body(request)
        return await run(lambda: folders.forget_damaged(known(pid), data))

    @app.get("/api/imagine/locked/{pid}/items/{image_id}/file")
    async def item_file(request: Request, pid: str, image_id: str) -> Any:
        hooks.authorize(request)
        try:
            return await asyncio.to_thread(folders.stream, known(pid), image_id, "file", request.headers.get("range"))
        except ImagineError as exc:
            return keyed(exc)

    @app.get("/api/imagine/locked/{pid}/items/{image_id}/poster")
    async def item_poster(request: Request, pid: str, image_id: str) -> Any:
        hooks.authorize(request)
        try:
            return await asyncio.to_thread(folders.stream, known(pid), image_id, "poster", request.headers.get("range"))
        except ImagineError as exc:
            return keyed(exc)


FEATURE = shell.Feature(name="locks", routes=install_routes, assets=())
