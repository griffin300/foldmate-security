"""Human-only retained-profile/transfer controls; never traverse user projects."""

from __future__ import annotations

import contextlib
import os
import re
import secrets
import sqlite3
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bot_shell import i18n, private_backup
from bot_shell.backup_format import MAX_FILES as MAX_RECOVERY_FILES
from bot_shell.backup_format import (
    decrypt_file,
    file_limit,
    pieces,
    without_passing,
    without_withheld,
)
from bot_shell.profiles import Candidate, Profiles, safe_path
from bot_shell.secure_store import UNREADABLE, dpapi
from bot_shell.store import StateError

ID = r"[a-f0-9]{32}"


def unread() -> Exception:
    return i18n.error(StateError, "copies.unread", "The older copies can't be read right now. Refresh the list.")


def changed() -> Exception:
    return i18n.error(StateError, "copies.changed", "This copy has changed since. Choose Delete again.")


def not_restorable() -> Exception:
    return i18n.error(StateError, "copies.not_restorable", "This copy can't be restored.")


# Every file the app writes into a profile is named here (test_profile_files_1177.py reads the writers): one that isn't
# keeps the whole profile from being recovered or deleted.
DIRECTORIES = {
    "coding": ID + r"(?:\.native)?\.enc",  # OpenCode's sessions: from its container, and (.native) from this computer.
    "memory": ID + r"\.md\.encrypted",
    "artifacts": ID + r"\.enc",
    "documents": ID + r"\.enc",
    "code-undo": ID + r"\.enc",  # Undo copies of OpenCode edits (bot_shell/code_undo.py).
    "pc-undo": ID + r"\.enc",  # Undo copies of PC commands' changes (bot_shell/pc_undo.py).
    # Kept command output (command_log.py): deleted with its profile, never in a backup.
    "command-output": ID + r"\.fmco",
    "replies": ID + r"\.enc",  # The answer a turn that runs is writing (kept_reply.py): gone with the turn, never in a backup.
    # Locked Imagine folders' sealed files (imagine_locks.py): deleted with their profile, not in a backup (C3).
    "imagine-locked": ID + r"\.fmil",
    # Sealed files no record named at a start (imagine_locks.sweep_orphans): kept 30 days, then deleted.
    "imagine-locked-orphans": ID + r"\.fmil",
    # 3D scans, and the files made from one (phone_scans.py): deleted with their profile, never in a backup.
    "scans": ID + r"(?:-[a-f0-9]{16})?\.enc",
    "kv-cache": r"[a-f0-9]{40}\.kvc",  # Chats' kept model state (kv_disk.py): a cache, made again when needed.
}
TOP_FILES = {
    "state.enc",
    # Its second copy (kept_copy.py, 1.1.77): every chat again, so it goes with its profile, and is never in a backup.
    "state-previous.enc",
    "state-key.dpapi",
    "ready.dpapi",
    "connections.dpapi",
    "cloud-models.dpapi",  # Cloud keys (cloud_models.py): deleted with their profile.
    "imagine-cloud.dpapi",  # Imagine's cloud keys (imagine_cloud.py): deleted with their profile.
    "search-engine.dpapi",  # The person's own search engine's key (own_search.py, 1.1.77): the same.
    # 1.1.59: Imagine's live cloud catalog (imagine_cloud_live.py: model names, forms, prices; no key, no prompt).
    "imagine-cloud-live.json",
    "voice-cloud.json",  # What each cloud voice's provider came to this month (voice_cloud.py): sums only.
    # The Wallet (wallet.py): deleted with its profile. Not in any backup: write_backup and
    # prepare() name their files themselves and never list this one.
    "wallet.enc",
    # The Wallet's other ways to open it (wallet_slots.py: a recovery key, Windows Hello): exactly
    # as wallet.enc, deleted with its profile and never in a backup.
    "wallet.slots",
    # Sign-ins and keys of this profile alone, deleted with it and never in a backup: mail accounts (domain_vault.py),
    # the browser's own cookies (browser_person.py) and the Civitai key (imagine_community.py).
    "mail-accounts.dpapi",
    "browser-profile.encrypted",
    "civitai-key.dpapi",
    # The phones this profile trusts and the keys of its doors (run.py, lan_link.py, relay_link.py), and one of these
    # set aside because it couldn't be read. The app folder's private-link and lan-link folders are not a profile's.
    "remote-access.dpapi",
    "remote-access.unreadable",
    "private-link.dpapi",
    "lan-link.dpapi",
    "lan-link.dpapi.unreadable",
    "foldmate-account.dpapi",  # The Foldmate account's sign-in (foldmate_account.py, 1.1.77): the same.
    "relay-link.dpapi",
    "relay-link.dpapi.unreadable",
}
# A Wallet set aside for a new one (wallet.py set_aside): its two files with their date, kept and deleted as they are.
# So is a damaged state.enc that was put aside for its copy (kept_copy.py DAMAGED).
ASIDE = re.compile(r"wallet\.(?:enc|slots)\.[0-9]{8}-[0-9]{6}|state-damaged-[0-9]{8}-[0-9]{6}\.enc")
# What a write that never finished (the power went) leaves beside its file: secure_store.atomic_write's name,
# kv_disk.seal_file's, and command_log's own.
LEFTOVER = r"\.[a-f0-9]{12}(?:[a-f0-9]{4})?\.tmp"
LOG_LEFTOVER = r"[a-f0-9]{16}\.tmp"
MAX_ENTRIES = 512
# A profile's files: everything a backup holds (no picture or document quota since 2026-11-12), bot memories, undo
# copies and kept command output. Not a quota: the bound a listing can't pass.
MAX_FILES = MAX_RECOVERY_FILES + 8192


def top_file(name: str) -> bool:
    name = re.sub(LEFTOVER + r"\Z", "", name)
    # One of them that couldn't be read lies beside the new one (secure_store.set_aside).
    return name in TOP_FILES or name.removesuffix(UNREADABLE) in TOP_FILES or ASIDE.fullmatch(name) is not None


def folder_file(folder: str, name: str) -> bool:
    if folder == "command-output" and re.fullmatch(LOG_LEFTOVER, name):
        return True
    return re.fullmatch(f"{DIRECTORIES[folder]}(?:{LEFTOVER})?", name) is not None


def checked(path: Path) -> os.stat_result:
    """Reject junctions, symlinks, hardlinks and special files before use."""
    if path.resolve() != path.absolute():
        raise StateError("Saved-data operation refused a redirected path")
    info = path.lstat()
    if (
        stat.S_ISLNK(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
        or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1)
    ):
        raise StateError("Saved-data operation requires ordinary private files")
    return info


def stamp(path: Path) -> tuple[int, int, int, int, int]:
    info = checked(path)
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def read_bounded(path: Path, expected: tuple[int, int, int, int, int], limit: int) -> bytes:
    if expected[2] > limit or stamp(path) != expected:
        raise changed()
    with path.open("rb") as source:
        info = os.fstat(source.fileno())
        # Windows path/descriptor APIs can return different ctime values for
        # the same atomically renamed file. Match identity/size/mtime here;
        # the full path stamp, including ctime, is rechecked before and after.
        if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns) != expected[:4]:
            raise changed()
        content = source.read(limit + 1)
    if len(content) != expected[2] or stamp(path) != expected:
        raise changed()
    return content


@dataclass
class Snapshot:
    kind: str
    identifier: str
    root: Path
    selected: str | None
    files: dict[str, tuple[int, int, int, int, int]]
    directories: dict[str, tuple[int, int]]
    active: bool

    def public(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "id": self.identifier,
            "bytes": sum(item[2] for item in self.files.values()),
            "files": len(self.files),
            "modified_at": max((item[3] / 1e9 for item in self.files.values()), default=None),
            "active": self.active,
            "deletable": not self.active,
            "recoverable": self.kind == "profile"
            and not self.active
            and {"state.enc", "state-key.dpapi"} <= self.files.keys(),
            "reason": "Currently in use; kept" if self.active else "",
        }


class SavedData:
    def __init__(self, profiles: Profiles, active_root: Path, exports: set[Path]) -> None:
        self.profiles, self.active_root, self.exports = profiles, active_root.absolute(), exports
        self.reviews: dict[str, tuple[float, Snapshot]] = {}
        self.ttl = 300.0

    def target(self, kind: Any, identifier: Any) -> Path:
        if not isinstance(identifier, str):
            raise StateError("Invalid saved-data identity")
        if kind == "profile" and identifier == "original":
            return self.profiles.home
        if not re.fullmatch(ID, identifier):
            raise StateError("Invalid saved-data identity")
        if kind == "profile":
            return self.profiles.directory(identifier)
        if kind == "transfer":
            return safe_path(self.profiles.home, "transfers/" + identifier + ".prmbak")
        if kind == "runtime":
            return safe_path(self.profiles.home, "recovery-runtime/" + identifier)
        raise StateError("Unknown saved-data category")

    def scan(self, kind: Any, identifier: Any) -> Snapshot:
        selected = self.profiles.selected()  # Invalid selector prevents ambiguous deletion.
        root = self.target(kind, identifier)
        checked(root)
        files: dict[str, tuple[int, int, int, int, int]] = {}
        directories: dict[str, tuple[int, int]] = {}
        active = (
            root == self.active_root
            or root in self.exports
            or (kind == "profile" and identifier == (selected or "original"))
        )
        if kind == "transfer":
            if not root.is_file():
                raise StateError("Saved transfer is not an ordinary file")
            files["."] = stamp(root)
        else:
            if not root.is_dir():
                raise StateError("Saved profile is not an ordinary directory")
            info = checked(root)
            directories["."] = (info.st_dev, info.st_ino)
            # The original home also owns runtime/UI data. Do not even enumerate
            # those trees. Only exact profile filenames/subdirectories are ours.
            if identifier == "original":
                children = [root / name for name in sorted(TOP_FILES | DIRECTORIES.keys())]
                children = [path for path in children if path.exists() or path.is_symlink()]
                children += [path for path in self.children(root) if path.name not in TOP_FILES and top_file(path.name)]
            else:
                children = self.children(root)
            for child in children:
                checked(child)
                if child.name in DIRECTORIES and kind == "profile" and child.is_dir():
                    info = checked(child)
                    directories[child.name] = (info.st_dev, info.st_ino)
                    for item in self.children(child):
                        if not folder_file(child.name, item.name) or not item.is_file():
                            raise i18n.error(
                                StateError,
                                "backup.copy_strange_files",
                                "This saved copy holds files that Foldmate didn't make, so nothing was deleted. Look through its folder yourself first.",
                            )
                        files[child.name + "/" + item.name] = stamp(item)
                        if len(files) > MAX_FILES:
                            raise StateError("Saved-data inventory exceeds its safe bound")
                elif (top_file(child.name) if kind == "profile" else child.name == "state.enc") and child.is_file():
                    files[child.name] = stamp(child)
                else:
                    raise i18n.error(
                        StateError,
                        "backup.copy_strange_files",
                        "This saved copy holds files that Foldmate didn't make, so nothing was deleted. Look through its folder yourself first.",
                    )
        return Snapshot(kind, identifier, root, selected, files, directories, active)

    @staticmethod
    def children(root: Path) -> list[Path]:
        checked(root)
        found: list[Path] = []
        with os.scandir(root) as entries:
            for entry in entries:
                if len(found) >= MAX_FILES:
                    raise StateError("Saved-data inventory exceeds its safe bound")
                found.append(root / entry.name)
        return sorted(found)

    def report(self) -> dict[str, Any]:
        entries = []
        unidentified = 0
        targets: list[tuple[str, str]] = [("profile", "original")]
        for kind, folder, pattern in (
            ("profile", "profiles", ID),
            ("transfer", "transfers", ID + r"\.prmbak"),
            ("runtime", "recovery-runtime", ID),
        ):
            root = safe_path(self.profiles.home, folder)
            if not root.exists():
                continue
            for child in self.children(root):
                if not re.fullmatch(pattern, child.name):
                    unidentified += 1
                    continue
                if len(targets) >= MAX_ENTRIES:
                    raise StateError("Too many retained items to manage in one bounded inventory")
                targets.append((kind, child.name.removesuffix(".prmbak")))
        for kind, identifier in targets:
            try:
                snapshot = self.scan(kind, identifier)
                if snapshot.files or snapshot.active or identifier != "original":
                    entries.append(snapshot.public())
            except (StateError, OSError):
                entries.append(
                    {
                        "kind": kind,
                        "id": identifier,
                        "bytes": None,
                        "files": None,
                        "active": None,
                        "deletable": False,
                        "recoverable": False,
                        "reason": "Unavailable, redirected or unrecognized files; no action allowed",
                    }
                )
        return {
            "items": entries,
            "unrecognized_items_kept": unidentified,
            "contents_read": False,
            "project_files_and_cookies_excluded": True,
        }

    def review(self, kind: Any, identifier: Any) -> dict[str, Any]:
        self.reviews = {
            key: item for key, item in self.reviews.items() if item[0] > time.monotonic()
        }
        if len(self.reviews) >= 16:
            self.reviews.clear()
        snapshot = self.scan(kind, identifier)
        if snapshot.active:
            raise i18n.error(StateError, "copies.in_use", "This copy is in use, so it stays.")
        token = secrets.token_urlsafe(32)
        self.reviews[token] = (time.monotonic() + self.ttl, snapshot)
        return {
            **snapshot.public(),
            "review_token": token,
            "confirmation": "DELETE " + snapshot.identifier[:8],
            "expires_in": self.ttl,
            # Its connections file goes, but sign-ins in it stay valid at their services (the
            # review says to revoke them there). Its contents aren't read to count them.
            "connections_saved": bool({"connections.dpapi", "mail-accounts.dpapi"} & snapshot.files.keys()),
        }

    def unchanged(self, before: Snapshot) -> Snapshot:
        current = self.scan(before.kind, before.identifier)
        if current != before or current.active:
            raise changed()
        return current

    def delete(self, token: Any, confirmation: Any) -> dict[str, Any]:
        if not isinstance(token, str):
            raise changed()
        item = self.reviews.pop(token, None)  # Consume even a failed confirmation; never replay.
        if item is None or item[0] <= time.monotonic():
            raise changed()
        before = item[1]
        if confirmation != "DELETE " + before.identifier[:8]:
            raise i18n.error(
                StateError,
                "backup.delete_words",
                "The words you typed don't match. Type them exactly as they are shown.",
            )
        current = self.unchanged(before)
        removed = 0
        try:
            # Validate the complete inventory first. Unlink only those files,
            # with the data key last so partial cleanup retains a recovery chance.
            for name in sorted(
                current.files, key=lambda value: (value == "state-key.dpapi", value)
            ):
                if self.profiles.selected() != current.selected:
                    raise changed()
                path = current.root if name == "." else safe_path(current.root, name)
                if stamp(path) != current.files[name]:
                    raise changed()
                path.unlink()
                removed += 1
            for name in sorted(current.directories, key=len, reverse=True):
                if name == "." and current.identifier == "original":
                    continue  # Never remove the app home or runtime/UI state.
                path = current.root if name == "." else safe_path(current.root, name)
                info = checked(path)
                if (info.st_dev, info.st_ino) != current.directories[name]:
                    raise changed()
                path.rmdir()  # Empty directories only; no recursive deletion.
        except (OSError, StateError):
            self.reviews.clear()
            return {
                "deleted": False,
                "partial": removed > 0,
                "files_removed": removed,
                "message": "Cleanup could not finish. Refresh the list before reviewing any remaining files; no automatic retry was made.",
            }
        self.reviews.clear()
        return {
            "deleted": True,
            "partial": False,
            "files_removed": removed,
            "message": "Selected local copy removed. Downloads, other profiles and project files were kept. This is not secure erasure.",
        }

    def prepare(self, identifier: Any, candidate: Candidate) -> dict[str, Any]:
        before = self.scan("profile", identifier)
        if not before.public()["recoverable"]:
            raise not_restorable()
        key_path = safe_path(before.root, "state-key.dpapi")
        if before.files["state-key.dpapi"][2] > 16384:
            raise StateError("Invalid protected profile key")
        key = dpapi(read_bounded(key_path, before.files["state-key.dpapi"], 16384), decrypt=True)
        if len(key) != 32:
            raise StateError("Invalid protected profile key")

        def opened(name: str) -> bytes:
            path = safe_path(before.root, name)
            if before.files[name][2] > file_limit(name) or stamp(path) != before.files[name]:
                raise StateError("Retained profile changed or exceeds its recovery bound")
            return decrypt_file(name, read_bounded(path, before.files[name], file_limit(name)), key)

        # What a backup of it would hold (backup_format.write_backup), and like there one damaged piece stays out and is counted:
        # it kept the whole copy from coming back, and so did a picture of a chat in its Trash, which no restored chat has.
        plain = without_passing(opened("state.enc"))
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            db.deserialize(plain)
            projects, images, attached = pieces(db)
            stays = len((private_backup.record_of(db) or {"items": {}})["items"])
        names = [f"coding/{each['id']}.enc" for each in projects if each["session_id"] or f"coding/{each['id']}.enc" in before.files]
        names += [f"artifacts/{each}.enc" for each in sorted(images)] + [f"documents/{each}.enc" for each in attached]
        lost = set()
        for name in names:
            try:
                piece = opened(name)
                if name.startswith("artifacts/") and piece[:32].decode() != images[name[10:-4]]:
                    lost.add(name)
            except (StateError, OSError, ValueError, KeyError):  # KeyError: it isn't there any more.
                lost.add(name)
        names = ["state.enc", *(name for name in names if name not in lost)]
        # No total size bound (no picture or document quota): each file keeps its own limit above,
        # and the new profile's writes keep the drive's free-space floor (Candidate.write).
        if len(names) > MAX_RECOVERY_FILES:
            raise StateError("Retained profile exceeds its recovery size bound")
        inventory = [{"name": name} for name in names]
        candidate.consume("state.enc", without_withheld(plain, True, frozenset(lost)), inventory)
        for name in names[1:]:
            candidate.consume(name, opened(name), inventory)
        self.unchanged(before)
        if candidate.counts is not None:
            candidate.counts |= ({"left_out": len(lost)} if lost else {}) | ({"private_stays": stays} if stays else {})
        # Local sources have their own DPAPI/AES-GCM authentication; no portable
        # archive or password is created. Finish the same verified staging path.
        candidate.reader.abort()
        return candidate.finish_verified()
