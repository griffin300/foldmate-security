"""Human-only retained-profile/transfer controls; never traverse user projects."""

from __future__ import annotations

import os
import re
import secrets
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bot_shell.backup_format import MAX_FILES as MAX_RECOVERY_FILES
from bot_shell.backup_format import decrypt_file, file_limit
from bot_shell.profiles import Candidate, Profiles, safe_path
from bot_shell.secure_store import dpapi
from bot_shell.store import StateError

ID = r"[a-f0-9]{32}"
DIRECTORIES = {
    "coding": ID + r"\.enc",
    "memory": ID + r"\.md\.encrypted",
    "artifacts": ID + r"\.enc",
    "documents": ID + r"\.enc",
    "code-undo": ID + r"\.enc",  # Undo copies of OpenCode edits (bot_shell/code_undo.py).
    "pc-undo": ID + r"\.enc",  # Undo copies of PC commands' changes (bot_shell/pc_undo.py).
    # Kept command output (command_log.py): deleted with its profile, never in a backup.
    "command-output": ID + r"\.fmco",
    # Locked Imagine folders' sealed files (imagine_locks.py): deleted with their profile, not in a backup (C3).
    "imagine-locked": ID + r"\.fmil",
    # Sealed files no record named at a start (imagine_locks.sweep_orphans): kept 30 days, then deleted.
    "imagine-locked-orphans": ID + r"\.fmil",
}
TOP_FILES = {
    "state.enc",
    "state-key.dpapi",
    "ready.dpapi",
    "connections.dpapi",
    "cloud-models.dpapi",  # Cloud keys (cloud_models.py): deleted with their profile.
    "imagine-cloud.dpapi",  # Imagine's cloud keys (imagine_cloud.py): deleted with their profile.
    # 1.1.59: Imagine's live cloud catalog (imagine_cloud_live.py: model names, forms, prices; no key, no prompt).
    "imagine-cloud-live.json",
    # The Wallet (wallet.py): deleted with its profile. Not in any backup: write_backup and
    # prepare() name their files themselves and never list this one.
    "wallet.enc",
    # The Wallet's other ways to open it (wallet_slots.py: a recovery key, Windows Hello): exactly
    # as wallet.enc, deleted with its profile and never in a backup.
    "wallet.slots",
}
MAX_ENTRIES = 512
# A profile's files: everything a backup holds (no picture or document quota since 2026-11-12), bot memories, undo
# copies and kept command output. Not a quota: the bound a listing can't pass.
MAX_FILES = MAX_RECOVERY_FILES + 8192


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
        raise StateError("Retained file changed or exceeds its supported size")
    with path.open("rb") as source:
        info = os.fstat(source.fileno())
        # Windows path/descriptor APIs can return different ctime values for
        # the same atomically renamed file. Match identity/size/mtime here;
        # the full path stamp, including ctime, is rechecked before and after.
        if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns) != expected[:4]:
            raise StateError("Retained file changed while opening")
        content = source.read(limit + 1)
    if len(content) != expected[2] or stamp(path) != expected:
        raise StateError("Retained file changed while reading")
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
            else:
                children = self.children(root)
            for child in children:
                checked(child)
                if child.name in DIRECTORIES and kind == "profile" and child.is_dir():
                    info = checked(child)
                    directories[child.name] = (info.st_dev, info.st_ino)
                    for item in self.children(child):
                        if (
                            not re.fullmatch(DIRECTORIES[child.name], item.name)
                            or not item.is_file()
                        ):
                            raise StateError(
                                "Unrecognized saved files were kept; manual review is needed"
                            )
                        files[child.name + "/" + item.name] = stamp(item)
                        if len(files) > MAX_FILES:
                            raise StateError("Saved-data inventory exceeds its safe bound")
                elif (
                    child.name in (TOP_FILES if kind == "profile" else {"state.enc"})
                    and child.is_file()
                ):
                    files[child.name] = stamp(child)
                else:
                    raise StateError("Unrecognized saved files were kept; manual review is needed")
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
            raise StateError("The active or in-use saved data cannot be deleted")
        token = secrets.token_urlsafe(32)
        self.reviews[token] = (time.monotonic() + self.ttl, snapshot)
        return {
            **snapshot.public(),
            "review_token": token,
            "confirmation": "DELETE " + snapshot.identifier[:8],
            "expires_in": self.ttl,
            # Its connections file goes, but sign-ins in it stay valid at their services (the
            # review says to revoke them there). Its contents aren't read to count them.
            "connections_saved": "connections.dpapi" in snapshot.files,
        }

    def unchanged(self, before: Snapshot) -> Snapshot:
        current = self.scan(before.kind, before.identifier)
        if current != before or current.active:
            raise StateError("Saved data or active selection changed; review it again")
        return current

    def delete(self, token: Any, confirmation: Any) -> dict[str, Any]:
        if not isinstance(token, str):
            raise StateError("Review this retained item before deleting it")
        item = self.reviews.pop(token, None)  # Consume even a failed confirmation; never replay.
        if item is None or item[0] <= time.monotonic():
            raise StateError("Deletion review expired; review the item again")
        before = item[1]
        if confirmation != "DELETE " + before.identifier[:8]:
            raise StateError("Type the exact deletion confirmation shown in the review")
        current = self.unchanged(before)
        removed = 0
        try:
            # Validate the complete inventory first. Unlink only those files,
            # with the data key last so partial cleanup retains a recovery chance.
            for name in sorted(
                current.files, key=lambda value: (value == "state-key.dpapi", value)
            ):
                if self.profiles.selected() != current.selected:
                    raise StateError("Active profile changed during cleanup")
                path = current.root if name == "." else safe_path(current.root, name)
                if stamp(path) != current.files[name]:
                    raise StateError("Saved file changed during cleanup")
                path.unlink()
                removed += 1
            for name in sorted(current.directories, key=len, reverse=True):
                if name == "." and current.identifier == "original":
                    continue  # Never remove the app home or runtime/UI state.
                path = current.root if name == "." else safe_path(current.root, name)
                info = checked(path)
                if (info.st_dev, info.st_ino) != current.directories[name]:
                    raise StateError("Saved directory changed during cleanup")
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
            "message": "Selected local copy removed. Downloads, other profiles, project files and website cookies were kept. This is not secure erasure.",
        }

    def prepare(self, identifier: Any, candidate: Candidate) -> dict[str, Any]:
        before = self.scan("profile", identifier)
        if not before.public()["recoverable"]:
            raise StateError("Choose an inactive profile with its original protected key")
        key_path = safe_path(before.root, "state-key.dpapi")
        if before.files["state-key.dpapi"][2] > 16384:
            raise StateError("Invalid protected profile key")
        key = dpapi(read_bounded(key_path, before.files["state-key.dpapi"], 16384), decrypt=True)
        if len(key) != 32:
            raise StateError("Invalid protected profile key")
        names = [
            "state.enc",
            *sorted(
                name
                for name in before.files
                if name.startswith(("coding/", "artifacts/", "documents/"))
            ),
        ]
        # No total size bound (no picture or document quota): each file keeps its own limit below,
        # and the new profile's writes keep the drive's free-space floor (Candidate.write).
        if len(names) > MAX_RECOVERY_FILES:
            raise StateError("Retained profile exceeds its recovery size bound")
        inventory = [{"name": name} for name in names]
        for name in names:
            path = safe_path(before.root, name)
            if before.files[name][2] > file_limit(name) or stamp(path) != before.files[name]:
                raise StateError("Retained profile changed or exceeds its recovery bound")
            candidate.consume(
                name,
                decrypt_file(name, read_bounded(path, before.files[name], file_limit(name)), key),
                inventory,
            )
        self.unchanged(before)
        # Local sources have their own DPAPI/AES-GCM authentication; no portable
        # archive or password is created. Finish the same verified staging path.
        candidate.reader.abort()
        return candidate.finish_verified()
