"""Foldmate's own files that a command run as the person could change, checked around each turn
of OpenCode on this PC (batch 233; docs/OPENCODE_UPGRADES_DESIGN_2026-10-06.md, B; the
Inspector's 231 note 2).

A command OpenCode runs on this PC is the same Windows user as Foldmate: there is no OS boundary,
so this notices and undoes what it can; it doesn't prevent.

- **Paired phones:** the running host's list is the one in memory (``RemoteStore`` never reads
  its file again, and only its own pairing flow changes it). A file changed outside Foldmate,
  during a turn or by a process a command left behind, is put back from memory, so the next start
  doesn't load it, and flagged.
- **The profile key and the private link's onion key:** Foldmate doesn't write them while it
  runs, so any change during a turn is flagged. (The launch key and the model server's key are
  left out: Foldmate rewrites those itself while it runs.)

Either way the coding service stops the session and says so in the chat."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from bot_shell.store import StateError


def digest(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except FileNotFoundError:
        return None


class NativeGuard:
    def __init__(self, files: dict[str, Path], remote: Any = None) -> None:
        self.files, self.remote = files, remote

    def snapshot(self) -> dict[str, str | None]:
        return {name: digest(path) for name, path in self.files.items()}

    def check(self, before: dict[str, str | None]) -> list[str]:
        """What changed since ``before`` (or, for the paired phones, since this host last wrote
        them), after putting the paired phones back from memory."""
        changed = [name for name, path in self.files.items() if digest(path) != before.get(name)]
        if self.remote is not None and self.remote.changed_outside():
            try:
                self.remote.rewrite()
            except (OSError, StateError):
                pass  # Flagged either way.
            changed.append("paired phones")
        return changed

    def repair(self) -> bool:
        """At shutdown: put the paired phones back from memory if a leftover process changed
        them after the last turn. Returns whether it did."""
        if self.remote is None or not self.remote.changed_outside():
            return False
        try:
            self.remote.rewrite()
        except (OSError, StateError):
            return False
        return True
