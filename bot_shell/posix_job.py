"""A child's process tree with a memory cap on macOS (Mac step 6, batch 300).

WindowsJob's part that the PDF reader (documents.run_pdf_worker) and MCP programs
(mcp_programs.Programs) rely on, where macOS has no job objects and ignores RLIMIT_AS:
- the child starts in its own session, so its process group is its tree (a program that leaves
  its group on purpose isn't covered: like WindowsJob, this is a resource guard, not a sandbox);
- a watcher sums the group's resident memory from ps every half second and kills the whole group
  once it's over the cap, so the cap holds to within about that half second;
- if ps can't be read three times running, the group is killed too: never uncapped;
- close() kills whatever is left of the group.
Tests patch PS and KILLPG, never the real ps or a real process group.
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
from collections.abc import Callable
from typing import Any

INTERVAL = 0.5  # Seconds between two looks at the group's memory.
MISSES = 3  # ps failures in a row before the group is ended rather than left uncapped.
KILL = getattr(signal, "SIGKILL", 9)


def run_ps() -> str | None:
    """Every process's group and resident size in KiB ("<pgid> <rss>" lines); None if ps can't
    run. The C locale and a fixed PATH, as runtime.run_ps."""
    try:
        done = subprocess.run(  # The system ps, fixed words.
            ["/bin/ps", "-ax", "-o", "pgid=,rss="],
            env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def kill_group(pgid: int, sig: int) -> None:
    os.killpg(pgid, sig)  # type: ignore[attr-defined,unused-ignore]


PS: Callable[[], str | None] = run_ps
KILLPG: Callable[[int, int], None] = kill_group


def groups(listing: str) -> dict[int, int]:
    """{process group: bytes resident in it}, from ps's lines; anything else is skipped."""
    found: dict[int, int] = {}
    for line in listing.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            group = int(parts[0])
            found[group] = found.get(group, 0) + int(parts[1]) * 1024
    return found


class PosixJob:
    def __init__(self, memory_limit: int) -> None:
        self.memory_limit = memory_limit
        self.interval = INTERVAL  # Read now, so a test's shorter one is the one used.
        self.pgid: int | None = None
        self.exceeded = False  # Ended for its memory (or because it couldn't be measured).
        self.stopped = threading.Event()
        self.watcher: threading.Thread | None = None

    @staticmethod
    def options() -> dict[str, Any]:
        """For Popen / create_subprocess_exec: a session, and so a group, of the child's own."""
        return {"start_new_session": True}

    def watch(self, pid: int) -> None:
        """Watch the group the child leads (start_new_session made its pid the group's id)."""
        self.pgid = pid
        self.watcher = threading.Thread(target=self.run, name="foldmate-posix-job", daemon=True)
        self.watcher.start()

    def run(self) -> None:
        misses = 0
        while not self.stopped.wait(self.interval):
            listing = PS()
            if listing is None:
                misses += 1
                if misses >= MISSES:
                    self.end_over_cap()
                    return
                continue
            misses = 0
            found = groups(listing)
            if self.pgid not in found:
                return  # The tree has ended.
            if found[self.pgid] > self.memory_limit:
                self.end_over_cap()
                return

    def end_over_cap(self) -> None:
        self.exceeded = True
        self.kill()

    def kill(self) -> None:
        if self.pgid is None:
            return
        try:
            KILLPG(self.pgid, KILL)
        except OSError:  # ProcessLookupError: the group has already ended.
            pass

    def close(self) -> None:
        """End the child and anything it started in its group, then the watcher. Only a group
        ps still lists is signalled, so a process group id the system has reused since is never
        hit (an unreadable ps: signalled anyway, as WindowsJob always kills on close)."""
        self.stopped.set()
        if self.pgid is not None:
            listing = PS()
            if listing is None or self.pgid in groups(listing):
                self.kill()
        if self.watcher is not None and self.watcher is not threading.current_thread():
            self.watcher.join(timeout=2)
