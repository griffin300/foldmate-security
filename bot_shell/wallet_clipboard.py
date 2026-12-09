"""Copy password and Copy username from the Wallet & passwords sheet (round 06, PWFILL part 2).

The page never holds the value: the host puts it on the Windows clipboard itself and answers with
what was copied, never the value. The copy carries the formats that keep it out of Windows'
clipboard history, cloud sync and clipboard monitors (assist_shell.EXCLUDE, the formats Assist
already writes), plus a private marker of this copy: a random token in the "Foldmate.WalletCopy"
format.

Thirty seconds later the clipboard is emptied if it still holds this copy: its sequence number is
the one this write left (GetClipboardSequenceNumber), or it still carries this copy's marker (an
app that saved and put back the whole clipboard, as Assist's own selection capture does, changes
the number but keeps the marker). Anything the person copied since is left alone. A Wallet lock
(by hand, idle, or at Quit) clears it at once on the same terms.

The Windows calls are assist_shell's (its ``api``), so tests stand them in suite-wide (conftest's
never_assist_windows). Only the token and the sequence number are kept here; never the value.
Errors are fixed texts.
"""

from __future__ import annotations

import contextlib
import secrets
import threading
from collections.abc import Callable
from typing import Any

from bot_shell import assist_shell
from bot_shell.store import StateError

CLEAR_SECONDS = 30
# A clear that finds the clipboard held by another app (a clipboard manager) tries again (HUNT101).
RETRY_SECONDS = 2
RETRIES = 30
MARKER = "Foldmate.WalletCopy"
BUSY = "Another app is using the clipboard. Nothing was copied; try again."
FAILED = "The clipboard couldn't be written. Nothing was copied."
WINDOWS_ONLY = "Copying from the Wallet works on Windows only."


def _windows_ready() -> bool:
    import os

    return os.name == "nt" or not isinstance(assist_shell.api, assist_shell._Unloaded)


class Keeper:
    """The one pending Wallet copy of this host: its marker token and the sequence number its write
    left. ``schedule(seconds, call)`` runs ``call`` later and returns something with ``cancel()``
    (a daemon threading.Timer by default; tests pass their own)."""

    def __init__(self, schedule: Callable[[float, Callable[[], None]], Any] | None = None) -> None:
        self.schedule = schedule or _timer
        self.lock = threading.Lock()
        self.pending: tuple[bytes, int] | None = None
        self.timer: Any = None

    def copy(self, secret: Any) -> None:
        """Puts a Wallet Secret's value on the clipboard, marked private, and clears it after
        CLEAR_SECONDS if it is still there. The value goes to the clipboard and nowhere else."""
        if not _windows_ready():
            raise StateError(WINDOWS_ONLY)
        token = secrets.token_bytes(16)
        with self.lock:
            sequence = self._write(secret, token)
            # Only a copy that reached the clipboard replaces the pending one: a refused write
            # (another app holding the clipboard) leaves the earlier copy and its clear in place.
            self._cancel_locked()
            self.pending = (token, sequence)
            self.timer = self.schedule(CLEAR_SECONDS, lambda: self._expire(token))

    @staticmethod
    def _write(secret: Any, token: bytes) -> int:
        """One clipboard write: the exclusion formats and the marker first, then the text. A write
        that fails part-way is emptied again before the clipboard is closed, so Windows never
        publishes a value without its exclusion formats, and the person's clipboard as it was is put
        back when it could be kept byte for byte (as Assist's own capture keeps it). A locked Wallet
        refuses before the clipboard is touched. Returns the sequence number left."""
        api = assist_shell.api
        try:
            value = secret.use()
        except StateError as exc:
            raise StateError(str(exc)) from None  # The Wallet's own fixed text (locked).
        items = [*assist_shell.exclusions(), (api.register_format(MARKER), token)]
        items.append((assist_shell.CF_UNICODETEXT, assist_shell.text_bytes(value)))
        try:
            saved = assist_shell.save_clipboard()
        except OSError:
            raise StateError(BUSY) from None
        try:
            opened = assist_shell.clipboard_open()
            opened.__enter__()
        except OSError:
            raise StateError(BUSY) from None
        failed: BaseException | None = None
        sequence = -1
        try:
            if not api.empty_clipboard():
                raise OSError("The clipboard couldn't be cleared")
            for fmt, data in items:
                if not api.write_format(fmt, data):
                    raise OSError("The clipboard couldn't be written")
            # Read while the clipboard is still ours: no other app's write can come in between.
            sequence = int(api.sequence())
        except BaseException as exc:
            failed = exc
            with contextlib.suppress(Exception):
                api.empty_clipboard()
                for fmt, data in saved or ():
                    api.write_format(fmt, data)
        finally:
            opened.__exit__(None, None, None)
        if failed is not None:
            if not isinstance(failed, Exception):
                raise failed
            if isinstance(failed, StateError):
                raise StateError(str(failed)) from None  # The Wallet's own fixed text (locked).
            raise StateError(FAILED) from None
        return sequence

    def _cancel_locked(self) -> None:
        timer, self.timer = self.timer, None
        if timer is not None:
            with contextlib.suppress(Exception):
                timer.cancel()

    def _expire(self, token: bytes, tries: int = 0) -> None:
        with self.lock:
            if self.pending is None or self.pending[0] != token:
                return  # A newer copy (or a clear) has taken its place.
            pending, self.timer = self.pending, None
        try:
            self._clear_if(*pending)
        except Exception:
            # Another app held the clipboard: the copy stays pending and the clear tries again.
            with self.lock:
                if self.pending == pending and self.timer is None and tries < RETRIES:
                    self.timer = self.schedule(RETRY_SECONDS, lambda: self._expire(token, tries + 1))
                    return
        with self.lock:
            if self.pending == pending:
                self.pending = None

    def clear_now(self) -> bool:
        """A lock or Quit: the pending copy goes at once, if the clipboard still holds it. True
        when the clipboard was emptied."""
        with self.lock:
            self._cancel_locked()
            pending, self.pending = self.pending, None
        if pending is None:
            return False
        try:
            return self._clear_if(*pending)
        except Exception:
            # Another app held the clipboard: keep the copy pending and try again shortly.
            with self.lock:
                if self.pending is None:
                    self.pending = pending
                    self.timer = self.schedule(RETRY_SECONDS, lambda: self._expire(pending[0], 1))
            return False

    def on_wallet(self, event: str) -> None:
        """The Wallet's listener (web.py): a lock clears the copy at once."""
        if event == "lock":
            self.clear_now()

    @staticmethod
    def _clear_if(token: bytes, sequence: int | None) -> bool:
        """Empties the clipboard while it is open to us, only when it still holds this copy."""
        api = assist_shell.api
        with assist_shell.clipboard_open():
            ours = sequence is not None and int(api.sequence()) == sequence
            if not ours:
                marker = api.register_format(MARKER)
                if marker in api.formats():
                    ours = api.read_format(marker, 64) == token
            if ours:
                api.empty_clipboard()
            return bool(ours)


def _timer(seconds: float, call: Callable[[], None]) -> threading.Timer:
    timer = threading.Timer(seconds, call)
    timer.daemon = True
    timer.start()
    return timer
