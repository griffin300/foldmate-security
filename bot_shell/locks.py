"""Locks (LOCKS, the owner, 2026-10-30: "Add locked chat option hamburger menu on chats requiring a
password and hiding title and an option to require a password to unlock the app itself on startup
off by default of course in settings").

One lock password for both, set in App settings (Privacy & security):
- A locked chat (``locked-chat:<thread>``): its title is hidden wherever the page lists chats, and
  nothing of it (its messages, its live view, its export, a message to it) is served until the
  password opens it; it stays open until Foldmate quits or the person locks it again.
- Lock at startup (off by default): after Foldmate starts, only the lock screen's routes answer
  until the password is typed.
- A locked folder (``locked-folder:<id>``, LOCKS, the owner 2026-11-04): every chat inside it, at any
  depth, is locked the same way while the folder is closed. One password opens the folder and the
  chats in it, until Lock now or quit. Moves, renames and deletes that would take a chat out from
  under a closed folder are refused (``guard_inside``, ``guard_move``, ``guard_assign``).

What they are: a screen against someone using this PC's Foldmate, not a second encryption: the
profile is already encrypted on disk, and the model and the person's own tools work as before once
something is open. The password is kept only as a salted scrypt hash; a recovery code, shown once
when the password is set, can replace a forgotten one. Wrong passwords wait longer after each five.
Nothing here is logged.

Two options, both off by default (the owner, 2026-11-12: opt-in extras for the locked chat
feature; see ``options``): lock opened chats again after 1 to 60 minutes off the screen
(Locks.sweep), and lock a chat again when another one is selected (Locks.left). Each change
needs the lock password. They are for the PC window: a paired phone's requests never reach
Locks.refusal, so they don't count as looking at a chat.

A paired phone (1.1.67, PHONELOCK; the owner, 2026-11-29: "mobile should be able to use locked chats
by entering the password normally of course") opens a locked chat with the same password, its tries
and waits shared with the PC (``check``), for that phone only (``open_for_device``): the PC window
never sees it open because a phone opened it, and a phone never sees it open because the PC did.
The same rules close a phone's openings (Lock now, the idle option, the switch option, locking it
again, quit), and its revoke, sign-out or Unpair closes all of them (``close_device``).

A locked companion opens on a phone the same way (1.1.68, PHONECOMP; the owner, 2026-12-01: the phone
"should be able to see and use locked companions"): for that phone only (``open_character_for_device``;
a chat's unlock opens the companion over it too, as on the PC), and the Companions window's Hidden tab
has the phone's own way in (``open_hidden_for_device``). A phone never sees a companion open because
the PC or another phone opened it. Whose openings count for a companion now is ``viewer``: the phone
app's request (PHONE_VIEW), else a reply a phone started (TURN_PHONE), else the PC's; companion_guard
and the data layer's answers (companion_closed, closed_companions, hiding) read it.
"""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import unicodedata
import weakref
from collections.abc import Callable, Iterable, Iterator
from typing import Any
from urllib.parse import unquote

from bot_shell import folders, i18n, trash
from bot_shell.store import StateError, Store, encode

KEY = "lock-password"
CHAT = "locked-chat:"
FOLDER = "locked-folder:"
MIN_CHARS = 4
MAX_CHARS = 256
SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}
FREE_TRIES = 5
WAIT_SECONDS = 30
WAIT_MAX = 900
THREAD = re.compile(r"/api/threads/([0-9a-f]{8,64})(?:/|$)")
# What a locked chat's own routes may still do: open it, and see that it is locked.
CHAT_OPEN = frozenset({"unlock"})
# What answers while Foldmate waits for its startup password.
APP_OPEN = frozenset(
    {
        "/api/unlock",  # The page's launch key, which gives it its session.
        "/api/app-lock",
        "/api/app-lock/unlock",
        "/api/app-lock/recover",
        "/api/lock",
    }
)
RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
OPTIONS = "lock-options"  # shell_meta: {"idle_minutes": 0, "on_switch": false}; see options().
IDLE_MINUTES = (0, 1, 5, 15, 30, 60)  # 0 is never.
DEFAULT_OPTIONS = {"idle_minutes": 0, "on_switch": False}
HIDDEN = "x-foldmate-hidden"  # The page's header on a read made while its window is hidden.
THREAD_ID = re.compile(r"[0-9a-f]{8,64}")
CHARACTER = "locked-character:"  # A companion's own lock (C3): every chat with it is covered by it.
COVER = "character:"  # A companion's lock as one entry of a covering set (opened_folders, above, seen).
BOT_ROUTE = re.compile(r"/api/(?:characters|bots)/([^/?#]+)(?:/|$)")  # A bot's own routes (Locks.touch_character).
# Hide locked companions (the owner, 2026-11-14: "there also needs to be a hidden tab in companions with no way to see
# amount of locked companions without entering password off by default as a rule my chats are private and must not be
# leaked"). The switch lives in ui-preferences; while it is on, a closed locked companion is left out of every listing
# (companion_guard drops its rows) until the Companions window's Hidden tab is opened with the lock password.
HIDE_PREF = "companion_hide_locked"
HIDDEN_VIEW = COVER + "\x00hidden"  # The Hidden tab, opened in this run: no bot id holds a NUL.


def closed(store: Store, thread: str) -> bool:
    """A locked chat not opened in this run (no host view: any locked chat), for readers outside
    the routes: a chat referencing it, its search."""
    view = VIEWS.get(store)
    return view.chat_closed(thread) if view is not None else locked(store, thread)


# A chat as one paired phone may see it (Locks.device_state): not locked; locked and opened by this phone; closed,
# and this phone's password opens it; closed under a locked companion the PC hasn't opened (the phone can't open it).
FREE, OPENED, SHUT, COMPANION_SHUT = "free", "opened", "shut", "companion"


def device_closed(store: Store, device: str, thread: str) -> bool:
    """1.1.67 (PHONELOCK): a locked chat not open for this paired phone (no host view: any locked chat)."""
    view = VIEWS.get(store)
    if view is None:
        return locked(store, thread)
    return view.device_state(device, thread) in (SHUT, COMPANION_SHUT)


# PHONETURN (1.1.68; PL67-02's model-side readers, "known and kept" in 1.1.67; the owner's approval of 2026-12-01): a turn
# started from a paired phone reads other chats as that phone may. REQUEST_PHONE: the paired phone (its device id) whose
# request this is, set by the phone app's device check (remote_web) for that request only; the host notes it beside
# each message the phone sends, edits, regenerates, queues or resumes. TURN_PHONE: the phone the running reply was
# started from, set by the host around each reply (web.py's work): its device id, "" for a phone's turn whose phone
# this run doesn't know (then no phone's openings count, as after a restart), None for every other turn.
REQUEST_PHONE: contextvars.ContextVar[str | None] = contextvars.ContextVar("foldmate_request_phone", default=None)
TURN_PHONE: contextvars.ContextVar[str | None] = contextvars.ContextVar("foldmate_turn_phone", default=None)


def closed_for_turn(store: Store, thread: str) -> bool:
    """PHONETURN: for the model's readers of other chats (chat_reference, team_brief, agents_web): a locked chat closed
    for the reply running now: by its phone's own openings (device_closed) in a phone-started turn, else by the PC's
    (closed), as before."""
    phone = TURN_PHONE.get()
    return closed(store, thread) if phone is None else device_closed(store, phone, thread)


@contextlib.contextmanager
def turn_phone(phone: str | None) -> Iterator[None]:
    """PHONETURN: TURN_PHONE for one reply (web.py's work, around Manager.reply)."""
    token = TURN_PHONE.set(phone)
    try:
        yield
    finally:
        TURN_PHONE.reset(token)


# PHONECOMP (1.1.68): the paired phone whose own companion openings count in this request: its device id, or "" for a
# phone app request no paired phone made (no openings at all). Set by the phone app's middleware (remote_web) for that
# request only, and back to None where a reply's worker starts (web.py's launch_work), which a phone's request may start.
PHONE_VIEW: contextvars.ContextVar[str | None] = contextvars.ContextVar("foldmate_phone_view", default=None)


def viewer() -> str | None:
    """PHONECOMP: whose companion openings count now: the phone app's request (PHONE_VIEW), else the phone a running reply
    was started from (TURN_PHONE; "" for one this run doesn't know: no phone's), else None: the PC's."""
    phone = PHONE_VIEW.get()
    return phone if phone is not None else TURN_PHONE.get()


@contextlib.contextmanager
def phone_view(phone: str | None) -> Iterator[None]:
    """PHONECOMP: PHONE_VIEW for one call (the phone app's middleware sets it for its whole request)."""
    token = PHONE_VIEW.set(phone)
    try:
        yield
    finally:
        PHONE_VIEW.reset(token)


VIEWS: weakref.WeakKeyDictionary[Store, Locks] = weakref.WeakKeyDictionary()
# C3 (locked Imagine folders, bot_shell/imagine_locks.py): what else a store's Lock now closes (close_all), and what may
# refuse the password's removal while something still needs it. Registered by the feature that owns it.
CLOSERS: weakref.WeakKeyDictionary[Store, list[Callable[[], None]]] = weakref.WeakKeyDictionary()
GUARDS: weakref.WeakKeyDictionary[Store, list[Callable[[], None]]] = weakref.WeakKeyDictionary()
# 1.1.77: told each time chats may have closed on this PC, whatever closed them (Lock, Lock now, a folder, a companion, the
# time or the switch option), so what is held in memory for a closed chat goes with it (image_artifacts.forget_closed).
SHUT: weakref.WeakKeyDictionary[Store, list[Callable[[], None]]] = weakref.WeakKeyDictionary()


def on_shut(store: Store, tell: Callable[[], None]) -> None:
    SHUT.setdefault(store, []).append(tell)


def shut_now(store: Store) -> None:
    """Never under Locks.lock: a listener asks which chats are closed. One that fails never keeps a chat open."""
    for tell in list(SHUT.get(store, ())):
        with contextlib.suppress(Exception):
            tell()


class TooManyTries(StateError):
    """Locks.check while its wait runs (1.1.67: the phone answers it apart, with how long to wait)."""


class WrongPassword(StateError):
    """Locks.check with a password (or recovery code) that isn't right; the try counted."""


class Opened:
    """What one paired phone opened in this run (1.1.67, PHONELOCK): its locked chats and locked folders, and the idle
    option's clock for each, as Locks keeps the PC window's. Memory only. 1.1.68 (PHONECOMP): ``folders`` holds the
    locked companions it opened too (COVER + bot) and its Hidden view (HIDDEN_VIEW), as the PC's opened_folders does."""

    def __init__(self) -> None:
        self.opened: set[str] = set()
        self.folders: set[str] = set()
        self.seen: dict[str, tuple[float, frozenset[str]]] = {}
        self.folder_seen: dict[str, float] = {}

    def forget(self, threads: set[str], shelves: set[str]) -> None:
        self.opened -= threads
        self.folders -= shelves
        for thread in threads:
            self.seen.pop(thread, None)
        for folder in shelves:
            self.folder_seen.pop(folder, None)


class Checking:
    """One phone's password check under way (1.1.67, PL67-03): the phone, and the chat with the folders it is in. A
    closing that covers either marks it overtaken (Locks.overtake), so the opening is not kept; any other closing at
    the same moment (another phone's sign-out, the PC's Lock on another chat) leaves it alone."""

    def __init__(self, device: str, covered: frozenset[str]) -> None:
        self.device, self.covered, self.overtaken = device, covered, False


class Locks:
    """The host's open/locked view for this run (memory only), over the saved records."""

    def __init__(self, store: Store, clock: Any = time.monotonic) -> None:
        self.store, self.clock = store, clock
        VIEWS[store] = self
        self.lock = threading.Lock()
        self.opened: set[str] = set()  # Locked chats the password opened in this run.
        self.opened_folders: set[str] = set()  # Locked folders the password opened in this run.
        # The idle option's clock: each opened locked chat's last request (with the locked folders
        # above it then), and each opened locked folder's last opening.
        self.seen: dict[str, tuple[float, frozenset[str]]] = {}
        self.folder_seen: dict[str, float] = {}
        self.settings: dict[str, Any] | None = None  # The saved options, read when first needed.
        self.app_open = False  # The startup password typed in this run (asked only when it's on).
        self.failures, self.waiting_until = 0, 0.0
        self.devices: dict[str, Opened] = {}  # 1.1.67 (PHONELOCK): each paired phone's own openings, by device id.
        # 1.1.67 (PL67-03): the phones' password checks under way; a closing that covers one marks it (overtake), so an
        # opening a closing overtook is not kept.
        self.checking: list[Checking] = []

    # ---- the password ----
    def check(self, password: Any, *, recovery: bool = False) -> None:
        """The password (or the recovery code), or StateError; tries past FREE_TRIES wait longer
        each time."""
        given = isinstance(password, str) and bool(password.strip() if recovery else password)
        with self.lock:
            now = self.clock()
            if now < self.waiting_until:
                raise i18n.error(
                    TooManyTries,
                    "locks.err_too_many_tries",
                    "Too many tries. Wait {seconds} seconds",
                    seconds=int(self.waiting_until - now) + 1,
                )
            # 1.1.77: an empty box is refused as before, but isn't a try at guessing: it never starts the wait.
            if not given:
                raise WrongPassword(
                    "That recovery code isn't right" if recovery else "That password isn't right"
                )
            # C3 review: the try counts (and its wait starts) before the slow check, under the lock, so tries made
            # at the same time can't all slip in before the first one's wait begins. A right one clears it.
            self.failures += 1
            if self.failures >= FREE_TRIES:
                rounds = self.failures - FREE_TRIES
                self.waiting_until = self.clock() + min(WAIT_MAX, WAIT_SECONDS * 2**rounds)
        ok = _recovery_ok(self.store, password) if recovery else verify(self.store, password)
        if ok:
            with self.lock:
                self.failures, self.waiting_until = 0, 0.0
            return
        raise WrongPassword(
            "That recovery code isn't right" if recovery else "That password isn't right"
        )

    # ---- the app ----
    def app_locked(self) -> bool:
        # The profile is read outside this lock (lead, NB1 merge, 2026-11-06): a chat move holds the profile while it reads the open
        # folders under this lock (folders.assign -> guard_assign), so reading the profile while holding it deadlocked the two.
        with self.lock:
            opened = self.app_open
        return not opened and startup(self.store)

    def open_app(self, password: Any) -> None:
        self.check(password)
        with self.lock:
            self.app_open = True

    # ---- chats and folders ----
    def loaded(self) -> dict[str, Any] | None:
        """The saved options, read the first time a chat or folder is opened from a route. Never
        from the sweep: a folder move can run the sweep while it holds the profile."""
        if self.settings is None:
            self.settings = _read(self.store)
        return self.settings

    def sweep(self) -> None:
        """Closes what has been off the screen longer than idle_minutes: an opened chat whose last
        request is older than the limit, and an opened folder with no chat inside requested within
        the limit that was opened longer ago. Memory only; it never reads the profile."""
        with self.lock:
            if not self.opened and not self.opened_folders and not self.devices:
                return
            saved = self.settings
        if saved is None or not saved["idle_minutes"]:
            return
        limit = saved["idle_minutes"] * 60
        with self.lock:
            now = self.clock()
            before = len(self.opened) + len(self.opened_folders)
            for thread in [item for item in self.opened if now - self._seen_at(item, now) >= limit]:
                self.opened.discard(thread)
                self.seen.pop(thread, None)
            for folder in list(self.opened_folders):
                if now - self._folder_at(folder, now) >= limit:
                    self.opened_folders.discard(folder)
                    self.folder_seen.pop(folder, None)
            for mine in self.devices.values():  # 1.1.67 (PHONELOCK): each phone's own, by the same rule.
                threads = {item for item in mine.opened if now - self._seen_at(item, now, mine.seen) >= limit}
                shelves = {
                    item
                    for item in mine.folders
                    if now - self._folder_at(item, now, mine.seen, mine.folder_seen) >= limit
                }
                mine.forget(threads, shelves)
            closed = len(self.opened) + len(self.opened_folders) < before
        if closed:
            shut_now(self.store)

    def _seen_at(self, thread: str, now: float, seen: dict[str, Any] | None = None) -> float:
        seen = self.seen if seen is None else seen
        return seen[thread][0] if thread in seen else now

    def _folder_at(
        self, folder: str, now: float, seen: dict[str, Any] | None = None, opened: dict[str, float] | None = None
    ) -> float:
        """When an opened folder was last used: opened, or a chat inside it requested."""
        seen = self.seen if seen is None else seen
        opened = self.folder_seen if opened is None else opened
        times = [when for when, above in seen.values() if folder in above]
        return max([opened.get(folder, now), *times])

    def gate(self, thread: str) -> tuple[bool, bool, frozenset[str]]:
        """A chat's (locked, closed, the locked folders above it). Closed means locked and not open
        in this run; the sweep runs first."""
        self.sweep()
        own, above = covering(self.store, thread)
        if not own and not above:
            return False, False, frozenset()
        with self.lock:
            if own and thread not in self.opened:
                return True, True, frozenset(above)
            return True, not above <= self.opened_folders, frozenset(above)

    def chat_closed(self, thread: str) -> bool:
        """A locked chat the password hasn't opened in this run: its own lock, or a locked folder
        above it that isn't open."""
        return self.gate(thread)[1]

    def closed_among(self, threads: Iterable[str]) -> set[str]:
        """1.1.77: chat_closed for a whole list, from one read of the profile: the chats of ``threads`` that are closed.
        The chat list asks on every poll, and a locked folder can hold hundreds of chats."""
        self.sweep()
        covered = covering_all(self.store, threads)  # Read outside the lock, as gate() does.
        with self.lock:
            return {
                thread
                for thread, (own, above) in covered.items()
                if (own and thread not in self.opened) or not above <= self.opened_folders
            }

    def open_chat(self, thread: str, password: Any) -> None:
        """One password opens the chat's own lock and the locked folders above it. Opening counts
        as a request."""
        own, above = covering(self.store, thread)
        if not own and not above:
            return
        self.loaded()
        self.check(password)
        with self.lock:
            now = self.clock()
            if own:
                self.opened.add(thread)
            self.opened_folders |= above
            for folder in above:
                self.folder_seen[folder] = now
            self.seen[thread] = (now, frozenset(above))

    def open_folder(self, identifier: str, password: Any) -> None:
        """One password opens a locked folder and the locked folders it is inside. Opening counts
        as a request."""
        above = locked_above(self.store, identifier)
        if not above:
            return
        self.loaded()
        self.check(password)
        with self.lock:
            now = self.clock()
            self.opened_folders |= above
            for folder in above:
                self.folder_seen[folder] = now

    def open_folder_ids(self) -> set[str]:
        self.sweep()
        with self.lock:
            return {item for item in self.opened_folders if not item.startswith(COVER)}

    def open_character(self, bot: str, password: Any) -> None:
        """One password opens a locked companion, and with it every chat with it. Opening counts as a
        request, as for a folder."""
        if not character_locked(self.store, bot):
            return
        self.loaded()
        self.check(password)
        with self.lock:
            now = self.clock()
            self.opened_folders.add(COVER + bot)
            self.folder_seen[COVER + bot] = now

    def close_character(self, bot: str) -> None:
        with self.lock:
            self.opened_folders.discard(COVER + bot)
            self.folder_seen.pop(COVER + bot, None)
            for mine in self.devices.values():  # 1.1.68 (PHONECOMP): locked again on the PC, it closes on every phone.
                mine.forget(set(), {COVER + bot})
            self.overtake(covered={COVER + bot})
        shut_now(self.store)

    def opened_characters(self) -> set[str]:
        """The companions open in this run, after the idle sweep (review C3-2: every "is it open" answer sweeps)."""
        self.sweep()
        with self.lock:
            return {
                item[len(COVER) :]
                for item in self.opened_folders
                if item.startswith(COVER) and item != HIDDEN_VIEW
            }

    def open_hidden(self, password: Any) -> None:
        """The Hidden tab: the lock password opens it and every locked companion with it, for this run (they close
        again with the idle option and Lock now). The password is always checked, with its waits, whether any
        companion is locked or none: the answer is the same either way."""
        self.loaded()
        self.check(password)
        with self.store.db() as db:
            locked = character_locked_ids(db)
        with self.lock:
            now = self.clock()
            for key in [HIDDEN_VIEW, *(COVER + bot for bot in sorted(locked))]:
                self.opened_folders.add(key)
                self.folder_seen[key] = now

    def hidden_open(self) -> bool:
        """Whether the Hidden tab is open in this run, after the idle sweep."""
        self.sweep()
        with self.lock:
            return HIDDEN_VIEW in self.opened_folders

    def close_chat(self, thread: str) -> None:
        with self.lock:
            self.opened.discard(thread)
            self.seen.pop(thread, None)
            for mine in self.devices.values():  # 1.1.67 (PHONELOCK): locked again on the PC, it closes on every phone.
                mine.forget({thread}, set())
            self.overtake(covered={thread})
        shut_now(self.store)

    def opened_copy(self, source: str, copy: str) -> None:
        """1.1.67 (CH67-01): a branch or a duplicate of a locked chat open in this run (chat_web.copy_conversation
        locks it the same way) is open too, as the same password opened its source; it closes with Lock now, the idle
        option, the switch option and quit, as its source does. A closed source opens nothing."""
        with self.lock:
            if source not in self.opened:
                return
            self.opened.add(copy)
            self.seen[copy] = (self.clock(), self.seen.get(source, (0.0, frozenset()))[1])

    def close_folder(self, identifier: str) -> None:
        """Lock now for a folder: it closes with the folders inside it, and the chats in them."""
        with self.store.db() as db:
            inside = folders.within(folders.every(db), identifier)
            rows = db.execute(
                "SELECT key, value FROM shell_meta WHERE key LIKE 'folder:%' LIMIT 4096"
            ).fetchall()
        threads = {row[0][len(folders.MEMBER) :] for row in rows if row[1] in inside}
        with self.lock:
            self.opened_folders -= inside
            self.opened -= threads
            for folder in inside:
                self.folder_seen.pop(folder, None)
            for thread in threads:
                self.seen.pop(thread, None)
            for mine in self.devices.values():  # 1.1.67 (PHONELOCK): on every phone too.
                mine.forget(threads, inside)
            self.overtake(covered=inside | threads)
        shut_now(self.store)

    def close_all(self) -> None:
        with self.lock:
            self.opened.clear()
            self.opened_folders.clear()
            self.seen.clear()
            self.folder_seen.clear()
            self.devices.clear()  # 1.1.67 (PHONELOCK): Lock now closes every phone's openings too.
            self.overtake(every=True)
        for close in list(CLOSERS.get(self.store, ())):  # C3: open locked Imagine folders close too.
            close()
        shut_now(self.store)

    # ---- a paired phone's own openings (1.1.67, PHONELOCK; see the module's notes) ----
    def device_state(self, device: str, thread: str, *, touch: bool = False) -> str:
        """A chat as this paired phone may see it (FREE, OPENED, SHUT or COMPANION_SHUT), after the idle sweep: its own
        lock, its locked folders and (1.1.68, PHONECOMP) a locked companion over it count as open only where this
        phone's password opened them, never the PC's. ``touch``: a request for it, which starts this phone's idle clock
        for it (and its companion) again when it is open."""
        self.sweep()
        own, above = covering(self.store, thread)
        if not own and not above:
            return FREE
        shelves = frozenset(item for item in above if not item.startswith(COVER))
        with self.lock:
            mine = self.devices.get(device)
            held = mine.folders if mine is not None else set()
            if (above - shelves) - held:
                return COMPANION_SHUT
            if mine is None or (own and thread not in mine.opened) or not shelves <= held:
                return SHUT
            if touch:
                mine.seen[thread] = (self.clock(), frozenset(above))
        return OPENED

    def open_for_device(self, device: str, thread: str, password: Any) -> bool:
        """This phone's password opens the chat's own lock and the locked folders above it, for this phone only, with
        the PC's tries and waits (check), and (1.1.68, PHONECOMP) a locked companion over it, as the PC's open_chat
        does. Opening counts as a request. False: a closing that covers this phone or this chat (Lock now, this phone's
        revoke or sign-out, the PC's Lock on this chat, a folder it is in or its companion) came while the password was
        checked, so nothing was opened; a closing of anything else at the same moment doesn't refuse a right password
        (1.1.67, PL67-03)."""
        own, above = covering(self.store, thread)
        if not own and not above:
            return True
        self.loaded()
        with self.store.db() as db:  # The chat and every folder it is in, open or not: what a closing may cover.
            chain = folders.chain(folders.every(db), member_of(db, thread))
        checking = Checking(device, frozenset({thread, *chain, *above}))
        with self.lock:
            self.checking.append(checking)
        try:
            self.check(password)
        except BaseException:
            with self.lock:
                self.checking.remove(checking)
            raise
        with self.lock:  # Under the one lock with the opening below: a closing lands wholly before it or after it.
            self.checking.remove(checking)
            if checking.overtaken:
                return False
            now = self.clock()
            mine = self.devices.setdefault(device, Opened())
            if own:
                mine.opened.add(thread)
            mine.folders |= above
            for folder in above:
                mine.folder_seen[folder] = now
            mine.seen[thread] = (now, frozenset(above))
        return True

    def open_character_for_device(self, device: str, bot: str, password: Any) -> bool:
        """1.1.68 (PHONECOMP): this phone's password opens a locked companion, and every chat with it, for this phone
        only, with the PC's tries and waits (check), as open_character does on the PC. False: a closing that covers it
        (Lock now, this phone's revoke or sign-out, the PC's Lock on it) came while the password was checked."""
        if not character_locked(self.store, bot):
            return True
        self.loaded()
        return self._device_opens(device, frozenset({COVER + bot}), password, lambda: {COVER + bot})

    def open_hidden_for_device(self, device: str, password: Any) -> bool:
        """1.1.68 (PHONECOMP): the Companions window's Hidden tab for this phone only: the password opens it and every
        locked companion with it, as open_hidden does on the PC. The password is always checked, with its waits,
        whether any companion is locked or none: the answer is the same either way. False as open_character_for_device."""
        self.loaded()

        def keys() -> set[str]:
            with self.store.db() as db:
                return {HIDDEN_VIEW, *(COVER + bot for bot in character_locked_ids(db))}

        return self._device_opens(device, frozenset({HIDDEN_VIEW}), password, keys)

    def _device_opens(self, device: str, covered: frozenset[str], password: Any, keys: Callable[[], set[str]]) -> bool:
        """A phone's password check (1.1.67, PL67-03's rule) that, when right and not overtaken, opens ``keys()`` in this
        phone's folders, each with its idle clock started."""
        checking = Checking(device, covered)
        with self.lock:
            self.checking.append(checking)
        try:
            self.check(password)
            opening = keys()
        except BaseException:
            with self.lock:
                self.checking.remove(checking)
            raise
        with self.lock:
            self.checking.remove(checking)
            if checking.overtaken:
                return False
            now = self.clock()
            mine = self.devices.setdefault(device, Opened())
            mine.folders |= opening
            for key in opening:
                mine.folder_seen[key] = now
        return True

    def device_companions(self, device: str) -> set[str]:
        """1.1.68 (PHONECOMP): the locked companions this phone opened, after the idle sweep."""
        self.sweep()
        with self.lock:
            mine = self.devices.get(device)
            held = set(mine.folders) if mine is not None else set()
        return {item[len(COVER) :] for item in held if item.startswith(COVER) and item != HIDDEN_VIEW}

    def device_hidden_open(self, device: str) -> bool:
        """1.1.68 (PHONECOMP): whether this phone's Hidden view is open, after the idle sweep."""
        self.sweep()
        with self.lock:
            mine = self.devices.get(device)
            return mine is not None and HIDDEN_VIEW in mine.folders

    def device_touch_character(self, device: str, path: str) -> None:
        """1.1.68 (PHONECOMP): a phone's request to a companion's own routes that it opened starts that companion's idle
        clock on this phone again (and its Hidden view's), as touch_character does for the PC. Memory only."""
        found = BOT_ROUTE.match(path)
        if found is None:
            return
        key = COVER + unquote(found.group(1))
        with self.lock:
            mine = self.devices.get(device)
            if mine is None or key not in mine.folders:
                return
        self.sweep()
        with self.lock:
            mine = self.devices.get(device)
            if mine is not None and key in mine.folders:
                mine.folder_seen[key] = self.clock()
                if HIDDEN_VIEW in mine.folders:
                    mine.folder_seen[HIDDEN_VIEW] = mine.folder_seen[key]

    def device_left(self, device: str, to: Any) -> None:
        """This phone shows chat ``to`` (its conversation view), or no chat (``to`` None: its list, 1.1.67 PL67-04, as
        the PC page's "to": null): with on_switch on, what it opened for any other chat closes, and each locked folder it
        opened closes unless ``to`` is inside it, as Locks.left does for the PC (a phone shows one chat at a time).
        Nothing changes for an id of another shape or with the option off."""
        saved = self.loaded()
        if saved is None or not saved["on_switch"] or not (to is None or _is_thread(to)):
            return
        with self.lock:
            if device not in self.devices:
                return
        target_above = covering(self.store, to)[1] if to is not None else set()
        with self.lock:
            mine = self.devices.get(device)
            if mine is None:
                return
            # 1.1.68 (PHONECOMP): its Hidden view stays, as the PC's left never closes the Hidden tab.
            mine.forget({item for item in mine.opened if item != to}, mine.folders - target_above - {HIDDEN_VIEW})
            for item in [key for key in mine.seen if key != to]:
                mine.seen.pop(item, None)

    def close_device(self, device: str | None) -> None:
        """A phone's revoke, sign-out or Unpair (None: every phone, as Revoke all and remote access off): all it opened
        closes at once."""
        with self.lock:
            if device is None:
                self.devices.clear()
                self.overtake(every=True)
            else:
                self.devices.pop(device, None)
                self.overtake(device=device)

    def overtake(self, *, every: bool = False, device: str | None = None, covered: Any = frozenset()) -> None:
        """Under self.lock (1.1.67, PL67-03): a closing marks each phone password check under way that it covers: every
        phone's (Lock now, every phone's revoke), this phone's, or one whose chat or folders it closed."""
        for checking in self.checking:
            if every or checking.device == device or checking.covered & covered:
                checking.overtaken = True

    def touch_character(self, path: str) -> None:
        """A request to an open locked companion's own routes (its edit and save on the Companions tab) starts
        its idle clock again, as a request to its chats does (review 3, R3-7). The sweep runs first, so a
        companion already past its time stays closed. Memory only."""
        found = BOT_ROUTE.match(path)
        if found is None:
            return
        key = COVER + unquote(found.group(1))
        with self.lock:
            if key not in self.opened_folders:
                return
        self.sweep()
        with self.lock:
            if key in self.opened_folders:
                self.folder_seen[key] = self.clock()
                if HIDDEN_VIEW in self.opened_folders:  # Using a companion keeps the Hidden tab open too.
                    self.folder_seen[HIDDEN_VIEW] = self.folder_seen[key]

    def touch(self, thread: str, above: frozenset[str]) -> None:
        """A request for an open locked chat starts its idle clock again."""
        with self.lock:
            if thread in self.opened or above & self.opened_folders:
                self.seen[thread] = (self.clock(), above)

    def left(self, thread: Any, to: Any) -> None:
        """The page selected another chat, or none (``to`` None). With on_switch on, the chat it left
        closes (its own lock), and each opened locked folder above that chat closes unless the new
        chat is inside it too. An unknown id changes nothing; a chat selected again changes nothing."""
        saved = self.loaded()
        if saved is None or not saved["on_switch"] or not _is_thread(thread) or to == thread:
            return
        target = to if _is_thread(to) else None
        _, left_above = covering(self.store, thread)
        target_above = covering(self.store, target)[1] if target else set()
        with self.lock:
            self.opened.discard(thread)
            self.seen.pop(thread, None)
            leaving = (left_above & self.opened_folders) - target_above
            self.opened_folders -= leaving
            for folder in leaving:
                self.folder_seen.pop(folder, None)
        shut_now(self.store)

    def refusal(self, path: str, background: bool = False) -> tuple[str, str] | None:
        """What the HTTP middleware refuses this path with, as (code, message), or None. A request
        for an open locked chat starts its idle clock, unless the page sent it while its window is
        hidden (``background``)."""
        # The path first (W659b): the page's files and /health never wait for the profile.
        if path.startswith("/api/") and path not in APP_OPEN and self.app_locked():
            return "app_password", "Foldmate is locked. Type its password to open it."
        if not background:
            self.touch_character(path)
        found = THREAD.match(path)
        if found is None:
            return None
        rest = path[found.end() :].strip("/")
        if rest in CHAT_OPEN:
            return None
        thread = found.group(1)
        is_locked, closed, above = self.gate(thread)
        if closed:
            return "chat_locked", "This chat is locked. Type the password for your chats to open it."
        if is_locked and not background:
            self.touch(thread, above)
        return None


def clean(value: Any) -> str:
    if not isinstance(value, str):
        raise StateError("Type a password")
    value = unicodedata.normalize("NFC", value)
    if not _encodable(value):  # 1.1.67 (PL67-07): a lone surrogate (valid JSON) can't be hashed; no password has one.
        raise StateError("Type a password")
    return value


def _encodable(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeError:
        return False
    return True


def _record(store: Store) -> dict[str, Any] | None:
    with store.db() as db:
        row = db.execute("SELECT value FROM shell_meta WHERE key=?", (KEY,)).fetchone()
    if row is None:
        return None
    try:
        value = json.loads(row[0])
    except (TypeError, ValueError):
        return None
    return value if isinstance(value, dict) and isinstance(value.get("hash"), str) else None


def _hash(secret: str, salt: bytes) -> str:
    return hashlib.scrypt(
        secret.encode("utf-8"), salt=salt, maxmem=64 * 1024 * 1024, **SCRYPT
    ).hex()


def has_password(store: Store) -> bool:
    return _record(store) is not None


def verify(store: Store, password: Any) -> bool:
    record = _record(store)
    if record is None or not isinstance(password, str):
        return False
    try:
        salt = bytes.fromhex(record["salt"])
        typed = clean(password)
    except (KeyError, TypeError, ValueError, StateError):  # 1.1.67 (PL67-07): one that can't be hashed is just wrong.
        return False
    return hmac.compare_digest(_hash(typed, salt), record["hash"])


def _recovery_ok(store: Store, code: Any) -> bool:
    record = _record(store)
    if record is None or not isinstance(code, str) or not isinstance(record.get("recovery"), str):
        return False
    try:
        salt = bytes.fromhex(record["recovery_salt"])
    except (KeyError, TypeError, ValueError):
        return False
    typed = re.sub(r"[\s-]", "", code).upper()
    if not _encodable(typed):  # 1.1.67 (PL67-07): a lone surrogate is a wrong code, not an error.
        return False
    return hmac.compare_digest(_hash(typed, salt), record["recovery"])


def wrong_length() -> Exception:
    return i18n.error(StateError, "locks.password_length", "Use {min} to {max} characters", min=MIN_CHARS, max=MAX_CHARS)


def set_password(store: Store, new: Any, current: Any = None) -> str:
    """A new lock password (the current one first, when there is one); returns the new recovery
    code, shown once. Locked chats and the startup lock stay as they were."""
    new = clean(new)
    if not MIN_CHARS <= len(new) <= MAX_CHARS:
        raise wrong_length()
    record = _record(store)
    if record is not None and not verify(store, current):
        raise StateError("Type the current password first")
    return _write(store, new, (record or {}).get("startup") is True)


def _write(store: Store, password: str, startup_on: bool) -> str:
    salt, recovery_salt = secrets.token_bytes(16), secrets.token_bytes(16)
    code = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(16))
    value = {
        "salt": salt.hex(),
        "hash": _hash(password, salt),
        "recovery_salt": recovery_salt.hex(),
        "recovery": _hash(code, recovery_salt),
        "startup": startup_on,
    }
    with store.db() as db:
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (KEY, encode(value)))
    return "-".join(code[i : i + 4] for i in range(0, 16, 4))


def recover(store: Store, code: Any, new: Any) -> str:
    """A forgotten password replaced with the recovery code; returns the next recovery code."""
    new = clean(new)
    if not MIN_CHARS <= len(new) <= MAX_CHARS:
        raise wrong_length()
    if not _recovery_ok(store, code):
        raise StateError("That recovery code isn't right")
    return _write(store, new, startup(store))


def remove_password(store: Store, current: Any) -> None:
    """No lock password: every chat and folder unlocks, and the startup lock and the lock
    options go off."""
    if not verify(store, current):
        raise StateError("That password isn't right")
    for guard in list(GUARDS.get(store, ())):  # C3: locked Imagine folders keep their files sealed until unlocked.
        guard()
    with store.db() as db:
        db.execute(
            "DELETE FROM shell_meta WHERE key IN (?,?) OR key LIKE 'locked-chat:%' "
            "OR key LIKE 'locked-folder:%' OR key LIKE 'locked-character:%'",
            (KEY, OPTIONS),
        )
    forget_characters(store)
    view = VIEWS.get(store)
    if view is not None:
        view.settings = dict(DEFAULT_OPTIONS)  # The options go with the lock.


def startup(store: Store) -> bool:
    try:
        record = _record(store)
    except Exception:  # A profile that can't be read yet has no lock to ask for.
        return False
    return bool(record and record.get("startup") is True)


def set_startup(store: Store, value: Any) -> bool:
    if type(value) is not bool:
        raise StateError("Choose on or off")
    record = _record(store)
    if record is None:
        raise StateError("Set a password for your chats first")
    with store.db() as db:
        db.execute(
            "INSERT OR REPLACE INTO shell_meta VALUES (?,?)",
            (KEY, encode(record | {"startup": value})),
        )
    return value


def _checked(value: Any) -> dict[str, Any] | None:
    """The options a value holds, or None unless it is exactly the two settings: a listed time and
    true or false."""
    if not isinstance(value, dict) or set(value) != set(DEFAULT_OPTIONS):
        return None
    minutes, switch = value["idle_minutes"], value["on_switch"]
    if type(minutes) is not int or minutes not in IDLE_MINUTES or type(switch) is not bool:
        return None
    return {"idle_minutes": minutes, "on_switch": switch}


def _read(store: Store) -> dict[str, Any] | None:
    """The saved options (the defaults when none are saved or the saved value is damaged), or None
    when the profile can't be read yet."""
    try:
        with store.db() as db:
            row = db.execute("SELECT value FROM shell_meta WHERE key=?", (OPTIONS,)).fetchone()
    except Exception:  # Not readable yet: no idle lock runs until it is.
        return None
    if row is None:
        return dict(DEFAULT_OPTIONS)
    try:
        value = json.loads(row[0])
    except (TypeError, ValueError):
        return dict(DEFAULT_OPTIONS)
    return _checked(value) or dict(DEFAULT_OPTIONS)


def options(store: Store) -> dict[str, Any]:
    """The two lock options, both off by default: idle_minutes (0 never; else 1, 5, 15, 30 or 60
    minutes off the screen, see Locks.sweep) and on_switch (lock the chat left when another is
    selected, see Locks.left). Anything unreadable reads as off."""
    return _read(store) or dict(DEFAULT_OPTIONS)


def set_options(store: Store, value: Any) -> dict[str, Any]:
    """Saves both options. Strict: exactly those two keys, a time from the list, and true or false."""
    checked = _checked(value)
    if checked is None:
        raise i18n.error(
            StateError, "locks.options_invalid", "Choose a time from the list, and on or off."
        )
    with store.db() as db:
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (OPTIONS, encode(checked)))
    view = VIEWS.get(store)
    if view is not None:
        view.settings = dict(checked)
    return checked


def _is_thread(value: Any) -> bool:
    return isinstance(value, str) and THREAD_ID.fullmatch(value) is not None


def hide_titles(store: Store, rows: list[dict[str, Any]], key: str = "id") -> list[dict[str, Any]]:
    """Lists the page shows (storage, Trash): a closed locked chat's title reads as empty, with
    "locked" set, so the page writes "Locked chat"."""
    view = VIEWS.get(store)
    asked = {row[key] for row in rows if isinstance(row, dict) and isinstance(row.get(key), str)}
    shut = view.closed_among(asked) if view is not None else set(covering_all(store, asked))
    return [
        row | {"title": "", "locked": True}
        if isinstance(row, dict) and row.get(key) in shut
        else row
        for row in rows
    ]


def locked(store: Store, thread: str) -> bool:
    """A chat with a lock of its own, or inside a locked folder (open or closed): the one check
    every route and reader uses (closed, locked_ids, hide_titles)."""
    own, above = covering(store, thread)
    return own or bool(above)


def covering(store: Store, thread: str) -> tuple[bool, set[str]]:
    """Whether a chat has a lock of its own, and the locked folders covering it: the folder it is in
    and every folder above that. A folder's lock covers every chat inside it, at any depth."""
    with store.db() as db:
        own = (
            db.execute("SELECT 1 FROM shell_meta WHERE key=?", (CHAT + thread,)).fetchone()
            is not None
        )
        shut = locked_folder_ids(db)
        companions = character_locked_ids(db)
        if not shut and not companions:
            return own, set()
        above: set[str] = set()
        if shut:
            current = member_of(db, thread)
            above = {item for item in folders.chain(folders.every(db), current) if item in shut}
        owner = bot_of(db, thread)
        if owner in companions:
            above.add(COVER + owner)
    return own, above


def covering_all(store: Store, threads: Iterable[str]) -> dict[str, tuple[bool, set[str]]]:
    """covering() for many chats, only the locked ones: the locks, the folder tree and the chats' places are each read
    once, however many chats there are."""
    asked = set(threads)
    if not asked:
        return {}

    def keys(db: Any, prefix: str, columns: str = "key") -> Any:  # A range, so the key's index is used.
        return db.execute(
            f"SELECT {columns} FROM shell_meta WHERE key >= ? AND key < ?", (prefix, prefix[:-1] + ";")  # noqa: S608 -- fixed column names
        )

    with store.db() as db:
        own = {row[0][len(CHAT) :] for row in keys(db, CHAT)} & asked
        shut, companions = locked_folder_ids(db), character_locked_ids(db)
        above: dict[str, set[str]] = {}
        if shut:
            tree = folders.every(db)
            places = {row[0][len(folders.MEMBER) :]: str(row[1]) for row in keys(db, folders.MEMBER, "key, value")}
            for row in keys(db, trash.PREFIX):  # In Trash: the place its record keeps (member_of).
                thread = row[0][len(trash.PREFIX) :]
                if thread in asked and thread not in places and (place := member_of(db, thread)) is not None:
                    places[thread] = place
            covers = {place: {f for f in folders.chain(tree, place) if f in shut} for place in set(places.values())}
            above = {t: set(covers[place]) for t, place in places.items() if t in asked and covers[place]}
        for row in db.execute("SELECT id, bot_id FROM threads").fetchall() if companions else ():
            if row[1] in companions and row[0] in asked:
                above.setdefault(row[0], set()).add(COVER + str(row[1]))
    return {thread: (thread in own, above.get(thread, set())) for thread in own | above.keys()}


def character_locked_ids(db: Any) -> set[str]:
    """The companions with a lock of their own (C3)."""
    rows = db.execute("SELECT key FROM shell_meta WHERE key LIKE 'locked-character:%' LIMIT 4096")
    return {row[0][len(CHARACTER) :] for row in rows.fetchall()}


def bot_of(db: Any, thread: str) -> str | None:
    """The bot a chat belongs to (a companion's chats are the ones with its bot)."""
    row = db.execute("SELECT bot_id FROM threads WHERE id=?", (thread,)).fetchone()
    return None if row is None else str(row[0])


def locked_folder_ids(db: Any) -> set[str]:
    """The folders with a lock of their own."""
    rows = db.execute("SELECT key FROM shell_meta WHERE key LIKE 'locked-folder:%' LIMIT 4096")
    return {row[0][len(FOLDER) :] for row in rows.fetchall()}


def member_of(db: Any, thread: str) -> str | None:
    """The folder a conversation is in: its live place, or the one its Trash record keeps."""
    row = db.execute(
        "SELECT value FROM shell_meta WHERE key=?", (folders.MEMBER + thread,)
    ).fetchone()
    if row is not None:
        return str(row[0])
    found = db.execute("SELECT value FROM shell_meta WHERE key=?", (trash.key(thread),)).fetchone()
    if found is None:
        return None
    try:
        place = json.loads(found[0])["meta"].get(folders.MEMBER)
    except (KeyError, TypeError, ValueError, AttributeError):
        return None
    return place if isinstance(place, str) else None


def locked_above(store: Store, identifier: str) -> set[str]:
    """The locked folders on a folder's chain: itself, and every folder it is inside."""
    with store.db() as db:
        shut = locked_folder_ids(db)
        if not shut:
            return set()
        return {item for item in folders.chain(folders.every(db), identifier) if item in shut}


def shut_folders(store: Store, db: Any) -> set[str]:
    """The locked folders the password hasn't opened in this run (with no host view, all of them)."""
    shut = locked_folder_ids(db)
    view = VIEWS.get(store)
    if view is not None:
        shut -= view.open_folder_ids()
    return shut


OPEN_FIRST = "This folder is locked. Open it with the password for your chats first."


def guard_inside(store: Store, db: Any, tree: list[dict[str, Any]], identifier: str) -> None:
    """A folder is made inside, renamed or deleted only while it and the folders above it are open."""
    if set(folders.chain(tree, identifier)) & shut_folders(store, db):
        raise StateError(OPEN_FIRST)


def guard_move(
    store: Store, db: Any, tree: list[dict[str, Any]], item: dict[str, Any], parent: Any
) -> None:
    """A folder moves only if no chat inside it loses a closed locked folder above it."""
    before = set(folders.chain(tree, item["parent"])) & shut_folders(store, db)
    if before - set(folders.chain(tree, parent)):
        raise StateError(OPEN_FIRST)


def guard_assign(store: Store, db: Any, threads: list[str], folder: Any) -> None:
    """Chats move only if none loses a closed locked folder it is inside. Into a locked folder, a
    chat is covered by it, so it is locked there."""
    shut = shut_folders(store, db)
    if not shut:
        return
    tree = folders.every(db)
    for thread in threads:
        before = set(folders.chain(tree, member_of(db, thread))) & shut
        if before - set(folders.chain(tree, folder)):
            raise StateError(OPEN_FIRST)


def lock_folder(store: Store, identifier: str) -> None:
    if not has_password(store):
        raise StateError("Set a password for your chats first")
    with store.db() as db:
        folders.space_of(db, identifier)  # A folder that exists.
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (FOLDER + identifier, "on"))


def unlock_folder(store: Store, identifier: str) -> None:
    """The folder's own lock comes off for good (the route asks for the password first)."""
    with store.db() as db:
        db.execute("DELETE FROM shell_meta WHERE key=?", (FOLDER + identifier,))


def folder_listing(store: Store) -> dict[str, list[dict[str, Any]]]:
    """Both folder trees for the sidebar. Each folder says "locked" (it has a lock of its own) and
    "open" (no locked folder on its chain is closed in this run)."""
    trees = folders.listing(store)
    with store.db() as db:
        shut = locked_folder_ids(db)
    view = VIEWS.get(store)
    opened = view.open_folder_ids() if view is not None else set()
    return {
        space: [
            item
            | {
                "locked": item["id"] in shut,
                "open": not (set(folders.chain(tree, item["id"])) & (shut - opened)),
            }
            for item in tree
        ]
        for space, tree in trees.items()
    }


def own_ids(store: Store) -> set[str]:
    """The chats with a lock of their own (a folder's lock covers its chats, but is not theirs)."""
    with store.db() as db:
        rows = db.execute("SELECT key FROM shell_meta WHERE key LIKE 'locked-chat:%'").fetchall()
    return {row[0][len(CHAT) :] for row in rows}


def locked_ids(store: Store) -> set[str]:
    """Every locked chat: its own lock, or a locked folder above it (open or closed). A Trash
    record counts with the folder it came from."""
    with store.db() as db:
        return locked_in(db)


def locked_in(db: Any) -> set[str]:
    """``locked_ids`` of a database itself: a restore asks it of the backup and of what it made of it. Every row is read: past
    4,096 chats in folders, a locked folder's were listed with their titles (1.1.77)."""
    found = {row[0][len(CHAT) :] for row in db.execute("SELECT key FROM shell_meta WHERE key LIKE 'locked-chat:%'")}
    companions = character_locked_ids(db)
    if companions:  # Every chat with a locked companion is locked with it.
        marks = ",".join("?" * len(companions))
        found |= {
            row[0]
            for row in db.execute(
                f"SELECT id FROM threads WHERE bot_id IN ({marks})", tuple(sorted(companions))  # noqa: S608 -- placeholders only; the ids are bound values
            ).fetchall()
        }
    shut = locked_folder_ids(db)
    if not shut:
        return found
    tree = folders.every(db)
    inside = set().union(*(folders.within(tree, item) for item in shut))
    rows = db.execute("SELECT key, value FROM shell_meta WHERE key LIKE 'folder:%'").fetchall()
    found |= {row[0][len(folders.MEMBER) :] for row in rows if row[1] in inside}
    for row in db.execute("SELECT key FROM shell_meta WHERE key LIKE 'trash:%'").fetchall():
        if member_of(db, row[0][len(trash.PREFIX) :]) in inside:
            found.add(row[0][len(trash.PREFIX) :])
    return found


def character_locked(store: Store, bot: str) -> bool:
    """A companion with a lock of its own (C3)."""
    with store.db() as db:
        return (
            db.execute("SELECT 1 FROM shell_meta WHERE key=?", (CHARACTER + bot,)).fetchone()
            is not None
        )


def lock_character(store: Store, bot: str) -> None:
    """A companion's own lock (C3): it needs the lock password set, and its chats are locked with it.
    The route checks that the bot is a companion."""
    if not has_password(store):
        raise StateError("Set a password for your chats first")
    with store.db() as db:
        if db.execute("SELECT 1 FROM bots WHERE id=?", (bot,)).fetchone() is None:
            raise StateError("Unknown companion")
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (CHARACTER + bot, "on"))
    forget_characters(store)


def unlock_character(store: Store, bot: str) -> None:
    """The companion's lock comes off for good (the route asks for the password first)."""
    with store.db() as db:
        db.execute("DELETE FROM shell_meta WHERE key=?", (CHARACTER + bot,))
    forget_characters(store)


class CompanionLocked(StateError):
    """A closed locked companion asked for use (a chat, a selection, an automation): HTTP 423 (web.py)."""

    code = "companion_locked"


# The middleware's copy of the locked companions' ids (review C3-7), so a request does not read the profile;
# lock_character, unlock_character and remove_password drop it. The data-layer checks below read the profile.
_LOCKED_CHARACTERS: weakref.WeakKeyDictionary[Store, frozenset[str]] = weakref.WeakKeyDictionary()


def forget_characters(store: Store) -> None:
    _LOCKED_CHARACTERS.pop(store, None)


def cached_character_ids(store: Store) -> frozenset[str]:
    found = _LOCKED_CHARACTERS.get(store)
    if found is None:
        with store.db() as db:
            found = frozenset(character_locked_ids(db))
        _LOCKED_CHARACTERS[store] = found
    return found


_HIDE: weakref.WeakKeyDictionary[Store, bool] = weakref.WeakKeyDictionary()  # The switch, read once (set_hide keeps it current).


def hide_on(store: Store) -> bool:
    """Whether Hide locked companions is on (off by default; an unreadable profile reads as off, and is asked again)."""
    found = _HIDE.get(store)
    if found is None:
        try:
            with store.db() as db:
                row = db.execute("SELECT value FROM shell_meta WHERE key='ui-preferences'").fetchone()
            saved = json.loads(row[0]) if row else {}
        except Exception:  # Not readable yet (startup lock): nothing is listed then anyway.
            return False
        found = isinstance(saved, dict) and saved.get(HIDE_PREF) is True
        _HIDE[store] = found
    return found


def set_hide(store: Store, on: bool) -> None:
    """Saves the switch into ui-preferences (the route asks for the lock password before turning it off)."""
    if type(on) is not bool:
        raise StateError("Choose on or off")
    with store.db() as db:
        row = db.execute("SELECT value FROM shell_meta WHERE key='ui-preferences'").fetchone()
        saved = json.loads(row[0]) if row else {}
        saved = saved if isinstance(saved, dict) else {}
        saved[HIDE_PREF] = on
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES ('ui-preferences',?)", (encode(saved, 8192),))
    _HIDE[store] = on


def hiding(store: Store) -> bool:
    """Whether closed locked companions are left out now: the switch is on and the Hidden tab is not open (1.1.68,
    PHONECOMP: for whoever is looking, viewer: the PC's tab, or that phone's own Hidden view)."""
    if not hide_on(store):
        return False
    view = VIEWS.get(store)
    if view is None:
        return True
    phone = viewer()
    return not (view.hidden_open() if phone is None else view.device_hidden_open(phone))


def hidden_companions(store: Store) -> set[str]:
    """The closed locked companions every listing leaves out now (none unless hiding)."""
    return closed_companions(store) if hiding(store) else set()


def threads_of(store: Store, bots: set[str] | frozenset[str]) -> set[str]:
    """The chats of these bots."""
    if not bots:
        return set()
    marks = ",".join("?" * len(bots))
    with store.db() as db:
        rows = db.execute(
            f"SELECT id FROM threads WHERE bot_id IN ({marks})", tuple(sorted(bots))  # noqa: S608 -- placeholders only
        ).fetchall()
    return {str(row[0]) for row in rows}


def hidden_threads(store: Store) -> set[str]:
    """The chats of the companions hidden now (hidden_companions)."""
    return threads_of(store, hidden_companions(store))


def opened_companions(store: Store) -> set[str]:
    """1.1.68 (PHONECOMP): the locked companions open now for whoever is looking (viewer): the PC's
    (Locks.opened_characters) or that phone's own (Locks.device_companions); none with no host view."""
    view = VIEWS.get(store)
    if view is None:
        return set()
    phone = viewer()
    return view.opened_characters() if phone is None else view.device_companions(phone)


def companion_closed(store: Store, bot: Any) -> bool:
    """A companion with its own lock that is not open in this run (no host view: any locked one; 1.1.68: for whoever
    is looking, opened_companions). The one data-layer answer for "may this bot be used" (C3 review:
    Store.create_thread, the selection, automations, the developer API, the chat bar)."""
    if not isinstance(bot, str) or not character_locked(store, bot):
        return False
    return bot not in opened_companions(store)


def closed_companions(store: Store) -> set[str]:
    """Every closed locked companion, read from the profile (1.1.68: for whoever is looking, opened_companions)."""
    with store.db() as db:
        locked = character_locked_ids(db)
    if not locked:
        return set()
    return locked - opened_companions(store)


# What a closed companion's room reply keeps when it is read from outside its own chats (review 3: the room's
# exports, search, a chat referencing the room): no words and no name, the rule room_view.RoomView applies.
SHUT_NAME = "Locked companion"
SHUT_REPLY_KEYS = frozenset(
    {
        "text",
        "reasoning",
        "thinking",
        "thought_seconds",
        "sources",
        "images",
        "attachments",
        "documents",
        "references",
        "author_name",
    }
)
SHUT_REPLY_PREFIXES = ("reasoning_",)  # Review 4, R4-1: any reasoning_* field goes too.


def shut_key(key: Any) -> bool:
    """Whether a reply's field is withheld while its companion is closed: the one list for the data layer
    (withheld_reply) and the apps' scrubber (companion_guard)."""
    return isinstance(key, str) and (key in SHUT_REPLY_KEYS or key.startswith(SHUT_REPLY_PREFIXES))


def shut_author(kind: Any, author: Any, shut: set[str] | frozenset[str]) -> bool:
    """Whether an event is a reply written by a closed locked companion (``shut``: closed_companions)."""
    return kind == "assistant" and isinstance(author, str) and author in shut


def shut_events(store: Store, thread: str, shut: set[str] | frozenset[str]) -> set[int]:
    """The ids of one chat's room replies written by a closed locked companion (``shut``: closed_companions),
    for the readers of its saved index (review 4, R4-2)."""
    if not shut:
        return set()
    marks = ",".join("?" * len(shut))
    query = f"SELECT id FROM events WHERE thread_id=? AND kind='assistant' AND json_extract(body,'$.author_bot') IN ({marks})"  # noqa: S608 -- placeholders only
    with store.db() as db:
        rows = db.execute(query, (thread, *sorted(shut))).fetchall()
    return {int(row[0]) for row in rows}


STEP_KINDS = frozenset({"specialist", "decision", "notice"})  # A room member's steps, cards' records and notes.


def withheld_event(kind: Any, body: Any, shut: set[str] | frozenset[str]) -> Any:
    """Any saved event as a view outside the companion's own chats shows it (review 4, steps): a closed
    companion's reply as withheld_reply; its step, the record of a card it raised and its notes keep only their
    place (id, kind and order stay with the event) and its author, shown as SHUT_NAME: no tool, arguments,
    result, note, text or pictures. Any other event comes back as it was."""
    if not shut or not isinstance(body, dict):
        return body
    author = body.get("author_bot")
    if not isinstance(author, str) or author not in shut:
        return body
    if kind == "assistant":
        return withheld_reply(kind, body, shut)
    if kind in STEP_KINDS:
        return {"text": "", "author_bot": author, "author_name": SHUT_NAME, "withheld": True}
    return body


def _speaker_of(fingerprint: Any) -> str:
    """The room member that made a call: its fingerprint's prefix (room_view.RoomView.own_call)."""
    text = str(fingerprint or "")
    return text.partition(":")[0] if ":" in text else ""


def shut_calls(store: Store, thread: str, shut: set[str] | frozenset[str]) -> set[str]:
    """The ids of one chat's calls (cards included) made by a closed locked companion in a room."""
    if not shut:
        return set()
    with store.db() as db:
        rows = db.execute("SELECT id, fingerprint FROM calls WHERE thread_id=?", (thread,)).fetchall()
    return {str(row[0]) for row in rows if _speaker_of(row[1]) in shut}


def shut_artifacts(store: Store, thread: str, shut: set[str] | frozenset[str]) -> set[str]:
    """The ids of one chat's saved pictures made by a closed locked companion's calls in a room."""
    if not shut:
        return set()
    with store.db() as db:
        rows = db.execute(
            "SELECT a.id, c.fingerprint FROM artifacts a JOIN calls c ON c.id=a.call_id WHERE a.thread_id=?",
            (thread,),
        ).fetchall()
    return {str(row[0]) for row in rows if _speaker_of(row[1]) in shut}


def step_owner(store: Store, thread: str, identifier: str) -> str | None:
    """The room member behind a card or a picture a route names: its call's, its picture's call's, or its
    browser approval's side record. None when no member is recorded (the owner's, or nothing)."""
    with store.db() as db:
        row = db.execute("SELECT fingerprint FROM calls WHERE thread_id=? AND id=?", (thread, identifier)).fetchone()
        if row is None:
            row = db.execute(
                "SELECT c.fingerprint FROM artifacts a JOIN calls c ON c.id=a.call_id WHERE a.thread_id=? AND a.id=?",
                (thread, identifier),
            ).fetchone()
        event = (
            db.execute(
                "SELECT json_extract(body,'$.author_bot') FROM events WHERE thread_id=? AND id=?",
                (thread, int(identifier)),
            ).fetchone()
            if row is None and identifier.isascii() and identifier.isdigit() and len(identifier) <= 18
            else None
        )
    if row is not None:
        return _speaker_of(row[0]) or None
    if event is not None:
        return str(event[0]) if isinstance(event[0], str) else None
    try:
        return store.handle_speaker(thread, "browser_approval", identifier)
    except StateError:
        return None


def withheld_reply(kind: Any, body: Any, shut: set[str] | frozenset[str]) -> Any:
    """The saved body as a reader outside the companion's own chats may see it: a closed companion's reply loses
    its words and its author's name (it reads as SHUT_NAME). Any other event comes back as it was."""
    if not shut or not isinstance(body, dict) or not shut_author(kind, body.get("author_bot"), shut):
        return body
    return {key: value for key, value in body.items() if not shut_key(key)} | {
        "text": "",
        "author_name": SHUT_NAME,
    }


def companion_chat_closed(store: Store, thread: Any) -> bool:
    """A chat with a closed locked companion (its owner). Ordinary chat and folder locks are not looked at here:
    the paths that refuse these (send_message, the developer API, the chat bar) keep their shipped behaviour
    for those."""
    if not isinstance(thread, str):
        return False
    with store.db() as db:
        owner = bot_of(db, thread)
    return owner is not None and companion_closed(store, owner)


def refuse_closed_companion(store: Store, bot: Any) -> None:
    if companion_closed(store, bot):
        raise i18n.error(
            CompanionLocked,
            "locks.companion_locked",
            "This companion is locked. Type the password for your chats to open it.",
        )


def lock_chat(store: Store, thread: str) -> None:
    if not has_password(store):
        raise StateError("Set a password for your chats first")
    store.thread(thread)  # A chat that exists.
    with store.db() as db:
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (CHAT + thread, "on"))


def unlock_chat(store: Store, thread: str) -> None:
    """The lock comes off for good (the route asks for the password first)."""
    with store.db() as db:
        db.execute("DELETE FROM shell_meta WHERE key=?", (CHAT + thread,))
