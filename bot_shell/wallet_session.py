"""The host's Wallet redaction (round 06, Wallet W3; design section 2.3).

One Redactor for the whole host, not one per conversation: a value filled in one chat can show on
the same screen in another chat's look, so every conversation is masked by the same values. It
holds the unlocked Wallet's login and card values (register), the masks of filled fields and of
armed windows (mark_field; mark_window, or the armed windows the purchase guard reports through
follow_armed), and no value once the Wallet is locked: the next call after an idle or manual lock
drops them. The field and window masks outlast the lock (review L1): a card filled before it may
still be in its form, so they are kept, without any value, for KEEP_SECONDS after the lock and given
back to the hold at the next unlock. The purchase guard's armed windows don't depend on the lock.

With nothing held, every function here returns its input unchanged at once, so a person who never
uses the Wallet sees no difference. The unlock path calls register(), and calls it again after every
change to the Wallet's items, because a held Redactor is a snapshot (W4 and W7 own those calls).

Pure: no Windows calls, no network, no logging.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Hashable, Iterable, Sequence
from typing import Any

from bot_shell.store import StateError
from bot_shell.wallet_redact import FIELD_MASK, Redactor, mask_cards

# Identifiers and enum-like words are never masked: a value matched inside an id would break the id
# (an approval's call id, an image's id, a frame's id), and these words never hold a secret.
KEEP_KEYS = frozenset(
    {
        "call",
        "call_id",
        "frame_id",
        "handle",
        "id",
        "image_sha256",
        "job_id",
        "kind",
        "outcome",
        "screenshots",
        "state",
        "thread",
        "thread_id",
        "tool",
        "version",
    }
)
# A worker request carries at most this many masks. Past it, every picture is blacked out.
MAX_FIELDS, MAX_WINDOWS = 64, 32

_LOCK = threading.Lock()
_HELD: Redactor | None = None
_WALLET: Any = None
# The Wallet unlocked by the host (follow), whatever its hold: decision 3 reads it.
_OPEN: Any = None
# The armed windows of a Wallet's purchase guard, and the Wallet they belong to (follow_armed):
# the windows within their arm's time, and the held ones past it with the site each was armed on.
_ARMED: (
    tuple[Any, Callable[[], Iterable[int]], Callable[[], Iterable[tuple[int, int, str]]] | None]
    | None
) = None
# The held windows read as another site (shop_report), each with the time of the first such read
# since it was last found on the shop: window handles only.
_AWAY_SINCE: dict[int, float] = {}
# The masks kept through a lock (review L1): field keys and window handles only, never a value.
KEEP_SECONDS = 30 * 60  # As long as a card fill's arm (wallet_purchase.ARM_SECONDS).
# Held arms (past their time) the helper reads: the newest only, so windows closed long ago can't
# push the picture masks past MAX_WINDOWS and black out every picture (1.1.1 review).
MAX_HELD = 16
# A held window stays masked, whatever its pages say, until it has read as another site for this
# long: Chromium may keep the shop's pixels on screen briefly after the next page commits (paint
# holding), while the bar and the page already name another site. Its pages are still read, so
# the moment it leaves is known however long it sat on the shop. Never read yet: still masked.
SHOP_HOLD_SECONDS = 3.0
clock: Callable[[], float] = time.monotonic  # Tests replace it.


class _Kept:
    """The field and window masks of a Wallet that locked, until ``until`` (the clock's time)."""

    def __init__(self, until: float) -> None:
        self.fields: set[Hashable] = set()
        self.windows: set[int] = set()
        self.until = until


_KEPT: _Kept | None = None


def register(wallet: Any) -> int:
    """Holds the unlocked Wallet's login and card values for masking. Returns how many. A locked
    Wallet holds nothing, and any earlier hold is dropped. A change to the same unlocked Wallet
    keeps the field and window masks already set: they last until the lock."""
    global _HELD, _WALLET
    redactor = Redactor()
    try:
        count = wallet.register_values(redactor)
    except StateError:  # WalletLocked, or a Wallet that can't be read: nothing is held.
        _drop_holds()
        return 0
    global _KEPT
    with _LOCK:
        if _HELD is not None and _WALLET is wallet:
            for key in _HELD.masked_fields():
                redactor.add_field(key)
            for handle in _HELD.masked_windows():
                redactor.add_window(handle)
        kept = _kept_locked()
        if kept is not None:  # Masks kept through a lock go back to the hold (review L1).
            for key in kept.fields:
                redactor.add_field(key)
            for handle in kept.windows:
                redactor.add_window(handle)
        _HELD, _WALLET, _KEPT = redactor, wallet, None
    return count


def _kept_locked() -> _Kept | None:
    """The kept masks while they last; called with _LOCK held."""
    global _KEPT
    if _KEPT is not None and clock() > _KEPT.until:
        _KEPT = None
    return _KEPT


def _kept() -> tuple[frozenset[Hashable], frozenset[int]]:
    with _LOCK:
        kept = _kept_locked()
        if kept is None:
            return frozenset(), frozenset()
        return frozenset(kept.fields), frozenset(kept.windows)


def _drop_holds() -> None:
    """Drops the held values. Their field and window masks are kept, valueless, for KEEP_SECONDS
    (review L1): a lock mid-task leaves a filled card in its form, still masked."""
    global _HELD, _WALLET, _KEPT
    with _LOCK:
        if _HELD is not None:
            kept = _kept_locked() or _Kept(0.0)
            kept.fields.update(_HELD.masked_fields())
            kept.windows.update(_HELD.masked_windows())
            kept.until = clock() + KEEP_SECONDS
            _KEPT = kept
        _HELD, _WALLET = None, None


def locked() -> None:
    """The Wallet locked (by hand, by the idle lock, or at Quit): its values are dropped and the
    open Wallet is forgotten; its masks are kept (_drop_holds)."""
    global _OPEN
    _drop_holds()
    _OPEN = None


def release() -> None:
    """Drops everything: every held value, every mask (the kept ones too), the purchase guard's
    source and the open Wallet. A fresh start (a test's, or a host that goes away); a lock keeps
    the masks (locked)."""
    global _OPEN, _HELD, _WALLET, _KEPT, _ARMED
    with _LOCK:
        _HELD, _WALLET, _KEPT = None, None, None
        _AWAY_SINCE.clear()
    _ARMED = None
    _OPEN = None


def follow(wallet: Any, event: str) -> None:
    """The Wallet's listener (round 06, W4): an unlock or a saved change holds the Wallet's values
    again, so a new password or card is masked at once; a lock drops them and the open Wallet, and
    keeps the masks (locked)."""
    global _OPEN
    if event == "lock":
        locked()
    elif event in ("unlock", "change"):
        _OPEN = wallet
        register(wallet)


PC_PAUSED = (
    "The Wallet is unlocked, so PC commands and coding on this PC are paused. Nothing was run. "
    "Lock the Wallet to go on."
)


def pc_work_paused() -> bool:
    """Decision 3 (USER DECISIONS, 2026-10-22): while the Wallet is unlocked, PC commands, their
    jobs and unsandboxed OpenCode are paused. It follows the Wallet's own unlock state, not the
    hold: a hold that failed to register must not leave the PC open."""
    wallet = _OPEN
    return wallet is not None and bool(wallet.unlocked)


def current() -> Redactor | None:
    """The held Redactor, or None. A Wallet that has locked since the hold drops its values here,
    and keeps its masks (locked)."""
    with _LOCK:
        held, wallet = _HELD, _WALLET
    if held is None:
        return None
    if wallet is not None and not wallet.unlocked:
        locked()
        return None
    return held


class _CardsOnly:
    """A locked Wallet's text mask while a card it filled may still be on screen: any Luhn-valid
    card number, held or not (1.1.1 review: a kept field mask is keyed on the field's rectangle, so
    after a scroll the field's text would show the number)."""

    @staticmethod
    def mask(text: str) -> str:
        return mask_cards(text)


_CARDS_ONLY = _CardsOnly()


def _card_on_screen() -> bool:
    """Whether a card the Wallet filled may still be on screen: masks kept through a lock, or a
    card arm within its time or past it."""
    kept_fields, kept_windows = _kept()
    return bool(kept_fields or kept_windows or armed_windows() or held_windows())


def mask(text: Any) -> Any:
    """The text with every held value replaced by its mask. Locked, while a card it filled may still
    be on screen, every card number is masked. Anything but text is returned as it is."""
    if not isinstance(text, str):
        return text
    held = current()
    if held is None:
        return mask_cards(text) if _card_on_screen() else text
    return held.mask(text)


def mask_tree(value: Any, keep: frozenset[str] = KEEP_KEYS) -> Any:
    """A copy of a JSON-like value with every text in it masked, except under the keys in ``keep``.
    The value itself is not changed."""
    held = current()
    if held is None:
        return _masked(value, _CARDS_ONLY, keep) if _card_on_screen() else value
    return _masked(value, held, keep)


def _masked(value: Any, held: Redactor | _CardsOnly, keep: frozenset[str]) -> Any:
    if isinstance(value, str):
        return held.mask(value)
    if isinstance(value, dict):
        return {
            key: item if key in keep else _masked(item, held, keep) for key, item in value.items()
        }
    if isinstance(value, list | tuple):
        return [_masked(item, held, keep) for item in value]
    return value


def _number(value: Any) -> int:
    return value if type(value) is int else -1


def field_key(
    hwnd: Any, pid: Any, role: Any, name: Any, rect: Sequence[Any] | None
) -> tuple[Any, ...]:
    """The identity of one field on screen: its window, its process, role, name and rectangle. An
    unknown handle, process or rectangle is -1 (or none), the same on both sides of a comparison."""
    return (
        _number(hwnd),
        _number(pid),
        str(role or ""),
        str(name or ""),
        tuple(_number(value) for value in (rect or [])),
    )


def mark_field(key: Hashable) -> bool:
    """A field a fill has just set: its value is never shown again. A fill that ends after a lock
    (the Wallet locked while it typed) adds to the kept masks. False when nothing is held or kept."""
    if not (isinstance(key, tuple) and len(key) == 5):
        raise ValueError("A field mask comes from field_key().")
    held = current()
    if held is None:
        with _LOCK:
            kept = _kept_locked()
            if kept is None:
                return False
            kept.fields.add(key)
            return True
    held.add_field(key)
    return True


def mark_window(handle: int) -> bool:
    """A window with an armed card: blacked out in every picture. False when nothing is held."""
    held = current()
    if held is None:
        return False
    held.add_window(handle)
    return True


def follow_armed(
    wallet: Any,
    source: Callable[[], Iterable[int]],
    held: Callable[[], Iterable[tuple[int, int, str]]] | None = None,
) -> None:
    """Where the armed windows of this Wallet's purchase guard come from (WalletTools, round 06 W5).
    They are read at each picture request, not stored. A window is blacked out while its arm is
    within its time (``source``, design 2.3), and past it while the guard still holds the arm and
    the window shows the site it was armed on (``held``: window, process and site; the helper reads
    the address bar and the pages at the picture, desktop_worker.held_masked). A disarm lifts it;
    a lock doesn't (the card may still be in the form)."""
    global _ARMED
    _ARMED = (wallet, source, held)


def _guard() -> Any:
    """The purchase guard's sources: the held Wallet's, or the guard's own Wallet's while nothing is
    held (locked). Another Wallet's guard is never read."""
    armed = _ARMED
    if armed is None or (_WALLET is not None and armed[0] is not _WALLET):
        return None
    return armed


def armed_windows() -> frozenset[int]:
    """The windows whose card arm is within its time, whether the Wallet is locked or not."""
    armed = _guard()
    if armed is None:
        return frozenset()
    return frozenset(handle for handle in armed[1]() if type(handle) is int)


def shop_report(masked: Iterable[Any], away: Iterable[Any]) -> None:
    """A helper request's reads of the held windows (desktop_worker.held_report): ``away``, the
    sticky ones it masked though they read as another site, start their time (the first such read
    counts); ``masked``, found on the shop (or unread: fail closed), are sticky again."""
    now = clock()
    with _LOCK:
        for handle in away:
            if type(handle) is int and handle > 0:
                _AWAY_SINCE.setdefault(handle, now)
        for handle in masked:
            if type(handle) is int:
                _AWAY_SINCE.pop(handle, None)


def _sticky(held: list[tuple[int, int, str]], past: list[tuple[int, int, str]]) -> list[int]:
    """The held windows (of ``past``) masked whatever they read: all but those read as another
    site for SHOP_HOLD_SECONDS (shop_report). Forgets the windows no longer held."""
    now = clock()
    handles = {hwnd for hwnd, _pid, _host in held}
    with _LOCK:
        for handle in [key for key in _AWAY_SINCE if key not in handles]:
            del _AWAY_SINCE[handle]
        return sorted(
            hwnd
            for hwnd, _pid, _host in past
            if hwnd not in _AWAY_SINCE or now - _AWAY_SINCE[hwnd] < SHOP_HOLD_SECONDS
        )


def held_windows() -> list[tuple[int, int, str]]:
    """The windows whose arm is past its time but still held: (window, process, armed site)."""
    armed = _guard()
    if armed is None or armed[2] is None:
        return []
    found = [
        (hwnd, pid, host)
        for hwnd, pid, host in armed[2]()
        if type(hwnd) is int and type(pid) is int and isinstance(host, str) and host
    ]
    return sorted(found[-MAX_HELD:])  # The guard lists its arms oldest first.


def field_masked(key: Hashable) -> bool:
    held = current()
    if held is None:
        return key in _kept()[0]
    return held.field_masked(key)


def window_masked(handle: int) -> bool:
    """Whether the host treats a window as blacked out: marked, kept through a lock, or armed within
    its time. (A held arm past its time is masked by the helper, which reads the site.)"""
    held = current()
    if held is None:
        return handle in _kept()[1] or handle in armed_windows()
    return held.window_masked(handle) or handle in armed_windows()


def field_text(key: Hashable, text: Any) -> Any:
    """What a field's value may show: the field's mask when a fill set it, else the text masked."""
    held = current()
    if held is None:
        if key in _kept()[0]:
            return FIELD_MASK
        return mask_cards(text) if isinstance(text, str) and _card_on_screen() else text
    if held.field_masked(key):
        return FIELD_MASK
    return held.mask(text) if isinstance(text, str) else text


def masks() -> dict[str, Any] | None:
    """The picture masks a worker request carries, or None when there are none (the request is then
    sent exactly as before). Past the caps, every picture is blacked out: fail closed. Locked, the
    kept masks and the guard's windows are sent all the same (review L1). ``held``, only when there
    are some: the windows past their arm's time, each masked by the helper unless its address bar
    and every page in it show another site (desktop_worker.held_masked); ``sticky``, those of them
    masked whatever they show, still read (_sticky)."""
    held = current()
    if held is None:
        kept_fields, kept_windows = _kept()
        fields: list[Hashable] = list(kept_fields)
        marked: set[int] = set(kept_windows)
    else:
        fields, marked = held.masked_fields(), set(held.masked_windows())
    held_now = held_windows()
    windows = sorted(marked | armed_windows())
    past = [item for item in held_now if item[0] not in windows]
    if not fields and not windows and not past:
        return None
    if len(fields) > MAX_FIELDS or len(windows) + len(past) > MAX_WINDOWS:
        return {"all": True}
    out: dict[str, Any] = {
        "windows": windows,
        "fields": [
            {"hwnd": key[0], "pid": key[1], "role": key[2], "name": key[3], "rect": list(key[4])}
            for key in fields
        ],
    }
    if past:
        out["held"] = [{"hwnd": hwnd, "pid": pid, "host": host} for hwnd, pid, host in past]
        sticky = _sticky(held_now, past)
        if sticky:
            out["sticky"] = sticky
    return out
