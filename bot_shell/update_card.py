"""The "Updating Foldmate" card (W554): what is on screen while Foldmate restarts to update.

The owner, 2026-11-01: "Restart to update takes forever to restart ... pulls up the full installer
thing for me everytime". The restart closes the app window within seconds, and until the new
version's window appears nothing was on screen. This card fills that gap: the flamingo, one line,
a thin shimmer, borderless, no title bar, no buttons, no wizard art; Foldmate's icon on the
taskbar so the taskbar isn't empty either. It appears once the old host has stopped answering
"ready" (so a person who chose to keep working never sees it), sits where the app window was,
and fades when the new version's window is on screen. If the update can't be installed it says
the old version is opening again, as that version opens with the reason.

It is shown by LocalBotSetup.exe --apply-update itself (a small update; desktop_delta.apply), and
by ``LocalBotSetup.exe --update-card <version> <installer pid>`` beside the full installer
(updates.Updater.restart; the installer runs /VERYSILENT). It is cosmetic: whatever fails here,
the update goes on exactly as without it (``run`` falls back to NullCard).

tkinter only (bundled for desktop_setup); Windows APIs through ctypes for the taskbar button,
rounded corners and finding windows. Never reads or shows any chat, path or private data.
"""

from __future__ import annotations

import contextlib
import ctypes
import http.client
import json
import os
import queue
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

ICON = Path(__file__).resolve().parent / "ui" / "foldmate.ico"
WIDTH, HEIGHT = 360, 64  # At 96 DPI; scaled to the screen's.
POLL = 0.25
# The flamingo (bot_shell/ui/foldmate.svg), on its 100-unit grid.
MARK = (
    (59.5, 17.6, 57.9, 13.7, 64.3, 4, 72.5, 4, 79.7, 14, 76.7, 22.7, 75.1, 16, 68.1, 12.2),
    (72.3, 4.2, 61.9, 18.6),
    (59.9, 17.8, 71.1, 45.9),
    (64.3, 18, 78.1, 39.5, 64.6, 57.6, 54, 51.6),
    (73.3, 47.3, 44.3, 28.7, 20.3, 49.1, 44.5, 46.3),
    (44.3, 45.9, 54.7, 36.1),
    (36, 53.3, 54.1, 36.8),
    (41.4, 60.8, 62, 41.2),
    (31.6, 48.9, 40.2, 60.4),
    (48.3, 54.2, 48.3, 93.1, 54, 96),
    (48.3, 62.2, 63.3, 70, 48.3, 80),
)
PINK, INK, PANEL, LINE, TRACK, SHINE = (
    "#ea3d79",
    "#e9eef0",
    "#1f2128",
    "#363944",
    "#2c2e36",
    "#aab9f6",
)


# ---- what the card watches ----------------------------------------------------------------------
def host_health(port: int, timeout: float = 0.6) -> dict[str, Any] | None:
    """Foldmate's own /health on loopback (no proxy, no other host), or None when it doesn't
    answer as Foldmate."""
    try:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        try:
            connection.request("GET", "/health", headers={"Host": f"127.0.0.1:{port}"})
            response = connection.getresponse()
            if response.status != 200:
                return None
            value = json.loads(response.read(4096))
        finally:
            connection.close()
    except (OSError, ValueError, http.client.HTTPException):
        return None
    if not isinstance(value, dict) or value.get("service") != "private-local-bot":
        return None
    return value


def host_ready(port: int) -> bool:
    health = host_health(port)
    return health is not None and health.get("status") == "ready"


def _user32() -> Any:
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = (callback, wintypes.LPARAM)
    user32.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    user32.IsWindowVisible.argtypes = (wintypes.HWND,)
    user32.GetWindowTextLengthW.argtypes = (wintypes.HWND,)
    user32.GetWindowRect.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.RECT))
    return user32, callback


def windows_of(folder: Path) -> list[tuple[int, int, int, int]]:
    """The screen rectangles of the visible, titled top-level windows of programs running from
    ``folder`` (a version's own folder): Foldmate's app window once it is up."""
    from ctypes import wintypes

    from bot_shell import quit_signal

    try:
        pids = quit_signal.programs_running(folder)
        if not pids:
            return []
        user32, callback = _user32()
        found: list[tuple[int, int, int, int]] = []

        def visit(hwnd: int, _: int) -> bool:
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if (
                pid.value in pids
                and user32.IsWindowVisible(hwnd)
                and user32.GetWindowTextLengthW(hwnd) > 0
            ):
                rect = wintypes.RECT()
                if user32.GetWindowRect(hwnd, ctypes.byref(rect)):
                    width, height = rect.right - rect.left, rect.bottom - rect.top
                    if width > 200 and height > 150:  # The app window, not a helper's.
                        found.append((rect.left, rect.top, rect.right, rect.bottom))
            return True

        user32.EnumWindows(callback(visit), 0)
        return found
    except Exception:
        return []


# ---- the card ----------------------------------------------------------------------------------
class NullCard:
    """No card (tests, a source checkout, or a card that couldn't be made): the same calls."""

    def show_when(self, ready: Callable[[], bool]) -> None:
        pass

    def near(self, rect: tuple[int, int, int, int] | None) -> None:
        pass

    def say(self, text: str) -> None:
        pass

    def wait_for(self, done: Callable[[], bool], timeout: float) -> bool:
        return False

    def close(self) -> None:
        pass


class Card(NullCard):
    """The real card. Its methods are called from the worker thread; the window lives on the
    main thread's Tk loop, which reads them from a queue."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.closed = threading.Event()

    # Called from the worker thread.
    def show_when(self, ready: Callable[[], bool]) -> None:
        def watch() -> None:
            while not self.closed.is_set():
                now = False
                with contextlib.suppress(Exception):
                    now = ready()
                if now:
                    self.events.put(("show", None))
                    return
                time.sleep(POLL)

        threading.Thread(target=watch, name="update-card-watch", daemon=True).start()

    def near(self, rect: tuple[int, int, int, int] | None) -> None:
        self.events.put(("near", rect))

    def say(self, text: str) -> None:
        self.events.put(("say", text))

    def wait_for(self, done: Callable[[], bool], timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if done():
                    return True
            except Exception:
                return False
            time.sleep(POLL)
        return False

    def close(self) -> None:
        self.events.put(("close", None))

    # The main thread's Tk loop.
    def loop(self, worker: threading.Thread) -> None:
        import tkinter as tk

        with contextlib.suppress(Exception):
            ctypes.windll.shcore.SetProcessDpiAwareness(2)  # Crisp at any scale.
        root = tk.Tk()
        root.withdraw()
        root.overrideredirect(True)
        # 1.1.28 (the owner: "always on top not dismissable is horrible"): an ordinary window that other apps can
        # cover, with a close mark; closing it only hides the card, the update goes on and the new window opens.
        root.attributes("-alpha", 0.0)
        root.configure(bg=PANEL)
        with contextlib.suppress(Exception):
            root.iconbitmap(default=str(ICON))
        root.title("Foldmate")
        # Closed only by its own work: an older installer's settle sends every window running from
        # Foldmate's releases a WM_CLOSE (the VM's full update from 1.1.8 closed it that way).
        root.protocol("WM_DELETE_WINDOW", lambda: None)
        scale = max(1.0, root.winfo_fpixels("1i") / 96)
        width, height = int(WIDTH * scale), int(HEIGHT * scale)
        canvas = tk.Canvas(root, width=width, height=height, bg=PANEL, highlightthickness=0, bd=0)
        canvas.pack()
        canvas.create_rectangle(0, 0, width - 1, height - 1, outline=LINE)
        size, left = 30 * scale, 16 * scale
        top = (height - size) / 2 - 2 * scale
        for line in MARK:
            points = [
                (left + x * size / 100) if index % 2 == 0 else (top + x * size / 100)
                for index, x in enumerate(line)
            ]
            canvas.create_line(
                *points,
                fill=PINK,
                width=max(1.5, 1.6 * scale),
                capstyle="round",
                joinstyle="round",
            )
        label = canvas.create_text(
            left + size + 14 * scale,
            height / 2 - 2 * scale,
            text=self.text,
            fill=INK,
            anchor="w",
            font=("Segoe UI Semibold", 10),
        )
        track_y, track_l, track_r = height - 9 * scale, left + size + 14 * scale, width - 18 * scale
        cross_x, cross_y, arm = width - 16 * scale, 15 * scale, 4 * scale
        cross = [
            canvas.create_line(cross_x - arm, cross_y - arm, cross_x + arm, cross_y + arm, fill=INK, width=max(1.2, 1.3 * scale), capstyle="round"),
            canvas.create_line(cross_x - arm, cross_y + arm, cross_x + arm, cross_y - arm, fill=INK, width=max(1.2, 1.3 * scale), capstyle="round"),
        ]
        hit = canvas.create_rectangle(cross_x - 10 * scale, cross_y - 10 * scale, cross_x + 10 * scale, cross_y + 10 * scale, outline="", fill="")
        canvas.create_line(track_l, track_y, track_r, track_y, fill=TRACK, width=3 * scale)
        shine = canvas.create_line(track_l, track_y, track_l, track_y, fill=SHINE, width=3 * scale)
        state: dict[str, Any] = {"shown": False, "rect": None, "phase": 0.0, "fade": None, "dismissed": False}

        def dismiss(_event: Any = None) -> None:
            state["dismissed"] = True
            with contextlib.suppress(Exception):
                root.withdraw()

        for item in (*cross, hit):
            canvas.tag_bind(item, "<Button-1>", dismiss)
            canvas.tag_bind(item, "<Enter>", lambda _e: canvas.configure(cursor="hand2"))
            canvas.tag_bind(item, "<Leave>", lambda _e: canvas.configure(cursor=""))
        root.bind("<Escape>", dismiss)

        def place() -> None:
            screen_w, screen_h = root.winfo_screenwidth(), root.winfo_screenheight()
            rect = state["rect"]
            if rect is not None:
                cx, cy = (rect[0] + rect[2]) // 2, (rect[1] + rect[3]) // 2
            else:
                cx, cy = screen_w // 2, screen_h // 2
            x = min(max(0, cx - width // 2), max(0, screen_w - width))
            y = min(max(0, cy - height // 2), max(0, screen_h - height))
            root.geometry(f"{width}x{height}+{x}+{y}")

        def taskbar_and_corners() -> None:
            # Windows' own: a taskbar button with Foldmate's icon, and rounded corners (11).
            with contextlib.suppress(Exception):
                user32 = ctypes.windll.user32
                hwnd = user32.GetParent(root.winfo_id()) or root.winfo_id()
                style = user32.GetWindowLongW(hwnd, -20)  # GWL_EXSTYLE
                user32.SetWindowLongW(hwnd, -20, (style & ~0x80) | 0x40000)  # APPWINDOW, not TOOL
                corner = ctypes.c_int(2)  # DWMWCP_ROUND
                ctypes.windll.dwmapi.DwmSetWindowAttribute(
                    hwnd, 33, ctypes.byref(corner), ctypes.sizeof(corner)
                )

        def show() -> None:
            if state["shown"] or state["dismissed"]:
                return
            state["shown"] = True
            place()
            root.deiconify()
            taskbar_and_corners()
            root.withdraw()
            root.deiconify()  # Again, so the taskbar picks the new style up.
            fade_to(0.97, 0.12)

        def fade_to(target: float, step: float, then: Callable[[], None] | None = None) -> None:
            current = float(root.attributes("-alpha"))
            if abs(current - target) <= step:
                root.attributes("-alpha", target)
                if then is not None:
                    then()
                return
            root.attributes("-alpha", current + step if target > current else current - step)
            root.after(16, lambda: fade_to(target, step, then))

        def animate() -> None:
            state["phase"] = (state["phase"] + 0.012) % 1.3
            span = (track_r - track_l) * 0.3
            start = track_l + (track_r - track_l + span) * state["phase"] - span
            left, right = max(track_l, start), min(track_r, start + span)
            if right > left:
                canvas.coords(shine, left, track_y, right, track_y)
                canvas.itemconfigure(shine, state="normal")
            else:  # Between passes: nothing past the track's ends (the VM showed it at the edge).
                canvas.itemconfigure(shine, state="hidden")
            root.after(16, animate)

        def pump() -> None:
            while True:
                try:
                    kind, value = self.events.get_nowait()
                except queue.Empty:
                    break
                if kind == "show":
                    show()
                elif kind == "near":
                    state["rect"] = value
                    if state["shown"] and not state["dismissed"]:
                        place()
                elif kind == "say":
                    canvas.itemconfigure(label, text=value)
                elif kind == "close":
                    self.closed.set()
                    if state["shown"]:
                        fade_to(0.0, 0.12, root.destroy)
                    else:
                        root.destroy()
                    return
            if not worker.is_alive() and self.events.empty():
                self.closed.set()
                root.destroy()
                return
            root.after(50, pump)

        animate()
        pump()
        root.mainloop()


def wanted() -> bool:
    """A card only from the installed app on Windows; never in tests or a source checkout."""
    return bool(getattr(sys, "frozen", False)) and os.name == "nt"


def run(work: Callable[[NullCard], int], text: str) -> int:
    """``work(card)`` with the card on screen (the main thread runs the window; ``work`` runs on a
    worker thread), or with NullCard when no card is wanted or one can't be made. Returns what
    ``work`` returned; the card never changes it."""
    if not wanted():
        return work(NullCard())
    card = Card(text)
    result: dict[str, int] = {}

    def body() -> None:
        try:
            result["code"] = work(card)
        finally:
            card.close()

    worker = threading.Thread(target=body, name="update-apply", daemon=False)
    worker.start()
    try:
        card.loop(worker)
    except Exception:
        card.closed.set()  # No window; the work goes on regardless.
    worker.join()
    return result.get("code", 11)


# ---- beside the full installer (LocalBotSetup.exe --update-card <version> <installer pid>) ------
INSTALLER_WAIT = 20 * 60.0  # A full update with an engine import can take minutes.
AFTER_INSTALLER = 60.0  # Once the installer ended, how long the card waits for a Foldmate.


def _process_running(pid: int) -> bool:
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(0x00100000 | 0x1000, False, pid)  # SYNCHRONIZE | QUERY_LIMITED
    if not handle:
        return False
    try:
        return bool(kernel32.WaitForSingleObject(handle, 0) == 0x102)  # WAIT_TIMEOUT: running
    finally:
        kernel32.CloseHandle(handle)


def installer_main(args: list[str]) -> int:
    """The card for a full update: shown once the old host stops answering "ready" (the
    installer's own step closes it), until a new host answers with its window up, or until
    the installer ended and a host is back (then it was the old version, opening again)."""
    from bot_shell import updates
    from bot_shell.desktop_install import Installation
    from bot_shell.version import RELEASE

    if len(args) != 2 or not updates.VERSION.fullmatch(args[0]) or not args[1].isdigit():
        return 2
    version, pid = args[0], int(args[1])
    steps: FullSteps | None = None
    try:
        installation = Installation()
        settings = installation.settings()
        port = int(settings["port"]) if settings is not None else None
        steps = FullSteps(installation, version, RELEASE)
    except Exception:
        port = None
    if port is None:
        return 0
    return run(
        lambda card: _beside_installer(
            card, port, pid, RELEASE, time.sleep, _process_running, version=version, steps=steps
        ),
        f"Updating Foldmate to {version}…",
    )


# ---- what a full update is doing (W580): read only, from files on this PC ---------------------
# The VM's 1.1.9 -> 1.1.10 full update (2026-11-01): the installer unpacked for 61 s with the old
# window's indeterminate shimmer, then the card said only "Updating Foldmate to 1.1.10" for 50 s,
# and "Foldmate 1.1.9 is opening again" while 1.1.10 opened. These say which step runs, with the
# step's real share where its size is known. Sizes and folder names only: never a file's content
# beyond the installer's own lists.
MAX_LIST = 16 * 1024 * 1024  # A bundle's release.json: about 0.5 MB for 2,800 files.
MAX_PAYLOAD_LIST = 256 * 1024  # The engine payload's manifest.json: about 2 KB.


def payload_percent(payload: Path) -> int | None:
    """How much of the web engine's payload (engine\\payload\\<version>) the installer has
    unpacked, 0-100: the image files written so far against the sizes in its manifest.json,
    which Inno writes first. None when no payload is being unpacked for that version."""
    try:
        listed = payload / "manifest.json"
        if listed.is_symlink() or listed.stat().st_size > MAX_PAYLOAD_LIST:
            return None
        images = [(image["role"], image["size"]) for image in json.loads(listed.read_bytes())["images"]]
        sizes = [size for _, size in images]
        # A role names its file in images/ (<role>.tar): a plain name only, never a path.
        plain = all(
            type(role) is str and Path(role).name == role and role not in ("", ".", "..")
            for role, _ in images
        )
        if (
            not images
            or len(images) > 64
            or not all(type(size) is int and size > 0 for size in sizes)
            or not plain
        ):
            return None
        total = sum(sizes)
    except (OSError, ValueError, KeyError, TypeError):
        return None
    # 722: only the images the manifest lists count, each up to its own size; another file in images/ is no progress.
    done = 0
    for role, size in images:
        with contextlib.suppress(OSError):
            tar = payload / "images" / f"{role}.tar"
            if not tar.is_symlink() and tar.is_file():
                done += min(tar.stat().st_size, size)
    return min(100, done * 100 // total)


def _folder_bytes(folder: str, depth: int = 0) -> int:
    total = 0
    with contextlib.suppress(OSError), os.scandir(folder) as entries:
        for entry in entries:
            if entry.is_dir(follow_symlinks=False):
                if depth < 32:
                    total += _folder_bytes(entry.path, depth + 1)
            elif entry.is_file(follow_symlinks=False):
                with contextlib.suppress(OSError):
                    total += entry.stat(follow_symlinks=False).st_size
    return total


def staging_names(programs: Path) -> frozenset[str]:
    """The staging folders there are now, by name: an update's card takes these as they were when it began (723)."""
    found: set[str] = set()
    with contextlib.suppress(OSError), os.scandir(programs) as entries:
        for entry in entries:
            if entry.name.startswith("staging-") and entry.is_dir(follow_symlinks=False):
                found.add(entry.name)
    return frozenset(found)


def staging_bytes(programs: Path, known: frozenset[str] = frozenset()) -> int | None:
    """Bytes written so far into the one-click step's staging folder (desktop_install.stage's
    hash-checked copy, Programs\\PrivateLocalBot\\staging-*), or None when there is none. 723: only the folders not
    in ``known`` (those there before this update's installer began) count; a leftover from an earlier install is no
    progress of this one, and the total describes this one bundle alone."""
    found = None
    with contextlib.suppress(OSError), os.scandir(programs) as entries:
        for entry in entries:
            if (
                entry.name.startswith("staging-")
                and entry.name not in known
                and entry.is_dir(follow_symlinks=False)
            ):
                found = (found or 0) + _folder_bytes(entry.path)
    return found


def list_bytes(release_list: Path) -> int | None:
    """A bundle's total size from its release.json (release_manifest: each file's "bytes")."""
    try:
        if release_list.is_symlink() or release_list.stat().st_size > MAX_LIST:
            return None
        files = json.loads(release_list.read_bytes())["files"]
        sizes = [entry["bytes"] for entry in files.values()]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    if not sizes or not all(type(size) is int and size >= 0 for size in sizes):
        return None
    return sum(sizes) or None


def bundle_bytes() -> int | None:
    """The size of the version the installer is installing: the release.json beside the
    LocalBotSetup.exe --one-click that runs from Inno's temporary bundle folder."""
    import tempfile

    from bot_shell import quit_signal

    try:
        kernel32 = quit_signal._kernel32()
        for pid in quit_signal.programs_running(Path(tempfile.gettempdir())):
            image = quit_signal._image(kernel32, pid)
            if not image:
                continue
            path = Path(image)
            if path.name.casefold() == "localbotsetup.exe" and path.parent.name == "bundle":
                size = list_bytes(path.parent / "release.json")
                if size:
                    return size
    except Exception:
        return None
    return None


class FullSteps:
    """The card's words beside a full update once the old window has gone: closing the old
    version, installing the new one (its copy's share of the bundle), opening it."""

    def __init__(
        self,
        installation: Any,
        version: str,
        release: str,
        *,
        running: Callable[[Path], set[int]] | None = None,
        total: Callable[[], int | None] = bundle_bytes,
    ) -> None:
        self.installation, self.version, self.release = installation, version, release
        self.first = self.selected()
        self.known = staging_names(installation.programs)  # 723: the staging folders that were already there.
        self.running = running
        self.total_of, self.total = total, None

    def selected(self) -> str | None:
        try:
            value = self.installation.selection()
        except Exception:
            return None
        return str(value["current"]) if value else None

    def switched(self) -> bool:
        """The installer selected another version: the new one opens next."""
        now = self.selected()
        return now is not None and now != self.first

    def old_running(self) -> bool:
        if self.first is None:
            return False
        if self.running is None:
            from bot_shell import quit_signal

            def default(folder: Path) -> set[int]:
                return quit_signal.programs_running(folder, skip=("localbotsetup.exe",))

            self.running = default
        try:
            return bool(self.running(self.installation.releases / self.first[:16]))
        except Exception:
            return False

    def text(self) -> str:
        if self.switched():
            return f"Opening Foldmate {self.version}…"
        written = staging_bytes(self.installation.programs, self.known)
        if written is not None:
            if not self.total:
                self.total = self.total_of()
            if self.total:
                return (
                    f"Installing Foldmate {self.version}… {min(99, written * 100 // self.total)}%"
                )
            return f"Installing Foldmate {self.version}…"
        if self.old_running():
            return f"Closing Foldmate {self.release}…"
        return f"Installing Foldmate {self.version}…"  # Its checks, before the copy starts.


def _beside_installer(
    card: NullCard,
    port: int,
    pid: int,
    release: str,
    sleep: Callable[[float], None],
    running_now: Callable[[int], bool],
    *,
    version: str = "",
    steps: FullSteps | None = None,
) -> int:
    """installer_main's wait. Never longer than INSTALLER_WAIT, nor AFTER_INSTALLER once the
    installer has ended with no Foldmate answering (W554: the card can't linger). ``steps``
    (W580): what it says meanwhile."""
    before = None
    for _ in range(5):  # A host busy with the download's hashing can miss one answer.
        before = host_health(port)
        if before is not None:
            break
        sleep(1.0)
    started = (before or {}).get("instance_id")
    card.near(next(iter(windows_of(Path(sys.executable).parent)), None))
    card.show_when(lambda: not host_ready(port))
    deadline = time.monotonic() + INSTALLER_WAIT
    gone = False  # The host stopped answering "ready" at least once.
    ended: float | None = None
    said: str | None = None
    while time.monotonic() < deadline:
        health = host_health(port)
        running = running_now(pid)
        ready = health is not None and health.get("status") == "ready"
        if not ready:
            gone = True
        elif health.get("instance_id") != started and (gone or started is not None):
            # A host after the update (or the old one again): wait for its window.
            card.wait_for(lambda: bool(_any_foldmate_window()), 30)
            return 0
        elif not running:
            return 0  # The installer ended and the same Foldmate still runs: nothing to show.
        now: str | None = None
        if not running:
            if ended is None:
                ended = time.monotonic()
            elif time.monotonic() - ended > AFTER_INSTALLER:
                return 0  # Nothing came back: the card goes; Foldmate opens from its shortcut.
            # The installer ends once it has started the new version (its [Run] doesn't wait):
            # only an unchanged selection means the old one is opening again (W580's VM walk).
            new = steps is not None and steps.switched()
            now = f"Opening Foldmate {version}…" if new else f"Foldmate {release} is opening again"
        elif gone and steps is not None:
            with contextlib.suppress(Exception):
                now = steps.text()
        if now is not None and now != said:
            card.say(now)
            said = now
        sleep(1.0)
    return 0


def _any_foldmate_window() -> list[tuple[int, int, int, int]]:
    from bot_shell.desktop_install import Installation

    return windows_of(Installation().releases)
