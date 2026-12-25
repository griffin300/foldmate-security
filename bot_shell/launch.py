"""Open the chat as a desktop app window; start only its owned local backend."""

from __future__ import annotations

import contextlib
import json
import os
import queue
import re
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from bot_shell import state_folder, user_lock
from bot_shell.desktop import CODE_ROOT, LAYOUT, WINDOW_EXE, host_command, window_executable
from local_llama import winproc
from local_llama.winproc import port_listening

# This file is every launch's first step, so it loads only small modules: the engine's (local_llama.runtime), the
# encrypted store's and the updater's cost more than half of a launcher's start (1.1.77; test_launcher_imports_1177).
ROOT = CODE_ROOT  # As local_llama.runtime's.
PLATFORM = sys.platform  # Mac step 3 (batch 295): tests patch this, never sys.platform.
# The host's folder and port (run.HOME and web.ORIGIN, which are these same values), read here
# without importing the host: the launcher starts the host as its own process, and loading the
# host first (about a second) would delay that start.
HOME = LAYOUT.data
ORIGIN = f"http://127.0.0.1:{LAYOUT.port}"


def hidden() -> dict[str, Any]:
    """A helper started without a window: Windows' CREATE_NO_WINDOW, or its own session on
    macOS (Windows' flags don't exist there)."""
    if PLATFORM == "darwin":
        return {"start_new_session": True}
    return {"creationflags": subprocess.CREATE_NO_WINDOW}


def process_identity(pid: int) -> dict[str, Any] | None:
    """runtime.process_identity(), without the engine's module on Windows."""
    if PLATFORM == "darwin":
        from local_llama import runtime

        return runtime.process_identity(pid)
    return winproc.look(pid)


def dpapi(data: bytes, *, decrypt: bool = False) -> bytes:
    """secure_store.dpapi(), without the encrypted store on Windows."""
    if PLATFORM == "darwin":
        from bot_shell import secure_store

        return secure_store.dpapi(data, decrypt=decrypt)
    changed = user_lock.protect(data, decrypt=decrypt)
    if changed is None:
        raise ValueError("Windows could not unlock Foldmate's storage")  # As the store's StateError, a ValueError.
    return changed


def owned_alive() -> bool:
    try:
        saved = json.loads((HOME / "process.json").read_text())
        if not isinstance(saved, dict) or type(saved.get("pid")) is not int or saved["pid"] <= 0:
            return False
        return bool(process_identity(saved["pid"]) == saved)
    except (OSError, ValueError, KeyError):
        return False


def restrict_directory(directory: Path) -> None:
    """The host's protection of its state folder (run.restrict_directory), for the launcher."""
    state_folder.restrict(
        directory,
        mac=PLATFORM == "darwin",
        owner=lambda: int(os.getuid()),  # type: ignore[attr-defined,unused-ignore]  # macOS only
    )


def ready() -> bool:
    try:
        if not owned_alive():
            return False
        # Not listening yet: Windows holds a connect there until its next retry (every 0.5 s)
        # or refuses it after 2 s, so the window could open up to 0.5 s late.
        if port_listening(LAYOUT.port) is False:
            return False
        health = json.loads(asked("/health"))
        return (
            isinstance(health, dict)
            and health.get("service") == "private-local-bot"
            and health.get("status") == "ready"
        )
    except (OSError, ValueError):
        return False


def asked(path: str) -> bytes:
    """The body of Foldmate's own 200 answer; anything else is a ValueError. One plain request on loopback, no proxy:
    httpx built a TLS context for it first, about 0.25 s (W616), and http.client loads the mail and TLS modules."""
    with socket.create_connection(("127.0.0.1", LAYOUT.port), timeout=2) as connection:
        connection.sendall(
            f"GET {path} HTTP/1.0\r\nHost: 127.0.0.1:{LAYOUT.port}\r\nConnection: close\r\n\r\n".encode("ascii")
        )
        answer = b""
        while len(answer) <= 128 * 1024 and (part := connection.recv(65536)):
            answer += part
    head, _, body = answer.partition(b"\r\n\r\n")
    if not re.match(rb"HTTP/1\.[01] 200 ", head):
        raise ValueError("not ready")
    return body


def launch(*, open_ui: bool = True) -> None:
    """Start the owned backend if needed, then open the window (``--tray``: stay in the
    notification area, as when Foldmate starts at Windows sign-in)."""
    restrict_directory(HOME)
    # A verified owner can be starting or stopping. Never launch a replacement
    # merely because its readiness probe says "stopping" or briefly times out.
    deadline = time.monotonic() + OWNER_WAIT
    while not ready() and owned_alive():
        if time.monotonic() > deadline:
            raise StillStarting("The owned backend is still starting or stopping; try again shortly")
        time.sleep(0.2)
    early = None
    if not ready():
        # A downloaded, verified update is installed now, while nothing of Foldmate runs
        # (bot_shell/updates.py): backed up first, rolled back on any failure.
        installed = None
        if any((HOME / "updates" / name).exists() for name in ("pending.json", "applying.json")):
            # Only then: nothing else is ever done there before the host starts.
            from bot_shell import updates

            installed = updates.apply_pending(ROOT, HOME)
        # 1.1.25 (W616's E1): the window starts with the host, after any update is in place, and
        # shows at once; it is given Foldmate's address below, when the host is ready.
        early = open_early_window() if open_ui else None
        try:
            started = start_backend()
        except BaseException:
            close_early_window(early)
            raise
        if not started:
            # Its files may be rolled back next: it ends first, its whole process tree.
            close_early_window(early)
            early = None
            # The updated backend stopped before it was ready: the previous version goes back,
            # once, and starts instead. A backend that is only slow is never rolled back.
            if not (installed and installed.get("ok") and updates.undo_install(ROOT, HOME)):
                raise RuntimeError(NOT_STARTED)
            if not start_backend():
                raise RuntimeError(NOT_STARTED)
    if open_ui and not hand_over(early):
        open_window()


class StillStarting(RuntimeError):
    """The host is alive but wasn't ready in time (or an earlier one is still closing): it is left
    running, and the person is told to wait, not that Foldmate can't start."""


STILL_STARTING = "Foldmate is still starting or closing. Wait a minute, then open it again."
NOT_STARTED = "Foldmate's backend did not start; no alternate service was opened"
# How long a launch waits for a host that is starting or stopping. A quitting host lives up to its cleanup's cut
# (lifecycle.cleanup_timeout, 45 s), then the 10 s watchdog after the shutdown request (run.serve): about 55 s.
# Since QUITNOW (1.1.43) nothing is on screen meanwhile, so a relaunch soon after Quit is the usual case; at 45 s it
# gave up while the old host was still closing and showed "could not start safely" (bugs-1143).
OWNER_WAIT = 65
# How long a launch waits, with its splash up, for the host it started while that host's process is alive (1.1.77). A
# slow disk, or antivirus reading a new version, can pass 25 s, and the launch then said Foldmate could not start and
# closed the window while the host went on to start. A host that exits is still reported after OTHER_HOST_GRACE.
SLOW_START_WAIT = 120
# A host that exits at once may have lost the profile's instance lock to another launcher's host (a double-click,
# or two launches after a quit): that host writes process.json after opening the profile. How long to look for it.
OTHER_HOST_GRACE = 8
# What the dead proxy above doesn't cover (measured 2026-10-03 on this app window): the browser's
# own encrypted-DNS probes went straight to the ISP's DoH resolver, and media-router discovery
# opened Cast connections to devices on the local network. With these off, a minute-long probe of
# the window saw no connection but Foldmate's own page.
QUIET = (
    "--disable-features=DnsOverHttps,DnsOverHttpsUpgrade,AsyncDns,MediaRouter,"
    "DialMediaRouteProvider,CastMediaRouteProvider,OptimizationHints,AutofillServerCommunication",
    "--disable-component-update",
    "--disable-domain-reliability",
    "--no-pings",
    "--dns-prefetch-disable",
    "--disable-client-side-phishing-detection",
    "--disable-default-apps",
    "--no-default-browser-check",
    "--disable-breakpad",
    "--metrics-recording-only",
)


def start_backend() -> bool:
    """Start the owned backend: True once it's ready, False if it stopped before that. One that is only slow is
    waited for, then left running (StillStarting)."""
    process = subprocess.Popen(  # noqa: S603 -- fixed owned module
        host_command(),
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        **hidden(),
    )
    began = time.monotonic()
    while not ready():
        if process.poll() is not None:
            return other_host_ready(began + SLOW_START_WAIT)
        if time.monotonic() > began + SLOW_START_WAIT:
            raise StillStarting("The backend is still starting; it was left running")
        time.sleep(0.05)  # A look takes about 2 ms until the host listens.
    return True


def other_host_ready(deadline: float) -> bool:
    """This launch's host exited before it was ready. When another launcher's host holds the instance lock (its
    process.json names a live host), that one is waited for, as a launch waits for any owner: before bugs-1143 the
    second of two launches reported "could not start safely" while the first opened Foldmate. Otherwise False
    (a host that failed), after a short look for another one starting. The look starts when the host exits: a slow PC
    takes over 25 s to reach the lock, with Foldmate's start at sign-in and a click on its icon at once (1.1.77). A
    live host past ``deadline`` is StillStarting, never False: an update isn't rolled back under it."""
    grace = time.monotonic() + OTHER_HOST_GRACE
    while not ready():
        now = time.monotonic()
        if owned_alive():
            if now > deadline:
                raise StillStarting("Another launch's backend is still starting; it was left running")
        elif now > grace:
            return False
        time.sleep(0.05)
    return True


# The packaged window's own profile (batch 156); the Chromium window's was ui-profile.
WINDOW_PROFILE = "window-profile"


def window_arguments(executable: str, key: str) -> list[str]:
    """How to open the app window on Foldmate's page with this launch key. The packaged window
    (Electron, config/desktop/window/main.js) takes only Foldmate's address and its profile and
    keeps every rule itself; a source checkout's Chromium gets them as switches."""
    if Path(executable).name == WINDOW_EXE:
        return [
            executable,
            f"--foldmate-url={ORIGIN}/#key={key}",
            f"--foldmate-profile={HOME / WINDOW_PROFILE}",
        ]
    # Dedicated UI profile. Web requests go through the backend's existing private
    # MCP; this UI browser cannot directly browse the public internet.
    return [
        executable,
        f"--app={ORIGIN}/#key={key}",
        f"--user-data-dir={HOME / 'ui-profile'}",
        "--no-first-run",
        # Chromium supports hiding noninteractive product infobars.
        # This does not disable the sandbox or interactive permission prompts.
        "--disable-infobars",
        "--disable-sync",
        "--disable-extensions",
        "--disable-background-networking",
        "--proxy-server=socks5://127.0.0.1:9",
        "--proxy-bypass-list=127.0.0.1",
        *QUIET,
        "--window-size=1250,850",
    ]


def _linked(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _remove(path: Path) -> None:
    """Remove a folder's contents and the folder, never following a link or junction: a link
    is removed as a link, so nothing outside the folder is ever touched."""
    info = path.lstat()
    if _linked(info):
        if stat.S_ISDIR(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_DIRECTORY:
            os.rmdir(path)  # A directory link or junction: the link only.
        else:
            os.unlink(path)
        return
    if stat.S_ISDIR(info.st_mode):
        with os.scandir(path) as entries:
            children = [Path(entry.path) for entry in entries]
        for child in children:
            _remove(child)
        os.rmdir(path)
    else:
        os.chmod(path, stat.S_IWRITE)  # A read-only file in a browser profile.
        os.unlink(path)


def retire_chromium_profile() -> None:
    """The packaged window's first launch removes the Chromium window's old profile (its own
    cache and cookies for Foldmate's page only; Foldmate keeps nothing there). Best effort: a
    file in use stays until the next launch."""
    old = HOME / "ui-profile"
    try:
        _remove(old)
    except FileNotFoundError:
        pass
    except OSError:
        pass


def open_early_window() -> subprocess.Popen[bytes] | None:
    """The packaged app window, started as the host starts (W616's E1): it shows a plain splash
    at once, and this launcher gives it Foldmate's address with its key when the host is ready
    (hand_over; open_window's single-instance hand-over when that doesn't work). Only Foldmate's
    own window, in the installed app; a source checkout's Chromium, or any failure here, just
    opens later as before."""
    if not getattr(sys, "frozen", False):
        return None
    try:
        executable = window_executable()
    except (RuntimeError, OSError):
        return None
    if Path(executable).name != WINDOW_EXE:
        return None
    retire_chromium_profile()
    try:
        return subprocess.Popen(  # noqa: S603 -- the bundled window + Foldmate's fixed local origin
            [
                executable,
                f"--foldmate-early={ORIGIN}/",
                f"--foldmate-profile={HOME / WINDOW_PROFILE}",
                EARLY_LINE_SWITCH,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
        )
    except OSError:
        return None


# The early window's half of hand_over() (config/desktop/window/main.js, listen): with this switch it says it is waiting,
# takes one line on its stdin and says it opened it. Its own words, a line each: Electron writes an empty line of its own.
EARLY_LINE_SWITCH = "--foldmate-early-line"
WAITING, OPENED = b"foldmate-window waiting", b"foldmate-window opened"
HAND_OVER_WAIT = 5.0  # Seconds for each of its two answers, once the host is ready.


def hand_over(window: subprocess.Popen[bytes] | None) -> bool:
    """Give the early window Foldmate's address, and the window's own key, on its stdin (1.1.77): no second start of
    the window program (0.1 s or more), and this launch's key is on no command line. True once the window said it
    opened it. No early window, one that was closed, one that doesn't answer: False, and open_window() does it."""
    if window is None or window.stdin is None or window.stdout is None:
        return False
    given, told = window.stdin, window.stdout
    said: queue.SimpleQueue[bytes | None] = queue.SimpleQueue()

    def listen() -> None:
        rest = b""
        with contextlib.suppress(OSError, ValueError):
            while part := told.read(256):
                *lines, rest = (rest + part).split(b"\n")
                for line in lines:
                    said.put(line.strip())
        said.put(None)  # The window's end is closed.

    def heard(word: bytes) -> bool:
        until = time.monotonic() + HAND_OVER_WAIT
        with contextlib.suppress(queue.Empty):
            while (line := said.get(timeout=max(0.0, until - time.monotonic()))) is not None:
                if line == word:
                    return True
        return False

    threading.Thread(target=listen, daemon=True, name="early-window").start()
    try:
        # Only a window that waits is written to: a line left in the pipe would open Foldmate a second time later.
        if not heard(WAITING):
            return False
        given.write(json.dumps({"url": f"{ORIGIN}/#key={launch_key()}", "key": shell_key()}).encode() + b"\n")
        return heard(OPENED)
    except OSError:
        return False
    finally:
        with contextlib.suppress(OSError):
            given.close()


def launch_key() -> str:
    return dpapi((HOME / "launch-key.dpapi").read_bytes(), decrypt=True).decode()


def close_early_window(process: subprocess.Popen[bytes] | None) -> None:
    """End the early window when the host didn't start: its process tree (Electron's GPU and
    page processes too), waited for, so a rollback never meets its files in use."""
    if process is None or process.poll() is not None:
        return
    if PLATFORM == "win32":
        taskkill = Path(os.environ.get("SystemRoot", "C:/Windows"), "System32", "taskkill.exe")
        subprocess.run(  # noqa: S603 -- Windows' own taskkill by its full path, fixed arguments, our child's id
            [str(taskkill), "/T", "/F", "/PID", str(process.pid)],
            capture_output=True,
            check=False,
            timeout=15,
            **hidden(),
        )
    else:
        process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def open_window(executable: str | None = None) -> None:
    """The app window with the current single-use launch key (the host renews it on unlock).

    Also used by the tray icon (bot_shell/tray.py) to reopen a closed window.
    """
    key = launch_key()
    executable = executable or window_executable()
    if Path(executable).name == WINDOW_EXE:
        retire_chromium_profile()
    arguments = window_arguments(executable, key)
    shell = shell_key() if Path(executable).name == WINDOW_EXE else None
    if shell is None:
        subprocess.Popen(  # noqa: S603 -- the bundled window or installed Chromium + fixed local URL
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return
    # 1.2: the window's own key for the person's browser (bot_shell/browser_native.py): one line on its stdin,
    # never its command line, as the overlay's is. The window reads stdin only when this switch is there.
    process = subprocess.Popen(  # noqa: S603 -- the bundled window + fixed local URL
        [*arguments, SHELL_KEY_SWITCH],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    with contextlib.suppress(OSError, ValueError):
        assert process.stdin is not None
        process.stdin.write(json.dumps({"key": shell}).encode() + bytes([10]))
        process.stdin.close()


SHELL_KEY_SWITCH = "--foldmate-shell-key"


def shell_key() -> str | None:
    """The window's own key, when the host wrote one (browser_native.KEY_FILE beside the launch key)."""
    try:
        key = dpapi((HOME / "shell-key.dpapi").read_bytes(), decrypt=True).decode()
    except (OSError, ValueError, UnicodeError):
        return None
    return key if re.fullmatch(r"[A-Za-z0-9_-]{8,256}", key) else None


def after_rename() -> None:
    """One-time moves after the rename from Origami (2026-10-05) for a source checkout: its sign-in
    entry (bot_shell/sign_in_start.py) and its desktop shortcut (bot_shell/desktop_shortcuts.py).
    Each touches only what this checkout made and is a no-op once done. Called from a real start
    only, never by the host or the tests, and a leftover name never stops a launch."""
    if getattr(sys, "frozen", False) or os.name != "nt":
        return  # The installer owns an installed copy's entries.
    from bot_shell import sign_in_start
    from bot_shell.desktop_setup import desktop_directory

    with contextlib.suppress(OSError):
        sign_in_start.migrate()
    with contextlib.suppress(OSError, RuntimeError, subprocess.SubprocessError, ValueError):
        desktop = desktop_directory()
        old, new = desktop / "Origami.lnk", desktop / "Foldmate.lnk"
        if not old.exists() or new.exists():
            return
        # An Origami.lnk the helper left alone (it opens something else) isn't asked about again
        # while it stays the same file: the helper isn't started on every launch.
        info = old.stat()
        seen = HOME / "rename-shortcut-left.json"
        if seen.is_file() and json.loads(seen.read_text()) == [info.st_size, info.st_mtime_ns]:
            return
        done = subprocess.run(  # noqa: S603 -- the owned helper, fixed arguments
            [
                sys.executable,
                "-m",
                "bot_shell.desktop_shortcuts",
                "--migrate-checkout",
                str(ROOT),
                str(desktop),
            ],
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            **hidden(),
            timeout=30,
            check=False,
        )
        if done.returncode == 3:  # Not this checkout's: left as it is.
            seen.write_text(json.dumps([info.st_size, info.st_mtime_ns]))


if __name__ == "__main__":
    after_rename()
    tray_start = "--tray" in sys.argv[1:]
    try:
        launch(open_ui=not tray_start)
    except Exception as error:
        from bot_shell import alerts

        # A desktop launcher must not disappear silently; a start at sign-in, which nobody is waiting
        # for, shows no box. Do not expose paths, command lines or launch secrets from exception reprs.
        if not tray_start:
            alerts.show_error(
                STILL_STARTING
                if isinstance(error, StillStarting)
                else "Foldmate could not start safely. Your saved data was not reset. Check that the project environment is installed and port 8107 is available.",
            )
        raise SystemExit(1) from None
