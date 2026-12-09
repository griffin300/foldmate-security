"""Open the chat as a desktop app window; start only its owned local backend."""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from bot_shell import state_folder
from bot_shell.desktop import LAYOUT, WINDOW_EXE, host_command, window_executable
from bot_shell.secure_store import dpapi
from local_llama.hardware import port_listening
from local_llama.runtime import ROOT, process_identity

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
        # Plain HTTP on loopback, no proxy (W616): httpx built a TLS context for it first, about
        # 0.25 s on the window's path when Foldmate is already running.
        connection = http.client.HTTPConnection("127.0.0.1", LAYOUT.port, timeout=2)
        try:
            connection.request("GET", "/health")
            response = connection.getresponse()
            health = json.loads(response.read(65536)) if response.status == 200 else None
        finally:
            connection.close()
        return (
            isinstance(health, dict)
            and health.get("service") == "private-local-bot"
            and health.get("status") == "ready"
        )
    except (OSError, ValueError, http.client.HTTPException):
        return False


def launch(*, open_ui: bool = True) -> None:
    """Start the owned backend if needed, then open the window (``--tray``: stay in the
    notification area, as when Foldmate starts at Windows sign-in)."""
    restrict_directory(HOME)
    # A verified owner can be starting or stopping. Never launch a replacement
    # merely because its readiness probe says "stopping" or briefly times out.
    deadline = time.monotonic() + OWNER_WAIT
    while not ready() and owned_alive():
        if time.monotonic() > deadline:
            raise RuntimeError("The owned backend is still starting or stopping; try again shortly")
        time.sleep(0.2)
    if not ready():
        # A downloaded, verified update is installed now, while nothing of Foldmate runs
        # (bot_shell/updates.py): backed up first, rolled back on any failure.
        from bot_shell import updates

        installed = updates.apply_pending(ROOT, HOME)
        # 1.1.25 (W616's E1): the window starts with the host, after any update is in place, and
        # shows at once; open_window() below hands it Foldmate's address when the host is ready.
        early = open_early_window() if open_ui else None
        try:
            started = start_backend()
        except BaseException:
            close_early_window(early)
            raise
        if not started:
            # Its files may be rolled back next: it ends first, its whole process tree.
            close_early_window(early)
            # The updated backend stopped before it was ready: the previous version goes back,
            # once, and starts instead. A backend that is only slow is never rolled back.
            if not (installed and installed.get("ok") and updates.undo_install(ROOT, HOME)):
                raise RuntimeError(NOT_STARTED)
            if not start_backend():
                raise RuntimeError(NOT_STARTED)
    if open_ui:
        open_window()


NOT_STARTED = "Foldmate's backend did not start; no alternate service was opened"
# How long a launch waits for a host that is starting or stopping. A quitting host lives up to its cleanup's cut
# (lifecycle.cleanup_timeout, 45 s), then the 10 s watchdog after the shutdown request (run.serve): about 55 s.
# Since QUITNOW (1.1.43) nothing is on screen meanwhile, so a relaunch soon after Quit is the usual case; at 45 s it
# gave up while the old host was still closing and showed "could not start safely" (bugs-1143).
OWNER_WAIT = 65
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
    """Start the owned backend: True once it's ready, False if it stopped before that."""
    process = subprocess.Popen(  # noqa: S603 -- fixed owned module
        host_command(),
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        **hidden(),
    )
    deadline = time.monotonic() + 25
    while not ready():
        if process.poll() is not None:
            return other_host_ready(deadline)
        if time.monotonic() > deadline:
            raise RuntimeError(NOT_STARTED)
        time.sleep(0.05)  # A look takes about 2 ms until the host listens.
    return True


def other_host_ready(deadline: float) -> bool:
    """This launch's host exited before it was ready. When another launcher's host holds the instance lock (its
    process.json names a live host), that one is waited for, as a launch waits for any owner: before bugs-1143 the
    second of two launches reported "could not start safely" while the first opened Foldmate. Otherwise False
    (a host that failed), after a short look for another one starting."""
    grace = min(deadline, time.monotonic() + OTHER_HOST_GRACE)
    while not ready():
        now = time.monotonic()
        if now > deadline or (now > grace and not owned_alive()):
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
    at once, and the launch that follows (open_window) gives it Foldmate's address with its key
    through the window's single-instance hand-over. Only Foldmate's own window, in the installed
    app; a source checkout's Chromium, or any failure here, just opens later as before."""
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
            [executable, f"--foldmate-early={ORIGIN}/", f"--foldmate-profile={HOME / WINDOW_PROFILE}"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        return None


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
    key = dpapi((HOME / "launch-key.dpapi").read_bytes(), decrypt=True).decode()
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
    try:
        launch(open_ui="--tray" not in sys.argv[1:])
    except Exception:
        from bot_shell import alerts

        # A desktop launcher must not disappear silently. Do not expose paths,
        # command lines or launch secrets from exception reprs.
        alerts.show_error(
            "Foldmate could not start safely. Your saved data was not reset. Check that the project environment is installed and port 8107 is available.",
        )
        raise SystemExit(1) from None
