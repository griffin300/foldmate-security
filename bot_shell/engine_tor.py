"""Foldmate's own Tor for the engine's packages, on a PC that doesn't have them yet
(docs/CONTAINER_ENGINE_DESIGN_2026-10-05.md 14.6 and 14.16, phase 7): the person's Install, and
nothing else, starts it; it ends when the packages are in.

- The pinned tor.exe of the phone's private link (private_link.TOR_FILES, every file checked
  before the launch): the copy the private link already has when it's there, or one fetched for
  the engine by tor_bundle.fetch (the Tor Project's pinned archive, the private link's way).
- Its own process and folder: never the private link's Tor (the phone and the engine never share
  a Tor client), and never the web stack's Tor in the container engine that isn't there yet.
- One SOCKS port on 127.0.0.1, which Tor picks, with OnionTrafficOnly: it reaches onion services
  and nothing else (Debian's onion mirrors, engine_build.MIRRORS), so a program on this PC that
  found it couldn't go anywhere else through it. No OR or directory port.
- Owned like the private link's (SAFECOOKIE, then TAKEOWNERSHIP): when the download ends, the
  control connection closes and Tor exits; its Windows job ends it either way.
- Control-port replies are read strictly (private_link.Control).
- Local-only lockdown refuses it before Tor starts, and ends it if it comes on meanwhile (here
  while Tor starts; engine_build.download at its next chunk).
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from bot_shell import lockdown, private_link
from bot_shell.private_link import COOKIE_BYTES, Control, LinkError, Running, quoted
from bot_shell.secure_store import atomic_write

START_SECONDS = private_link.START_SECONDS
BOOTSTRAP_SECONDS = private_link.BOOTSTRAP_SECONDS
EXIT_SECONDS = private_link.EXIT_SECONDS
UNEXPECTED = "Tor for the engine's packages answered unexpectedly, so nothing was downloaded."
CHANGED = "Tor's files for the engine don't match the pinned Tor, so it wasn't started."
NO_NETWORK = (
    "Tor couldn't reach the Tor network in time. Check this computer's internet connection, then "
    "try again."
)
STALL_SECONDS = 45.0  # No rise in the bootstrap for this long: that Tor is restarted, once.


async def asked[T](call: Awaitable[T]) -> T:
    """A step of private_link's strict control client: its errors name the private link, so
    they're told here as this Tor's."""
    try:
        return await call
    except LinkError:
        raise LinkError(UNEXPECTED) from None


def torrc(home: Path) -> str:
    """Tor's whole configuration (with an empty defaults file, nothing else is read)."""
    return "".join(
        line + "\n"
        for line in (
            "SocksPort 127.0.0.1:auto OnionTrafficOnly",
            "ORPort 0",
            "DirPort 0",
            "ControlPort 127.0.0.1:auto",
            f"ControlPortWriteToFile {quoted(home / 'control-port')}",
            "CookieAuthentication 1",
            f"CookieAuthFile {quoted(home / 'control-cookie')}",
            f"DataDirectory {quoted(home / 'data')}",
            "ClientOnly 1",
            "SafeLogging 1",
            "MaxMemInQueues 256 MB",
            "Log err stderr",
        )
    )


def socks_port(reply: list[str]) -> int:
    """The one SOCKS listener in ``GETINFO net/listeners/socks``'s reply, on 127.0.0.1."""
    found = (
        re.fullmatch(r'net/listeners/socks="127\.0\.0\.1:(\d{1,5})"', reply[0])
        if len(reply) == 2 and reply[1] == "OK"
        else None
    )
    if found is None or not private_link.valid_port(int(found.group(1))):
        raise LinkError(UNEXPECTED)
    return int(found.group(1))


def pinned(folders: Sequence[Path], pins: Mapping[str, str] | None = None) -> Path | None:
    """The first of ``folders`` holding the pinned Tor (every file checked), or None."""
    for folder in folders:
        with contextlib.suppress(OSError):
            private_link.verified_tor(folder, private_link.TOR_FILES if pins is None else pins)
            return folder
    return None


@contextlib.asynccontextmanager
async def socks(
    home: Path,
    tor: Path,
    *,
    pins: Mapping[str, str] | None = None,
    launch: Callable[[list[str], Path], Running] = private_link.launch,
    connect: Callable[[int], Awaitable[Control]] = Control.connect,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    progress: Callable[[int], None] = lambda percent: None,
) -> AsyncIterator[str]:
    """``socks5://127.0.0.1:PORT`` of a Tor started for this download alone, once it reached the
    network (``progress`` gets the bootstrap percent); ended when the block ends. ``home`` holds
    its state (torrc, control files, data); ``tor`` the pinned tor.exe's folder."""
    held: list[Any] = []  # The process, then the control connection: both ended at the end.
    try:
        try:
            port = await start(home, tor, pins, launch, connect, clock, sleep, progress, held)
        # Said as they are: lockdown's refusal is a StateError, so a ValueError too.
        except (LinkError, lockdown.LockdownError):
            raise
        except (OSError, TimeoutError, ValueError):  # Launch, files or the connection itself
            raise LinkError(
                "Tor for the engine's packages couldn't be started, so nothing was downloaded."
            ) from None
        yield f"socks5://127.0.0.1:{port}"
    finally:
        await stop(held, clock, sleep)


async def start(
    home: Path,
    tor: Path,
    pins: Mapping[str, str] | None,
    launch: Callable[[list[str], Path], Running],
    connect: Callable[[int], Awaitable[Control]],
    clock: Callable[[], float],
    sleep: Callable[[float], Awaitable[None]],
    progress: Callable[[int], None],
    held: list[Any],
) -> int:
    """Tor up and on the network; its SOCKS port. ``held`` gets the process, then the control
    connection, as soon as each exists (``stop`` ends them, also after a failure here).

    A bootstrap that stops rising for STALL_SECONDS (measured 2026-10-06: three tries in a row
    stuck at 57%, "Loading relay descriptors", while the same launch minutes later reached 100% in
    12-19 s) is ended and started once more with the same state folder, so what it already
    fetched is kept. The second try has no stall rule: it waits out the overall limit as a
    single try always did, so the restart only ever adds a chance (Inspector's review of 218).
    The overall limit fails with the usual words."""
    lockdown.refuse("downloads")  # Tor reaches the network before any package is asked for.
    try:
        executable = await asyncio.to_thread(
            private_link.verified_tor, tor, private_link.TOR_FILES if pins is None else pins
        )
    except LinkError:
        raise LinkError(CHANGED) from None
    home.mkdir(parents=True, exist_ok=True)
    if not private_link.plain_folder(home):
        raise LinkError("Tor's folder for the engine can't be redirected.")
    (home / "data").mkdir(exist_ok=True)
    deadline = clock() + BOOTSTRAP_SECONDS  # For both tries together
    for attempt in range(2):
        if attempt:
            await stop(held, clock, sleep)  # The stalled Tor, ended before the next one starts.
            held.clear()
        control = await launched(home, executable, launch, connect, clock, sleep, held)
        if await bootstrapped(
            control, held[0], clock, sleep, progress, deadline, stall=attempt == 0
        ):
            progress(100)
            return socks_port(await asked(control.command("GETINFO net/listeners/socks")))
    raise LinkError(NO_NETWORK)


async def launched(
    home: Path,
    executable: Path,
    launch: Callable[[list[str], Path], Running],
    connect: Callable[[int], Awaitable[Control]],
    clock: Callable[[], float],
    sleep: Callable[[float], Awaitable[None]],
    held: list[Any],
) -> Control:
    """One Tor launched, its control port open and owned; ``held`` gets each as it exists."""
    lockdown.refuse("downloads")
    ports, cookie = home / "control-port", home / "control-cookie"
    for stale in (ports, cookie):
        stale.unlink(missing_ok=True)
    atomic_write(home / "torrc", torrc(home).encode())
    atomic_write(home / "torrc-defaults", b"")  # Never a torrc-defaults found elsewhere.
    arguments = [str(executable), "--defaults-torrc", str(home / "torrc-defaults")]
    running = launch([*arguments, "-f", str(home / "torrc")], home)
    held.append(running)
    deadline = clock() + START_SECONDS
    while not (ports.is_file() and cookie.is_file() and cookie.stat().st_size == COOKIE_BYTES):
        if running.poll() is not None:
            raise LinkError("Tor stopped while starting, so nothing was downloaded.")
        if clock() > deadline:
            raise LinkError("Tor didn't start in time, so nothing was downloaded.")
        await sleep(0.1)
    try:
        number = private_link.control_port(ports.read_text("ascii"))
    except LinkError:
        raise LinkError(UNEXPECTED) from None
    control = await asked(connect(number))
    held.append(control)
    await asked(control.authenticate(cookie.read_bytes()))
    return control


async def bootstrapped(
    control: Control,
    running: Running,
    clock: Callable[[], float],
    sleep: Callable[[float], Awaitable[None]],
    progress: Callable[[int], None],
    deadline: float,
    *,
    stall: bool,
) -> bool:
    """True once Tor reached 100%; False when ``stall`` and its percent hasn't risen for
    STALL_SECONDS (a stall). The overall ``deadline`` passing, or Tor ending, fails."""
    best, rose = -1, clock()
    while (percent := await asked(control.bootstrap())) < 100:
        lockdown.refuse("downloads")  # Turned on meanwhile: Tor is ended (stop).
        progress(percent)
        if running.poll() is not None:
            raise LinkError("Tor stopped while starting, so nothing was downloaded.")
        if clock() > deadline:
            raise LinkError(NO_NETWORK)
        if percent > best:
            best, rose = percent, clock()
        elif stall and clock() - rose > STALL_SECONDS:
            return False
        await sleep(1.0)
    return True


async def stop(
    held: list[Any], clock: Callable[[], float], sleep: Callable[[float], Awaitable[None]]
) -> None:
    """The control connection closed (Tor's owner gone, so it exits by itself, saving its
    state), then its Windows job ended either way."""
    running = held[0] if held else None
    control = held[1] if len(held) > 1 else None
    try:
        if control is not None:
            await control.close()
            if control.owned and running is not None:
                deadline = clock() + EXIT_SECONDS
                while running.poll() is None and clock() < deadline:
                    await sleep(0.1)
    finally:
        if running is not None:
            running.end()
