"""Routes for Foldmate's own updates (bot_shell/updates.py): status, check, download (with its
progress in the status, and cancel), install, and, in an installed Foldmate, restart (its
installer closes and reopens it).

Loopback, authorized like every other route. A check runs at most every CHECK_SECONDS in the
background, and only when this build has an update channel. Installing only schedules the
verified package; the launcher applies it the next time Foldmate starts.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request

from bot_shell import lockdown, updates

CHECK_SECONDS = 12 * 3600
FIRST_CHECK_SECONDS = 90  # After start, once the stack has settled.
IDLE_POLL = 2.0  # "Restart when it finishes": how often the running work is looked at.


class Checker:
    def __init__(self, updater: updates.Updater) -> None:
        self.updater = updater
        self.lock = asyncio.Lock()
        self.task: asyncio.Task[None] | None = None
        self.last = 0.0
        self.track: str | None = None  # The channel that check read (1.1.77).
        self.idle_task: asyncio.Task[None] | None = None  # "Restart when it finishes" (1.1.34).

    async def check(self, *, background: bool = False) -> dict[str, Any]:
        async with self.lock:
            self.last, self.track = time.monotonic(), self.updater.track()
            return await self.updater.check(background=background)

    async def loop(self) -> None:
        await asyncio.sleep(FIRST_CHECK_SECONDS)
        while True:
            if (
                self.updater.state.get("state") not in {"downloading", "preparing", "ready"}
                and not lockdown.active()  # Local-only lockdown: no check is tried.
            ):
                with contextlib.suppress(Exception):  # A failed check is shown, never fatal.
                    await self.check(background=True)
            await asyncio.sleep(CHECK_SECONDS)

    def start(self) -> None:
        if self.task is None and updates.load_channel_quietly(self.updater.root) is not None:
            self.task = asyncio.create_task(self.loop())

    def wait_for_idle(self, working: Callable[[], Any]) -> None:
        """1.1.34: "Restart when it finishes". The ready update restarts by itself once no reply or task runs;
        nothing is stopped. It ends when the update is no longer ready (installed, or a new offer) or the person
        says don't wait. A second request while the wait runs joins it (B1134-03): it is never cancelled."""
        self.updater.waiting = True
        if self.idle_task is not None and not self.idle_task.done():
            return

        async def watch() -> None:
            me = asyncio.current_task()
            try:
                while self.updater.waiting and self.updater.state.get("state") == "ready":
                    await asyncio.sleep(IDLE_POLL)
                    if not self.updater.waiting or self.updater.state.get("state") != "ready":
                        break
                    if await working():
                        continue
                    async with self.lock:
                        if not self.updater.waiting or self.updater.state.get("state") != "ready":
                            break
                        try:
                            self.updater.restart()
                        except updates.UpdateError as error:
                            # B1134-12: nothing restarted; the update window reads the reason from the status.
                            self.updater.state = {"state": "error", "error": str(error)}
                    break
            finally:
                if self.idle_task is me:  # A cancelled or replaced wait must not clear the one that runs now.
                    self.idle_task = None
                    self.updater.waiting = False

        self.idle_task = asyncio.create_task(watch())

    def stop_waiting(self) -> None:
        self.updater.waiting = False
        task, self.idle_task = self.idle_task, None
        if task is not None and task is not asyncio.current_task():
            task.cancel()

    async def stop(self) -> None:
        self.stop_waiting()
        if self.task is not None:
            self.task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.task
            self.task = None


def install(
    app: FastAPI,
    root: Path,
    home: Path,
    *,
    authorize: Callable[[Request], None],
    track: Callable[[], str] | None = None,
    busy: Callable[[], Any] | None = None,
) -> Checker:
    checker = Checker(updates.Updater(root, home, track=track))
    # The tray's close-for-setup reads it (tray.own_update): no Windows box for this host's own update.
    app.state.updater = checker.updater

    async def working() -> bool:
        """A reply, an OpenCode task or other work a restart would stop (web.py's tray_busy). No way to ask
        at all (no probe) counts as none: the restart then closes Foldmate as the person asked. A probe that
        fails counts as busy (1.1.34, B1134-01): the restart waits and asks again, never restarts on a guess."""
        if busy is None:
            return False
        try:
            return bool(await busy())
        except Exception:
            return True

    @app.get("/api/updates")
    async def update_status(request: Request) -> dict[str, Any]:
        authorize(request)
        return checker.updater.view()

    @app.post("/api/updates/check")
    async def update_check(request: Request) -> dict[str, Any]:
        authorize(request)
        updater = checker.updater
        if time.monotonic() - checker.last < 10 and checker.track == updater.track():
            return updater.view()  # A double click doesn't check twice; a changed channel does (1.1.77).
        if updater.state.get("state") in {"downloading", "preparing"}:
            if not updater.unwanted():
                return updater.view()  # 1.1.77: the download holds the lock until it ends.
            await updater.cancel()  # A beta, and beta updates were just turned off: the check below drops it.
        return await checker.check()

    @app.post("/api/updates/download")
    async def update_download(request: Request) -> dict[str, Any]:
        authorize(request)
        try:
            async with checker.lock:
                return await checker.updater.download()
        except updates.UpdateError as error:
            raise HTTPException(409, str(error)) from None

    @app.post("/api/updates/cancel")
    async def update_cancel(request: Request) -> dict[str, Any]:
        """Stop a download in progress; its partial file is removed (325). Outside the lock:
        the download holds it for as long as it runs."""
        authorize(request)
        return await checker.updater.cancel()

    @app.post("/api/updates/restart")
    async def update_restart(request: Request) -> dict[str, Any]:
        """Installed Foldmate: start the verified installer, which closes and reopens Foldmate.
        1.1.34 (the owner, 2026-11-13: "a hidden janky dialog box beneath the window"): when work is running the
        answer is asked here, in the update sheet, never in a Windows box later: ``{"ask": "busy"}`` comes back
        and nothing starts. ``{"force": true}`` restarts anyway (the work stops, as the sheet says);
        ``{"when_idle": true}`` restarts once the work has finished; ``{"when_idle": false}`` stops waiting."""
        authorize(request)
        choice: Any = None
        with contextlib.suppress(Exception):
            choice = await request.json()
        if not isinstance(choice, dict):
            choice = {}
        updater = checker.updater
        if choice.get("when_idle") is False:
            checker.stop_waiting()
            return updater.view()
        try:
            async with checker.lock:
                if (
                    updater.state.get("state") == "ready"
                    and choice.get("force") is not True
                    and await working()
                ):
                    if choice.get("when_idle") is True:
                        checker.wait_for_idle(working)
                        return updater.view()
                    return updater.view() | {"ask": "busy"}
                checker.stop_waiting()
                return updater.restart()
        except updates.UpdateError as error:
            raise HTTPException(409, str(error)) from None

    return checker
