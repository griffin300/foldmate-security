"""Routes for the lock password, locked chats, the startup lock (LOCKS, see bot_shell/locks.py)
and zero data retention (ZDR, bot_shell/zero_retention.py).
The person's own session and CSRF token, as every setting. The HTTP middleware (web.py) refuses
everything else while Foldmate waits for its startup password, and a closed locked chat's routes."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import FastAPI, Request

from bot_shell import folders, i18n, imagine_vault, locks, zero_retention
from bot_shell.store import StateError, Store


def install(
    app: FastAPI,
    store: Store,
    view: locks.Locks,
    *,
    authorize: Callable[[Request], None],
    body: Callable[[Request], Awaitable[dict[str, Any]]],
) -> None:
    def settings() -> dict[str, Any]:
        return {
            "password": locks.has_password(store),
            "startup": locks.startup(store),
            # Hide locked companions: a hidden companion's chats are not counted (the count would tell they exist).
            "locked_chats": len(locks.locked_ids(store) - locks.hidden_threads(store)),
            "options": locks.options(store),  # LOCKS: idle_minutes and on_switch (locks.py).
        }

    # ---- the startup lock (these answer while Foldmate waits for its password) ----
    @app.get("/api/app-lock")
    async def app_lock(request: Request) -> dict[str, Any]:
        authorize(request)
        return {"locked": view.app_locked()}

    @app.post("/api/app-lock/unlock")
    async def app_unlock(request: Request) -> dict[str, Any]:
        authorize(request)
        await asyncio.to_thread(view.open_app, (await body(request)).get("password"))
        return {"locked": False}

    @app.post("/api/app-lock/recover")
    async def app_recover(request: Request) -> dict[str, Any]:
        """A forgotten password: the recovery code sets a new one (and shows the next code)."""
        authorize(request)
        data = await body(request)

        def recover() -> str:
            view.check(data.get("code"), recovery=True)
            code = locks.recover(store, data.get("code"), data.get("password"))
            view.open_app(data.get("password"))
            return code

        return {"locked": False, "recovery": await asyncio.to_thread(recover)}

    # ---- the settings ----
    @app.get("/api/locks")
    async def get_locks(request: Request) -> dict[str, Any]:
        authorize(request)
        return settings()

    @app.post("/api/locks/password")
    async def set_password(request: Request) -> dict[str, Any]:
        """A new lock password; with one already set, the current one first."""
        authorize(request)
        data = await body(request)

        def change() -> str:
            if locks.has_password(store):
                view.check(data.get("current"))
            return locks.set_password(store, data.get("password"), data.get("current"))

        code = await asyncio.to_thread(change)
        return settings() | {"recovery": code}

    @app.post("/api/locks/password/remove")
    async def remove_password(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)

        def remove() -> None:
            view.check(data.get("current"))
            locks.remove_password(store, data.get("current"))

        await asyncio.to_thread(remove)
        view.close_all()
        return settings()

    @app.post("/api/locks/startup")
    async def set_startup(request: Request) -> dict[str, Any]:
        """Ask for the password when Foldmate starts (off by default); the password either way."""
        authorize(request)
        data = await body(request)
        await asyncio.to_thread(view.check, data.get("password"))
        locks.set_startup(store, data.get("on"))
        view.app_open = True  # This run is already open: the next start asks.
        return settings()

    # ---- Hide locked companions (the owner, 2026-11-14: "no way to see amount of locked companions without
    # entering password off by default") ----
    @app.post("/api/companions/hide-locked")
    async def hide_locked(request: Request) -> dict[str, Any]:
        """The switch (off by default). Turning it off shows that locked companions exist, so it takes the lock
        password, with its waits, when one is set."""
        authorize(request)
        data = await body(request)
        if not isinstance(data, dict) or set(data) - {"on", "password"} or type(data.get("on")) is not bool:
            raise StateError("Choose on or off")

        def change() -> None:
            if not data["on"] and locks.hide_on(store) and locks.has_password(store):
                view.check(data.get("password"))
            locks.set_hide(store, data["on"])

        await asyncio.to_thread(change)
        return {"on": data["on"]}

    @app.post("/api/companions/hidden")
    async def open_hidden(request: Request) -> dict[str, Any]:
        """The Companions window's Hidden tab: the lock password opens it and every locked companion for this run.
        The same answer whether any companion is locked or none."""
        authorize(request)
        data = await body(request)
        if not isinstance(data, dict) or set(data) - {"password"}:
            raise StateError("Type the lock password")
        await asyncio.to_thread(view.open_hidden, data.get("password"))
        return {"open": True}

    @app.post("/api/locks/close")
    async def close_open(request: Request) -> dict[str, Any]:
        """Lock again every locked chat opened in this run."""
        authorize(request)
        view.close_all()
        return settings()

    @app.post("/api/locks/options")
    async def set_lock_options(request: Request) -> dict[str, Any]:
        """The two lock options (idle_minutes, on_switch). The lock password first, for every change:
        turning an option off weakens the lock too."""
        authorize(request)
        data = await body(request)

        def change() -> None:
            vault = imagine_vault.VAULTS.get(store)
            if locks.has_password(store):
                view.check(data.get("password"))
            elif vault is not None and vault.has_password():  # Only Private is locked: Imagine's own password.
                vault.check(data.get("password"))
            else:
                raise i18n.error(StateError, "locks.options_need_password", "Set a password first.")
            locks.set_options(
                store,
                {"idle_minutes": data.get("idle_minutes"), "on_switch": data.get("on_switch")},
            )

        await asyncio.to_thread(change)
        return settings()

    @app.post("/api/locks/left")
    async def left_chat(request: Request) -> dict[str, Any]:
        """The page selected another chat, or none ("to": null): the on-switch option (Locks.left).
        An unknown id changes nothing and is never an error."""
        authorize(request)
        data = await body(request)
        await asyncio.to_thread(view.left, data.get("thread"), data.get("to"))
        return settings()

    # ---- zero data retention (ZDR, bot_shell/zero_retention.py) ----
    @app.get("/api/zero-retention")
    async def get_zero_retention(request: Request) -> dict[str, Any]:
        authorize(request)
        return zero_retention.view(store)

    @app.post("/api/zero-retention")
    async def set_zero_retention(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        if set(data) != {"on"}:
            raise StateError("Choose on or off")
        zero_retention.set_on(store, data["on"])
        return zero_retention.view(store)

    # ---- one chat ----
    @app.post("/api/threads/{thread}/lock")
    async def lock_chat(thread: str, request: Request) -> dict[str, Any]:
        authorize(request)
        locks.lock_chat(store, thread)
        view.close_chat(thread)
        return {"locked": True}

    @app.post("/api/threads/{thread}/unlock")
    async def unlock_chat(thread: str, request: Request) -> dict[str, Any]:
        """Open a locked chat for this run, or with "remove": true take its lock off."""
        authorize(request)
        data = await body(request)
        if set(data) - {"password", "remove"}:
            raise StateError("Type the lock password")
        await asyncio.to_thread(view.open_chat, thread, data.get("password"))
        if data.get("remove") is True:
            locks.unlock_chat(store, thread)
        return {"locked": locks.locked(store, thread), "open": True}

    # ---- one folder (LOCKS: a locked folder covers the chats inside it, at any depth) ----
    def known(identifier: str) -> str:
        if not folders.FOLDER_ID.fullmatch(identifier):
            raise StateError("That folder no longer exists")
        return identifier

    @app.post("/api/folders/{folder}/lock")
    async def lock_folder(folder: str, request: Request) -> dict[str, Any]:
        """Lock a folder (Lock folder, or Lock now): it closes with the chats inside it."""
        authorize(request)
        locks.lock_folder(store, known(folder))
        view.close_folder(folder)
        return {"locked": True, "folders": locks.folder_listing(store)}

    @app.post("/api/folders/{folder}/unlock")
    async def unlock_folder(folder: str, request: Request) -> dict[str, Any]:
        """Open a locked folder for this run; with "remove": true take its lock off."""
        authorize(request)
        data = await body(request)
        if set(data) - {"password", "remove"}:
            raise StateError("Type the lock password")
        await asyncio.to_thread(view.open_folder, known(folder), data.get("password"))
        if data.get("remove") is True:
            locks.unlock_folder(store, known(folder))
        return {"open": True, "folders": locks.folder_listing(store)}
