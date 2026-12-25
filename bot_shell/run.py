"""Single-instance Windows host; weights load only through explicit model controls."""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import sqlite3
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

import uvicorn

from bot_shell import lazy_routes  # noqa: F401  -- before the first FastAPI import below: see its docstring.
from app.logging_config import configure_logging
from bot_shell import (
    chat_web,
    cloud_transport,
    container_engine,
    engine_automove,
    engine_idle,
    engine_offline,
    engine_service,
    engine_update,
    kept_copy,
    loopback_http,
    model_feed,
    quit_signal,
    research_route,
    state_folder,
    steady_accept,
    updates,
    web_stack,
    zen_list,
)
from bot_shell.analysis_tools import AnalysisTools
from bot_shell.code_checkers import CodeCheckers
from bot_shell.coding_service import CodingService
from bot_shell.desktop import LAYOUT
from bot_shell.desktop_service import Desktop
from bot_shell.developer_api import DEVELOPER_PORT
from bot_shell.domain_service import Domains
from bot_shell.domain_vault import Vault
from bot_shell.folder_picker import pick_folder
from bot_shell.image_artifacts import ImageArtifacts
from bot_shell.kv_disk import KvDisk
from bot_shell.manager import Manager
from bot_shell.model_controls import ModelControls
from bot_shell.model_library import ModelLibrary
from bot_shell.native_guard import NativeGuard
from bot_shell.private_link import TOR_FILES, KeyFile, PrivateLink
from bot_shell.profiles import Profiles, safe_path
from bot_shell.recovery import Recovery
from bot_shell.remote_access import Gateway, RemoteStore
from bot_shell.router import InferenceQueue
from bot_shell import browser_native, start_gc
from bot_shell.secure_store import EncryptedStore, atomic_write, dpapi, local_key
from bot_shell.startup import Startup
from bot_shell.store import StateError
from bot_shell.tray import SETUP, Tray, close_after_quit
from bot_shell.version import RELEASE
from bot_shell.web import PORT, create_app
from local_llama import vc_runtime
from local_llama.runtime import ROOT, WORK, process_identity

if TYPE_CHECKING:
    from bot_shell.assist_shell import Attached

HOME = LAYOUT.data
# Mac step 3 (batch 295): the host on macOS. Tests patch PLATFORM and OWNER, never
# sys.platform. What macOS doesn't have yet is off there: Foldmate's engine and web stack,
# the coding container, computer use, the phone link, one-click startup, updates, the tray.
PLATFORM = sys.platform


def owner() -> int:
    return int(os.getuid())  # type: ignore[attr-defined,unused-ignore]  # POSIX only


OWNER: Callable[[], int] = owner


def mac() -> bool:
    return PLATFORM == "darwin"


def serve(
    store: EncryptedStore,
    launch_key: str,
    *,
    coding: CodingService | None = None,
    manager: Manager | None = None,
    port: int = PORT,
    force_exit: Callable[[], None] | None = None,
    recovery: Recovery | None = None,
    images: ImageArtifacts | None = None,
    domains: Domains | None = None,
    key_file: Path | None = None,
    tray: bool = False,
    engine_fallback: bool = False,
    kv_disk: KvDisk | None = None,
) -> None:
    """Owned host entry point. Force-exit is supplied only by standalone processes.

    key_file, given only by the installed host, receives each next single-use launch key;
    that host also runs one-click startup (bot_shell/startup.py). ``tray`` adds the
    notification-area icon (bot_shell/tray.py); only run() asks for it, never a fixture.
    ``engine_fallback``: run() claimed this new profile for Foldmate's engine at this launch,
    so Docker Desktop is its fallback if that engine can't be set up (Startup.fall_back).
    """
    # A crash of this host, or of anything it starts, leaves no file with its memory (local_llama/engine_dumps.py, 1.1.77).
    vc_runtime.quiet_loader()
    steady_accept.install()  # Before anything here listens (1.1.77).
    watchdog: threading.Timer | None = None
    assisted: Attached | None = None
    icon: Tray | None = None  # Set below; the watchdog may fire before it is.

    def forced() -> None:
        if force_exit is not None:
            if icon is not None:
                # TWOICONS (1.1.70): os._exit skips the icon's own removal (its window's WM_DESTROY), and Windows then
                # keeps a dead icon beside the next host's: the owner's "two icons". On its own thread, waited for 2 s at
                # most (the 1.1.70 review): a hung taskbar must never hold the exit this watchdog exists to force.
                remover = threading.Thread(target=icon.remove_icon, name="tray-remove", daemon=True)
                remover.start()
                remover.join(2.0)
            overlay_then_exit(assisted, force_exit)

    def request_shutdown() -> None:
        nonlocal watchdog
        server.should_exit = True
        if force_exit is not None and watchdog is None:
            watchdog = threading.Timer(10, forced)
            watchdog.daemon = True
            watchdog.start()

    full = manager is None and not (recovery and recovery.recovery_only)
    # Paired-phone trust sits beside the profile, outside chat backups. Off until turned on.
    remote = RemoteStore(store.path.parent / "remote-access.dpapi") if full and not mac() else None
    # The phone's private link (no account; private_link.py): Foldmate's own Tor and an onion
    # address. Offered only once a Tor bundle is pinned in TOR_FILES; off until turned on.
    private_link = (
        PrivateLink(
            HOME / "private-link",
            HOME / "private-link" / "tor",
            KeyFile(store.path.parent / "private-link.dpapi"),
        )
        if remote is not None and TOR_FILES
        else None
    )
    if coding is not None:
        # OpenCode on this PC runs commands as the person: Foldmate's own files they could change
        # are checked around each of its turns (native_guard.py).
        coding.native_guard = NativeGuard(
            {
                "the profile key": store.path.parent / "state-key.dpapi",
                "the private link's key": store.path.parent / "private-link.dpapi",
            },
            remote,
        )
    models = ModelControls(store) if full else None
    # The container engine: Docker Desktop, or Foldmate's own when the setting says so
    # (engine_service.setting; nothing sets it before phase 7). Chosen once, at the start.
    engine = (
        engine_service.setting(store) if full and key_file is not None and not mac() else "docker"
    )
    container_engine.choose(engine)
    # One-click startup: Docker, the private web service, OpenCode and the last model, in the
    # background. The installed host only (key_file), never a test fixture.
    if models is not None and key_file is not None:
        # The last model no longer loads by itself unless chosen (the user, 2026-10-06): a
        # profile saved before holds an explicit true, set to off once, before startup reads it.
        # A damaged preferences row never stops Foldmate opening (it retries next start).
        try:
            chat_web.startup_model_off_once(store)
        except (OSError, ValueError, sqlite3.Error):
            pass
        # The engine's idle time moves from an old explicit 10 minutes to Auto, once (IDLERESET, 1.1.72), the same way.
        try:
            chat_web.startup_engine_idle_once(store)
        except (OSError, ValueError, sqlite3.Error):
            pass
        # The Code tab's sidebar: a stored open that was only 1.1.71's default is removed, once (SIDERESET, 1.1.72).
        try:
            chat_web.startup_sidebar_default_once(store)
        except (OSError, ValueError, sqlite3.Error):
            pass
    startup = (
        Startup(
            # This checkout, or a packaged Foldmate's own stack folder: asked once (1.1.77), each time checks every file of it.
            stack := web_stack.root(),
            models,
            lambda: chat_web.ui_preferences(store),
            coder=coding is not None,
            engine=engine_service.EngineService(stack) if engine == "foldmate" else None,
            # W624: the engine's last use across Quit (the launch rule, engine_idle).
            # This and the memory below are read only with Foldmate's engine in use, which a move in this run turns on
            # too (Startup.attach_engine).
            last_use=lambda: engine_idle.read_last_use(store),
            remember_use=lambda at: engine_idle.write_last_use(store, at),
            # Chunk three: the engine stops, unused, only when this PC is short of memory (engine_idle AUTO).
            memory=engine_idle.pc_memory,
            route=lambda: research_route.route_for(store, "search_web"),
            over_tor=lambda: research_route.tor_chosen(store),
            web_data=WORK,  # NATIVEWEB (1.1.77): web research as a program of this PC.
            # The installer's engine setup, finished here after its restart (batch 287).
            offline=engine_offline.Offline if engine == "foldmate" else None,
            # The new images of an update the person took, after the app, in the background (1.1.77).
            engine_updates=engine_update.EngineUpdate if engine == "foldmate" else None,
            fallback=(
                (lambda code: engine_automove.fall_back(store, code))
                if engine == "foldmate" and engine_fallback
                else None
            ),
        )
        if models is not None and key_file is not None and not mac()
        else None
    )
    research_route.changed = startup.tor_changed if startup is not None else None
    desktop = Desktop(store, images) if full and not mac() else None
    if key_file is not None and not mac():
        # The signed model list (1.1.77): only the installed host has one. Read in a thread beside the rest of the start; the
        # app puts it into its tables before it answers anything (create_app's lifespan).
        model_feed.FEED = model_feed.Feed(HOME, updates.load_channel_quietly(ROOT), RELEASE, work=WORK)
        model_feed.FEED.begin()
    app = create_app(
        store,
        launch_key,
        coding=coding,
        manager=manager,
        request_shutdown=request_shutdown,
        recovery=recovery,
        images=images,
        domains=domains,
        models=models,
        library=ModelLibrary(WORK) if full else None,
        folder_picker=pick_folder if full else None,
        desktop=desktop,
        remote=remote,
        gateway=Gateway() if remote else None,
        developer_port=DEVELOPER_PORT if full else None,
        on_launch_key=(lambda key: atomic_write(key_file, dpapi(key.encode())))
        if key_file is not None
        else None,
        first_bot=key_file is not None,  # The installed host, never a fixture.
        startup=startup,
        updates_home=HOME if key_file is not None and not mac() else None,  # Its own updates.
        first_run=key_file is not None,  # Ready by itself on a fresh profile (first_run.py).
        strata_arrival=key_file is not None,  # Strata without a click (strata_arrival.py).
        voices_arrive=key_file is not None,  # Foldmate's own voices, the same way (voice_default.py).
        old_copies_go=key_file is not None,  # What 1.1.76 left on the drive goes, once (local_llama/old_chats.py).
        terms_gate=key_file is not None,  # The click-to-accept terms' first-launch sheet (terms.py).
        analysis=AnalysisTools() if full and coding is not None else None,
        sandbox=full,  # RUNCODE (1.1.59): Python in a sealed sandbox in Chat (code_run.py).
        questions=full,  # ASKCARD (1.1.59): a question with choices in Chat (ask_person.py).
        checkers=CodeCheckers() if full and coding is not None else None,
        downloads_through_tor=False,  # Direct unless the person turns Tor on (Models).
        private_link=private_link,
        # 0.5's automatic move to Foldmate's engine, with startup (the installed host only).
        engine_auto_move=startup is not None,
        kv_disk=kv_disk,
        # The Code tab's model menu reads OpenCode Zen's current free models (the installed host).
        zen_reader=zen_list.read_free_ids if key_file is not None else None,
        cloud_lists=key_file is not None,  # Imagine's cloud models read their public lists (the installed host only).
        # What is known of new cloud models, once a day while a provider is set up (cloud_lists.py; the same host).
        cloud_public=cloud_transport.read_public if key_file is not None else None,
        # 1.2: the window's own key for the person's browser (browser_native.py), kept beside the launch key.
        shell_key=browser_native.shell_key(key_file.parent, dpapi, atomic_write)
        if key_file is not None
        else None,
    )
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            access_log=False,
            proxy_headers=False,
            log_level="warning",
            timeout_graceful_shutdown=5,
            # No WebSocket routes here (W659): uvicorn's default loads the websockets library
            # anyway (about 40 ms of each start, and its DeprecationWarnings), and an upgrade
            # request is refused instead. developer_api.py and model_gateway.py do the same.
            ws="none",
        )
    )
    if key_file is not None and getattr(sys, "frozen", False) and not mac():
        # The installed host (launch_check): clear its launch marker once the server has
        # started, then re-hash its own bundle once in the background.
        from bot_shell import launch_check

        home = launch_check.installed_home()
        if home is not None:
            launch_check.after_start(lambda: server.started, Path(sys.executable).parent, home)
            # Its own old versions go in the background once this one has proven itself (1.1.77).
            from bot_shell import imagine_mcp, version_tidy

            version_tidy.begin(lambda: server.started, lambda: [entry["created"] for entry in imagine_mcp.clients_saved(store)])
            # Its own sign-in entry, if on, follows an update to this version (sign_in_start).
            from bot_shell import sign_in_start

            with contextlib.suppress(OSError):
                sign_in_start.refresh()
    icon = Tray.for_app(app) if tray else None
    if icon is not None:
        # QUITNOW (1.1.43): Quit closes the app windows and removes the tray icon at once (web.py quit_started);
        # the host finishes its stop steps without anything on screen, then exits as before.
        app.state.quit_now = lambda: threading.Thread(  # type: ignore[attr-defined]
            target=close_at_quit, args=(icon,), name="foldmate-quit-now", daemon=True
        ).start()
        # The installer's close, and "Restart to update": the windows, not the icon.
        app.state.close_windows = lambda: threading.Thread(  # type: ignore[attr-defined]
            target=close_at_quit, name="foldmate-close-windows", daemon=True
        ).start()
    if tray:
        notifications(app)
    if icon is not None and desktop is not None:
        # The "Foldmate is using this PC" pill shows while desktop control acts (tray.py).
        desktop.listen_pill(icon.desktop_activity)  # Only while it drives the mouse or keyboard (1.1.42).
    assisted = assist_windows(app, icon, desktop) if tray and key_file is not None else None
    # The installer, uninstaller and "Restart to update" ask this host to quit
    # (quit_signal.py): the tray's Exit for setup, asking first only when work is running.
    closing = quit_signal.Listener(HOME, lambda: icon.choose(SETUP)) if icon is not None else None
    # The shared TLS context (about 0.27 s, the GIL released) is built aside while the server
    # starts, not on the event loop by the first model request or relay look (W610).
    threading.Thread(target=loopback_http.tls, daemon=True).start()
    try:
        if icon is not None:
            icon.start()
        if closing is not None:
            closing.start()
        server.run()
    finally:
        if closing is not None:
            closing.stop()
        if assisted is not None:
            assisted.stop()  # The shortcut, the hook process and the overlay go with the host.
        if icon is not None:
            icon.stop()  # After Lock & stop (from the window or the tray), the icon goes too.
            close_after_quit(app)  # After Quit, Foldmate's app windows close too.
        if watchdog:
            watchdog.cancel()


def close_at_quit(icon: Tray | None = None, close: Callable[[str], int] | None = None) -> None:
    """QUITNOW: the tray icon goes and Foldmate's app windows are asked to close (WM_CLOSE, as their own close
    button), the moment Quit begins. Nothing waits for the stop steps; nothing here can stop them."""
    with contextlib.suppress(Exception):  # First: the host waits a blink for the windows' last words (kept_drafts.py).
        from bot_shell.tray import close_app_windows, window_path

        (close or close_app_windows)(window_path())
    if icon is not None:
        with contextlib.suppress(Exception):
            icon.stop()


def overlay_then_exit(assisted: Attached | None, force_exit: Callable[[], None]) -> None:
    """The watchdog: the close ran past 10 s. Assist's overlay ends first (nothing unsaved in
    it): left behind, it outlives this host by up to a minute, and an update's restart waits for
    it (W554: 10 s of the 27-s window when the engine stops, in the VM). Then the exit."""
    if assisted is not None:
        with contextlib.suppress(Exception):
            if assisted.keeper is not None:
                assisted.keeper.stopping.set()  # Nothing starts it again meanwhile.
            assisted.overlay.stop()
    force_exit()


def assist_windows(app: object, icon: Tray | None, desktop: Desktop | None) -> Attached | None:
    """Foldmate Assist's Windows side (batch 289, bot_shell/assist_shell.py), in the installed
    host only: the shortcut, the Explorer menu (an installed tree only), the overlay and the
    optional Alt+right-click hook. Assist never stops Foldmate opening."""
    assist = getattr(app.state, "assist", None)  # type: ignore[attr-defined]
    if assist is None or os.name != "nt":
        return None
    from bot_shell import assist_shell
    from bot_shell.desktop_paths import installed_base
    from bot_shell.tray import open_app_window
    from bot_shell.web import ORIGIN

    try:
        installed = installed_base() is not None
    except RuntimeError:
        installed = False
    launcher = str(Path(sys.executable).with_name("LocalBot.exe")) if installed else None
    try:
        return assist_shell.attach(
            app,
            assist,
            origin=ORIGIN,
            home=HOME,
            launcher=launcher,
            icon=icon,
            desktop=desktop,
            raise_window=lambda: threading.Thread(target=open_app_window, daemon=True).start(),
        )
    except Exception:
        return None


def notifications(app: object) -> None:
    """Foldmate's own Windows notifications (bot_shell/toast.py), in the installed host only. Its
    app identity is registered on the first toast. A click (on a Windows pool thread) only notes
    the conversation and brings the window forward; the page asks which when it gets focus."""
    import contextlib

    from bot_shell import toast
    from bot_shell.tray import open_app_window

    def clicked(thread: str) -> None:
        opens = getattr(app.state, "opens_for", None)  # type: ignore[attr-defined]
        if opens is None or not opens(thread):  # 1.1.77: what is ready opens its own part (work_notice.py), else a chat.
            app.state.open_thread = thread  # type: ignore[attr-defined]
        threading.Thread(target=open_app_window, daemon=True).start()

    with contextlib.suppress(OSError, ImportError):  # The page then uses the browser's own.
        app.state.toasts = toast.Toasts(clicked)  # type: ignore[attr-defined]


def restrict_directory(directory: Path) -> bool:
    """Protect this application's NEW state directory, never alter parent ACLs
    (bot_shell/state_folder.py; this host's platform and owner)."""
    return state_folder.restrict(directory, mac=mac(), owner=OWNER, host=True)


def lock_lease(lease: Any) -> None:
    """One host per profile, held for the run: Windows' byte lock, or flock on macOS."""
    if mac():
        import fcntl

        fcntl.flock(lease.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)  # type: ignore[attr-defined,unused-ignore]
        return
    import msvcrt

    msvcrt.locking(lease.fileno(), msvcrt.LK_NBLCK, 1)


def unlock_lease(lease: Any) -> None:
    if mac():
        import fcntl

        fcntl.flock(lease.fileno(), fcntl.LOCK_UN)  # type: ignore[attr-defined,unused-ignore]
        return
    import msvcrt

    msvcrt.locking(lease.fileno(), msvcrt.LK_UNLCK, 1)


def open_profile(home: Path) -> tuple[EncryptedStore, bytes, bool]:
    """Keep unreadable originals untouched; expose only recovery from a fresh host."""
    try:
        Profiles(home).mend()
        root = Profiles(home).active_directory()
        safe_path(root, "state-key.dpapi")
        safe_path(root, "state.enc")
        key = local_key(root)
        return kept_copy.open_or_kept(root / "state.enc", key), key, False
    except (StateError, OSError, sqlite3.Error):
        # A nonpersistent random key protects this empty recovery UI's incidental
        # host state. It is never offered as a new conversation profile.
        key = secrets.token_bytes(32)
        root = safe_path(home, "recovery-runtime/" + secrets.token_hex(16))
        return EncryptedStore(root / "state.enc", key), key, True


def run() -> None:
    start_gc.hold()  # Already held, from before the imports, in the packaged host (desktop_entry).
    try:
        run_host()
    finally:
        start_gc.release()  # The lifespan did once the server was up; this is for a start that never got there.


def run_host() -> None:
    configure_logging("WARNING")
    owed = restrict_directory(HOME)
    with (HOME / "instance.lock").open("a+b") as lease:
        if lease.tell() == 0:
            lease.write(b"0")
            lease.flush()
        lease.seek(0)
        lock_lease(lease)
        if owed:
            state_folder.repair_later(HOME)  # Its permissions were right; the files inside get their pass in a moment.
        try:
            fresh = not engine_offline.profile_exists(HOME)
            store, key, recovery_only = open_profile(HOME)
            fresh = fresh and store.opened_from_copy is None
            keeper = None if recovery_only else kept_copy.Keeper(store)
            claimed = False
            if not recovery_only and not mac():
                # Everyone on Foldmate's engine (0.5): a profile made now, or one on a PC without
                # Docker Desktop, uses it. An existing one on Docker Desktop stays unset here; the
                # automatic move takes it over after startup (engine_web.EngineJobs.auto_move).
                with contextlib.suppress(OSError, sqlite3.Error, StateError, ValueError):
                    claimed = engine_offline.claim(store, fresh, engine_offline.docker_installed)
            # The coding container needs Foldmate's engine: not on macOS yet.
            coding = None if recovery_only or mac() else CodingService(store, key, InferenceQueue())
            recovery = Recovery(Profiles(HOME), store, key, recovery_only=recovery_only)
            launch_key = secrets.token_urlsafe(40)
            atomic_write(HOME / "launch-key.dpapi", dpapi(launch_key.encode()))
            identity = process_identity(os.getpid())
            atomic_write(HOME / "process.json", json.dumps(identity).encode())
            if keeper is not None:
                keeper.start()
            try:
                serve(
                    store,
                    launch_key,
                    coding=coding,
                    recovery=recovery,
                    images=None if recovery_only else ImageArtifacts(store, key),
                    # Keep chats on disk (kv_disk.py): the cache folder of this profile, if any.
                    kv_disk=None if recovery_only else KvDisk(store, key),
                    domains=None if recovery_only else Domains(store, Vault(store.path.parent)),
                    force_exit=lambda: os._exit(0),
                    key_file=HOME / "launch-key.dpapi",
                    tray=not mac(),  # The notification-area icon is Windows'.
                    # Claimed for Foldmate's engine just now, on a new profile: Docker Desktop
                    # stays its fallback at this launch (Startup.fall_back).
                    engine_fallback=fresh and claimed,
                )
            finally:
                kept_copy.close(store, keeper)
                if recovery_only:
                    safe_path(store.path.parent, "state.enc").unlink(missing_ok=True)
                    store.path.parent.rmdir()
        finally:
            lease.seek(0)
            unlock_lease(lease)


if __name__ == "__main__":
    run()
