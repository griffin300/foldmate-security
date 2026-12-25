"""Authenticated loopback chat shell. Not imported by or added to the search service."""

from __future__ import annotations

import asyncio
import contextlib
import functools
import hashlib
import json
import math
import secrets
import shutil
import sqlite3
import sys
import threading
import time
import weakref
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager, nullcontext, suppress
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from starlette.background import BackgroundTask

from app.domains.policy import ConnectorError
from app.model_hub.protocol import HubError
from bot_shell import browser_pause, pc_thinking, refusals
from bot_shell import sight as sight_module
from bot_shell import reply_shape  # 833/835: what a finished reply shows of its structured output.
from bot_shell import (
    account_plan,
    agents,
    agents_web,
    approval_modes,
    ask_person,
    auto_review,
    auto_titles,
    automation_chat,
    automations,
    bot_copy,
    bot_looks,
    browser_view_web,
    blender_connector,
    blender_web,
    canvas,
    canvas_web,
    code_run,
    code_terminal,
    code_undo,
    characters,
    characters_web,
    chat_files,
    companion_guard,
    companion_ledger,
    companion_rp,
    companion_scene,
    context_trim,
    chat_archive,
    chat_expiry,
    chat_export_all,
    chat_import,
    chat_presets,
    chat_rank,
    chat_reference,
    chat_schema,
    chat_thinking,
    chat_web,
    code_cloud,
    code_goal,
    code_goal_check,
    code_local,
    command_admin,
    command_log,
    compact_ahead,
    command_rules_web,
    command_view_web,
    container_engine,
    default_bot,
    desktop_timeline,
    diagrams,
    disk_floor,
    domain_web,
    engine_idle,
    engine_keeper,
    folder_talk,
    folders,
    google_drive,
    history,
    i18n,
    imagine_chat,
    job_followup,
    keep_awake,
    kept_drafts,
    links,
    late_re,
    lockdown,
    locks,
    locks_web,
    loopback_http,
    mail_tools,
    model_alias,
    model_feed,
    model_hub_client,
    imagine_storage,
    model_import,
    models_folder,
    notebooks,
    notebooks_web,
    notes_web,
    office_live,
    ollama_models,
    code_mode,
    kept_reply,
    late_titles,
    opencode_host,
    pc_test,
    picture_offer,
    pc_undo,
    pipeline_tools,
    preview_web,
    pro,
    pro_rooms,
    project_files,
    project_folders,
    project_open,
    prompt_warm,
    ranges,
    reasoning,
    recovery_access,
    remote_control,
    remote_web,
    research_route,
    room_records,
    saved_messages,
    saved_prompts,
    scan_chat,
    scene_fix,
    screen_share,
    screen_work,
    scan_world_web,
    screenshot_web,
    shared_memory,
    skills,
    speakers,
    take_back,
    team_brief,
    temporary_chats,
    timers,
    trace,
    usage_stats,
    wallet_browser,
    wallet_clipboard,
    wallet_import,
    wallet_menu,
    wallet_quick,
    wallet_session,
    wallet_web,
    workspaces,
    zen_models,
    zero_retention,
)
from bot_shell import documents as documents_module
from bot_shell import imagine_speak
from bot_shell import image_artifacts
from bot_shell import body_limits, imagine_characters, imagine_phonon, imagine_photo, imagine_speech_server, imagine_studio, imagine_voices
from bot_shell import camera_reactions, phone_live_camera, watch_together
from bot_shell import folder_picker as pickers
from bot_shell import fusion as fusion_module
from bot_shell import system_monitor
from bot_shell.activity import SPECIALISTS, Activity
from bot_shell.agents_web import SAVE_BODY as AGENT_SAVE
from bot_shell.analysis_tools import AnalysisTools
from bot_shell.automations_web import SAVE_BODY as AUTOMATION_SAVE
from bot_shell.cloud_models import CloudError, CloudModel, CloudModels, CloudVault, attachments_refused
from bot_shell.coding_service import NAMES as CODER_NAMES
from bot_shell.coding_service import CodingService
from bot_shell import context as context_index
from bot_shell.context import APPROVAL_WAIT, ContextError
from bot_shell.context import budget as context_budget
from bot_shell.decision_service import Decisions
from bot_shell.desktop import LAYOUT
from bot_shell.desktop_service import COMMAND_TOOLS as DESKTOP_COMMANDS
from bot_shell.desktop_service import HAND_OVER_SWEEP, TASK_NOT_OFFERED, Desktop
from bot_shell.desktop_service import NAMES as DESKTOP_NAMES
from bot_shell.developer_api import DeveloperApi, find_model, jit_choice
from bot_shell.developer_api import settings as saved_developer_settings
from bot_shell.dictation import DECODE_LIMIT as DICTATION_DECODE_FILE
from bot_shell.dictation import MAX_WAV as DICTATION_WAV
from bot_shell.dictation import Dictation
from bot_shell.documents import with_counts as with_document_counts
from bot_shell.domain_service import Domains
from bot_shell.embeddings_service import Embeddings
from bot_shell.image_artifacts import MADE_TITLE, PICTURE_TITLE, SHOWN_TITLE, ImageArtifacts, identity
from bot_shell.lazy_routes import LazyAPIRoute
from bot_shell.lifecycle import Lifecycle
from bot_shell.manager import NOTHING_CHANGED, Manager, ModelFailure, draft_reply, lean_context
from bot_shell.message_queue import FIRST_MODEL, MessageQueue
from bot_shell.model_controls import (
    RETRY_WITHOUT,
    AutoloadUnavailable,
    GpuMemoryBusyError,
    ModelControls,
    ModelLoadError,
    autoload_request,
    load_cancelled,
    sampling,
    saved_sampling,
    without_option,
)
from bot_shell.model_library import ModelLibrary
from bot_shell.native_api import NativeModels, NativeResearch
from bot_shell.native_chat import NativeChats
from bot_shell.opencode_host import VERSION as OPENCODE_VERSION
from bot_shell.owned_task import all_steps, finish
from bot_shell import page_files, start_gc
from bot_shell import imagine_queue, tray, work_notice
from bot_shell.recovery import Recovery
from bot_shell.remote_access import Gateway, RemoteStore, usable_bots
from bot_shell.retention import Retention, on_thread_gone
from bot_shell.router import PROMPT_ALLOWANCE, InferenceQueue, Router, browser_tools
from bot_shell.secure_store import EncryptedStore, StorageQuotaError, StorageWriteError
from bot_shell.skills_web import IMPORT_BODY as SKILL_IMPORT
from bot_shell.skills_web import SAVE_BODY as SKILL_SAVE
from bot_shell.startup import Startup, last_label
from bot_shell.store import DEFERRED, StateError, Store, encode
from bot_shell.version import RELEASE
from bot_shell.wallet import Wallet
from bot_shell.wallet_tools import WalletTools
from local_llama import hardware as local_hardware
from local_llama import load_estimate, model_fit, monitor, old_chats, runtimes, sensors
from local_llama import options as warm_options
from local_llama import runtime as local_runtime

PORT = LAYOUT.port
ORIGIN = f"http://127.0.0.1:{PORT}"
# 1.1.41 (the owner: "replies in companion still getting cut short"): a companion reply cut at its length limit (the
# window's end, measured on the real 27B: 11,667 tokens of thinking and words in a 16K window) is finished by the turn
# itself through Continue, at most this many times for one message; 1.1.40 did it only from a page that had the chat open.
COMPANION_FINISHES = 3
STEER_LOOK = 0.3  # 1.1.40: how often a waiting steer looks whether the reply is writing its words (steer_watch).
CHAT_LOCKED = "This chat is locked. Type the password for your chats to open it."  # As locks.Locks.refusal words it.
BROWSER_APPROVAL_SECONDS = 1800  # 1.1.77: how long the browser service keeps an approval (app/browser/approvals.py).
BROWSER_CLOSE_WAIT = 3.0  # 1.1.77: seconds a chat's deletion waits for its browser sessions to close, all together.
# 1.1.77: POSTs that only look something up for the person, wait on a file dialog or fetch Foldmate's own update or Microsoft's
# runtime (held open until all of it is here): they change no chat, bot or setting and ask the model nothing, so a model load never waits for
# one (require_idle). Backup and recovery still do.
LOOKUPS = frozenset(
    {
        "/api/model-hub/search",
        "/api/model-hub/readme",
        "/api/model-hub/inspect",
        "/api/pick-folder",
        "/api/models/import/pick",
        "/api/chats/import/pick",
        "/api/notebooks/pick-folder",
        "/api/imagine/video/pick",
        "/api/runtimes/check",
        "/api/runtimes/vc-runtime/install",
        "/api/updates/check",
        "/api/updates/download",
    }
)
AGENTS_TOAST = "imagine-agents"  # 1.1.77: the waiting outside agents' notification, where a chat's has its id (no chat has this one).
PHONE_RETRY_SECONDS = 20  # 1.1.21: a phone listener that isn't running is started again this often (keep_phone_listener).
# macOS (Mac step 3, batch 295): Windows-only features stay off there. Tests patch this.
PLATFORM = sys.platform
ASSETS = Path(__file__).parent / "ui"
# Makers' logos the model browser may show (bot_shell/ui/logos; Simple Icons 16.34.0, CC0).
MAKER_LOGOS = frozenset(
    {
        "baidu",
        "bytedance",
        "claude",
        "deepseek",
        "google",
        "googlegemini",
        "huggingface",
        "lg",
        "meta",
        "mistralai",
        "moonshotai",
        "nvidia",
        "qwen",
        "xiaomi",
    }
)
LIVE_STREAMS = 4  # Live views of one conversation at once (windows or tabs).
LIVE_SECONDS = 900  # A live stream ends after this; the page reconnects if still working.
# 1.1.67 (WEBSTEPS): the web calls a chat shows while they run (thread view running_web), and the one argument each row shows.
RUNNING_WEB = {"search_web": ("query",), "deep_research": ("question", "query"), "read_url": ("url",), "read_urls": ("urls",)}
# What a Stop says once an action was already sent (a running turn, or an approved action: 283).
STOPPED_AFTER_ACTION = (
    "Stopped. An action had already been sent; check its result before trying it again."
)
TOO_LARGE = i18n.text("app.request_too_large", "Request too large")  # 1.1.77: a body past its route's limit, in the page's language.
# 1.1.77: a page or a window from before Foldmate was started again, and a change while a backup is open.
SIGNED_OUT = i18n.text(
    "error.signed_out", "This window is no longer connected to Foldmate. Close it, then open Foldmate from its shortcut."
)
BACKUP_OPEN = i18n.text("backup.busy", "Another backup or restore is still running. Finish or cancel it first.")
BROWSER_SILENT = i18n.text(
    "error.browser_silent",
    "The private browser isn't answering, so nothing was done. Try again in a moment.",
)
TOO_LARGE = i18n.text("app.request_too_large", "Request too large")  # 1.1.77: a body past its route's limit, in the page's language.
STOPPED_AFTER_ACTION_SAID = i18n.text(
    "notice.stopped_after_action",
    "Stopped. An action had already been sent; check its result before trying it again.",
)
# A running command's output: at most one update this often per stream, the latest winning
# (a chatty command can print thousands of lines a second; Inspector, deploy 73 M1).
TERMINAL_EVERY = 0.15
# Opening a chat: events per request at most, and the bodies' size after which a request stops
# early (a tool result can be 384 KiB; 100 of them were already possible in one page).
OPEN_PAGE = 500
OPEN_PAGE_BYTES = 4 * 1024 * 1024
HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # BLOBMEDIA (1.1.46): blob: pictures and sounds are ones the page made itself from what it already holds (a voice
    # clip's preview, a natural voice played at another speed, Design's imported pictures, the browser's still picture);
    # 'self' never matched them, so all four were refused. Nothing from outside can be a blob: of this page.
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; form-action 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'",
}
# 1.1.22 (startup): the app's own scripts, styles, fonts and pictures may be kept by the window's cache and are asked
# for again each time ("no-cache"): the same file answers 304 with no body, so the window reuses what it already parsed
# and compiled instead of 2.9 MB of script on every start. Pages (HTML) and every /api answer stay "no-store".
STATIC_SUFFIXES = (".js", ".css", ".svg", ".png", ".webp", ".ico", ".woff2", ".webmanifest")


class BrowserSilent(StateError):
    """The private browser gave no answer (its service is down or restarting): nothing was decided there."""

    code = "browser_silent"  # The page: a card it can't read then still has its Deny.


def cacheable_asset(path: str) -> bool:
    return path.endswith(STATIC_SUFFIXES) and not path.startswith("/api/") and "/../" not in path


# Google's Picker page (google_drive.py, 2026-10-26): only its scripts, frames and pictures, and
# the referrer as this origin, which its API key is restricted to.
PICKER_CSP = (
    "default-src 'none'; script-src 'self' https://apis.google.com https://www.gstatic.com; "
    "style-src 'self' 'unsafe-inline' https://www.gstatic.com; "
    "frame-src https://docs.google.com https://drive.google.com https://accounts.google.com; "
    "connect-src 'self' https://www.googleapis.com https://content.googleapis.com; "
    "img-src 'self' data: https://*.googleusercontent.com https://ssl.gstatic.com https://www.gstatic.com; "
    "font-src https://fonts.gstatic.com; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
)
TRAY_RECENT_FRESH = 30.0  # Seconds the tray's Recent models stay as read (batch 340).
TRAY_QUITTING = "Foldmate is quitting, so its model is being unloaded."
MODEL_BUSY = "Foldmate is still working. Let that finish, then load or eject the model."
# The phone's Load my last model waits this long for a refusal at the load's start (the memory
# guardrail reads the GPU's counters first), then answers "loading" and the phone polls.
PHONE_LOAD_GRACE = 1.5


def terminal_delta(sent: str, value: str) -> dict[str, Any]:
    """The live terminal's change as the page applies it: an append; or, once the kept tail
    slides, characters dropped from the front and an append; else the whole text."""
    if sent and value.startswith(sent):
        return {"terminal_append": value[len(sent) :]}
    probe = value[:64]
    start = sent.find(probe) if probe else -1
    for _ in range(8):  # A few candidate starts, each one comparison.
        if start <= 0:
            break
        if value.startswith(sent[start:]):
            # The page's strings count UTF-16 units: an emoji is two (Inspector, deploy 75).
            units = len(sent[:start].encode("utf-16-le", "surrogatepass")) // 2
            return {"terminal_drop": units, "terminal_append": value[len(sent) - start :]}
        start = sent.find(probe, start + 1)
    return {"terminal": value}


def attachment_list(value: Any) -> list[dict[str, str]]:
    """At most five UTF-8 text files, about 40 KB in total, from the person's own chooser."""
    if not isinstance(value, list) or len(value) > 5:
        raise HTTPException(400, "Attach at most five text files")
    result, total = [], 0
    for item in value:
        if (
            not isinstance(item, dict)
            or set(item) != {"name", "text"}
            or not isinstance(item["name"], str)
            or not isinstance(item["text"], str)
            or not 1 <= len(item["name"]) <= 200
            or any(ord(c) < 32 for c in item["name"])
            or "\x00" in item["text"]
        ):
            raise HTTPException(400, "Attachments must be named text files")
        total += len(item["text"].encode())
        result.append({"name": item["name"], "text": item["text"]})
    if total > 40960:
        raise HTTPException(400, "Attached files are limited to about 40 KB of text in total")
    return result


# LOCAL3D review 1171-6: how long a released step-aside waits for the next agent run (words-to-3D's 3D job after its
# picture) before the chat model loads again.
PAUSE_LINGER = 8.0


def create_app(
    store: Store,
    launch_key: str,
    *,
    manager: Manager | None = None,
    cloud: CloudModels | None = None,
    coding: CodingService | None = None,
    request_shutdown: Callable[[], None] | None = None,
    recovery: Recovery | None = None,
    images: ImageArtifacts | None = None,
    domains: Domains | None = None,
    models: ModelControls | None = None,
    library: ModelLibrary | None = None,
    folder_picker: Callable[[str | None], str | None] | None = None,
    desktop: Desktop | None = None,
    remote: RemoteStore | None = None,
    gateway: Gateway | None = None,
    developer_port: int | None = None,
    on_launch_key: Callable[[str], None] | None = None,
    first_bot: bool = False,
    startup: Startup | None = None,
    updates_home: Path | None = None,
    first_run: bool = False,
    strata_arrival: bool = False,
    voices_arrive: bool = False,
    old_copies_go: bool = False,
    terms_gate: bool = False,
    analysis: AnalysisTools | None = None,
    checkers: Any = None,
    downloads_through_tor: bool = False,
    private_link: Any = None,
    engine_auto_move: bool = False,
    kv_disk: Any = None,
    zen_reader: Any = None,
    cloud_lists: bool = False,
    cloud_public: Any = None,
    shell_key: str | None = None,
    sandbox: bool = False,
    questions: bool = False,
) -> FastAPI:
    # engine_auto_move: the installed host only (run.serve), never a fixture: 0.5's automatic
    # move from Docker Desktop to Foldmate's engine runs after startup (engine_web.auto_move).
    intrinsic_history = manager is None
    # 1.2: the window's own key for the person's browser (browser_native.py); in memory only for a fixture.
    shell_bearer = shell_key or secrets.token_urlsafe(40)
    lockdown.load(store)  # Local-only lockdown, before anything connects (startup, listeners).
    code_local.load(store)  # The Code tab's own Local only (code_local.py): never lockdown's state.
    router = (
        manager.router
        if manager
        else Router(
            store,
            browser_tools(store)
            + history.tools(store)
            + timers.tools(store)  # 1.1.39: a stopwatch or countdown (timers.py), offered where timers.offered says.
            + scan_chat.tools(store)  # 1.1.60: scan_3d on a phone's 3D scan, where scan_chat.offered says.
            + canvas.tools(store)
            + notebooks.tools(store)  # NB1: offered while a notebook is attached (offered()).
            + agents_web.tools(store)  # queue_task: offered in agent threads only (offered()).
            + team_brief.tools(store)  # team_status: automations' conversations only (offered()).
            # 1.1.60: Blender on this PC (blender_connector.py): offered only while a pairing exists; the 3D view's
            # picture is held for this PC's own vision model, as a connected service's picture is.
            + [
                desktop.after_phone(tool) if desktop else tool
                for tool in blender_connector.tools(store, hold=images.hold_service if images is not None else None)
            ]
            + (coding.tools() if coding else []),
            coding.inference if coding else InferenceQueue(),
        )
    )
    if desktop:
        router.register_desktop(desktop.tools())
    # 1.1.39 (the owner: "use powershell upon the termination of timers or set times in stopwatches as it pleases without
    # asking in all access mode"): a timer's command runs through this router, in Full access only (timers.connect).
    timers.connect(store, router)
    # Office on this PC (OFFICEXL): Excel through COM, offered only while the person's switch is on.
    # A host created again on the same manager (a restart) keeps its registration.
    if not any(tool.family == "office" for tool in router.tools.values()):
        office_tools = office_live.OfficeTools(store).tools()
        router.register_office([desktop.after_phone(tool) for tool in office_tools] if desktop else office_tools)
    # Email (W560): mail_send and mail_draft, offered to a bot with Outlook or Gmail connected.
    # A host created again on the same manager keeps the registration, with this host's services.
    registered_mail = router.tools.get(mail_tools.SEND)
    mail = getattr(registered_mail.handler, "__self__", None) if registered_mail else None
    if not isinstance(mail, mail_tools.MailTools):
        mail = mail_tools.MailTools(store, domains)
        router.register_mail(mail.tools())
    else:
        mail.store, mail.domains = store, domains
    if desktop:
        desktop.mail_cards = mail.card  # Its cards ride the desktop approvals, as Office's do.

    # Copy password / Copy username (PWFILL): the host's one clipboard copy, cleared on a lock.
    wallet_copies = wallet_clipboard.Keeper()

    def wallet_event(owner: Wallet, event: str) -> None:
        """The Wallet's own events (round 06, W4): the hold follows them. An unlock also stops
        what runs on this PC: PC commands running now and PC command jobs, and OpenCode on this PC
        (decision 3, 2026-10-22). A lock also clears a copied value still on the clipboard."""
        wallet_session.follow(owner, event)
        if event == "lock":
            wallet_import.forget()  # A held import's passwords go with the lock.
        wallet_copies.on_wallet(event)
        quick = getattr(app.state, "wallet_quick", None)
        if quick is not None:
            quick.on_wallet(event)  # Ctrl+Alt+P's popup closes with a lock (PWQUICK).
        if event != "unlock":
            return
        if desktop is not None:
            desktop.stop_commands_now()
            desktop.command_jobs.stop_all_now()
        loop = getattr(app.state, "loop", None)
        if coding is not None and loop is not None:
            pause = coding.pause_native()
            try:
                asyncio.run_coroutine_threadsafe(pause, loop)
            except RuntimeError:  # The loop is closing: the next start refuses (native_coder).
                pause.close()

    # The Wallet: one per profile folder, read only once it is unlocked (wallet.py). Its tools come
    # with the desktop, which reads the browser's address bar for them.
    recovering = bool(recovery and recovery.recovery_only)
    wallet = None if recovering else wallet_web.open_wallet(store, listener=wallet_event)

    async def lock_wallet() -> None:
        """Quit: the Wallet locks, and its values go with it (the shutdown steps are awaited), and
        so does a copied value still on the clipboard."""
        if wallet is not None:
            wallet.lock()
        await asyncio.to_thread(wallet_copies.clear_now)

    wallet_tools = None
    wallet_fills = None
    if desktop is not None and wallet is not None:
        wallet_tools = WalletTools(store, desktop, wallet, codes=domains)  # MAILCODE: the person's own mail.
        router.register_wallet(wallet_tools.tools())
        # The person's own fill from the Alt+right-click menu (PWFILL): no model, no conversation.
        wallet_fills = wallet_menu.WalletMenu(
            desktop, wallet, loop=lambda: getattr(app.state, "loop", None)
        )
    if coding and router.inference is not coding.inference:
        raise StateError("Manager and coder must share one inference queue")
    manager = manager or Manager(store, router)
    # Keep chats on disk (kv_disk.py): the manager saves and restores around its turns; the models
    # tell it where the launch's cache folder is; Retention drops the cache of deleted chats.
    manager.kv = kv_disk
    if models is not None:
        models.kv_disk = kv_disk
    keeper: engine_keeper.EngineKeeper | None = None
    if models is not None:
        # Requests at once: every load tells the inference queue the slots and window, and with
        # several slots a model change waits for every running request (ModelControls.exclusive).
        models.inference = manager.router.inference
        if hasattr(models, "ran"):  # A test's stand-in may be less than ModelControls.
            # RECOVER (1.1.77): an engine that hangs, crashes or is ended is started again (engine_keeper.py).
            keeper = models.keeper = engine_keeper.EngineKeeper(
                models,
                hands_off=lambda: bool(
                    lifecycle.closing
                    or (recovery is not None and recovery.busy)
                    or ((testing := getattr(pc_tester, "task", None)) is not None and not testing.done())
                ),
            )
            keeper.on_back = lambda: manager.context_manager.invalidate_usage()
            keeper.changed = lambda: manager.live_signal.bump()
            # GOODSTART (1.1.77): a picture for a model with Vision off turns it on, or its text goes along (sight.py).
            manager.sight = sight_module.Sight(
                models, library=lambda: library, engines=lambda: getattr(app.state, "runtimes", None), hands_off=keeper.hands_off
            )
            manager.sight.before = lambda: manager.context_manager.invalidate_usage()
            manager.sight.changed = lambda: manager.live_signal.bump()
            manager.sight.on = lambda: setattr(manager.model, "vision", True)  # Known before the next measure reads it.
            if isinstance(getattr(models, "loaded_listeners", None), list):
                models.loaded_listeners.append(manager.sight.loaded)
        sync = getattr(models, "sync_slots", None)
        if callable(sync):
            sync()  # A server already running with several slots shares from the start.
    if first_bot and not (recovery and recovery.recovery_only):
        # A brand-new install starts with Jeff, who gets a new bot's default tools.
        default_bot.ensure(
            store, {t.name for t in router.tools.values() if t.family in {"browser", "history"}}
        )
    # OpenCode's own context use, for display only: kept apart from the manager's measured
    # usage, which decides document excerpts, the developer API's context length and when to
    # measure again (security review batch 3, L2).
    opencode_contexts: dict[str, dict[str, Any]] = {}
    if coding is not None:
        # OpenCode Zen's own model list (zen_list.read_free_ids): the installed host only, so a
        # test host never reaches opencode.ai (code_cloud_web.zen_view reads it).
        coding.zen_reader = zen_reader
        coding.on_text = lambda thread, text: manager.show_live(thread, text, "OpenCode")
        coding.on_output = manager.show_terminal  # The Code tab's terminal view.
        coding.on_plan = manager.show_plan  # The Code tab's Steps (code-sidebar.js); the page only, never stored.
        coding.on_stored = manager.mark_stored  # A new row: the page fetches it now (276).
        coding.model_busy = lambda: bool(models is not None and models.busy)  # Pre-warm (276).

        def opencode_usage(thread: str, used: int, size: int) -> None:
            """OpenCode's own context use, shown in the context ring for Code conversations: full
            where OpenCode compacts its session by itself (opencode_host.session_usage)."""
            usage = opencode_contexts
            if len(usage) >= 256 and thread not in usage:
                usage.pop(next(iter(usage)))
            usage[thread] = opencode_host.session_usage(used, size) | {
                "measured_at": time.time(),
                "scope": "opencode_session",
            }

        coding.on_usage = opencode_usage
        coding.on_speed = manager.show_stats  # CODEMETER: the live line's tokens and speed, step by step.

        def code_thinking(thread: str) -> tuple[dict[str, Any], bool]:
            """THINKSAME (the owner, 2026-11-21: "It should work the EXACT way as chat for reasoning in code tab"): a
            Code tab step thinks as a Chat reply in that conversation would: its own level, else the model's switch
            (the composer's thinking chip), as the loaded model's template offers them."""
            mark = chat_presets.TURN_THREAD.set(thread)
            try:
                kwargs = manager.model.template_kwargs()
            finally:
                chat_presets.TURN_THREAD.reset(mark)
            return kwargs, bool(reasoning.thinking(manager.model.template_controls, kwargs))

        coding.thinking = code_thinking

        def opencode_session_reset(thread: str) -> None:
            """A new OpenCode session for the conversation (/clear, a recovered one): the ring starts empty, and is
            not filled again from the old session's last reply."""
            opencode_contexts.pop(thread, None)
            context_seeded.add(thread)

        coding.on_session_reset = opencode_session_reset

        def opencode_cost(thread: str, amount: float, currency: str) -> None:
            """OpenCode's cost so far for its session, for the context ring's tooltip (W635). The entry
            exists once OpenCode has reported its usage, which it does first."""
            entry = opencode_contexts.get(thread)
            if entry is not None:
                entry["cost"] = {"amount": amount, "currency": currency}

        coding.on_cost = opencode_cost
    manager.model.generation_settings = saved_sampling(store)
    # Remembered per model; the options themselves come from the model's template. A chat's own
    # level (chat_thinking.py, 1.1.8) wins while the loaded model offers it; without one this is
    # exactly reasoning.saved(store, model), as before.
    # 1.2 (pc_thinking.py): once a turn has acted on the PC, its steps think at the PC level, never above this one.
    def thinking_level(model: Any) -> str | None:
        # 1.2 (camera_reactions.py, the review's M2 follow-up): a camera reaction's turn had its own small answer limit
        # (MAX_TOKENS); its thinking gets a budget of its own beyond it (model_sampling).
        turn = chat_presets.TURN_THREAD.get()
        if turn is not None and camera_reacting(turn):
            # 1.1.35: a companion's quiet moment thinks at the companions' effort (its own room: model_sampling).
            if quiet_turn(turn):
                if companion_scene.casual(store, turn):
                    # CASUALQUIET (1.1.69, the bug review's L2): a casual chat is plain chat (COMPCASUAL), so its quiet
                    # moment thinks at the chat's own level as its ordinary turns do. COMPCASUAL made thinking()
                    # answer None for a casual chat, which this line read as Off whatever the chat's level was.
                    return chat_thinking.preference(store, manager.model.template_controls, model)
                return companion_scene.thinking(store, turn, manager.model.template_controls) or "off"
            # 1.1.35 (the owner: "make it low thinking even on video reactions"): a reaction thinks at Low.
            ctl = manager.model.template_controls
            return companion_scene.level_offered(camera_reactions.REACT_THINKING, ctl) or "off"
        return pc_thinking.apply(
            chat_thinking.preference(store, manager.model.template_controls, model), manager.model.template_controls, model
        )

    manager.model.preference = thinking_level

    def wide_reserve() -> bool:
        # COMPROOM (1.1.69): a companion's own roleplay or story turn that thinks (not casual, not a quiet moment or a
        # reaction): context.budget keeps it up to half the window for thinking and its reply.
        turn = chat_presets.TURN_THREAD.get()
        if turn is None or camera_reacting(turn):
            return False
        if not companion_scene.own_chat(store, turn) or companion_scene.casual(store, turn):
            return False
        return companion_scene.thinking(store, turn, manager.model.template_controls) not in (None, "off")

    context_index.wide_reserve = wide_reserve
    # The paired phones' /api/infer jobs (remote_control.py), in memory only; both ways in share
    # them, and the PC's model chip shows which phone uses the model (never what it asked).
    remote_jobs = remote_control.Jobs()
    if desktop is not None:
        # A paired phone's view and control of this PC (screen_share.py, 1.1.8 W542): its own
        # helper; while a phone holds control the agent's desktop steps wait (desktop_service).
        screen = screen_share.ScreenShare(
            own_pids=screen_share.foldmate_pids,
            lockdown_active=lockdown.active,
            app_locked=lambda: bool(
                (view := locks.VIEWS.get(store)) is not None and view.app_locked()
            ),
        )
        screen.agent_lock = lambda: desktop.helper_lock
        screen.agent_mark = lambda: desktop.input_mark
        screen.on_release = desktop.handed_back
        screen.agent_yield = desktop.yield_to_phone  # TEXTBAR (1.1.77): a take stops the agent at once.
        screen.agent_resume = lambda: desktop.set_yield(False)
        # Updates numbered above any the last run sent (at most 100 a second; 1.1.13, W595): a phone whose screen
        # stayed open while Foldmate restarted acks only numbers above the newest it drew, so a run that counted
        # from 0 again was never acked, and its stream stopped once its window filled.
        screen.seq = int(time.time() * 100)
        desktop.screen = screen
    if images is not None:
        manager.image_reader = images.read  # Attachments and screenshots, this thread only.
    if desktop is not None:
        # desktop_visual: only while the turn's model is this PC's own vision model, and only on
        # a screenshot that model was given (the manager tells the desktop service).
        # A cloud conversation never (asked without building its model: only a turn does).
        desktop.visual_available = lambda thread: manager.sees_images() and not (
            manager.cloud is not None and manager.cloud.is_cloud(thread)
        )
        manager.on_images_used = desktop.acknowledge_images
        manager.calls_coming = desktop.expect_command  # WARMSHELL: a PowerShell ready while a command is written.
        manager.job_notice = desktop.job_notice  # A finished PC job's data line (FOLDMATE_JOB_NOTICE).
        manager.work_facts = desktop.work_facts  # WORKSTATE: a desktop call's facts for the note (FOLDMATE_WORK_STATE).
        desktop.describer = manager.describe_controls  # desktop_describe (FOLDMATE_DESCRIBE).
        desktop.command_views.changed = manager.mark_stored  # PSVIEW: a command's row appears, and goes, at once.
    if library:
        with store.db() as db:
            row = db.execute(
                "SELECT value FROM shell_meta WHERE key='model-hub-transport'"
            ).fetchone()
        # The person's saved choice; without one, the host's default: direct (the user's choice
        # on 2026-10-01, every host's default since the owner's order of 2026-10-25). Tor for
        # model, engine and package downloads is for those who turn it on. An unknown value keeps
        # Tor, the more private route. Web research has its own switch (research_route.py).
        library.tor = (
            {"tor": True, "direct": False}.get(row[0], True) if row else downloads_through_tor
        )
        model_hub_client.tor_chosen = lambda: library.tor
    if domains is not None:
        # MCP container packages follow the model-download switch (Tor or direct).
        domains.programs.images().tor = (lambda: library.tor) if library else (lambda: True)
        # A connected service's pictures: held in memory for this PC's own vision model only, never
        # for a cloud conversation (the rule desktop_visual follows too; manager.model_for).
        domains.hold_pictures = images.hold_service if images is not None else None
        if images is not None:
            # Text inside a service's picture is never scanned: while one is held, this PC's
            # model approves none of the conversation's steps (auto_review.py).
            held = images.holds_service
            approval_modes.not_reviewed(
                "service-pictures",
                lambda thread, name, args: "a connected service sent pictures in this chat"
                if held(thread)
                else None,
            )
        domains.visual_available = lambda thread: manager.sees_images() and not (
            manager.cloud is not None and manager.cloud.is_cloud(thread)
        )
    picking = asyncio.Lock()
    developer = (
        DeveloperApi(
            store,
            router.inference,
            port=developer_port,
            # Ollama's name for its blob, as installed_models lists it (review 355, F6).
            model_name=lambda: ollama_models.name_for(getattr(manager.model, "model_name", None))
            if manager
            else None,
            model_details=lambda: {
                "vision": bool(getattr(manager.model, "vision", False)),
                "context_length": next(
                    (
                        usage.get("capacity")
                        for usage in reversed(manager.context_manager.usage.values())
                        if isinstance(usage, dict)
                    ),
                    None,
                ),
            },
        )
        if developer_port is not None
        else None
    )
    # Embeddings, opt-in (batch 262; the user's choice on 2026-10-07): a second llama-server on
    # the processor, beside Foldmate's own chat model, off by default (embeddings_service.py).
    # Not on macOS yet (Mac step 3, batch 295): its server is Windows' build for now.
    embedding_service = (
        Embeddings(store, library) if models is not None and PLATFORM != "darwin" else None
    )
    if developer is not None:
        developer.embeddings = embedding_service
    # Decision models, opt-in (round 06, the user's decision 2026-10-23): one pinned model on the
    # processor for the Developer API's /v1/systemone and /v1/decisions (decision_service.py).
    decision_service = (
        Decisions(store, library) if models is not None and PLATFORM != "darwin" else None
    )
    if developer is not None:
        developer.decisions = decision_service
    manager.embeddings = embedding_service  # Documents' passages by meaning (262b).
    if embedding_service is not None:  # Any inference holds the background back (262d).
        embedding_service.idle.busy = manager.router.inference.busy
    measuring: set[str] = set()
    activity = Activity()
    manager.progress = activity.report
    if coding is not None:  # OpenCode's model retry and compaction, in the activity line (2.x).
        coding.on_retry = activity.retry
        coding.on_compaction = activity.compacting
        coding.on_thinking = activity.thinking  # Its model thinking (W561).
        coding.on_getting = activity.getting  # OpenCode itself on its way, under a first task (1.1.77).
    if desktop is not None:  # PCWAIT: a desktop step waiting while the person uses this PC, in the activity line.
        desktop.on_waiting = activity.waiting_for_person
    if domains:
        domains.attach(router)
    session_key, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    jobs: dict[str, asyncio.Task[None]] = {}
    deciding: set[str] = set()
    # Stops per conversation (batch 283, the fork's 282 audit S1). An approved desktop or browser
    # action runs inside its approval's request, not in jobs[thread], so Stop can't cancel it: it
    # finishes (a click can't be taken back), and a Stop that came meanwhile then ends the turn.
    stops: dict[str, int] = {}
    deleting_bots: set[str] = set()
    # 1.1.64 (B1162-306's residual): the newest stamped system prompt save kept per bot, so a save already sent can't
    # land after a newer one and write the older text back. In memory, as the conversation instructions' (chat_presets).
    kept_prompt: dict[str, int] = {}
    runtime_notices: dict[str, str] = {}
    # How each thread's latest turn ended ("answered", "approval", "failed", ...); read by
    # automations to show a run's result. In memory only, like the notices.
    turn_outcomes: dict[str, str] = {}
    retention = Retention(store, coding)  # coding: removes sessions of deleted conversations.
    retention.kv = kv_disk
    message_queue = MessageQueue(store)
    lifecycle = Lifecycle(store, router, coding, jobs, request_shutdown)
    # The Code tab's terminal (code_terminal.py): the person's own lines, in a child without the app's own settings.
    from bot_shell.desktop_service import command_environment  # noqa: PLC0415

    terminals = code_terminal.Terminals(environment=command_environment)
    if desktop is not None:
        # Managed PC command jobs are lifecycle work too: Lock & stop cancels and drains them.
        desktop.command_jobs.workers = lifecycle.workers
    mutations: set[asyncio.Task[Any]] = set()
    lookups: set[asyncio.Task[Any]] = set()  # Those of them that only look something up (LOOKUPS).
    recovery_only = bool(recovery and recovery.recovery_only)
    phone_app: FastAPI | None = None

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if isinstance(store, EncryptedStore):
            retention.sweep_unfinished()
        with store.maintenance() if isinstance(store, EncryptedStore) else nullcontext():
            kept = kept_reply.of(store)  # The answers a sudden end cut off.
            store.recover(kept.take() if kept is not None else None)
            if kept is not None:
                kept.clear()
            with store.db() as db:  # A temporary chat a crash left behind (TEMPCHAT).
                temporary_chats.drop_all(db)
                chat_web.drop_unfinished_copies(db)  # And a copy a stop left half made (B1137-39).
            message_queue.recover()
            if intrinsic_history:
                history.enable_existing(store)
            with contextlib.suppress(Exception):  # Tried again at the next delete or start; it never stops this one.
                retention.cleanup()
            if not recovery_only:
                with contextlib.suppress(Exception):  # What bots deleted before 1.1.77 left; never blocks a start.
                    retention.forget_left_behind()
        timers.watch_all(store)  # 1.1.39: a countdown still running waits for its deadline again (timers.py).
        companion_ledger.drop_locks(store)  # 1.1.40: the ledger and memory locks are gone; their saved rows too.
        await lifecycle.resume_browser_cleanup()
        if model_feed.FEED is not None:  # The model list, read beside this start (run.serve), before anything is answered.
            await model_feed.FEED.finish()
        if coding is not None:
            # OpenCode on this PC: a session folder left by a crash is plain text; its last
            # sealed state is in the checkpoint (native_coder.py, Inspector's 231 note 1).
            from bot_shell import native_coder

            await asyncio.to_thread(native_coder.sweep)
        worlds = getattr(app.state, "scan_worlds", None)
        if worlds is not None:
            worlds.sweep()  # And the photos of a capture whose photo-real world a crash cut short (scan_worlds.py).
        if library:
            library.recover()
        if models is not None and not recovery_only:
            with contextlib.suppress(Exception):  # Only so that 1.1.76 can read them, should the person go back to it.
                await asyncio.to_thread(models.heal_saved)
        if recovery:
            recovery.start_reaper()
        if getattr(app.state, "imagine", None) is not None:
            await asyncio.to_thread(app.state.imagine.sweep_runs)  # 1.1.77: pictures a crash left in a run's work folder.
        draft_reaper = asyncio.create_task(domains.reap()) if domains else None
        # Delete chats automatically (EXPIRE): off unless the person picks a number of days.
        chat_expirer = (
            asyncio.create_task(expire_chats()) if isinstance(store, EncryptedStore) else None
        )
        # W609: a hand-over card left until it closes: its agent is told, once.
        hand_over_watch = asyncio.create_task(hand_over_timeouts()) if desktop is not None else None
        if idle_unload is not None:
            idle_unload.start()  # Opt-in idle unload; off by default (bot_shell/model_memory.py).
        if automation_runner is not None:
            automation_runner.start()  # Runs only while this host runs (automations.py).
        if agent_runner is not None:
            agent_runner.start()  # Agents' tasks run only while this host runs (agents_web.py).
        if update_checker is not None:
            update_checker.start()  # Only when this build has an update channel (updates.py).
        if model_feed.FEED is not None and not recovery_only:
            model_feed.FEED.start()  # The signed model list looks for a newer one, as the update check does.
        if cloud_keeper is not None:
            cloud_keeper.start()  # Each set-up cloud provider's models, once a day (cloud_lists.py).
        if account_keeper is not None:
            account_keeper.start()  # The plan once a day, and sign-outs still to be told (foldmate_account_web.py).
        # 1.1.77: the other doors a person turned on open while the window does (each is a server of its own, and the
        # window waited for all of them).
        doors: list[Callable[[], Awaitable[Any]]] = []
        leaving = False
        if first_runner is not None:
            first_runner.start()  # Decides once; works only on a fresh profile (first_run.py).
        if strata_arriving is not None:
            strata_arriving.start()  # Strata comes and stays current by itself, a while from now (strata_arrival.py).
        if card_engine_arriving is not None:
            card_engine_arriving.start()  # And llama.cpp's CUDA engine on an NVIDIA card (card_engine.py).
        if cloud_lists and not recovery_only and getattr(app.state, "cloud_lists", None) is not None:
            # 1.1.77: Imagine's cloud models keep themselves current (imagine_cloud_live.py): some 20 seconds after the
            # window is up, in the background, then once a day. No start and no request waits for it.
            app.state.cloud_lists.start()
        if not recovery_only and (late := getattr(getattr(app.state, "imagine", None), "late", None)) is not None:
            late.start()  # Imagine's cloud jobs that were still being made when Foldmate closed (imagine_late.py).
        if cloud_lists and not recovery_only:  # The packaged app's start, as above; a test compiles what it uses.
            late_re.warm_later()  # The long word lists no start needs (late_re.py).
        if voices_arrive and not recovery_only and getattr(app.state, "own_voices", None) is not None:
            app.state.own_voices.start()  # Foldmate's own voices: from the installer, or fetched beside the work (voice_default.py).
        # What 1.1.76 left on the drive through Strata (old_chats.py): the installed host alone.
        old_copies = asyncio.create_task(old_chats.clear(local_runtime.WORK)) if old_copies_go and not recovery_only else None
        trash_expirer = None
        if not recovery_only and getattr(app.state, "imagine", None) is not None:
            from bot_shell import imagine_trash

            trash_expirer = asyncio.create_task(imagine_trash.expire_later(app.state.imagine))
        import_leftovers = (  # Copies an import left when the PC stopped in its middle: removed in the background.
            asyncio.create_task(asyncio.to_thread(lambda: model_import.clear_leftovers(models_folder.homes(store))))
            if imports is not None and not recovery_only
            else None
        )
        if developer is not None and developer.view()["enabled"]:
            doors.append(developer.start)  # A failure is shown in the Developer API panel.
        mcp_listener = getattr(app.state, "imagine_mcp", None)
        if mcp_listener is not None and mcp_listener.enabled():
            doors.append(mcp_listener.start)  # In the Connect an agent card (imagine_mcp.py).
        if (
            phone_app is not None
            and gateway
            and remote
            and remote.enabled
            and not lockdown.active()
        ):
            doors.append(functools.partial(gateway.start, phone_app))  # In the Remote access panel.

        async def open_door(start: Callable[[], Awaitable[Any]]) -> None:
            if not (leaving or lifecycle.closing):  # A quit meanwhile opens no more.
                with contextlib.suppress(StateError):  # Shown in its own panel, as above.
                    await start()

        opening = [asyncio.create_task(open_door(start)) for start in doors]
        app.state.listeners = opening  # The tests' way to wait for them.

        async def keep_phone_listener() -> None:
            """1.1.21 (the owner: "my phone and computer cant connect"): a phone listener that didn't start (its port
            busy at launch) or stopped on its own is started again, every PHONE_RETRY_SECONDS, while Remote access is
            on and lockdown is off. Its error stays in the Remote access panel until it runs. C3: also Keep the private
            link on's tries after a failure (remote_web's heal), sooner than the next round when one is due sooner."""
            heal = getattr(app.state, "private_link_heal", None)
            wait: float = PHONE_RETRY_SECONDS
            while True:
                await asyncio.sleep(wait)
                if leaving:  # A quit that takes long: neither opens again after it was closed.
                    return
                wait = PHONE_RETRY_SECONDS
                if callable(heal) and not recovery_only:
                    soon = None
                    with contextlib.suppress(Exception):  # Never ends this keeper; the link shows its own error.
                        soon = await heal()
                    if type(soon) in {int, float}:
                        wait = min(wait, max(1.0, soon))
                if phone_app is None or not gateway or not remote or not remote.enabled or lockdown.active():
                    continue
                if not gateway.running:
                    with contextlib.suppress(StateError):
                        await gateway.start(phone_app)

        phone_watch = asyncio.create_task(keep_phone_listener()) if phone_app is not None and gateway else None
        # KEEPAWAKE (1.1.77): Windows doesn't put this PC to sleep while work runs here (keep_awake.py).
        awake = getattr(app.state, "keep_awake", None)
        awake_watch = asyncio.create_task(awake.watch()) if awake is not None else None
        # 1.2: reactions to a paired phone's live camera (camera_reactions.py): one watcher while this host runs.
        camera_reactor = getattr(getattr(app.state, "operations", None), "camera_reactor", None)
        camera_watch = camera_reactor.start() if camera_reactor is not None and not recovery_only else None
        # 1.1.24: Keep the private link on (remote_web): the link starts with Foldmate, in the background.
        link_autostart = getattr(app.state, "private_link_autostart", None)
        link_start = asyncio.create_task(link_autostart()) if callable(link_autostart) and not recovery_only else None

        async def lockdown_changed(on: bool) -> None:
            """Local-only lockdown's service side: on, the phone listeners and the private web
            stack stop (its Tor client keeps circuits open even when idle); off, the web stack
            and phone access start again as at a launch, if App settings and Remote access say
            so. Refusals are already in force."""
            if on:

                async def stop_programs() -> None:
                    if domains:  # MCP programs run as you have their own network.
                        domains.programs.stop_uncontained()

                async def stop_web() -> None:
                    if startup is not None and (problem := await startup.stop_web()):
                        raise RuntimeError(problem)

                # Each step on its own (Inspector's review): one failing never leaves the
                # others running while the switch says on. All problems are reported once.
                problems: list[str] = []
                if desktop is not None:
                    # PC commands are paused: running managed jobs end too (their authority
                    # check also refuses while lockdown is on), and so does a direct command
                    # running now (LOCKSTOP, the Mac session's finding, 2026-10-31).
                    desktop.stop_commands_now()
                    desktop.command_jobs.stop_all_now()
                    terminals.stop_all_now()  # The person's own terminal line can reach the network too.
                    if desktop.screen is not None:  # A phone's view and control end (W542).
                        desktop.screen.stop_all("lockdown")
                steps: list[Callable[[], Any]] = [
                    stop_programs,
                    # OpenCode on this PC stops like PC commands; the container keeps working.
                    *([coding.pause_native] if coding is not None else []),
                    lambda: remote_web.stop_private_link(app),
                    *([gateway.stop] if gateway else []),
                    stop_web,
                ]
                for step in steps:
                    try:
                        await step()
                    except Exception as exc:
                        problems.append(str(exc)[:300] or type(exc).__name__)
                if problems:
                    raise RuntimeError(" ".join(problems))
            else:
                if startup is not None:
                    # Refused while an engine step or startup's own services run: owed, and run
                    # once they're done (Startup.settled), so phone access below still starts.
                    startup.lockdown_off()
                if phone_app is not None and gateway and remote and remote.enabled:
                    with contextlib.suppress(StateError):  # As at a launch.
                        await gateway.start(phone_app)

        stop_following_lockdown = lockdown.on_change(lockdown_changed)
        app.state.loop = asyncio.get_running_loop()  # The tray icon's actions (bot_shell/tray.py).
        if startup is not None:
            # One-click startup runs in the background: the window never waits for it.
            startup.begin(lifecycle.workers)
        if engine_jobs is not None and engine_auto_move:
            # 0.5: a web service on Docker Desktop moves to Foldmate's own engine once, after
            # startup's services and while no work runs (engine_web.EngineJobs.auto_move).
            # The installed host only: a test host with a startup fixture never starts it.
            engine_jobs.begin()
        if pc_tester is not None:
            pc_tester.begin()  # Test this PC (batch 284): what a run cut short left goes.
        if keeper is not None:
            keeper.start()
        if embedding_service is not None:
            embedding_service.begin(lifecycle.workers)  # Follows the chat model (262).
        if decision_service is not None:
            decision_service.begin(lifecycle.workers)  # Beside the chat model too (round 06).
        start_gc.release()  # The start's own objects are made: collection goes on (start_gc.py).
        try:
            yield
        finally:
            stop_following_lockdown()
            leaving = True
            if isinstance(store, EncryptedStore):
                store.flush()  # The open chat (store.lazy) is on disk before the close's steps.
            from bot_shell import updates

            # An update's restart (W554): LocalBotSetup --apply-update said so just before it
            # asked this host to quit; read once. The restart's timeline gets this close's steps.
            restart = updates.read_restart_intent(updates_home)
            if restart is not None:
                updates.host_exit_mark(updates_home, close_started=time.time())

            async def close_startup() -> None:
                if startup is None:
                    return
                if restart is not None:
                    updates.host_exit_mark(updates_home, engine_started=time.time())
                engine = await startup.close(restart=restart)
                if restart is not None:
                    updates.host_exit_mark(updates_home, engine_done=time.time(), engine=engine)

            async def stop_assist() -> None:
                assist_clear()  # Also on ordinary host exit: stop native recording, discard words.
                voice = getattr(app.state, "dictation", None)
                if voice is not None:
                    await voice.close()  # Owned audio drains before later shutdown/force-exit work.

            async def opened() -> None:
                if opening:
                    await asyncio.wait(opening, timeout=5)

            async def stop_imagine() -> None:
                worlds = getattr(app.state, "scan_worlds", None)
                if worlds is not None:
                    await asyncio.to_thread(worlds.close)  # A photo-real world being made, and its capture's photos.
                service = getattr(app.state, "imagine", None)
                if service is not None:
                    await service.close()  # Its engine's processes end with Foldmate (W632).

            async def stop_run() -> None:
                # Run's page server ends with Foldmate (project_run.py).
                from bot_shell import project_run

                project_run.RUNNER.stop()

            async def stop_agents() -> None:
                mcp_listener = getattr(app.state, "imagine_mcp", None)
                if mcp_listener is not None:
                    await mcp_listener.stop()  # The agents' listener ends with Foldmate (W657).

            async def stop_domains() -> None:
                if domains:
                    try:
                        domains.clear_drafts()
                    finally:
                        # MCP servers that run as programs stop with the session (mcp_programs.py).
                        domains.stop_programs()

            async def stop_awake() -> None:
                if awake_watch:
                    awake_watch.cancel()
                    await asyncio.gather(awake_watch, return_exceptions=True)

            async def stop_drafts() -> None:
                if draft_reaper:
                    draft_reaper.cancel()
                    await asyncio.gather(draft_reaper, return_exceptions=True)

            async def keep_drafts() -> None:
                with contextlib.suppress(Exception):  # A full or failing profile never holds the exit up.
                    app.state.kept_drafts.save()  # What the person wrote and hasn't sent (kept_drafts.py).

            async def stop_expiry() -> None:
                if cloud_keeper is not None:
                    await cloud_keeper.stop()
                if account_keeper is not None:
                    await account_keeper.stop()
                for task in (chat_expirer, hand_over_watch, phone_watch, link_start, camera_watch, import_leftovers, old_copies, trash_expirer):
                    if task:
                        task.cancel()
                        await asyncio.gather(task, return_exceptions=True)

            # The same services in the same order, each attempted even when one before it failed
            # or this exit was cancelled; the first failure is raised after the last. Nothing
            # global is stopped (no other containers, WSL or models).
            closing: list[Callable[[], Any]] = [
                *([keep_drafts] if not recovery_only else []),  # First of all, however long the rest takes.
                *([keeper.close] if keeper is not None else []),  # No engine is started behind a quit.
                stop_assist,
                stop_imagine,
                opened,  # A listener still opening is up before the stops below: none opens after its own.
                stop_agents,
                stop_run,
                # An engine step puts things back first (engine_web).
                *([engine_jobs.close] if engine_jobs is not None else []),
                close_startup,
                lambda: remote_web.stop_private_link(app),  # Tor and the onion listener end too.
                *([gateway.stop] if gateway else []),
                *([developer.stop] if developer else []),
                *([library.close] if library else []),
                # Its server ends with Foldmate (262).
                *([embedding_service.close] if embedding_service is not None else []),
                # Its server ends with Foldmate, and with a lock (round 06).
                *([decision_service.close] if decision_service is not None else []),
                # Quit stops every agent (the queue keeps its tasks) before the turns are cancelled.
                agents_quit,
                lifecycle.stop_work,
                # Every managed PC command job ends with it (command_jobs.py, 0.5).
                *([desktop.command_jobs.close] if desktop is not None else []),
                terminals.close,  # And every terminal's running line (code_terminal.py).
                # The Wallet locks at Quit (round 06, W4): its values are dropped with it.
                lock_wallet,
                stop_awake,
                stop_domains,
                stop_drafts,
                stop_expiry,
                *([idle_unload.stop] if idle_unload is not None else []),
                *([automation_runner.stop] if automation_runner is not None else []),
                *([agent_runner.stop] if agent_runner is not None else []),
                *([update_checker.stop] if update_checker is not None else []),
                *([model_feed.FEED.stop] if model_feed.FEED is not None else []),
                *([first_runner.stop] if first_runner is not None else []),  # Stays resumable.
                *([card_engine_arriving.stop] if card_engine_arriving is not None else []),
                *([strata_arriving.stop] if strata_arriving is not None else []),
                *([app.state.own_voices.stop] if getattr(app.state, "own_voices", None) is not None else []),
                *([app.state.cloud_lists.stop] if getattr(app.state, "cloud_lists", None) is not None else []),
                *([recovery.close] if recovery else []),
                # The engine cleanups a synchronous stop above scheduled (mcp_programs.py).
                container_engine.drain,
            ]
            await finish(asyncio.create_task(all_steps(closing), name="desktop-services-close"))
            if restart is not None:
                updates.host_exit_mark(updates_home, close_done=time.time())

    lock_view = locks.Locks(store)  # LOCKS: this run's opened chats and startup unlock.
    low_drive = disk_floor.LowDrive(Path(store.path).parent) if isinstance(store, EncryptedStore) else None
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.router.route_class = LazyAPIRoute  # Each route is analysed at its first request (lazy_routes.py).
    app.state.locks = lock_view
    if getattr(manager, "kept", None) is not None:
        on_thread_gone(manager.kept.forget)
    if images is not None:  # 1.1.77: a chat that closes or goes takes the pictures held in memory for it along.
        locks.on_shut(store, functools.partial(images.forget_closed, lock_view.closed_among))
        on_thread_gone(images.forget)

    @app.middleware("http")
    async def boundary(request: Request, call_next: Any) -> Any:
        ranges.short_range(request.scope)
        if request.headers.get("host") != f"127.0.0.1:{PORT}":
            return JSONResponse(
                {"detail": "Loopback host required"}, status_code=403, headers=HEADERS
            )
        if request.method not in {"GET", "POST"}:
            return JSONResponse({"detail": "Method unavailable"}, status_code=405, headers=HEADERS)
        if request.method == "POST":
            if request.headers.get("origin") != ORIGIN or request.headers.get(
                "sec-fetch-site", "same-origin"
            ) not in {"same-origin", "none"}:
                return JSONResponse(
                    {"detail": "Same-origin request required"}, status_code=403, headers=HEADERS
                )
            chunks = bytearray()
            # Messages may carry up to ~40 KB of attached text; everything else stays at 32 KB.
            path = request.url.path
            limit = (
                73728
                if path.startswith("/api/threads/")
                and path.endswith(("/messages", "/draft-fit"))  # A draft: the same (qa354).
                else 32768
            )
            if path == "/api/assist/request":
                limit = 73728  # A 20,000-character selection as UTF-8 JSON (assist.py, 289).
            if path.startswith("/api/threads/") and path.endswith("/uploads"):
                limit = image_artifacts.UPLOAD_IMAGE_BYTES + 65536  # One browser-re-encoded PNG image.
            if path == "/api/documents":
                limit = body_limits.BAR_FILE  # One document (bot_shell/documents.py).
            if path == "/api/drafts":
                limit = kept_drafts.MAX_BYTES  # Every unsent draft of a window (kept_drafts.py).
            if path == "/api/wallet/import/review":
                limit = wallet_import.MAX_BYTES  # One browser's export (wallet_import.py).
            if path == "/api/dictation/transcribe":
                limit = DICTATION_WAV  # One dictation: 5 minutes of 16 kHz WAV (dictation.py).
            if path == "/api/imagine/uploads":
                limit = imagine.MAX_UPLOAD  # One reference picture (W636).
            if path == "/api/imagine/characters/import":
                limit = imagine_characters.PACK_LIMIT  # One character pack (1.1.24).
            if path == "/api/imagine/photo/save":
                limit = imagine_photo.BODY_LIMIT  # One edited picture or one studio mix (imagine_photo.py, 1.1.22).
            if path == imagine_photo.MARK_PATH:
                limit = imagine_photo.BODY_LIMIT  # 1.1.77: one download on its way to its "made with AI" mark (media_mark.py).
            if path.startswith("/api/imagine/video/") and path.endswith("/poster"):
                # 1.2 (beta test on a real GPU): a clip's first frame as a PNG in JSON (imagine_video.MAX_POSTER, 1 MiB,
                # as base64). At the 32 KB default every real poster was refused, so video tiles stayed blank.
                limit = 1024 * 1024 * 4 // 3 + 8192
            if path.startswith("/api/imagine/pipelines"):
                # 1.2: one pipeline graph as JSON (imagine_graph.MAX_FILE_BYTES, 512 KB) in its request's wrapper. At the
                # 32 KB default a larger graph (one holding a ComfyUI workflow, a kept subgraph) couldn't be saved.
                limit = 720 * 1024
            if path.startswith("/api/imagine/studio/projects"):
                # 1.2 (lead's review of round 3): one studio project as JSON. No entry was here, so the 32 KB default
                # refused a save past about thirty clips while the studio's own limit allowed 256 KB.
                limit = imagine_studio.PROJECT_BODY_LIMIT
            if path == "/api/imagine/studio/encode":
                limit = imagine_photo.BODY_LIMIT  # 1.2: one studio mix as WAV, to encode as FLAC or MP3 (imagine_studio.ENCODE_BODY_LIMIT).
            if path == "/api/imagine/audio/voices/clip":
                limit = imagine_voices.MAX_CLIP + 65536  # One voice clip: 30 s of 24 kHz WAV (imagine_voices.py, AS1).
            if path == "/api/imagine/speak/audio":
                limit = imagine_speak.MAX_AUDIO_BYTES  # One WAV for lip-sync: 5 MB (imagine_speak.py, W655).
            if path == "/api/imagine/story/audio":
                limit = 64 * 1024 * 1024 + 65536  # One WAV for a storyboard (imagine_story.py, W656).
            if path == "/api/dictation/decode":
                limit = (
                    DICTATION_DECODE_FILE + 65536
                )  # One audio file to decode here (dictation.py).
            if path == "/api/prompts":
                limit = 65536  # A saved prompt: 8,000 characters as JSON (saved_prompts.py).
            if path == "/api/skills" or (path.startswith("/api/skills/") and path.count("/") == 3):
                # A skill's instructions (skills_web.py); a SKILL.md import is its own bytes.
                limit = SKILL_IMPORT if path == "/api/skills/import" else SKILL_SAVE
            if path == "/api/automations" or (
                path.startswith("/api/automations/") and path.count("/") == 3
            ):
                limit = AUTOMATION_SAVE  # An 8,000-character prompt (automations_web.py).
            if path == "/api/agents" or path.startswith("/api/agents/"):
                limit = AGENT_SAVE  # A mission or a task of 8,000 characters (agents_web.py).
            if path.startswith("/api/threads/") and path.endswith("/instructions"):
                limit = 65536  # 16,000 characters of any script, as JSON (chat_presets.py).
            # 1.2: the routes whose own cap is past the default and that had no entry above (bot_shell/body_limits.py:
            # a LoRA, a picture's settings, a sketch, a workflow, a storyboard, the video timeline, a canvas document, a
            # notebook page were all refused here at 32 KB).
            listed = body_limits.limit_for(path)
            if listed is not None:
                limit = max(limit, listed)
            # A body its route writes to disk itself, under the route's own cap: never held here.
            streamed = body_limits.streamed(path)
            # Large bodies (images, documents) are read only for the unlocked session: the same
            # cookie and CSRF checks as authorize(), before buffering (security review L14).
            # 1.2: what the window's own process sends for the person's browser (browser_native.py) is checked by
            # its own key before a byte of it is read; it has no page session.
            shell_given = request.headers.get("authorization", "")
            from_shell = (
                path in ("/api/shell/browser/state", "/api/shell/browser/snapshot", "/api/shell/browser/pick")
                and shell_given.startswith("Bearer ")
                and secrets.compare_digest(shell_given[7:].encode(), shell_bearer.encode())
            )
            # BARFILE (2026-11-23): a file dropped on the chat bar comes from the bar's overlay page, which has no desktop
            # cookie. Its own session (cookie and CSRF token) is checked here before a byte is read, as the route checks it.
            overlay = getattr(getattr(app.state, "assist", None), "overlay", None)
            from_overlay = (
                request.method == "POST"
                and path.startswith("/api/lens/bar/file/")
                and overlay is not None
                and overlay.session_allowed(request)
            )
            if (limit > 73728 or streamed) and not from_shell and not from_overlay and not parting(request):
                if not secrets.compare_digest(
                    request.cookies.get("prm_shell", "").encode(), session_key.encode()
                ):
                    return JSONResponse(
                        {"detail": SIGNED_OUT.text, "key": SIGNED_OUT.key},
                        status_code=401,
                        headers=HEADERS,
                    )
                if not secrets.compare_digest(
                    request.headers.get("x-csrf-token", "").encode(), csrf.encode()
                ):
                    return JSONResponse(
                        {"detail": "Local approval token required"},
                        status_code=403,
                        headers=HEADERS,
                    )
            if not streamed:
                async for chunk in request.stream():
                    if len(chunks) + len(chunk) > limit:
                        return JSONResponse(
                            {"detail": TOO_LARGE.text, "key": TOO_LARGE.key}, status_code=413, headers=HEADERS
                        )
                    chunks.extend(chunk)
                request._body = bytes(chunks)
        if lifecycle.closing and request.url.path.startswith("/api/") and not parting(request):
            return JSONResponse(
                {
                    "detail": "Foldmate is quitting. Open it again from its shortcut.",
                    "code": "app_locked",
                },
                status_code=423,
                headers=HEADERS,
            )
        # C3: a closed locked companion (companion_guard.py). Hide locked companions (1.1.38): a request naming one
        # of a hidden companion's chats goes on as one for a chat that doesn't exist, before the chat-lock gate.
        companions_closed = companion_guard.hidden(store, request.url.path)  # /api/ only; cached ids.
        companion_guard.disguise(request, companions_closed)
        # LOCKS: while Foldmate waits for its startup password, and a closed locked chat's routes.
        refused = lock_view.refusal(
            request.url.path, background=request.headers.get(locks.HIDDEN) == "1"
        )
        if refused is not None:
            return JSONResponse(
                {"detail": refused[1], "code": refused[0]}, status_code=423, headers=HEADERS
            )
        # C3: a request that names a closed companion is refused here, and its answers are scrubbed below.
        named = companion_guard.refusal(
            request.url.path,
            request.url.query,
            getattr(request, "_body", b"") or b"",
            companions_closed,
            store,  # Review 4: a card or picture of its room steps too.
        )
        if named is not None:
            return JSONResponse(
                companion_guard.refused_body(named), status_code=named[0], headers=HEADERS
            )
        task = asyncio.current_task()
        tracked = (
            task is not None
            and request.url.path.startswith("/api/")
            # /api/drafts: Quit ends the requests under way, never a leaving window's last words.
            and request.url.path not in {"/api/lock", "/api/recovery/activate", "/api/drafts"}
        )
        mutation = (
            tracked
            and request.method == "POST"
            and not request.url.path.startswith("/api/recovery/")
            # The memory estimate only reads (bot_shell/model_memory_web.py): it must never
            # hold up a load or recovery that starts while it is being computed.
            and request.url.path not in {"/api/unlock", "/api/models/estimate"}
            # 1.1.77: nor may the words being typed (kept_drafts.py: memory only).
            and request.url.path not in {"/api/drafts", "/api/drafts/take"}
            # 1.1.77: a check, and a download for as long as it runs (minutes to over an hour), change
            # nothing here: the model, the settings and a backup go on. Restart stays a change.
            and request.url.path
            not in {"/api/updates/check", "/api/updates/download", "/api/updates/cancel"}
            # The tray's glass card only hands a click to the tray (bot_shell/tray.py), whose
            # steps check for running work and recovery themselves, as the native menu's do.
            and not request.url.path.startswith("/api/tray/")
        )
        if mutation and recovery and recovery.busy:
            return JSONResponse(
                {"detail": BACKUP_OPEN.text, "key": BACKUP_OPEN.key},
                status_code=409,
                headers=HEADERS,
            )
        if tracked and task is not None:
            lifecycle.requests.add(task)
        if mutation and task is not None:
            mutations.add(task)
            if request.url.path in LOOKUPS:
                lookups.add(task)
        try:
            response = await call_next(request)
        finally:
            if tracked and task is not None:
                lifecycle.requests.discard(task)
                mutations.discard(task)
                lookups.discard(task)
        response = await companion_guard.scrubbed(response, companions_closed)  # C3: see above.
        # A route that sends only data (an image preview) keeps its closed policy; only that
        # exact policy is kept, so nothing can loosen the app's own this way.
        closed = response.headers.get("Content-Security-Policy") == "default-src 'none'"
        response.headers.update(HEADERS)
        if (
            request.method == "GET"
            and response.status_code == 200
            and response.headers.get("etag")
            and cacheable_asset(request.url.path)
        ):
            # The app's own file (see STATIC_SUFFIXES): kept, and checked again every time.
            response.headers["Cache-Control"] = "no-cache"
            if request.headers.get("if-none-match") == response.headers["etag"]:
                return Response(status_code=304, headers={**HEADERS, "Cache-Control": "no-cache", "ETag": response.headers["etag"]})
        if closed:
            response.headers["Content-Security-Policy"] = "default-src 'none'"
        elif request.url.path == "/" and request.query_params.get("pane") == "1":
            # Split view (split.js): the second conversation is this page in pane mode, framed
            # by this same origin only. Every other response still refuses any framing.
            response.headers["X-Frame-Options"] = "SAMEORIGIN"
            response.headers["Content-Security-Policy"] = HEADERS[
                "Content-Security-Policy"
            ].replace("frame-ancestors 'none'", "frame-ancestors 'self'")
        elif request.url.path == google_drive.PICKER_PATH:
            response.headers["Content-Security-Policy"] = PICKER_CSP
            response.headers["Referrer-Policy"] = "origin"
        elif request.url.path == scan_world_web.FRAME_PATH and response.status_code == 200:
            response.headers["X-Frame-Options"] = "SAMEORIGIN"
            response.headers["Content-Security-Policy"] = scan_world_web.FRAME_CSP
        elif request.url.path == diagrams.FRAME_PATH:
            # Mermaid's sealed frame (bot_shell/diagrams.py): its own exact policy, an
            # opaque-origin sandbox with no network, framed by this same origin only.
            response.headers["X-Frame-Options"] = "SAMEORIGIN"
            response.headers["Content-Security-Policy"] = diagrams.FRAME_CSP
        return response

    @app.exception_handler(StateError)
    async def invalid(_: Request, exc: StateError) -> JSONResponse:
        content: dict[str, Any] = {"detail": str(exc)}
        code = getattr(exc, "code", None)
        if isinstance(code, str):
            content["code"] = code  # Fixed local identifiers only, e.g. an overridable check.
        content.update(i18n.answered(exc))  # Its catalog key, for the page's language (i18n.error, i18n.fixed).
        offer = getattr(exc, "offer", None)
        if isinstance(offer, dict):
            content["offer"] = offer  # A not-enough-room refusal's one click: another fixed drive (imagine_storage).
        lines = getattr(exc, "lines", None)
        if isinstance(lines, list):
            # A failed load's sanitised engine output (model_controls.ModelLoadError): sent in
            # this response only; never logged or kept.
            content["lines"] = [line for line in lines if isinstance(line, str)][:20]
            # The classifier's kind (load_errors.py): the page offers one click only for some kinds.
            kind = getattr(exc, "kind", None)
            if isinstance(kind, str):
                content["kind"] = kind[:40]
        # C3: a closed locked companion refused at the data layer answers as the gate does.
        status = 423 if isinstance(exc, locks.CompanionLocked) else 409
        return JSONResponse(content, status_code=status, headers=HEADERS)

    app.add_exception_handler(HTTPException, refusals.answer)  # Its sentence's key too, when it has one.

    @app.exception_handler(ConnectorError)
    async def invalid_connector(_: Request, exc: ConnectorError) -> JSONResponse:
        return JSONResponse(
            {"detail": str(exc), **i18n.answered(exc)}, status_code=409, headers=HEADERS
        )

    @app.exception_handler(HubError)
    async def invalid_hub(_: Request, exc: HubError) -> JSONResponse:
        # Its catalog key too (model_hub_client's i18n.error, batch 265), as a StateError's.
        return JSONResponse(
            {"detail": str(exc), **i18n.answered(exc)}, status_code=409, headers=HEADERS
        )

    @app.exception_handler(Exception)
    async def crashed(_: Request, exc: Exception) -> JSONResponse:
        # Outside the middleware, so it sets the security headers itself. No exception text:
        # providers and tools may put prompts, paths or tokens in their messages.
        return JSONResponse(
            {"detail": "Something went wrong on this computer. Try again."},
            status_code=500,
            headers=HEADERS,
        )

    # 1.1.77: Quit ends the session, then the windows close, and each hands over what was typed in the last second. That one
    # request is taken with what was valid until Quit began: it only gives words to this host, and gets nothing back.
    parted: list[tuple[str, str]] = []

    def parting(request: Request) -> bool:
        given = request.cookies.get("prm_shell", ""), request.headers.get("x-csrf-token", "")
        return (
            request.method == "POST"
            and request.url.path == "/api/drafts"
            and any(
                secrets.compare_digest(given[0].encode(), key.encode()) and secrets.compare_digest(given[1].encode(), token.encode())
                for key, token in parted
            )
        )

    def authorize(request: Request) -> None:
        if lifecycle.closing:
            raise HTTPException(423, "Foldmate is quitting")
        if not secrets.compare_digest(
            request.cookies.get("prm_shell", "").encode(), session_key.encode()
        ):
            raise refusals.Refused(401, SIGNED_OUT)
        if request.method == "POST" and not secrets.compare_digest(
            request.headers.get("x-csrf-token", "").encode(), csrf.encode()
        ):
            raise HTTPException(403, "Local approval token required")
        if (
            recovery_only
            and request.url.path not in {"/api/state", "/api/lock"}
            and not request.url.path.startswith("/api/recovery/")
        ):
            raise StateError(
                "Recovery-only mode: existing data is preserved; import a verified backup"
            )

    def require_idle(*, reviewing: bool = False, model: bool = False) -> None:
        """model: a load, switch or eject, which says so as the tray does (bug hunt,
        2026-10-21: it said "before recovery")."""
        if (
            any(not task.done() for task in jobs.values())
            or deciding
            or deleting_bots
            or (coding and coding.active_thread)
            or (domains and domains.working())
            or (models and models.busy)
            or (desktop is not None and desktop.command_jobs.active())
            or len(mutations - lookups if model else mutations) > (1 if reviewing else 0)
        ):
            if model:
                raise StateError(MODEL_BUSY)
            raise i18n.error(
                StateError,
                "error.recovery_stop_first",
                "Foldmate is still working. Let it finish or stop it, then start the backup or recovery.",
            )

    def bot_at_work(bot: str, threads: list[str]) -> bool:
        """Whether this bot, whose chats are ``threads``, has anything running."""
        return bool(
            any(
                thread in deciding or (thread in jobs and not jobs[thread].done())
                for thread in threads
            )
            or (coding and coding.active_thread in threads)
            # Answering in another bot's room right now (Rooms).
            or any(speaking["id"] == bot for speaking in manager.live_speaker.values())
            # Its managed PC command jobs, in any conversation (a room it's a member of too).
            or (desktop is not None and desktop.command_jobs.active(bot=bot))
            or (
                desktop is not None
                and any(desktop.command_jobs.active(thread=thread) for thread in threads)
            )
        )

    def recovery_service() -> Recovery:
        if recovery is None:
            raise StateError("Portable recovery is not enabled in this host")
        return recovery

    async def body(request: Request) -> dict[str, Any]:
        try:
            data = await request.json()
            if not isinstance(data, dict):
                raise ValueError
            return data
        except (ValueError, UnicodeError):
            raise HTTPException(400, "Invalid request") from None

    def pause_queue(thread: str, reason: str, *, reply_ended: bool = True) -> None:
        """``reply_ended`` False: an approval holds the reply, which goes on after it, so a steer still waits for it."""
        if reply_ended:  # B1162-35, same session: its reply is over. Its own save: the pause below never waits on it.
            with contextlib.suppress(StateError, OSError):
                message_queue.release_steered(thread)
        try:
            message_queue.pause(thread, reason)
        except (StateError, OSError):
            runtime_notices[thread] = (
                "Queued messages could not be updated. No further message was dispatched; reopen and review before resuming."
            )

    def queue_view(thread: str) -> dict[str, Any]:
        value = message_queue.view(thread)
        active = thread in deciding or (thread in jobs and not jobs[thread].done())
        if value["items"] and not active and not value["paused"]:
            value.update(paused=True, reason="Review queued messages before resuming.")
        return value

    def steered(thread: str) -> list[str]:
        """The steered messages a running reply reads at its next step (manager.steered). Each is
        saved as the person's message, marked steered, and leaves the queue; their texts return.
        One that can't be saved goes back to the queue, so none is lost. Leaving the queue and
        joining the chat are one encrypted save (Codex 1.1.1 #005): before, the queue's removal
        was saved first, so a failed save of the messages lost both."""
        if camera_reacting(thread):
            return []  # Never into a camera reaction's turn (no tools there): they start their own turn next.
        with store.batch():
            return joined(thread, message_queue.take_steered(thread))

    def joined(thread: str, items: list[dict[str, Any]]) -> list[str]:
        """The steered messages a running reply took, saved as the person's messages, marked steered; called inside one
        store.batch(), so leaving the queue and joining the chat are one save (steered; OCSTEER's code_steer). One that
        can't be saved goes back to the queue, first, so none is lost. Their texts return."""
        texts: list[str] = []
        # The running turn's plan mode holds for what joins it (coding_service.planning reads the
        # newest message's route): a steered message never ends a plan's read-only rule.
        planned = manager.newest_message(thread).get("route") == "plan"
        try:
            for item in items:
                # The turn's phone mark carries over (approval_modes.phone_turn reads the newest
                # message): a steer into a phone's turn, or sent from the phone, stays strict.
                phone = item.get("phone") is True or approval_modes.phone_turn(store, thread)
                route = "plan" if planned else item.get("route")
                event = (
                    {"text": item["text"], "steered": True}
                    | ({"research": "deep"} if item.get("research") == "deep" else {})
                    | ({"route": route} if route in ("chat", "plan") else {})
                    | {"queue_id": item["id"]}  # B1162-33: which queued message this was (a Queue Edit checks it).
                )
                store.append(thread, "user", event | ({"phone": True} if phone else {}))
                texts.append(item["text"])
        except BaseException:
            # Inside the same save: one that can't be appended is queued again, first.
            with contextlib.suppress(StateError, OSError):
                message_queue.put_back(thread, items[len(texts) :])
            raise
        return texts

    manager.steered = steered
    if coding is not None:
        manager.code_recover = coding.recover_session  # CODERECOVER (manager.code_direct).
        manager.code_looped = coding.looped.get  # CODELOOP: read only; the turn loop takes it.
        manager.code_steering = lambda thread: thread in code_steers  # CODESTEER: the reply's wording.

    def bot_name(bot: str) -> str:
        try:
            return str(store.bot(bot)["name"])
        except StateError:
            return "A deleted bot"

    def room_closed(thread: str) -> i18n.Text | None:
        """Rooms run only on this PC (Rooms v1; Inspector's item 3): a conversation that is or
        was a room, with a cloud model picked, runs no turn at all."""
        if cloud is None or not cloud.is_cloud(thread) or not room_records.involved(store, thread):
            return None
        return i18n.text(
            "notice.room_closed",
            "This conversation is a room, and rooms run only on this computer's model. Switch it back to this computer's model in the model picker; no bot answered.",
        )

    def phone_bots(tag: Any) -> set[str]:
        """The bots the paired phone with this upload tag may use now (remote_web.upload_owner:
        one-way, never the device's own id); none for a phone that's gone."""
        if remote is None or not isinstance(tag, str):
            return set()
        for found in remote.devices():
            if remote_web.upload_owner(found) == tag:
                # 1.1.68 (PHONECOMP): with the Companions group, every companion is one of its bots, as on its routes.
                return set(usable_bots(found, characters.ids(store)))
        return set()

    def phone_allows(thread: str, bot: str) -> bool:
        """For a message the phone sent, whether that phone may still use the bot. The phone is
        the one the resolver saved with the message's speakers (its upload tag); without one,
        it may not."""
        with store.db() as db:
            row = db.execute(
                "SELECT body FROM events WHERE thread_id=? AND kind='user' ORDER BY id DESC LIMIT 1",
                (thread,),
            ).fetchone()
        body = json.loads(row[0]) if row else {}
        if not isinstance(body, dict) or body.get("phone") is not True:
            return True
        return bot in phone_bots(body.get("phone_device"))

    def room_call(
        thread: str, text: str, *, phone: bool, device: Any
    ) -> tuple[Any, dict[str, Any]]:
        """What a message asks of a room (bot_shell/pro_rooms.py; refused in words before
        anything is saved), and the fields its user message carries: the speakers, and for the
        phone its upload tag, which the round checks the phone's bots by again."""
        called = pro_rooms.resolve(
            store,
            thread,
            text,
            phone_bots=phone_bots(device) if phone else None,
            deleting=frozenset(deleting_bots),
        )
        if called is None:
            return None, {}
        fields: dict[str, Any] = {"speakers": list(called.speakers)}
        if phone and isinstance(device, str):
            fields["phone_device"] = device
        return called, fields

    def skip_reason(thread: str, speaker: str) -> i18n.Text | None:
        """Why a round's speaker can't answer now, checked just before its turn (Rooms, item 8);
        None when it can. A skipped speaker isn't a failure of the round."""
        name = bot_name(speaker)
        try:
            store.bot(speaker)
        except StateError:
            return i18n.text(
                "notice.bot_deleted_skipped", "A bot that was deleted was skipped in this round."
            )
        if locks.companion_closed(store, speaker):  # C3 review: never a speaker while closed; never named.
            return i18n.text("notice.companion_locked_skipped", "A locked companion was skipped in this round.")
        if speaker in deleting_bots:
            return i18n.text(
                "notice.bot_removed_skipped",
                "{name} is being removed, so it was skipped in this round.",
                name=name,
            )
        if not room_records.is_member(store, thread, speaker):
            return i18n.text(
                "notice.bot_not_member",
                "{name} isn't a member of this room any more, so it was skipped.",
                name=name,
            )
        if workspaces.bot_kinds(store).get(speaker) == "project":
            return i18n.text(
                "notice.bot_coding_skipped",
                "{name} is a coding bot, which can't answer in a room, so it was skipped.",
                name=name,
            )
        if speaker != store.thread(thread)["bot_id"] and not phone_allows(thread, speaker):
            return i18n.text(
                "notice.phone_bot_skipped",
                "{name} isn't allowed on the phone that sent this message, so it was skipped.",
                name=name,
            )
        return None

    def round_view(thread: str) -> dict[str, Any] | None:
        """A round still going, for its progress line: its speakers' names and whose turn it is
        (1-based); None outside one or once it ended."""
        plan = room_records.current_round(store, thread)
        if plan is None or plan[1] >= len(plan[0]) or len(plan[0]) < 2:
            return None
        return {"at": plan[1] + 1, "of": len(plan[0]), "names": [bot_name(bot) for bot in plan[0]]}

    def end_round(thread: str, plan: tuple[list[str], int] | None, *, failed: bool = False) -> None:
        """A round that stops early (Stop, a failure, a cloud model) runs nobody else; the
        conversation says who didn't run. Never raises: it runs while a turn is ending."""
        if plan is None:
            return
        named, at = plan
        rest = [bot_name(bot) for bot in named[at + 1 :]]
        try:
            room_records.save_round(store, thread, named, len(named))
            if failed and at < len(named):
                who = bot_name(named[at])
                if rest:
                    said = i18n.text(
                        "notice.round_turn_unfinished_rest",
                        "{name}'s turn didn't finish, so this round ended. Not run: {names}.",
                        name=who,
                        names=", ".join(rest),
                    )
                else:
                    said = i18n.text(
                        "notice.round_turn_unfinished",
                        "{name}'s turn didn't finish, so this round ended.",
                        name=who,
                    )
                # The English names every bot: a value in vars stops at 300 characters (8 names).
                whole = f"{who}'s turn didn't finish, so this round ended." + (
                    f" Not run: {', '.join(rest)}." if rest else ""
                )
                store.append(
                    thread, "notice", {"text": whole, "key": said.key, "vars": dict(said.vars)}
                )
            elif rest and at < len(named):
                said = i18n.text(
                    "notice.round_not_run",
                    "Not run in this round: {names}.",
                    names=", ".join(rest),
                )
                whole = f"Not run in this round: {', '.join(rest)}."  # Every name, as above.
                store.append(
                    thread, "notice", {"text": whole, "key": said.key, "vars": dict(said.vars)}
                )
        except (StateError, OSError):
            pass

    def note_thread(thread: str, said: str | i18n.Text) -> None:
        # A keyed sentence also carries its key, so the page shows it in its language.
        text = said.text if isinstance(said, i18n.Text) else said
        body: dict[str, Any] = {"text": text}
        if isinstance(said, i18n.Text):
            body["key"] = said.key
            if said.vars:
                body["vars"] = dict(said.vars)
        runtime_notices[thread] = text
        try:
            store.append(thread, "notice", body)
            runtime_notices.pop(thread, None)
        except (StateError, OSError):
            pass  # The authenticated UI can display this host-only RAM notice.

    def clear_turn_marker(thread: str) -> None:
        browser_pause.turn_ended(thread)  # A pause ends with its turn (browser_pause.py).
        try:
            if thread not in runtime_notices:
                # STALL (1.1.69): the turn's end mark is not saved on this event loop (Store.deferred), and neither
                # are the reply's words (manager._reply): three whole-profile saves here a reply before, none now.
                # Both are written from a worker thread as the turn ends (save_soon below; an idle prompt's by the
                # store's timer a moment later). Every tool call's record and result were saved as they happened.
                # A crash before that write reads as one a moment earlier: the mark stands, and the next start
                # says the app closed during the turn and replays nothing.
                with store.deferred(), store.db() as db:
                    db.execute("DELETE FROM shell_meta WHERE key=?", ("turn:" + thread,))
        except (StateError, OSError):
            pass  # Durable turn marker triggers uncertainty handling on reopen.

    def save_soon() -> None:
        """REPLYSAVE (1.1.69, STALL's follow-up): what a turn's end left waiting (the reply's words under
        Store.lazy, the turn's end mark under Store.deferred) is written now from a worker thread, not LAZY_SAVE
        seconds later by the store's timer: a crash in those seconds lost a reply the person had already read. The
        same one write, sooner, and none on this event loop. Closing writes what waits itself (lifespan); with no
        worker to give it to, the timer still does."""
        if not isinstance(store, EncryptedStore) or lifecycle.closing:
            return
        kept = getattr(manager, "kept", None)

        def save() -> None:
            over = kept.ended() if kept is not None else []
            store.flush()
            if over and not store.poisoned:
                kept.tidy(over)  # The replies are in the chats' file: their own go (kept_reply.py).

        with contextlib.suppress(RuntimeError):
            saving = asyncio.get_running_loop().run_in_executor(None, save)
            # Its outcome is read here (never "never retrieved"); a write that failed poisons the store, which says so.
            saving.add_done_callback(lambda done: done.cancelled() or done.exception())

    def companion_own(thread: str) -> bool:
        """A companion's own chat: its bot has a character voice (characters.py)."""
        try:
            return characters.voice_of(store, store.thread(thread)["bot_id"]) is not None
        except Exception:  # A chat that can't be read is no companion's here: the queue holds as before.
            return False

    def companion_cut(thread: str) -> dict[str, Any] | None:
        """1.1.41: the reply to finish in a companion's own chat (COMPANION_FINISHES), as the Continue route would take it:
        the newest event, cut at its length limit (never one the person stopped), with words, not compacted. Never a
        quiet moment's or a reaction's (their caps are their design), a room's, OpenCode's or a structured reply."""
        try:
            if not companion_own(thread) or room_records.involved(store, thread) or camera_reacting(thread):
                return None
            if companion_scene.casual(store, thread):  # COMPCASUAL (1.1.69): as Chat, its note and Continue.
                return None
            structured = getattr(manager, "structured_output", None)
            if callable(structured) and structured(thread) is not None:
                return None
            with store.db() as db:
                row = db.execute(
                    "SELECT id,kind,body FROM events WHERE thread_id=? ORDER BY id DESC LIMIT 1", (thread,)
                ).fetchone()
            if row is None or row["kind"] != "assistant" or store.thread(thread)["compacted_through"] >= row["id"]:
                return None
            reply = json.loads(row["body"])
        except (StateError, OSError, sqlite3.Error, ValueError, TypeError):
            return None
        stats = reply.get("stats") if isinstance(reply, dict) and isinstance(reply.get("stats"), dict) else {}
        text = reply.get("text") if isinstance(reply, dict) else None
        if (
            stats.get("finish") != "length"
            or stats.get("dropped") is True  # A cloud connection that dropped: the reply keeps its note and Continue.
            or reply.get("reasoning_only") is True
            or reply.get("author") == "opencode"
            or reply.get("structured")
            or not isinstance(text, str)
            or not text.strip()
        ):
            return None
        return {"event": int(row["id"]), "text": text, "body": reply}

    def continues_new_turn(thread: str) -> bool:
        """1.1.51 (STRATAFINISH; the lead's real Flash-Next runs on the big model engine, 2026-11-18 ~4 AM: a new-turn
        continuation came out exact about 60 percent of the time on a list, the rest restarting it, skipping a line or
        stopping): this chat's replies come from this PC's model on an engine with no prefill (Strata), so a Continue is
        a new turn (manager.STRATACONTINUE), best effort. A companion's cut reply there is not finished by itself (the
        person's Continue still is): it ends at its last whole sentence (companion_tidy) at once. A cloud model's too
        (1.1.77): each finish would also be one more paid request nobody asked for."""
        try:
            if manager.cloud is not None and manager.cloud.is_cloud(thread):
                return CloudModel.prefill is False
        except Exception:  # Unreadable: as this PC's.
            pass
        return getattr(manager.model, "prefill", True) is False

    def companion_tidy(thread: str, cut: dict[str, Any]) -> None:
        """A companion's own reply still cut at its length limit after its finishes: back to its last whole sentence
        (companion_scene.whole_sentences), saved in its place and no longer marked cut off (its stats say
        ended_at_cap). Left as it is when it holds no whole sentence."""
        whole = companion_scene.whole_sentences(cut["text"])
        if whole is None:
            return
        body = dict(cut["body"])
        stats = dict(body.get("stats") or {}) | {"finish": "stop", "ended_at_cap": True}
        with contextlib.suppress(StateError, OSError, sqlite3.Error, ValueError, TypeError):
            store.replace_event(
                thread, cut["event"], "assistant", body | {"text": whole, "stats": stats, "replaces": cut["event"]}
            )

    def queued_companion_closed(thread: str) -> bool:
        """C3 review: whether the chat's locked companion is closed for the next queued message (1.1.68, PHONECOMP: for
        whoever queued it: a phone's message by that phone's own openings, PHONETURN's phone_starts, "" when this run
        doesn't know which phone; the PC's by the PC's)."""
        items = message_queue.view(thread)["items"]
        first = items[0] if items and isinstance(items[0], dict) else {}
        phone = (phone_starts.get((thread, first.get("id"))) or "") if first.get("phone") is True else None
        with locks.turn_phone(phone):
            return locks.companion_chat_closed(store, thread)

    async def scene_fix_nudge(thread: str) -> tuple[str, str] | None:
        """SCENEFIX (scene_fix.py): ("scene_fix", its prompt) when the turn that just ended answered a Scene Kit brief whose
        fix run is still to come and the check of the built scene found something to fix; else None."""
        if coding is None or not scene_fix.enabled() or lockdown.active() or lifecycle.closing:
            return None
        if not code_local.preview_on(store):
            return None
        entry = scene_fix.pending(store, thread)
        if entry is None or code_goal.last_ended(store, thread) in ("refusal", "guard"):
            return None
        if code_goal.asks_person(code_goal.last_reply(store, thread)):
            return None  # The reply asked the person something: their answer comes first.
        root = coding.bridge.root_for(thread)
        try:
            built = root is not None and project_open.resolve(Path(root), entry).is_file()
        except (StateError, OSError):
            built = False
        if not built:
            return None
        try:  # A check that fails sends nothing: the turn loop goes on as if there were no fix run.
            picture = scene_fix.picture(store, thread)
            seen = await scene_fix.review(coding.bridge.preview, thread, entry, picture=picture)
            text = scene_fix.prompt(entry, scene_fix.findings(seen), picture=picture, round=scene_fix.sent(store, thread) + 1)
        except Exception:
            return None
        if message_queue.view(thread)["items"] or lifecycle.closing or lockdown.active():
            return None  # The person wrote meanwhile (theirs goes first), or Foldmate is locking or closing.
        return None if text is None else (scene_fix.AUTO, text)

    async def goal_review(thread: str, rounds: int) -> tuple[tuple[str, str] | None, i18n.Text | None] | None:
        """GOALCHECK (code_goal_check.py): the check of the goal the turn that just ended worked on: (OpenCode's next prompt or
        None, a notice or None), or None when nothing was checked and code_goal decides."""
        step, goal = getattr(coding, "goal_steps", {}).pop(thread, None), code_goal_check.on(store, thread)
        if coding is None or step is None or goal is None or lifecycle.closing or not code_goal_check.due(store, thread, step):
            return None
        at, found = (store.goal_state(thread) or {}).get("at"), None
        if step.request is not None:
            activity.report(thread, "goal")
            try:
                found = await coding.review_goal(thread, goal, step)
            finally:
                activity.report(thread, "idle")
        if code_goal_check.on(store, thread) != goal or (store.goal_state(thread) or {}).get("at") != at:
            return None  # Paused, deleted or set again meanwhile: the verdict was on the goal as it was.
        if lifecycle.closing or (message_queue.view(thread)["items"] and (found or {}).get("verdict") != "done"):
            return None, None  # Foldmate is locking or closing, or the person wrote meanwhile: theirs goes first.
        return code_goal_check.after(store, thread, step, found, rounds)

    async def work(thread: str) -> None:
        def note(said: str | i18n.Text) -> None:
            note_thread(thread, said)

        auto_steps = 0
        between = False  # QUEUEPICSTOP: a reply is written and the queue's next message is being started.
        checking = False  # GOALCHECK: a reply is written and its goal is being checked.
        finishes = 0  # COMPANION_FINISHES for the message being answered.
        goal_rounds, went_on, loop_said = 0, False, False  # CODEGOAL / CODEGOON / CODELOOP since the person's last message.
        guards = 0  # CODEGUARD's prompts since then.
        answered = False
        turn_outcomes.pop(thread, None)
        # A room's round (Rooms P2a): the newest message's speakers answer it one at a time, in
        # order. A message that names none is answered by the owner alone, as before Rooms.
        plan: tuple[list[str], int] | None = None
        try:
            while True:
                plan = room_records.current_round(store, thread)
                refused = room_closed(thread)
                if refused:
                    if plan is not None:  # Nobody runs: the note says so.
                        room_records.save_round(store, thread, plan[0], len(plan[0]))
                    note(refused)
                    break
                outcome: str | None = None
                if plan is not None:
                    named, at = plan
                    if at >= len(named):
                        break  # The round ended; only a new message, or a redo, starts another.
                    skipped = skip_reason(thread, named[at])
                    if skipped:
                        if named[at] not in locks.hidden_companions(store):  # Hidden: not even "a locked companion".
                            note(skipped)
                        room_records.save_round(store, thread, named, at + 1)
                        if at + 1 < len(named) or not answered:
                            continue
                        # The round's last speaker was skipped after others answered: the queue
                        # goes on below, as after an answer (Codex 030: its follow-ups stayed put).
                    else:
                        with locks.turn_phone(turn_phone_of(thread)):  # PHONETURN (1.1.68)
                            outcome = await manager.reply(thread, speaker=named[at])
                else:
                    code_goal.started(store, thread)
                    # PHONETURN (1.1.68): a reply to a phone's message reads other chats as that phone may.
                    with locks.turn_phone(turn_phone_of(thread)):
                        outcome = await manager.reply(thread)
                if outcome is not None:
                    turn_outcomes[thread] = outcome
                    answered = answered or outcome == "answered"
                    if outcome == "answered" and plan is None and not lifecycle.closing:
                        # B1141-11: a continuation that added no words is not tried again by itself.
                        stalled = manager.continue_stalled.pop(thread, None) is not None
                        cut = companion_cut(thread)
                        if cut is not None and not stalled and finishes < COMPANION_FINISHES and not continues_new_turn(thread):
                            finishes += 1  # It goes on from its own words (a prefill), as Continue does.
                            manager.continuing[thread] = cut
                            continue
                        if cut is not None:
                            # 1.1.42 (B1141-11, B1141-15; the owner, 2026-11-15: "Responses still cut off in companions"):
                            # its finishes ran out or added nothing. It ends at its last whole sentence, not mid-word,
                            # whatever is sent next; a reply with no whole sentence keeps its notice and Continue.
                            companion_tidy(thread, cut)
                    if outcome != "answered" and auto_steps < 20 and await auto_browser(thread):
                        auto_steps += 1
                        continue
                    # 1.1.38 (the owner: "qued messages still dont work in companions"): in a companion's own chat a
                    # turn that ended with no visible answer doesn't hold the queue: what the person sent meanwhile is
                    # conversation, sent as queued. A failed turn or an approval still holds it for review.
                    # 1.1.38 review: only a quiet end (Manager.quiet_ends: no call but its own memory and ledger, nothing
                    # cut off), never a step limit or a cut call, which still hold the queue for review.
                    quiet = outcome == "incomplete" and plan is None and thread in getattr(manager, "quiet_ends", ()) and companion_own(thread)
                    if outcome != "answered" and not quiet:
                        if outcome != "approval":  # Fail-stop; an approval holds the round.
                            end_round(thread, plan, failed=True)
                            if plan is None and manager.codes_directly(thread):
                                code_goal.stopped(store, thread, goal_rounds, "failed")  # Its reply says why.
                        pause_queue(
                            thread, "Review the last result or approval before resuming.", reply_ended=outcome != "approval"
                        )
                        break
                    if plan is not None:
                        named, at = plan
                        room_records.save_round(store, thread, named, at + 1)
                        if at + 1 < len(named):
                            continue  # The next speaker answers the same message.
                if lifecycle.closing:
                    break
                if isinstance(store, EncryptedStore) and message_queue.view(thread)["items"]:
                    store.require_turn_space()
                if message_queue.view(thread)["items"] and queued_companion_closed(thread):
                    # C3 review: a chat whose companion closed meanwhile sends no queued message.
                    pause_queue(thread, "Locked. Open it to resume.")
                    break
                # CODEGOAL / CODEGOON (code_goal.py): a Code turn that ended with work left gets its next prompt at once,
                # unless the person has a message waiting (theirs goes first) or steered one.
                if outcome == "answered" and plan is None and thread not in code_steers and manager.codes_directly(thread):
                    if message_queue.view(thread)["items"]:
                        # B1154-03: the person's queued message goes first, but a "Goal met:" in this reply still stands.
                        code_goal.note_met(store, thread, looped=coding is not None and thread in coding.looped)
                    else:
                        looped = coding.looped.pop(thread, None) if coding is not None else None
                        checking = True  # 1.1.77: during both checks, so a Stop says "Stopped.": the reply is written.
                        # SCENEFIX (scene_fix.py): a Scene Kit build's own fix run goes first, once per brief.
                        nudge = await scene_fix_nudge(thread) if looped is None else None
                        checked = None
                        if nudge is None and looped is None:
                            checked = await goal_review(thread, goal_rounds)
                        checking = False
                        if lifecycle.closing:
                            break  # As above: what the checks took, Foldmate may be closing by now.
                        written = bool(message_queue.view(thread)["items"]) or thread in code_steers
                        if checked is None and nudge is None and written:
                            # 1.1.77: written while the scene was looked at. The goal's own prompt went ahead of it.
                            code_goal.note_met(store, thread, looped=looped is not None)
                            checked = None, None
                        if checked is not None:
                            nudge, found = checked
                            if found is not None:
                                note(found)
                        elif nudge is None:
                            nudge = code_goal.next_prompt(store, thread, goal_rounds, went_on, looped, loop_said, guards)
                        if nudge is not None:
                            kind, text = nudge
                            goal_rounds += kind == "goal"
                            went_on = went_on or kind == "go_on"
                            guards += kind == "guard"
                            loop_said = loop_said or kind == "loop"
                            if kind == "loop" and coding is not None:
                                coding.carry_loop(thread)  # LOOPCARRY: "Don't run it again" is the guard's too.
                            # CODEGUARD's shows as a go-on ("Sent automatically to go on").
                            sent_as = "go_on" if kind == "guard" else kind
                            store.append(thread, "user", code_goal.prompt_body(store, thread, sent_as, text))
                            continue
                        paused = None
                        if checked is None:
                            paused = code_goal.stopped(store, thread, goal_rounds, None if looped is None else "loop")
                        if paused is not None:
                            note(paused)
                finishes = 0  # The next queued message is a new one to answer.
                goal_rounds, went_on, loop_said, guards = 0, False, False, 0  # A person's message: all start again.
                # B1162-35 in the same session (1.1.63): a steer this reply ended without reading goes next, unmarked,
                # ahead of what was queued before it (as CODESTEER's below), never into the next message's reply.
                with contextlib.suppress(StateError, OSError):
                    message_queue.release_steered(thread)
                # CODESTEER: the steered message goes first, whatever was queued before it.
                steered_id = code_steers.pop(thread, None)
                if steered_id is not None and any(item["id"] == steered_id for item in message_queue.view(thread)["items"]):
                    DEFERRED.set(False)  # STALL: the person's own message goes next, saved as it commits.
                    if not message_queue.advance(thread, identifier=steered_id, resume=True):
                        break
                    continue
                # QUEUEPIC (1.1.69; VIDEOIDLE): a message queued while the reply ran takes the live view's picture
                # of now as its turn starts (the person's words were said to what is on view now).
                between = True  # Reset only once the picture is taken: a Stop inside the wait reads it (below).
                picture, mark = await queued_picture(thread)
                between = False
                # STALL: what goes next is the person's own message, saved as it commits; with nothing waiting, the
                # turn that ends here keeps its own way of saving (an idle prompt's end mark is deferred too).
                was_deferred = DEFERRED.get()
                DEFERRED.set(False)
                try:
                    went = message_queue.advance(thread, picture=picture)
                finally:
                    queued_picture_done(thread, picture, mark)
                if not went:
                    DEFERRED.set(was_deferred)
                    break
                with contextlib.suppress(StateError, OSError):  # Stop before its first word gives this one back.
                    started_by[thread] = newest_message(thread)
        except asyncio.CancelledError:
            if checking:  # GOALCHECK: Stop while the goal was being checked: the reply stands.
                note(i18n.text("notice.stopped", "Stopped."))
            if between or checking:
                # QUEUEPICSTOP (1.1.69, the bug review's L1): Stop (or Send now's stop) landed after the reply was
                # written, while the queue's next message was taking its picture of the live view. The reply stands
                # as it ended; the queue is held as Stop asks; nothing says "No reply was written yet" under it.
                pause_queue(thread, "Stopped. Review the last result before resuming.")
                raise
            turn_outcomes[thread] = "stopped"
            end_round(thread, plan)  # Stop ends the round.
            pause_queue(thread, "Stopped. Review the last result before resuming.")
            # Only a turn that sent an action may have changed something (the newcomer audit:
            # every Stop warned, even in a plain chat). The written text was kept as the reply.
            if thread in steer_cuts:
                pass  # 1.1.67 (CH67-02): a Steer ended the reply's words, nothing else; its message goes in now.
            elif thread in manager.code_stopped:
                # OpenCode's reply already says it stopped and what to check, with Undo (279's
                # walk: it was said twice). "Stopped." keeps the Code tab's Continue.
                note(i18n.text("notice.stopped", "Stopped."))
            elif thread in manager.dispatched:
                note(STOPPED_AFTER_ACTION_SAID)
            elif thread not in manager.kept_stop:
                note(i18n.text("notice.stopped_no_reply", "Stopped. No reply was written yet."))
            raise
        except (ContextError, StorageQuotaError, StorageWriteError) as exc:
            turn_outcomes[thread] = "failed"
            end_round(thread, plan, failed=True)
            pause_queue(thread, "A turn failed. Review the last result before resuming.")
            reason = str(exc).rstrip()
            if key := getattr(exc, "key", None):
                # 1.1.77: with its key, so the page shows it in its language (it was saved as English words alone).
                note(i18n.Text(str(key), reason, dict(getattr(exc, "vars", None) or {})))
                if thread in manager.dispatched:
                    note(
                        i18n.text(
                            "model_failure.dispatched",
                            "Something was already done on the way to that reply. Check its result before you try again.",
                        )
                    )
            else:
                if reason and not reason.endswith((".", "!", "?")):
                    reason += "."
                # Only a turn that sent an action may have changed something, as Stop and a model
                # failure say it (qa354: a plain chat's too-long message warned about one).
                if thread in manager.dispatched:
                    reason += " A previously dispatched action may have completed; inspect it before retrying."
                note(reason)
        except ModelFailure as exc:
            # This PC's model failed for a known reason: that reason's fixed sentence, in the
            # page's language (manager.failure), never the model server's own words.
            turn_outcomes[thread] = "failed"
            end_round(thread, plan, failed=True)
            pause_queue(thread, "A turn failed. Review the last result before resuming.")
            note(i18n.Text(str(getattr(exc, "key", "")), str(exc), dict(getattr(exc, "vars", None) or {})))
            if thread in manager.dispatched:
                note(
                    i18n.text(
                        "model_failure.dispatched",
                        "Something was already done on the way to that reply. Check its result before you try again.",
                    )
                )
        except (CloudError, lockdown.LockdownError) as exc:
            # A cloud refusal or local-only lockdown: its own plain message, never a switch.
            turn_outcomes[thread] = "failed"
            end_round(thread, plan, failed=True)
            pause_queue(thread, "A turn failed. Review the last result before resuming.")
            note(i18n.said(exc))  # Keyed: in the person's language, and the page adds the way to more credits (creditsLine).
        except Exception:
            turn_outcomes[thread] = "failed"
            end_round(thread, plan, failed=True)
            pause_queue(thread, "A turn failed. Review the last result before resuming.")
            # 1.1.64 (FAILWORDS, pass 3): keyed, so the page shows it in the person's language (it was English everywhere); the
            # page's tone, Try again and an automation's row go by the key, and by the old words in a notice saved before.
            note(
                i18n.text(
                    "notice.turn_failed",
                    "That reply couldn't be finished. Your message is still here; try again.",
                )
            )
        finally:
            clear_turn_marker(thread)
            if desktop is not None:
                desktop.person_hands_back(thread)  # Its task ended while the person had the computer.
            if not DEFERRED.get():
                # REPLYSAVE: the person's own turn ended (an idle prompt's or a quiet moment's keeps the timer: its
                # silent ones are swept a moment later, and each write is the whole profile).
                save_soon()
            if turn_outcomes.get(thread) != "approval":
                with contextlib.suppress(Exception):  # GOALSTOP: whatever ended them, nothing works on a goal still on.
                    if manager.codes_directly(thread):
                        code_goal.ended(store, thread)
            if desktop is not None and turn_outcomes.get(thread) != "approval":
                desktop.end_task(thread)  # W539: an allowed task ends with its turn.
                desktop.lent.discard(thread)  # TEXTBAR: desktop control lent to a phone's turn too.
            if images is not None:  # 1.1.77: a chat locked while it worked went on; what it held since goes now.
                images.forget_closed(lock_view.closed_among)
            if desktop is not None and not lifecycle.closing:
                # FOLLOWUP (job_followup.py): a job that ended during this turn, unread, goes on now; and the reply
                # says when PC commands are still running here (Grok Build 1.0.79's end-of-turn count).
                for waiting_row in followup_waiting.pop(thread, []):  # Every job that ended here, not only the last (B1160-16).
                    asyncio.get_running_loop().call_soon(job_finished, waiting_row)
                if answered:
                    with contextlib.suppress(Exception):
                        running = sum(
                            row.owner[0] == thread and row.finished is None
                            for row in list(desktop.command_jobs.records.values())
                        )
                        if running and job_followup.enabled() and not followup_blocked(thread):
                            goes_on = approval_modes.mode(store, thread) in ("auto", "full")
                            capped = job_followup.followups_since_person(store, thread) >= job_followup.FOLLOWUP_MAX
                            said = job_followup.running_notice(running, goes_on, capped=capped)
                            if said is not None:
                                note_thread(thread, said)
            if answered and not lifecycle.closing:
                launch_title(thread)
                # Chunk three: a conversation at the compaction mark is indexed now, in the background,
                # not at the start of the next message (compact_ahead.py). It yields to any request.
                compacting_ahead.turn_ended(thread)
            prewarm.turn_ended()  # A read-ahead that waited for this turn may run now (round 06).
            later.turn_ended()

    title_tasks: dict[str, asyncio.Task[Any]] = {}

    def foreground_idle(thread: str) -> bool:
        """Including a NEW job in this chat, after the old worker scheduled its name."""
        replies = any(not task.done() for task in jobs.values())
        coding_busy = coding is not None and getattr(coding, "active_thread", None) is not None
        return not (
            lifecycle.closing
            or replies
            or deciding
            or coding_busy
            or (models is not None and models.busy)
            or message_queue.view(thread)["items"]
        )

    def model_idle(thread: str) -> bool:
        """A woken exclusive waiter still has priority, even before it holds the lock."""
        return foreground_idle(thread) and manager.router.inference.free()

    def title_wanted(thread: str) -> bool:
        return (
            foreground_idle(thread)
            and chat_web.ui_preferences(store).get("auto_titles") is not False
        )

    async def title_request(thread: str, messages: list[dict[str, Any]]) -> str | None:
        """Holds the one inference slot for the short request, but only if it is free right
        now: a reply or API call that is waiting always goes first. With requests at once it
        takes a shared slot only when one is free and fits right now (router.InferenceGate)."""
        inference = manager.router.inference
        gate = getattr(inference, "gate", None)
        if gate is not None and gate.shared():
            # Its prompt's byte bound plus short_reply's 40-token answer.
            size = len(json.dumps(messages, ensure_ascii=False).encode())
            cost = size + PROMPT_ALLOWANCE + 40
            if not title_wanted(thread) or not inference.free() or not gate.fits(cost):
                return None
            async with inference.slot(
                cost, capacity=gate.capacity, slots=gate.slots, priority="automation"
            ):
                if not title_wanted(thread):
                    return None  # Slot acquisition can yield; do not displace a new reply.
                return await manager.model.short_reply(messages)
        lock = manager.router.inference.lock
        if not title_wanted(thread) or not inference.free():
            return None
        async with lock:
            if not title_wanted(thread):
                return None
            return await manager.model.short_reply(messages)

    def forget_title(thread: str, task: asyncio.Task[Any] | None) -> None:
        if title_tasks.get(thread) is task:
            title_tasks.pop(thread, None)

    def launch_title(thread: str) -> None:
        if temporary_chats.temporary(store, thread):
            return  # Never kept: no title is made from it (TEMPCHAT).
        previous = title_tasks.get(thread)
        if previous is not None and not previous.done():
            return  # One optional owner per chat; never a backlog of naming requests.
        task = asyncio.create_task(name_thread(thread))
        title_tasks[thread] = task
        lifecycle.track(task)
        # Cancellation before coroutine entry cannot reach its finally.
        task.add_done_callback(lambda done: forget_title(thread, done))

    async def name_thread(thread: str, late: bool = False) -> None:
        """LM Studio-style automatic names: once, after the first reply, only when idle. ``late``: the model keeps one chat, and
        the person has left this one (late_titles.py)."""
        try:
            asked: list[int] = []

            async def ask(messages: list[dict[str, Any]]) -> str | None:
                asked.append(1)
                return await title_request(thread, messages)

            if not late:
                await asyncio.sleep(0.2)  # Let this thread's own job finish first.
                if title_wanted(thread) and await asyncio.to_thread(needs_name, thread) and not await asyncio.to_thread(local_runtime.keeps_chats):
                    later.wait(thread)
                    return
            await auto_titles.maybe_title(
                store,
                thread,
                enabled=lambda: chat_web.ui_preferences(store).get("auto_titles") is not False,
                idle=lambda: model_idle(thread),
                ask=ask,
            )
            if late and asked:
                prewarm.loaded()  # The engine holds no chat now: what every new one starts with is read ahead, as after a load.
        finally:
            forget_title(thread, asyncio.current_task())

    def needs_name(thread: str) -> bool:
        try:
            return auto_titles.automatic_name(store, thread) is not None
        except (StateError, OSError, ValueError, KeyError, TypeError):
            return False  # Deleted meanwhile.

    async def name_late(thread: str) -> bool:
        if not await asyncio.to_thread(needs_name, thread):
            return True
        task = title_tasks[thread] = asyncio.create_task(name_thread(thread, late=True))  # A reply that starts cancels it, as any name.
        await asyncio.wait([task])
        return not await asyncio.to_thread(needs_name, thread)

    later = late_titles.LateTitles(name_late, track=lifecycle.track)

    def skill_draft_ready(thread: str) -> None:
        """Before a skill draft (skills_web.py): refused plainly, never waited for, while this
        chat's reply runs, while the model is busy, or while no model is loaded. A draft uses this
        PC's model as the automatic names do (title_request), so lockdown doesn't stop it and
        nothing goes to a cloud model."""
        if thread in deciding or (thread in jobs and not jobs[thread].done()):
            raise i18n.error(
                StateError,
                "error.skill_wait_reply",
                "Wait for the reply to finish, then make the skill.",
            )
        if models is not None and models.busy:
            raise i18n.error(
                StateError,
                "error.model_busy_retry",
                "A model is being loaded or unloaded. Wait until that is done, then try again.",
            )
        listening = getattr(models, "listening", None)
        if callable(listening) and listening() is False:
            raise StateError("Load a model first, then make the skill")

    async def skill_draft_reply(thread: str, messages: list[dict[str, Any]]) -> str | None:
        """One short request to this PC's model, holding its slot as a title does, but refused
        (not queued) while another reply holds the model."""
        inference = manager.router.inference
        gate = getattr(inference, "gate", None)
        busy = "The model is busy with another reply. Wait for it to finish, then make the skill"
        if gate is not None and gate.shared():
            # Its prompt's byte bound plus the reply's room, as title_request does.
            size = len(json.dumps(messages, ensure_ascii=False).encode())
            cost = size + PROMPT_ALLOWANCE + skills.DRAFT_TOKENS
            if not inference.free() or not gate.fits(cost):
                raise StateError(busy)
            async with inference.slot(
                cost, capacity=gate.capacity, slots=gate.slots, priority="chat"
            ):
                skill_draft_ready(thread)
                return await draft_reply(
                    manager.model, messages, skills.DRAFT_TOKENS, skills.DRAFT_SECONDS
                )
        if not inference.free():
            raise StateError(busy)
        async with inference.lock:
            skill_draft_ready(thread)
            return await draft_reply(
                manager.model, messages, skills.DRAFT_TOKENS, skills.DRAFT_SECONDS
            )

    def choice_of(thread: str, event: Any = None) -> dict[str, Any]:
        """The research and route of the message a turn answers: the user message with id
        ``event`` (an edit or a redo), else the conversation's newest one."""
        with store.db() as db:
            row = None
            if type(event) is int:
                row = db.execute(
                    "SELECT body FROM events WHERE id=? AND thread_id=? AND kind='user'",
                    (event, thread),
                ).fetchone()
            if row is None:
                row = db.execute(
                    "SELECT body FROM events WHERE thread_id=? AND kind='user' "
                    "ORDER BY id DESC LIMIT 1",
                    (thread,),
                ).fetchone()
        body = json.loads(row["body"]) if row is not None else {}
        body = body if isinstance(body, dict) else {}
        return {"research": body.get("research"), "route": body.get("route")}

    def local_turn(thread: str, choice: dict[str, Any] | None = None) -> bool:
        """Whether a turn needs this PC's chat model loaded. A cloud conversation's doesn't, nor
        does a message that goes straight to OpenCode on the project's Zen model (zen_models.py).
        ``choice`` is that message's; None is the turn that starts now (manager.zen_turn)."""
        if cloud is not None and cloud.optins(thread) is not None:
            return False
        zen = manager.zen_turn(thread) if choice is None else manager.zen_sends(thread, choice)
        return not zen

    def first_model_coming(thread: str, choice: dict[str, Any] | None) -> bool:
        """FIRSTQUESTION (1.1.77): whether this message waits for the first model (first_run.coming): it needs this PC's
        model, the person has chosen one, and none can answer yet."""
        if first_runner is None or not first_runner.coming() or not local_turn(thread, choice):
            return False
        listening = getattr(models, "listening", None)
        return bool(models and models.busy) or (callable(listening) and listening() is False)

    def queued_choice(thread: str, identifier: str | None) -> dict[str, Any] | None:
        """The research and route of the queued message a resume sends: the named one, or the
        first."""
        items = message_queue.view(thread)["items"]
        item = next((i for i in items if identifier is None or i["id"] == identifier), None)
        if item is None:
            return None
        return {"research": item.get("research"), "route": item.get("route")}

    def check_capacity(thread: str, choice: dict[str, Any] | None = None) -> None:
        # A cloud conversation needs no local model (send_message): a load never holds it up
        # (bug hunt, 2026-10-21: it was refused here after send_message let it through). Nor does
        # OpenCode Zen's task (local_turn).
        # RECOVER, GOODSTART: an engine that comes back by itself, or with Vision for a picture, is waited for by the turn.
        if local_turn(thread, choice) and models and models.busy and not (keeper is not None and keeper.coming()):
            raise StateError("Wait for the model operation to finish before sending messages")
        if store.thread(thread)["bot_id"] in deleting_bots:
            raise refusals.Refused(
                409,
                i18n.text("error.bot_going", "This bot is being deleted, so it can't be used any more."),
            )
        for finished in [key for key, task in jobs.items() if task.done()]:
            del jobs[finished]
        if thread in deciding or (thread in jobs and not jobs[thread].done()):
            raise HTTPException(409, "This thread is already working")
        if sum(not task.done() for task in jobs.values()) + len(deciding) >= 4:
            raise HTTPException(429, "Four threads are already queued")

    def mark_running(thread: str) -> None:
        check_capacity(thread)
        runtime_notices.pop(thread, None)
        with store.db() as db:
            db.execute(
                "INSERT OR REPLACE INTO shell_meta VALUES (?, 'running')", ("turn:" + thread,)
            )

    def start(thread: str) -> None:
        mark_running(thread)
        launch_work(thread)

    # 1.1.77 (take_back.py): the person's message the turn that runs now answers first. A turn that began
    # any other way (Regenerate, Edit, Continue, an approval) has none. And the chats left empty by a message taken back.
    started_by: dict[str, int] = {}
    emptied: set[str] = set()

    def newest_message(thread: str) -> int:
        with store.db() as db:
            return int(db.execute("SELECT MAX(id) FROM events WHERE thread_id=? AND kind='user'", (thread,)).fetchone()[0])

    def launch_work(thread: str) -> None:
        """Keep cancellation-before-first-step distinct from an action with uncertain effects.
        A coroutine cancelled before entry never reaches work's except/finally blocks.
        """
        started_by.pop(thread, None)
        # A newly admitted reply takes priority over housekeeping already using the model.
        # Cancel only host-owned automatic names, never replies, tools or other sessions.
        for naming in tuple(title_tasks.values()):
            if not naming.done():
                naming.cancel()
        entered = False

        async def run() -> None:
            nonlocal entered
            entered = True
            # 1.1.68 (PHONECOMP): a worker a phone's request starts reads companions as the PC does (a phone's reply sets
            # its own phone around itself, locks.turn_phone), never that request's phone (locks.PHONE_VIEW) for good.
            locks.PHONE_VIEW.set(None)
            # STALL (1.1.69): a video idle prompt's or a quiet moment's own turn has no effect outside Foldmate (no tool
            # is offered in it: tool scope reads the same camera_reacting), so its writes reach the disk a moment later
            # (Store.deferred): nine whole-profile saves on this event loop for one silent idle prompt before. Any
            # other turn's writes are saved as they commit, whatever context started this worker.
            # STALLFIX (the data-safety review's F7): by unprompted_turn, which answers False when the chat can't be
            # read (camera_reacting answers True then, to keep tools off): a failed read never defers a turn's saves.
            DEFERRED.set(unprompted_turn(thread))
            await work(thread)

        task = asyncio.create_task(run())
        jobs[thread] = task

        def finished(done: asyncio.Task[None]) -> None:
            if entered or not done.cancelled() or jobs.get(thread) is not done:
                return  # A started worker cleans itself; never touch a replacement job.
            turn_outcomes[thread] = "stopped"
            try:
                end_round(thread, room_records.current_round(store, thread))
            except (StateError, OSError):
                pass  # Storage may be closing/poisoned; keep the ordinary RAM stop notice.
            pause_queue(thread, "Stopped. Review the last result before resuming.")
            note_thread(
                thread, i18n.text("notice.stopped_no_reply", "Stopped. No reply was written yet.")
            )
            clear_turn_marker(thread)

        task.add_done_callback(finished)

    # FOLLOWUP (1.1.60, job_followup.py; the owner, 2026-11-23: "let it continue the chat without asking in approve
    # for me or higher"): a PC command that ended while its conversation was idle goes on by itself in Approve for me
    # and Full access, and says so in Ask every time. A job that ends during a turn waits here for that turn's end.
    followup_waiting: dict[str, list[Any]] = {}  # Per chat: each job that ended while its reply ran (B1160-16).

    def followup_blocked(thread: str) -> bool:
        """The host's own refusals, before job_followup.decide's (a failing check refuses)."""
        try:
            return bool(
                lifecycle.closing
                or lockdown.active()
                or turn_outcomes.get(thread) == "approval"
                or manager.codes_directly(thread)
                or room_records.current_round(store, thread) is not None
                or locks.companion_chat_closed(store, thread)
                or approval_modes.automated(store, thread)
                or approval_modes.program_conversation(store, thread)
                or approval_modes.cautious(thread)
                or temporary_chats.worker_lead(store, thread) is not None
            )
        except Exception:
            return True

    def job_finished(row: Any) -> None:
        thread = row.owner[0]
        try:
            busy = (
                thread in deciding
                or (thread in jobs and not jobs[thread].done())
                or bool(message_queue.view(thread)["items"])
            )
            if busy:
                if row.state in job_followup.ENDED:
                    followup_waiting.setdefault(thread, []).append(row)  # The running turn may read its end; if not, it goes on after.
                return
            choice = job_followup.decide(
                store,
                thread,
                row,
                busy=False,
                mode=approval_modes.mode(store, thread),
                blocked=followup_blocked(thread),
            )
            if choice is None:
                return
            row.noticed = True
            if choice == job_followup.CONTINUE:
                try:
                    mark_running(thread)
                except HTTPException:  # Four conversations already working: the person is told instead.
                    choice = job_followup.NOTICE
                else:
                    try:
                        store.append(thread, "user", job_followup.body(row))
                    except BaseException:
                        clear_turn_marker(thread)
                        raise
                    launch_work(thread)
                    return
            said = job_followup.ask_notice()
            store.append(thread, "notice", {"text": said.text, "key": said.key, "marker": job_followup.AUTO})
        except (StateError, OSError, sqlite3.Error, ValueError, TypeError):
            return  # A deleted or closing conversation: nothing goes on.

    if desktop is not None:
        desktop.command_jobs.on_finished = job_finished
    app.state.job_finished = job_finished  # The smoke harness's own desktop boards report here too (--followup).

    @app.get("/", response_model=None)
    async def index(request: Request) -> FileResponse | Response:
        # A saved Light theme is set before the first paint, so the window never flashes dark,
        # and the page opens in its language (2026-10-01): the saved choice, else the browser's,
        # from bot_shell/i18n.py's fixed list. Nothing else from the profile is embedded.
        try:
            ui = chat_web.ui_preferences(store)
        except Exception:  # A locked or unreadable profile opens dark, in the browser's language.
            ui = {}
        light = ui.get("theme") == "light"
        language = i18n.choose(ui.get("language"), request.headers.get("accept-language"))
        pane = request.query_params.get("pane") == "1"  # The split view's second conversation.
        if not light and not pane and language == "en":
            return FileResponse(ASSETS / "index.html", media_type="text/html")
        page = (ASSETS / "index.html").read_text(encoding="utf-8")
        attributes = (' data-theme="light"' if light else "") + (' data-pane="1"' if pane else "")
        page = page.replace('<html lang="en">', f'<html lang="en"{attributes}>', 1)
        page = i18n.localize(page, language)
        return Response(page, media_type="text/html", headers={"Cache-Control": "no-store"})

    @app.get(google_drive.PICKER_PATH)
    async def google_picker_page() -> FileResponse:
        """Google's file Picker, opened in the person's browser by Pick files (domain_web.py)."""
        return FileResponse(ASSETS / "google-picker.html", media_type="text/html")

    @app.get("/google-picker.js")
    async def google_picker_script() -> FileResponse:
        return FileResponse(ASSETS / "google-picker.js", media_type="text/javascript")

    @app.get("/google-picker.css")
    async def google_picker_style() -> FileResponse:
        return FileResponse(ASSETS / "google-picker.css", media_type="text/css")

    @app.get("/app.js")
    async def javascript() -> FileResponse:
        return FileResponse(ASSETS / "app.js", media_type="text/javascript")

    @app.get("/code-diffs.js")
    async def code_diff_script() -> FileResponse:
        return FileResponse(ASSETS / "code-diffs.js", media_type="text/javascript")

    @app.get("/computer-view.js")
    async def computer_view_script() -> FileResponse:
        return FileResponse(ASSETS / "computer-view.js", media_type="text/javascript")

    @app.get("/computer-view.css")
    async def computer_view_styles() -> FileResponse:
        return FileResponse(ASSETS / "computer-view.css", media_type="text/css")

    @app.get("/lock-try.js")
    async def lock_try_script() -> FileResponse:
        return FileResponse(ASSETS / "lock-try.js", media_type="text/javascript")

    @app.get("/step-words.js")
    async def step_words_script() -> FileResponse:
        return FileResponse(ASSETS / "step-words.js", media_type="text/javascript")

    @app.get("/tool-words.js")
    async def tool_words_script() -> FileResponse:
        return FileResponse(ASSETS / "tool-words.js", media_type="text/javascript")

    @app.get("/formatted-text.js")
    async def formatted_text_script() -> FileResponse:
        return FileResponse(ASSETS / "formatted-text.js", media_type="text/javascript")

    @app.get("/katex.min.js")
    async def katex_script() -> FileResponse:
        """KaTeX 0.18.10 (MIT, vendored and hash-pinned) for math in replies, MathML output only."""
        return FileResponse(ASSETS / "katex.min.js", media_type="text/javascript")

    @app.get("/api/licenses")
    async def open_source_licenses(request: Request) -> dict[str, Any]:
        """Settings > App > Open-source licenses: the bundle's third-party notices, and whether
        the bundled browser's own list is there (bot_shell/licenses.py)."""
        authorize(request)
        from app.model_hub import dictation as speech_models
        from bot_shell import licenses

        from bot_shell import tts_catalog

        # C3 Voices: the downloadable voices' credits too (CC BY's attribution: Pocket TTS), and the speech models'.
        return {
            "text": await asyncio.to_thread(licenses.text),
            "browser": licenses.has_browser(),
            "models": f"{tts_catalog.attribution_text()}\n{speech_models.CREDITS}",
        }

    @app.get("/api/licenses/browser")
    async def browser_licenses(request: Request) -> dict[str, str]:
        """The bundled browser's own components' licenses (8 MB of text): fetched on request."""
        authorize(request)
        from bot_shell import licenses

        return {"text": await asyncio.to_thread(licenses.browser_text)}

    @app.get("/chat-controls.js")
    async def chat_controls_script() -> FileResponse:
        return FileResponse(ASSETS / "chat-controls.js", media_type="text/javascript")

    @app.get("/model-controls.js")
    async def model_controls_script() -> FileResponse:
        return FileResponse(ASSETS / "model-controls.js", media_type="text/javascript")

    @app.get("/model-logos.js")
    async def model_logos_script() -> FileResponse:
        return FileResponse(ASSETS / "model-logos.js", media_type="text/javascript")

    @app.get("/imagine-makers.js")
    async def imagine_makers_script() -> FileResponse:
        """Imagine's maker marks (1.1.20): LobeHub's, bundled in ui/logos-lobehub (MIT; NOTICE.txt there)."""
        return FileResponse(ASSETS / "imagine-makers.js", media_type="text/javascript")

    @app.get("/imagine-take.js")
    async def imagine_take_script() -> FileResponse:
        """The microphone for a take in Imagine, on the audio thread (1.1.77)."""
        return FileResponse(ASSETS / "imagine-take.js", media_type="text/javascript")

    @app.get("/imagine-loudness.js")
    async def imagine_loudness_script() -> FileResponse:
        """AUDIODYN: the Audio Studio's loudness and peak maths (K-weighting, gated LUFS, true peak, limiter): pure."""
        return FileResponse(ASSETS / "imagine-loudness.js", media_type="text/javascript")

    @app.get("/imagine-anim-core.js")
    async def imagine_anim_core_script() -> FileResponse:
        """Imagine's animation engine (1.2 chunk two): pure, loaded before the Animation editor's sheet (imagine.js, IMAGINE_CORES)."""
        return FileResponse(ASSETS / "imagine-anim-core.js", media_type="text/javascript")

    @app.get("/imagine-fx-core.js")
    async def imagine_fx_core_script() -> FileResponse:
        """C59: the video transitions and effects (the pure model the editors' preview and export share), loaded before them."""
        return FileResponse(ASSETS / "imagine-fx-core.js", media_type="text/javascript")

    @app.get("/model-pick.js")
    async def model_pick_script() -> FileResponse:
        return FileResponse(ASSETS / "model-pick.js", media_type="text/javascript")

    @app.get("/model-pick.css")
    async def model_pick_stylesheet() -> FileResponse:
        return FileResponse(ASSETS / "model-pick.css", media_type="text/css")

    @app.get("/imagine-private.js")
    async def imagine_private_script() -> FileResponse:
        """Private generation's switch, its door and its keep of unsaved work: loaded before Imagine's pages."""
        return FileResponse(ASSETS / "imagine-private.js", media_type="text/javascript")

    @app.get("/imagine-private.css")
    async def imagine_private_style() -> FileResponse:
        return FileResponse(ASSETS / "imagine-private.css", media_type="text/css")

    @app.get("/imagine.js")
    async def imagine_script() -> FileResponse:
        return FileResponse(ASSETS / "imagine.js", media_type="text/javascript")

    @app.get("/imagine.css")
    async def imagine_style() -> FileResponse:
        return FileResponse(ASSETS / "imagine.css", media_type="text/css")

    @app.get("/model-library.js")
    async def model_library_script() -> FileResponse:
        return FileResponse(ASSETS / "model-library.js", media_type="text/javascript")

    @app.get("/model-list.js")
    async def model_list_script() -> FileResponse:
        """What every model browser shows of a model from the model list (1.1.77)."""
        return FileResponse(ASSETS / "model-list.js", media_type="text/javascript")

    @app.get("/hub-new.js")
    async def hub_new_script() -> FileResponse:
        """Models, Discover: the New part (1.1.77)."""
        return FileResponse(ASSETS / "hub-new.js", media_type="text/javascript")

    @app.get("/runtimes.js")
    async def runtimes_script() -> FileResponse:
        return FileResponse(ASSETS / "runtimes.js", media_type="text/javascript")

    @app.get("/hardware.js")
    async def hardware_script() -> FileResponse:
        return FileResponse(ASSETS / "hardware.js", media_type="text/javascript")

    @app.get("/whats-new.js")
    async def whats_new_script() -> FileResponse:
        return FileResponse(ASSETS / "whats-new.js", media_type="text/javascript")

    @app.get("/motion.js")
    async def motion_script() -> FileResponse:
        return FileResponse(ASSETS / "motion.js", media_type="text/javascript")

    @app.get("/updates.js")
    async def updates_script() -> FileResponse:
        return FileResponse(ASSETS / "updates.js", media_type="text/javascript")

    @app.get("/browser-view.js")
    async def browser_view_js() -> FileResponse:
        return FileResponse(ASSETS / "browser-view.js", media_type="text/javascript")

    @app.get("/browser-native.js")
    async def browser_native_script() -> FileResponse:
        return FileResponse(ASSETS / "browser-native.js", media_type="text/javascript")

    @app.get("/browser-pick.js")
    async def browser_pick_script() -> FileResponse:
        return FileResponse(ASSETS / "browser-pick.js", media_type="text/javascript")

    @app.get("/browser-pane.css")
    async def browser_pane_stylesheet() -> FileResponse:
        return FileResponse(ASSETS / "browser-pane.css", media_type="text/css")

    @app.get("/setup.js")
    async def setup_script() -> FileResponse:
        return FileResponse(ASSETS / "setup.js", media_type="text/javascript")

    @app.get("/terms.js")
    async def terms_script() -> FileResponse:
        return FileResponse(ASSETS / "terms.js", media_type="text/javascript")

    @app.get("/split.js")
    async def split_js() -> FileResponse:
        return FileResponse(ASSETS / "split.js", media_type="text/javascript")

    @app.get("/code-terminal.js")
    async def code_terminal_js() -> FileResponse:
        return FileResponse(ASSETS / "code-terminal.js", media_type="text/javascript")

    @app.get("/code-terminal.css")
    async def code_terminal_css() -> FileResponse:
        return FileResponse(ASSETS / "code-terminal.css", media_type="text/css")

    @app.get("/code-setup.js")
    async def code_setup_js() -> FileResponse:
        return FileResponse(ASSETS / "code-setup.js", media_type="text/javascript")

    @app.get("/code-setup.css")
    async def code_setup_css() -> FileResponse:
        return FileResponse(ASSETS / "code-setup.css", media_type="text/css")

    # This task: the Code tab's right sidebar (code-sidebar.js); its own two files.
    @app.get("/code-sidebar.js")
    async def code_sidebar_js() -> FileResponse:
        return FileResponse(ASSETS / "code-sidebar.js", media_type="text/javascript")

    @app.get("/code-sidebar.css")
    async def code_sidebar_css() -> FileResponse:
        return FileResponse(ASSETS / "code-sidebar.css", media_type="text/css")

    # GITVIEW and DIFFCOMMENTS (1.1.77): the Changes panel's Git view and the comments on a change's lines.
    @app.get("/code-git.js")
    async def code_git_js() -> FileResponse:
        return FileResponse(ASSETS / "code-git.js", media_type="text/javascript")

    @app.get("/code-comments.js")
    async def code_comments_js() -> FileResponse:
        return FileResponse(ASSETS / "code-comments.js", media_type="text/javascript")

    @app.get("/chat-menus.css")
    async def chat_menus_style() -> FileResponse:
        return FileResponse(ASSETS / "chat-menus.css", media_type="text/css")

    @app.get("/code-changes.css")
    async def code_changes_css() -> FileResponse:
        return FileResponse(ASSETS / "code-changes.css", media_type="text/css")

    @app.get("/split.css")
    async def split_css() -> FileResponse:
        return FileResponse(ASSETS / "split.css", media_type="text/css")

    @app.get("/pc-activity.js")
    async def pc_activity_js() -> FileResponse:
        return FileResponse(ASSETS / "pc-activity.js", media_type="text/javascript")

    @app.get("/pc-commands.js")
    async def pc_commands_js() -> FileResponse:
        return FileResponse(ASSETS / "pc-commands.js", media_type="text/javascript")

    @app.get("/pc-commands.css")
    async def pc_commands_css() -> FileResponse:
        return FileResponse(ASSETS / "pc-commands.css", media_type="text/css")

    @app.get("/pc-activity.css")
    async def pc_activity_css() -> FileResponse:
        return FileResponse(ASSETS / "pc-activity.css", media_type="text/css")

    @app.get("/system-monitor.js")
    async def system_monitor_js() -> FileResponse:
        return FileResponse(ASSETS / "system-monitor.js", media_type="text/javascript")

    @app.get("/system-monitor.css")
    async def system_monitor_css() -> FileResponse:
        return FileResponse(ASSETS / "system-monitor.css", media_type="text/css")

    @app.get("/pills.js")
    async def pills_js() -> FileResponse:
        return FileResponse(ASSETS / "pills.js", media_type="text/javascript")

    @app.get("/pills.css")
    async def pills_css() -> FileResponse:
        return FileResponse(ASSETS / "pills.css", media_type="text/css")

    @app.get("/canvas.js")
    async def canvas_js() -> FileResponse:
        return FileResponse(ASSETS / "canvas.js", media_type="text/javascript")

    @app.get("/notebook.js")
    async def notebook_js() -> FileResponse:
        return FileResponse(ASSETS / "notebook.js", media_type="text/javascript")

    @app.get("/notebook.css")
    async def notebook_css() -> FileResponse:
        return FileResponse(ASSETS / "notebook.css", media_type="text/css")

    @app.get("/preview.js")
    async def preview_js() -> FileResponse:
        return FileResponse(ASSETS / "preview.js", media_type="text/javascript")

    @app.get("/links.js")
    async def links_script() -> FileResponse:
        return FileResponse(ASSETS / "links.js", media_type="text/javascript")

    @app.post("/api/open-link")
    async def open_link(request: Request) -> dict[str, bool]:
        """A link the person clicked opens in their default browser."""
        authorize(request)
        url = links.checked((await body(request)).get("url"))
        await asyncio.to_thread(links.open_in_browser, url)
        return {"opened": True}

    @app.get("/style.css")
    async def stylesheet() -> FileResponse:
        return FileResponse(ASSETS / "style.css", media_type="text/css")

    @app.get("/recovery.js")
    async def recovery_javascript() -> FileResponse:
        return FileResponse(ASSETS / "recovery.js", media_type="text/javascript")

    @app.get("/saved-copies.js")
    async def saved_copies_javascript() -> FileResponse:
        return FileResponse(ASSETS / "saved-copies.js", media_type="text/javascript")

    @app.get("/screenshots.js")
    async def screenshots_javascript() -> FileResponse:
        return FileResponse(ASSETS / "screenshots.js", media_type="text/javascript")

    @app.get("/workspace.js")
    async def workspace_script() -> FileResponse:
        return FileResponse(ASSETS / "workspace.js", media_type="text/javascript")

    @app.get("/developer.js")
    async def developer_script() -> FileResponse:
        return FileResponse(ASSETS / "developer.js", media_type="text/javascript")

    @app.get("/bot-templates.js")
    async def bot_templates_script() -> FileResponse:
        return FileResponse(ASSETS / "bot-templates.js", media_type="text/javascript")

    @app.get("/steps.js")
    async def steps_script() -> FileResponse:
        return FileResponse(ASSETS / "steps.js", media_type="text/javascript")
    @app.get("/chat-files.js")
    async def chat_files_script() -> FileResponse:
        return FileResponse(ASSETS / "chat-files.js", media_type="text/javascript")

    @app.get("/foldmate-mark.js")
    async def foldmate_mark_script() -> FileResponse:
        return FileResponse(ASSETS / "foldmate-mark.js", media_type="text/javascript")

    @app.get("/foldmate-avatars.js")
    async def foldmate_avatars_script() -> FileResponse:
        return FileResponse(ASSETS / "foldmate-avatars.js", media_type="text/javascript")

    @app.get("/composer.css")
    async def composer_stylesheet() -> FileResponse:
        return FileResponse(ASSETS / "composer.css", media_type="text/css")

    @app.get("/contrast.css")
    async def contrast_stylesheet() -> FileResponse:
        return FileResponse(ASSETS / "contrast.css", media_type="text/css")

    @app.get("/foldmate.css")
    async def foldmate_stylesheet() -> FileResponse:
        return FileResponse(ASSETS / "foldmate.css", media_type="text/css")

    @app.get("/foldmate.svg")
    async def foldmate_logo() -> FileResponse:
        return FileResponse(ASSETS / "foldmate.svg", media_type="image/svg+xml")

    @app.get("/discover.css")
    async def discover_stylesheet() -> FileResponse:
        return FileResponse(ASSETS / "discover.css", media_type="text/css")

    @app.get("/popups.css")
    async def popups_stylesheet() -> FileResponse:
        return FileResponse(ASSETS / "popups.css", media_type="text/css")

    @app.get("/fm-select.css")
    async def fm_select_stylesheet() -> FileResponse:
        return FileResponse(ASSETS / "fm-select.css", media_type="text/css")

    @app.get("/trace-view.js")
    async def trace_view_script() -> FileResponse:
        """A conversation's Trace (1.1.20): its turns, steps and calls with their times (trace.py)."""
        return FileResponse(ASSETS / "trace-view.js", media_type="text/javascript")

    @app.get("/fm-select.js")
    async def fm_select_script() -> FileResponse:
        """The app's dropdown menu (1.1.20): every native select's open list, drawn as a glass menu."""
        return FileResponse(ASSETS / "fm-select.js", media_type="text/javascript")

    @app.get("/models-browser.css")
    async def models_browser_stylesheet() -> FileResponse:
        return FileResponse(ASSETS / "models-browser.css", media_type="text/css")

    @app.get("/settings-panels.css")
    async def settings_panels_stylesheet() -> FileResponse:
        return FileResponse(ASSETS / "settings-panels.css", media_type="text/css")

    @app.get("/logos/{name}.svg")
    async def maker_logo(name: str) -> FileResponse:
        """A model maker's logo in Models > Discover: only the bundled files (Simple Icons, CC0;
        bot_shell/ui/logos/SIMPLE-ICONS.txt), each an image that runs and loads nothing."""
        if name not in MAKER_LOGOS:
            raise HTTPException(404, "Not found")
        return FileResponse(
            ASSETS / "logos" / f"{name}.svg",
            media_type="image/svg+xml",
            headers={"Content-Security-Policy": "default-src 'none'"},
        )

    @app.get("/layout.js")
    async def layout_script() -> FileResponse:
        return FileResponse(ASSETS / "layout.js", media_type="text/javascript")

    @app.get("/theme.css")
    async def theme_stylesheet() -> FileResponse:
        return FileResponse(ASSETS / "theme.css", media_type="text/css")

    @app.get("/i18n.js")
    async def i18n_script() -> FileResponse:
        return FileResponse(ASSETS / "i18n.js", media_type="text/javascript")

    @app.get("/i18n.css")
    async def i18n_stylesheet() -> FileResponse:
        return FileResponse(ASSETS / "i18n.css", media_type="text/css")

    @app.get("/locales/{code}.js")
    async def language_file(code: str) -> FileResponse:
        name = i18n.SCRIPTS.get(f"/locales/{code}.js")  # Only bot_shell/i18n.py's fixed list.
        if name is None:
            raise HTTPException(404, "Not found")
        return FileResponse(ASSETS / name, media_type="text/javascript")

    @app.get("/plan.js")
    async def plan_script() -> FileResponse:
        return FileResponse(ASSETS / "plan.js", media_type="text/javascript")

    @app.get("/chat-actions.js")
    async def chat_actions_script() -> FileResponse:
        return FileResponse(ASSETS / "chat-actions.js", media_type="text/javascript")

    @app.get("/thinking.js")
    async def thinking_script() -> FileResponse:
        return FileResponse(ASSETS / "thinking.js", media_type="text/javascript")

    @app.get("/desktop.js")
    async def desktop_script() -> FileResponse:
        return FileResponse(ASSETS / "desktop.js", media_type="text/javascript")

    @app.get("/composer.js")
    async def composer_script() -> FileResponse:
        return FileResponse(ASSETS / "composer.js", media_type="text/javascript")

    @app.get("/characters.js")
    async def characters_script() -> FileResponse:
        return FileResponse(ASSETS / "characters.js", media_type="text/javascript")

    @app.get("/characters.css")
    async def characters_style() -> FileResponse:
        return FileResponse(ASSETS / "characters.css", media_type="text/css")

    @app.get("/voice-mode.js")
    async def voice_mode_script() -> FileResponse:
        return FileResponse(ASSETS / "voice-mode.js", media_type="text/javascript")

    @app.get("/voice-mode.css")
    async def voice_mode_style() -> FileResponse:
        return FileResponse(ASSETS / "voice-mode.css", media_type="text/css")

    @app.get("/characters/{name}.webp")
    async def starter_portrait(name: str) -> FileResponse:
        """A starter character's bundled portrait (bot_shell/ui/characters), by its fixed id only."""
        if name not in characters.STARTER_IDS or not (ASSETS / "characters" / f"{name}.webp").is_file():
            raise HTTPException(404, "Not found")
        return FileResponse(ASSETS / "characters" / f"{name}.webp", media_type="image/webp")

    @app.get("/trash.js")
    async def trash_script() -> FileResponse:
        return FileResponse(ASSETS / "trash.js", media_type="text/javascript")

    @app.get("/find.js")
    async def find_script() -> FileResponse:
        return FileResponse(ASSETS / "find.js", media_type="text/javascript")

    @app.get("/account.js")
    async def account_js() -> FileResponse:
        return FileResponse(ASSETS / "account.js", media_type="text/javascript")

    @app.get("/chat-archive.js")
    async def chat_archive_script() -> FileResponse:
        return FileResponse(ASSETS / "chat-archive.js", media_type="text/javascript")

    @app.get("/notes-sheet.js")
    async def notes_sheet_script() -> FileResponse:
        return FileResponse(ASSETS / "notes-sheet.js", media_type="text/javascript")

    @app.get("/saved-prompts.js")
    async def saved_prompts_script() -> FileResponse:
        return FileResponse(ASSETS / "saved-prompts.js", media_type="text/javascript")

    @app.get("/folders.js")
    async def folders_script() -> FileResponse:
        return FileResponse(ASSETS / "folders.js", media_type="text/javascript")

    @app.get("/cloud.js")
    async def cloud_script() -> FileResponse:
        return FileResponse(ASSETS / "cloud.js", media_type="text/javascript")

    @app.get("/cloud-picker.js")
    async def cloud_picker_script() -> FileResponse:
        return FileResponse(ASSETS / "cloud-picker.js", media_type="text/javascript")

    @app.get("/fusion-side.js")
    async def fusion_side_script() -> FileResponse:
        return FileResponse(ASSETS / "fusion-side.js", media_type="text/javascript")

    @app.get("/chat-power.js")
    async def chat_power_script() -> FileResponse:
        return FileResponse(ASSETS / "chat-power.js", media_type="text/javascript")

    @app.get("/remote-panel.js")
    async def remote_panel_script() -> FileResponse:
        return FileResponse(ASSETS / "remote-panel.js", media_type="text/javascript")

    @app.get("/connections.js")
    async def connections_javascript() -> FileResponse:
        return FileResponse(ASSETS / "connections.js", media_type="text/javascript")

    @app.get("/wallet.js")
    async def wallet_javascript() -> FileResponse:
        return FileResponse(ASSETS / "wallet.js", media_type="text/javascript")

    @app.get("/brand-icons.js")
    async def brand_icons_javascript() -> FileResponse:
        """The Wallet's bundled site and card-network marks (scripts/build_brand_icons.py; Simple
        Icons, CC0): data only, so no icon is ever fetched."""
        return FileResponse(ASSETS / "brand-icons.js", media_type="text/javascript")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {
            "service": "private-local-bot",
            "status": "stopping" if lifecycle.closing else "ready",
            "instance_id": lifecycle.instance_id,
            "mode": "recovery_only" if recovery_only else "chat",
        }

    def assist_clear() -> None:
        voice = getattr(app.state, "dictation", None)
        if voice is not None:
            with contextlib.suppress(Exception):
                voice.stop_work()  # Close admission and kill exact owned audio children before any await.
        service = getattr(app.state, "assist", None)
        if service is not None:
            with contextlib.suppress(Exception):  # A wipe never stops Lock & stop.
                service.clear()

    @app.post("/api/lock")
    async def lock(request: Request) -> JSONResponse:
        nonlocal session_key, csrf, launch_key
        authorize(request)
        if (await body(request)).get("confirm_stop") is not True:
            raise HTTPException(400, "Confirm stopping Foldmate work and its backend")
        if request_shutdown is None:
            raise StateError("This embedded host does not expose backend shutdown")
        # Revoke all old unlock/approval credentials, even if cleanup fails.
        parted[:] = [(session_key, csrf)] if not lifecycle.closing else parted
        session_key, csrf, launch_key = (secrets.token_urlsafe(32) for _ in range(3))
        native_browser = getattr(app.state, "browser_native", None)
        if native_browser is not None:
            await native_browser.hide()  # The window's views hide now: the page's own hide no longer has a token.
        assist_clear()  # Assist's captured text, sessions and tickets (batch 289).
        chat_imports.clear()  # A pending chat import review's parsed chats (CHATIMPORT).
        await terminals.close()  # Each terminal's running line ends and its output is forgotten.
        if desktop is not None:
            desktop.stop_commands_now()  # A direct PC command running now ends (LOCKSTOP).
            desktop.command_jobs.stop_all_now()  # Managed PC command jobs end at once.
            desktop.forget_command_state()  # Lock forgets each conversation's folder and variables.
            desktop.forget()  # And every conversation's screen text (desktop_service.forget).
        office_live.forget_everything()  # And every conversation's open Office files (SECREV F1).
        manager.context_manager.forget_turns()  # And every turn KEEPTURNS kept in memory.
        if domains:
            domains.clear_drafts()
            domains.stop_programs()  # MCP servers that run as programs stop with the session (mcp_programs.py).
        # Quit Foldmate unloads Foldmate's own model and stops its private web research (340).
        stopping = lifecycle.begin_lock(**quit_steps(), farewell=drafts.farewell)
        app.state.quit_requested = True  # Its app windows then close too (tray.close_after_quit).
        quit_started()  # QUITNOW (1.1.43): the windows and the tray icon go now; the steps finish out of sight.
        result = await asyncio.shield(stopping)
        if desktop is not None:
            desktop.forget()  # Once the stop finished: nothing still in flight refills it.
        await tidy_toasts("clear")  # Conversation titles leave Windows' notification history.
        await remote_web.stop_private_link(app)  # The private link ends with the session.
        if gateway:
            await gateway.stop()  # Paired phones lose access with the desktop session.
        if developer:
            await developer.stop()
        response = JSONResponse(result)
        response.delete_cookie("prm_shell", path="/", httponly=True, samesite="strict")
        return response

    def quit_started(how: str = "quit_now") -> None:
        """QUITNOW (1.1.43; the owner, 2026-11-16: "It also takes forever to exit ... why does it not close instantly
        like every other app ever made"): Quit's steps (unload the model, stop the private web research, end the
        engine) take up to about 47 s, and the window and the tray icon waited for all of them. The installed host
        (run.py) sets ``app.state.quit_now`` to close them at once; the steps then finish out of sight, and a
        launch meanwhile waits for this host to end (launch.launch). Never raises: Quit goes on either way."""
        now = getattr(app.state, how, None)
        if callable(now):
            with contextlib.suppress(Exception):
                now()

    async def quit_unload() -> bool | None:
        """Quit Foldmate unloads Foldmate's own model first (the user, 2026-10-14: "exit foldmate
        should unload the model first"): a load still running is cancelled, then only the
        verified app-owned server stops, through the model sheet's own unload (stop_owned). A
        server another app or the person started is never touched. None: nothing of Foldmate's
        was loaded. Lifecycle bounds the wait (UNLOAD_WAIT); the quit goes on either way."""
        if models is None:
            return None
        cancelled = False
        if models.loading():
            await models.cancel_load()
            cancelled = True
        while models.busy:  # noqa: ASYNC110 -- a cancelled load's worker thread, or an unload, ending
            await asyncio.sleep(0.05)
        if await asyncio.to_thread(models.owned_model) is None:
            return True if cancelled else None
        models.quitting = True  # Unload now, not after other work finishes (exclusive()).
        await models.change("unload", {})
        return True

    async def quit_web() -> str | None:
        """Quit Foldmate stops its own private web research too (the user, 2026-10-14 4:05 PM:
        "Stop it on quit"): lockdown's own stop (Startup.stop_web). With Foldmate's engine, its
        search stack (Tor, the search service, the bridge) and port 8088; with Docker Desktop,
        only the compose project of this folder, checked by its label. Never other containers,
        Docker Desktop itself, or WSL as a whole. Returns Startup's plain problem, or None."""
        if startup is None:
            return None
        return await startup.stop_web()

    async def quit_engine() -> None:
        """Then Foldmate's engine's own distro ends, as Quit's own step with its own deadline
        (Startup.end_engine; review 391: a slow end never reads as "web not stopped"), not only
        in the lifespan's close, which the host's force-exit may cut short. On a Docker Desktop
        run, one the automatic move started ends too (EngineJobs.end_engine, review 391b)."""
        if startup is not None:
            await startup.end_engine()
        if engine_jobs is not None:
            await engine_jobs.end_engine()

    def quit_steps() -> dict[str, Any]:
        """What Quit Foldmate (the window's, and the tray's) does beyond Lock & stop (batch 340)."""
        return {
            "unload_model": quit_unload,
            "stop_web": quit_web if startup is not None else None,
            "end_engine": quit_engine if startup is not None else None,
        }

    # ---- tray icon hooks (bot_shell/tray.py), run on this loop; no HTTP route reaches them ----
    # 1.1.64 (round 6, TRAYWORDS): the tray's words in the person's language (tray.spoken: App settings' choice, else
    # Windows' display language); its refusals carry their keys, so the tray says them in that language too.
    def tray_language() -> str:
        from bot_shell import tray as tray_words

        try:
            saved = chat_web.ui_preferences(store).get("language")
        except Exception:  # An unreadable setting: Windows' language.
            saved = None
        return tray_words.spoken(saved)

    def tray_say(sentence: i18n.Text) -> str:
        from bot_shell import tray as tray_words

        return tray_words.say(sentence, tray_language())

    async def tray_lock(unload: bool = False) -> dict[str, Any]:
        """Exit Foldmate from the tray: the same Lock & stop steps as POST /api/lock above. The
        installer's close request (``lock``) keeps the model and leaves the web service as
        before: an update's restart finds the model running; Quit Foldmate (``quit``) unloads
        Foldmate's own model and stops its private web research first (batch 340)."""
        nonlocal session_key, csrf, launch_key
        if request_shutdown is None:
            raise StateError("This embedded host does not expose backend shutdown")
        if recovery is not None and recovery.busy:
            raise i18n.error(StateError, "tray.backup_exit", "A backup or recovery is running. Exit when it has finished.")
        parted[:] = [(session_key, csrf)] if not lifecycle.closing else parted
        session_key, csrf, launch_key = (secrets.token_urlsafe(32) for _ in range(3))
        assist_clear()  # As Lock & stop (batch 289).
        chat_imports.clear()  # As Lock & stop: a pending chat import review is dropped.
        await terminals.close()  # As Lock & stop.
        if desktop is not None:
            desktop.stop_commands_now()  # As Lock & stop.
            desktop.command_jobs.stop_all_now()  # As Lock & stop.
            desktop.forget_command_state()  # As Lock & stop: folders and variables forgotten.
            desktop.forget()  # As Lock & stop: every conversation's screen text too.
        office_live.forget_everything()  # As Lock & stop: open Office files are forgotten.
        manager.context_manager.forget_turns()  # As Lock & stop: kept turns (KEEPTURNS) too.
        if domains:
            domains.clear_drafts()
            domains.stop_programs()  # MCP servers that run as programs stop with the session (mcp_programs.py).
        stopping = lifecycle.begin_lock(**(quit_steps() if unload else {}), farewell=drafts.farewell)
        if unload:  # Quit Foldmate, not the installer's close.
            app.state.quit_requested = True
            quit_started()  # QUITNOW (1.1.43).
        else:
            quit_started("close_windows")  # 1.1.77: now, while the host can still take their last words (kept_drafts.py).
        result = await asyncio.shield(stopping)
        if desktop is not None:
            desktop.forget()  # Once the stop finished: nothing still in flight refills it.
        await tidy_toasts("clear")  # As Lock & stop: titles leave Windows' notification history.
        await remote_web.stop_private_link(app)
        if gateway:
            await gateway.stop()
        if developer:
            await developer.stop()
        return result

    async def tray_eject() -> dict[str, Any]:
        """Eject model from the tray: only the verified app-owned model, like the model sheet."""
        if models is None:
            raise StateError("Model controls are not enabled in this host")
        if lifecycle.closing:  # Quit unloads it already (batch 340).
            raise i18n.error(StateError, "tray.quitting_unload", "Foldmate is quitting, so its model is being unloaded.")
        if recovery is not None and recovery.busy:
            raise i18n.error(StateError, "tray.backup_eject", "A backup or recovery is running. Eject when it has finished.")
        if models.loading():
            # A model still loading: its load is cancelled, as by the model sheet's Eject.
            return await models.cancel_load()
        try:
            require_idle(model=True)
        except StateError:
            raise i18n.error(
                StateError, "tray.working_eject", "Foldmate is still working. Let that finish, then eject the model."
            ) from None
        manager.context_manager.invalidate_usage()
        return await models.change("unload", {})

    async def tray_busy() -> bool:
        """Whether Exit would stop running work, so the tray asks first."""
        try:
            require_idle()
        except StateError:
            return True
        return bool(recovery is not None and recovery.busy) or making()

    def making() -> bool:
        """What else Quit ends (1.1.77: it went without a word, a film of forty minutes too): something Imagine is making, a
        line running in a terminal, a file coming down in the person's browser."""
        browser = getattr(app.state, "browser_native", None)
        if terminals.active() or (browser is not None and browser.downloading()):
            return True
        service, speak = getattr(app.state, "imagine", None), getattr(app.state, "imagine_speak", None)
        if service is None:
            return False
        if (service.job_task is not None and not service.job_task.done()) or (speak is not None and speak.at_work()):
            return True
        from bot_shell import imagine_story, imagine_videoedit

        exports = [*imagine_story.board_for(service).exports.values(), *imagine_videoedit.editor_for(service).jobs.values()]
        return any(job["status"] in ("starting", "running", "saving") for job in exports)

    async def update_busy() -> bool:
        """tray_busy for the updater, and busy for as long as Foldmate quits (bugs-1143): Quit stops the running
        work, so "Restart when it finishes" saw it end and started the installer mid-quit, which then opened
        Foldmate again. The wait holds instead, and the lifespan's close ends it (updates_web.Checker.stop)."""
        return lifecycle.closing or await tray_busy()

    async def tray_stop_desktop() -> str:
        """Ctrl+Alt+Esc, or a click on the "using this PC" pill (tray.py): every conversation
        acting on this PC stops, as with its own Stop button, and input still on its way ends
        with the helper (agentic controls plan, 2026-10-02)."""
        if desktop is None:
            return tray_say(i18n.text("tray.no_desktop", "Desktop control isn't on in this Foldmate."))
        threads = desktop.acting()
        for thread in threads:
            with contextlib.suppress(StateError, KeyError):
                stop_thread(thread)
        desktop.abandon_helper()
        desktop.show(False)
        # A paired phone viewing or controlling this PC stops too (screen_share.py, W542).
        sharing = desktop.screen is not None and desktop.screen.pc_view() is not None
        if desktop.screen is not None:
            desktop.screen.stop_all("stopped_on_pc")
        if not threads:
            return (
                tray_say(i18n.text("tray.stopped_phone", "Stopped your phone's view of this PC."))
                if sharing
                else tray_say(i18n.text("tray.not_acting", "Foldmate wasn't acting on this computer."))
            )
        if len(threads) == 1:
            return tray_say(i18n.text("tray.stopped_one", "Stopped Foldmate's work on this computer (1 conversation)."))
        return tray_say(i18n.text("tray.stopped_many", "Stopped Foldmate's work on this computer ({n} conversations).", n=str(len(threads))))

    async def tray_quit() -> dict[str, Any]:
        """Quit Foldmate from the tray (its native menu or its glass card): Foldmate's own model
        is unloaded and its private web research stopped first (batch 340)."""
        return await tray_lock(True)

    # Recent models, as the tray last read them: the installed list is walked again after a
    # model change starts or ends, or after TRAY_RECENT_FRESH seconds.
    tray_recent: dict[str, Any] = {"key": None, "at": 0.0, "list": []}

    async def tray_menu_state() -> dict[str, Any]:
        """What the tray's menus show (batch 340): Recent models, the model Foldmate runs (a
        model another app runs is never Foldmate's), whether one loads, and the Lens's
        shortcut. Reads only; nothing loads or stops here."""
        recent: list[dict[str, Any]] = []
        owned = None
        if models is not None:
            key = (getattr(models, "changes", 0), models.busy)
            if (
                key != tray_recent["key"]
                or time.monotonic() - tray_recent["at"] > TRAY_RECENT_FRESH
            ):
                with suppress(StateError, OSError, ValueError, KeyError, TypeError):
                    tray_recent["list"] = await asyncio.to_thread(models.recent_models)
                    tray_recent["key"], tray_recent["at"] = key, time.monotonic()
            recent = [dict(item) for item in tray_recent["list"]]
            owned = await asyncio.to_thread(models.owned_model)
        service = getattr(app.state, "assist", None)
        try:
            settings = service.settings() if service is not None else {}
        except Exception:  # An unreadable setting: no shortcut is shown.
            settings = {}
        # The tray's Lens is the chat bar (LENSISBAR): its keys are the bar's own.
        shortcut = settings.get("bar_keys") if isinstance(settings, dict) else None
        keys = (
            shortcut["keys"]
            if isinstance(shortcut, dict)
            and shortcut.get("enabled") is True
            and isinstance(shortcut.get("keys"), str)
            else None
        )
        # B1162-177: keys Windows refused (another app holds them, or no such key) are not offered as the bar's.
        shell = getattr(service, "shell", None) if service is not None else None
        if keys is not None and getattr(shell, "status", None) is not None:
            with contextlib.suppress(Exception):
                if shell.status().get("bar_keys") != "on":
                    keys = None
        return {
            "recent": recent,
            "model": owned,
            "loading": bool(models is not None and models.loading()),
            "busy": bool(models is not None and models.busy),
            "shortcut": keys,
            "lens_on": True,  # The bar has no off switch of its own; its shortcut does.
            "theme": "light" if assist_theme() == "light" else "dark",
            "now": time.time(),
            # The window's Quit (or the tray's) under way: the menus offer only Open.
            "closing": lifecycle.closing,
            "language": tray_language(),  # TRAYWORDS: the native menu's and the notifications' language.
        }

    async def tray_load_recent(model: str) -> str:
        """A model from the tray's Recent models (batch 340), loaded on the person's click with
        its saved or last verified settings (ModelControls.recent_load_request), through the
        model sheet's own path: the installed list, ownership (a switch stops only Foldmate's own
        model) and the memory guardrail, never "Load anyway", never a download. Never once Quit
        has begun (its unload must be the model's last word), and Quit's own stop of the host's
        work cancels a load started here (lifecycle.track), as it does the model sheet's."""
        if models is None:
            raise StateError("Model controls are not enabled in this host")
        if lifecycle.closing:
            raise i18n.error(StateError, "tray.quitting_unload", "Foldmate is quitting, so its model is being unloaded.")
        current = asyncio.current_task()
        if current is not None:
            lifecycle.track(current)
        if recovery is not None and recovery.busy:
            raise i18n.error(
                StateError, "tray.backup_load", "A backup or recovery is running. Load the model when it has finished."
            )
        if models.busy:
            raise i18n.error(StateError, "tray.model_busy", "A model operation is already in progress")
        request, name = await asyncio.to_thread(models.recent_load_request, model)
        try:
            require_idle(model=True)
        except StateError:
            raise i18n.error(
                StateError, "tray.working_load", "Foldmate is still working. Let that finish, then load the model."
            ) from None
        running = await asyncio.to_thread(models.owned_model)
        if running is not None and running["id"] == request["model_id"]:
            return tray_say(i18n.text("tray.already_loaded", "{name} is already loaded.", name=name))
        if lifecycle.closing:  # Quit began meanwhile: nothing starts after its unload.
            raise i18n.error(StateError, "tray.quitting_unload", "Foldmate is quitting, so its model is being unloaded.")
        manager.context_manager.invalidate_usage()
        if running is None:
            await models.change("load", request)
            return tray_say(i18n.text("tray.is_loaded", "{name} is loaded.", name=name))
        result = await models.change("switch", request)
        if result.get("switched"):
            return tray_say(i18n.text("tray.is_loaded", "{name} is loaded.", name=name))
        detail = str(result.get("detail") or "The model didn't load.").strip()
        if result.get("kept_running"):
            return tray_say(i18n.text("tray.kept_model", "{detail} Nothing was unloaded.", detail=detail))
        return tray_say(i18n.text("tray.lost_model", "{detail} The previous model was unloaded and wasn't loaded again.", detail=detail))

    app.state.tray = SimpleNamespace(
        lock=tray_lock,
        quit=tray_quit,
        eject=tray_eject,
        busy=tray_busy,
        stop_desktop=tray_stop_desktop,
        menu_state=tray_menu_state,
        load_recent=tray_load_recent,
    )

    @app.post("/api/unlock")
    async def unlock(request: Request) -> JSONResponse:
        nonlocal launch_key
        supplied = (await body(request)).get("key")
        if not isinstance(supplied, str) or not secrets.compare_digest(
            supplied.encode(), launch_key.encode()
        ):
            raise HTTPException(403, "Invalid launcher key")
        if on_launch_key is not None:
            # Single use: the copy on the UI browser's command line stops working. The
            # launcher reads the saved key on every launch, so shortcuts keep working.
            fresh = secrets.token_urlsafe(40)
            try:
                on_launch_key(fresh)
            except OSError:
                pass  # Keep the current key rather than strand the launcher.
            else:
                launch_key = fresh
        response = JSONResponse({"csrf": csrf})
        response.set_cookie("prm_shell", session_key, httponly=True, samesite="strict", path="/")
        return response

    @app.post("/api/recovery/export")
    async def recovery_export(request: Request) -> FileResponse:
        authorize(request)
        data = await body(request)
        if data.get("confirm") is not True:
            raise StateError("Confirm downloading an encrypted portable backup")
        service = recovery_service()
        private = data.get("private") is True  # Library > Private too: the person's own tick (private_backup.py).
        if private:
            from bot_shell import imagine_locks

            folders = imagine_locks.get_folders(getattr(app.state, "imagine", None))
            if folders is not None and not folders.is_open(imagine_locks.PRIVATE):
                raise imagine_locks.private_closed()  # With the password on, it goes along only while it is open.
        path = await service.export(data.get("passphrase"), require_idle, private)
        return FileResponse(
            path,
            headers={"X-Left-Out": str(service.left_out)},
            filename="foldmate-backup.prmbak",
            media_type="application/octet-stream",
            background=BackgroundTask(service.remove_export, path),
        )

    @app.post("/api/recovery/start")
    async def recovery_start(request: Request) -> dict[str, Any]:
        authorize(request)
        return recovery_service().start((await body(request)).get("passphrase"), require_idle)

    @app.get("/api/recovery/saved")
    async def recovery_saved(request: Request) -> dict[str, Any]:
        authorize(request)
        return await recovery_service().saved_report()

    @app.post("/api/recovery/saved/review")
    async def recovery_saved_review(request: Request) -> dict[str, Any]:
        authorize(request)
        return await recovery_service().saved_review(await body(request), require_idle)

    @app.post("/api/recovery/saved/delete")
    async def recovery_saved_delete(request: Request) -> dict[str, Any]:
        authorize(request)
        return await recovery_service().saved_delete(await body(request), require_idle)

    @app.post("/api/recovery/saved/prepare")
    async def recovery_saved_prepare(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        if data.get("confirm") is not True:
            raise StateError("Confirm preparing a verified copy of the retained profile")
        return await recovery_service().saved_prepare(data.get("id"), require_idle)

    @app.post("/api/recovery/chunk")
    async def recovery_chunk(request: Request) -> dict[str, int]:
        authorize(request)
        return await recovery_service().chunk(await body(request))

    @app.post("/api/recovery/finish")
    async def recovery_finish(request: Request) -> dict[str, Any]:
        authorize(request)
        return await recovery_service().finish((await body(request)).get("upload_id"))

    @app.post("/api/recovery/cancel")
    async def recovery_cancel(request: Request) -> dict[str, bool]:
        authorize(request)
        service = recovery_service()
        await service.cancel((await body(request)).get("upload_id"))
        return {"cancelled": True, "encrypted_cleanup_pending": service.cleanup_pending}

    @app.post("/api/recovery/activate")
    async def recovery_activate(request: Request) -> JSONResponse:
        nonlocal session_key, csrf, launch_key
        authorize(request)
        data = await body(request)
        if data.get("confirm") != "RESTORE" or data.get("exclusions_understood") is not True:
            raise StateError(
                "Type RESTORE and acknowledge that project files and cookies are separate"
            )
        if request_shutdown is None:
            raise StateError("This embedded host cannot activate a restored profile")
        callback = recovery_service().activation(data.get("restore_id"))
        session_key, csrf, launch_key = (secrets.token_urlsafe(32) for _ in range(3))
        result = await asyncio.shield(lifecycle.begin_lock(callback))
        response = JSONResponse(result)
        response.delete_cookie("prm_shell", path="/", httponly=True, samesite="strict")
        return response

    @app.get("/api/bots/{bot}/access")
    @app.get("/api/bots/{bot}/restore-access")
    async def restored_access(bot: str, request: Request) -> dict[str, Any]:
        authorize(request)
        return recovery_access.review(store, bot)

    @app.post("/api/bots/{bot}/access")
    @app.post("/api/bots/{bot}/restore-access")
    async def restore_access(bot: str, request: Request) -> dict[str, bool]:
        authorize(request)
        data = await body(request)
        with store.db() as db:
            threads = [row[0] for row in db.execute("SELECT id FROM threads WHERE bot_id=?", (bot,))]
            projects = [row[0] for row in db.execute("SELECT id FROM projects WHERE bot_id=?", (bot,))]
        # 1.1.77: only this bot's own work holds its access: any other chat's reply, a model search or an open file dialog did.
        if bot in deleting_bots or bot_at_work(bot, threads):
            raise i18n.error(
                StateError,
                "bot.access_busy",
                "This bot is still working. Let it finish or stop it, then change its access.",
            )
        granted = recovery_access.grant(
            store,
            router,
            bot,
            data,
            private_home=recovery.profiles.home if recovery else store.path.parent,
            coding=coding is not None,
        )
        if coding is not None:
            # The kept-warm OpenCode works in the old folder, which Windows then won't let the
            # person move or delete: it goes now, and the next request starts it again (273). Another bot's stays.
            for project in projects:
                with contextlib.suppress(Exception):
                    await coding.release(project)
        return granted

    from bot_shell import read_views
    from bot_shell.read_views import ReadViews

    sidebar_reads = ReadViews(store)

    def list_threads(rows: list[dict[str, Any]] | None = None, unlisted: bool = False) -> list[dict[str, Any]]:
        """The 200 newest chats as the sidebar and the phone show them, or these ``rows`` (with
        ``unlisted``, an archived one too)."""
        places = workspaces.thread_workspaces(store)
        hidden = pc_test.hidden_bots(store)  # Test this PC's own bot (batch 284).
        pinned = chat_web.pinned_threads(store)
        in_folders = folders.thread_folders(store)  # Folder id and name (the phone shows the name).
        chat_preset = chat_presets.all_presets(store)  # A conversation's own inference preset.
        structured = chat_schema.all_names(store)  # Structured output: its schema's name.
        clouded = cloud.threads() if cloud is not None else {}  # The Cloud badge.
        fused = fusion_module.threads(store, cloud)  # The Fusion badge (fusion.py).
        zen_run = zen_models.zen_threads(store)  # A Code chat on a Zen model: its badge (0.6).
        with store.db() as db:
            temporary = temporary_chats.ids(db)  # Its "Temporary" mark (TEMPCHAT).
            put_away = chat_archive.ids(db)  # Archived: not in the sidebar (ARCHIVE).
            put_away |= temporary_chats.worker_ids(db)  # Fusion 2: a worker's conversation is never listed.
        locked_now = locks.locked_ids(store)  # LOCKS: a closed one shows no title or text.
        shut = lock_view.closed_among(locked_now)  # 1.1.77: from one read, not two for each locked chat.
        own_locked = locks.own_ids(store)  # LOCKS: a chat's own lock only.

        def shown(row: Any) -> dict[str, Any]:
            item = dict(row)
            if item["id"] not in locked_now:
                return item
            if item["id"] in shut:
                item |= {key: "" for key in ("title", "goal", "summary") if key in item}
                item |= {key: [] for key in ("decisions", "issues") if key in item}
            item |= {"locked": True, "open": item["id"] not in shut}
            return item | ({"own_lock": True} if item["id"] in own_locked else {})

        return [
            shown(row)
            | {"workspace": places.get(row["id"], "chat")}
            | ({"pinned": True} if row["id"] in pinned else {})
            | in_folders.get(row["id"], {})
            | ({"chat_preset": chat_preset[row["id"]]} if row["id"] in chat_preset else {})
            | ({"structured": structured[row["id"]]} if row["id"] in structured else {})
            | ({"cloud": clouded[row["id"]]} if row["id"] in clouded else {})
            | ({"fusion": fused[row["id"]]} if row["id"] in fused else {})
            | ({"code_zen": zen_run[row["id"]]} if row["id"] in zen_run else {})
            | ({"temporary": True} if row["id"] in temporary else {})
            for row in (sidebar_reads.threads() if rows is None else rows)
            if row["bot_id"] not in hidden and (unlisted or row["id"] not in put_away)
        ]

    def thread_row(thread: str) -> dict[str, Any] | None:
        """One chat as the sidebar would show it, for a page that has it open and not in its list (archived,
        or older than the chats listed): its cloud or Fusion model, its presets, its Temporary mark (1.1.77)."""
        whole = store.thread(thread)
        rows = list_threads([{key: whole[key] for key in ("id", "bot_id", "title", "goal")}], unlisted=True)
        return rows[0] if rows else None

    def bot_threads(bots: set[str]) -> list[dict[str, Any]]:
        """1.1.77: every chat of these bots, newest first, for a phone paired with them (remote_web.phone_threads): the
        200 newest of the whole PC could hold none of them. Bare rows, without archived chats and Fusion's workers;
        list_threads dresses the ones that are shown."""
        hidden = pc_test.hidden_bots(store)
        with store.db() as db:
            put_away = chat_archive.ids(db) | temporary_chats.worker_ids(db)
        return [row for row in sidebar_reads.of_bots(bots) if row["bot_id"] not in hidden and row["id"] not in put_away]

    def sidebar_threads(asked: Any) -> tuple[list[dict[str, Any]], bool]:
        """The PC's sidebar (W659b): the ``asked`` newest chats (200 at first, 200 more per
        "Show older chats"), then every chat filed in a folder or pinned, whatever its age; and
        whether older chats are left. A larger limit, not a cursor page: every later state read
        brings all the rows shown, current (a renamed or moved older chat too)."""
        try:
            limit = max(read_views.PAGE, min(int(asked), read_views.MAX_SHOWN))
        except (TypeError, ValueError):
            limit = read_views.PAGE
        hidden = locks.hidden_threads(store)  # Hide locked companions: not read, so "more" counts none of them.
        with store.db() as db:
            # Fusion 2: workers' conversations too. B1162-78 (1.1.63): archived chats don't use up the newest page either.
            hidden = set(hidden) | temporary_chats.worker_ids(db) | chat_archive.ids(db)
        newest = [row for row in sidebar_reads.threads(limit + 1 + len(hidden)) if row["id"] not in hidden]
        more, newest = len(newest) > limit, newest[:limit]
        seen = {row["id"] for row in newest} | hidden
        return list_threads(newest + [r for r in sidebar_reads.kept() if r["id"] not in seen]), more

    @app.get("/api/thread-status")
    async def thread_status(request: Request) -> dict[str, Any]:
        """Which conversations are working, and the newest reply in each (for unread dots)."""
        authorize(request)
        return thread_status_since(None)

    def thread_status_since(since: str | None) -> dict[str, Any]:
        """The status above for the open chat's poll (W659: one request, not a second one every
        2.5 s): only its version when the page already has it."""
        view = thread_status_view()
        # 1.1.77 (imcp-9): the outside agents' cloud runs that wait for a yes, while there are any: the page shows their card.
        listener = getattr(app.state, "imagine_mcp", None)
        if listener is not None and (waiting := listener.waiting()):
            view["agents"] = waiting
        # 1.1.77: the closed locked chats: a window that still shows one as open (locked in another) reads its list again.
        if shut := lock_view.closed_among(locks.locked_ids(store)) - set(locks.hidden_threads(store)):
            view["shut"] = sorted(shut)
        version = hashlib.sha256(json.dumps(view, sort_keys=True).encode()).hexdigest()[:16]
        return {"version": version} if since == version else view | {"version": version}

    def waits_for_person(thread: str) -> dict[str, int]:
        """1.1.77: how many approvals ("asks") and questions ("asked") wait in a chat that works or stopped for one, so the page
        tells of them in a chat it doesn't show as well. An automation's are told by its runner, a purchase by the Wallet."""
        try:
            if approval_modes.automated(store, thread):
                return {}
            cards = approval_ids(thread)
            own = set(cards.pop("wallet_approvals"))
            asks = sum(len(set(ids) - own) for ids in cards.values())
        except StateError:  # In Trash.
            return {}
        asked = sum(not each.done() for each in coding.questions.get(thread, {}).values()) if coding is not None else 0
        return ({"asks": asks} if asks else {}) | ({"asked": asked} if asked else {})

    def thread_status_view() -> dict[str, Any]:
        replies = sidebar_reads.replies()
        bots = sidebar_reads.reply_bots()  # B1162-158: each chat's bot, so its bot's dot counts unlisted chats too.
        active = {thread for thread, task in list(jobs.items()) if not task.done()} | set(deciding)
        hidden = locks.hidden_threads(store)  # Hide locked companions: no dot, and the version counts none of them.
        marked = chat_web.unread_threads(store)  # 1.1.77: "Mark as unread".
        with store.db() as db:
            hidden = set(hidden) | temporary_chats.worker_ids(db)  # Fusion 2: no dot for a worker's conversation.
        return {
            "threads": {
                thread: {"busy": thread in active, "reply": replies.get(thread, 0), "bot": bots.get(thread)}
                # 1.1.66 (GONEPHONE): GONEHERE's count, when there is one, so a list (the phone's too) sees a rewrite.
                | ({"removed": removals[thread]} if removals.get(thread) else {})
                | ({"marked": True} if thread in marked else {})
                | (waits_for_person(thread) if thread in active or turn_outcomes.get(thread) == "approval" else {})
                for thread in (set(replies) | active | marked) - hidden
            }
        }

    def list_bots() -> list[dict[str, Any]]:
        hidden = pc_test.hidden_bots(store)  # Test this PC's own bot (batch 284).
        with store.db() as db:
            rows = [
                {"id": row[0], "name": row[1]}
                for row in db.execute("SELECT id,name FROM bots ORDER BY rowid")
                if row[0] not in deleting_bots and row[0] not in hidden
            ]
        # The phone's new chat with a linked bot says where its replies come from, and a Code
        # project linked to a cloud model shows its badge (linked on the PC only).
        projects = code_cloud.by_bot(store, cloud) if cloud is not None else {}
        for row in rows:
            linked = cloud.summary(row["id"]) if cloud is not None else None
            if linked:
                row["cloud"] = linked
            if row["id"] in projects:
                row["code_cloud"] = projects[row["id"]]
        return rows

    @app.post("/api/lockdown")
    async def set_lockdown(request: Request) -> dict[str, Any]:
        """Local-only lockdown on or off (bot_shell/lockdown.py): the PC only, never the phone
        or a program."""
        authorize(request)
        data = await body(request)
        if set(data) != {"on"} or type(data["on"]) is not bool:
            raise HTTPException(400, "Send on: true or false")
        return await lockdown.change(store, data["on"])

    @app.get("/api/state")
    async def state(request: Request) -> dict[str, Any]:
        authorize(request)
        threads, threads_more = sidebar_threads(request.query_params.get("threads", 0))
        hidden = pc_test.hidden_bots(store)  # Test this PC's own bot (batch 284).
        with store.db() as db:
            bots = [
                dict(row)
                for row in db.execute(
                    "SELECT id,name,prompt,folder,memory FROM bots ORDER BY rowid"
                )
                if row["id"] not in hidden
            ]
            saved = db.execute("SELECT value FROM shell_meta WHERE key='selection'").fetchone()
            # Each bot's conversations, archived ones too (not in the sidebar's list): Delete
            # bot says how many go with it (REVNIGHT M1).
            chat_counts = dict(
                db.execute(
                    # Fusion 2: a worker's hidden conversation (temporary_chats.WORKER) is no chat of its bot's.
                    "SELECT bot_id, COUNT(*) FROM threads WHERE id NOT IN (SELECT substr(key, ?) FROM "
                    "shell_meta WHERE key >= ? AND key < ? AND value LIKE ?) GROUP BY bot_id",
                    (
                        len(temporary_chats.KEY) + 1,
                        temporary_chats.KEY,
                        temporary_chats.KEY[:-1] + ";",
                        temporary_chats.WORKER + "%",
                    ),
                ).fetchall()
            )
            archived_counts = dict(
                db.execute(
                    "SELECT t.bot_id, COUNT(*) FROM shell_meta m JOIN threads t "
                    "ON t.id=substr(m.key, ?) WHERE m.key >= ? AND m.key < ? GROUP BY t.bot_id",
                    (len(chat_archive.KEY) + 1, chat_archive.KEY, chat_archive.KEY[:-1] + ";"),
                ).fetchall()
            )
            # Bots made from an imported Claude project (chat_import.PROJECT_KEY): their settings
            # say the instructions came from an import (SECREV F3).
            imported_bots = {
                str(row[0])
                for row in db.execute(
                    "SELECT value FROM shell_meta WHERE key >= ? AND key < ?",
                    (chat_import.PROJECT_KEY, chat_import.PROJECT_KEY[:-1] + ";"),
                )
            }
            reviews = {
                row[0][15:]: json.loads(row[1])["reviewed"]
                for row in db.execute(
                    "SELECT key,value FROM shell_meta WHERE key LIKE 'restore-access:%'"
                )
            }
        looks, kinds = bot_looks.all_looks(store), workspaces.bot_kinds(store)
        works = workspaces.work_bots(store)  # Work folders (batch 359).
        # A Code project's cloud model (code_cloud.py): its badge and the picker's choice.
        projects = code_cloud.by_bot(store, cloud) if cloud is not None else {}
        # Where each Code project's OpenCode runs (native_coder.py): Approve for me says so.
        from bot_shell.native_coder import native_bots

        natives = native_bots(store) if coding is not None else set()
        # Each Code project on OpenCode Zen (zen_models.py): its composer sends without this PC's model.
        zen_bots = zen_models.on_bots(store)
        shut_companions = locks.closed_companions(store)
        companion_ids = characters.ids(store)  # 1.1.34: the sidebar's Bots list leaves companions out.
        for bot in bots:
            bot["companion"] = bot["id"] in companion_ids
            bot["look"] = looks.get(bot["id"])
            bot["kind"] = kinds.get(bot["id"], "bot")
            bot["work"] = bot["id"] in works
            bot["restored"] = bot["id"] in reviews
            bot["access_reviewed"] = reviews.get(bot["id"], True)
            bot["approval_default"] = approval_modes.bot_default(store, bot["id"])
            bot["memory_undo"] = store.memory_undoable(bot["id"])
            bot["cloud"] = cloud.summary(bot["id"]) if cloud is not None else None
            bot["code_cloud"] = projects.get(bot["id"])
            bot["code_native"] = bot["id"] in natives
            bot["code_zen"] = bot["id"] in zen_bots
            bot["chats"] = int(chat_counts.get(bot["id"], 0))
            bot["archived"] = int(archived_counts.get(bot["id"], 0))
            bot["imported_instructions"] = bot["id"] in imported_bots
            if bot["id"] in shut_companions:  # C3 review 3: nothing of a closed companion's chats or cloud link.
                bot.update(chats=0, archived=0, cloud=None, code_cloud=None)
        return {
            "bots": bots,
            "threads": threads,
            "threads_more": threads_more,  # Older chats left: "Show older chats" (app.js).
            "folders": locks.folder_listing(store),
            "folder_talk_off": folder_talk.off_list(store),  # FOLDERTALK: folders turned off.
            "zero_retention": zero_retention.on(store),  # ZDR: new chats start temporary.
            "lock_options": locks.options(store),  # LOCKS: idle_minutes and on_switch (layout.js).
            # Foldmate credits (cloud_credits.py): null while accounts are closed, "sign_in", "plan" or "ready"; Fusion's first choice; own keys first.
            "cloud": cloud.credits.page() if cloud is not None else {},
            "csrf": csrf,
            "selection": json.loads(saved[0]) if saved else {},
            "about": {
                "release": RELEASE,
                "engine": local_runtime.BUILD,
                "opencode": OPENCODE_VERSION,
            },
            "logo_glyphs": bot_looks.GLYPHS,
            "logo_avatars": bot_looks.AVATARS,
            # OpenCode Zen's offered models by name: the Code tab's model button names a chat's.
            "zen_names": zen_models.names(),
            "ui": chat_web.ui_preferences(store),
            "local_lockdown": lockdown.active(),  # Cuts every connection off this PC.
            "capabilities": {
                "web": not recovery_only,
                "coding": coding is not None,
                "salesforce": False,
                "storage_controls": isinstance(store, EncryptedStore),
                "lock_and_stop": request_shutdown is not None,
                "portable_recovery": recovery is not None,
                "recovery_only": recovery_only,
                "opened_from_copy": getattr(store, "opened_from_copy", None),  # kept_copy.py; this run only.
                "copy_replaced": getattr(store, "copy_replaced", ""),
                "drive_left": low_drive.left() if low_drive is not None else None,  # Bytes, only while the drive is nearly full (disk_floor.LowDrive).
                "screenshot_storage": images is not None,
                # Foldmate's own update routes (updates_web.py, installed below): the installed
                # host only, so another build's page never asks for them.
                "updates": updates_home is not None and not recovery_only,
                # First launch, ready by itself (first_run.py, batch 327): its status row.
                "first_run": first_runner is not None,
                # The first-launch terms sheet (terms.py, 1.1.60): the installed host only.
                "terms_gate": terms_gate and not recovery_only,
                # Foldmate's own Windows notifications (toast.py): no browser permission needed.
                "native_notifications": native_notifications(),
                # Whether App settings offers the switch at all (Windows, installed host).
                "native_notifications_available": getattr(app.state, "toasts", None) is not None,
                "domain_connections": domains is not None,
                # Rooms' interface (foldmate_pro/ui/rooms.js) loads only with Pro's source.
                "rooms": pro_rooms.available() and not recovery_only,
                "model_controls": models is not None,
                # A newcomer's first step: the local llama.cpp engine must be installed.
                "engine_installed": models is None
                or any(
                    local_runtime.executable({"backend": name}).is_file()
                    for name in runtimes.LOADABLE
                ),
                "model_library": library is not None,
                "voice_library": getattr(app.state, "voice_library", None) is not None,  # C3 Voices: Models > Voices.
                "folder_picker": folder_picker is not None,
                # Models > Installed > Import a GGUF (batch 258): the same native dialogs.
                "gguf_import": folder_picker is not None and models is not None,
                "embeddings": embedding_service is not None,  # Opt-in (batch 262).
                "decisions": decision_service is not None,  # Opt-in (round 06).
                "desktop_control": desktop is not None,
                "remote_access": phone_app is not None,
                "developer_api": developer is not None,
                # OpenCode's optional pandas/NumPy/Matplotlib/openpyxl (analysis_tools.py).
                "analysis_tools": analysis is not None and coding is not None,
                # OpenCode's optional code checkers, per Code project (code_checkers.py).
                "code_checkers": checkers is not None and coding is not None,
                # A Code project can run OpenCode on this PC instead (native_coder.py).
                "code_native": coding is not None,
                # PDFs are read only when the optional pypdf package is installed.
                "pdf_documents": upload_kinds()["pdf"],
                # Foldmate Pro (pro.py): mentioned only once it's on sale; unlocked before then.
                "pro": {"on_sale": pro.on_sale(), "unlocked": pro.unlocked(store)},
            },
            "storage_usage": store.storage_status() if isinstance(store, EncryptedStore) else None,
            "storage": "Windows-user encrypted local state",
            "model": "Local inference • status available in model controls",
            "instance_id": lifecycle.instance_id,
            "startup": startup.view() if startup is not None else None,
        }

    @app.get("/api/model")
    async def model_status(request: Request) -> dict[str, Any]:
        authorize(request)
        status = await models.status() if models else {"status": "not_managed", "busy": False}
        # A paired phone using this model now (remote_control.py): its name, never what it asked.
        return thinking_view(status) | {
            "generation_settings": saved_sampling(store),
            "remote_use": remote_jobs.in_use(),
        }

    def thinking_view(status: dict[str, Any]) -> dict[str, Any]:
        controls, key = status.pop("reasoning_controls", None), status.pop("model_key", None)
        sampling = status.get("sampling_defaults")
        if isinstance(sampling, dict):
            # The set the next reply uses, decided as the host decides it (manager.complete):
            # the loaded model's template, else the next load's; no model at all thinks nothing.
            ready = status.get("status") == "ready"
            ctl = controls if ready else sampling.pop("controls", None)
            name = key if ready else sampling.get("model")
            kwargs = reasoning.template_kwargs(ctl, reasoning.saved(store, name))
            thinks = (ready or bool(name)) and reasoning.thinking(ctl, kwargs)
            sampling["active"] = "thinking" if thinks else "plain"
        return status | {"reasoning": reasoning.view(controls, reasoning.saved(store, key), key)}

    def developer_service() -> DeveloperApi:
        if developer is None:
            raise StateError("The developer API is not available in this host")
        return developer

    # The last name load_installed found to be the loaded model's, and until when that is taken as read: a program
    # that names it on every request doesn't have the model folders read again for each.
    named_loaded: dict[str, Any] = {}

    async def load_installed(requested: str, *, bar: bool = False, standard: bool = False) -> bool:
        """Developer API just-in-time loading (opt-in, like LM Studio), and the chat bar's model
        picker (BARPICK, 2026-10-31): the installed model a
        request names replaces the loaded one, with its own preset, only when nothing else
        uses the model (the model picker's own checks). If that load fails, the model that
        was loaded before is loaded again, so a program never leaves the chats without it.
        bar: the chat bar's pick, which starts while the bar's own request is still running: that
        one request isn't work to wait for (as the bar's Reload last used model, lens_load_last),
        and a refusal says so as a load does (bug hunt 522: every pick ended "before recovery")."""
        if models is None:
            raise StateError("Model operation is unavailable")
        controls = models
        if keeper is not None:
            await keeper.settled()  # RECOVER: an engine on its way back is up before it is judged.

        def served() -> tuple[Any, bool]:
            """The loaded model's file, and whether its server answers."""
            try:
                file = local_runtime.read_config().get("model")
            except (OSError, ValueError, KeyError, TypeError):
                file = None
            return file, controls.listening() is True

        # Every model folder is walked and headers are read (seconds with many models): in a worker thread, never on
        # the event loop, where it stopped every reply, window and phone. What is loaded is read after it.
        def read() -> tuple[dict[str, Any], Any, bool]:
            return controls.catalog(details=True), *served()

        changes = getattr(controls, "changes", 0)
        if named_loaded.get("key") == (requested, changes) and time.monotonic() < named_loaded["until"]:
            loaded, running = await asyncio.to_thread(served)
            if running and loaded == named_loaded["file"] and getattr(controls, "changes", 0) == changes:
                return False
        catalog, loaded, running = await asyncio.to_thread(read)
        choice = jit_choice(catalog, requested, loaded if running else None)
        if choice is None:
            if running and find_model(catalog, requested) is not None:
                named_loaded.update(key=(requested, changes), file=loaded, until=time.monotonic() + 60)
            return False
        if standard:
            # Chunk three: the chat bar's "Load on llama.cpp", after Strata failed to load this
            # model: the same load, with llama.cpp by name.
            choice = choice | {"engine": "standard"}
        # A model only Strata runs: its failure offers no standard engine (the code below; the bar's card).
        wanted = next((item for item in catalog["models"] if item.get("id") == choice["model_id"]), {})
        bound = bool(wanted.get("shape") or wanted.get("strata_only"))
        require_idle(reviewing=bar, model=True)
        manager.context_manager.invalidate_usage()
        try:
            result = await models.change("switch" if running else "load", choice)
        except ModelLoadError as exc:
            if bound and exc.code == "big_engine":
                exc.code = ModelLoadError.code
            raise
        if result.get("switched") is False and result.get("kept_running"):
            # The guardrail refused before anything was stopped.
            raise StateError(
                "The requested model could not be loaded: "
                + str(result.get("detail") or "the memory guardrail refused it")
                + ". The loaded model is still running."
            )
        if result.get("cancelled"):
            # The person pressed Eject while it loaded: no model is wanted now.
            raise load_cancelled()
        if result.get("switched") is False and result.get("ejected"):
            # Eject after the memory check refused it (UIPOLISH 533): the refusal is said (the bar's
            # card reads its key), and nothing is put back, as after any Eject.
            if result.get("code") == "gpu_memory_busy":
                refused = GpuMemoryBusyError(str(result.get("detail") or "The memory guardrail refused it"))
                refused.key, refused.vars = result.get("key"), result.get("vars") or {}
                raise refused
            raise load_cancelled()
        if result.get("switched") is False:
            previous = result.get("previous") if result.get("previous_available") else None
            # 1.1.64 (BUG3-53): "loaded again" only when it was; it was said when the retry was refused or never ran.
            back: Any = None
            if isinstance(previous, dict):
                with suppress(StateError, ModelLoadError, GpuMemoryBusyError):
                    back = await models.change(
                        "load",
                        {"confirm": True, "model_id": previous["model_id"]}
                        | dict(previous.get("profile") or {}),
                    )
            reloaded = isinstance(back, dict) and back.get("switched") is not False and not back.get("cancelled")
            failed = StateError(
                "The requested model could not be loaded"
                + (f": {result['detail']}" if result.get("detail") else "")
                + (
                    ". The previous model was loaded again."
                    if reloaded
                    else ". The previous model couldn't be loaded again."
                    if isinstance(previous, dict)
                    else "."
                )
            )
            if result.get("code") == "big_engine" and not bound:  # The bar offers the standard engine (lens.load_failure).
                failed.code = "big_engine"  # type: ignore[attr-defined]
            raise failed
        return True


    if developer is not None and models is not None:
        model_controls_service = models

        jit_load = load_installed

        developer.jit_load = jit_load
        developer.installed_models = lambda: [
            # Ollama's name for its blob, as model_label shows it (review 355, F6).
            ollama_models.file_name(
                Path(str(item.get("folder") or "")) / str(item["name"])
            ).removesuffix(".gguf")
            for item in model_controls_service.catalog()["models"]
        ]

        def program_approvals(thread: str) -> list[dict[str, Any]]:
            """What a program's conversation waits on: kinds and tool names, never arguments.
            Every card has_pending() counts, each once: pending calls (desktop/domains.pending()
            read these same rows, and each OpenCode permission card is a calls row with the id
            CodingService.pending keeps), anything OpenCode holds that isn't a row, and browser
            steps."""
            with store.db() as db:
                rows = db.execute(
                    "SELECT id,tool FROM calls WHERE thread_id=? AND state='pending' AND expires>? "
                    "LIMIT 50",
                    (thread, time.time()),
                ).fetchall()
                browser = db.execute(
                    "SELECT COUNT(*) FROM specialist_handles WHERE thread_id=? "
                    "AND kind='browser_approval'",
                    (thread,),
                ).fetchone()[0]
            waiting: list[dict[str, Any]] = []
            listed = {row[0] for row in rows}
            for _, tool in rows:
                if tool.startswith("desktop_"):
                    waiting.append({"kind": "desktop", "tool": tool})
                elif tool.startswith("mcp_"):
                    waiting.append({"kind": "integration"})  # An MCP tool's name stays private.
                elif tool.startswith("opencode"):
                    waiting.append({"kind": "coding", "tool": tool})
                else:
                    waiting.append({"kind": "tool", "tool": tool})
            if coding is not None:
                waiting += [
                    {"kind": "coding"} for key in coding.pending_for(thread) if key not in listed
                ]
            waiting += [{"kind": "browser"} for _ in range(int(browser))]
            return waiting

        def before_model_change() -> None:
            require_idle(model=True)
            manager.context_manager.invalidate_usage()

        # Foldmate's own API (/foldmate/v1): model management. Loading and unloading share the
        # just-in-time opt-in, since both let a program change the model the chats use.
        developer.native = NativeModels(
            model_controls_service,
            store,
            changes_allowed=lambda: saved_developer_settings(store)["jit"],
            before_change=before_model_change,
            # Models > Runtimes' own manager (installed below): `foldmate runtime select`.
            select_build=lambda backend, build: runtime_service.select(backend, build),
            # Private web research for programs: its own opt-in, the chats' strict-private service.
            web=NativeResearch(
                allowed=lambda: saved_developer_settings(store)["research"],
                # The route the person chose for their own searches (research_route.py).
                route=lambda: research_route.route_for(store, "search_web"),
            ),
            # Programs chatting with the person's bots: its own opt-in, visible conversations,
            # every changing action approved by the person (native_chat.py).
            chats=NativeChats(
                store,
                allowed=lambda: saved_developer_settings(store)["chat"],
                create=lambda bot, workspace: create_thread(bot, "", workspace),
                send=lambda thread, text: send_message(thread, text, [], program=True),
                busy=lambda thread: thread in deciding
                or (thread in jobs and not jobs[thread].done()),
                approvals=program_approvals,
                workspace_of_bot=lambda bot: "code"
                if bot in workspaces.bot_kinds(store)
                else "chat",
            ),
        )

    @app.get("/api/developer")
    async def developer_view(request: Request) -> dict[str, Any]:
        authorize(request)
        return developer_service().view()

    @app.post("/api/developer")
    async def developer_settings(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        return await developer_service().configure(
            data.get("enabled"),
            data.get("port"),
            data.get("jit"),
            data.get("research"),
            data.get("chat"),
        )

    @app.post("/api/developer/rotate")
    async def developer_rotate(request: Request) -> dict[str, Any]:
        authorize(request)
        if (await body(request)).get("confirm") is not True:
            raise HTTPException(400, "Confirm replacing the key; programs using it stop working")
        developer_service().rotate()
        return developer_service().view()

    # Named keys with permissions (bot_shell/api_keys.py, batch 281): the person's session only.
    @app.post("/api/developer/keys")
    async def developer_key_new(request: Request) -> dict[str, Any]:
        """A named key; its value is in this answer only, to copy now."""
        authorize(request)
        data = await body(request)
        made = developer_service().create_key(data.get("name"), data.get("permissions"))
        return {"created": made, "view": developer_service().view()}

    @app.post("/api/developer/keys/{identifier}")
    async def developer_key_change(identifier: str, request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        developer_service().change_key(identifier, data.get("permissions"))
        return developer_service().view()

    @app.post("/api/developer/keys/{identifier}/revoke")  # The app takes GET and POST only.
    async def developer_key_revoke(identifier: str, request: Request) -> dict[str, Any]:
        authorize(request)
        developer_service().revoke_key(identifier)
        return developer_service().view()

    @app.post("/api/threads/{thread}/thinking")
    async def thread_thinking(thread: str, request: Request) -> dict[str, Any]:
        """A chat's own thinking level (chat_thinking.py, 1.1.8) is set from the paired phone; the
        composer shows it, and "Use the model's level" clears it here. The PC's own switch stays
        per model."""
        authorize(request)
        if (await body(request)) != {"level": None}:
            raise HTTPException(400, "Choose the model's level for this chat")
        chat_thinking.choose(store, thread, None, None)
        return {"thinking": None}

    @app.post("/api/model/reasoning")
    async def model_reasoning(request: Request) -> dict[str, Any]:
        """The composer's thinking switch; only levels the loaded model declares."""
        authorize(request)
        choice = (await body(request)).get("choice")
        if models is None:
            raise StateError("Model controls are not enabled in this host")
        status = await models.status()
        if status["status"] != "ready":
            raise StateError("Load a model first; its thinking options come from the model")
        reasoning.choose(store, status.get("model_key"), status.get("reasoning_controls"), choice)
        return thinking_view(status)

    def model_library() -> ModelLibrary:
        if library is None:
            raise StateError("Model discovery and downloads are not enabled in this host")
        return library

    if library is not None:
        # The person's models folder (models_folder.py, batch 264): new downloads go there and
        # stage beside it; it and earlier choices are listed. Read from the profile each time.
        library.homes = lambda: models_folder.homes(store)[1:]
        library.destination = lambda: models_folder.chosen_destination(store)

    def track_download(identifier: str) -> None:
        task = model_library().tasks[identifier]
        lifecycle.track(task)

    if library is not None:
        library.started = track_download  # A download the host began itself, once the model's engine was here.

    @app.get("/api/model-hub")
    async def model_downloads(request: Request) -> dict[str, Any]:
        authorize(request)
        engines = runtime_service.card.moving() if runtime_service is not None and runtime_service.card is not None else []
        return model_library().status() | {"engines": engines}  # An engine that comes by itself is a download like any other.

    @app.post("/api/model-hub/transport")
    async def model_hub_transport(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        service = model_library()
        if type(data.get("tor")) is not bool:
            raise HTTPException(400, "Choose Tor on or off")
        if not data["tor"] and data.get("confirm") is not True:
            raise HTTPException(400, "Turning Tor off requires explicit confirmation")
        with store.db() as db:
            db.execute(
                "INSERT OR REPLACE INTO shell_meta VALUES ('model-hub-transport',?)",
                ("tor" if data["tor"] else "direct",),
            )
        service.tor = data["tor"]
        return {"tor": service.tor, "transport": service.transport}

    @app.post("/api/pick-folder")
    async def pick_folder(request: Request) -> dict[str, str | None]:
        authorize(request)
        if folder_picker is None:
            raise StateError("The native folder picker is not available in this host")
        initial = (await body(request)).get("initial")
        if not isinstance(initial, str) or not 3 <= len(initial) <= 2048:
            initial = None
        if picking.locked():
            raise StateError("A folder picker is already open")
        async with picking:
            # Returns a path for the human to review in the form; it grants no access.
            path = await asyncio.to_thread(folder_picker, initial)
        return {"path": path if isinstance(path, str) and len(path) <= 2048 else None}

    @app.post("/api/new-project-folder")
    async def new_project_folder(request: Request) -> dict[str, str]:
        """Code's "Start in a new folder" (1.1.20): makes an empty Documents/Foldmate/<name> on this click
        and returns its path; the page then adds it as a project, as with a picked folder. No access is granted
        here, and an existing folder is never reused."""
        authorize(request)
        if coding is None:
            raise StateError("Project coding is not enabled in this host")
        data = await body(request)
        if set(data) != {"name"}:
            raise StateError('Send {"name": the folder name}')
        folder = await asyncio.to_thread(project_folders.create, data["name"])
        return {"path": str(folder)}

    @app.post("/api/model-hub/search")
    async def search_models(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        # The next page's cursor and a model's builds (strings, or absent): anything else is refused.
        if not all(data.get(key) is None or isinstance(data[key], str) for key in ("cursor", "base")):
            raise HTTPException(400, "Invalid request")
        return await model_library().search(
            data.get("query"),
            consent=data.get("confirm_network") is True,
            sort=data.get("sort"),
            cursor=data.get("cursor"),
            base=data.get("base"),
        )

    @app.post("/api/model-hub/readme")
    async def model_card(request: Request) -> dict[str, Any]:
        """The reviewed model's README at its pinned revision, fetched only when opened."""
        authorize(request)
        data = await body(request)
        return await model_library().readme(
            data.get("draft_id"), consent=data.get("confirm_network") is True, pick=data.get("pick")
        )

    @app.post("/api/model-hub/card-sampling")
    async def card_sampling_values(request: Request) -> dict[str, Any]:
        """CARDSAMP B: the model that is loaded (or loads next) gets its card's recommended
        sampling, read through the catalog only when the person asks (the Inference tab's
        button). Lockdown and the catalog's Tor/direct choice apply as for browsing."""
        authorize(request)
        data = await body(request)
        try:
            path = (await asyncio.to_thread(local_runtime.read_config)).get("model")
        except (OSError, ValueError):
            path = None
        return await model_library().card_for(path, consent=data.get("confirm_network") is True)

    hardware_monitor = monitor.Monitor()

    @app.get("/api/hardware")
    async def hardware_facts(request: Request) -> dict[str, Any]:
        """Models > Hardware: this PC's CPU, memory, GPUs and which engines suit them. Local only."""
        authorize(request)

        def facts() -> dict[str, Any]:
            summary = local_hardware.summary()
            machine, drivers = model_fit.machine(summary), sensors.drivers()
            return {
                "cpu_name": summary.get("cpu_name"),
                "physical_cores": summary.get("physical_cores"),
                "logical_cpus": summary.get("logical_cpus"),
                "instruction_sets": monitor.instruction_sets(),
                "windows": monitor.windows_version(),
                "ram_bytes": summary.get("ram_bytes"),
                "ram_installed_bytes": summary.get("ram_installed_bytes"),
                "gpus": [
                    {
                        "name": gpu.get("name"),
                        "vendor": gpu.get("vendor"),
                        "integrated": bool(gpu.get("integrated")),
                        "vram_bytes": gpu.get("vram_bytes"),
                        "driver": sensors.driver_name(gpu.get("vendor"), drivers.get(str(gpu.get("name") or "")) or {}),
                    }
                    for gpu in summary.get("gpus") or []
                    if isinstance(gpu, dict)
                ],
                "engines": [
                    {"backend": name, "label": runtimes.LABELS[name]}
                    | runtimes.engine_fit(name, summary)
                    for name in runtimes.BACKENDS
                ],
                "description": model_fit.describe(machine),
                "largest": model_fit.largest_fit(machine),
                # 1.1.77, each only where this PC says it (sensors.py): the page leaves out what isn't there.
                "cuda": sensors.cuda_version(),
                "ram_kind": sensors.ram_kind(),
                "drive": models_drive(whole=True),
            }

        return await asyncio.to_thread(facts)

    hardware_sensors = sensors.Sensors()

    def models_drive(*, whole: bool = False) -> dict[str, Any] | None:
        """The drive new models go to: {"letter", "free"}, and with ``whole`` its kind and what the models here take of it."""
        try:
            library = model_library()
            folder = Path(library.destination() or library.home)  # The chosen models folder, else the app's own.
            while not folder.exists() and folder.parent != folder:
                folder = folder.parent
            letter = folder.drive.rstrip(":").upper()
            found: dict[str, Any] = {"letter": letter if len(letter) == 1 else None, "free": shutil.disk_usage(folder).free}
            if whole and models is not None:
                found["kind"] = sensors.drive_kind(letter)
                # What of it the models take that are on this drive, not those another program keeps elsewhere.
                here = [model for model in models.catalog()["models"] if Path(model["folder"]).drive.rstrip(":").upper() == letter]
                found["models"] = sum(model["total_bytes"] for model in here)
            return found
        except (OSError, StateError):
            return None

    @app.post("/api/hardware/refresh")
    async def hardware_refresh(request: Request) -> dict[str, bool]:
        """Refresh on Models > Hardware: the next reading is a new one, not the one kept since the start."""
        authorize(request)
        local_hardware.refresh()
        return {"refreshed": True}

    @app.get("/api/hardware/usage")
    async def hardware_usage(request: Request) -> dict[str, Any]:
        """Live CPU, memory and GPU figures, polled only while the Hardware view is open."""
        authorize(request)

        def read() -> dict[str, Any]:
            pid = None
            if models is not None:
                try:
                    process = local_runtime.saved_process()
                    pid = int(process["identity"]["pid"]) if process else None
                except (OSError, ValueError, KeyError, TypeError):
                    pid = None
            # 1.1.77: the big model engine holds its memory in a child process (strata.exe), as the Load sheet
            # counts it; by its server's alone the model's memory was shown as other apps'.
            sample = hardware_monitor.sample(pid, load_estimate.own_children(pid))
            # 1.1.77: each card's temperature and watts and the models' drive, read only with this page's own question.
            drive = models_drive() or {}
            vendors = {adapter["key"]: adapter.get("vendor_id") for adapter in monitor.adapters()}
            more = hardware_sensors.read([{"key": gpu["key"], "vendor_id": vendors.get(gpu["key"])} for gpu in sample["gpus"]], drive.get("letter"))
            sample["gpus"] = [gpu | more["cards"].get(gpu["key"], {}) for gpu in sample["gpus"]]
            return sample | {
                "drive_busy": more["drive_busy"],
                "drive_free": drive.get("free"),
                "model_ram": load_estimate.own_memory(pid) or None,
                "model_running": pid is not None,
            }

        return await asyncio.to_thread(read)

    # Settings & tools > System monitor: its own sampler, so the Hardware view's CPU readings stay its own.
    system_sampler = monitor.Monitor()

    @app.get("/api/system/monitor")
    async def system_monitor_snapshot(request: Request) -> dict[str, Any]:
        """Settings & tools > System monitor: one read-only snapshot, asked once a second while its sheet is
        open. The big model engine's own /metrics when it serves, else this computer's readings. Local only."""
        authorize(request)
        return await asyncio.to_thread(system_monitor.snapshot, system_sampler)

    # The signed model list (1.1.77, bot_shell/model_feed.py): what is in use, its words, and a look for a newer one.
    from bot_shell import model_feed_web

    model_feed_web.install(
        app,
        authorize=authorize,
        body=body,
        language=lambda request: i18n.choose(chat_web.ui_preferences(store).get("language"), request.headers.get("accept-language")),
        library=model_library,
    )
    if model_feed.FEED is not None and library is not None:
        model_feed.FEED.tor = lambda: library.tor

    @app.get("/api/model-hub/machine")
    async def model_machine(request: Request) -> dict[str, Any]:
        """This PC's GPU and memory for the model browser. Local only; no network."""
        authorize(request)
        service = model_library()
        found = await asyncio.to_thread(lambda: service.fit_summary(service.machine()))
        if first_runner is not None:
            await first_runner.keep_up(found)  # The first start's row offers what this list says.
        return found

    @app.post("/api/model-hub/inspect")
    async def inspect_model(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        return await model_library().inspect(
            data.get("repo"), consent=data.get("confirm_network") is True
        )

    @app.post("/api/model-hub/install")
    async def download_model(request: Request) -> dict[str, str]:
        authorize(request)
        data = await body(request)
        if not all(isinstance(data.get(key), str) for key in ("draft_id", "selection_id")):
            raise HTTPException(400, "Choose a reviewed model selection")
        # 1.1.77: a design only a newer llama.cpp build reads brings that build first; its progress is /api/runtimes' own.
        identifier = model_library().get(
            data["draft_id"], data["selection_id"], confirm=data.get("confirm_download") is True
        )
        if identifier:
            track_download(identifier)
        return {"id": identifier or ""}

    @app.post("/api/model-hub/pick/install")
    async def download_pick(request: Request) -> dict[str, str]:
        """A model of the Recommended list whose files Foldmate pins (1.1.77): the click is the choice, and nothing is looked up."""
        authorize(request)
        data = await body(request)
        # A newer engine it needs comes first (get_pick): then the download's id isn't known yet, and the host starts it.
        identifier = model_library().get_pick(data.get("id"), confirm=data.get("confirm_download") is True)
        if identifier:
            track_download(identifier)
        return {"id": identifier or ""}

    @app.post("/api/model-hub/downloads/{identifier}/{action}")
    async def manage_download(identifier: str, action: str, request: Request) -> dict[str, bool]:
        authorize(request)
        data = await body(request)
        service = model_library()
        if action == "pause":
            service.pause(identifier)
        elif action == "resume":
            service.resume(identifier, confirm=data.get("confirm") is True)
            track_download(identifier)
        elif action == "discard":
            service.discard(identifier, confirm=data.get("confirm") is True)
        else:
            raise HTTPException(400, "Unknown download action")
        return {"accepted": True}

    @app.get("/api/models")
    async def model_catalog(request: Request) -> dict[str, Any]:
        authorize(request)
        if models is None:
            raise StateError("Model loading is not enabled in this host")
        try:
            found = await asyncio.to_thread(models.catalog, True)
            return found | {"models": chat_rank.local(found["models"])}  # Their bars and the card each one wants.
        except (OSError, ValueError, KeyError):
            raise i18n.error(
                StateError,
                "error.engine_unreadable",
                "Foldmate couldn't read its models and engines on this computer. Try again; if this stays, install the engine again under Models > Hardware & runtimes.",
            ) from None

    async def installed_catalog(controls: ModelControls) -> dict[str, Any]:
        try:
            return await asyncio.to_thread(controls.catalog)
        except StateError:
            raise
        except (OSError, ValueError, KeyError):
            raise i18n.error(
                StateError,
                "error.engine_unreadable",
                "Foldmate couldn't read its models and engines on this computer. Try again; if this stays, install the engine again under Models > Hardware & runtimes.",
            ) from None

    @app.post("/api/models/{model_id}/profile")
    async def model_preset(model_id: str, request: Request) -> dict[str, Any]:
        authorize(request)
        if models is None:
            raise StateError("Model loading is not enabled in this host")
        data = await body(request)
        catalog = await installed_catalog(models)
        # Metadata only: never changes a running model or calls the inference server.
        # The encrypted write stays on the event loop so lock/shutdown cannot race it.
        return models.save_profile(model_id, data.get("profile"), catalog, engine=data.get("engine"))

    @app.post("/api/models/{model_id}/profile/forget")
    async def forget_model_preset(model_id: str, request: Request) -> dict[str, Any]:
        authorize(request)
        if models is None:
            raise StateError("Model loading is not enabled in this host")
        if (await body(request)).get("confirm") is not True:
            raise HTTPException(400, "Explicit confirmation required")
        return models.forget_profile(model_id)

    # Named load presets (batch 252): load settings under a name, for any model. Metadata only,
    # like a model's own preset: nothing is loaded, reloaded or sent to the inference server.
    @app.get("/api/load-presets")
    async def load_presets(request: Request) -> dict[str, Any]:
        authorize(request)
        return {"presets": installed_controls().named_presets()}

    @app.post("/api/load-presets")
    async def save_load_preset(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        if set(data) != {"name", "profile"}:
            raise HTTPException(400, "Send a preset name and its load settings")
        return installed_controls().save_named_preset(data["name"], data["profile"])

    @app.post("/api/load-presets/delete")
    async def delete_load_preset(request: Request) -> dict[str, Any]:
        authorize(request)
        return installed_controls().delete_named_preset((await body(request)).get("name"))

    # ---- Installed tab: show in folder, delete, extra model folders (model_controls) ----
    def installed_controls() -> ModelControls:
        if models is None:
            raise StateError("Model loading is not enabled in this host")
        return models

    @app.get("/api/models/llama-options")
    async def llama_options(request: Request, backend: str = "") -> dict[str, Any]:
        """Advanced loading → All llama.cpp options: the reviewed options of the pinned server,
        and why the others are set elsewhere, fixed, or not allowed (local_llama/server_flags).
        With ?backend=, that backend's graphics cards too (the fork's 275 "Graphics cards"):
        its selected engine's own --list-devices, None when it can't list."""
        authorize(request)
        from local_llama import runtimes, server_flags

        options: dict[str, Any] = server_flags.catalog() | {"gpus": None}
        if backend:
            if backend not in runtimes.BACKENDS:
                raise StateError("Unknown inference backend")
            if backend == "cpu":
                options["gpus"] = []
            else:  # A load under way: only a kept listing, never a new one beside it.
                options["gpus"] = await asyncio.to_thread(
                    local_runtime.gpu_cards_for,
                    local_runtime.executable({"backend": backend}),
                    list_now=not (models is not None and models.busy),
                )
        return options

    @app.get("/api/models/{model_id}/template")
    async def model_template(model_id: str, request: Request) -> dict[str, Any]:
        """The prompt template inside a model's file, to start a custom one from."""
        authorize(request)
        return await asyncio.to_thread(installed_controls().embedded_template, model_id)

    @app.get("/api/models/{model_id}/metadata")
    async def model_metadata(model_id: str, request: Request) -> dict[str, Any]:
        """Every key of a model's header, previewed within bounds (All metadata, 252)."""
        authorize(request)
        return await asyncio.to_thread(installed_controls().header_metadata, model_id)

    @app.get("/api/models/{model_id}/identifier")
    async def model_identifier(model_id: str, request: Request) -> dict[str, Any]:
        """The name programs may use for this model in the Developer API (model_alias.py)."""
        authorize(request)
        catalog = await asyncio.to_thread(installed_controls().catalog)
        return await asyncio.to_thread(model_alias.describe, store, catalog, model_id)

    @app.post("/api/models/{model_id}/identifier")
    async def set_model_identifier(model_id: str, request: Request) -> dict[str, Any]:
        """Set it, or clear it with "" (Model details → API identifier, batch 254)."""
        authorize(request)
        given = (await body(request)).get("identifier")
        catalog = await asyncio.to_thread(installed_controls().catalog)
        kept = await asyncio.to_thread(model_alias.choose, store, catalog, model_id, given)
        return {"identifier": kept}

    @app.post("/api/models/{model_id}/display-name")
    async def set_model_display_name(model_id: str, request: Request) -> dict[str, Any]:
        """Rename an installed model in Foldmate (My models → Rename…, 2026-11-12); "" restores its file's
        name. The file and its Developer API identifier are untouched (model_alias.py)."""
        authorize(request)
        given = (await body(request)).get("name")
        catalog = await asyncio.to_thread(installed_controls().catalog)
        kept = await asyncio.to_thread(model_alias.choose_display, store, catalog, model_id, given)
        return {"name": kept}

    @app.post("/api/models/{model_id}/reveal")
    async def reveal_model(model_id: str, request: Request) -> dict[str, Any]:
        """File Explorer with this installed model selected; nothing else is opened."""
        authorize(request)
        return await asyncio.to_thread(installed_controls().reveal, model_id)

    @app.post("/api/models/{model_id}/delete")
    async def delete_model(model_id: str, request: Request) -> dict[str, Any]:
        """Delete an installed model from disk (never the loaded one). Its preset goes too."""
        authorize(request)
        controls, data = installed_controls(), await body(request)
        if data.get("confirm") is not True:
            raise HTTPException(400, "Explicit confirmation required")
        result = await asyncio.to_thread(controls.delete_files, model_id, data.get("bytes"))
        controls.forget_model(model_id)  # Encrypted writes stay on the event loop.
        return result

    @app.post("/api/models/folders")
    async def model_folders(request: Request) -> dict[str, Any]:
        """Add or remove an extra model folder. Adding or removing never moves or deletes its
        files; deleting one model (Installed > Delete, after its own confirmation) does."""
        authorize(request)
        controls, data = installed_controls(), await body(request)
        if data.get("remove") is True:
            return controls.remove_root(data.get("path"))
        return controls.add_root(data.get("path"))

    @app.post("/api/models/downloads-folder")
    async def downloads_folder(request: Request) -> dict[str, Any]:
        """Where new downloads and imports go (batch 264): a folder the person picked with
        /api/pick-folder, or Foldmate's own ({"default": true}). Nothing is moved or deleted."""
        authorize(request)
        controls, data = installed_controls(), await body(request)
        chosen = None if data.get("default") is True else data.get("path")
        # The one-click offer makes its folder (imagine_storage.ensure_folder) and removes it again if refused.
        before = models_folder.record(store)["path"]
        made = data.get("create") is True and isinstance(chosen, str) and imagine_storage.ensure_folder(Path(chosen))
        try:
            return controls.choose_models_folder(chosen) | {"before": before}  # For Undo.
        except StateError:
            if made:
                with contextlib.suppress(OSError):
                    Path(chosen).rmdir()
            raise

    # Import a GGUF (batch 258, LM Studio's `lms import`): a checked copy into the models folder
    # as local/<name>/ (model_import.py). The person picks the file in Windows' own dialog; no
    # route takes a path from the page or a program.
    imports = (
        model_import.ModelImports(
            lambda: installed_controls().catalog()["models"],
            lambda: models_folder.destination(store),  # The chosen models folder (264).
        )
        if models is not None and folder_picker is not None
        else None
    )

    def model_imports() -> model_import.ModelImports:
        if imports is None:
            raise StateError("Importing a GGUF needs the desktop host's file picker")
        return imports

    async def copy_import(importer: model_import.ModelImports, found: dict[str, Any]) -> None:
        work = asyncio.ensure_future(asyncio.to_thread(importer.copy, found))
        # Cancellation can leave this I/O future alive beyond the bounded drain. Its
        # eventual failure must not print private paths through the loop's task logger.
        work.add_done_callback(lambda done: None if done.cancelled() else done.exception())
        try:
            await asyncio.wait({work})  # Its status says how it ended; nothing is logged.
        except asyncio.CancelledError:
            importer.cancel()  # Closing: it stops at the next chunk and removes its copy.
            await asyncio.wait({work}, timeout=30)
            raise
        if not work.cancelled():
            work.exception()  # Retrieved here, so a refusal isn't reported as unhandled.

    # ---- chat import (CHATIMPORT, 2026-10-25): ChatGPT or Claude exports, read on this PC ----
    chat_imports: dict[str, tuple[str, list[Any], list[Any]]] = {}
    app.state.chat_imports = chat_imports  # Lock and the tray's Lock clear a pending review.

    @app.post("/api/chats/import/pick")
    async def pick_chat_export(request: Request) -> dict[str, Any]:
        """Windows' file dialog, then the export read and counted (nothing is imported yet): the
        review the person confirms. Cancelled: no review."""
        authorize(request)
        if folder_picker is None:
            raise StateError("The native folder picker is not available in this host")
        if picking.locked():
            raise StateError("A folder picker is already open")
        async with picking:
            chosen = await asyncio.to_thread(pickers.pick_chat_export)
        if not isinstance(chosen, str):
            return {"review": None}
        source, chats, projects = await asyncio.to_thread(chat_import.read_export, Path(chosen))
        token = secrets.token_urlsafe(16)
        chat_imports.clear()  # One review at a time: a new pick replaces an unconfirmed one.
        chat_imports[token] = (source, chats, projects)
        # Not confirmed in time: the parsed chats leave memory. Once confirmed the token is gone,
        # so this timer then finds nothing to drop.
        asyncio.get_running_loop().call_later(
            chat_import.REVIEW_SECONDS, chat_imports.pop, token, None
        )
        # The projects the import would make as new bots, and those already here (skipped): the
        # review says which, so it doesn't promise a bot that isn't made (B1162-288).
        counted = await asyncio.to_thread(chat_import.review_projects, store, projects)
        return {
            "review": {
                "token": token,
                "source": source,
                "chats": len(chats),
                "messages": sum(len(chat.messages) for chat in chats),
            }
            | counted
        }

    @app.post("/api/chats/import/start")
    async def start_chat_import(request: Request) -> dict[str, Any]:
        """Import a reviewed export (its token, once) into the chosen bot's chats."""
        authorize(request)
        data = await body(request)
        bot = data.get("bot_id")
        if not isinstance(bot, str) or bot in deleting_bots:
            raise StateError("Choose a bot to import the chats into")
        store.bot(bot)  # Unknown bot: refused before the review is used up.
        locks.refuse_closed_companion(store, bot)  # C3 review 2: no chats imported into a closed companion.
        reviewed = chat_imports.pop(str(data.get("token") or ""), None)
        if reviewed is None:
            raise StateError("Choose the export again: that review is no longer open")
        if documents is None and any(project.files for project in reviewed[2]):
            raise StateError("Documents need the encrypted desktop host")  # Before any write.
        # Up to 5,000 chats in one transaction: off the event loop, as the model alias reads.
        result = await asyncio.to_thread(chat_import.import_chats, store, bot, reviewed[1])
        # The Claude projects after the chats: each a new bot with its instructions and only the
        # history tools on this PC: no web, PC or connector tool until the person turns it on,
        # since the instructions came from a file (SECREV F3).
        tools = {t.name for t in router.tools.values() if t.family == "history"}
        made = dict.fromkeys(chat_import.PROJECT_COUNTS, 0)
        left: list[str] = []  # 698: the files left out by name, said in the import's notice.
        try:
            await asyncio.to_thread(
                chat_import.import_projects,
                store,
                documents,
                bot,
                reviewed[2],
                tools=tools,
                counts=made,
                names=left,
            )
        except StateError as error:
            # The chats are in already (the transaction above), so the reply says what they did and
            # what the projects made before the refusal (B1162-289). The page says the projects
            # weren't all made.
            projects_error = {"detail": str(error)} | i18n.keyed(error)
            return {"source": reviewed[0]} | result | made | {"skipped_names": left, "projects_error": projects_error}
        return {"source": reviewed[0]} | result | made | {"skipped_names": left}

    # ---- export all chats (EXPORTALL, 2026-10-25): Markdown in one .zip, as a download ----
    @app.post("/api/chats/export/count")
    async def count_chat_export(request: Request) -> dict[str, int]:
        """How many chats the .zip would hold, for the confirmation before the download."""
        authorize(request)
        chats, locked = await asyncio.to_thread(lambda: (len(chat_export_all.chats(store)), chat_export_all.left_locked(store)))
        return {"chats": chats} | ({"locked": locked} if locked else {})

    @app.get("/api/chats/export.zip")
    async def export_all_chats(request: Request) -> Response:
        authorize(request)
        data, _count = await asyncio.to_thread(chat_export_all.zip_all, store)
        day = time.strftime("%Y-%m-%d")
        return Response(
            data,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="foldmate-chats-{day}.zip"'},
        )

    # ---- usage (USAGE, 2026-10-25): the last 30 days' replies and tokens, from the saved chats ----
    @app.get("/api/usage")
    async def usage_view(request: Request) -> dict[str, Any]:
        authorize(request)
        return await asyncio.to_thread(usage_stats.summary, store)

    @app.post("/api/models/import/pick")
    async def pick_model_file(request: Request) -> dict[str, Any]:
        """Windows' file dialog, then the checks (nothing is copied yet): the review the
        person confirms. Cancelled: no review."""
        authorize(request)
        importer = model_imports()
        if picking.locked():
            raise StateError("A folder picker is already open")
        async with picking:
            chosen = await asyncio.to_thread(pickers.pick_gguf)
        if not isinstance(chosen, str):
            return {"review": None}
        return {"review": await asyncio.to_thread(importer.review, chosen)}

    @app.post("/api/models/import/start")
    async def start_model_import(request: Request) -> dict[str, Any]:
        """Copy a reviewed import (its token, once), with or without the projector shown."""
        authorize(request)
        importer, data = model_imports(), await body(request)
        if data.get("confirm") is not True:
            raise HTTPException(400, "Explicit confirmation required")
        found = importer.claim(data.get("token"), data.get("projector"))
        claimed_state = importer.state
        entered = False

        async def copy() -> None:
            nonlocal entered
            entered = True
            await copy_import(importer, found)

        task = asyncio.create_task(copy())
        lifecycle.track(task)  # Started I/O still follows the existing bounded drain.

        def finished(_: asyncio.Task[Any]) -> None:
            if not entered:
                importer.cancel_unstarted(claimed_state)

        task.add_done_callback(finished)
        return importer.status()

    @app.get("/api/models/import")
    async def model_import_status(request: Request) -> dict[str, Any]:
        authorize(request)
        return model_imports().status()

    @app.post("/api/models/import/cancel")
    async def cancel_model_import(request: Request) -> dict[str, Any]:
        authorize(request)
        return model_imports().cancel()

    # Embeddings, opt-in (batch 262): the Developer API panel's section. Turning on needs a
    # confirm, the download a second one (Discover's own download), and removing a third.
    def embeddings_service() -> Embeddings:
        if embedding_service is None:
            raise StateError("Embeddings aren't available in this host")
        return embedding_service

    @app.get("/api/embeddings")
    async def embeddings_view(request: Request) -> dict[str, Any]:
        authorize(request)
        return await asyncio.to_thread(embeddings_service().view)

    @app.post("/api/embeddings")
    async def embeddings_setting(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        return await embeddings_service().set_enabled(
            data.get("enabled"), confirm=data.get("confirm")
        )

    @app.post("/api/embeddings/download")
    async def embeddings_download(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        result = await embeddings_service().download(consent=data.get("confirm_network"))
        if result.get("download") and result["download"] in model_library().tasks:
            track_download(result["download"])
        return result

    @app.post("/api/embeddings/remove")
    async def embeddings_remove(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        return await embeddings_service().remove(confirm=data.get("confirm"))

    # Decision models, opt-in (round 06): the Developer API panel's section, as embeddings'. Loading
    # asks first, each download asks with its size, and removing asks too.
    def decisions_service() -> Decisions:
        if decision_service is None:
            raise StateError("Decision models aren't available in this host")
        return decision_service

    @app.get("/api/decisions")
    async def decisions_view(request: Request) -> dict[str, Any]:
        authorize(request)
        return await asyncio.to_thread(decisions_service().view)

    @app.post("/api/decisions")
    async def decisions_setting(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        return await decisions_service().set_enabled(
            data.get("enabled"), confirm=data.get("confirm")
        )

    @app.post("/api/decisions/choose")
    async def decisions_choose(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        return await decisions_service().choose(data.get("model"))

    @app.post("/api/decisions/download")
    async def decisions_download(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        service = decisions_service()
        result = await service.download(data.get("model"), consent=data.get("confirm_network"))
        identifier = service.downloads.get(data["model"])  # Checked by download, above.
        if identifier and identifier in model_library().tasks:
            track_download(identifier)
        return result

    @app.post("/api/decisions/remove")
    async def decisions_remove(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        return await decisions_service().remove(data.get("model"), confirm=data.get("confirm"))

    @app.post("/api/model/settings")
    async def generation_settings(request: Request) -> dict[str, Any]:
        authorize(request)
        # 1.1.77: only a model operation holds this up: each request to the model reads them as it starts.
        if models is not None and models.busy:
            raise i18n.error(StateError, "tray.model_busy", "A model operation is already in progress")
        data = sampling((await body(request)).get("settings"))
        with store.db() as db:
            db.execute(
                "INSERT OR REPLACE INTO shell_meta VALUES ('generation-settings',?)",
                (json.dumps(data),),
            )
        manager.model.generation_settings = data
        return {"saved": True, "generation_settings": data}

    # "Reload last used model" (pills.js, 2026-10-01): the last verified profile, loaded on the
    # person's click through the load sheet's own path (preflight, ownership, installed catalog,
    # the memory guardrail), whatever "Load my last model when Foldmate opens" says.
    @app.get("/api/model/last")
    async def last_model(request: Request) -> dict[str, Any]:
        authorize(request)
        if models is None:
            return {"available": False, "reason": "Model controls are off in this host."}
        try:
            _load, path = await asyncio.to_thread(autoload_request)
        except AutoloadUnavailable as exc:
            # needs_strata: the pill offers Set up Strata where Reload last used model was (pills.js).
            setup = {"code": exc.code} | i18n.keyed(exc) if exc.code == "needs_strata" else {}
            return {"available": False, "reason": str(exc)} | setup
        # Ollama's name for its blob may need its manifests read: in a worker thread (355b).
        return {"available": True, "name": await asyncio.to_thread(last_label, models, path)}

    # The phone's Load my last model: the load it started, kept so it isn't collected and so
    # model_summary can say why it failed; changes: models.changes when it failed (-1: never).
    phone_load: dict[str, Any] = {"task": None, "at": 0.0, "changes": -1}

    def phone_loading() -> bool:
        """The load the phone started hasn't ended: it reads the model folders (seconds) before ModelControls is busy."""
        task = phone_load["task"]
        return task is not None and not task.done()

    def coded(exc: StateError, code: str) -> StateError:
        exc.code = code  # type: ignore[attr-defined]
        return exc

    async def last_model_request() -> dict[str, Any]:
        """Reload last used model's own checks, shared by the PC's button and the phone's "Load my
        last model" (remote_web.py, 1.1.7) so they can never drift apart: only the last verified
        profile (autoload_request; never a download, never a model named by the caller), refused
        while a model loads or the PC is busy (require_idle), then the usage reset. Each refusal is
        keyed, with its code. Returns the load request for models.change."""
        if models is None:
            raise coded(
                i18n.error(StateError, "model.controls_off", "Model controls are off in this host."),
                "controls_off",
            )
        load, _path = await asyncio.to_thread(autoload_request)  # AutoloadUnavailable: keyed.
        if models.loading() or phone_loading():
            raise coded(
                i18n.error(
                    StateError, "model.already_loading", "A model is already loading on this computer."
                ),
                "model_loading",
            )
        try:
            require_idle(reviewing=True, model=True)
        except StateError:
            raise coded(
                i18n.error(
                    StateError,
                    "model.pc_busy",
                    "Foldmate is still working. Let that finish, then load or eject the model.",
                ),
                "pc_busy",
            ) from None
        manager.context_manager.invalidate_usage()
        phone_load["task"] = None  # A new load starts: an earlier phone failure is old news.
        return load

    @app.post("/api/model/reload-last")
    async def reload_last_model(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        if data.get("confirm") is not True:
            raise HTTPException(400, "Explicit model operation confirmation required")
        load = await last_model_request()
        if "without" in data:
            # The failure toast's one click (C3): this same load with one option off, for this load.
            if type(data["without"]) is not str or data["without"] not in RETRY_WITHOUT:
                raise HTTPException(400, "Invalid retry option")
            load = without_option(load, data["without"])
        return await models.change("load", load)  # The whole load: the PC's sheet waits for it.

    @app.post("/api/model/sight")
    async def model_sight(request: Request) -> dict[str, Any]:
        """GOODSTART (1.1.77, sight.py): what Vision is for the loaded model, asked when a picture is attached. "do": "on" loads
        the model again with Vision where that is all it takes; "get" (the button's click) fetches its Vision file first; "use"
        loads the model named as "other" instead. All go on by themselves: the answer is what is going on now."""
        authorize(request)
        doing = (await body(request)).get("do")
        if doing not in (None, "on", "get", "use"):
            raise HTTPException(400, "Invalid request")
        sight = manager.sight
        if sight is None:
            return {"state": "none"}
        if doing == "get":
            lockdown.refuse("downloads")
        found = await asyncio.to_thread(sight.look) if not (sight.coming() or models.busy) else {"state": "none"}
        if (doing == "on" and found["state"] == "can") or (doing == "get" and found["state"] in ("fetch", "can")) or (doing == "use" and found.get("other")):
            if doing == "use":  # The model it named, on the person's click: a load like any other.
                require_idle(reviewing=True, model=True)
            lifecycle.track(asyncio.ensure_future(sight.begin(doing, found)))
        return sight_module.view(sight, found)

    @app.post("/api/model/{action}")
    async def model_action(action: str, request: Request) -> dict[str, Any]:
        authorize(request)
        # "switch" stops only the verified app-owned model, then loads the new settings.
        if models is None or action not in {"load", "unload", "switch", "cancel"}:
            raise StateError("Model operation is unavailable")
        data = await body(request)
        if data.get("confirm") is not True:
            raise HTTPException(400, "Explicit model operation confirmation required")
        if action == "cancel":
            # Eject while a model loads: it only stops that load, so nothing needs to be idle.
            return await models.cancel_load()
        if action in {"unload", "switch"}:
            # 1.1.35 (the owner: "Eject doesnt work in companion mode"): a companion's own unprompted turn (a camera or
            # screen reaction, a quiet moment) never holds Eject or a switch; it is cancelled first. The person's
            # turns still do, as before.
            unprompted = [thread for thread, task in list(jobs.items()) if not task.done() and unprompted_turn(thread)]
            for thread in unprompted:
                jobs[thread].cancel()
            for _ in range(60):
                if all(jobs[thread].done() for thread in unprompted if thread in jobs):
                    break
                await asyncio.sleep(0.05)
        require_idle(reviewing=True, model=True)
        manager.context_manager.invalidate_usage()
        return await models.change(action, data)

    @app.post("/api/bots")
    async def new_bot(request: Request) -> dict[str, str]:
        authorize(request)
        data = await body(request)
        name, prompt = data.get("name"), data.get("prompt", "")
        if (
            not isinstance(name, str)
            or not isinstance(prompt, str)
            or type(data.get("web", True)) is not bool
        ):
            raise HTTPException(400, "Invalid bot settings")
        tools = (
            {t.name for t in router.tools.values() if t.family == "browser"}
            if data.get("web", True)
            else set()
        )
        tools |= {t.name for t in router.tools.values() if t.family == "history"}
        # NATIVEDEFAULT (1.1.73; the owner, 2026-12-05: "default new Code projects to this computer"): the Code tab's Add
        # project folder says native: a new Code project runs OpenCode on this computer, as the person (the make tools, the
        # preview and web search reach it only there); the container stays the project's own choice in its settings.
        if type(data.get("native", False)) is not bool:
            raise HTTPException(400, "Invalid native setting")
        folder = None
        if type(data.get("coding", False)) is not bool:
            raise HTTPException(400, "Invalid coding setting")
        if data.get("coding", False):
            if coding is None:
                raise StateError("Coding is not enabled in this host")
            folder = recovery_access.project_folder(
                store,
                data.get("folder"),
                private_home=recovery.profiles.home if recovery else store.path.parent,
            )
            tools |= CODER_NAMES
        if type(data.get("desktop", False)) is not bool:
            raise HTTPException(400, "Invalid desktop setting")
        if data.get("desktop", False):
            if desktop is None:
                raise StateError("Desktop control is not enabled in this host")
            # The person's choice in the create dialog; every action still asks by mode.
            tools |= {t.name for t in router.tools.values() if t.family == "desktop"}
        look = bot_looks.clean(data["look"]) if data.get("look") is not None else None
        if type(data.get("project", False)) is not bool or (data.get("project") and not folder):
            raise StateError("A Code project needs a project folder")
        # A work folder (batch 359) is a Code project for Word, PowerPoint and Excel files.
        if type(data.get("work", False)) is not bool or (
            data.get("work") and not data.get("project")
        ):
            raise StateError("A work folder is a Code project")
        if data.get("work") and not prompt.strip():
            prompt = workspaces.WORK_GUIDANCE
        bot = store.create_bot(name, prompt, folder, tools)
        project = store.create_project(bot, folder) if folder else None
        if look:
            bot_looks.save(store, bot, look)
        if data.get("project"):
            workspaces.mark_project_bot(store, bot)  # Lives in Code, not among Chat's bots.
        if data.get("work"):
            workspaces.mark_work_bot(store, bot)
        elif data.get("native") and data.get("project") and project is not None:
            from bot_shell import native_coder  # noqa: PLC0415 -- as native_bots above

            native_coder.set_enabled(store, project, True)
        return {"id": bot}

    @app.post("/api/bots/{bot}/look")
    async def bot_look(bot: str, request: Request) -> dict[str, Any]:
        authorize(request)
        if bot in deleting_bots:
            raise refusals.Refused(
                409,
                i18n.text("error.bot_going", "This bot is being deleted, so it can't be used any more."),
            )
        return {"look": bot_looks.save(store, bot, await body(request))}

    @app.post("/api/bots/{bot}/rename")
    async def bot_rename(bot: str, request: Request) -> dict[str, Any]:
        """A bot's new name: {name}. A companion's name is its card's (characters.set_card)."""
        authorize(request)
        if bot in deleting_bots:
            raise refusals.Refused(
                409,
                i18n.text("error.bot_going", "This bot is being deleted, so it can't be used any more."),
            )
        if characters.voice_of(store, bot) is not None:
            raise HTTPException(400, "Rename a companion in its card")
        return {"name": store.rename_bot(bot, (await body(request)).get("name"))}

    @app.post("/api/selection")
    async def selection(request: Request) -> dict[str, bool]:
        authorize(request)
        data = await body(request)
        bot = data.get("bot_id")
        thread = data.get("thread_id")
        if not isinstance(bot, str) or (thread is not None and not isinstance(thread, str)):
            raise HTTPException(400, "Invalid selection")
        # Split view's second pane (Codex 022): the chat it shows, kept from automatic deletion
        # like the main selection; the main window's choice and temporary chats stay as they are.
        pane = data.get("pane") is True
        if pane and thread is None:
            # 1.1.63 (B1162-271): a pane that shows no chat (closed, or its window reloaded) keeps none: its row
            # goes, so the chat it showed expires as it would without split view.
            with store.lazy(), store.db() as db:
                db.execute("DELETE FROM shell_meta WHERE key='pane-selection'")
            return {"saved": True, "dropped": False}
        store.bot(bot)
        locks.refuse_closed_companion(store, bot)  # C3: never selected while closed (the bar reads this).
        if thread is not None and store.thread(thread)["bot_id"] != bot:
            raise HTTPException(403, "Thread belongs to another bot")
        # Every chat switch: in the profile at once, on disk a moment later (W659b, store.lazy).
        with store.lazy(), store.db() as db:
            db.execute(
                "INSERT OR REPLACE INTO shell_meta VALUES (?,?)",
                (
                    "pane-selection" if pane else "selection",
                    json.dumps({"bot_id": bot, "thread_id": thread}),
                ),
            )
        if pane:
            return {"saved": True, "dropped": False}
        # The person left any temporary chat but this one; the page reads its state again.
        return {"saved": True, "dropped": await drop_temporary(thread)}

    def thread_busy(thread: str) -> bool:
        return (
            thread in deciding
            or (thread in jobs and not jobs[thread].done())
            or (desktop is not None and desktop.command_jobs.active(thread=thread))
        )

    async def drop_temporary(keep: str | None, retry: bool = True) -> bool:
        """Delete for good every temporary chat but ``keep`` (TEMPCHAT). One still working
        goes when its turn ends, unless it's selected again by then; Lock, Quit and the next
        start delete any left."""
        with store.db() as db:
            # Fusion 2: a worker's conversation is never selected, so leaving a chat never ends it; it goes
            # when its task ends (fusion.py), or at Lock, Quit and the next start.
            left = sorted(temporary_chats.ids(db) - {keep} - temporary_chats.worker_ids(db))
        gone = False
        for thread in left:
            if thread_busy(thread):
                if retry and thread not in dropping_later:
                    dropping_later.add(thread)
                    lifecycle.track(asyncio.create_task(drop_when_done(thread)))
                continue
            deciding.add(thread)
            try:
                with contextlib.suppress(Exception):  # Its browser's close never keeps it.
                    await close_thread_browser(thread)
                with store.db() as db:
                    temporary_chats.drop(db, thread)
                runtime_notices.pop(thread, None)
                gone = True
            finally:
                deciding.discard(thread)
            await tidy_toasts("remove", thread)
        if gone:
            retention.cleanup()
        return gone

    dropping_later: set[str] = set()

    async def expire_chats() -> None:
        """Chats deleted automatically (chat_expiry.py): a minute after the start, then every
        hour. A failed check waits for the next one; nothing it does is urgent."""
        # 1.1.63 (B1162-271): a pane open at a quit left its chat kept from deletion; no pane is open at a start.
        with contextlib.suppress(Exception):
            chat_expiry.forget_pane(store)
        await asyncio.sleep(chat_expiry.FIRST)
        while True:
            if not lifecycle.closing:
                try:
                    moved = chat_expiry.sweep(store, busy=thread_busy)
                except (StateError, OSError):
                    moved = []
                for thread in moved:
                    runtime_notices.pop(thread, None)
                    with contextlib.suppress(Exception):
                        await close_thread_browser(thread)
                    await tidy_toasts("remove", thread)
            await asyncio.sleep(chat_expiry.EVERY)

    async def hand_over_timeouts() -> None:
        """W609 (the lead, 2026-11-02: never silently): a hand-over card nobody answered before it
        closed (desktop_service.HAND_OVER_SECONDS) gets its step's record, saying so, and its
        conversation's turn goes on from it, as after Done, to tell the person where the task
        stopped. Looked for every HAND_OVER_SWEEP seconds.
        1.1.77: a turn that can't start yet (four conversations working, a model loading) is asked for again at
        each look, until the conversation goes on by itself or is gone. It ended this watch for good before."""
        assert desktop is not None
        owed: dict[str, int] = {}  # Conversation: the record its turn goes on from.
        while True:
            await asyncio.sleep(HAND_OVER_SWEEP)
            if lifecycle.closing:
                continue
            try:
                timed_out = desktop.hand_overs_timed_out()
            except Exception:  # Whatever went wrong, the next look comes.
                timed_out = []
            for thread, _call, record in timed_out:
                try:
                    owed[thread] = store.append(thread, "specialist", record)
                except Exception:
                    continue
            for thread, told in list(owed.items()):
                try:
                    if hand_over_waits(thread, told):
                        start(thread)
                    del owed[thread]
                except Exception:
                    continue  # Refused for now, or storage is busy: the next look tries again.

    def hand_over_waits(thread: str, told: int) -> bool:
        """Whether a timed-out hand-over's conversation still needs its turn started: not one that works, was
        answered or written in since its record, is locked or is gone."""
        with store.db() as db:
            here = db.execute("SELECT 1 FROM threads WHERE id=?", (thread,)).fetchone()
            newer = db.execute(
                "SELECT 1 FROM events WHERE thread_id=? AND id>? AND kind IN ('user','assistant') LIMIT 1",
                (thread, told),
            ).fetchone()
        return bool(here and not newer and not thread_busy(thread) and not locks.closed(store, thread))

    async def drop_when_done(thread: str) -> None:
        """A temporary chat left while it works goes once its turn and PC commands end (checked
        every 2 s for up to an hour); Lock, Quit and the next start take any left after that."""
        try:
            for _ in range(1800):
                if not thread_busy(thread) or lifecycle.closing:
                    break
                job = jobs.get(thread)
                if job is not None and not job.done():
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(asyncio.shield(job), 2)
                else:
                    await asyncio.sleep(2)
        finally:
            dropping_later.discard(thread)
        with store.db() as db:
            row = db.execute("SELECT value FROM shell_meta WHERE key='selection'").fetchone()
        selected = json.loads(row[0]).get("thread_id") if row else None
        if selected != thread and not lifecycle.closing:
            await drop_temporary(selected, retry=False)

    def create_thread(bot_id: Any, goal: Any, workspace: Any = "chat") -> str:
        if not isinstance(bot_id, str) or not isinstance(goal, str):
            raise HTTPException(400, "Choose a bot and enter a goal")
        if bot_id in deleting_bots:
            raise refusals.Refused(
                409,
                i18n.text("error.bot_going", "This bot is being deleted, so it can't be used any more."),
            )
        if workspace not in workspaces.WORKSPACES:
            raise StateError("Choose Chat or Code")
        if workspace == "code" and not workspaces.coding_ready(store, bot_id):
            raise StateError("Code sessions need a project: add a project folder first")
        with store.db() as db:
            project = db.execute("SELECT id FROM projects WHERE bot_id=?", (bot_id,)).fetchone()
        with store.batch():  # The conversation and its workspace: one encrypted write.
            thread = store.create_thread(
                bot_id, goal[:100] or "New chat", goal, project[0] if project else None
            )
            workspaces.mark_thread(store, thread, workspace)
        return thread

    def check_pick(bot_id: Any, pick: dict[str, str] | None, workspace: Any = "chat") -> None:
        """A new chat's cloud pick (batch 153): what would refuse it, checked before the chat
        exists, so a refusal leaves no empty chat behind."""
        if pick is None:
            return
        if cloud is None:
            raise StateError("Cloud models are not available on this computer")
        cloud.check_new(bot_id, pick["provider"], pick["model"], workspace)

    def apply_pick(thread: str, pick: dict[str, str] | None) -> None:
        """Before its first message: nothing sent yet, so nothing to confirm. Through choose(),
        the one way a conversation switches."""
        if pick is not None and cloud is not None:
            from bot_shell import cloud_web as chosen

            chosen.choose(cloud, thread, {"cloud": pick})

    def phone_thread(bot_id: Any, goal: Any, pick: dict[str, str] | None = None) -> str:
        """A chat started from the phone: a linked bot's uses its cloud link, as on the PC, and
        a cloud model picked for it there applies before its first message."""
        check_pick(bot_id, pick)
        thread = create_thread(bot_id, goal)
        if cloud is not None:
            cloud.mark_new_thread(thread)
        apply_pick(thread, pick)
        return thread

    @app.post("/api/threads")
    async def new_thread(request: Request) -> dict[str, str]:
        authorize(request)
        data = await body(request)
        from bot_shell import cloud_web as picks

        # A cloud model picked in the picker before the chat existed (batch 153).
        pick = picks.new_chat_pick(data.get("cloud"))
        temporary = data.get("temporary") is True
        if temporary and (pick is not None or data.get("workspace", "chat") != "chat"):
            raise StateError("A temporary chat is a Chat on this computer's model only")
        check_pick(data.get("bot_id"), pick, data.get("workspace", "chat"))
        # A chat the person starts here begins in its bot's approval mode (never one from
        # the phone, a program or an automation: they use create_thread directly; a branch
        # keeps its source's mode, approval_modes.branched). The chat and its mode: one
        # encrypted write.
        # C3: the chat selected here until now is the one left when this one starts (the on-switch rule).
        with store.db() as db:
            saved_selection = db.execute("SELECT value FROM shell_meta WHERE key='selection'").fetchone()
        left_thread = json.loads(saved_selection[0]).get("thread_id") if saved_selection else None
        with store.batch():
            thread = create_thread(
                data.get("bot_id"), data.get("goal"), data.get("workspace", "chat")
            )
            approval_modes.inherit(store, thread)
            if temporary:  # Never kept, and on this PC's model only (TEMPCHAT).
                with store.db() as db:
                    temporary_chats.mark(db, thread)
            elif cloud is not None:  # A linked bot's new chat uses its cloud link.
                cloud.mark_new_thread(thread)
            if not temporary:
                apply_pick(thread, pick)
            from bot_shell import companion_cards  # C3: a companion's chat starts with its greeting.

            companion_cards.greet(store, thread)
        if isinstance(left_thread, str) and locks.VIEWS.get(store) is not None:
            await asyncio.to_thread(locks.VIEWS[store].left, left_thread, thread)  # C3, see above.
        return {"id": thread}

    @app.get("/api/threads/{thread}")
    async def thread_view(
        thread: str, request: Request, after: int = 0, page: int = 0, status: str | None = None, row: int = 0
    ) -> dict[str, Any]:
        authorize(request)
        cameras = getattr(app.state, "live_camera", None)
        if cameras is not None:
            cameras.opened(thread)  # This window has the chat open: a watch there is seen (watch_together.py).
        if page:  # Opened, not looked at again: the chats that wait for their name were left (late_titles.py).
            later.opened(thread)
        listed = {"row": thread_row(thread)} if row else {}  # The open chat isn't in the page's list (app.js chatRow).
        if not page:
            data = thread_data(thread, after) | listed
            # The sidebar's working and unread dots ride on the poll (layout.js applyThreadStatus).
            return data if status is None else data | {"thread_status": thread_status_since(status)}
        # Opening a chat (app.js pollAll) reads it whole: up to OPEN_PAGE events a request, with
        # "more" saying whether any are left. A 2,000-message chat took 20 requests, each paying
        # for the rest of this view again (W659: 217 of the 296 ms of its opening).
        return thread_data(thread, after, max(100, min(page, OPEN_PAGE))) | listed

    @app.get("/api/threads/{thread}/reference")
    async def chat_reference_route(thread: str, request: Request) -> dict[str, str]:
        """Another chat's recent messages, to attach to this chat's next message
        (chat_reference.py). Read only. Desktop session only: the phone app has no route to it.
        On a Code chat that runs on OpenCode Zen, the text is refused (409 "zen_confirm" with the
        model) until the request says zen_ok=1, after the person confirmed it on this PC."""
        authorize(request)
        other = request.query_params.get("from", "")
        if not 1 <= len(other) <= 128:
            raise HTTPException(400, "Choose a chat to reference")
        zen_ok = request.query_params.get("zen_ok") == "1"
        try:
            return chat_reference.reference_for(store, thread, other, cloud=cloud, zen_ok=zen_ok)
        except chat_reference.ZenConfirm as needed:
            raise HTTPException(409, {"code": "zen_confirm", "model": needed.model}) from None

    live_streams: dict[str, int] = {}

    @app.get("/api/threads/{thread}/live")
    async def live_stream(thread: str, request: Request) -> StreamingResponse:
        """The reply and thinking as they are written, token by token, like LM Studio.

        The same live data the poll returns, sent as small deltas the moment each token, thought
        or prompt-progress update arrives. Nothing here is logged or stored.
        """
        authorize(request)
        store.thread(thread)
        if live_streams.get(thread, 0) >= LIVE_STREAMS:
            raise HTTPException(429, "Too many live views of this conversation are open")
        # The place is taken now, not when streaming starts, so a burst of opens can't pass the
        # limit together; it's freed once, by the stream's end or (never started) its finalizer.
        live_streams[thread] = live_streams.get(thread, 0) + 1
        freed: list[bool] = []

        def free() -> None:
            if freed:
                return
            freed.append(True)
            live_streams[thread] -= 1
            if not live_streams[thread]:
                del live_streams[thread]

        def working() -> bool:
            return thread in deciding or (thread in jobs and not jobs[thread].done())

        def chat_shut() -> bool:
            # C3: a chat that locks (by its own lock, a folder, a companion or the idle rule) ends its live view.
            view = locks.VIEWS.get(store)
            return view is not None and view.chat_closed(thread)

        def speaker_shut() -> bool:
            # Review 4 (steps): a companion closed during its own room turn: its live words end here too.
            speaking = manager.live_speaker.get(thread)
            return isinstance(speaking, dict) and locks.companion_closed(store, speaking.get("id"))

        async def events() -> AsyncIterator[str]:
            sent: dict[str, str | None] = {"text": "", "thinking": "", "terminal": ""}
            text_actor: tuple[Any, Any] | None = None
            # "stored" starts at what's there: only a row stored from now on wakes the page (276).
            shown: dict[str, Any] = {"stored": manager.live_stored.get(thread)}
            seen, started = -1, time.monotonic()
            spoke = idle = started
            wrote, held = 0.0, False  # The terminal's last update; one waiting for its turn.
            try:
                yield "retry: 2000\n\n"
                while (
                    not lifecycle.closing
                    and not chat_shut()
                    and not speaker_shut()
                    and time.monotonic() - started < LIVE_SECONDS
                ):
                    if held:
                        await asyncio.sleep(max(0.0, TERMINAL_EVERY - (time.monotonic() - wrote)))
                        seen = manager.live_signal.version
                    else:
                        seen = await manager.live_signal.wait(seen, 5)
                    update: dict[str, Any] = {}
                    speaker = manager.live_speaker.get(thread)
                    actor = (
                        manager.live_author.get(thread),
                        speaker.get("id") if isinstance(speaker, dict) else None,
                    )
                    if actor != text_actor:
                        # A delta from the previous speaker is not a base for this one's text,
                        # and its finished text is cleared even when the next one has none
                        # yet: None, not "", so an empty text is still sent (Inspector, #9).
                        if text_actor is not None:
                            sent["text"] = sent["thinking"] = None
                        text_actor = actor
                    for key, value in (
                        ("text", manager.live_text(thread)),
                        ("thinking", manager.live_thinking(thread)),
                    ):
                        before = sent[key]
                        if value == before:
                            continue
                        if before and value.startswith(before):
                            update[key + "_append"] = value[len(before) :]
                        else:  # A new step, the answer replacing the thinking, or a trimmed tail.
                            update[key] = value
                        sent[key] = value
                    shell, output = manager.live_shell(thread), manager.live_output(thread)
                    held = False
                    if output != sent["terminal"]:
                        if (
                            shell == shown.get("shell")
                            and time.monotonic() - wrote < TERMINAL_EVERY
                        ):
                            held = True  # Sent once its turn comes; a new command goes at once.
                        else:
                            update |= terminal_delta(sent["terminal"] or "", output)
                            sent["terminal"], wrote = output, time.monotonic()
                    for key, current in (
                        ("stats", manager.live_counter(thread)),
                        ("progress", manager.live_reading(thread)),
                        # A tool call as the model writes it (batch 291): {"calls": [...]}.
                        ("tool", companion_ledger.hide_live(store, thread, manager.live_tool(thread))),  # 1.1.39: locks.
                        ("author", manager.live_author.get(thread)),
                        ("shell", shell),
                        ("busy", working()),
                        ("stored", manager.live_stored.get(thread)),
                        # Fusion's rows under the running reply: workers and cloud questions.
                        (
                            "fusion",
                            manager.fusion.live_view(thread) if manager.fusion is not None else None,
                        ),
                    ):
                        if key not in shown or shown[key] != current:
                            update[key] = shown[key] = current
                    # In a room, the bot answering now labels the live text (Rooms).
                    speaking = manager.live_speaker.get(thread)
                    if shown.get("speaker", None) != speaking:
                        update["speaker"] = shown["speaker"] = speaking
                    if speaker_shut():
                        break  # Closed while this update was gathered: nothing of it is sent.
                    now = time.monotonic()
                    if update:
                        spoke = now
                        yield "data: " + json.dumps(update, separators=(",", ":")) + "\n\n"
                    elif now - spoke > 15:
                        spoke = now
                        yield ": keepalive\n\n"
                    if shown["busy"]:
                        idle = now
                    elif now - idle > 20:
                        break  # Idle: the page opens a new stream when the next turn starts.
            finally:
                free()

        stream = events()
        weakref.finalize(stream, free)
        return StreamingResponse(
            stream,
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    context_seeded: set[str] = set()

    SESSION_STARTED_KEYS = {"notice.opencode_new_session", "notice.opencode_session_recovered"}

    def seeded_context(thread: str) -> dict[str, Any] | None:
        """OpenCode's session size from the conversation's newest OpenCode reply that recorded one, or None."""
        try:
            with store.db() as db:
                # B1154-12 (the review of 1.1.54's stage): the newest reply that recorded OpenCode's context, not the newest
                # reply of any kind: an ordinary Ask-the-bot reply has none, and it hid the saved size after a restart.
                row = db.execute(
                    "SELECT body, id FROM events WHERE thread_id=? AND kind='assistant' "
                    "AND json_extract(body,'$.code_stats.context') IS NOT NULL ORDER BY id DESC LIMIT 1",
                    (thread,),
                ).fetchone()
                if row is None:
                    return None
                # RINGCLEARED (the review of 1.1.54's stage): a session started after that reply (/clear, or a stuck one
                # replaced) is empty: its notice is in the conversation, and the old session's size is not shown. B1154-13:
                # however many notices came after it (only the newest 40 were read before).
                cleared = db.execute(
                    "SELECT 1 FROM events WHERE thread_id=? AND kind='notice' AND id>? "
                    "AND json_extract(body,'$.key') IN (?,?) LIMIT 1",
                    (thread, row[1], *sorted(SESSION_STARTED_KEYS)),
                ).fetchone()
            if cleared is not None:
                return None
            body = json.loads(row[0])
            found = body.get("code_stats", {}).get("context") if isinstance(body, dict) else None
            used, size = (found.get("used"), found.get("size")) if isinstance(found, dict) else (None, None)
            if type(used) is not int or type(size) is not int or not 0 < used <= size <= 16_777_216:
                return None
        except (StateError, OSError, ValueError, AttributeError, TypeError):
            return None
        return opencode_host.session_usage(used, size) | {"measured_at": 0.0, "scope": "opencode_session"}

    def shown_context(thread: str) -> dict[str, Any] | None:
        """The context ring: the newer of the manager's measurement and OpenCode's report."""
        own = manager.context_manager.usage.get(thread)
        code = opencode_contexts.get(thread)
        if code is None and coding is not None and thread not in context_seeded:
            # CODEMETER: after a restart OpenCode has reported nothing yet: the ring shows the session's size as its
            # newest reply recorded it (its stats' "context"), read once a conversation.
            context_seeded.add(thread)
            if len(context_seeded) > 4096:
                context_seeded.clear()
            code = seeded_context(thread)
            if code is not None:
                opencode_contexts[thread] = code
        if code is None or (own is not None and own["measured_at"] >= code["measured_at"]):
            return own
        return code

    def approval_ids(thread: str) -> dict[str, list[str]]:
        """The cards waiting in one conversation, by kind, as thread_data lists them. The phone's
        card list and its counts (remote_web.py) read this same source."""
        return {
            "coding_approvals": coding.pending_for(thread) if coding else [],
            "domain_approvals": domains.pending(thread) if domains else [],
            "desktop_approvals": desktop.pending(thread) if desktop else [],
            # The Wallet's cards among them: the PC lists them, the phone never does (round 06, W4).
            "wallet_approvals": desktop.wallet_pending(thread) if desktop else [],
            # Fusion's ask_cloud cards (fusion_web.py): the PC's only.
            "fusion_approvals": fusion_pending(thread),
            # Fusion 2's fan-out cards waiting for Run (the page draws them from the live rows): the paired
            # phone lists and decides them too (PHONEFUSION).
            "fusion_plans": fusion_plans(thread),
        }

    def fusion_pending(thread: str) -> list[str]:
        if manager.fusion is None:
            return []
        from bot_shell import fusion_web

        return fusion_web.pending(store, thread)

    def fusion_plans(thread: str) -> list[str]:
        if manager.fusion is None:
            return []
        from bot_shell import fusion_web

        return [str(row["id"]) for row in fusion_web.waiting_plans(manager.fusion, thread)]

    # 1.1.65 (GONEHERE): how many deletes each chat has had since the host started (delete_messages). The chat's poll
    # brings it: a page that sees it change without a delete of its own draws the chat again from its history, since
    # messages deleted in another view (a second window, the phone) stayed on it, with their files, until reopened.
    removals: dict[str, int] = {}

    def rewrote(thread: str) -> int:
        """GONEHERE's count, one more: saved messages were removed or rewritten (Delete and Clear, and since 1.1.65's
        follow-up Regenerate, Edit and resend, Edit reply, Insert and Change role, from the PC or the phone). Each
        left other views drawing what is no longer saved. The changing page keeps the count it is answered with."""
        removals[thread] = removals.get(thread, 0) + 1
        return removals[thread]

    def open_page(thread: str, after: int, limit: int) -> tuple[list[dict[str, Any]], bool]:
        """Events after ``after``, store pages of 100 until ``limit`` or OPEN_PAGE_BYTES of
        bodies; and whether more are left."""
        events: list[dict[str, Any]] = []
        size = 0
        while len(events) < limit:
            batch = store.events(thread, after=after, limit=100)
            events += batch
            if len(batch) < 100:
                return events, False
            after = batch[-1]["id"]
            size += sum(len(json.dumps(event["body"])) for event in batch)
            if size >= OPEN_PAGE_BYTES:
                break
        return events, True

    def thread_data(thread: str, after: int, page: int = 0) -> dict[str, Any]:
        t = store.thread(thread)
        if page:
            events, more = open_page(thread, after, page)
        else:
            events, more = store.events(thread, after=after, limit=100), None
        with store.db() as db:
            saved_images = db.execute(
                "SELECT a.id, COALESCE(c.tool,''), a.title FROM artifacts a LEFT JOIN calls c ON c.id=a.call_id WHERE a.thread_id=? AND a.kind='screenshot' AND a.pointer='local-image:' || a.id AND COALESCE(c.tool,'')<>'user_image' LIMIT 128",
                (thread,),
            ).fetchall()
            put_away = chat_archive.archived(db, thread)  # The open chat's note (ARCHIVE).
            saved_ids = sorted(saved_messages.is_saved(db, thread))  # Its saved messages (SAVED).
        # In the chat (the PC's and the phone's): browser captures the person asked for, and desktop
        # screenshots the model showed or the person kept (batch 312). Every saved one: Activity.
        image_ids = [
            r[0]
            for r in saved_images
            if not r[1].startswith("desktop_") or r[2] in (SHOWN_TITLE, PICTURE_TITLE)
        ]
        saved_image_ids = [r[0] for r in saved_images]
        # Its source, for the card's wording: a desktop screenshot may have been seen by a vision
        # model; a browser capture never is (Inspector's computer-use audit, B4).
        image_sources = {
            # SHOWPIC (1.1.44): a picture file the model put in the chat (desktop_show_image) is not the screen.
            r[0]: "picture"
            if r[2] == PICTURE_TITLE
            # RUNCODE (1.1.59): a picture a sandboxed Python run made (code_run.py), under its run_python call.
            else "made"
            if r[2] == MADE_TITLE and r[1] == code_run.TOOL
            else "desktop"
            if r[1].startswith("desktop_")
            else "camera"
            if r[1] == "camera_look"
            else "browser"
            for r in saved_images
        }
        # Review 4 (R4-1, R4-2): a closed companion's room replies, and the saved index's quotes of them, are
        # withheld here as well as by the apps' scrubber (companion_guard).
        shut = locks.closed_companions(store)
        if shut:  # Its steps, cards' records and notes in the room too (locks.withheld_event).
            events = [event | {"body": locks.withheld_event(event["kind"], event["body"], shut)} for event in events]
        # 1.1.39: a companion's locked ledger or memory: the steps that would show their words keep only their name.
        events = companion_ledger.hide_steps(store, thread, events)
        events = reply_shape.shown(store, thread, events)  # 835: a structured reply must match its schema to show as one; 833: no Continue while one is on.
        t = t | {"summary": context_index.shown_summary(store, thread, t["summary"])}
        handoff = store.handoff(thread)
        handoff["summary"] = context_index.shown_summary(store, thread, handoff["summary"])
        data = {
            "thread": t,
            "archived": put_away,
            "saved": saved_ids,
            "goal":((state := store.goal_state(thread)) and {"text": t["goal"]} | state) or None,
            # A document's word and sheet or slide counts, for the page only (documents.with_counts).
            "events": with_document_counts(store, events),
            **({} if more is None else {"more": more}),
            "handoff": handoff,
            "busy": thread in deciding or (thread in jobs and not jobs[thread].done()),
            **approval_ids(thread),
            "approval_mode": approval_modes.mode(store, thread),
            "program_conversation": approval_modes.program_conversation(store, thread),
            "desktop_session_seconds": desktop.session_left(thread) if desktop else 0,
            # The "using this PC" bar with Take over (desktop.js) while the turn acts on the PC.
            "desktop_acting": bool(desktop and thread in desktop.acting()),
            # The bar shows only while the turn drives the mouse or keyboard (Desktop.inputting; the owner,
            # 2026-11-15): not for PC commands, opened files or looks.
            "desktop_input": bool(desktop and desktop.inputting(thread)),
            # Managed PC command jobs still running here, after the turn too: the bar's Stop.
            "desktop_commands_active": desktop.command_jobs.active_count(thread) if desktop else 0,
            # Work in the background: the window the live view shows (desktop.js), while acting.
            "desktop_live": desktop.live_info(thread) if desktop else None,
            # Its desktop step waits while a paired phone holds control (screen_share.py, W542).
            "desktop_phone_wait": bool(desktop and desktop.phone_waiting(thread)),
            # 1.1.77: the person took over here; the task waits for Hand back, a message or Stop.
            "desktop_person_hold": bool(desktop and desktop.person_holds(thread)),
            # Windows is asking the person for administrator permission for its command (command_admin.py).
            "desktop_admin_ask": bool(desktop and desktop.admin.asking == thread),
            # The apps it may act in without a first card: the banner's "Can act in".
            "desktop_scope": desktop.scope_names(thread) if desktop else [],
            "runtime_notice": runtime_notices.get(thread),
            "activity": activity.view(thread),
            # The pane's Pause and step line for the bot's browser steps here (browser_pause.py).
            "browser_pane": browser_pause.view(thread),
            "live_text": manager.live_text(thread),
            "live_reasoning": manager.live_thinking(thread),
            # PHONETHINK (1.1.70): live_text is the thinking's mirror (no answer text yet); the phone shows thinking.
            "live_mirror": thread in manager.live_mirror,
            # Its own thinking level, set from the paired phone (chat_thinking.py, 1.1.8).
            "chat_thinking": chat_thinking.get(store, thread),
            "live_stats": manager.live_counter(thread),
            "live_progress": manager.live_reading(thread),
            "live_tool": companion_ledger.hide_live(store, thread, manager.live_tool(thread)),  # Being written (291; 1.1.39 locks).
            "live_author": manager.live_author.get(thread),
            # In a room, the bot answering now ({"id", "name"}); None otherwise (Rooms).
            "live_speaker": manager.live_speaker.get(thread),
            # A round in progress ("2 of 3"): who answers, in order, and whose turn it is.
            "room_round": round_view(thread),
            "live_terminal": manager.live_terminal.get(thread),
            "live_plan": manager.live_plan.get(thread),  # OpenCode's to-do list (the Code tab's Steps); memory only.
            "live_plan_total": manager.live_plan_total.get(thread),  # PLANWINDOW (1.1.72): a long plan's real totals.
            "memory_suggestions": history.shown_suggestions(store, thread),  # R4-4: none by a closed companion.
            "memory_suggestion_bots": history.suggestion_targets(store, thread),  # B1162-240: the bot each one saves to.
            "message_queue": queue_view(thread),
            "removed": removals.get(thread, 0),  # 1.1.65 (GONEHERE).
            "context_out": context_trim.view(store, thread),  # 1.1.39: what the person left out of context.
            "context_usage": shown_context(thread),
            # The ring's quiet progress while the older context is being indexed (2026-10-22).
            "context_indexing": thread in manager.context_manager.indexing,
            "image_ids": image_ids,
            "saved_image_ids": saved_image_ids,
            "image_sources": image_sources,
            # Computer-control screenshots held in memory only (batch 239), oldest first: the live
            # screen and its Keep button. Gone once replaced or expired, unless kept.
            "held_image_ids": images.held_ids(thread) if images is not None else [],
            "storage_usage": store.storage_status() if isinstance(store, EncryptedStore) else None,
            # OpenCode turns with saved changes, for their reply's "Undo changes" (code_undo.py).
            "code_undo": coding.undo.summary(thread) if coding else [],
            # PC commands' file changes, for their reply's "Undo PC changes" (pc_undo.py).
            "pc_undo": desktop.pc_undo.summary(thread) if desktop is not None else [],
            # 1.2: a paired phone's live camera in this chat ({session, phone}), for the PC's indicator and its Stop
            # (phone_live_camera.py); None while none is on.
            "live_camera": live_camera_view(thread),
            # A camera reaction's turn is the one running (camera_reactions.py): a voice call goes on through it.
            "camera_reaction": bool(
                (thread in deciding or (thread in jobs and not jobs[thread].done())) and camera_reacting(thread)
            ),
        }
        data = steps_withheld(thread, data, shut)
        # 1.1.67 (WEBSTEPS): from the handoff as shown, so a closed companion's calls stay out here too.
        data["running_web"] = running_web(thread, data["handoff"], data["busy"])
        # PSVIEW (1.1.77): the PC commands running now, the background ones after the turn too (command_view.py).
        data["pc_running"] = desktop.command_views.rows(thread, shut) if desktop is not None else []
        return data

    def running_web(thread: str, handoff: dict[str, Any], busy: bool) -> list[dict[str, Any]]:
        """1.1.67 (WEBSTEPS; the owner: "I thought a bot failed to respond but it was searching web"): a web call's step is
        saved when it ends, so while it ran the chat showed nothing. The web calls running now in this chat, oldest first,
        with only the argument their row shows (steps.js runningWebRows), read from each call's own record: for this
        loopback page only (the phone's view picks its own fields), and never logged."""
        if not busy:
            return []
        rows: list[dict[str, Any]] = []
        waits: dict[str, Any] | None = None  # 1.1.77: how far Tor is, asked once and only for a call that goes over it.
        for item in reversed(handoff.get("unresolved_calls") or []):  # Newest first there.
            tool = item.get("tool")
            if item.get("state") != "running" or tool not in RUNNING_WEB:
                continue
            try:
                call = store.call(thread, str(item["id"]))
            except StateError:
                continue
            args = call.get("args") if isinstance(call.get("args"), dict) else {}
            shown: dict[str, Any] = {}
            for field in RUNNING_WEB[tool]:
                value = args.get(field)
                if isinstance(value, str):
                    shown[field] = value[:500]
                elif isinstance(value, list):
                    shown[field] = [url[:500] for url in value[:8] if isinstance(url, str)]
            created = call.get("created")
            if waits is None and startup is not None and research_route.route_for(store, str(tool)) == "tor":
                waits = startup.tor_waiting() or {}
            rows.append({"call": str(item["id"]), "tool": tool, "created": created if isinstance(created, float) else None,
                         "arguments": shown} | ({"tor": waits} if waits else {}))
        return rows[-8:]

    def handoff_withheld(
        thread: str, handoff: dict[str, Any], shut: set[str], calls: set[str] | None = None
    ) -> dict[str, Any]:
        """Review 4 (steps): the handoff without a closed companion's room artifacts (their titles) and calls."""
        if not shut:
            return handoff
        calls = locks.shut_calls(store, thread, shut) if calls is None else calls
        made = locks.shut_artifacts(store, thread, shut)
        return handoff | {
            "artifacts": [item for item in handoff.get("artifacts") or [] if str(item.get("id")) not in made],
            "unresolved_calls": [
                item for item in handoff.get("unresolved_calls") or [] if str(item.get("id")) not in calls
            ],
        }

    def steps_withheld(thread: str, data: dict[str, Any], shut: set[str]) -> dict[str, Any]:
        """Review 4 (steps): the view without a closed companion's room cards and pictures, and, while it is the
        bot answering now (closed during its own turn), with nothing of its live text, thinking, tool call or
        command. Its pending calls stay pending (step_refusal refuses their cards) until they expire or it opens."""
        if not shut:
            return data
        calls = locks.shut_calls(store, thread, shut)
        data["handoff"] = handoff_withheld(thread, data["handoff"], shut, calls)
        if calls:
            for key in ("coding_approvals", "domain_approvals", "desktop_approvals", "wallet_approvals", "fusion_approvals"):
                data[key] = [item for item in data.get(key) or [] if str(item) not in calls]
        pictures = locks.shut_artifacts(store, thread, shut)
        if pictures:
            for key in ("image_ids", "saved_image_ids"):
                data[key] = [item for item in data[key] if str(item) not in pictures]
            data["image_sources"] = {k: v for k, v in data["image_sources"].items() if str(k) not in pictures}
        speaking = data.get("live_speaker")
        if isinstance(speaking, dict) and speaking.get("id") in shut:
            data |= {
                "live_text": "",
                "live_reasoning": "",
                "live_tool": None,
                "live_progress": None,
                "live_terminal": None,
                "live_author": None,
                "live_speaker": None,
                "held_image_ids": [],
                "desktop_live": None,
            }
        return data

    def live_camera_view(thread: str) -> dict[str, Any] | None:
        cameras = getattr(app.state, "live_camera", None)
        return cameras.pc_view(thread) if cameras is not None else None

    @app.get("/api/threads/{thread}/coding-approvals/{approval}")
    async def coding_review(thread: str, approval: str, request: Request) -> dict[str, Any]:
        authorize(request)
        if coding is None:
            raise StateError("Coding is not enabled")
        return coding.review(thread, approval)

    @app.post("/api/threads/{thread}/coding-approvals/{approval}")
    async def coding_decide(thread: str, approval: str, request: Request) -> dict[str, bool]:
        authorize(request)
        if coding is None:
            raise StateError("Coding is not enabled")
        data = await body(request)
        if type(data.get("approve")) is not bool:
            raise HTTPException(400, "Choose approve or deny")
        decide_coding(thread, approval, data["approve"])
        return {"decided": True}

    def decide_coding(thread: str, approval: str, approve: bool) -> None:
        if coding is None:
            raise StateError("Coding is not enabled")
        if approve and isinstance(store, EncryptedStore):
            store.require_turn_space()
        # The turn deliberately remains active while ACP waits for this card.
        coding.decide(thread, approval, approve)

    def review_coding(thread: str, approval: str) -> dict[str, Any]:
        if coding is None:
            raise StateError("Coding is not enabled")
        return coding.review(thread, approval)

    @app.post("/api/threads/{thread}/question")
    async def question_answer(thread: str, request: Request) -> dict[str, bool]:
        # The desktop's own session only: the phone app has no route to it (remote_web.py).
        authorize(request)
        if coding is None:
            raise StateError("Coding is not enabled")
        data = await body(request)
        if "answer" not in data:
            raise HTTPException(400, "Answer the question, or skip it")
        coding.answer_question(thread, data.get("id"), data["answer"])
        return {"answered": True}

    # BARTOOLS (W615): the tool families a chat the bar sent a question with tools to may use (the
    # router's scope: only those switched on in the bar), until Foldmate's window or the phone sends
    # in it. Memory only: a restart lifts it, so it never outlives the host that set it.
    bar_scope: dict[str, frozenset[str]] = {}
    # PHONETURN (1.1.68): which paired phone (its device id, locks.REQUEST_PHONE) sent, edited, regenerated, queued or
    # resumed each phone message, keyed (thread, event id) or (thread, queue id: advance saves it as "queue_id"). Memory
    # only: openings are too, so after a restart no phone has any, and a phone's message this run didn't note reads as
    # from a phone with none (turn_phone_of's ""). The reply that answers it reads other chats as that phone may.
    phone_starts: dict[tuple[str, Any], str] = {}
    PHONE_STARTS = 512

    def phone_started(thread: str, key: Any) -> None:
        phone = locks.REQUEST_PHONE.get()
        if phone is None or isinstance(key, bool) or not isinstance(key, int | str):
            return
        phone_starts.pop((thread, key), None)
        phone_starts[(thread, key)] = phone
        while len(phone_starts) > PHONE_STARTS:
            del phone_starts[next(iter(phone_starts))]

    def turn_phone_of(thread: str) -> str | None:
        """PHONETURN: the paired phone (device id) whose message the next reply here answers (its newest message is a
        phone's, approval_modes.phone_turn: a Fusion worker's is its lead's), "" when this run doesn't know which
        phone, None for the PC's turn and every other: locks.TURN_PHONE for that reply."""
        try:
            if not approval_modes.phone_turn(store, thread):
                return None
            lead = temporary_chats.worker_lead(store, thread) or thread
            with store.db() as db:
                row = db.execute(
                    "SELECT id,json_extract(body,'$.queue_id') FROM events WHERE thread_id=? AND kind='user' "
                    "ORDER BY id DESC LIMIT 1",
                    (lead,),
                ).fetchone()
        except (StateError, OSError, ValueError, sqlite3.Error):
            return ""  # Unreadable: the stricter case, as phone_turn reads it.
        if row is None:
            return ""
        queued = phone_starts.get((lead, row[1])) if isinstance(row[1], str) else None
        return phone_starts.get((lead, row[0])) or queued or ""

    # 1.2 (camera_reactions.py): a camera reaction's turn is offered no tool at all (a camera can show text that says
    # "run this"): thread -> its reaction message, the conversation's newest turn while that message starts it.
    camera_turns: dict[str, int] = {}

    def unprompted_turn(thread: str) -> bool:
        """1.1.35: the newest turn is a companion's own (a reaction or a quiet moment: its message carries "camera").
        Unlike camera_reacting, an unreadable row is NOT one: Eject never cancels the person's own turn by mistake."""
        try:
            with store.db() as db:
                row = db.execute(
                    "SELECT json_extract(body,'$.camera') FROM events WHERE thread_id=? AND kind='user' "
                    "AND COALESCE(json_extract(body,'$.steered'),0)=0 ORDER BY id DESC LIMIT 1",
                    (thread,),
                ).fetchone()
        except (StateError, OSError, sqlite3.Error):
            return False
        return row is not None and bool(row[0])

    def quiet_turn(thread: str) -> bool:
        """1.1.35: the newest turn is a companion's quiet moment (camera_reactions.QUIET), not a picture's reaction."""
        try:
            with store.db() as db:
                row = db.execute(
                    "SELECT json_extract(body,'$.camera_source') FROM events WHERE thread_id=? AND kind='user' "
                    "AND COALESCE(json_extract(body,'$.steered'),0)=0 ORDER BY id DESC LIMIT 1",
                    (thread,),
                ).fetchone()
        except (StateError, OSError, sqlite3.Error):
            return False
        return row is not None and row[0] == camera_reactions.QUIET

    def camera_reacting(thread: str) -> bool:
        """Whether the conversation's newest turn is a camera reaction's: its newest message (a steered one joins
        the running turn) is a reaction's. Read from the store alone, so it fails closed (the review's L1): no host
        attribute or memory decides that tools may be offered. A row that can't be read counts as a reaction's."""
        try:
            with store.db() as db:
                row = db.execute(
                    "SELECT json_extract(body,'$.camera') FROM events WHERE thread_id=? AND kind='user' "
                    "AND COALESCE(json_extract(body,'$.steered'),0)=0 ORDER BY id DESC LIMIT 1",
                    (thread,),
                ).fetchone()
        except (StateError, OSError, sqlite3.Error):
            return True
        return row is not None and row[0] == "reaction"

    def tool_scope(thread: str) -> frozenset[str] | None:
        return frozenset() if camera_reacting(thread) else bar_scope.get(thread)

    manager.router.scope = tool_scope

    # B1157-32: the answer to each Send, kept a few minutes under the request id the composer sent with it. A Send whose
    # answer was lost is sent again with the same id and gets that answer back: it is not saved, answered or started twice.
    # B1158-03: an id whose answer is no longer kept (its window passed, or the record was full) stays remembered as done,
    # in a bounded list: a late retry is acknowledged and the message is never saved again under that id.
    recent_sends: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}
    spent_sends: dict[tuple[str, str], None] = {}
    SEND_REPLAY_SECONDS = 600.0
    SEND_SPENT_LIMIT = 2000

    def forget_send(key: tuple[str, str]) -> None:
        recent_sends.pop(key, None)
        spent_sends[key] = None
        while len(spent_sends) > SEND_SPENT_LIMIT:
            del spent_sends[next(iter(spent_sends))]

    def replayed_send(thread: str, request_id: str | None) -> dict[str, Any] | None:
        now = time.monotonic()
        for key in [key for key, (at, _) in recent_sends.items() if now - at > SEND_REPLAY_SECONDS]:
            forget_send(key)
        if not request_id:
            return None
        entry = recent_sends.get((thread, request_id))
        if entry is not None:
            return dict(entry[1])
        if (thread, request_id) in spent_sends:  # Answered before: nothing is saved or started again under this id.
            return {"started": False, "already_sent": True}
        return None

    def remember_send(thread: str, request_id: str | None, result: dict[str, Any]) -> None:
        if request_id:
            recent_sends[(thread, request_id)] = (time.monotonic(), dict(result))
            while len(recent_sends) > 200:
                forget_send(next(iter(recent_sends)))

    @app.post("/api/threads/{thread}/messages")
    async def message_or_hand_back(thread: str, request: Request) -> dict[str, Any]:
        """A message to a task the person took over hands the computer back with it: it joins that task at its next step."""
        result = await message(thread, request)
        if desktop is not None and desktop.person_holds(thread):
            if result.get("queued") is True and isinstance(result.get("id"), str):
                with contextlib.suppress(StateError):  # It couldn't join the running reply: it goes right after it.
                    steer_queued_message(thread, result["id"])
            desktop.person_hands_back(thread)
        return result

    async def message(thread: str, request: Request) -> dict[str, Any]:
        authorize(request)
        store.thread(thread)
        data = await body(request)
        request_id = data.get("request") if isinstance(data, dict) else None
        request_id = request_id if isinstance(request_id, str) and 8 <= len(request_id) <= 64 else None
        if (replayed := replayed_send(thread, request_id)) is not None:
            return replayed
        bar_scope.pop(thread, None)
        pictures, note, mark, carried = data.get("images", []), None, None, False
        # Watch together (watch_together.py) or a paired phone's live camera (VIDEOIDLE, 1.1.69): while one is on in
        # this chat, the person's message carries one picture of now, unless it says "watch": false.
        cameras = getattr(app.state, "live_camera", None)
        if (
            cameras is not None
            and data.get("watch", True) is not False
            and isinstance(pictures, list)
            and len(pictures) < image_artifacts.MAX_MESSAGE_IMAGES
            and isinstance(data.get("text"), str)
            and 1 <= len(data["text"].strip()) <= 8000
        ):
            picture = await cameras.attach_screen(thread)
            if picture is not None and cameras.idle(thread):
                pictures, note = [*pictures, picture], cameras.note(thread, picture)
                # A screen or a camera can show text: the turn this message starts is cautious (phone_live_camera.saw).
                mark, carried = cameras.saw(thread, sending=True), True
            elif picture is not None:
                camera_discard(thread, picture)
        if (replayed := replayed_send(thread, request_id)) is not None:  # The same Send arrived while the screen was read.
            if carried:
                cameras.sent(thread, mark, False)
                with contextlib.suppress(Exception):
                    camera_discard(thread, pictures[-1])
            return replayed
        # 1.1.35 (companion_rp.py): a call's message says so; a companion talks out loud then, and texts otherwise.
        # 1.1.71 (VOICEOFF): marked here, right before the send, so a message refused or not sent (below) leaves it
        # as it was; nothing above reads it.
        mode_before = companion_rp.voice_now(thread)
        companion_rp.mark_mode(thread, isinstance(data, dict) and data.get("voice") is True)
        try:
            with store.deferred():  # MSGOFFLOOP: committed now, written by saved_off_loop below before the answer goes.
                result = send_message(
                    thread,
                    data.get("text"),
                    data.get("attachments", []),
                    pictures,
                    research=data.get("research"),
                    route=data.get("route"),
                    docs=data.get("documents"),
                    chosen_skills=data.get("skills"),
                    keep_selection=data.get("pane") is True,  # Sent from the split view's pane.
                    references=data.get("references"),
                    camera_note=note,
                    live_view=data.get("watch", True) is not False,
                )
        except BaseException:
            companion_rp.mark_mode(thread, mode_before)  # 1.1.71: a refused message leaves the call mode as it was.
            if carried:
                cameras.sent(thread, mark, False)
                with contextlib.suppress(Exception):  # The refused message's screen picture goes with it.
                    camera_discard(thread, pictures[-1])
            raise
        remember_send(thread, request_id, result)
        if carried:
            cameras.sent(thread, mark, True)
        await saved_off_loop()
        return result

    async def saved_off_loop() -> None:
        """MSGOFFLOOP (1.1.69, STALL's follow-up): what a request committed in a deferred context (the person's own
        message, or its place in the queue) is written to disk before the request is answered, from a worker thread.
        The save was the one whole-profile write a reply still made on this event loop (2 ms a MB of profile, measured
        2026-12-02); the page and a paired phone's requests go on meanwhile, and the reply may begin. Anything the
        reply's turn must have on disk first (a tool call's record) is saved as it commits and carries the message.
        A write that fails poisons the store as ever and is said to the sender."""
        if not isinstance(store, EncryptedStore):
            return
        await asyncio.to_thread(store.flush)
        if store.poisoned:
            raise i18n.error(
                StorageWriteError,
                "error.storage_save_failed",
                "Foldmate couldn't save to the disk. Check that the drive has free space, then restart Foldmate. What was saved before is still there.",
            )

    # W552: when the person last sent a message (time.monotonic(); 0: not yet): a repeat waits
    # automations.QUIET seconds after it. And the automations runner, once made (below).
    person_spoke: dict[str, float] = {"at": 0.0}
    person_spoke_in: dict[str, float] = {}  # The same, per conversation (camera_reactions.AFTER_PERSON).
    automation_host: dict[str, Any] = {"runner": None}

    def send_message(
        thread: str,
        text: Any,
        supplied: Any,
        pictures: Any = (),
        research: Any = None,
        route: Any = None,
        docs: Any = None,
        *,
        phone: bool = False,
        device: str | None = None,
        chosen_skills: Any = None,
        automation: str | None = None,
        agent: str | None = None,
        program: bool = False,
        keep_selection: bool = False,
        references: Any = None,
        camera: bool = False,
        camera_note: Any = None,
        carried: bool = False,
        camera_source: str | None = None,
        scans: Any = None,
        live_view: bool = True,
        on_screen: bool = False,
        doc_modes: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Send now, or add to the follow-up queue while a reply is running.

        research="deep" gives this message's reply a larger web-search budget. phone=True marks
        a message the paired phone sent (MCP Always allow never applies to that turn); device is
        that phone's upload tag, so it sends only documents it uploaded itself. chosen_skills
        are skill ids the person picked for this message only (skills.py). automation is the
        id of the automation whose run this is (automations_web.py); it is never queued. agent is
        the id of the agent whose task this is (agents_web.py), refused while the conversation is busy.
        program=True marks a message a program sent through the Foldmate API (native_chat.py):
        it is labelled in the conversation and never moves the person's selection.
        references are the ids of chats this message's reference chips came from (the desktop
        composer only): the model may look further into them while answering it (chat_reference.py).
        camera=True: a reaction to what a paired phone's live camera shows (camera_reactions.py), started by this
        PC: refused while the conversation is busy, never queued, not the person speaking, never moves the person's
        selection, and offered no tool (tool_scope). camera_note: how to read an attached camera picture
        (phone_live_camera.note), kept with the message for the model (history.event_text). carried=True: an
        agent's or a linked chat's message sent from a cautious turn: its own turn is cautious too ("caution":
        "carried", read by phone_live_camera.CameraTrail). on_screen=True: the text bar's, over this PC's screen on the
        phone (screen_work.py): kept with the message, so the model knows it is asked to do it on this computer.
        """
        saved_thread = store.thread(thread)
        # C3 review: every path into a chat (the page, the phone, programs, agents, automations, the bar) stops
        # here for a closed locked companion's chat. Ordinary chat and folder locks keep their shipped behaviour.
        if locks.companion_chat_closed(store, thread):
            raise HTTPException(423, CHAT_LOCKED)
        if characters.voice_of(store, saved_thread["bot_id"]) is not None:
            account_plan.refuse_companion("message")
        if not (automation or agent or program or camera):
            person_spoke["at"] = time.monotonic()  # W552: a repeat waits a while after it.
            person_spoke_in[thread] = person_spoke["at"]  # Reactions wait a while after it, in this chat.
        # 1.1.77 (auto-10): a run's prompt may be 8,000 characters by itself; run_text adds its notes to it.
        most = automations.MAX_RUN_TEXT if automation else 8000
        if not isinstance(text, str) or not 1 <= len(text.strip()) <= most:
            raise refusals.Refused(400, i18n.text("hosterr.message_length", "Message must be 1-8000 characters"))
        if research not in (None, "quick", "deep"):
            raise HTTPException(400, "Research must be quick or deep")
        if route not in (None, "chat", "plan", "build"):
            raise HTTPException(400, "Unknown message route")
        # 1.1.71 (the phone review, N1171i P1): the phone keeps no Plan toggle of the conversation's own, so a phone
        # message with no route keeps the mode as it is; a phone that knows says "plan" or "build". The PC's page sends
        # "plan" for Plan and nothing for Build, as before.
        keep_mode = phone and route is None
        if route != "chat" and saved_thread["project_id"] is not None and not (automation or agent or program or camera or keep_mode):
            # A Code conversation keeps the mode its latest message used (W635): Plan stays until a Build message.
            code_mode.save(
                store,
                thread,
                code_mode.PLAN if route == "plan" else code_mode.unplanned(store, thread),
            )
        if route == "build":
            route = None  # Build is a message's ordinary route from here on.
        attachments = attachment_list(supplied)
        if cloud is not None and cloud.is_cloud(thread):
            with contextlib.suppress(StateError):  # What it can't answer is said by the turn itself.
                cloud.live(thread)  # What its provider may get is read as set now, before anything is attached.
        chats = chat_reference.message_references(store, thread, references, cloud)
        if (
            not isinstance(pictures, list | tuple)
            or len(pictures) > image_artifacts.MAX_MESSAGE_IMAGES
            or not all(isinstance(item, str) for item in pictures)  # Before set(): [{}] is a 400.
            or len(set(pictures)) != len(pictures)
            or (pictures and images is None)
            or not all(images and images.is_upload(thread, item) for item in pictures)
        ):
            raise refusals.Refused(
                400,
                i18n.text(
                    "error.pictures_again",
                    "A message takes at most {count} pictures. If you attached fewer, one of them is gone: attach them again, then send.",
                    count=image_artifacts.MAX_MESSAGE_IMAGES,
                ),
            )
        picked = skills.for_message(store, thread, chosen_skills)
        busy_now = thread in deciding or (thread in jobs and not jobs[thread].done())
        if automation and (busy_now or message_queue.view(thread)["items"]):
            raise StateError("The automation's conversation is busy; the run waits its turn")
        if agent and (busy_now or message_queue.view(thread)["items"]):
            raise HTTPException(409, "The agent's conversation is busy; the task waits its turn")
        if program and (busy_now or message_queue.view(thread)["items"]):
            raise StateError("This conversation is busy; a program's message is never queued")
        if camera and (busy_now or message_queue.view(thread)["items"]):
            raise StateError("This conversation is busy; a camera reaction is never queued")
        if camera_note is not None and not (isinstance(camera_note, str) and 0 < len(camera_note) <= 600):
            raise HTTPException(400, "Invalid camera note")
        # 1.1.60 (phone_scans.py): the 3D scans a phone named, as for_message kept them (at most four, never bytes).
        if scans is not None and not (
            isinstance(scans, list) and len(scans) <= 4 and all(isinstance(item, dict) for item in scans)
        ):
            raise HTTPException(400, "Invalid scans in this message")
        attachments_or_images = attachments or pictures or docs or picked or chats or scans
        # A cloud conversation needs no local model, and sends attachments only if its link
        # says so (refused before anything is saved; the draft stays in the box).
        shared = cloud.optins(thread) if cloud is not None else None
        if shared is not None and (attachments or pictures or docs or scans) and "attachments" not in shared:
            raise attachments_refused(cloud, thread)
        # Judged by this message's own choice (local_turn): OpenCode Zen's needs no local model.
        choice = {"research": research, "route": route}
        local = local_turn(thread, choice)
        # FIRSTQUESTION (1.1.77): the person's message at this PC waits for the first model in the chat's own queue. The
        # queue keeps words only, so a file is refused before anything is saved (the draft stays in the box).
        waits = not (phone or automation or agent or program or camera) and first_model_coming(thread, choice)
        if waits and attachments_or_images:
            if picked and not (attachments or pictures or docs or chats or scans):
                raise i18n.error(StateError, "firstrun.skills_wait", "Skills can be used when the model is ready.")
            raise i18n.error(StateError, "firstrun.files_wait", "Files can be sent when the model is ready.")
        # RECOVER (1.1.77): an engine that stopped by itself comes back under this message: it waits for it.
        back = local and not waits and keeper is not None and keeper.coming()
        if local and not waits and not back and models and models.busy:
            raise StateError("Wait for the model operation to finish before sending messages")
        listening = getattr(models, "listening", None)
        if local and not waits and not back and callable(listening) and listening() is False:
            # Nothing is saved: the turn could only fail, and the draft stays with the person.
            raise StateError(
                "No model is loaded on your PC yet. Load one there, then send."
                if phone
                else "No model is loaded yet. Load one from the model picker at the top, then send."
            )
        if saved_thread["bot_id"] in deleting_bots:
            raise refusals.Refused(
                409,
                i18n.text("error.bot_going", "This bot is being deleted, so it can't be used any more."),
            )
        active = thread in deciding or (thread in jobs and not jobs[thread].done())
        if isinstance(store, EncryptedStore):
            store.require_turn_space()
        if (active or message_queue.view(thread)["items"]) and attachments_or_images:
            # Nothing running but messages queued (paused): say that, not "the current reply".
            first = (
                "Wait for the current reply to finish"
                if active
                else "Send or clear the queued messages first"
            )
            raise StateError(
                f"{first} before sending attached files"
                if attachments or pictures or docs or chats
                else f"{first} before sending with skills chosen"
            )
        # Rooms: who the message calls, refused in words before anything is saved.
        called, room_fields = room_call(thread, text.strip(), phone=phone, device=device)
        if active or waits or message_queue.view(thread)["items"]:
            if called is not None and called.added:
                raise i18n.error(
                    StateError,
                    "error.room_wait_reply",
                    "Wait for the reply to finish, then change who is in this conversation.",
                )
            queue_now = message_queue.view(thread)
            # Behind messages that wait for something else (a restart, a Stop) it waits for the person as they do.
            first_model = waits and not active and (not queue_now["items"] or queue_now["reason"] == FIRST_MODEL)
            identifier = message_queue.add(
                thread,
                text.strip(),
                pause=FIRST_MODEL if first_model else "",
                research=research,
                route=route,
                phone=phone,
                room=room_fields,
                owner=device if phone else None,  # QSTOP (1.1.68): only this phone's Stop gives it back.
                picture=live_view,  # QUEUEPIC (1.1.69): its turn takes the live view's picture of now, unless no.
            )
            if phone:
                phone_started(thread, identifier)  # PHONETURN (1.1.68): its reply reads as this phone may.
            return {"queued": True, "id": identifier, "started": False}
        check_capacity(thread, choice)
        refs: list[dict[str, Any]] = []
        if docs:
            if documents is None:
                raise StateError("Documents need the encrypted desktop host")
            refs = documents.bind(
                thread, docs, manager.context_manager.usage.get(thread), device=device, modes=doc_modes
            )
        event = (
            {"text": text.strip()}
            | ({"attachments": attachments} if attachments else {})
            | ({"images": list(pictures)} if pictures else {})
            | ({"documents": refs} if refs else {})
            | ({"references": chats} if chats else {})
            | ({"research": "deep"} if research == "deep" else {})
            | ({"route": route} if route in ("chat", "plan") else {})
            | ({"phone": True} if phone else {})
            | ({"skills": picked} if picked else {})
            | ({"automation": automation} if automation else {})
            | ({"agent": agent} if agent else {})
            | ({"program": True} if program else {})
            | ({"camera": "reaction"} if camera else {})
            | ({"camera_source": camera_source} if camera and camera_source in ("screen", "quiet") else {})  # Watch together's; a nudge's.
            | ({"camera_note": camera_note} if camera_note else {})
            | ({"scans": scans} if scans else {})
            | ({"caution": "carried"} if carried else {})
            | ({"screen": True} if on_screen else {})
            | room_fields
        )
        try:
            encode(event)
        except StateError:
            raise StateError(
                "The message and attached files are too large to save; attach at most about 40 KB of text"
            ) from None
        # The message, the view's selection and the turn's marker: one encrypted write, saved
        # before the turn starts (the fork's measure, 2026-10-02). Nothing here awaits.
        with store.batch():
            if thread in emptied or not store.thread(thread)["goal"]:
                emptied.discard(thread)
                named_afresh(thread, text.strip())
            message = store.append(thread, "user", event)
            if phone:
                phone_started(thread, message)  # PHONETURN (1.1.68): its reply reads as this phone may.
            pro_rooms.apply(store, thread, called, message)  # A new member joins with it.
            # A program's message never moves the person's view, and neither does one sent from
            # the split view's second conversation, an automation's run or a linked chat's turn: the
            # main window reopens where it was.
            if not (program or keep_selection or camera or automation or agent):
                with store.db() as db:
                    db.execute(
                        "INSERT OR REPLACE INTO shell_meta VALUES ('selection',?)",
                        (json.dumps({"bot_id": saved_thread["bot_id"], "thread_id": thread}),),
                    )
            mark_running(thread)
            if camera:
                camera_turns[thread] = message
        launch_work(thread)
        started_by[thread] = message
        return {"queued": True, "started": True}

    def named_afresh(thread: str, text: str) -> None:
        """A chat whose only message was taken back or deleted is named by the message sent now, unless the person named it."""
        saved = store.thread(thread)
        goal = str(saved.get("goal") or "")
        if saved["title"] in {goal[:100], " ".join(goal[:100].split()) or "New chat"} and not auto_titles.named(store, thread):
            with store.db() as db:
                db.execute("UPDATE threads SET title=?,goal=? WHERE id=?", (" ".join(text[:100].split()) or "New chat", text, thread))

    @app.post("/api/threads/{thread}/context")
    async def measure_context(thread: str, request: Request) -> dict[str, Any]:
        """Measure the saved conversation on demand (tokenizer only, no generation)."""
        authorize(request)
        store.thread(thread)
        usage = manager.context_manager.usage.get(thread)
        busy = thread in deciding or (thread in jobs and not jobs[thread].done())
        if usage or busy or thread in measuring or (models and models.busy):
            return {"usage": usage, "measured": False}
        measuring.add(thread)
        try:
            result = await manager.measure_context(thread)
            return {"usage": result, "measured": result is not None}
        except (ContextError, StateError, OSError, httpx.HTTPError):
            return {"usage": None, "measured": False}
        finally:
            measuring.discard(thread)

    @app.post("/api/threads/{thread}/draft-fit")
    async def draft_fit(thread: str, request: Request) -> dict[str, Any]:
        """Before sending (qa354): whether this message and its attached text files fit the
        loaded model's context. Tokenizer only; nothing is saved. "measured": false when the
        model can't be asked now (none loaded, busy, or loading)."""
        authorize(request)
        store.thread(thread)
        data = await body(request)
        text = data.get("text", "")
        if not isinstance(text, str) or len(text) > 8000:
            raise HTTPException(400, "Message must be at most 8000 characters")
        attachments = attachment_list(data.get("attachments", []))
        busy = thread in deciding or (thread in jobs and not jobs[thread].done())
        if busy or thread in measuring or (models and models.busy):
            return {"measured": False}
        if manager.cloud is not None and manager.cloud.is_cloud(thread):
            return {"measured": False}  # A cloud chat: this PC's tokenizer doesn't count it.
        if manager.sends_to_opencode(thread, data):
            return {"measured": False}  # Straight to OpenCode: not a chat-model turn.
        measuring.add(thread)
        try:
            return {"measured": True} | await manager.measure_draft(thread, text, attachments)
        except (ContextError, StateError, OSError, httpx.HTTPError, KeyError, TypeError):
            return {"measured": False}
        finally:
            measuring.discard(thread)

    def desktop_service() -> Desktop:
        if desktop is None:
            raise StateError("Desktop control is not enabled in this host")
        return desktop

    @app.get("/api/threads/{thread}/desktop-approvals/{call}")
    async def desktop_review(thread: str, call: str, request: Request) -> dict[str, Any]:
        authorize(request)
        return desktop_service().review(thread, call)

    @app.post("/api/threads/{thread}/desktop-approvals/{call}")
    async def desktop_decide(thread: str, call: str, request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        # The card's version is optional for older pages; the PC page always sends it.
        # "amount": a purchase card's amount, typed by the person when the page shows none (round
        # 06, Wallet W5). Only a purchase card takes it; anything else is refused there.
        # "choice": a choice card's answer (CHOICE, 2026-10-30); only such a card takes it.
        # "task": true is "Allow for this task" (W539), only with approve and on a card offering it.
        # "mail": an email card's fields as the person edited them (W560), only with approve.
        # "cannot": true is a hand-over card's "I can't do this" (W609), only with approve.
        if (
            not {"approve"} <= set(data)
            <= {"approve", "version", "amount", "choice", "task", "mail", "cannot"}
            or type(data["approve"]) is not bool
            or not isinstance(data.get("version", ""), str)
            or not isinstance(data.get("amount", ""), str)
            or not isinstance(data.get("choice", ""), str)
            or type(data.get("task", False)) is not bool
            or not isinstance(data.get("mail", {}), dict)
            or type(data.get("cannot", False)) is not bool
        ):
            raise StateError("Choose approve once or deny; the action cannot be edited here")
        return await decide_desktop(
            thread, call, data["approve"], data.get("version"), data.get("amount"),
            data.get("choice"), task=data.get("task", False), mail_edit=data.get("mail"),
            cannot=data.get("cannot", False),
        )

    @app.post("/api/threads/{thread}/desktop-approvals/{call}/show")
    async def desktop_hand_over_show(thread: str, call: str, request: Request) -> dict[str, bool]:
        """A hand-over card's Show me (W609): the person's own click brings the step's window forward."""
        authorize(request)
        store.thread(thread)
        await desktop_service().show_hand_over(thread, call)
        return {"front": True}

    # Email drafts (W560, mail_tools.py): a mail_draft's card in the chat, and its Send, which is
    # the person's own click: it sends a mail_send of exactly the draft as shown (its version),
    # with their edits, once. Lockdown refuses it before anything is queued.
    @app.get("/api/threads/{thread}/mail-drafts/{call}")
    async def mail_draft_view(thread: str, call: str, request: Request) -> dict[str, Any]:
        authorize(request)
        store.thread(thread)
        return mail.draft_card(thread, call)

    @app.post("/api/threads/{thread}/mail-drafts/{call}/send")
    async def mail_draft_send(thread: str, call: str, request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        if (
            not {"version"} <= set(data) <= {"version", "mail", "from"}
            or not isinstance(data["version"], str)
            or not isinstance(data.get("mail", {}), dict)
            or data.get("from") not in (None, *mail_tools.mail_message.ACCOUNTS)
        ):
            raise StateError("Send this draft as shown, or edit it first")
        lockdown.refuse("connectors")
        check_capacity(thread)
        if isinstance(store, EncryptedStore):
            store.require_turn_space()
        args = mail.draft_to_send(thread, call, data["version"], data.get("mail"), data.get("from"))
        deciding.add(thread)
        try:
            with store.batch():
                sent = store.queue(
                    thread,
                    mail_tools.SEND,
                    args,
                    approval=True,
                    speaker=speakers.speaker_of(store, thread),
                )
                mail.mark_draft_sent(call, sent)
            store.decide(thread, sent, approve=True)  # The person's click is its approval.
            try:
                result = await router.continue_call(thread, sent)
            except Exception:
                if store.call(thread, sent)["state"] in {"approved", "pending"}:
                    mail.forget_draft_sent(call)  # Never consumed: nothing was sent; it may go again.
                raise
            store.append(
                thread,
                "specialist",
                {"tool": mail_tools.SEND, "arguments": args, "response": result, "from_draft": call},
            )
        finally:
            deciding.discard(thread)
        return {"outcome": result["status"], "call_id": sent}

    def stopped_meanwhile(thread: str, seen: int, ran: bool) -> bool:
        """Whether Stop was pressed while a decided action ran (283). Then the turn ends here, as
        a Stop mid-turn ends it: no resume and no next speaker, and, when the action ran, the
        same note a stopped turn that had sent an action gets."""
        if stops.get(thread, 0) == seen:
            return False
        turn_outcomes[thread] = "stopped"
        end_round(thread, room_records.current_round(store, thread))
        if ran:
            stopped_said = STOPPED_AFTER_ACTION_SAID
            store.append(
                thread,
                "notice",
                {
                    "text": stopped_said.text,
                    "key": stopped_said.key,
                    "vars": dict(stopped_said.vars),
                },
            )
        return True

    async def decide_desktop(
        thread: str,
        call: str,
        approve: bool,
        version: str | None = None,
        amount: str | None = None,
        choice: str | None = None,
        task: bool = False,
        mail_edit: dict[str, Any] | None = None,
        cannot: bool = False,
    ) -> dict[str, Any]:
        data = {"approve": approve}
        service = desktop_service()
        check_capacity(thread)
        reviewed = service.review(thread, call)
        if task and (not approve or reviewed.get("task_offer") is not True):
            # W539: refused before anything is decided; the card stays as it was.
            raise StateError(TASK_NOT_OFFERED)
        if cannot and not approve:
            raise StateError("Choose approve once or deny; the action cannot be edited here")
        if mail_edit is not None and (not approve or reviewed.get("kind") != "mail"):
            raise StateError(mail_tools.BAD_EDIT)  # Only an email card's Send takes edits.
        # Approving the card the person saw (agentic controls plan, item 10): if what it
        # says changed since, nothing runs and the page shows it again.
        if approve and version is not None and version != reviewed["version"]:
            changed = i18n.error(
                StateError,
                "error.approval_changed",
                "This approval changed after it was shown. Look at it again, then decide.",
            )
            changed.code = "approval_changed"  # type: ignore[attr-defined]
            raise changed
        if approve and amount is not None:
            # The amount typed on a purchase card: checked now, before anything is approved.
            service.typed_amount(thread, call, amount)
        if approve and choice is not None:
            service.chosen(thread, call, choice)  # CHOICE: checked now, as the amount is.
        elif approve and not cannot and service.needs_choice(thread, call):
            # Codex 1.1.25 BAR-01: a choice card approved without its answer saves nothing and stays.
            missing = StateError("Pick one of the options, or type your answer")
            missing.code = "choice_required"  # type: ignore[attr-defined]
            raise missing
        if cannot:
            service.could_not_do(thread, call)  # W609: checked now; told with its step.
        if approve and mail_edit is not None:
            # The email as the person edited it on its card (W560): checked as the tool's own
            # arguments, then saved on the call, so exactly that email is what goes.
            mail.amend(thread, call, mail_edit)
            edited_said = i18n.text("notice.mail_edited", "You edited the email before it was sent.")
            store.append(
                thread,
                "notice",
                {"text": edited_said.text, "key": edited_said.key, "vars": dict(edited_said.vars)},
            )
        if data["approve"] and isinstance(store, EncryptedStore):
            store.require_turn_space()
        saved = store.call(thread, call)
        seen = stops.get(thread, 0)
        deciding.add(thread)
        result = None
        try:
            # As the bot that asked (Rooms): its observe session, and its record of the step.
            with speakers.as_call(store, thread, saved):
                asked = speakers.speaker_of(store, thread)
                store.decide(thread, call, approve=data["approve"])
                decided = time.time()  # The Trace view's (trace.py, W704).
                if not data["approve"]:
                    service.purchase_denied(thread, call)  # A purchase's no: no quick repeat (W5).
                    service.end_task(thread)  # W539: a no ends an allowed task too.
                if data["approve"]:
                    if saved["tool"] in {"desktop_observe", "desktop_wait"}:
                        service.grant_session(thread)
                    if task:  # W539: "Allow for this task", before its own step runs.
                        service.grant_task(thread, saved["tool"], saved["args"])
                    result = await router.continue_call(thread, call)
                    # Round 06 (Wallet W3): the saved record holds no Wallet value, whatever the result.
                    # W539: a card answered "Allow for this task" says which apps its card named.
                    covered = (reviewed.get("task_note_vars") or {}).get("apps", "") if task else None
                    store.append(
                        thread,
                        "specialist",
                        {"tool": saved["tool"], "response": wallet_session.mask_tree(result)}
                        | ({"task_apps": str(covered)[:200]} if covered is not None else {})
                        | router.said_of(thread, saved["tool"], saved["args"], result)
                        | trace.stamp(decided=decided, call=trace.span(decided, time.time())),
                    )
                    automation_chat.flush(store, thread, call)  # W552: its marker, after it.
                elif saved["tool"] in automation_chat.CARDED:
                    # W552: a quiet "Automation not set up" (or "not changed") marker.
                    store.append(thread, "notice", automation_chat.denied(store, thread, saved))
                else:
                    handed_said = (
                        i18n.text(
                            "notice.step_handed_back",
                            "Stopped: the step wasn't handed back, so the task waits for you.",
                        )
                        if saved["tool"] == "desktop_hand_over"
                        else i18n.text(
                            "notice.office_denied",
                            "Office change denied. Nothing was changed in the file.",
                        )
                        if saved["tool"] in office_live.NAMES
                        else i18n.text(
                            "notice.mail_denied", "Email not sent. Nothing left this computer."
                        )
                        if saved["tool"] == mail_tools.SEND
                        else i18n.text(
                            "notice.desktop_denied",
                            "Desktop action denied. Nothing was done on this computer.",
                        )
                    )
                    store.append(
                        thread,
                        "notice",
                        {
                            "text": handed_said.text,
                            "key": handed_said.key,
                            "vars": dict(handed_said.vars),
                        }
                        | trace.stamp(decided=decided, call_id=call),
                    )
        finally:
            deciding.discard(thread)
        if stopped_meanwhile(thread, seen, ran=data["approve"]):
            if desktop is not None:
                # A managed job the approved step started after Stop was pressed ends too.
                desktop.command_jobs.stop_thread_now(thread)
            return {"decided": True, "outcome": "stopped"}
        # RESUMEREFUSED (2026-10-29): an approved step that was refused before it ran ("rejected")
        # or whose outcome is uncertain (the desktop helper's own errors, a timeout) goes back to
        # the model with what happened, as it does within a turn; the turn used to end there
        # without a word (the real-app lane sat 600 s after an approved launch). Whatever it does
        # next asks again where its mode asks.
        if result and result["status"] in {"returned", "rejected", "uncertain"}:
            start(thread)
        elif not data["approve"]:
            continue_round(thread, asked)
        if command_admin.declined(result):  # Approved here, then no Yes at Windows' own prompt.
            return {"decided": True, "outcome": "nothing_ran"}
        return {"decided": True, "outcome": result["status"] if result else "denied"}

    @app.post("/api/threads/{thread}/goal")
    async def thread_goal(thread: str, request: Request) -> dict[str, str]:
        authorize(request)
        goal = (await body(request)).get("goal")
        if not isinstance(goal, str):
            raise HTTPException(400, "Goal must be text")
        store.set_goal(thread, goal)
        # Shown in the slim strip over the composer, not as a card in the conversation (044).
        store.set_goal_state(thread, {"at": time.time(), "paused": False})
        return {"goal": store.thread(thread)["goal"]}

    @app.post("/api/threads/{thread}/goal/delete")
    async def thread_goal_delete(thread: str, request: Request) -> dict[str, bool]:
        """The goal strip's Delete (044): the strip is gone for good, reloads included."""
        authorize(request)
        store.clear_goal(thread)
        return {"deleted": True}

    @app.post("/api/threads/{thread}/goal/pause")
    async def thread_goal_pause(thread: str, request: Request) -> dict[str, bool]:
        """The strip's Pause/Resume: the same goal, only its flag."""
        authorize(request)
        paused = (await body(request)).get("paused")
        state = store.goal_state(thread)
        if type(paused) is not bool or state is None:
            raise HTTPException(400, "No goal to pause")
        store.set_goal_state(thread, {k: v for k, v in state.items() if k != "stopped"} | {"paused": paused})
        return {"paused": paused}

    @app.get("/api/threads/{thread}/goal")
    async def thread_goal_now(thread: str, request: Request) -> dict[str, Any]:
        """The goal as the strip shows it now (text, time and flags), or None. The strip's Pause reads it before it
        stops a turn: a goal set again meanwhile is not stopped (1.1.63, B1162-318)."""
        authorize(request)
        state = store.goal_state(thread)
        return {"goal": state and {"text": store.thread(thread)["goal"]} | state}

    def reworded(exc: ValueError) -> StateError:
        """A plan's or a kit's refusal as the page's own error, in the page's language (i18n.keyed reads key and vars)."""
        refused = StateError(str(exc))
        refused.key, refused.vars = getattr(exc, "key", None), getattr(exc, "vars", {})  # type: ignore[attr-defined]
        return refused

    @app.post("/api/threads/{thread}/kits/scene-starter/plan")
    async def thread_scene_plan(thread: str, request: Request) -> Any:
        """SCENEKIT2 (1.1.76): the Scene Kit's plan for one brief (scene_plan.compile_plan). It calls no model, touches no
        network and writes nothing; the composer sends the returned prompt once the kit files are in place. The Tools
        switches decide whether the workflow may use the asset tools and the preview check; lockdown turns both off.
        ``mode`` "clean" (the hidden comparison option) is accepted here and never offered in the UI."""
        authorize(request)
        from bot_shell import code_preview, lockdown, scene_plan

        try:
            body = await request.json()
        except ValueError:
            body = {}
        if not isinstance(body, dict):
            body = {}
        try:
            locked = lockdown.active()
        except Exception:  # Lockdown's state can't be read: nothing that writes or runs is offered.
            locked = True
        assets = not locked and code_local.assets_on(store)
        preview = not locked and code_local.preview_on(store) and code_preview.find_browser() is not None
        # The prompt enhancer (1.1.77, 12-10; the owner: "the prompt enhancer is a key priority"): with enhance on, this PC's
        # loaded chat model first writes a dense scene spec from the one line (scene_enhance), through the same draft
        # path as Imagine's enhancer: never a cloud model, never loads one, refused while the model is busy. Any failure
        # leaves the plan as it was without a spec; the reason comes back as spec_status.
        spec, spec_status = None, None
        brief = body.get("brief")
        # What the Prompt enhancer added to the draft, sent while it is as Foldmate wrote it (scene_plan.own_words).
        notes = body["notes"] if isinstance(body.get("notes"), str) else ""
        if body.get("mode") == "picture":
            # PICTURE (1.1.77, 12-11; research/LOKTAR-WHY-WE-FAIL-12-11.md): no Scene Kit. The loaded model writes an
            # art-directed brief from the one line (scene_picture: the same draft path as below), and the coder writes plain
            # three.js from the shipped "three" kit. A failed brief is no error: the person's own line goes as the brief.
            from bot_shell import scene_picture

            if not isinstance(brief, str) or not brief.strip() or len(brief.encode("utf-8")) > scene_plan.MAX_BRIEF_BYTES:
                raise coded(StateError("Describe the scene in the message box first."), "scene_plan_refused")
            entry = body.get("entry", scene_plan.DEFAULT_ENTRY)
            try:
                entry = scene_plan.entry_path(entry)
            except ValueError as exc:
                raise coded(StateError(str(exc)), "scene_plan_refused") from None
            written: dict[str, Any] = {"status": "skipped", "reason": "off", "brief": None}
            if body.get("enhance") is True:

                async def ask_picture(chat: list[dict[str, str]], tokens: int) -> str | None:
                    return await imagine_draft(chat, tokens, scene_picture.SECONDS)

                try:
                    written = await scene_picture.write_brief(brief, ask_picture)
                except StateError as exc:  # Busy, or no chat model loaded.
                    written = {"status": "failed", "reason": str(exc), "brief": None}
                except Exception:  # noqa: BLE001 -- the enhancer is never in the plan's way
                    written = {"status": "failed", "reason": "unavailable", "brief": None}
            text = written["brief"] or brief.strip()
            brief_path = None
            if written["brief"]:
                # PICTUREFIX (12-11): the brief rides beside the entry (brief.md), as a spec does: the preview's art director
                # judges the frames against it (code_preview.picture_brief), and the person can open it. Never outside the
                # conversation's project; with no project folder the plan goes without the file.
                try:
                    store.ensure_project(thread)
                    t = store.thread(thread)
                    bot = store.bot(t["bot_id"])
                    if t["project_id"] and bot["folder"]:
                        root = Path(store.project(t["bot_id"], t["project_id"])["root"]).resolve()
                        target = (root / entry).parent.joinpath(code_preview.BRIEF_FILE).resolve()
                        if root in target.parents:
                            await asyncio.to_thread(target.parent.mkdir, parents=True, exist_ok=True)
                            await asyncio.to_thread(target.write_text, written["brief"] + "\n", "utf-8")
                            brief_path = target.relative_to(root).as_posix()
                except (OSError, StateError, KeyError, TypeError):
                    brief_path = None
            return {"version": scene_picture.VERSION, "mode": "picture", "profiles": [], "reference": None,
                    "kit": scene_picture.KIT, "entry": entry, "assets": False, "preview": preview,
                    "prompt": scene_picture.build_prompt(text, entry, preview),
                    "brief": written["brief"], "brief_path": brief_path,
                    "brief_status": {"status": written["status"], "reason": written["reason"]}}

        def compiled(with_spec: dict[str, Any] | None) -> dict[str, Any]:
            return scene_plan.compile_plan(
                brief,
                mode=body.get("mode", "best"),
                entry=body.get("entry", scene_plan.DEFAULT_ENTRY),
                assets=assets,
                preview=preview,
                spec=with_spec,
                notes=notes,
            )

        try:
            plan = compiled(None)  # A brief that can't be planned is refused before the model spends its time on a spec.
        except ValueError as exc:
            raise coded(reworded(exc), "scene_plan_refused") from None
        if body.get("enhance") is True and body.get("mode", "best") == "best":
            from bot_shell import scene_enhance

            async def ask(chat: list[dict[str, str]], tokens: int) -> str | None:
                return await imagine_draft(chat, tokens, scene_enhance.SECONDS)

            try:  # The person's own words: a draft with the Prompt enhancer's notes would be skipped as "long".
                own = scene_plan.own_words(brief, notes)
                written = await scene_enhance.write_spec(own, ask, scene_plan.intent_of(own))
            except StateError as exc:  # Busy, or no chat model loaded: the plan goes without a spec.
                written = {"status": "failed", "reason": str(exc), "spec": None}
            except Exception:  # noqa: BLE001 -- no model path here at all: the enhancer is never in the plan's way
                written = {"status": "failed", "reason": "unavailable", "spec": None}
            spec, spec_status = written["spec"], {"status": written["status"], "reason": written["reason"]}
            if spec is not None:
                try:
                    plan = compiled(spec)
                except ValueError:
                    spec_status = {"status": "failed", "reason": "too_long"}  # The brief left no room for it.
        if plan.get("spec_path"):
            # The spec rides in a file beside the scene's entry (spec.json), in this conversation's project: the coder reads
            # it, the person can open it. With no project folder, or a path that would leave it, the plan goes without.
            try:
                store.ensure_project(thread)
                t = store.thread(thread)
                bot = store.bot(t["bot_id"])
                if not t["project_id"] or not bot["folder"]:
                    raise OSError("no project folder")
                root = Path(store.project(t["bot_id"], t["project_id"])["root"]).resolve()
                target = (root / plan["spec_path"]).resolve()
                if root not in target.parents:
                    raise OSError("outside the project")
                await asyncio.to_thread(target.parent.mkdir, parents=True, exist_ok=True)
                await asyncio.to_thread(target.write_text, json.dumps(plan["spec"], ensure_ascii=False, indent=1) + "\n", "utf-8")
            except (OSError, StateError, KeyError, TypeError):
                plan, spec_status = compiled(None), {"status": "failed", "reason": "no_project"}
        answer = {key: plan[key] for key in ("version", "mode", "profiles", "reference", "kit", "entry", "assets", "preview", "prompt")}
        if spec_status is not None:
            answer |= {"spec": plan["spec"], "spec_path": plan.get("spec_path"), "spec_status": spec_status}
        if plan["trimmed"]:
            answer["trimmed"] = True  # The Prompt enhancer's notes didn't fit: the page says so.
        return answer

    @app.post("/api/code-film-plan")
    async def code_film_plan(request: Request) -> Any:
        """AGENTLOOP (1.1.77): the film plan for one brief (film_plan.compile_plan). It calls no model, touches no network and
        writes nothing; the caller sends the returned prompt. What this PC has decides the workflow: Blender (with Make
        assets on), a motion-clip video model, the look (Preview the project) and a music model. A film nothing here can make
        (lockdown, Make assets off, no picture or video model) is refused in words before anything is sent.
        No conversation is needed: a new Code project's first message (Imagine's Step by step) is the film plan."""
        authorize(request)
        from bot_shell import code_blender, code_setup, film_plan, lockdown

        try:
            body = await request.json()
        except ValueError:
            body = {}
        if not isinstance(body, dict):
            body = {}
        try:
            locked = lockdown.active()
        except Exception:  # Lockdown's state can't be read: nothing that writes or runs is offered.
            locked = True
        assets = not locked and code_local.assets_on(store)
        service = getattr(app.state, "imagine", None)

        def has(ability: str) -> bool | None:
            """Whether a model of this kind is ready here; None when the catalog can't be read (it then lists none)."""
            try:
                found = code_setup.rows(service, ability) if service is not None else []
            except Exception:
                return None
            return any(row["installed"] and row["fits"] for row in found) if found else None

        def installed(ability: str) -> bool:
            return has(ability) is True  # A catalog that can't be read: not offered, never a guess.

        def missing_models(motion: bool) -> bool:
            """No picture model, or no video model for the clips. Unknown is not missing, and with cloud pictures and
            video allowed the coder may name a cloud model."""
            if code_setup.cloud_open(getattr(app.state, "imagine_quick", None)):
                return False
            clips = (True,) if motion else (has("video"), has("video_ends"))
            return has("image") is False or not any(clips) and False in clips

        blender = assets and await asyncio.to_thread(code_blender.find_blender) is not None
        motion = assets and await asyncio.to_thread(installed, "video_motion")
        music = assets and await asyncio.to_thread(installed, "music")
        look = not locked and code_local.preview_on(store)
        try:
            plan = film_plan.compile_plan(body.get("brief"), shots=body.get("shots"), blender=blender, motion=motion, look=look, music=music)
        except ValueError as exc:
            raise coded(reworded(exc), "film_plan_refused") from None
        if locked:
            raise coded(i18n.error(StateError, "codetools.film_lockdown", "Local-only lockdown is on, so a film can't be made until it's off."), "film_unavailable")
        if not assets:
            raise coded(i18n.error(StateError, "codetools.film_assets", "Turn on Make assets in the Code tab's Tools first: it makes the film's pictures and clips."), "film_unavailable")
        if service is None:
            raise coded(i18n.error(StateError, "phone.imagine_unavailable", "Imagine isn't available on this computer."), "film_unavailable")
        if await asyncio.to_thread(missing_models, plan["motion"]):
            raise coded(i18n.error(StateError, "codetools.film_models", "A film needs a picture model and a video model on this PC. Set them up in Imagine first."), "film_unavailable")
        return {key: plan[key] for key in ("version", "shots", "blender", "motion", "look", "music", "folder", "prompt")}

    @app.post("/api/threads/{thread}/kits/{kit}")
    async def thread_add_kit(thread: str, kit: str, request: Request) -> Any:
        """KITS (1.1.71; the owner: "a way for idiots like me to easily give it the full three.js library"): the person's
        click copies an offline kit Foldmate ships into this conversation's project (code_kits.add); the conversation
        notes where it is and how to import it, so the coder finds it."""
        authorize(request)
        from bot_shell import code_kits

        try:
            body = await request.json()
        except ValueError:
            body = {}
        replace = isinstance(body, dict) and body.get("replace") is True
        store.ensure_project(thread)
        t = store.thread(thread)
        bot = store.bot(t["bot_id"])
        if not t["project_id"] or not bot["folder"]:
            raise coded(i18n.error(StateError, "kits.no_folder", "This conversation has no project folder."), "kit_refused")
        project = store.project(t["bot_id"], t["project_id"])
        try:
            added = await asyncio.to_thread(code_kits.add, project["root"], kit, replace)
        except code_kits.KitError as exc:
            refused = reworded(exc)  # kit_exists offers Replace (code-setup.js).
            raise coded(refused, "kit_exists" if refused.key == "kits.exists" else "kit_refused") from None  # type: ignore[attr-defined]
        if added.get("reused"):
            return added  # Repeated generations do not append duplicate install notices.
        imports = ", ".join(f'"{key}" -> {value}' for key, value in added["imports"].items())
        guidance = (f" Open {added['entry']} to preview, and read {added['guide']} before editing." if added.get("entry") else "")
        if added.get("guide") and not guidance:
            guidance = f" Read {added['guide']} before using its helpers."
        import_note = f" Import map: {imports}." if imports else ""  # A reference pack has no import map of its own.
        store.append(thread, "notice", {
            "text": f"{'Updated' if added.get('upgraded') else 'Added'} {added['label']} {'in' if added.get('upgraded') else 'to'} {added['folder']}/ ({added['files']} files, offline).{import_note}{guidance}",
            "kit": added["kit"],
        })
        return added

    @app.get("/api/threads/{thread}/project")
    async def thread_project(thread: str, request: Request) -> dict[str, Any]:
        authorize(request)
        store.ensure_project(thread)  # Conversations from before coding was turned on.
        t = store.thread(thread)
        bot = store.bot(t["bot_id"])
        if not t["project_id"] or not bot["folder"]:
            return {"available": False}
        project = store.project(t["bot_id"], t["project_id"])
        from bot_shell import native_coder, opencode_sessions

        def missing() -> bool:
            try:
                return not Path(bot["folder"]).is_dir() or not Path(project["root"]).is_dir()
            except OSError:
                return True

        return {
            "available": True,
            "folder": bot["folder"],
            "root": project["root"],
            # Where this project's OpenCode runs: the header says which, a container with no network or this PC (1.1.77).
            "native": native_coder.enabled(store, project["id"]),
            # Moved, renamed or on a drive that isn't connected: the page offers its new place
            # before a request fails (the fork's 272; batch 273). Off the event loop: a gone
            # network drive can take a while to answer.
            "folder_missing": await asyncio.to_thread(missing),
            # This conversation's own OpenCode session, or the older shared one it keeps using.
            **opencode_sessions.session_view(store, thread, project),
            "running": bool(coding and coding.active_thread == thread),
            # The current git branch, read from .git/HEAD (git is never run here).
            "branch": await asyncio.to_thread(project_files.git_branch, Path(project["root"])),
            # Kept running after the last request, so the next one starts at once.
            "warm": bool(
                coding
                and (warm := getattr(coding, "warm", None)) is not None
                and warm.project == project["id"]
            ),
            # The project's own OpenCode commands and the ones skipped, for the Code menu
            # (bot_shell/code_commands.py; read here, not watched).
            "commands": (
                await coding.commands_for(project)
                if coding is not None
                else {"commands": [], "skipped": [], "notice": ""}
            ),
        }

    @app.get("/api/bots/{bot}/files")
    async def bot_files(bot: str, request: Request, q: str = "") -> dict[str, list[str]]:
        authorize(request)
        saved = store.bot(bot)
        if not saved["folder"] or "opencode_prompt" not in saved["tools"]:
            raise StateError("Project coding is not enabled for this bot")
        return {
            "files": await asyncio.to_thread(project_files.search, Path(saved["folder"]), q[:120])
        }

    @app.post("/api/bots/{bot}/open-file")
    async def open_project_file(bot: str, request: Request) -> dict[str, Any]:
        """Open one of the project's files in a code editor, or show it in File Explorer. Only inside
        the bot's own project folder; nothing is run (bot_shell/project_open.py)."""
        authorize(request)
        saved = store.bot(bot)
        if not saved["folder"] or "opencode_prompt" not in saved["tools"]:
            raise StateError("Project coding is not enabled for this bot")
        data = await body(request)
        how = data.get("how")
        if how not in ("editor", "folder") or not isinstance(data.get("path"), str):
            raise HTTPException(400, "Choose a file and how to open it")
        path = await asyncio.to_thread(project_open.resolve, Path(saved["folder"]), data["path"])
        action = project_open.open_in_editor if how == "editor" else project_open.show_in_folder
        await asyncio.to_thread(action, path)
        return {"opened": True}

    @app.get("/api/bots/{bot}/editor")
    async def project_editor(bot: str, request: Request) -> dict[str, str | None]:
        """The installed code editor's name (or None), so the panels only offer what works."""
        authorize(request)
        found = await asyncio.to_thread(project_open.editor)
        return {"editor": found[0] if found else None}

    # Read-only file previews for the Files and Changes panels (preview_web.py): the same scope
    # as /tree, display only, never sent to the model.
    preview_web.install(app, store, authorize=authorize)
    # Files in Chat (chat_files.py): the conversation's own records, most relevant first; read only.
    chat_files.install(app, store, authorize=authorize)
    # A board per conversation that the person and the bot both edit (canvas_web.py).
    canvas_web.install(app, store, authorize=authorize, body=body)
    async def model_known() -> None:
        """1.1.77: which model is loaded and how its thinking is switched off are learned when a chat measures its request.
        Right after a model was loaded nothing had: the first one-off request thought its whole answer away. An error here
        is the request's own to tell."""
        with contextlib.suppress(Exception):
            await manager.model.measure([{"role": "user", "content": "."}], [])

    async def companion_write_line(messages: list[dict[str, str]], thread: str) -> str:
        """1.1.35 Write my line (companion_rp.py): the model loaded on this PC drafts the person's next message,
        thinking off (assist.QuietView, as Quick actions), in the one inference queue. 1.1.77: in a chat that answers from
        a cloud model that one writes it, as it writes the replies; it asked for a model on this PC. Nothing is saved or
        logged."""
        from bot_shell.assist import QuietView  # noqa: PLC0415

        if cloud is not None and cloud.is_cloud(thread):
            written = await cloud.model(thread).complete([dict(message) for message in messages], [])
            return str(written.get("content") or "")
        if await assist_model_ready() is not None:
            raise i18n.error(
                StateError,
                "error.chat_model_first",
                "This needs a chat model. Load one first, then try again.",
            )
        await model_known()
        view = QuietView(manager.model, companion_rp.LINE_TOKENS)
        reply = await router.inference.run(lambda: view.complete(messages, []))
        content = reply.get("content") if isinstance(reply, dict) else None
        return str(content or "")

    async def companion_written(messages: list[dict[str, str]], pick: Any, shape: dict[str, Any] | None = None) -> str:
        """1.1.77 (companion_draft.py): a companion written from the person's idea, by the cloud model picked for the new
        chat (as Lens asks one: its monthly limit and the lockdown hold), else by the model loaded on this PC, thinking
        off, in the one inference queue. Nothing is saved or logged."""
        from bot_shell import cloud_web as picks
        from bot_shell import companion_draft
        from bot_shell.assist import QuietView  # noqa: PLC0415

        chosen = picks.new_chat_pick(pick)
        if chosen is not None:
            if cloud is None:
                raise StateError("Cloud models are not available on this computer")
            return await cloud.lens_reply(chosen["provider"], chosen["model"], messages)
        if await assist_model_ready() is not None:
            raise companion_draft.no_model()
        await model_known()
        view = QuietView(manager.model, companion_draft.TOKENS)
        reply = await router.inference.run(lambda: view.complete(messages, [], shape))
        content = reply.get("content") if isinstance(reply, dict) else None
        return str(content or "")

    # Characters (characters.py): a bot with a voice, listed in the + menu's Voice mode.
    characters_web.install(
        app,
        store,
        authorize=authorize,
        body=body,
        history_tools=lambda: {t.name for t in router.tools.values() if t.family == "history"},
        # 1.1.23: a character's switch adds web research, desktop control and PC commands (approvals apply).
        power_tools=lambda: {t.name for t in router.tools.values() if t.family in ("browser", "desktop", "shell")},
        write_line=companion_write_line,
        write_companion=companion_written,
        voices=lambda: getattr(app.state, "voice_engines", None),
    )

    @app.get("/api/bots/{bot}/tree")
    async def bot_tree(bot: str, request: Request, path: str = "") -> dict[str, Any]:
        """One folder of the bot's project for the Files panel: names and sizes, never contents."""
        authorize(request)
        saved = store.bot(bot)
        if not saved["folder"] or "opencode_prompt" not in saved["tools"]:
            raise StateError("Project coding is not enabled for this bot")
        try:
            return await asyncio.to_thread(
                project_files.listing, Path(saved["folder"]), path[:1024]
            )
        except (ValueError, OSError):
            raise i18n.error(
                StateError,
                "error.file_gone_here",
                "That file or folder can't be opened. It may have been moved, renamed or deleted, or another program is using it.",
            ) from None

    async def tidy_toasts(action: str, thread: str | None = None) -> None:
        """Foldmate's toasts out of Windows' notification history (Inspector's privacy review):
        all of them on Lock & stop, a deleted conversation's own. Best effort, never blocking."""
        toasts = getattr(app.state, "toasts", None)
        if toasts is None:
            return
        with contextlib.suppress(OSError):
            if action == "clear":
                await asyncio.to_thread(toasts.clear)
            else:
                await asyncio.to_thread(toasts.remove, thread)

    def native_notifications() -> bool:
        """This host has Foldmate's own notifier, and the person hasn't turned it off."""
        if getattr(app.state, "toasts", None) is None:
            return False
        try:
            return chat_web.ui_preferences(store).get("native_notifications") is not False
        except Exception:  # An unreadable profile: the browser's notification instead.
            return False

    told: set[str] = set()  # The chats a notification has named since this start.

    def unnamed(thread: str) -> bool:
        """1.1.77: whether no notification of this chat, its automation's and its countdown's too, may say a name: a temporary
        chat, one with a lock (its own, its folder's or its companion's; open or not, for Windows keeps the text, readable,
        for an hour, also when the chat has closed), and any while Foldmate waits for its startup password."""
        return lock_view.app_locked() or temporary_chats.temporary(store, thread) or locks.locked(store, thread)

    def toasts_shut() -> None:
        """A chat that is locked takes the notification that named it before out of Windows' history."""
        toasts, shut = getattr(app.state, "toasts", None), lock_view.closed_among(told) if told else set()
        if toasts is None or not shut:
            return
        told.difference_update(shut)

        def remove() -> None:
            for thread in shut:
                with contextlib.suppress(OSError):
                    toasts.remove(thread)

        threading.Thread(target=remove, name="toasts-shut", daemon=True).start()  # Each may wait for Windows.

    locks.on_shut(store, toasts_shut)

    def host_toast(kind: str, title: str, thread: str, refused: Callable[[], None] | None = None) -> bool:
        """Foldmate's own toast sent from here, so it arrives even when the window is hidden or closed to the tray:
        whether it was sent. Nothing is sent when the person turned notifications off. ``refused``: Windows didn't
        show it (called from a worker thread)."""
        toasts = getattr(app.state, "toasts", None)
        if toasts is None or not native_notifications():
            return False
        try:
            names = chat_web.ui_preferences(store).get("notification_names") is not False
        except Exception:
            names = True
        language = tray_language()  # As the tray's: no page's request says the browser's here.
        if unnamed(thread):
            names, title = False, ""
        if thread in locks.hidden_threads(store):  # Hide locked companions: no notification at all.
            return False
        if names:
            told.add(thread)

        def show() -> None:
            try:
                toasts.show(kind, title, thread, language, names)
            except (OSError, ValueError):
                if refused is not None:
                    refused()

        asyncio.get_running_loop().run_in_executor(None, show)
        return True

    def purchase_ping(thread: str) -> None:
        """A purchase card waits on this PC (round 06, Wallet W5): the toast's heading only. It names no merchant,
        amount or card."""
        host_toast("purchase", str(store.thread(thread)["title"]), thread)

    if wallet_tools is not None:
        wallet_tools.ping = purchase_ping

    def timer_ping(thread: str, name: str, late: bool) -> None:
        """1.1.77 (auto-8, timers.py): a chat's countdown ended: its name, unless the chat has a lock (unnamed)."""
        with locks.phone_view(None):  # The PC's openings, whoever's call found it ended.
            host_toast("timer_late" if late else "timer", name, thread)

    timers.alert_when_ended(store, native_notifications, timer_ping)

    def agent_ping(name: str | None) -> None:
        """1.1.77 (imcp-9): an outside agent's cloud run waits for the person's yes: Foldmate's own toast, seen from another
        app too, with the agent's name (none while the app is locked or names are off), never the prompt, the model or the
        price. A click only opens Foldmate, where the card asks. ``None``: nothing waits any more, so the toast goes."""
        toasts = getattr(app.state, "toasts", None)
        if toasts is None or (name is not None and not native_notifications()):
            return
        try:
            ui = chat_web.ui_preferences(store)
        except Exception:  # The heading falls back to English.
            ui = {}
        language = i18n.choose(ui.get("language"), None)
        names = ui.get("notification_names") is not False and not lock_view.app_locked()

        def tell() -> None:
            with contextlib.suppress(OSError, ValueError):
                if name is None:
                    toasts.remove(AGENTS_TOAST)
                else:
                    toasts.show("approval", name if names else "", AGENTS_TOAST, language, names)

        asyncio.get_running_loop().run_in_executor(None, tell)

    opens: dict[str, dict[str, Any]] = {}  # What a click on "Your clip is ready" opens, by its part of Foldmate.

    def work_toast(kind: str, name: str, part: str, one: work_notice.Ended) -> None:
        """Something long is ready (work_notice.py, on a thread of its own: ``name`` is a model's). Off with the notifications; no name with names
        off, while Foldmate is locked, or for something in a locked folder."""
        toasts = getattr(app.state, "toasts", None)
        if toasts is None or not native_notifications():
            return
        try:
            ui = chat_web.ui_preferences(store)
        except Exception:  # The heading falls back to English.
            ui = {}
        folders = getattr(getattr(app.state, "imagine", None), "folders", None)
        shut = one.item is not None and folders is not None and folders.where(one.item) is not None
        names = ui.get("notification_names") is not False and not lock_view.app_locked() and not shut
        opens[part] = (
            {"view": "models"} if part == work_notice.MODEL
            else {"view": "imagine"} | ({"private": True} if one.private else {}) | ({"item": one.item} if one.item else {})
        )
        with contextlib.suppress(OSError, ValueError):
            toasts.show(kind, name, part, i18n.choose(ui.get("language"), None), names)

    def opens_for(part: str) -> bool:
        """A notification was clicked: whether it was one of these. The page asks what to open when it gets focus."""
        if part not in (work_notice.IMAGINE, work_notice.MODEL):
            return False
        app.state.open_view = opens.get(part, {"view": part}) | {"until": time.monotonic() + 15.0}
        return True

    app.state.work_toast, app.state.opens_for = work_toast, opens_for

    @app.post("/api/attention/here")
    async def attention_here(request: Request) -> dict[str, bool]:
        """The page says whether it is in front and which part of Foldmate is open, so what the person is looking at isn't
        told by a notification too (work_notice.py). Nothing of it is kept."""
        authorize(request)
        data = await body(request)
        front, part = data.get("front"), data.get("part")
        if set(data) != {"front", "part"} or type(front) is not bool or not isinstance(part, str):
            raise StateError("That request isn't valid")
        notices = getattr(app.state, "work_notices", None)
        if notices is not None:
            notices.here(front, part[:20])
        return {"noted": notices is not None}

    @app.post("/api/attention")
    async def attention(request: Request) -> dict[str, bool]:
        """A reply finished or an approval waits while the window is in the background: Foldmate's
        own Windows notification (bot_shell/toast.py) when this host has one, with the
        conversation's saved title, never its content. Otherwise the page uses the browser's.
        An automation's run finished, failed or waits ({"automation", "kind"}, batch 156b): its
        name and its conversation, read here from the saved automation, never from the page."""
        authorize(request)
        data = await body(request)
        kind = data.get("kind")
        if kind in {
            "automation_ok",
            "automation_waiting",
            "automation_failed",
            "automation_reminder",
        }:
            identifier = data.get("automation")
            saved = (
                automations.records(store).get(identifier) if isinstance(identifier, str) else None
            )
            if set(data) != {"automation", "kind"} or not isinstance(saved, dict):
                raise StateError("Choose an automation")
            thread, title = saved.get("thread"), str(saved.get("name") or "")
            if not isinstance(thread, str) or not thread:
                return {"shown": False}  # Never run yet: nothing to open.
            if native_notifications() and app.state.automations.told_already(identifier, saved):
                return {"shown": True}  # 1.1.77 (auto-1): the runner showed it when the run ended.
        else:
            thread = data.get("thread")
            known = kind in {"reply", "approval", "question", "hand_over"}  # W609: a hand-over says "Your turn".
            if set(data) != {"thread", "kind"} or not isinstance(thread, str) or not known:
                raise StateError("Choose a conversation, and reply or approval")
            if kind in {"reply", "question"} and turn_outcomes.get(thread) == "stopped":
                # Stopped (Take over, Stop, Ctrl+Alt+Esc): no reply to announce, and the page
                # shows no browser notice either (VM test, 2026-10-21: "Reply ready").
                return {"shown": False, "stopped": True}
            title = str(store.thread(thread)["title"])
        if thread in locks.hidden_threads(store):  # Hide locked companions: no notification at all, the page's own neither.
            return {"shown": False, "stopped": True}
        toasts = getattr(app.state, "toasts", None)
        try:
            ui = chat_web.ui_preferences(store)
        except Exception:  # The heading falls back to English.
            ui = {}
        names = ui.get("notification_names") is not False  # Off: "Foldmate", not the title.
        if unnamed(thread):
            names, title = False, ""
        # 1.1.77: the page shows the browser's own instead, which names it no more than this one would.
        refused = {"shown": False} | ({} if names else {"unnamed": True})
        if toasts is None or not native_notifications():
            return refused
        language = i18n.choose(ui.get("language"), request.headers.get("accept-language"))
        if names:
            told.add(thread)
        try:
            await asyncio.to_thread(toasts.show, kind, title, thread, language, names)
        except (OSError, ValueError):
            return refused
        return {"shown": True}

    @app.post("/api/attention/opened")
    async def attention_opened(request: Request) -> dict[str, Any]:  # B1162-106: a handover flag is a bool.
        """The conversation whose notification was clicked, once, for the page to open; and
        the view the tray's Settings asked for (batch 340: "settings", App settings), once; or
        the dictation pill's setup note ("dictation", batch 361: the composer's setup sheet); or
        Alt+right-click's "Unlock Wallet to fill" ("wallet", PWFILL: the Wallet sheet's unlock); or
        the chat bar picker's + ("cloud_models", W536: the Cloud models sheet, to add a provider;
        "models", W615: Models, the model browser); or a bar picture's Open in Imagine ("imagine",
        W713, with "item": its gallery id); or Notes' shortcut ("notes", NOTESKEY: Data & memory's Notes)."""
        authorize(request)
        thread = getattr(app.state, "open_thread", None)
        app.state.open_thread = None
        view = getattr(app.state, "open_view", None)
        app.state.open_view = None
        # The tray's Settings (tray.open_settings): only while fresh, never at a later focus.
        wanted = None
        if (
            isinstance(view, dict)
            and view.get("view")
            in ("settings", "dictation", "wallet", "cloud_models", "models", "imagine", "notes")
            and isinstance(view.get("until"), float)
            and time.monotonic() < view["until"]
        ):
            wanted = str(view["view"])
        item = view.get("item") if wanted == "imagine" and isinstance(view, dict) else None
        # B1162-105: the chat bar's unsent text for the chat shown here, once (assist_show_draft).
        draft = getattr(app.state, "open_draft", None)
        app.state.open_draft = None
        handed = getattr(app.state, "open_handoff", None)  # B1162-106: a handover's chat opens whatever notifications say.
        app.state.open_handoff = None
        kept = (
            {"draft": draft["text"]}
            if isinstance(draft, dict) and isinstance(thread, str) and draft.get("thread") == thread
            else {}
        )
        return (
            {"thread": thread if isinstance(thread, str) else None}
            | ({"view": wanted} if wanted else {})
            | ({"item": item} if isinstance(item, str) else {})
            | ({"private": True} if wanted == "imagine" and isinstance(view, dict) and view.get("private") is True else {})
            | kept
            | ({"handoff": True} if isinstance(thread, str) and handed == thread else {})
        )

    def set_approval_mode(thread: str, value: Any, confirm: Any) -> dict[str, str]:
        """A chat's approval mode, set the PC's way (the route below; the chat bar's badge uses it too):
        Full access needs its confirmation, the chat's own checks (an automation, a program) apply in
        approval_modes.set_mode, and a pick is remembered as the bot's default unless it is a room's,
        a temporary chat's."""
        if value == "full" and confirm is not True:
            raise HTTPException(400, "Full access needs explicit confirmation")
        before = approval_modes.mode(store, thread)
        if desktop is not None:
            desktop.end_task(thread)  # W539: any mode change ends an allowed task.
        with store.batch():  # The mode, the bot's default and its note: one encrypted write.
            chosen = approval_modes.set_mode(store, thread, value)
            # The only writer of a bot's default (the PC session, after set_mode accepted it).
            # A room's mode is never remembered as any bot's default (Rooms, item 2), nor a
            # temporary chat's: it keeps nothing (HUNT101).
            if not room_records.involved(store, thread) and not temporary_chats.temporary(
                store, thread
            ):
                approval_modes.remember(store, thread, chosen)
            if chosen == "full" and not chat_web.ui_preferences(store)["full_access_known"]:
                chat_web.save_ui_preferences(store, {"full_access_known": True})  # Its question is asked once.
            if chosen != before:
                # Keyed (batch 273); its English keeps the first words the pages match.
                said = i18n.text(
                    "notice.approval_mode_set",
                    "Approval mode set to {mode}.",
                    mode=approval_modes.LABELS[chosen],
                )
                store.append(thread, "notice", approval_modes.notice(said, chosen))
        return {"mode": chosen}

    @app.post("/api/threads/{thread}/approval-mode")
    async def approval_mode(thread: str, request: Request) -> dict[str, str]:
        authorize(request)
        data = await body(request)
        return set_approval_mode(thread, data.get("mode"), data.get("confirm"))

    @app.post("/api/screen-capture")
    async def screen_capture(request: Request) -> Response:
        """A screenshot the person asked for, returned to their composer to attach or discard."""
        authorize(request)
        delay = (await body(request)).get("delay", 0)
        if type(delay) is not int or not 0 <= delay <= 10:
            raise HTTPException(400, "Choose a delay of 0-10 seconds")
        service = desktop_service()
        await asyncio.sleep(delay)  # Time to switch to the window to capture.
        return Response(await service.capture(), media_type="image/png")

    @app.post("/api/threads/{thread}/desktop-session/end")
    async def desktop_end(thread: str, request: Request) -> dict[str, bool]:
        authorize(request)
        store.thread(thread)
        desktop_service().end_session(thread)
        return {"ended": True}

    # Work in the background (preview): the live view of the window this conversation works in
    # (desktop.js). The page asks about once a second, only while the card shows and the turn
    # acts on the PC; one picture at a time, memory only, never saved, off in lockdown, never of
    # a window Foldmate doesn't read inside, and not on the phone gateway. 204: unchanged.
    live_headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}

    @app.post("/api/threads/{thread}/desktop-live")
    async def desktop_live(thread: str, request: Request) -> Response:
        authorize(request)
        data = await body(request)
        since = data.get("since")
        if set(data) - {"since"} or not (
            since is None or (type(since) is int and 0 <= since < 2**32)
        ):
            raise HTTPException(400, "Invalid live view request")
        store.thread(thread)
        found = await desktop_service().live_frame(thread, since)
        state = str(found.get("state"))
        if state == "unchanged":
            return Response(status_code=204, headers=live_headers)
        if state != "ok":
            return Response(status_code=503, headers={**live_headers, "X-Live-Status": state})
        return Response(
            found["png"],
            media_type="image/png",
            headers={
                **live_headers,
                "X-Live-Seq": str(found["crc"]),
                "Content-Security-Policy": "default-src 'none'",
            },
        )

    @app.post("/api/threads/{thread}/desktop-live/front")
    async def desktop_live_front(thread: str, request: Request) -> dict[str, bool]:
        """Take over from the live view: the person's own click brings that window forward."""
        authorize(request)
        store.thread(thread)
        await desktop_service().bring_forward(thread)
        return {"front": True}

    @app.post("/api/threads/{thread}/desktop-hold")
    async def desktop_hold(thread: str, request: Request) -> dict[str, Any]:
        """Take over (on) and Hand back (off) at this PC, with one meaning here and on the phone: the task waits, only Stop
        ends it."""
        authorize(request)
        store.thread(thread)
        data = await body(request)
        if set(data) != {"on"} or type(data["on"]) is not bool:
            raise StateError("Choose on or off")
        said = ""
        if not data["on"]:
            desktop_service().person_hands_back(thread)
        elif not thread_busy(thread):
            raise i18n.error(StateError, "desktop.nothing_to_take_over", "Nothing is running in this chat now.")
        else:
            said = await desktop_service().person_takes(thread)
        return {"held": desktop_service().person_holds(thread), "said": said}

    @app.post("/api/threads/{thread}/desktop-scope/clear")
    async def desktop_scope_clear(thread: str, request: Request) -> dict[str, bool]:
        authorize(request)
        store.thread(thread)
        desktop_service().clear_scope(thread)
        return {"cleared": True}

    @app.post("/api/bots/{bot}/prompt")
    async def bot_prompt(bot: str, request: Request) -> dict[str, bool]:
        authorize(request)
        if bot in deleting_bots:
            raise refusals.Refused(
                409,
                i18n.text("error.bot_going", "This bot is being deleted, so it can't be used any more."),
            )
        data = await body(request)
        text, seq = data.get("text"), data.get("seq")
        if not isinstance(text, str):
            raise HTTPException(400, "System prompt must be text")
        if "seq" in data and (type(seq) is not int or seq < 0):
            raise HTTPException(400, "System prompt must be text")
        # A stamped save older than one already kept is not written: the newer text stays (1.1.64).
        if chat_presets.superseded(seq, kept_prompt.get(bot)):  # STAMPCLOCK
            return {"saved": False, "superseded": True}
        store.set_prompt(bot, text)  # Applies to this bot's future turns; never a permission.
        if seq is not None:
            kept_prompt[bot] = seq
        prewarm.bot_changed(bot)  # Its new chats start differently now (round 06).
        return {"saved": True}

    def inference_presets() -> dict[str, Any]:
        with store.db() as db:
            row = db.execute(
                "SELECT value FROM shell_meta WHERE key='inference-presets'"
            ).fetchone()
        try:
            saved = json.loads(row[0]) if row else {}
            return {
                name: {
                    "system_prompt": value.get("system_prompt"),
                    "settings": sampling(value["settings"]),
                }
                for name, value in saved.items()
                if isinstance(value, dict)
            }
        except (ValueError, KeyError, TypeError, AttributeError):
            return {}  # A damaged preset list must not block the settings panel.

    if developer is not None:
        developer.presets = inference_presets  # A program's request may name one (278).

    def preset_bindings() -> dict[str, str]:
        """Model key -> the inference preset used for that model (LM Studio's per-model defaults)."""
        with store.db() as db:
            row = db.execute("SELECT value FROM shell_meta WHERE key='model-inference'").fetchone()
        try:
            saved = json.loads(row[0]) if row else {}
        except ValueError:
            return {}
        return {
            str(key): str(value)
            for key, value in saved.items()
            if isinstance(key, str) and isinstance(value, str)
        }

    def model_sampling(model: str | None) -> dict[str, Any] | None:
        """turn_sampling, without the settings the loaded model's engine ends a request over (1.1.77: NemoChonk's takes no
        repeat, presence or frequency penalty and no logit bias, whatever a preset or the general settings say)."""
        settings = turn_sampling(model)
        name, refused = getattr(manager.model, "refused", (None, ()))
        if not refused or name != model:
            return settings
        given = settings if settings is not None else manager.model.generation_settings or {}
        return {key: value for key, value in given.items() if key not in refused}

    def turn_sampling(model: str | None) -> dict[str, Any] | None:
        """This conversation's preset, else the loaded model's, else None (general settings). A camera reaction's
        turn (camera_reactions.py, the review's M2) answers in at most camera_reactions.MAX_TOKENS tokens, whatever
        those say: the same settings with a smaller answer limit (LocalModel reads it as it reads any preset's)."""
        turn = chat_presets.TURN_THREAD.get()
        chosen = sampling_of(model, turn)
        # 1.1.35: a companion's roleplay or story chat without a preset of its own gets roleplay sampling
        # (companion_rp.RP_SAMPLING: DRY and a min-p floor) where the person's settings leave them at 0.
        if turn is not None and chat_presets.settings(store, inference_presets(), turn) is None and companion_rp.roleplay_chat(store, turn):
            chosen = companion_rp.with_rp_sampling(chosen if chosen is not None else manager.model.generation_settings or {})
        if turn is not None and companion_scene.short_thought(store, turn):  # SAMEFRONT (companion_scene.LEVEL_FIRST).
            chosen = dict(chosen if chosen is not None else manager.model.generation_settings or {}) | companion_scene.SHORT_THOUGHT
        if turn is None or not camera_reacting(turn):
            return chosen
        settings = dict(chosen if chosen is not None else manager.model.generation_settings or {})
        # 1.1.35: a quiet moment answers in at most QUIET_TOKENS, a reaction in MAX_TOKENS; when the turn thinks, its
        # thinking has QUIET_THINK_TOKENS or REACT_THINK_TOKENS more (n_predict, which the engine obeys, holds both).
        quiet = quiet_turn(turn)
        thinks = thinking_level(model) not in (None, "off")
        for key in ("max_tokens", "n_predict"):
            given = settings.get(key)
            limit = camera_reactions.QUIET_TOKENS if quiet else camera_reactions.MAX_TOKENS
            if thinks and key == "n_predict":
                limit += camera_reactions.QUIET_THINK_TOKENS if quiet else camera_reactions.REACT_THINK_TOKENS
            settings[key] = min(given, limit) if type(given) is int and given > 0 else limit
        if quiet:  # 1.1.37: a quiet moment is a text, never a code block (camera_reactions.QUIET_BIAS).
            given = settings.get("logit_bias")
            settings["logit_bias"] = [*(given if isinstance(given, list) else []), *map(list, camera_reactions.QUIET_BIAS)]
        return settings

    def sampling_of(model: str | None, turn: str | None) -> dict[str, Any] | None:
        presets = inference_presets()
        chosen = chat_presets.settings(store, presets, turn)
        if chosen is not None:
            return chosen
        name = preset_bindings().get(model or "")
        return presets.get(name, {}).get("settings") if name else None

    manager.model.model_settings = model_sampling
    # 1.1.42: a reaction's or a quiet moment's reply that hits its short limit ends at its last whole sentence.
    manager.cap_tidy = camera_reacting
    manager.engine_ran = getattr(models, "engine_ran", None)
    # Structured output (chat_schema.py): the conversation's response_format for its replies.
    manager.structured_output = lambda thread: chat_schema.response_format(store, thread)
    # Skills the person chose (bot, conversation, this message): added to the system prompt.
    manager.skills = lambda thread: skills.block(store, thread)
    # A conversation's own instructions, after the bot's system prompt (251).
    manager.instructions = lambda thread: chat_presets.instructions(store, thread) or ""

    def warm_enabled() -> bool:
        """Advanced loading's Pre-read option (runtime_options.warm_prompt), read at each check."""
        try:
            config = local_runtime.read_config()
            if config.get("engine") == local_runtime.STRATA:
                return False  # The pre-read is llama-server's /completion; Strata has none.
            return bool(
                warm_options.runtime_options(config.get("runtime_options")).get("warm_prompt")
            )
        except (OSError, ValueError, KeyError, TypeError, RuntimeError):
            return False

    def warm_idle() -> bool:
        """Nothing else runs: no reply, coding, load or queued turn (round 06, prompt_warm.py)."""
        coding_busy = coding is not None and getattr(coding, "active_thread", None) is not None
        return not (
            lifecycle.closing
            or any(not task.done() for task in jobs.values())
            or deciding
            or coding_busy
            or (models is not None and models.busy)
            or manager.router.inference.busy_besides_own()
        )

    # Read ahead the prompt every new chat starts with (round 06): after a model loads, after a
    # bot's prompt or memory changes, and when a turn ends. It yields to any other request.
    prewarm = prompt_warm.PromptWarm(
        manager, enabled=warm_enabled, idle=warm_idle, track=lifecycle.track, keeps_chats=local_runtime.keeps_chats
    )

    def ahead_eligible(thread: str) -> bool:
        """Compaction ahead of the next message (compact_ahead.py): only a conversation this PC's model
        answers, while it exists, is open and a model is loaded. Never OpenCode's session (it compacts
        its own), a cloud conversation (it compacts within its own replies, through its link) or a closed
        locked chat."""
        try:
            if store.thread(thread)["bot_id"] in deleting_bots:
                return False
            codes_directly = getattr(manager, "codes_directly", None)
            if callable(codes_directly) and codes_directly(thread):
                return False
            if cloud is not None and cloud.is_cloud(thread):
                return False
            if locks.closed(store, thread):
                return False
        except (StateError, OSError, KeyError):
            return False
        listening = getattr(models, "listening", None)
        return not (callable(listening) and listening() is False)

    compacting_ahead = compact_ahead.CompactAhead(
        manager,
        store,
        eligible=ahead_eligible,
        idle=foreground_idle,
        track=lifecycle.track,
        after=lambda thread: remeasure(thread),  # The ring counts the compacted conversation.
    )
    if kv_disk is not None:
        # Keep chats on disk (kv_disk.py): the idle saver takes the slot only while this PC's model
        # is free, after IDLE_SECONDS of quiet, and is never started for a shared (requests-at-once)
        # slot. Its task is tracked like the read-ahead, so Lock & stop and Quit reach it.
        kv_disk.attach(manager.router.inference, lambda: manager.model.slots, track=lifecycle.track)
    listeners = getattr(models, "loaded_listeners", None)
    if isinstance(listeners, list):
        listeners.append(prewarm.loaded)
    # An automation's conversation: the Wallet, OpenCode and whatever starts more runs withheld
    # (router.py, automations.py).
    manager.router.automated = lambda thread: approval_modes.automated(store, thread)
    # A conversation a program started through the Foldmate API (every tool, every action asks), and a
    # Code project automation's run (only what the person listed for it).
    manager.router.always_ask = lambda thread: approval_modes.always_asks(store, thread)
    # Approve for me's reviewer (auto_review.py): this PC's model only, holding the one model
    # slot as a reply does and waiting its turn within auto_review.SECONDS; otherwise the card.
    manager.router.review_on = lambda: chat_web.ui_preferences(store).get("auto_review") is True

    async def review_action(thread: str, name: str, args: dict[str, Any]) -> tuple[bool, str]:
        if models is not None and getattr(models, "busy", False):
            return False, ""  # Loading or unloading: the person decides.
        listening = getattr(models, "listening", None)
        if callable(listening) and listening() is False:
            return False, ""  # No model loaded.
        summary = None
        if desktop is not None and name in DESKTOP_NAMES | DESKTOP_COMMANDS:
            with contextlib.suppress(Exception):
                summary = str(desktop.card(thread, name, args).get("summary") or "") or None
        asked = auto_review.messages(store, thread, name, summary, args)

        async def review() -> dict[str, Any]:
            return {
                "text": await draft_reply(
                    manager.model, asked, auto_review.TOKENS, auto_review.SECONDS
                )
            }

        try:
            async with asyncio.timeout(auto_review.SECONDS):
                answer = await manager.router.inference.run(review)
        except TimeoutError:
            return False, ""
        return auto_review.verdict(answer.get("text"))

    manager.router.reviewer = review_action
    # OpenCode in the Code tab only (the user, 2026-10-06): a Chat conversation never offers it.
    # A program's conversation (the Foldmate API) keeps every tool its bot has, as before.
    manager.router.chat_only = lambda thread: (
        workspaces.workspace_of(store, thread) != "code"
        and not approval_modes.program_conversation(store, thread)
    )
    # Cloud links (bot_shell/cloud_models.py): nothing until the person links a bot, from the
    # PC only. Keys stay in cloud-models.dpapi beside the profile, out of its backups.
    if cloud is None and not recovery_only:
        cloud = CloudModels(store, CloudVault(Path(store.path).parent))
    cloud_keeper = None
    if cloud is not None and cloud_public is not None:
        # The installed host only, as zen_reader: a test host never reads a public list or asks a provider by itself.
        from bot_shell import cloud_lists

        cloud.lists.public = cloud_public
        cloud_keeper = cloud_lists.Keeper(
            cloud, zen=functools.partial(zen_models.keep_current, store, zen_reader) if coding is not None else None
        )
    if cloud is not None:
        manager.cloud = cloud
        app.state.cloud_credits = cloud.credits  # Imagine's models paid with Foldmate credits come from the same list.
        manager.router.cloud_optins = cloud.optins
        if coding is not None:
            coding.cloud = cloud  # A Code-tab project linked to a cloud model (code_cloud.py).
        from bot_shell import cloud_web

        def switch_ready(thread: str) -> None:
            """The model picker waits for a running reply (Inspector's review of 151): a switch
            mid-turn would put the turn's later steps on the other model's side."""
            if thread in deciding or (thread in jobs and not jobs[thread].done()):
                raise i18n.error(
                    StateError,
                    "cloud.wait_for_reply",
                    "Wait for this reply to finish, then switch models",
                )

        cloud_web.install(
            app,
            cloud,
            authorize=authorize,
            body=body,
            ready=switch_ready,
            changed=manager.context_manager.invalidate_usage,  # A pick ends the window counted before it (B1157-31).
        )
        # Fusion (fusion.py): a cloud model and this PC's model in one conversation, only where the
        # person turns it on. A host created again on the same manager replaces its tools.
        manager.fusion = fusion_module.Fusion(store, manager, cloud)
        if models is not None and callable(getattr(models, "listening", None)):
            manager.fusion.ready = lambda: models.listening() is not False
        manager.router.register_fusion(manager.fusion.tools())
        if desktop is not None:  # 1.1.77: what a worker changed is the person's to undo with its lead's turn.
            manager.fusion.keep = desktop.pc_undo.wrote
            desktop.pc_undo.owner = manager.fusion.image_thread
        if coding is not None:
            from bot_shell import code_cloud_web

            # The Code tab's Cloud group: a project's model, linked and unlinked on the PC only.
            code_cloud_web.install(app, store, coding, cloud, authorize=authorize, body=body)
    if coding is not None:
        from bot_shell import code_cloud_web, native_coder, native_tools

        # Where a Code project's OpenCode runs: the container, or this PC as the person
        # (docs/OPENCODE_UPGRADES_DESIGN_2026-10-06.md, B); set on the PC only.
        native_coder.install(app, store, authorize=authorize, body=body, coding=coding)
        # OpenCode Zen's free models for a project (zen_models.py): the coding service alone.
        code_cloud_web.install_zen(app, store, coding, authorize=authorize, body=body)
        # The Code composer's Tools rows for OpenCode: Local only, web search, MCP connections.
        from bot_shell import code_tools_web

        code_tools_web.install(
            app, store, coding, domains, authorize=authorize, body=body, describe=functools.partial(manager.describe_picture, coding=True)
        )
        # OpenCode for Windows and ripgrep, on the person's click: the same Tor-or-direct
        # switch as model and engine downloads (Models).
        tools = native_tools.NativeTools(
            tor=(lambda: library.tor) if library is not None else (lambda: True)
        )
        native_tools.install(app, tools, authorize=authorize)
        app.state.coder_programs = coding.programs = tools  # Its download, for keep_awake and for a first task.
        # SCULTA (1.1.77): Sculta and the Node that runs it, for build_model, on the person's click, the same switch.
        from bot_shell import sculta_tools

        sculta_tools.install(
            app, sculta_tools.ScultaTools(tor=(lambda: library.tor) if library is not None else (lambda: True)),
            authorize=authorize,
        )
    # The Wallet & passwords page (wallet_web.py): the PC's own page, one Wallet per profile folder.
    # Nothing is opened until the person sets it up or unlocks it; lockdown does not pause it.
    if wallet is not None:  # The host's one Wallet (above): the page and the tools share it.
        wallet_web.install(app, wallet, authorize=authorize, body=body, clipboard=wallet_copies)

    # The canvas tools only in a conversation that has a canvas (canvas.py): other chats never
    # carry their schemas. Desktop tools newer than a bot's desktop control come with it
    # (desktop_service.offers): desktop control is one switch, and each tool still asks by mode.
    def pictures_offered() -> Any:
        """Imagine as a reply asks it: the last answer, never a catalog read on the event loop (picture_offer.py)."""
        quick, kept = getattr(app.state, "imagine_quick", None), getattr(app.state, "picture_offer", None)
        if quick is not None and hasattr(quick, "_listed") and (kept is None or kept.quick is not quick):
            kept = app.state.picture_offer = picture_offer.Offer(quick)
        return quick if quick is None or kept is None else kept

    async def before_tools() -> None:
        kept = pictures_offered() if lean_context() == 2 else None
        if isinstance(kept, picture_offer.Offer):
            await kept.ready()

    manager.before_tools = before_tools

    def offered(thread: str, tool: Any) -> bool:
        if tool.family in fusion_module.FAMILIES:  # Fusion: only where it is on, by who leads.
            return manager.fusion is not None and manager.fusion.offers(thread, tool)
        if tool.family == "canvas":
            return canvas.exists(store, thread)
        if tool.family == "timer":  # 1.1.39: a stopwatch or countdown (timers.py): every conversation but a temporary one.
            return timers.offered(store, thread)
        if tool.family == scan_chat.FAMILY:  # 1.1.60: scan_3d, in a conversation with a phone's 3D scan kept here.
            return scan_chat.offered(store, thread)
        if tool.family == "companion":  # 1.1.38: a companion's ledger and calendar, in its own chat (companion_ledger.py).
            return companion_ledger.offered(store, thread)
        if tool.family == "notebook":  # NB1: only while this conversation has a notebook attached.
            return notebooks.attached(store, thread) is not None
        if tool.family == "brief":  # team_status: an automation's own conversation only.
            return approval_modes.automated(store, thread)
        if tool.family == "agent":  # queue_task: an agent's own conversation only.
            return agents.is_agent_thread(store, thread)
        if tool.family == "agents":  # message_agent: a parent conversation, an agent's siblings,
            # or, in a linked chat, its parent (an only child has no siblings but may still ask).
            return (
                bool(agents.reachable(store, thread))
                or agents.live_parent(store, thread) is not None
                or bool(folder_talk.mates(store, thread))  # FOLDERTALK: its folder's other chats.
            )
        if tool.family == "office":  # Only while the person's Office switch is on (office_live.py).
            return office_live.enabled(store)
        if tool.family == "mail":  # Email (W560): a bot with an account; its card needs the PC's.
            return desktop is not None and mail.offered(thread)
        if tool.family == "automations":
            # W552: by chatting, at LEANCONTEXT 2 only, on a host with the runner and the desktop
            # service (its approval channel carries the cards), where automation_chat allows.
            return (
                lean_context() == 2
                and desktop is not None
                and automation_host["runner"] is not None
                and automation_chat.offered(store, thread)
            )
        if tool.family == "camera":
            # 1.2: camera_look while a paired phone's camera is live in this chat (phone_live_camera.py).
            cameras = getattr(app.state, "live_camera", None)
            return cameras is not None and cameras.offers(thread)
        if tool.family == blender_connector.FAMILY:
            # 1.1.60: Blender on this PC (blender_connector.py), offered only while a pairing exists.
            return blender_connector.offered(store, thread)
        if tool.family == ask_person.FAMILY:
            # ASKCARD (1.1.59): a question with choices, where a person answers on this PC (ask_person.offered).
            return ask_person.offered(store, thread)
        if tool.family == code_run.FAMILY:
            # RUNCODE (1.1.59): Python in a sealed sandbox, where code_run.offered says (a container engine installed).
            return code_run.offered(store, thread, getattr(app.state, "sandbox", None))
        if tool.family == "imagine":
            # W713: pictures by chatting, at LEANCONTEXT 2 only, on a host with Imagine and a picture
            # model, where imagine_chat allows.
            return lean_context() == 2 and imagine_chat.offered(store, thread, pictures_offered())
        return desktop is not None and desktop.offers(thread, tool)

    manager.router.offered = offered
    # 1.1.38: a companion's ledger and calendar (companion_ledger.py), kept by its own tools in its own chat.
    manager.router.register_companion(companion_ledger.tools(store))
    manager.mail_guidance = mail.guidance
    # Chunk three: a chat that can't make pictures says where they are made (imagine_chat.hint), at LEANCONTEXT 2
    # as the tool itself.
    manager.pictures_hint = lambda thread: (
        imagine_chat.hint(store, thread, pictures_offered()) if lean_context() == 2 else ""
    )
    # W552: an automation's change leaves its marker after its step (automation_chat.flush).
    manager.router.after_record = lambda thread, call: automation_chat.flush(store, thread, call)

    @app.get("/api/inference-presets")
    async def list_inference_presets(request: Request) -> dict[str, Any]:
        authorize(request)
        model = getattr(manager.model, "model_name", None)
        return {
            "presets": inference_presets(),
            "model": model,
            "model_preset": preset_bindings().get(model or ""),
        }

    @app.post("/api/inference-presets/use-for-model")
    async def use_preset_for_model(request: Request) -> dict[str, Any]:
        """Use a saved preset whenever the loaded model answers (or stop, with name null)."""
        authorize(request)
        name = (await body(request)).get("name")
        model = getattr(manager.model, "model_name", None)
        if not isinstance(model, str) or not model:
            raise i18n.error(
                StateError,
                "error.preset_needs_model",
                "Load a model first. The preset is kept for that model.",
            )
        if name is not None and name not in inference_presets():
            raise refusals.Refused(
                400,
                i18n.text("error.preset_gone", "That preset isn't there any more. Choose another one."),
            )
        bindings = preset_bindings()
        if name is None:
            bindings.pop(model, None)
        else:
            bindings[model] = name
        with store.db() as db:
            db.execute(
                "INSERT OR REPLACE INTO shell_meta VALUES ('model-inference',?)",
                (encode(dict(list(bindings.items())[-64:]), 65536),),
            )
        return {"model": model, "model_preset": bindings.get(model)}

    @app.post("/api/inference-presets")
    async def save_inference_preset(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        name, prompt = data.get("name"), data.get("system_prompt")
        if (
            not isinstance(name, str)
            or not 1 <= len(name.strip()) <= 60
            or any(ord(c) < 32 for c in name)
        ):
            raise HTTPException(400, "Name the preset in 1-60 characters")
        if prompt is not None and (not isinstance(prompt, str) or len(prompt) > 16000):
            raise HTTPException(400, "System prompt must be at most 16,000 characters")
        presets = inference_presets()
        if name.strip() not in presets and len(presets) >= 32:
            raise StateError("Preset limit reached; delete an unused preset")
        presets[name.strip()] = {
            "system_prompt": prompt,
            "settings": sampling(data.get("settings")),
        }
        with store.db() as db:
            db.execute(
                "INSERT OR REPLACE INTO shell_meta VALUES ('inference-presets',?)",
                (encode(presets, 1024 * 1024),),
            )
        return {"presets": presets}

    @app.post("/api/inference-presets/delete")
    async def delete_inference_preset(request: Request) -> dict[str, Any]:
        authorize(request)
        name = (await body(request)).get("name")
        presets = inference_presets()
        if not isinstance(name, str) or name not in presets:
            raise refusals.Refused(
                400,
                i18n.text("error.preset_gone", "That preset isn't there any more. Choose another one."),
            )
        del presets[name]
        with store.db() as db:
            db.execute(
                "INSERT OR REPLACE INTO shell_meta VALUES ('inference-presets',?)",
                (encode(presets, 1024 * 1024),),
            )
        chat_presets.forget(store, name)  # Conversations that used it go back to the defaults.
        return {"presets": presets}

    @app.post("/api/threads/{thread}/queue/remove")
    async def remove_queued(thread: str, request: Request) -> dict[str, bool]:
        authorize(request)
        data = await body(request)
        identifier = data.get("id")
        if not isinstance(identifier, str):
            raise HTTPException(400, "Choose a queued message")
        if data.get("release") is True:
            # B1162-36: the message box has these words now; the copy kept for them goes.
            message_queue.release(thread, identifier)
            return {"removed": True}
        return remove_queued_message(thread, identifier, hold=data.get("hold") is True)

    @app.post("/api/threads/{thread}/queue/send-now")
    async def send_queued_now(thread: str, request: Request) -> dict[str, bool]:
        """Send one queued message now: stop the running reply, then send it first."""
        authorize(request)
        identifier = (await body(request)).get("id")
        if not isinstance(identifier, str):
            raise HTTPException(400, "Choose a queued message")
        return await send_queued_now_op(thread, identifier)

    async def send_queued_now_op(
        thread: str, identifier: str, *, phone: bool = False, steer: bool = False
    ) -> dict[str, bool]:
        # Check the id before stopping anything, but don't reorder the queue here: a Stop that
        # times out, or a concurrent Send now, would leave it reordered or promote another
        # draft. resume_queue consumes exactly this id after the wait (Codex queue review).
        if not any(item["id"] == identifier for item in message_queue.view(thread)["items"]):
            raise i18n.error(
                StateError,
                "error.queued_gone",
                "That message isn't waiting any more: it was sent or removed.",
            )
        task = jobs.get(thread)
        if task is not None and not task.done():
            if steer:
                # 1.1.67 (CH67-02): a Steer (steer_watch, the PC's and the phone's) ends only the reply that is writing
                # its words, never Stop's whole path: the chat's PC command jobs, its goal, its waiting approvals and an
                # approved step running now go on. Send now ("Stop and send") stops as its label says.
                steer_cuts.add(thread)
                task.cancel()
            else:
                stop_thread(thread)
            try:
                await asyncio.wait({task}, timeout=15)  # Let the stopped turn save its state.
            finally:
                steer_cuts.discard(thread)
        if phone:  # The phone's own Send now: its turn is the phone's, which never takes this PC's screen.
            return resume_queue(thread, phone=True, identifier=identifier)
        return await resume_with_picture(thread, identifier)

    async def resume_with_picture(thread: str, identifier: str | None = None) -> dict[str, bool]:
        """QUEUEPIC (1.1.69): the PC's own Resume and Send now start the queued message with the live view's picture
        of now, as the queue's own next message gets (queued_picture)."""
        picture, mark = await queued_picture(thread, identifier, resume=True)
        try:
            return resume_queue(thread, identifier=identifier, picture=picture)
        finally:
            queued_picture_done(thread, picture, mark)

    def remove_queued_message(
        thread: str, identifier: str, *, hold: bool = False, by: str | None = None
    ) -> dict[str, bool]:
        # hold: Queue Edit (B1162-36), the words are kept until the message box has them. by: a paired phone's Stop
        # (QSTOP, 1.1.68): only a message that phone queued, held for its box alone.
        if hold:
            message_queue.hold(thread, identifier, by)
        else:
            message_queue.remove(thread, identifier)
        if followup_waiting.get(thread) and not message_queue.view(thread)["items"]:
            # B1161-19: a finished job's notice waited only for the queue to empty. No turn is coming to flush it,
            # so the removal that empties the queue delivers it now, as job_finished does with an empty queue.
            for waiting_row in followup_waiting.pop(thread, []):
                job_finished(waiting_row)
        return {"removed": True}

    @app.post("/api/threads/{thread}/queue/steer")
    async def steer_queued(thread: str, request: Request) -> dict[str, bool]:
        """Add one queued message to the running reply at its next step, without stopping it."""
        authorize(request)
        identifier = (await body(request)).get("id")
        if not isinstance(identifier, str):
            raise HTTPException(400, "Choose a queued message")
        return steer_queued_message(thread, identifier)

    def steer_queued_message(thread: str, identifier: str) -> dict[str, bool]:
        """The PC's Steer, and the phone's (remote_control.py, 1.1.8): each refusal keyed, with a
        code the phone words itself."""
        store.thread(thread)
        if not any(item["id"] == identifier for item in message_queue.view(thread)["items"]):
            raise coded(
                i18n.error(
                    StateError,
                    "steer.gone",
                    "Queued message already sent or unavailable in this conversation",
                ),
                "queue_gone",
            )
        running = thread in deciding or (thread in jobs and not jobs[thread].done())
        if not running:
            raise coded(
                i18n.error(
                    StateError,
                    "steer.not_running",
                    "No reply is running. Use Send now for this message.",
                ),
                "not_running",
            )
        if thread in manager.direct_running:
            if coding is not None and steerable(thread, identifier):
                # OCSTEER (1.1.70; the owner: "Add the steering feature too"): OpenCode 2.4.4 takes it into the running
                # prompt, which goes on (code_steer); an OpenCode that can't falls back to CODESTEER's way there.
                with contextlib.suppress(RuntimeError):
                    asyncio.get_running_loop().create_task(code_steer(thread, identifier))
                    return {"steered": True}
            # CODESTEER (1.1.53; the owner: "Steer doesn't work in code"): OpenCode reads no message mid-prompt, so a
            # steer ends its running prompt (session/cancel, never a Stop: the turn finishes, what it did stays in its
            # session) and this message is the very next one sent to it, in the same session (work: code_steers).
            message_queue.steer(thread, identifier)
            # 1.1.71 (the 1.1.70 review): a second steer before the prompt ends keeps the first one's place; it goes
            # after it, in the queue's order (release_steered), never ahead of it.
            code_steers.setdefault(thread, identifier)
            if coding is not None:
                with contextlib.suppress(RuntimeError):
                    asyncio.get_running_loop().create_task(coding.interrupt(thread))
            return {"steered": True}
        if camera_reacting(thread):
            # A camera reaction's turn has no tools (the review's L6): the person's message starts its own turn next.
            raise coded(
                i18n.error(
                    StateError,
                    "steer.camera",
                    "The companion is reacting to the camera. Your message goes right after it.",
                ),
                "steer_camera",
            )
        if room_records.involved(
            store, thread
        ):  # A steer would end the room's round (room_records).
            raise coded(
                i18n.error(
                    StateError,
                    "steer.room",
                    "Steering isn't available in a room. Wait for this reply, then send.",
                ),
                "steer_room",
            )
        message_queue.steer(thread, identifier)
        with contextlib.suppress(RuntimeError):  # A caller with no running loop: it joins at the next step, as before.
            if thread not in steer_watches or steer_watches[thread].done():
                steer_watches[thread] = asyncio.get_running_loop().create_task(steer_watch(thread))
        return {"steered": True}

    steer_watches: dict[str, asyncio.Task[None]] = {}
    code_steers: dict[str, str] = {}  # CODESTEER: a Code conversation's steered message, sent next (work).

    def steerable(thread: str, identifier: str) -> bool:
        """OCSTEER: a queued message OpenCode can take into its running prompt as it is: plain words, not a command
        (those go as their own prompt), no deep research, and the running turn's own route (a plan stays a plan, a chat
        question stays a chat answer)."""
        item = next((item for item in message_queue.view(thread)["items"] if item["id"] == identifier), None)
        if item is None or not isinstance(item.get("text"), str) or not item["text"].strip():
            return False
        if item["text"].lstrip().startswith("/") or item.get("research") == "deep":
            return False
        return item.get("route") == manager.newest_message(thread).get("route")

    async def code_steer(thread: str, identifier: str) -> None:
        """OCSTEER (1.1.70): the message leaves the queue first, so a turn that ends meanwhile never sends it again; offered
        to OpenCode's running prompt (coding.steer); taken: saved as the person's steered message (joined, as a Chat steer
        is). Not taken: first in the queue again, marked, and CODESTEER's way: its prompt ends and it goes next, or, if
        no prompt runs any more, it starts its own turn now."""
        try:
            item = message_queue.take(thread, identifier)
        except StateError:
            return
        if item is None:
            return
        taken = False
        try:
            taken = await coding.steer(thread, item["text"])
        except Exception:  # Any failure keeps the message: CODESTEER's way below.
            taken = False
        if taken:
            try:
                with store.batch():
                    joined(thread, [item])
            except (StateError, OSError):
                pass  # joined put it back first in the queue: the person sees it there, nothing is lost.
            return
        with contextlib.suppress(StateError):
            message_queue.put_back(thread, [item])
            message_queue.steer(thread, identifier)
        if thread in manager.direct_running:
            code_steers.setdefault(thread, identifier)  # Before the cancel, as CODESTEER sets it (an earlier one keeps its place).
            if await coding.interrupt(thread):
                return
            if code_steers.get(thread) == identifier:
                code_steers.pop(thread, None)
        # The prompt it was meant for has ended: it is the queue's next message, sent now as Send now sends it.
        with contextlib.suppress(StateError, HTTPException):
            message_queue.release_steered(thread)
            if not (thread in jobs and not jobs[thread].done()):
                await resume_with_picture(thread, identifier)

    async def steer_watch(thread: str) -> None:
        """1.1.40 (the owner: "sending a message to companion while its also talking is on the steer feature basically
        does not work"): a reply that is writing its words takes no next step, so a steered message waited for its end.
        While one waits, a reply whose words are still coming, with no tool call being written, is stopped where it is
        (its words kept, as Stop keeps them) and the message is sent at once (send_queued_now_op). A tool running between
        steps: it joins at the next step, as before. Ends with the turn, or once nothing steered waits."""
        before = manager.live_text(thread)
        while not lifecycle.closing:
            await asyncio.sleep(STEER_LOOK)
            task = jobs.get(thread)
            if task is None or task.done():
                return  # The turn ended: the queue sends it next.
            try:
                waiting = [item for item in message_queue.view(thread)["items"] if item.get("steer") is True]
            except StateError:
                return
            if not waiting:
                return  # Taken at the reply's next step.
            now = manager.live_text(thread)
            if now and now != before and not manager.live_tool(thread) and thread not in manager.direct_running:
                with contextlib.suppress(StateError, HTTPException):
                    await send_queued_now_op(thread, waiting[0]["id"], steer=True)
                return
            before = now

    steer_cuts: set[str] = set()  # 1.1.67 (CH67-02): chats whose reply a Steer is ending now (work says no "Stopped").

    @app.post("/api/threads/{thread}/queue/resume")
    async def resume_queued(thread: str, request: Request) -> dict[str, bool]:
        authorize(request)
        if (await body(request)).get("confirm") is not True:
            raise HTTPException(400, "Explicit queue resume required")
        return await resume_with_picture(thread)

    def has_pending(thread: str) -> bool:
        with store.db() as db:
            pending = db.execute(
                "SELECT 1 FROM specialist_handles WHERE thread_id=? AND kind='browser_approval'",
                (thread,),
            ).fetchone()
        return bool(
            pending
            or (coding and coding.pending_for(thread))
            or (domains and domains.pending(thread))
            or (desktop and desktop.pending(thread))
        )

    def approval_open(thread: str) -> bool:
        """Whether a card in this conversation can still be answered: has_pending's services, or
        any approval row still pending and not expired (a tool none of them owns, such as a
        router-level MCP call). The agent and automation runners end a run on False only. A
        conversation moved to Trash has none: the services' pending() raise for it, which would
        stop every runner's tick (review 426)."""
        try:
            if has_pending(thread):
                return True
        except StateError:
            return False
        with store.db() as db:
            row = db.execute(
                "SELECT 1 FROM calls WHERE thread_id=? AND state='pending' AND expires>? LIMIT 1",
                (thread, time.time()),
            ).fetchone()
        return row is not None

    def ready_to_redo(thread: str, event: Any = None) -> None:
        # A redo (Regenerate, Edit) is judged by its own message; without one, by the turn that
        # starts now.
        check_capacity(thread, None if event is None else choice_of(thread, event))
        if message_queue.view(thread)["items"]:
            raise StateError("Send or remove the queued messages first")
        if has_pending(thread):
            raise StateError("Resolve the pending approval first")

    def model_ready(
        thread: str, event: Any = None, *, choice: dict[str, Any] | None = None
    ) -> None:
        """Regenerate, Edit, Continue and Resume, like Send: a local conversation needs a loaded
        model, refused before anything changes (bug hunt, 2026-10-21: Edit had already removed
        the later replies when the turn failed with "capacity could not be verified"). A message
        that goes straight to OpenCode Zen needs none (local_turn): its choice is the redone
        message's (``event``), or the queued message's (``choice``)."""
        if choice is None and event is not None:
            choice = choice_of(thread, event)
        if not local_turn(thread, choice):
            return  # A cloud conversation, or OpenCode Zen, needs no local model.
        listening = getattr(models, "listening", None)
        if callable(listening) and listening() is False:
            raise StateError(
                "No model is loaded yet. Load one from the model picker at the top, then try again."
            )

    def ready_to_copy(thread: str) -> None:
        """Duplicate (chat_web) copies a conversation as it is saved: not while a reply is being
        written, messages wait in its queue or an approval waits (batch 263)."""
        if thread in deciding or (thread in jobs and not jobs[thread].done()):
            raise StateError("Wait for the reply to finish, then duplicate this conversation")
        if message_queue.view(thread)["items"]:
            raise StateError("Send or remove the queued messages first")
        if has_pending(thread):
            raise StateError("Resolve the pending approval first")

    def resume_queue(
        thread: str, *, phone: bool = False, identifier: str | None = None, picture: dict[str, Any] | None = None
    ) -> dict[str, bool]:
        # Send now may have awaited a stopping reply after its request was authorized:
        # recheck the Quit boundary before promoting anything.
        if lifecycle.closing:
            raise HTTPException(423, "Foldmate is quitting")
        queued = queued_choice(thread, identifier)
        if not phone and queued is not None and first_model_coming(thread, queued):
            # FIRSTQUESTION: Resume or Send now while the first model is still on its way (after a restart, say) is the
            # person's word to send it then.
            message_queue.pause(thread, FIRST_MODEL)
            return {"started": False}
        check_capacity(thread, queued)
        model_ready(thread, choice=queued)
        if has_pending(thread):
            raise i18n.error(
                StateError,
                "error.approval_before_queue",
                "An approval is waiting. Answer it first, then the queued messages can go on.",
            )
        if isinstance(store, EncryptedStore):
            store.require_turn_space()
        if phone:  # PHONETURN (1.1.68): the phone that resumes (or sends now) starts this turn.
            first = identifier or next(iter(message_queue.view(thread)["items"]), {}).get("id")
            phone_started(thread, first)
        if not message_queue.advance(thread, resume=True, phone=phone, identifier=identifier, picture=picture):
            raise i18n.error(StateError, "error.queue_empty", "No messages are waiting any more.")
        # advance already saved the message and the running marker in one write; start()
        # would write the same marker and encrypt the whole profile a second time.
        runtime_notices.pop(thread, None)
        launch_work(thread)
        return {"started": True}

    def send_first_question(thread: str) -> None:
        """FIRSTQUESTION (1.1.77): one chat's waiting messages, now that a model is here. The first one's turn starts and
        the rest follow it as any queue does. A chat that closed, or was given a cloud model meanwhile, keeps its words:
        they wait for the person."""
        if locks.closed(store, thread) or queued_companion_closed(thread):
            pause_queue(thread, "Locked. Open it to resume.")
        elif not local_turn(thread, queued_choice(thread, None)):
            pause_queue(thread, "Review the last result or approval before resuming.")
        else:
            resume_queue(thread)

    async def send_first_questions() -> None:
        """Every chat whose queue waits for the first model, each once: advance() takes a message and clears the reason in
        one write. More chats than can work at once (check_capacity) wait their turn here."""
        while not lifecycle.closing:
            while models.busy and not lifecycle.closing:  # The load that made this call is just ending.
                await asyncio.sleep(0.05)
            for thread in message_queue.for_first_model():
                try:
                    send_first_question(thread)
                except HTTPException as exc:
                    if exc.status_code != 429:
                        pause_queue(thread, "Review the last result or approval before resuming.")
                except (StateError, OSError):
                    if getattr(models, "listening", lambda: None)() is False:
                        return  # Ejected again: the next model that loads takes them.
                    pause_queue(thread, "Review the last result or approval before resuming.")
            if not message_queue.for_first_model():
                return
            await asyncio.sleep(1)

    first_questions: list[asyncio.Task[None]] = []

    def model_is_here(_name: str = "") -> None:
        """A model loaded, the first run's own or one the person chose by hand: the waiting messages go to it."""
        if first_questions and not first_questions[0].done():
            return
        if lifecycle.closing or not message_queue.for_first_model():
            return
        first_questions[:] = [asyncio.get_running_loop().create_task(send_first_questions())]
        lifecycle.track(first_questions[0])

    if isinstance(getattr(models, "loaded_listeners", None), list):
        models.loaded_listeners.append(model_is_here)

    @app.post("/api/threads/{thread}/stop")
    async def stop(thread: str, request: Request) -> dict[str, Any]:
        authorize(request)
        try:
            data = await body(request)
        except HTTPException:  # Stop never fails for its body.
            data = {}
        if data.get("back") is not True:
            return stop_thread(thread)
        return await stop_and_take_back(thread, data.get("files") is True)

    async def stop_and_take_back(thread: str, files: bool) -> dict[str, Any]:
        """Stop, and the message leaves the chat when its reply had nothing to show yet (take_back.py): {"back": {"event",
        "text"}}, for the page's message box. ``files``: the page still holds what was attached; without them a message
        with files stays."""
        task, begun = jobs.get(thread), started_by.get(thread)
        shown = bool(manager.live_text(thread) or manager.live_thinking(thread) or manager.live_tool(thread))
        stopped = stop_thread(thread)
        if task is None or task.done() or begun is None or shown or store.goal_state(thread):
            return stopped
        await asyncio.wait({task}, timeout=take_back.WAIT_SECONDS)
        if not task.done() or jobs.get(thread, task) is not task or thread in deciding or thread in manager.kept_stop - manager.code_stopped:
            return stopped
        try:
            back = taken_back(thread, begun, files=files)
        except (StateError, OSError):
            back = None  # It stays in the chat, stopped.
        return stopped | ({"back": back} if back is not None else {})

    def taken_back(thread: str, event: int, *, files: bool) -> dict[str, Any] | None:
        coded = manager.codes_directly(thread)
        if room_records.involved(store, thread) or characters.voice_of(store, store.thread(thread)["bot_id"]) is not None:
            return None
        if thread in manager.dispatched and not coded:
            return None
        found = take_back.alone(store, thread, event, NOTHING_CHANGED)
        if found is None:
            return None
        message = found.message
        if any(message.get(key) for key in take_back.FILES) and not files:
            return None
        # OpenCode keeps what it was asked in its own session: a first task's session goes with it, and a later one's
        # message stays (its session holds everything before it; Edit and resend is there for that).
        if coded and (coding is None or not found.first or not coding.forget_first(thread)):
            return None
        with store.batch():
            if coded:
                take_back.forget_start(store, thread, found)
            held = chat_web.delete_events(store, thread, found.events)
            if documents is not None and message.get("documents"):
                documents.release(thread, [item.get("id") for item in message["documents"]])
        started_by.pop(thread, None)
        if found.first:
            emptied.add(thread)
        remove_images(thread, held["images"])  # The page uploads its pictures again.
        remeasure(thread)
        return {"event": event, "text": message["text"], "rewrites": rewrote(thread)}

    def stop_thread(thread: str) -> dict[str, bool]:
        store.thread(thread)
        if desktop is not None:
            desktop.person_hands_back(thread)  # Taken over: Stop ends that with the task.
            desktop.command_jobs.stop_thread_now(thread)  # Its managed PC command jobs too.
            command_admin.stop(desktop, thread)  # And an administrator command, or Windows' prompt for one.
            desktop.end_task(thread)  # W539: Stop ends an allowed task.
        stops[thread] = stops.get(thread, 0) + 1  # An approved action running now sees it (283).
        # Cancel first: a queue or approval write that fails (a full or locked profile) must
        # never leave the turn running, Ctrl+Alt+Esc included (bug hunt, 2026-10-21). Nothing
        # awaits in between, so the queue is paused before the cancelled turn can finish.
        if thread in jobs:
            jobs[thread].cancel()
        pause_queue(thread, "Stopped. Review the last result before resuming.")
        # 1.1.64 (BUG2-09): Stop pauses a /goal too (code_goal: a stop ends its prompts), so the next reply sends no
        # "Keep working toward the goal" prompt under a strip still reading "Pursuing goal"; Resume on the strip goes on.
        with contextlib.suppress(StateError, OSError):
            goal = store.goal_state(thread)
            if isinstance(goal, dict) and not goal.get("paused") and not goal.get("met"):
                store.set_goal_state(thread, goal | {"paused": True})
        try:
            withdraw_approvals(thread)
        except (StateError, OSError):
            runtime_notices[thread] = (
                "Waiting approvals could not be withdrawn. Nothing more runs from this turn; "
                "review them before approving."
            )
        return {"stop_requested": True}

    def withdraw_approvals(thread: str) -> None:
        """Stop ends the turn's waiting approvals too, so approving one later can't restart what
        was stopped (Inspector's computer-use audit, B2). Coding withdraws its own on cancel."""
        withdrawn = 0
        for service in (desktop, domains):
            for call in service.pending(thread) if service is not None else []:
                try:
                    store.decide(thread, call, approve=False)
                except StateError:
                    continue  # Decided or expired meanwhile.
                withdrawn += 1
        for call in fusion_pending(thread):  # Fusion's ask_cloud cards: a later Send sends nothing.
            try:
                store.decide(thread, call, approve=False)
            except StateError:
                continue
            withdrawn += 1
        with store.db() as db:
            handles = [
                row[0]
                for row in db.execute(
                    "SELECT handle FROM specialist_handles WHERE kind='browser_approval' "
                    "AND thread_id=?",
                    (thread,),
                )
            ]
        for handle in handles:  # Without its handle, a browser card can't be approved here.
            forget_browser_approval(thread, handle)
            withdrawn += 1
        if withdrawn:
            withdrawn_said = (
                i18n.text(
                    "notice.approval_withdrawn",
                    "Stopped: {count} waiting approval withdrawn.",
                    count=withdrawn,
                )
                if withdrawn == 1
                else i18n.text(
                    "notice.approvals_withdrawn",
                    "Stopped: {count} waiting approvals withdrawn.",
                    count=withdrawn,
                )
            )
            store.append(
                thread,
                "notice",
                {
                    "text": withdrawn_said.text,
                    "key": withdrawn_said.key,
                    "vars": dict(withdrawn_said.vars),
                },
            )

    @app.post("/api/bots/{bot}/memory")
    async def memory(bot: str, request: Request) -> dict[str, bool]:
        authorize(request)
        if bot in deleting_bots:
            raise refusals.Refused(
                409,
                i18n.text("error.bot_going", "This bot is being deleted, so it can't be used any more."),
            )
        text = (await body(request)).get("text")
        if not isinstance(text, str):
            raise HTTPException(400, "Memory must be text")
        store.set_memory(bot, text)
        prewarm.bot_changed(bot)  # Its new chats start differently now (round 06).
        return {"saved": True}

    # ---- Memory (XMEM, 2026-10-29; MEMORY, 2026-10-30): what every bot remembers, in every
    # mode. About you joined it (shared_memory.merge_about); one switch turns all memory off.
    def shared_view() -> dict[str, Any]:
        return {
            "text": shared_memory.text(store),
            "limit": shared_memory.MAX_CHARS,
            "undoable": shared_memory.undoable(store),
            "quick": shared_memory.quick(store),
            "auto": shared_memory.auto(store),
            "on": shared_memory.on(store),
        }

    @app.get("/api/shared-memory")
    async def get_shared_memory(request: Request) -> dict[str, Any]:
        authorize(request)
        return shared_view()

    @app.post("/api/shared-memory")
    async def set_shared_memory(request: Request) -> dict[str, Any]:
        """The person's edit of the text, one line more ("add": words marked in a reply), the Lens and Assist switch ("quick"),
        saving without a card ("auto", MEMAUTO) or memory's own switch ("on"): one per call."""
        authorize(request)
        data = await body(request)
        if "add" in data:
            fact = data.get("add")
            if not isinstance(fact, str) or not 3 <= len(fact.strip()) <= 300:
                raise refusals.Refused(400, i18n.text("error.memory_length", "Write a memory of 3 to 300 characters."))
            before = shared_memory.text(store)
            added = shared_memory.add(store, fact) != before
            if added:
                prewarm.bot_changed(None)
            return shared_view() | {"added": added}
        if "quick" in data:
            shared_memory.set_quick(store, data.get("quick"))
        elif "auto" in data:
            shared_memory.set_auto(store, data.get("auto"))
        elif "on" in data:
            shared_memory.set_on(store, data.get("on"))
            prewarm.bot_changed(None)  # Every bot's new chats start differently now.
        else:
            shared_memory.save(store, data.get("text"), data.get("base"))
            prewarm.bot_changed(None)
        return shared_view()

    @app.post("/api/shared-memory/undo")
    async def undo_shared_memory(request: Request) -> dict[str, Any]:
        authorize(request)
        shared_memory.restore(store)
        prewarm.bot_changed(None)
        return shared_view()

    # ---- Saved prompts (PROMPTLIB, 2026-10-25): reusable text for the message box, by "/" ----
    @app.get("/api/prompts")
    async def list_prompts(request: Request) -> dict[str, Any]:
        authorize(request)
        return {"prompts": saved_prompts.prompts(store), "limit": saved_prompts.MAX_PROMPTS}

    @app.post("/api/prompts")
    async def save_prompt(request: Request) -> dict[str, Any]:
        """A new prompt, or the one with this id edited: {id?, title, text}. Returns the list."""
        authorize(request)
        data = await body(request)
        found = saved_prompts.save(store, data.get("id"), data.get("title"), data.get("text"))
        return {"prompts": found}

    @app.post("/api/prompts/{identifier}/delete")
    async def delete_prompt(identifier: str, request: Request) -> dict[str, Any]:
        authorize(request)
        return {"prompts": saved_prompts.delete(store, identifier)}

    @app.post("/api/bots/{bot}/memory/undo")
    async def memory_undo(bot: str, request: Request) -> dict[str, Any]:
        """Back to the bot's earlier memory text (Store.restore_memory); the text it replaces can be
        undone too."""
        authorize(request)
        if bot in deleting_bots:
            raise refusals.Refused(
                409,
                i18n.text("error.bot_going", "This bot is being deleted, so it can't be used any more."),
            )
        text = store.restore_memory(bot)
        prewarm.bot_changed(bot)  # Its new chats start differently now (round 06).
        return {"restored": True, "text": text}

    @app.post("/api/bots/{bot}/duplicate")
    async def duplicate_bot(bot: str, request: Request) -> dict[str, Any]:
        """A copy of the bot (bot_copy.py): it starts like this one, with its own copies of its
        knowledge files. Never its chats, folder, coding, cloud link, agents or automations."""
        authorize(request)
        if bot in deleting_bots:
            raise refusals.Refused(
                409,
                i18n.text("error.bot_going", "This bot is being deleted, so it can't be used any more."),
            )
        wanted = len(await asyncio.to_thread(documents.knowledge, bot)) if documents is not None else 0
        new_id = await asyncio.to_thread(bot_copy.duplicate, store, bot, documents=documents)
        copied = 0
        if documents is not None:
            copied = len(await asyncio.to_thread(documents.knowledge, new_id))
            if copied:  # Its passages' index is built now, not in a turn.
                await asyncio.to_thread(documents.knowledge_pool, new_id)
        prewarm.bot_changed(new_id)  # Its new chats start differently now (round 06).
        return {"bot": new_id, "knowledge": copied, "skipped": max(0, wanted - copied)}

    @app.get("/api/threads/{thread}/export")
    async def export(thread: str, request: Request) -> JSONResponse:
        authorize(request)
        temporary_chats.refuse(store, thread, "exported")
        handoff = store.handoff(thread)
        # Review 4 (R4-2): a closed companion's room replies and the index's quotes of them stay out.
        handoff["summary"] = context_index.shown_summary(store, thread, handoff["summary"])
        shut = locks.closed_companions(store)
        handoff = handoff_withheld(thread, handoff, shut)
        with store.db() as db:
            events = [
                dict(r) | {"body": locks.withheld_event(r["kind"], json.loads(r["body"]), shut)}
                for r in db.execute("SELECT * FROM events WHERE thread_id=? ORDER BY id", (thread,))
            ]
            calls = [
                dict(r)
                | {
                    "args": json.loads(r["args"]),
                    "result": json.loads(r["result"]) if r["result"] else None,
                }
                for r in db.execute(
                    "SELECT * FROM calls WHERE thread_id=? ORDER BY created", (thread,)
                )
            ]
        held = locks.shut_calls(store, thread, shut)  # Review 4 (steps): its room calls stay out of the export.
        calls = [call for call in calls if str(call["id"]) not in held]
        return JSONResponse(
            {
                "handoff": handoff,
                "events": events,
                "calls": calls,
                "includes_coding_session_backup": False,
                "includes_screenshot_pixels": False,
            },
            headers=chat_web.attachment(chat_web.export_name(store, thread, ".json")),
        )

    @app.post("/api/threads/{thread}/delete")
    async def delete(thread: str, request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        if data.get("confirm") is not True:
            raise HTTPException(400, "Explicit deletion confirmation required")
        store.thread(thread)
        if (
            thread in deciding
            or (thread in jobs and not jobs[thread].done())
            or (desktop is not None and desktop.command_jobs.active(thread=thread))
        ):
            raise HTTPException(409, "Stop this thread before deleting")
        # Deleting moves the conversation to Trash for 30 days (bot_shell/trash.py);
        # "forever" (Storage & cleanup) skips it.
        forever = (
            data.get("forever") is True
            or not isinstance(store, EncryptedStore)
            or temporary_chats.temporary(store, thread)  # Never to Trash (TEMPCHAT).
        )
        moved: dict[str, Any] = {}
        deciding.add(thread)
        if getattr(app.state, "sandbox", None) is not None:
            app.state.sandbox.forget(thread)  # RUNCODE (1.1.59): its held files go with it, at once.
        try:
            await close_thread_browser(thread)
            if forever:
                with store.db() as db:
                    retention.delete_thread_records(db, thread)
            else:
                try:  # Deleting is cleanup, so it may use the recovery reserve.
                    with store.maintenance(), store.db() as db:  # type: ignore[attr-defined]
                        moved = retention.move_to_trash(db, thread)
                except StorageQuotaError:
                    raise StateError(
                        "Chat storage is too full to keep this conversation in Trash. Empty the Trash, or delete it for good in Storage & cleanup, then try again."
                    ) from None
            runtime_notices.pop(thread, None)
            cleanup = retention.cleanup()
        finally:
            deciding.discard(thread)
        await tidy_toasts("remove", thread)  # Its notification leaves Windows' history too.
        if forever:
            return {"deleted": True, "cleanup": cleanup}
        return {"deleted": True, "trashed": True, "title": moved["title"], "cleanup": cleanup}

    async def close_thread_browser(*threads: str) -> None:
        """The browser sessions of chats about to go are closed first. 1.1.77: that never keeps a chat from being
        deleted, and never starts the web service. A session the service no longer holds is only forgotten; the others
        are asked to close for BROWSER_CLOSE_WAIT seconds in all, and one that doesn't ends by itself (it is idle)."""
        with store.db() as db:
            handles = [
                (thread, str(row[0]))
                for thread in threads
                for row in db.execute(
                    "SELECT handle FROM specialist_handles WHERE thread_id=? AND kind='browser_session'",
                    (thread,),
                )
            ]
        if not handles:
            return
        if engine_idle.web_gone():
            with contextlib.suppress(StateError):  # Storage is full: deleting is what makes room (their chat's records go).
                store.drop_handles("browser_session", [handle for _, handle in handles])
            return
        close = router.tools.get("browser_close")
        if close is None:
            return
        try:
            # bounded_wait: a start of the engine already under way goes on when this stops waiting for it.
            with engine_idle.bounded_wait():
                async with asyncio.timeout(BROWSER_CLOSE_WAIT):
                    for thread, handle in handles:
                        with contextlib.suppress(Exception):
                            await close.handler(thread, {"session": handle})
        except TimeoutError:
            pass

    @app.get("/api/storage")
    async def storage(request: Request, before: int = 2**63 - 1) -> dict[str, Any]:
        authorize(request)
        result = retention.report(before)
        active = {thread for thread, task in jobs.items() if not task.done()} | deciding
        if coding and coding.active_thread:
            active.add(coding.active_thread)
        running = desktop.command_jobs.active_owners() if desktop is not None else set()
        active |= {thread for thread, _ in running}  # A managed PC command job is work too.
        result["active_threads"] = sorted(active)
        if isinstance(result.get("threads"), list):  # LOCKS: no closed locked chat's title.
            result["threads"] = locks.hide_titles(store, result["threads"])
        result["active_bots"] = sorted(
            {store.thread(thread)["bot_id"] for thread in active}
            # A room member answering now is busy too (Rooms): it can't be deleted mid-turn.
            | {speaking["id"] for speaking in manager.live_speaker.values()}
            | {bot for _, bot in running}
        )
        try:
            result["images"] = images.usage() if images else None
        except (OSError, StateError):  # Pictures that can't be counted: the page shows the rest without their line.
            result["images"] = None
        # Document files, counted from their records (STORAGEDOCS); none when the service is off.
        service = retention.document_service()
        result["documents"] = service.storage() if service is not None else None
        # C3: locked Imagine folders' sealed files, as one line with no folder's name or count (imagine_locks.py).
        from bot_shell import imagine_locks

        result["imagine_locked"] = await asyncio.to_thread(imagine_locks.usage, getattr(app.state, "imagine", None))
        # The drive holding the profile: pictures and documents have no quota, only its free-space floor.
        result["drive"] = await asyncio.to_thread(disk_floor.space, store.path.parent)
        return result

    @app.post("/api/storage/reclaim")
    async def reclaim(request: Request) -> dict[str, Any]:
        authorize(request)
        if (
            not isinstance(store, EncryptedStore)
            or (await body(request)).get("confirm") is not True
        ):
            raise HTTPException(400, "Confirm local storage maintenance")
        if (
            any(not task.done() for task in jobs.values())
            or deciding
            or deleting_bots
            or (coding and coding.active_thread)
            or (desktop is not None and desktop.command_jobs.active())
        ):
            raise refusals.Refused(
                409,
                i18n.text(
                    "error.storage_stop_first",
                    "Foldmate is still working. Let it finish or stop it, then reclaim the unused space.",
                ),
            )
        with store.maintenance():
            cleanup = retention.cleanup()
        return {"chat": store.reclaim(), "cleanup": cleanup}

    # F (GROKPS1): kept PC command output, from Your data. Never shown in a conversation.
    @app.get("/api/command-output")
    async def command_output_state(request: Request) -> dict[str, Any]:
        authorize(request)
        return {"keep": not command_log.off(store)} | command_log.usage(store)

    @app.post("/api/command-output/keep")
    async def command_output_keep(request: Request) -> dict[str, Any]:
        authorize(request)
        keep = (await body(request)).get("keep")
        if type(keep) is not bool:
            raise HTTPException(400, "Choose keep true or false")
        zero_retention.keep_output(store, keep)  # ZDR1 (1.1.68): never kept again while Zero data retention is on.
        await asyncio.to_thread(command_log.set_off, store, not keep)  # Files may go too (F2).
        return {"keep": keep}

    @app.post("/api/command-output/delete")
    async def command_output_delete(request: Request) -> dict[str, Any]:
        authorize(request)
        if (await body(request)).get("confirm") is not True:
            raise HTTPException(400, "Confirm deleting all kept command output")
        return {"deleted": await asyncio.to_thread(command_log.delete_all, store)}

    @app.get("/api/bots/{bot}/rooms")
    async def bot_rooms(bot: str, request: Request) -> dict[str, int]:
        """What deleting this bot does to rooms, for its confirmation (Rooms): the rooms it
        started go with its conversations, other bots' replies in them too; the rooms it is a
        member of lose it, and its replies there stay."""
        authorize(request)
        store.bot(bot)
        owned = replies = member_of = 0
        with store.db() as db:
            rows = db.execute(
                "SELECT t.id,t.bot_id,m.value FROM shell_meta m JOIN threads t "
                "ON t.id=substr(m.key,6) WHERE m.key LIKE 'room:%'"
            ).fetchall()
            for thread, owner, value in rows:
                room = room_records.parse(value, owner)
                if owner == bot:
                    owned += 1
                    replies += db.execute(
                        "SELECT COUNT(*) FROM events WHERE thread_id=? AND kind='assistant' "
                        "AND COALESCE(json_extract(body,'$.author_bot'),?)<>?",
                        (thread, bot, bot),
                    ).fetchone()[0]
                elif room is not None and bot in room.members:
                    member_of += 1
        return {"rooms": owned, "replies": replies, "member_of": member_of}

    @app.post("/api/bots/{bot}/delete")
    async def delete_bot(bot: str, request: Request) -> dict[str, Any]:
        authorize(request)
        if not isinstance(store, EncryptedStore):
            raise StateError("Storage controls require the encrypted desktop host")
        return await delete_bot_now(bot, await body(request))

    async def delete_bot_now(
        bot: str, data: Any, closed: Callable[[str], bool] | None = None
    ) -> dict[str, Any]:
        """A bot's delete, with every check of its route (1.1.23: the phone's character delete runs this too).
        ``closed``: whether one of its locked chats is closed for whoever asks; by default the PC's openings
        (1.1.67, PL67-01: a phone's delete passes its own, so the PC's opening never lets a phone delete it)."""
        if not isinstance(store, EncryptedStore):
            raise StateError("Storage controls require the encrypted desktop host")
        if not isinstance(data, dict):
            raise HTTPException(400, "Invalid request")
        saved = store.bot(bot)
        if (
            data.get("confirm_name") != saved["name"]
            or data.get("delete_saved_sessions") is not True
        ):
            raise HTTPException(
                400,
                "Type the exact bot name and explicitly confirm deletion of its saved coding sessions",
            )
        if bot in deleting_bots:
            raise refusals.Refused(
                409,
                i18n.text("error.bot_going", "This bot is being deleted, so it can't be used any more."),
            )
        with store.db() as db:
            threads = [
                row[0] for row in db.execute("SELECT id FROM threads WHERE bot_id=?", (bot,))
            ]
        if bot_at_work(bot, threads):
            raise refusals.Refused(
                409,
                i18n.text("error.bot_delete_stop", "This bot is still working. Stop it, then delete it."),
            )
        from bot_shell import trash  # Here: Trash's records of this bot's chats (LOCKS below).

        with store.db() as db:
            trashed = trash.identifiers(db, trash.OWNED, bot)
        is_closed = closed if closed is not None else (lambda thread: locks.closed(store, thread))
        shut = [thread for thread in threads + trashed if is_closed(thread)]
        if shut:  # LOCKS: a bot's closed locked chats (own, or in a closed folder) are opened first.
            raise refusals.Refused(
                409,
                i18n.text(
                    "error.bot_delete_locked",
                    "This bot has locked chats ({count}). Open them with the password for your chats first, then delete the bot.",
                    count=len(shut),
                ),
            )
        deleting_bots.add(bot)
        try:
            if domains:
                if domains.working():
                    raise i18n.error(
                        StateError,
                        "error.bot_delete_connection",
                        "A connection is still working. Let it finish, then delete the bot.",
                    )
                domains.require_ready()
            if coding is not None:
                with store.db() as db:
                    projects = [
                        row[0]
                        for row in db.execute("SELECT id FROM projects WHERE bot_id=?", (bot,))
                    ]
                for project in projects:
                    await coding.release(project)  # No kept-warm worker outlives its bot.
            await close_thread_browser(*threads)
            # A deleted project's Run page ends with it (project_run_web.py).
            from bot_shell import project_run_web

            await project_run_web.forget(getattr(app.state, "browser_native", None), bot)
            if domains:  # 1.1.77: last before its records, so a delete that failed above leaves its connections as they were.
                if domains.busy.locked():
                    raise i18n.error(
                        StateError,
                        "error.bot_delete_connection",
                        "A connection is still working. Let it finish, then delete the bot.",
                    )
                domains.delete_bot(bot)
            with store.maintenance() if isinstance(store, EncryptedStore) else nullcontext():
                intent = retention.delete_bot_records(bot)
                cleanup = retention.cleanup()
            if remote is not None:
                with contextlib.suppress(OSError, StateError):  # The bot is gone either way.
                    remote.remove_bot(bot)
            for thread in threads:
                runtime_notices.pop(thread, None)
            if threads:  # Its conversations' notifications leave Windows' history.
                await tidy_toasts("clear")
            return {
                "deleted": True,
                "cleanup_id": intent,
                "cleanup": cleanup,
                "project_files_kept": True,
                "cookies_kept": True,
            }
        finally:
            deleting_bots.discard(bot)

    async def browser_review(thread: str, approval: str) -> dict[str, Any]:
        store.require_handle(thread, "browser_approval", approval)
        await engine_idle.wake(browser=True)  # W624: the Browser review is a use of Foldmate's engine.
        try:
            async with httpx.AsyncClient(verify=loopback_http.tls(), trust_env=False, follow_redirects=False, timeout=10) as client:
                response = await client.post(
                    "http://127.0.0.1:8088/admin/browser/review",
                    json={"approval_id": approval},
                    headers={"Origin": "http://127.0.0.1:8088"},
                )
        except httpx.HTTPError as exc:  # 1.1.77: no answer: the step waits for another try, and the card says so.
            raise i18n.error_text(BrowserSilent, BROWSER_SILENT) from exc
        if response.status_code != 200:
            # 404 is the service saying "expired or already decided": nothing waits on it
            # now. Any other failure (a restart, an error) keeps it for another try.
            if response.status_code == 404:
                forget_browser_approval(thread, approval)
            raise i18n.error(StateError, "error.approval_gone", "This approval has expired or was already answered.")
        return dict(response.json())

    def forget_browser_approval(thread: str, approval: str) -> None:
        """A browser approval the service has decided (single-use) or let expire. Kept, it
        counted as pending forever: Redo stayed refused and a program's turn looked stuck."""
        with store.db() as db:
            db.execute(
                "DELETE FROM specialist_handles WHERE kind='browser_approval' AND handle=? "
                "AND thread_id=?",
                (approval, thread),
            )

    async def prune_browser_approvals(thread: str) -> None:
        """After a decision, approvals the service no longer holds are forgotten too: a
        continued action revokes its session's others (L-b), and a dead card must not count
        as pending (the fork's cross-feature review, 2026-10-01). browser_review forgets on 404."""
        with store.db() as db:
            handles = [
                row[0]
                for row in db.execute(
                    "SELECT handle FROM specialist_handles WHERE kind='browser_approval' "
                    "AND thread_id=? LIMIT 8",
                    (thread,),
                )
            ]
        for handle in handles:
            try:
                await browser_review(thread, handle)
            except (StateError, httpx.HTTPError, ValueError):
                continue

    @app.get("/api/threads/{thread}/browser-approvals/{approval}")
    async def review(thread: str, approval: str, request: Request) -> dict[str, Any]:
        authorize(request)
        data = await browser_review(thread, approval)
        with speakers.speaking(thread, opener(thread, approval)):  # A room's card names it.
            named = room_records.card_speaker(store, thread)
        return {"intent": data["intent"], "message": data["message"]} | named

    def opener(thread: str, approval: str) -> str:
        """The bot whose browser asked: a room member's (its side record), else the owner."""
        try:
            found = store.handle_speaker(thread, "browser_approval", approval)
        except StateError:
            found = None
        return found or str(store.thread(thread)["bot_id"])

    async def browser_decision(thread: str, approval: str, data: dict[str, Any]) -> None:
        """One browser decision, shared by the approval card and Full access. It's decided as
        the bot whose browser asked (Rooms): its continue call, its session, its record."""
        with speakers.speaking(thread, opener(thread, approval)):
            await browser_decide(thread, approval, data)

    def browser_denied(thread: str) -> None:
        browser_said = i18n.text(
            "notice.browser_denied", "Browser action denied. No action was executed."
        )
        store.append(
            thread,
            "notice",
            {
                "text": browser_said.text,
                "key": browser_said.key,
                "vars": dict(browser_said.vars),
            },
        )

    async def browser_decide(thread: str, approval: str, data: dict[str, Any]) -> None:
        """The decision itself; browser_decision runs it as the bot whose browser asked."""
        if data["approve"]:
            lockdown.refuse("browser")  # Local-only lockdown: denying still works.
        try:
            if not data["approve"] and engine_idle.web_gone():
                store.require_handle(thread, "browser_approval", approval)
                raise i18n.error_text(BrowserSilent, BROWSER_SILENT)  # Never started only to be told no.
            reviewed = await browser_review(thread, approval)
        except BrowserSilent:
            if data["approve"]:
                raise
            # 1.1.77: a step nobody approved never runs, so the denial counts without the private browser's answer.
            forget_browser_approval(thread, approval)
            browser_denied(thread)
            return
        if data["approve"] and reviewed["intent"].get("action") == "capture_screenshot":
            raise StateError("Use the explicit screenshot capture-and-save confirmation")
        private_form = reviewed["intent"].get("action") == "submit_form" and data["approve"]
        if "values" in data and not private_form:
            raise HTTPException(400, "Private entries only belong to a native form approval")
        # WALLETBROWSER (1.1.74): a sign-in field filled from the Wallet. Its value is looked up only now, sent with this
        # one request and never kept; a fill the Wallet can't make (locked, no login for this host) is denied, and the
        # model is told why, so the turn goes on.
        wallet_fill = reviewed["intent"].get("action") == "wallet_fill" and data["approve"]
        secret = handle = field = host = None
        if wallet_fill:
            try:
                secret, handle, field, host = wallet_browser.secret(wallet, reviewed["intent"])
            except StateError as exc:
                await browser_refuse_wallet(thread, approval, reviewed["csrf"], str(exc))
                return
        if private_form:
            form_said = i18n.text(
                "notice.form_submission_requested",
                "You approved sending the form. It isn't clear yet whether it went through; check the page before you send it again. What you entered isn't saved in this conversation.",
            )
            store.append(
                thread,
                "notice",
                {"text": form_said.text, "key": form_said.key, "vars": dict(form_said.vars)},
            )
        async with httpx.AsyncClient(
            verify=loopback_http.tls(), trust_env=False, follow_redirects=False, timeout=55 if private_form or wallet_fill else 10  # The browser's own step limit is 40.
        ) as client:
            if wallet_fill:
                try:
                    response = await client.post(
                        "http://127.0.0.1:8088/admin/browser/wallet-fill",
                        json={"approval_id": approval, "csrf": reviewed["csrf"], "secret": secret},
                        headers={"Origin": "http://127.0.0.1:8088"},
                    )
                finally:
                    secret = None  # Best-effort release, not a memory-erasure guarantee.
                if response.status_code != 200:
                    wallet_browser.audit(wallet, handle, field, host, "refused:page")
                    raise i18n.error(
                        StateError,
                        "error.wallet_fill_refused",
                        "The page didn't take what the Wallet filled in, and nothing was sent again. Check the page, then try once more.",
                    )
            elif private_form:
                response = await client.post(
                    "http://127.0.0.1:8088/admin/browser/submit-form",
                    json={
                        "approval_id": approval,
                        "csrf": reviewed["csrf"],
                        "values": data.get("values"),
                    },
                    headers={"Origin": "http://127.0.0.1:8088"},
                )
            else:
                response = await client.post(
                    "http://127.0.0.1:8088/admin/browser/decide",
                    data={
                        "approval_id": approval,
                        "csrf": reviewed["csrf"],
                        "decision": "approve" if data["approve"] else "deny",
                    },
                    headers={"Origin": "http://127.0.0.1:8088"},
                )
            if not wallet_fill and response.status_code != (200 if private_form else 303):
                raise StateError("The private browser didn't accept your answer. Answer again.")
        try:
            if data["approve"]:
                if wallet_fill:
                    if len(response.content) > 20000 or not isinstance(response.json(), dict):
                        raise i18n.error(
                            StateError,
                            "error.form_unsure",
                            "The form was filled in, but Foldmate couldn't read what the page answered. Look at the page before you try again.",
                        )
                    wallet_browser.audit(wallet, handle, field, host, "filled")
                    result = response.json()  # The browser's masked page: the value is never in it.
                elif private_form:
                    if len(response.content) > 20000 or not isinstance(response.json(), dict):
                        raise i18n.error(
                            StateError,
                            "error.form_unsure",
                            "The form was filled in, but Foldmate couldn't read what the page answered. Look at the page before you try again.",
                        )
                    # Persist only the browser's masked result, never the human values.
                    result = response.json()
                else:
                    # Needs the handle (router.browser_tools checks it), so it's forgotten after.
                    result = await router.dispatch(
                        thread, "browser_continue", {"approval_id": approval}
                    )
                store.append(
                    thread,
                    "specialist",
                    {
                        "tool": "browser_wallet_fill" if wallet_fill else "browser_form" if private_form else "browser_continue",
                        "response": result,
                    },
                )
            else:
                browser_denied(thread)
        finally:
            forget_browser_approval(thread, approval)  # Decided: the service consumed it.
            try:  # Even after a failed continue; briefly, as it holds this decision.
                async with asyncio.timeout(5):
                    await prune_browser_approvals(thread)
            except TimeoutError:
                pass

    async def browser_refuse_wallet(thread: str, approval: str, csrf: str, reason: str) -> None:
        """WALLETBROWSER: a Wallet fill the Wallet can't make is denied in the browser (nothing filled), and the
        model reads why in the step's result, as it would a refused action."""
        try:
            async with httpx.AsyncClient(verify=loopback_http.tls(), trust_env=False, follow_redirects=False, timeout=10) as client:
                await client.post(
                    "http://127.0.0.1:8088/admin/browser/decide",
                    data={"approval_id": approval, "csrf": csrf, "decision": "deny"},
                    headers={"Origin": "http://127.0.0.1:8088"},
                )
        except httpx.HTTPError:
            pass  # Unanswered, it expires on its own; nothing was filled either way.
        finally:
            forget_browser_approval(thread, approval)
        store.append(
            thread,
            "specialist",
            {"tool": "browser_wallet_fill", "response": {"status": "refused", "message": reason}},
        )

    def turn_browser_approvals(thread: str, since: float = 0.0) -> set[str]:
        """Browser approvals raised in the current turn: by tool results after the newest user
        message. A card an earlier turn left (a phone turn's, say) is the person's to answer.
        ``since``: only results saved after that time."""
        with store.db() as db:
            rows = db.execute(
                "SELECT body FROM events WHERE thread_id=? AND kind='specialist' AND created > ? AND id > "
                "COALESCE((SELECT MAX(id) FROM events WHERE thread_id=? AND kind='user'), 0) "
                "ORDER BY id DESC LIMIT 200",
                (thread, since, thread),
            ).fetchall()
        raised: set[str] = set()
        for row in rows:
            try:
                body = json.loads(row[0])
            except (TypeError, ValueError):
                continue
            response = body.get("response") if isinstance(body, dict) else None
            inner = response.get("result", response) if isinstance(response, dict) else None
            if isinstance(inner, dict) and isinstance(inner.get("approval_id"), str):
                raised.add(inner["approval_id"])
        return raised

    def browser_waits(thread: str) -> bool:
        """Whether a browser step of the current turn can still be answered (1.1.77): the browser service forgets
        one after BROWSER_APPROVAL_SECONDS, but its handle stays here until something asks for it."""
        with store.db() as db:
            handles = {
                row[0]
                for row in db.execute(
                    "SELECT handle FROM specialist_handles WHERE kind='browser_approval' AND thread_id=?",
                    (thread,),
                )
            }
        return bool(handles and handles & turn_browser_approvals(thread, time.time() - BROWSER_APPROVAL_SECONDS))

    async def auto_browser(thread: str) -> bool:
        """Full access: approve the latest pending browser step this turn raised (never
        forms or screenshots; Inspector's review of deploy 80, M2)."""
        if lockdown.active():
            return False  # Local-only lockdown: the card stays, to deny or keep.
        with store.db() as db:
            handles = [
                row[0]
                for row in db.execute(
                    "SELECT handle FROM specialist_handles WHERE kind='browser_approval' AND thread_id=? ORDER BY rowid DESC LIMIT 3",
                    (thread,),
                )
            ]
        raised = turn_browser_approvals(thread)
        for approval in handles:
            if approval not in raised:
                continue
            try:
                reviewed = await browser_review(thread, approval)
            except (StateError, httpx.HTTPError, ValueError):
                continue
            # Decided as the bot whose browser asked (Inspector's re-review of Rooms P1): in a
            # room, a member kept on Ask is never approved by the room's Full access.
            with speakers.speaking(thread, opener(thread, approval)):
                action, money = reviewed["intent"].get("action"), reviewed["intent"].get("money") is True
                label = approval_modes.allows_browser(store, thread, action, money)
                if not label:
                    return False
                store.append(
                    thread,
                    "decision",
                    {
                        "text": approval_modes.browser_note(label, reviewed["intent"]),
                        "auto_approved": "browser",
                    },
                )
            await browser_decision(thread, approval, {"approve": True})
            return True
        return False

    @app.post("/api/threads/{thread}/browser-approvals/{approval}")
    async def decide(thread: str, approval: str, request: Request) -> dict[str, bool]:
        authorize(request)
        data = await body(request)
        if type(data.get("approve")) is not bool:
            raise HTTPException(400, "Choose approve or deny")
        await decide_browser(thread, approval, data)
        return {"decided": True}

    async def decide_browser(thread: str, approval: str, data: dict[str, Any]) -> None:
        check_capacity(thread)
        if data["approve"] and isinstance(store, EncryptedStore):
            store.require_turn_space()
        asked = opener(thread, approval)  # Before deciding: a decided approval is forgotten.
        seen = stops.get(thread, 0)
        deciding.add(thread)
        try:
            await browser_decision(thread, approval, data)
        finally:
            deciding.discard(thread)
        if stopped_meanwhile(thread, seen, ran=data["approve"]):
            return
        if data["approve"]:
            start(thread)
        else:
            continue_round(thread, asked)

    def continue_round(thread: str, speaker: str) -> None:
        """A denied approval ends its speaker's turn, not the round (Rooms, "A turn"): once
        nothing else waits, the next speaker answers. Nothing happens outside a round, or for
        an approval that isn't the waiting speaker's."""
        plan = room_records.current_round(store, thread)
        if plan is None:
            return
        named, at = plan
        if at >= len(named) or named[at] != speaker or has_pending(thread):
            return
        room_records.save_round(store, thread, named, at + 1)
        if at + 1 < len(named):
            try:
                start(thread)
            except (StateError, HTTPException):
                # Busy (four conversations working): the round waits where it is.
                room_records.save_round(store, thread, named, at)
                busy_said = i18n.text(
                    "notice.round_paused_busy",
                    "The round paused: Foldmate is busy. Send a message to go on.",
                )
                store.append(
                    thread,
                    "notice",
                    {"text": busy_said.text, "key": busy_said.key, "vars": dict(busy_said.vars)},
                )

    def remove_images(thread: str, identifiers: list[str]) -> None:
        # Images attached to a deleted prompt go too; only this thread's own images.
        if images is None or not identifiers:
            return
        for identifier in identifiers:
            try:
                images.delete(thread, identifier, note=False)
            except (StateError, OSError):
                continue
        retention.cleanup()

    def remeasure(thread: str) -> dict[str, Any]:
        """Re-measure context use in the background, so deleting answers at once.

        Clear the old reading and disqualify a read of the deleted messages already in flight.
        A failed read never clears a newer generation's usage.
        """
        before = manager.context_manager.usage.get(thread)
        manager.context_manager.invalidate_usage(thread)
        if thread not in measuring and not (models and models.busy):
            measuring.add(thread)
            entered = False

            async def measure() -> None:
                nonlocal entered
                entered = True
                try:
                    await manager.measure_context(thread)
                except (ContextError, StateError, OSError, httpx.HTTPError):
                    pass  # No stale reading was kept; another turn may have recorded one.
                finally:
                    measuring.discard(thread)

            task = asyncio.create_task(measure())
            lifecycle.track(task)  # Also retrieve unexpected failures without private logs.

            def finished(done: asyncio.Task[Any]) -> None:
                if not entered:
                    measuring.discard(thread)  # Cancel-before-entry never reaches finally.

            task.add_done_callback(finished)
        return {"before": before["input_tokens"] if before else None, "measuring": True}

    async def delete_messages(thread: str, events: Any) -> dict[str, Any]:
        """Shared by the PC route and the paired phone: idle checks, delete, images, context."""
        if not chat_web.notices_only(store, thread, events):
            ready_to_redo(thread)  # Idle, nothing queued, no approval waiting. DELBUSY2: a notice may go meanwhile.
        result = chat_web.delete_events(store, thread, events)
        result["removed"] = rewrote(thread)  # GONEHERE: the deleting page keeps this as its own.
        remove_images(thread, result.pop("images"))
        if documents is not None:
            retention.cleanup()  # Documents no message uses any more are deleted.
        result["context"] = remeasure(thread)
        return result

    # 1.1.39 (context_trim.py; the owner: "allow editing and deleting context to save on tokens and keep super long
    # chats trimmable"): leave messages, a message's files, or everything before a message out of what the model
    # reads, or put them back. The chat itself is unchanged; Delete still deletes.
    @app.get("/api/threads/{thread}/context/left-out")
    async def left_out(thread: str, request: Request) -> dict[str, Any]:
        authorize(request)
        store.thread(thread)
        return context_trim.view(store, thread)

    @app.post("/api/threads/{thread}/context/left-out")
    async def left_out_change(thread: str, request: Request) -> dict[str, Any]:
        authorize(request)
        ready_to_redo(thread)  # Idle, nothing queued, no approval waiting: as Delete.
        window = manager.context_manager.limits.get(thread, {}).get("capacity", 0)
        context_trim.change(store, thread, await body(request), window)
        manager.context_manager.kept_turns.pop(thread, None)  # A kept turn read the context before this change.
        manager.context_manager.turn_starts.pop(thread, None)
        return context_trim.view(store, thread) | {"context": remeasure(thread)}

    chat_actions = chat_web.install(
        app,
        store,
        authorize=authorize,
        body=body,
        ready_to_redo=ready_to_redo,
        start=start,
        delete_messages=delete_messages,
        coding=coding,
        manager=manager,
        room_call=room_call,
        ready_to_copy=ready_to_copy,
        images=images,  # Branch and Duplicate keep the attached images (batch 303).
        model_ready=model_ready,
        recount=remeasure,  # Save reply counts the conversation again, as Delete does (B1157-27).
        rewrote=rewrote,  # GONEHERE: other views draw the chat again after Regenerate, Edit or Edit reply.
    )
    blender_web.install(app, store, authorize=authorize, body=body)  # 1.1.60: Blender's pairing routes.
    decide_domain = domain_web.install(
        app,
        store,
        domains,
        router,
        authorize=authorize,
        body=body,
        check_capacity=check_capacity,
        deciding=deciding,
        start=start,
        continue_round=continue_round,
        stops=stops,  # Stop while an approved call runs (283).
        stopped_meanwhile=stopped_meanwhile,
    )
    if manager.fusion is not None:
        from bot_shell import fusion_web

        def fusion_ready(thread: str) -> None:
            """As the model picker: not while a reply runs."""
            if thread in deciding or (thread in jobs and not jobs[thread].done()):
                raise i18n.error(
                    StateError,
                    "cloud.wait_for_reply",
                    "Wait for this reply to finish, then switch models",
                )

        fusion_web.install(
            app,
            manager.fusion,
            authorize=authorize,
            body=body,
            ready=fusion_ready,
            check_capacity=check_capacity,
            deciding=deciding,
            start=start,
            continue_round=continue_round,
            stops=stops,
            stopped_meanwhile=stopped_meanwhile,
            changed=manager.context_manager.invalidate_usage,  # A Fusion pick ends the window counted before it (B1157-31).
        )

    def room_idle(thread: str) -> None:
        """A room's members change only between rounds."""
        store.thread(thread)
        if thread in deciding or (thread in jobs and not jobs[thread].done()):
            raise refusals.Refused(
                409,
                i18n.text(
                    "error.room_wait_reply",
                    "Wait for the reply to finish, then change who is in this conversation.",
                ),
            )

    # Rooms' members and bulletin (Foldmate Pro, PC only), when Pro's source is present.
    pro_rooms.install(app, store, authorize=authorize, body=body, idle=room_idle)
    # What Foldmate did on this PC (agentic controls plan, Phase 4).
    desktop_timeline.install(app, store, authorize=authorize)
    # A conversation's Trace: its turns, model steps and calls, from what it keeps (W704).
    trace.install(app, store, authorize=authorize)
    # The person's own blocked PC commands (command_rules_web.py): listed and replaced here.
    command_rules_web.install(
        app,
        store,
        authorize=authorize,
        body=body,
        grants=domains.always_allowed if domains is not None else None,  # The Rules view's.
    )
    if desktop is not None:
        command_view_web.install(app, store, desktop.command_views, authorize=authorize)  # PSVIEW.
    screenshot_web.install(
        app,
        store,
        images,
        authorize=authorize,
        body=body,
        check_capacity=check_capacity,
        deciding=deciding,
        review=browser_review,
        start=start,
        retention=retention,
        stops=stops,  # Stop while an approved capture runs (283).
        stopped_meanwhile=stopped_meanwhile,
    )
    # The read-only picture of the search tools' browser for the Browser panel (browser_view_web.py).
    browser_view = browser_view_web.install(app, store, authorize=authorize, body=body)
    app.state.browser_view = browser_view  # Whether the Browser view is open (engine_web).
    # 1.2: the person's browser as real web views in the window (browser_native.py; the window's side is
    # config/desktop/window/browser.js). ``shell_key``: the installed host's, which the launcher hands the window;
    # without a window that has it (a source checkout, an older window) the page keeps the picture view above.
    from bot_shell import browser_native
    from bot_shell import browser_person as person_browser

    app.state.browser_native = browser_native.install(
        app,
        key=shell_bearer,
        route=lambda: person_browser.chosen_route(store),
        authorize=authorize,
        body=body,
    )
    from bot_shell import taskbar

    app.state.browser_native.taskbar = taskbar.of(app, library)  # 1.1.77: the window's taskbar button.
    # 1.1.74: Run (project_run_web.py): a project's HTML page in the window's pane, from its own loopback server.
    from bot_shell import project_run_web

    project_run_web.install(app, store, authorize=authorize, body=body, native=app.state.browser_native)

    # GITVIEW (1.1.77): the Code tab's Git view (code_git_web.py), and the commit message this PC's model suggests in it.
    from bot_shell import code_git_web

    async def commit_words(messages: list[dict[str, str]]) -> str:
        """The model loaded on this PC, thinking off, in the one inference queue; never a cloud model, nothing kept."""
        from bot_shell.assist import QuietView

        if await assist_model_ready() is not None:
            raise i18n.error(StateError, "git.no_model", "Load a model on this PC to get a suggestion.")
        if not router.inference.free():
            raise i18n.error(StateError, "git.model_busy", "The model is busy with another reply. Try again when it ends.")
        view = QuietView(manager.model, code_git_web.MESSAGE_TOKENS)
        reply = await router.inference.run(lambda: view.complete(messages, []))
        return str((reply.get("content") if isinstance(reply, dict) else None) or "")

    code_git_web.install(
        app, store, authorize=authorize, body=body, write=commit_words,
        working=lambda: getattr(coding, "active_thread", None) if coding is not None else None,
    )  # fmt: skip
    # Documents the person attaches (Word, PDF, large text); see bot_shell/documents.py.
    from bot_shell import documents_web

    documents = documents_web.install(
        app,
        store,
        images,
        authorize=authorize,
        usage=lambda thread: manager.context_manager.usage.get(thread) if thread else None,
        retention=retention,
    )
    if documents is not None and embedding_service is not None:
        documents.warm = embedding_service.warm  # Passages embedded in the background (262b).

    def unsent_document(identifier: str) -> Any:
        record = documents.meta(identifier) if documents is not None else None
        return record if record and record.get("thread") is None and record.get("bot") is None else None

    # 1.1.77: this window's unsent drafts, over a restart and Quit (kept_drafts.py). In memory until Foldmate ends.
    drafts = app.state.kept_drafts = kept_drafts.KeptDrafts(store, unsent_document, functools.partial(notebooks.save_last, store), functools.partial(notebooks.whole, store))

    @app.post("/api/drafts")
    async def drafts_put(request: Request) -> dict[str, Any]:
        if not parting(request):
            authorize(request)
        data = await body(request)
        if data.get("gone") is not True or "drafts" in data:
            drafts.put(data.get("page"), data.get("drafts"))
        if "pages" in data:  # What stands in its notebook pages: into their files.
            await asyncio.to_thread(drafts.leave, data.get("page"), data["pages"])
        if data.get("gone") is True:
            drafts.gone(data.get("page"))
        return {"ok": True}

    @app.post("/api/drafts/take")
    async def drafts_take(request: Request) -> dict[str, Any]:
        authorize(request)
        return {"drafts": drafts.take((await body(request)).get("page"))}

    # RUNCODE (1.1.59): Python in a sealed sandbox (code_run.py): it reads this conversation's attached documents,
    # shows the pictures a run made, and holds its other files in memory to be saved from the chat. The installed
    # host's (run.py), as Data analysis is; a fixture's only when it asks.
    app.state.sandbox = (
        code_run.install(app, store, documents, images, manager.router, authorize=authorize) if sandbox else None
    )
    if questions:  # ASKCARD (1.1.59): a question with choices in Chat (ask_person.py), the installed host's too.
        manager.router.register_ask(ask_person.tools(store))
    # Private dictation: whisper.cpp or transcribe.cpp on this PC's CPU, desktop only (never the phone gateway),
    # downloaded on the person's click like models; see bot_shell/dictation.py.
    from bot_shell import dictation_tidy, dictation_web

    if PLATFORM != "darwin":  # Windows' whisper.cpp build and audio decoding (batch 295).
        dictation_web.install(
            app,
            Dictation(
                lambda: local_runtime.WORK,
                transfer=dictation_web.transfer,
                tor=lambda: library.tor if library is not None else True,
            ),
            authorize=authorize,
        )
        lifecycle.stop_audio = app.state.dictation.close
        if developer is not None:
            developer.dictation = app.state.dictation  # /v1/audio/transcriptions (audio_api.py).

        async def tidy_dictation(messages: list[dict[str, str]], tokens: int) -> dict[str, Any]:
            """1.1.77 (dictation_tidy.py): what was dictated, tidied up by the model loaded on this PC, thinking off, in the
            one inference queue. Never a cloud model, and nothing is saved or logged."""
            from bot_shell.assist import QuietView

            view = QuietView(manager.model, tokens)
            return await router.inference.run(lambda: view.complete(messages, []))

        app.state.dictation.tidy = dictation_tidy.Tidy(lambda: assist_model_ready(), tidy_dictation)
    # Natural voice (2026-10-26): Kokoro-82M read-aloud on this PC's CPU, downloaded on the
    # person's click through the same Tor-or-direct switch as models; see bot_shell/voice_natural.py.
    from bot_shell import voice_library, voice_library_web, voice_natural, voice_natural_web
    from app.model_hub import tts_models
    from bot_shell import imagine_cloud, voice_cloud, voice_phonon, voice_reverb, voice_reverb_web, voice_tongues
    from bot_shell import speech_engine, tts_catalog

    def card_taken() -> bool:
        """1.1.77: a chat model is loading, or something is being made on the graphics card (imagine.Imagine.on_card)."""
        maker = getattr(app.state, "imagine", None)
        return (models is not None and models.loading()) or (maker is not None and maker.on_card())

    speech_server = None
    if PLATFORM != "darwin":
        # 1.1.36: the expressive voice (Chatterbox Turbo) runs on a second, speech-only llama-server that starts on first
        # use and gives the GPU back before a chat model loads; Kokoro stays the default.
        from bot_shell import tts_server

        speech_server = tts_server.TtsServer(lambda: local_runtime.WORK, card_busy=card_taken)
        tts_server.install(speech_server)
    # 1.1.77: voices of a provider, with the person's own key (Imagine's vault keeps it): off until they set one up.
    cloud_voices = voice_cloud.CloudVoices(imagine_cloud.Vault(lambda: imagine_cloud.profile_dir()))
    natural_voice = voice_natural.VoiceNatural(
        lambda: local_runtime.WORK,
        transfer=voice_natural_web.transfer,
        tor=lambda: library.tor if library is not None else True,
        # 1.1.36: Chatterbox Turbo and Qwen3-TTS speak through the one speech server; Models > Voices chooses. 1.1.77:
        # Foldmate's own voices, each in a speech process of its own.
        speech_engines=(
            {model: voice_natural.LlamaTtsEngine(speech_server, model) for model in tts_server.MODELS}
            | {voice_phonon.ENGINE: voice_phonon.PhononEngine(lambda: local_runtime.WORK)}
            | {voice_tongues.ENGINE: voice_tongues.TonguesEngine(lambda: local_runtime.WORK)}
            if speech_server is not None
            else {}
        )
        | voice_cloud.engines(cloud_voices),
    )
    # C3 Voices (the owner: every speech engine in one place, Models > Voices): download, remove and Use for. 1.1.36:
    # the llama.cpp voices speak through the speech server, whose pinned zip comes with the first one installed.
    voice_engines = voice_library.VoiceLibrary(
        lambda: local_runtime.WORK,
        natural_voice,
        transfer=voice_natural_web.transfer,
        tor=lambda: library.tor if library is not None else True,
        server_ready=speech_server.available if speech_server is not None else None,
        engine_ready=(lambda engine: tts_server.engine_exe(local_runtime.WORK, engine) is not None) if speech_server else None,
        engine_install=speech_server.install_engine if speech_server else None,
        server_stop=speech_server.stop if speech_server is not None else None,
        server_short=speech_server.short if speech_server is not None else None,
        cloud=cloud_voices,
    )

    app.state.voice_engines = voice_engines

    def companion_voice(bot: str) -> str | None:
        locks.refuse_closed_companion(store, bot)  # C3: a closed locked companion's voice is not used.
        # Its voice, or its blend (1.2); C3: its Supertonic voice while those are installed, else its Kokoro voice;
        # C3 Voices: Models > Voices' Use for companions for one that speaks a Kokoro voice.
        return voice_engines.companion_voice(voice_engines.own_voice(store, bot))

    def companion_tags(bot: str) -> bool:
        """1.1.36: the companion's chosen voice engine speaks cue tags, so its chat's note may offer them."""
        return voice_engines.companion_tags(voice_engines.own_voice(store, bot))

    companion_rp.tags_ok = companion_tags

    if PLATFORM != "darwin":
        voice_natural_web.install(
            app,
            natural_voice,
            authorize=authorize,
            character_voice=companion_voice,
            page_voice=voice_engines.page_voice,  # 1.1.55: Reverb-TTS speaks in the window (voice_reverb.py).
            card_busy=card_taken,
        )
        voice_library_web.install(app, voice_engines, authorize=authorize)
        # 1.1.77 (the owner, 2026-12-23): Foldmate's own voices come with it and by themselves, instead of Windows' voices.
        from bot_shell import terms as voice_terms
        from bot_shell import voice_default

        natural_voice.own = own_voices = voice_default.OwnVoices(
            voice_engines,
            language=tray_language,  # The one chosen in App settings, else Windows' own: nobody has to choose it first.
            allowed=lambda: voice_terms.recorded(store) is not None,
            working=lambda: manager.router.inference.busy() or bool(models is not None and models.busy),
        )
        app.state.own_voices = own_voices  # Started with the installed host alone (voices_arrive); tests never fetch one.
        # 1.1.77: Imagine's Your voices (each saved with the person's confirmation) are voices of Chatterbox and Qwen3-TTS.
        from bot_shell import voice_clips

        own_recordings = voice_clips.VoiceClips(lambda: getattr(app.state, "imagine", None))
        tts_catalog.own_clips = own_recordings.listed
        natural_voice.clip = own_recordings.clip
        tts_catalog.cloud_voices = cloud_voices.voices
        # 1.1.55: Reverb-TTS's files and the person's own cloned voices, for the window that speaks with them.
        reverb_voices = voice_reverb.ReverbVoices(lambda: local_runtime.WORK)
        voice_reverb.custom_voices = reverb_voices.listed
        voice_reverb.own = reverb_voices
        voice_reverb_web.install(app, voice_engines, reverb_voices, authorize=authorize)
    # Imagine (W632): local pictures with stable-diffusion.cpp on this PC's graphics card, desktop
    # only; its engine and model download on the person's click like dictation's (bot_shell/imagine.py).
    from bot_shell import imagine, imagine_mcp, imagine_web

    async def imagine_draft(messages: list[dict[str, Any]], tokens: int, seconds: float) -> str | None:
        """W636 (for W644's prompt enhancer): one short request to this PC's loaded model, as a skill
        draft is (skill_draft_reply): refused, never queued or loaded, while the model is busy or
        none is loaded; never a cloud model (draft_reply); nothing is logged."""
        if models is not None and models.busy:
            raise i18n.error(
                StateError,
                "error.model_busy_retry",
                "A model is being loaded or unloaded. Wait until that is done, then try again.",
            )
        listening = getattr(models, "listening", None)
        if callable(listening) and listening() is False:
            raise i18n.error(
                StateError,
                "error.chat_model_first",
                "This needs a chat model. Load one first, then try again.",
            )
        inference = manager.router.inference
        gate = getattr(inference, "gate", None)
        busy = "The model is busy with another reply. Wait for it to finish, then try again"
        if gate is not None and gate.shared():
            cost = len(json.dumps(messages, ensure_ascii=False).encode()) + PROMPT_ALLOWANCE + tokens
            if not inference.free() or not gate.fits(cost):
                raise StateError(busy)
            async with inference.slot(cost, capacity=gate.capacity, slots=gate.slots, priority="chat"):
                return await draft_reply(manager.model, messages, tokens, seconds)
        if not inference.free():
            raise StateError(busy)
        async with inference.lock:
            return await draft_reply(manager.model, messages, tokens, seconds)

    def imagine_prefs_read() -> str | None:
        with store.db() as db:
            row = db.execute("SELECT value FROM shell_meta WHERE key='imagine-preferences'").fetchone()
        return row[0] if row else None

    def imagine_prefs_write(text: str) -> None:
        with store.db() as db:
            db.execute("INSERT OR REPLACE INTO shell_meta VALUES ('imagine-preferences',?)", (text,))

    if PLATFORM != "darwin":
        imagine_web.install(
            app,
            imagine.Imagine(
                lambda: local_runtime.WORK,
                transfer=imagine_web.transfer,
                tor=lambda: library.tor if library is not None else True,
                chat_model=getattr(models, "owned_model", None) or (lambda: None),
                # The chat model goes only on the person's yes, through the tray's own Eject,
                # and comes back through its Recent models load (every load guard holds).
                unload_chat=lambda: app.state.tray.eject(),
                reload_chat=lambda model: app.state.tray.load_recent(model),
                **imagine.dev_override(),
            ),
            authorize=authorize,
            body=body,
            draft=imagine_draft,
            prefs=imagine_web.Prefs(imagine_prefs_read, imagine_prefs_write),
            pro_unlocked=lambda: pro.unlocked(store),
            store=store,
            # 1.2: the Pipelines Tool node's way to the person's connections (five calls, nothing else).
            tools=pipeline_tools.PipelineTools(domains) if domains is not None else None,
        )

        # 1.1.55: a voice's files installed in Imagine (Reverb-TTS, Drama 3) serve Models > Voices too: one download for
        # both places. Both tables pin them, so they are found by their SHA-256.
        imagine_pins = {item.get("sha256"): key for key, item in imagine.pins.FILES.items()}
        voice_pins = {key: imagine_pins[item["sha256"]] for key, item in tts_models.FILES.items() if item["sha256"] in imagine_pins}
        voice_reverb.also_shared = {tts_models.FILES[key]["sha256"] for key in voice_pins}

        def voice_in_imagine(key: str) -> Path | None:
            pin, service = voice_pins.get(key), app.state.imagine
            for model, entry in imagine.MODELS.items() if pin else ():
                role = next((role for role, name in entry["files"].items() if name == pin), None)
                if role is not None and service.installed_keys(model):
                    return service.model_files(model).get(role)
            return None

        voice_reverb.locators[:] = [voice_in_imagine]

        # B1155-15: and the other way: Models > Voices' checked files serve Imagine's install (same pins).
        def imagine_in_voices(key: str) -> Path | None:
            return voice_reverb.library_copy(voice_engines, imagine.pins.FILES.get(key, {}).get("sha256"))

        voice_engines.engine_kept = lambda: any(
            app.state.imagine.installed_keys(model) for model in imagine_speech_server.MODELS if model in imagine.MODELS
        )
        # 1.1.77 (work_notice.py): a notification when something long is ready: what Imagine made, or a downloaded model.
        notices = work_notice.Notices(
            work_toast,
            more={work_notice.IMAGINE: lambda: imagine_queue.goes_on(app.state.imagine),
                  work_notice.MODEL: lambda: app.state.imagine.installing()
                  or (library is not None and any(not task.done() for task in library.tasks.values()))},
            in_front=tray.app_window_in_front,  # Windows says it: the page has no focus while the browser inside it is used.
        )
        app.state.work_notices = notices

        def imagine_ended(job: dict[str, Any], request: dict[str, Any]) -> None:
            # A chat's own picture is told by its reply; its line in the chat shows it.
            asked_in, one = imagine_queue.asked_in(app.state.imagine, job["id"]), work_notice.of_job(job, request)
            if one is not None:
                one.seconds += imagine_queue.waited(app.state.imagine, job["id"])
            notices.ended(work_notice.IMAGINE, None if asked_in == "chat" else one)

        def model_came(name: str, seconds: float) -> None:
            notices.ended(work_notice.MODEL, work_notice.Ended("model", True, seconds, name=name))

        app.state.imagine.on_ended = imagine_ended
        app.state.imagine.on_made = lambda one: notices.ended(work_notice.IMAGINE, one)

        def imagine_model_came(model: str, seconds: float) -> None:
            queue = app.state.imagine.imagine_queue
            if queue is None or not queue.waited_for(model):  # What waited for it is told of instead, once it is made.
                model_came(str(imagine.MODELS[model]["label"]), seconds)

        app.state.imagine.on_installed = imagine_model_came
        if library is not None:
            library.on_installed = model_came
        imagine_phonon.attach(natural_voice, tray_language)
        app.state.imagine.shared_copies.insert(0, imagine_in_voices)  # MINGDESIGN (1.1.77): a feature may add its own too.

        pause_hold: dict[str, Any] = {"now": None}  # The chat model's current step-aside, while one is held.

        async def pause_chat_for_imagine(keep_only: bool = False) -> Callable[[], Any] | None:
            """LOCAL3D (1.1.71; the owner, 2026-12-03: "the code tab even should be able to use similar intelligent
            offloading like with image asset generation"): Foldmate's own chat model steps aside for one Imagine run that
            an agent of this PC asked for while its own task waits on it (code_assets' make_3d). One task holds the GPU
            queue (the exclusive hold every model change takes) from before the unload until the same model is loaded
            again with the very config it ran with, so a model request meanwhile (the agent's next turn, the chat) waits
            in the queue instead of failing. Returns the resume (load it again, then release), or None when no model of
            Foldmate's is loaded. Never another app's model; never while Quit, a recovery or another model change runs."""
            current = pause_hold.get("now")
            if current is not None and current["lingering"] and not current["task"].done():
                # Review 1171-6: the run before this one (words-to-3D's picture) just ended and its hold is still
                # waiting out PAUSE_LINGER: this run keeps the chat model aside instead of a reload and a second unload.
                current["lingering"] = False
                current["release"].clear()
                current["takeover"].set()
                return current["resume"]
            if keep_only:
                return None  # Only a lingering step-aside is kept; a new one is make_room's call when the card needs it.
            if models is None or lifecycle.closing or (recovery is not None and recovery.busy) or models.busy:
                raise i18n.error(StateError, "imagine.pause_busy", "The chat model can't step aside right now. Try again in a moment.")
            running = await asyncio.to_thread(models.owned_model)
            if running is None:
                return None
            config = await asyncio.to_thread(models.running_config)  # The very settings it runs with, to come back.
            if config is None:
                return None
            release, takeover = asyncio.Event(), asyncio.Event()
            paused: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
            state: dict[str, Any] = {"lingering": False, "release": release, "takeover": takeover}

            async def hold() -> None:
                lock = manager.router.inference.lock
                await lock.acquire()  # Every running request ends first; new ones wait from here.
                try:
                    await models.change("unload", {})
                    paused.set_result(True)
                    while True:
                        await release.wait()
                        state["lingering"] = True  # Another agent run may take the hold over for PAUSE_LINGER seconds.
                        with contextlib.suppress(TimeoutError):
                            await asyncio.wait_for(takeover.wait(), PAUSE_LINGER)
                        if takeover.is_set() and not lifecycle.closing:
                            takeover.clear()
                            continue
                        state["lingering"] = False
                        break
                    if not lifecycle.closing:
                        manager.context_manager.invalidate_usage()
                        try:
                            await models.restore(config)
                        except Exception:
                            # Review 1171-2: never left off in silence: Imagine's reload offer (the page's Load it
                            # again) and its idle reload, as after an unload the person agreed to.
                            imagine_service = app.state.imagine
                            if isinstance(running, dict) and running.get("id"):
                                imagine_service.reload_offer = {"id": running.get("id"), "name": running.get("name")}
                                imagine_service.reload_soon()
                            raise
                except BaseException as exc:
                    if not paused.done():
                        paused.set_exception(exc)
                    raise
                finally:
                    state["lingering"] = False
                    if pause_hold.get("now") is state:
                        pause_hold["now"] = None
                    lock.release()

            async def resume() -> None:
                """The run ended: the chat model comes back after PAUSE_LINGER unless the next agent run keeps it aside
                (the reload happens in the hold's task; nothing here waits for it, so Imagine's next job can start)."""
                release.set()

            holder = asyncio.create_task(hold(), name="imagine-pause-chat")
            lifecycle.track(holder)  # Quit's stop of the host's work ends the wait too.
            state["task"], state["resume"] = holder, resume
            pause_hold["now"] = state
            try:
                await asyncio.shield(paused)
            except BaseException:
                release.set()  # Review 1171-3: the asking task went away (or the unload failed): never a held queue.
                raise
            return resume

        app.state.imagine.pause_chat = pause_chat_for_imagine
        if models is not None:
            models.free_card = app.state.imagine.free_card  # CARDFREE (1.1.76): warm Imagine helpers go before a load.
        if speech_server is not None:
            app.state.imagine.free_speech = speech_server.release_gpu  # 1.1.77: the voice's memory before the chat model's.
        app.state.imagine.chat_grows = imagine.strata_chat_running  # LOCAL3DROOM (1.1.71): Strata steps aside for TRELLIS.2.

        # 1.1.64 (AUT-7, a notes step): a pipeline's Notebook page node reads one page of a notebook set up in Notes, by
        # the notebook's name and the page ("Rules" or "Rules.md"); the notebooks module's own path checks hold. Read only.
        def pipeline_notebook_page(name: str, page: str) -> str:
            wanted = " ".join(str(name).split()).casefold()
            found = next(
                (item for item in notebooks.registry(store) if " ".join(str(item.get("name") or "").split()).casefold() == wanted),
                None,
            )
            rel = str(page).strip()
            if found is None or not wanted or not rel:
                raise StateError("No such notebook page")
            if not rel.casefold().endswith(".md"):
                rel += ".md"
            return str(notebooks.read_for_model(found, rel).get("text") or "")

        app.state.imagine.notebook_page = pipeline_notebook_page
        # Imagine for outside agents (W657): the MCP listener for Claude Desktop, Cursor and OpenCode,
        # off until the person turns it on in the Connect an agent card (imagine_mcp.py).
        app.state.imagine_mcp = imagine_mcp.Listener(store, app.state.imagine)
        app.state.imagine_mcp.ping = agent_ping
        # Chunk three: a subject cut-out uses the image editor's own matte manager (imagine_matte keeps it on
        # app.state; read at each call, as the Pipelines do).
        app.state.imagine_mcp.matte = lambda: getattr(app.state, "imagine_matte", None)
        # 1.1.59: imagine_describe and a pipeline's ai nodes ask this PC's loaded chat model through the same draft hook
        # the Imagine features use (refused while none is loaded or it is busy; never loaded, never a cloud model).
        app.state.imagine_mcp.draft = imagine_draft

        async def imagine_mcp_vision() -> bool | None:
            """Whether the loaded chat model reads pictures, read live as the Lens reads it (None: no model is loaded).
            Nothing is loaded or unloaded here."""
            listening = getattr(models, "listening", None)
            if callable(listening) and listening() is False:
                return None
            if models is None:
                return bool(getattr(manager.model, "vision", False))
            return bool((await models.status()).get("vision"))

        app.state.imagine_mcp.vision = imagine_mcp_vision

        # W713: pictures from the chat bar and from chat (imagine_quick.py, imagine_chat.py), one
        # run each in Imagine's own queue. The bar names its picture (its session and number); the
        # host copies it for the run. Open in Imagine brings this window forward on the picture.
        from bot_shell import imagine_choice, imagine_quick
        from bot_shell.assist import OPEN_VIEW_SECONDS as QUICK_OPEN_SECONDS
        from bot_shell.assist import AssistError as QuickBarGone

        async def quick_bar_picture(identifier: str, shot: int | None) -> bytes | None:
            lens_now = getattr(app.state, "lens", None)
            if lens_now is None:
                return None
            try:
                session = lens_now.bar_session(identifier)
                if shot is not None and session.shot != shot:
                    return None  # A newer picture replaced the one the person saw.
                return await lens_now.full_picture(identifier) or None
            except QuickBarGone:
                return None

        def quick_open(image_id: str) -> None:
            app.state.open_view = {
                "view": "imagine",
                "item": image_id,
                "until": time.monotonic() + QUICK_OPEN_SECONDS,
            }
            raise_window = getattr(app.state, "assist_raise", None)
            if callable(raise_window):
                raise_window()

        def quick_notice(thread: str, marker: dict[str, Any]) -> None:
            store.append(thread, "notice", marker)

        def quick_chat_busy() -> bool:
            """Foldmate is working, so the tray's Eject (Imagine's unload) would refuse now."""
            try:
                require_idle(model=True)
            except StateError:
                return True
            return False

        app.state.imagine_quick = imagine_quick.Quick(
            app.state.imagine,
            prefs=imagine_web.Prefs(imagine_prefs_read, imagine_prefs_write),
            # Chunk three: the picture model chat and agents use (one shell_meta row; the MCP listener reads it too).
            choice=imagine_choice.Saved(store),
            bar_picture=quick_bar_picture,
            open_imagine=quick_open,
            listener=lambda: getattr(app.state, "imagine_mcp", None),
            notice=quick_notice,
            chat_busy=quick_chat_busy,
        )
        # 1.1.40: Imagine's queue waits for a reply to end before it unloads the chat model (the tray's Eject refuses
        # while Foldmate is working; the job used to fail).
        app.state.imagine.chat_busy = quick_chat_busy

        def quick_chat_thread(thread: str) -> bool:
            """1.1.35: a conversation the chat page may start a picture in (its "Make the picture" after the download):
            one that exists, never Code, an automation's, an agent's or a program's."""
            try:
                store.thread(thread)
                return not (
                    approval_modes.automated(store, thread)
                    or approval_modes.program_conversation(store, thread)
                    or agents.is_agent_thread(store, thread)
                    or workspaces.workspace_of(store, thread) == "code"
                )
            except StateError:
                return False

        app.state.imagine_quick.chat_thread = quick_chat_thread
        # What a temporary chat makes is kept in Library > Private, never the gallery (imagine_private.py).
        app.state.imagine_quick.private_thread = lambda thread: temporary_chats.temporary(store, thread)
        imagine_quick.install(
            app,
            app.state.imagine_quick,
            authorize=authorize,
            body=body,
            overlay=lambda: getattr(getattr(app.state, "assist", None), "overlay", None),
        )
        manager.router.register_imagine(
            imagine_chat.tools(lambda: getattr(app.state, "imagine_quick", None), store)
        )
    # OpenCode's optional data-analysis tools, installed on the person's click through Tor;
    # desktop only (bot_shell/analysis_tools.py).
    if analysis is not None and coding is not None:
        from bot_shell import analysis_tools

        # The same Tor-or-direct switch as model and engine downloads (Models).
        analysis.tor = (lambda: library.tor) if library is not None else (lambda: True)
        analysis_tools.install(app, analysis, authorize=authorize)
    # OpenCode's optional code checkers (docs/OPENCODE_UPGRADES_DESIGN_2026-10-06.md, A1): the
    # install through Tor on the person's click, and the switch per Code project; desktop only.
    if checkers is not None and coding is not None:
        from bot_shell import code_checkers

        checkers.tor = (lambda: library.tor) if library is not None else (lambda: True)
        code_checkers.install(app, checkers, store, authorize=authorize, body=body)
    # Mermaid diagrams in replies: one pinned download on the person's click, through the same
    # Tor-or-direct switch as model downloads (Models), drawn in a sealed frame (diagrams.py).
    scan_world_web.install(app)
    diagrams.install(
        app,
        diagrams.Diagrams(tor=(lambda: library.tor) if library is not None else (lambda: True)),
        authorize=authorize,
    )
    # Skills: the person's reusable instruction packs for chat; see bot_shell/skills.py.
    from bot_shell import skills_web

    skills_web.install(
        app,
        store,
        authorize=authorize,
        body=body,
        remeasure=remeasure,
        draft_ready=skill_draft_ready,
        draft_reply=skill_draft_reply,
        run_view=manager.run_view,
    )
    # Automations: a saved prompt on a schedule, while this host runs (automations.py).
    from bot_shell import automations_web

    def automation_idle(thread: str) -> bool:
        busy_here = thread in deciding or (thread in jobs and not jobs[thread].done())
        return not busy_here and not lifecycle.closing and model_idle(thread)

    # Triggers (TRIG, automations.py): a file that arrived in a watched folder, attached as an
    # unsent document when Foldmate reads its type (a worker thread calls this; parsing can take
    # seconds). Bounded by the documents' own size limits; None: the run names it only.
    def automation_attach(path: Path) -> str | None:
        if documents is None:
            return None
        try:
            _name, kind = documents_module.clean_name(path.name)
            size = path.stat().st_size
        except (StateError, OSError):
            return None
        limit = documents_module.MAX_TEXT_UPLOAD if kind == "text" else documents_module.MAX_UPLOAD
        if not 0 < size <= limit:
            return None
        with path.open("rb") as handle:
            data = handle.read(limit + 1)
        if not 0 < len(data) <= limit:
            return None
        return str(documents.save(data, path.name)["id"])

    def automation_attachable(thread: str) -> bool:
        """A cloud chat gets documents only with its attachments opt-in (as send_message)."""
        shared = cloud.optins(thread) if cloud is not None and thread else None
        return shared is None or "attachments" in shared

    def automation_model_ready(thread: str, bot: str | None = None) -> bool:
        """A run waits until a model is loaded, unless its conversation is a cloud one or, for a Code project's (W703:
        a new conversation each run, so ``bot``), the project uses OpenCode Zen: as send_message judges it (local_turn)."""
        if bot is not None:
            project = code_cloud.bot_project(store, bot)
            if project is not None and zen_models.setting(store, project) is not None:
                return True
        elif cloud is not None and thread and cloud.optins(thread) is not None:
            return True
        listening = getattr(models, "listening", None)
        return not callable(listening) or listening() is not False

    def automation_reply(thread: str) -> str | None:
        """W552: a finished run's reply text (a run that found nothing new is quiet)."""
        with store.db() as db:
            row = db.execute(
                "SELECT kind, body FROM events WHERE thread_id=? ORDER BY id DESC LIMIT 1",
                (thread,),
            ).fetchone()
        if row is None or row[0] != "assistant":
            return None
        text = json.loads(row[1]).get("text")
        return text if isinstance(text, str) else None

    def automation_detail(thread: str) -> str | i18n.Text | None:
        if thread in runtime_notices:
            return runtime_notices[thread]
        with store.db() as db:
            row = db.execute(
                "SELECT kind, body FROM events WHERE thread_id=? ORDER BY id DESC LIMIT 1",
                (thread,),
            ).fetchone()
        if row is None or row[0] != "notice":
            return None
        body = json.loads(row[1])
        text, key, values = str(body.get("text") or "")[:300], body.get("key"), body.get("vars")
        if text and isinstance(key, str):
            return i18n.Text(key, text, values if isinstance(values, dict) else {})
        return text or None

    def automation_asks(thread: str) -> list[dict[str, Any]]:
        """1.1.64 (AUT-3): what a waiting automation run asks, for its row in Automations: each card
        waiting in its conversation, by kind, with the card's own title where it has one (an email:
        "Send ... to ..."; a connected service: its tool and connection). Words only: the person
        answers on the conversation's own card, never from the list."""
        found: list[dict[str, Any]] = []
        try:
            ids = approval_ids(thread)
            with store.db() as db:
                browsing = db.execute(
                    "SELECT COUNT(*) FROM specialist_handles WHERE thread_id=? AND kind='browser_approval'",
                    (thread,),
                ).fetchone()[0]
        except StateError:
            return found
        wallet = set(ids.get("wallet_approvals") or [])
        for call in [call for call in ids["desktop_approvals"] if call not in wallet][:3]:
            ask: dict[str, Any] = {"kind": "desktop"}
            with suppress(Exception):
                card = desktop.review(thread, call) if desktop else {}
                if isinstance(card.get("summary"), str):
                    values = {name: str(value)[:300] for name, value in (card.get("summary_vars") or {}).items()}
                    ask |= {"title": card["summary"][:300], "title_key": card.get("summary_key"), "title_vars": values}
                if card.get("kind") == "mail":
                    ask["kind"] = "mail"
            found.append(ask)
        for call in (ids["domain_approvals"] or [])[:3]:
            ask = {"kind": "connection"}
            with suppress(Exception):
                card = domains.review(thread, call) if domains else {}
                ask |= {"tool": str(card.get("tool") or "")[:120], "connection": str(card.get("connection") or "")[:120]}
            found.append(ask)
        found += [{"kind": "browser"}] * min(3, int(browsing or 0))
        found += [{"kind": "cloud"}] * min(3, len(ids.get("fusion_approvals") or []))
        return found[:4]

    def automation_ping(kind: str, name: str, thread: str, refused: Callable[[], None]) -> bool:
        """1.1.77 (auto-1): a reminder came due, or a run ended or waits: its automation's name and conversation, never
        its content. A phone's list may be what found it ended: the PC's openings count, never that phone's."""
        with locks.phone_view(None):
            return host_toast(kind, name, thread, refused)

    # Foldmate's own updates (updates.py): only on the installed host, which passes its data
    # folder; fixtures and tests never get update routes or checks.
    from bot_shell import updates_web

    update_checker = (
        updates_web.install(
            app,
            local_runtime.ROOT,
            updates_home,
            authorize=authorize,
            track=lambda: chat_web.update_track(store),
            busy=update_busy,  # 1.1.34: "Restart to update" asks in its sheet when work is running.
        )
        if updates_home is not None and not recovery_only
        else None
    )

    automation_runner: automations_web.Runner | None = automations_web.install(
        app,
        store,
        automations_web.Runner(
            store,
            # route: "plan" for a Code project automation's run (W703, the read-only gate).
            send=lambda thread, prompt, identifier, docs=None, route=None: send_message(
                thread, prompt, [], docs=docs or None, route=route, automation=identifier
            ),
            idle=automation_idle,
            busy=lambda thread: thread in deciding or (thread in jobs and not jobs[thread].done()),
            outcome=turn_outcomes.get,
            detail=automation_detail,
            closing=lambda: lifecycle.closing,
            pending=approval_open,
            attach=automation_attach,
            attachable=automation_attachable,
            model_ready=automation_model_ready,
            reply=automation_reply,
            spoke=lambda: person_spoke["at"],
            asks=automation_asks,
            queued=lambda thread: bool(message_queue.view(thread)["items"]),
            announce=automation_ping,
            sendable=documents.sendable if documents is not None else None,
        ),
        authorize=authorize,
        body=body,
    )
    if documents is not None:
        documents.held = automation_runner.waiting_documents
    if recovery_only:
        automation_runner = None  # Recovery mode never sends anything on a schedule.
    # W552: automations by chatting; offered only while this host has its runner (offered above).
    automation_host["runner"] = automation_runner
    manager.router.register_automations(
        automation_chat.tools(store, lambda: automation_host["runner"])
    )
    # Persistent agents (agents.py, agents_web.py): a chat bot with its own conversation, mission
    # and work queue. Each task is an ordinary turn, sent as the person's message would be.

    def agent_new_thread(bot: str, name: str, goal: str) -> str:
        with store.db() as db:
            coding = db.execute(
                "SELECT 1 FROM shell_meta WHERE key=? AND value='project'", ("bot-kind:" + bot,)
            ).fetchone()
            project = db.execute("SELECT id FROM projects WHERE bot_id=?", (bot,)).fetchone()
        if coding:  # A Code project's agent (0.6): a Code conversation of its own in that project.
            with store.batch():
                thread = store.create_thread(bot, name[:160], goal, project[0] if project else None)
                workspaces.mark_thread(store, thread, "code")
            return thread
        thread = store.create_thread(bot, name[:160], goal)
        if cloud is not None:
            cloud.mark_new_thread(thread)  # A bot with a cloud link answers through it.
        return thread

    def agent_rebuilt_thread(bot: str, name: str, goal: str) -> str:
        """An agent's conversation made again after the person deleted it: a program's, so it
        never takes the bot's cloud link (cloud_models.mark_new_thread), whatever the old one
        used. Its replies come from this PC until the person picks a model for it."""
        with store.db() as db:
            coding = db.execute(
                "SELECT 1 FROM shell_meta WHERE key=? AND value='project'", ("bot-kind:" + bot,)
            ).fetchone()
        if coding:
            return agent_new_thread(bot, name, goal)  # Code: no cloud link to inherit there.
        return store.create_thread(bot, name[:160], goal)

    def agent_busy(thread: str) -> bool:
        return thread in deciding or (thread in jobs and not jobs[thread].done())

    def agent_turns() -> int:
        return sum(not task.done() for task in jobs.values()) + len(deciding)

    def agent_local_free() -> bool:
        """This PC's model slot is free, and no person's turn runs or waits for it: an agent's
        local turn starts only then (a person's own turn is served first)."""
        agent_threads = agents.thread_map(store)
        if any(not task.done() and thread not in agent_threads for thread, task in jobs.items()):
            return False
        if any(thread not in agent_threads for thread in deciding):
            return False
        if models is not None and models.busy:
            return False
        listening = getattr(models, "listening", None)
        if callable(listening) and listening() is False:
            return False  # No model loaded: a queued local task waits, never fails for that.
        return manager.router.inference.free()

    def agent_cloud(thread: str) -> bool:
        # OpenCode Zen's task needs no local model, as its message's own send check says (local_turn
        # with no research or route, which is what an agent's message carries).
        return (cloud is not None and cloud.is_cloud(thread)) or manager.zen_sends(thread, {})

    agent_runner: agents_web.AgentRunner | None = agents_web.AgentRunner(
        store,
        # cautious: the sending turn was cautious (agents.post): this turn is too (the 1.2 camera review's A0d).
        send=lambda thread, text, identifier, cautious=False: send_message(
            thread, text, [], agent=identifier, carried=cautious is True
        ),
        busy=agent_busy,
        outcome=turn_outcomes.get,
        detail=automation_detail,
        stop=stop_thread,
        cloud=agent_cloud,
        turns=agent_turns,
        local_free=agent_local_free,
        locked=lockdown.active,
        closing=lambda: lifecycle.closing,
        new_thread=agent_new_thread,
        pending=approval_open,
        rebuilt_thread=agent_rebuilt_thread,
    )
    if not recovery_only:
        agents_web.install(app, store, agent_runner, authorize=authorize, body=body)
        manager.router.screen = agent_runner.screen  # One screen for agents' desktop calls.
    else:
        agent_runner = None  # Recovery mode never runs a task.

    async def agents_quit() -> None:
        """Quit stops every agent before its running turn is cancelled (agents_web.py)."""
        if agent_runner is not None:
            agent_runner.quit()

    # Foldmate Pro: the optional license, checked offline (pro.py).
    from bot_shell import pro_web

    pro_web.install(app, store, authorize=authorize, body=body)
    # Trash: list, restore, delete forever, empty; see bot_shell/trash_web.py.
    from bot_shell import trash_web

    trash_web.install(app, store, authorize=authorize, body=body, retention=retention)
    # Tool health (last 30 days): read only, counts and error classes; see bot_shell/tool_health_web.py.
    from bot_shell import tool_health_web

    tool_health_web.install(app, store, authorize=authorize)
    # /clear: a fresh OpenCode session for one conversation; see bot_shell/opencode_sessions_web.py.
    from bot_shell import opencode_sessions_web

    opencode_sessions_web.install(
        app,
        store,
        coding,
        authorize=authorize,
        body=body,
        busy=lambda thread: thread in deciding or (thread in jobs and not jobs[thread].done()),
    )
    # Chat folders; see bot_shell/folders_web.py.
    from bot_shell import folders_web

    folders_web.install(app, store, authorize=authorize, body=body)
    locks_web.install(app, store, lock_view, authorize=authorize, body=body)  # LOCKS.
    # A conversation's own inference preset, and insert / change role / clear all messages.
    chat_presets.install(app, store, authorize=authorize, body=body, presets=inference_presets)
    chat_schema.install(app, store, authorize=authorize, body=body)
    from bot_shell import message_tools

    message_tools.install(
        app,
        store,
        authorize=authorize,
        body=body,
        ready_to_redo=ready_to_redo,
        delete_messages=delete_messages,
        remeasure=remeasure,
        rewrote=rewrote,  # GONEHERE: and after Insert or Change role.
    )
    # Undo this turn's OpenCode changes; see bot_shell/code_undo_web.py.
    from bot_shell import code_undo_web

    undo_ops = code_undo_web.install(
        app,
        store,
        coding,
        authorize=authorize,
        body=body,
        ready_to_redo=ready_to_redo,
        deciding=deciding,
        edit=chat_actions.edit,  # The Code tab's Edit and resend ends in chat's own (batch 522).
        model_ready=model_ready,
        room_call=room_call,  # Chat's edit's check of the new text, before anything changes (525).
    )

    # Undo a turn's PC-command file changes (REWIND; bot_shell/pc_undo.py). Reviewing reads only;
    # undoing waits for an idle conversation with no PC command running, as code undo does.
    @app.get("/api/threads/{thread}/pc-undo/{event}")
    async def pc_undo_review(thread: str, event: int, request: Request) -> dict[str, Any]:
        authorize(request)
        service = desktop_service()
        result: dict[str, Any] = await asyncio.to_thread(service.pc_undo.review, thread, event)
        return result

    @app.post("/api/threads/{thread}/pc-undo/{event}")
    async def pc_undo_run(thread: str, event: int, request: Request) -> dict[str, Any]:
        authorize(request)
        if (await body(request)).get("confirm") is not True:
            raise HTTPException(400, "Explicit confirmation required")
        service = desktop_service()
        ready_to_redo(thread)  # Idle, nothing queued, no approval waiting.
        if any(
            row.owner[0] == thread and row.finished is None
            for row in service.command_jobs.records.values()
        ):
            raise i18n.error(
                StateError,
                "error.command_running_undo",
                "A PC command is still running. Undo when it has finished.",
            )
        deciding.add(thread)  # No turn starts in this conversation while files are put back.
        try:
            worker = asyncio.ensure_future(asyncio.to_thread(service.pc_undo.undo, thread, event))
            try:
                result: dict[str, Any] = await asyncio.shield(worker)
            except asyncio.CancelledError:
                # Files being put back can't be stopped midway: wait for the end, then cancel.
                while not worker.done():
                    try:
                        await asyncio.wait([worker])
                    except asyncio.CancelledError:
                        continue
                if not worker.cancelled():
                    worker.exception()
                raise
        finally:
            deciding.discard(thread)
        store.append(thread, "notice", code_undo.notice(event, pc_undo.notice_text(result), result, "pc"))
        return result

    # Compact now, What was kept and Undo, from the context ring; see bot_shell/compact_web.py.
    from bot_shell import compact_web

    compact_panel = compact_web.install(
        app,
        store,
        manager,
        authorize=authorize,
        jobs=jobs,
        ready_to_redo=ready_to_redo,
        work=work,
        message_queue=message_queue,
        closing=lambda: lifecycle.closing,
        require_space=(
            store.require_turn_space if isinstance(store, EncryptedStore) else lambda: None
        ),
        models=models,
        cloud=cloud,
        measure_later=remeasure,
    )
    # llama.cpp engines (Models > Runtimes); see bot_shell/runtime_web.py.
    from bot_shell import runtime_web

    runtime_service = runtime_web.install(
        app,
        authorize=authorize,
        body=body,
        library=library,
        models=models,
        workers=lifecycle.workers,
    )
    if library is not None:  # What the model browser's rows say: what is here, and what a click downloads.
        library.strata_need = runtime_service.strata_need
        if models is not None:
            library.listing = lambda: models.catalog()["models"]
    # First launch, ready by itself (first_run.py, batch 327): on a fresh profile, the engine if
    # it's missing, the top pick for this PC (or a model already here), then a fitted load.
    # Only the launcher-started host; fixtures and tests never get it unless they ask.
    from bot_shell import first_run as first_run_flow

    def first_load() -> None:
        try:
            require_idle(reviewing=True, model=True)  # As the Load sheet's own load does.
        except StateError:
            raise i18n.error(
                first_run_flow.HostBusy,
                "hosterr.still_working_model",
                "Foldmate is still working. Let that finish, then load or eject the model.",
            ) from None
        manager.context_manager.invalidate_usage()

    def first_run_task(task: asyncio.Task[Any]) -> None:
        lifecycle.track(task)  # Lock & stop and shutdown cancel it with the rest.

    first_runner = (
        first_run_flow.install(
            app,
            first_run_flow.FirstRun(
                store,
                library=model_library,
                controls=models,
                engines=runtime_service,
                before_load=first_load,
                track=track_download,
                track_task=first_run_task,
                busy=startup.web_setting_up if startup is not None else lambda: False,
                question=lambda: bool(message_queue.for_first_model()),
                unsent=message_queue.left_by_a_restart,
                ready=model_is_here,
            ),
            authorize=authorize,
        )
        if first_run and models is not None and library and not recovery_only
        else None
    )
    if startup is not None and first_runner is not None:
        startup.model_first = first_runner.needs_memory  # Chat first: the engine's setup gives way (1.1.77).
    # The click-to-accept terms (terms.py, 1.1.60): their status and text, and the agreement. Always
    # installed, so About & updates can show the text; the first-launch sheet is gated by terms_gate.
    from bot_shell import terms as terms_flow

    strata_arriving = (  # 1.1.77: only the installed host's (run.py); tests and embedded hosts never start it.
        runtime_web.make_arrival(
            runtime_service,
            allowed=lambda: terms_flow.recorded(store) is not None and not lock_view.app_locked(),
            answering=manager.router.inference.busy,
            library=library,
            models=models,
            track=lifecycle.track,
        )
        if strata_arrival and models is not None and library and not recovery_only
        else None
    )
    card_engine_arriving = (  # 1.1.77: an NVIDIA card's CUDA engine, in the same hosts.
        runtime_web.make_card_engine(
            runtime_service,
            allowed=lambda: terms_flow.recorded(store) is not None and not lock_view.app_locked(),
            answering=manager.router.inference.busy,
            library=library,
            models=models,
            track=lifecycle.track,
            making=lambda: (imagines := getattr(app.state, "imagine", None)) is not None and imagines.busy(),
        )
        if strata_arriving is not None and models is not None and library
        else None
    )
    if card_engine_arriving is not None and getattr(app.state, "imagine", None) is not None:
        from bot_shell import imagine_card

        card_engine_arriving.others.append(imagine_card.Engines(app.state.imagine, card_engine_arriving.still))  # And the CUDA builds Imagine's engines lack.
    terms_flow.install(app, store, authorize=authorize)
    # Private search (Tor): the chat bar's switch for how searches leave (research_route.py).
    research_route.install(app, store, authorize=authorize, body=body)
    # Search options (SEARCHPREFS, 1.1): a conversation's time choice and the sites to skip.
    from bot_shell import search_prefs

    def thread_exists(thread: str) -> bool:
        try:
            store.thread(thread)
        except StateError:
            return False
        return True

    search_prefs.install(app, store, authorize=authorize, body=body, thread_exists=thread_exists)
    # The person's own search engine and key (OWNKEY, 1.1.77).
    from bot_shell import own_search

    own_search.install(app, store, authorize=authorize, body=body)
    office_live.install(app, store, authorize=authorize, body=body)
    # The person's Foldmate account (ACCOUNTS): nothing shown or sent while accounts are closed.
    from bot_shell import foldmate_account_web

    account_keeper = None if recovery_only else foldmate_account_web.install(app, store, authorize=authorize, body=body)
    # Memory estimate, loading guardrails and opt-in idle unload; bot_shell/model_memory_web.py.
    from bot_shell import model_memory_web

    idle_unload = model_memory_web.install(
        app,
        store,
        authorize=authorize,
        body=body,
        models=models,
        library=library,
        blockers={
            "turn": lambda: any(not task.done() for task in jobs.values()) or bool(deciding),
            "coding": lambda: bool(coding and coding.active_thread),
            "inference": router.inference.busy,  # The exclusive hold or any shared request.
            "request": lambda: bool(mutations),
            "closing": lambda: (
                lifecycle.closing or recovery_only or bool(recovery and recovery.busy)
            ),
        },
        activity=lambda: getattr(router.inference.lock, "uses", 0),
        on_unload=manager.context_manager.invalidate_usage,
    )
    if developer is not None and idle_unload is not None:
        # A program's ttl for the model its request loads (LM Studio's; model_memory.py).
        developer.program_ttl = idle_unload.program_ttl
    # One-click startup status and retry; see bot_shell/startup.py.
    from bot_shell import startup as startup_web

    startup_web.install(app, startup, authorize=authorize, body=body)
    # Settings → the container engine: install, the move from Docker Desktop and back
    # (bot_shell/engine_web.py). Its jobs only on the installed host, as startup.
    from bot_shell import engine_web

    # Missing engine packages follow the Models download switch, as model downloads do.
    engine_jobs = (
        engine_web.EngineJobs(
            store,
            startup,
            startup.root,
            downloads_tor=(lambda: library.tor) if library is not None else (lambda: True),
        )
        if startup is not None
        else None
    )
    engine_web.install(app, engine_jobs, authorize=authorize)

    # Exclusive mode: apps holding graphics memory, closed only on the person's own click
    # (bot_shell/gpu_apps_web.py). Desktop session only: the phone has no route to it.
    from bot_shell import gpu_apps_web

    if PLATFORM != "darwin":  # Windows' graphics-memory counters (batch 295).
        gpu_apps_web.install(app, authorize=authorize, body=body)

    # Test this PC (batch 284): one consent, one click, and a report the person saves and sends
    # (bot_shell/pc_test.py). Desktop session only: the phone has no route to it.
    async def delete_test_bot(bot: str) -> None:
        """The test's hidden bot and everything it made, as Delete bot does (no person ever saw
        it, so nothing asks): its turns end, its OpenCode projects are let go, then its records."""
        with store.db() as db:
            made = [row[0] for row in db.execute("SELECT id FROM threads WHERE bot_id=?", (bot,))]
            projects = [
                row[0] for row in db.execute("SELECT id FROM projects WHERE bot_id=?", (bot,))
            ]
        for thread in made:
            task = jobs.get(thread)
            if task is not None and not task.done():
                task.cancel()
            if desktop is not None:
                desktop.command_jobs.stop_thread_now(thread)
        if coding is not None:
            for project in projects:
                with contextlib.suppress(Exception):
                    await coding.release(project)
        deleting_bots.add(bot)
        try:
            with store.maintenance() if isinstance(store, EncryptedStore) else nullcontext():
                retention.delete_bot_records(bot)
                retention.cleanup()
        finally:
            deleting_bots.discard(bot)

    def models_destination() -> Path | None:
        return library.destination() if library is not None else None

    from mcp_bridge import llama_stdio

    gauge = monitor.Monitor()
    # Test this PC checks Windows' engine, web stack and coding container: not on macOS yet.
    pc_tester = None
    if PLATFORM != "darwin":
        pc_tester = pc_test.install(
            app,
            pc_test.PcTest(
                store,
                {
                    "store": store,
                    "manager": manager,
                    "router": router,
                    "coding": coding,
                    "library": library,
                    "models": models,
                    "runtimes": runtime_service,
                    "engine_jobs": engine_jobs,
                    "startup": startup,
                    "domains": domains,
                    "desktop": desktop,
                    "research_session": llama_stdio.private_session,
                    "workers": lifecycle.workers,
                    "track_download": track_download,
                    "models_destination": models_destination,
                    "imagine": getattr(app.state, "imagine", None),  # W692: the app's own.
                    "dictation": getattr(app.state, "dictation", None),  # 1.1.77 (pc_test_parts.py).
                },
                home=Path(local_runtime.WORK).parent,
                hardware=local_hardware.summary,
                monitor=gauge.sample,
                delete_bot=delete_test_bot,
            ),
            authorize=authorize,
            body=body,
            show_in_folder=project_open.show_in_folder,
        )
    if engine_jobs is not None:

        def engine_work_idle() -> bool:
            """This host's own work, for the automatic move to Foldmate's engine (engine_web
            .work_idle: every kind of work that may use web research, the private browser or
            the engine, and Quit begun)."""
            return engine_web.work_idle(
                turns=list(jobs.values()),
                deciding=deciding,
                coding=coding,
                inference=router.inference,
                testing=getattr(pc_tester, "task", None),
                library=library,
                domains=domains,
                store=store,
                closing=lifecycle.closing,
                browsing=browser_view.watching(),
            )

        engine_jobs.work_idle = engine_work_idle
        engine_jobs.quitting = lambda: lifecycle.closing  # Quit began: nothing more starts.
        if startup is not None:
            # W624 (engine_idle): this host's work is use of Foldmate's engine, so it isn't stopped
            # for idleness meanwhile (the idle time starts again when the work ends).
            startup.engine_busy = startup.at_work = lambda: not engine_work_idle()
    app.state.engine_jobs = engine_jobs

    if not recovery_only:

        def host_works() -> bool:
            """What keeps this PC awake (keep_awake.works): this host's own work, and a paired phone in use."""
            now = time.time()
            return keep_awake.works(
                turns=list(jobs.values()),
                coding=coding,
                inference=router.inference,
                commands=desktop.command_jobs if desktop is not None else None,
                models=models,
                library=library,
                engine=engine_jobs,
                updater=getattr(update_checker, "updater", None),
                startup=startup,
                installs=[
                    natural_voice, voice_engines, getattr(app.state, "dictation", None), runtime_service, first_runner,
                    analysis, checkers, getattr(app.state, "coder_programs", None),
                ],  # fmt: skip
                testing=getattr(pc_tester, "task", None),
                imagine=getattr(app.state, "imagine", None),
                worlds=getattr(app.state, "scan_worlds", None),
                phone_used=remote.last_used(now) if remote is not None else None,
                now=now,
            )

        app.state.keep_awake = keep_awake.KeepAwake(
            host_works, lambda: chat_web.ui_preferences(store).get(keep_awake.KEY) is not False
        )

    # Help and Save support report (batch 357, bot_shell/support_report.py): bundled pages from a
    # fixed list, and a scrubbed report the person reads, then saves. Nothing is sent anywhere.
    # Desktop session only: the phone has no route to it.
    from bot_shell import support_report

    def authorize_support(request: Request) -> None:
        """The session checks as everywhere. In recovery-only mode too: the report reads no
        stored data, and it helps most when the profile won't open."""
        try:
            authorize(request)
        except StateError:
            if not recovery_only:
                raise

    support_service = support_report.install(
        app,
        authorize=authorize_support,
        hardware=local_hardware.summary,
        model_status=(lambda: models.status()) if models is not None else None,
        loading=local_runtime.saved_config,
        startup=startup,
        engines=runtime_service.home,
        models_destination=models_destination,
    )

    # Save support bundle (batch 627, bot_shell/support_bundle.py): the report's facts as a zip, with
    # installed models' file names and sizes, the last warnings and errors, and the update channel's
    # kind and the cloud providers' routes as counts. Desktop session only, as the report.
    from bot_shell import support_bundle
    from bot_shell.updates import load_channel_quietly

    support_bundle.install(
        app,
        authorize=authorize_support,
        service=support_service,
        models=(lambda: models.catalog()["models"]) if models is not None else None,
        providers=(lambda: cloud.vault.read()) if cloud is not None else None,
        channel=lambda: (load_channel_quietly(local_runtime.ROOT) or {}).get("kind"),
    )

    # ---- Foldmate Assist (batch 289): AI actions on a selection or a file, from any app ----
    from bot_shell import assist as assist_module

    async def assist_model_ready() -> str | None:
        """None when a model answers; else the code the panel turns into "Load a model"."""
        if models is None:
            return None if manager.model.model_name else "no_model"
        state = (await models.status()).get("status")
        return None if state == "ready" else "loading" if state == "loading" else "no_model"

    def selected_bot() -> str | None:
        """The selected bot, as Continue in Foldmate and the chat bar pick it, else the first bot. Never a
        closed locked companion (C3 review: a selection saved while it was open, or the first bot).

        BARBOT (1.1.51; the owner, 2026-11-18: a chat that "was never a companion" answered as one, with what only
        it remembered, and got its quiet-moment message): never a companion at all. Opening a companion's room
        saves it as the selection, so the chat bar, Do on this page and Continue in Foldmate then started their
        chats as that companion, outside its room, where the chat looks like an ordinary one. A companion talks in
        its room: these use the selected ordinary bot, else the first ordinary one, else none ("Add a bot")."""
        shut = locks.closed_companions(store)
        own = characters.ids(store)
        with store.db() as db:
            row = db.execute("SELECT value FROM shell_meta WHERE key='selection'").fetchone()
            listed = [str(item[0]) for item in db.execute("SELECT id FROM bots ORDER BY rowid LIMIT 4096").fetchall()]
        first = next((item for item in listed if item not in shut and item not in own), None)
        try:
            saved = json.loads(row[0]) if row else {}
        except ValueError:
            saved = {}
        chosen = saved.get("bot_id") if isinstance(saved, dict) else None
        hidden = pc_test.hidden_bots(store)
        usable = isinstance(chosen, str) and chosen not in hidden and chosen not in shut and chosen not in own
        return (chosen if usable else None) or first

    def assist_thread(title: str, message: str) -> str:
        """Continue in Foldmate: a normal conversation with the selected bot, the action and
        the text as its first message, opened as the person's view."""
        bot_id = selected_bot()
        if bot_id is None:
            raise assist_module.AssistError("no_bot")
        # No cloud.mark_new_thread: text taken from another app stays with the local model
        # unless the person picks a cloud one in the chat (local-first).
        with store.batch():
            thread = create_thread(bot_id, title)
            approval_modes.inherit(store, thread)
            store.append(thread, "user", {"text": message})
            with store.db() as db:
                db.execute(
                    "INSERT OR REPLACE INTO shell_meta VALUES ('selection',?)",
                    (json.dumps({"bot_id": bot_id, "thread_id": thread}),),
                )
        return thread

    def assist_show(thread: str) -> None:
        """The window shows the conversation when it gets focus (as a notification's click); the
        installed host also brings it forward (run.py sets app.state.assist_raise)."""
        app.state.open_thread = thread
        raise_window = getattr(app.state, "assist_raise", None)
        if callable(raise_window):
            raise_window()

    def assist_show_draft(thread: str, text: str) -> None:
        """B1162-105/106: Continue in Foldmate hands this chat to the window: the chat bar's unsent text (if any) for the
        chat's box, and that the window opens the chat itself, notifications on or off (attention_opened). Memory only."""
        app.state.open_draft = {"thread": thread, "text": text}
        app.state.open_handoff = thread

    async def assist_stop_screen() -> dict[str, bool]:
        """The pill's Stop while a paired phone views or controls this PC (W542)."""
        screen = desktop.screen if desktop is not None else None
        sharing = screen is not None and screen.pc_view() is not None
        if screen is not None:
            screen.stop_all("stopped_on_pc")
        return {"stopped": sharing}

    async def assist_stop_desktop() -> dict[str, int]:
        stopping = len(desktop.acting()) if desktop is not None else 0
        await tray_stop_desktop()
        return {"stopped": stopping}

    def assist_theme() -> str:
        try:
            return str(chat_web.ui_preferences(store).get("theme", "dark"))
        except Exception:  # An unreadable profile: the dark default.
            return "dark"

    def assist_language(request: Request) -> str:
        """The overlay's pages: the saved language, else the browser's (as index())."""
        try:
            saved = chat_web.ui_preferences(store).get("language")
        except Exception:
            saved = None
        return i18n.choose(saved, request.headers.get("accept-language"))

    assist = assist_module.Assist(
        store,
        model=manager.model,
        inference=router.inference,
        model_ready=assist_model_ready,
        new_thread=assist_thread,
        show_thread=assist_show,
    )
    from bot_shell import tray as tray_module

    # The tray's glass card (batch 340) rides on the overlay's state, with its own one-time
    # tickets and tray session (bot_shell/tray.py), set before the routes that read it.
    menu_overlay = tray_module.MenuOverlay(assist.overlay.clock)
    assist.overlay = menu_overlay
    app.state.assist = assist
    assist.wallet_menu = wallet_fills  # Alt+right-click's "Fill login" rows (PWFILL), or None.
    app.state.wallet_menu = wallet_fills
    assist_module.install(
        app,
        assist,
        authorize=authorize,
        body=body,
        launch_ok=lambda key: secrets.compare_digest(key.encode(), launch_key.encode()),
        theme=assist_theme,
        stop_desktop=assist_stop_desktop,
        language=assist_language,
        stop_screen=assist_stop_screen,
    )
    tray_module.install_menu(app, menu_overlay, body=body, language=assist_language)
    if wallet is not None:
        # The Wallet's quick access (PWQUICK): Ctrl+Alt+P's popup in the Assist panel.
        app.state.wallet_quick = wallet_quick.QuickAccess(
            wallet,
            wallet_copies,
            assist,
            menu=wallet_fills,
            loop=lambda: getattr(app.state, "loop", None),
        )
        wallet_quick.install(
            app, app.state.wallet_quick, assist, authorize=authorize, body=body
        )

    # ---- Foldmate Lens (spec-lens.md): a box on the screen, asked about or acted on ----
    from bot_shell import lens as lens_module

    async def lens_vision() -> bool:
        """Whether the loaded model reads pictures, asked live (/props): model.vision changes
        only when a chat turn measures it."""
        if models is None:
            return bool(getattr(manager.model, "vision", False))
        return bool((await models.status()).get("vision"))

    def lens_bot() -> str | None:
        """The selected bot, as Continue in Foldmate picks it (assist_thread): never a closed companion."""
        return selected_bot()

    def lens_refused(exc: Exception) -> assist_module.AssistError:
        """A refusal in Foldmate's own words (a StateError's or an HTTPException's), for the panel."""
        error = assist_module.AssistError("refused")
        detail = exc.detail if isinstance(exc, HTTPException) else str(exc)
        error.extra = {"message": str(detail)[:300]}  # type: ignore[attr-defined]
        return error

    def lens_can_do() -> str | None:
        if desktop is None:
            return "unavailable"
        bot = lens_bot()
        if bot is None:
            return "no_bot"
        if "desktop_observe" not in store.bot(bot)["tools"]:
            return "no_desktop"
        return None

    def lens_thread(title: str, bar: bool = False) -> str:
        bot = lens_bot()
        if bot is None:
            raise assist_module.AssistError("no_bot")
        # No cloud.mark_new_thread: what the person pointed at stays with this PC's model
        # (local-first, as Assist's Continue).
        with store.batch():
            thread = create_thread(bot, title)
            approval_modes.inherit(store, thread)
        if bar:  # BARFOLDER: a new bar conversation goes into the Chat tree's Bar folder.
            folders.bar_place(store, thread)
        return thread

    def lens_unmade(thread: str) -> None:
        """A conversation the Lens made for a start that was then refused: gone again, so no empty
        "Lens · App" chat is left (the Lens audit). Nothing in it ran."""
        with contextlib.suppress(Exception), store.db() as db:
            retention.delete_thread_records(db, thread)
        with contextlib.suppress(Exception):
            retention.cleanup()  # Its picture's journal now, not at the next start (REV110 L3).

    async def lens_start(title: str, message: str, picture: bytes | None) -> str:
        """Do on this page, and Search the web (LENS11): a normal conversation, its first turn
        started now."""
        thread = None
        try:
            thread = lens_thread(title)
            pictures = (
                [images.save_upload(thread, picture)["id"]]
                if picture is not None and images is not None
                else []
            )
            send_message(thread, message, [], pictures)
        except (StateError, HTTPException) as exc:
            if thread is not None:
                with contextlib.suppress(StateError):
                    if not store.events(thread, limit=1):  # A message sent stays, as in any chat.
                        lens_unmade(thread)
            raise lens_refused(exc) from None
        return thread

    def lens_can_search() -> str | None:
        """Search the web needs a bot with Private web research on (LENS11)."""
        bot = lens_bot()
        if bot is None:
            return "no_bot"
        if "search_web" not in store.bot(bot)["tools"]:
            return "no_web"
        return None

    # The notices that end a turn waiting for the person: a no, a step not handed back, Stop in Foldmate's window.
    lens_ends = ("_denied", "_handed_back", "_withdrawn")
    # thread → (last event, reply (None: the person said no to the step it waited for), step)
    lens_seen: dict[str, tuple[int, str | None, str | None]] = {}
    lens_seen_most = 32  # Do threads followed at once (Inspector's note: bounded).

    def lens_task_view(thread: str) -> dict[str, Any]:
        if locks.companion_chat_closed(store, thread):  # C3: a closed companion's chat shows nothing in the bar.
            lens_seen.pop(thread, None)
            return {"busy": False, "text": "", "step": None, "cards": [], "elsewhere": False, "acting": False}
        busy = thread in deciding or (thread in jobs and not jobs[thread].done())
        after, reply, step = lens_seen.get(thread, (0, "", None))
        shut = locks.closed_companions(store)  # Review 4: a closed companion's room reply has no words here.
        for _ in range(20):  # The events since the last look, a page at a time.
            page = store.events(thread, after=after, limit=100)
            for item in page:
                body = locks.withheld_event(item["kind"], item["body"], shut) if isinstance(item["body"], dict) else {}
                if item["kind"] == "assistant" and isinstance(body.get("text"), str):
                    reply = body["text"]
                elif item["kind"] == "specialist" and isinstance(body.get("tool"), str):
                    step = body["tool"]
                elif item["kind"] == "notice" and str(body.get("key")).endswith(lens_ends) and (reply or "").startswith(APPROVAL_WAIT):
                    reply = None
                after = item["id"]
            if len(page) < 100:
                break
        lens_seen.pop(thread, None)
        lens_seen[thread] = (after, reply, step)  # Newest last: the oldest go first.
        while len(lens_seen) > lens_seen_most:
            lens_seen.pop(next(iter(lens_seen)))
        cards = []
        held = locks.shut_calls(store, thread, shut)  # Review 4 (steps): never a closed companion's card.
        for call in desktop.pending(thread) if desktop is not None else []:
            if str(call) in held:
                continue
            with contextlib.suppress(StateError):
                card = desktop.review(thread, call)
                # The panel shows the words in its own language (the keys and values travel with
                # the English) and an Office card's application. A purchase card's merchant, card
                # and limits stay in Foldmate's window: the panel only flags it (lens.py).
                cards.append(
                    {
                        key: card.get(key)
                        for key in (
                            "call_id",
                            "tool",
                            "summary",
                            "summary_key",
                            "summary_vars",
                            "detail",
                            "detail_key",
                            "detail_vars",
                            "text",
                            "version",
                            "kind",
                            "app",
                        )
                    }
                    | ({"purchase": True} if card.get("purchase") else {})
                    # Why it asks even in Full access ends the English detail; the detail's key has no words for it.
                    | ({"detail_key": None, "detail_vars": None} if card.get("asks_because") else {})
                    | desktop.bar_contract(thread, call, card)  # BAR-01 (W768): the bar's contract.
                )
        elsewhere = bool(
            (coding.pending_for(thread) if coding else [])
            or (domains.pending(thread) if domains else [])
            # 1.1.77: its card shows only in Foldmate's window. While the turn runs, Full access may still answer it;
            # one that went on and answered waits for nothing (an approved screenshot keeps its handle).
            or (not busy and (reply or "").startswith(APPROVAL_WAIT) and browser_waits(thread))
            or thread in imagine_chat.ASKING  # A cloud picture's card: the turn waits for it while it runs.
        )
        denied = reply is None
        if reply is None or (not cards and reply.startswith(APPROVAL_WAIT)):
            reply = ""  # "The card below shows..." is no answer, and no card is below it here.
        speaking = manager.live_speaker.get(thread)
        if isinstance(speaking, dict) and speaking.get("id") in shut:
            busy = False  # Review 4 (steps): closed during its own room turn: nothing of it shows here.
        live = manager.live_text(thread) if busy else ""
        waits = None  # 1.1.77: a web call that waits for Tor's connection says how far it is, as in the main window.
        if busy and not live and research_route.route_for(store, "search_web") == "tor":
            waits = next((row["tor"] for row in running_web(thread, store.handoff(thread), busy) if "tor" in row), None)
        return {
            "busy": busy,
            "text": live or reply,
            "step": step,
            "tor": waits,
            "cards": cards,
            "elsewhere": elsewhere,
            "denied": denied,
            "acting": bool(desktop is not None and thread in desktop.acting()),
        }

    async def lens_decide(
        thread: str,
        call: str,
        approve: bool,
        version: str | None,
        choice: str | None = None,
        task: bool = False,
    ) -> dict[str, Any]:
        """The bar's decision: the lens checked the card, its version, choice and scope (bar_decision);
        this is main chat's own decision (decide_desktop), with the same choice and task."""
        try:
            return await decide_desktop(thread, call, approve, version, None, choice, task=task)
        except (StateError, HTTPException) as exc:
            raise lens_refused(exc) from None

    def lens_keep(title: str, turns: list[dict[str, Any]], picture: bytes, bar: bool = False) -> str:
        """Continue in Foldmate: the picture with the first question, then the answers. The chat
        bar's (LENSBAR) may have no picture, or one that came with a later question ("picture")."""
        thread = None
        try:
            thread = lens_thread(title, bar=bar)
            picture_id = (
                images.save_upload(thread, picture)["id"]
                if images is not None and picture
                else None
            )
        except StateError as exc:
            if thread is not None:
                lens_unmade(thread)
            raise lens_refused(exc) from None
        attached = {"images": [picture_id]} if picture_id else {}
        at = next((i for i, turn in enumerate(turns) if turn.get("picture") is True), 0)
        with store.batch():
            if not turns:
                store.append(thread, "user", {"text": "From Foldmate Lens"} | attached)
            for index, turn in enumerate(turns):
                if turn["role"] == "user":
                    store.append(
                        thread,
                        "user",
                        {"text": turn["text"][:8000]} | (attached if index == at else {}),
                    )
                else:
                    store.append(thread, "assistant", {"text": turn["text"][:40000]})
            with store.db() as db:
                db.execute(
                    "INSERT OR REPLACE INTO shell_meta VALUES ('selection',?)",
                    (json.dumps({"bot_id": store.thread(thread)["bot_id"], "thread_id": thread}),),
                )
        return thread

    # BARPLUS (the owner, 2026-10-29): the bar's Reload last used model (the main chat's own path
    # and checks), and its conversation kept as a normal chat as it's answered (not opened, the
    # selection not changed: it shows in the list; a temporary chat never comes here).
    async def lens_last_model() -> dict[str, Any]:
        if models is None:
            return {"available": False}
        try:
            _load, path = await asyncio.to_thread(autoload_request)
        except AutoloadUnavailable:
            return {"available": False}
        return {"available": True, "name": await asyncio.to_thread(last_label, models, path)}

    async def lens_load_last() -> Any:
        if models is None:
            raise StateError("Model operation is unavailable")
        try:
            load, _path = await asyncio.to_thread(autoload_request)
        except AutoloadUnavailable as exc:
            raise StateError(str(exc)) from None
        require_idle(reviewing=True, model=True)
        manager.context_manager.invalidate_usage()
        result = await models.change("load", load)
        if isinstance(result, dict) and result.get("loaded") is False:
            raise StateError(str(result.get("detail") or "The model didn't load."))
        return result

    async def lens_models() -> dict[str, Any]:
        """BARPICK: the bar's model picker: each installed chat model's id, name and a short line
        (parameters, quantization, size), recent first and the loaded one on top; never a folder."""
        if models is None:
            return {"models": [], "loaded": None}
        catalog = await asyncio.to_thread(models.catalog, True)
        status = await models.status()
        loaded = status.get("model_id") if status.get("status") == "ready" else None
        listed = []
        for item in catalog.get("models") or []:
            details = item.get("details") if isinstance(item.get("details"), dict) else {}
            size = item.get("total_bytes") or item.get("bytes")
            listed.append(
                {
                    "id": item["id"],
                    "name": (str(item.get("display_name") or "") or str(item.get("label") or item["name"]).split(" / ")[-1].removesuffix(".gguf"))[:120],
                    "params": str(details.get("size_label") or "")[:16],
                    "quant": str(item.get("quantization") or "")[:16],
                    "gb": round(size / 1e9, 1) if isinstance(size, int) else None,
                    "context": item.get("trained_context") if type(item.get("trained_context")) is int else None,
                    "repo": str(item.get("repo") or "")[:120],  # Whose logo the row shows (model-logos.js makerOf).
                    "tools": bool(details.get("tools")),
                    "vision": bool(item.get("vision_projector")),
                    "loaded": item["id"] == loaded,
                    "used": item.get("loaded_at") or 0,
                }
            )
        listed.sort(key=lambda entry: (not entry["loaded"], -float(entry["used"] or 0), entry["name"].lower()))
        return {"models": listed, "loaded": loaded}

    async def lens_load_model(model_id: str, standard: bool = False) -> Any:
        """BARPICK: the picker's load of an installed model, the main picker's own (load_installed:
        its preset, the idle checks, the previous model again if this one fails). standard: on the
        standard engine, after the big model engine failed to load it."""
        await load_installed(model_id, bar=True, standard=standard)  # False: it was the loaded one already.
        return {"loaded": True}

    def lens_chat_used(thread: str) -> None:
        """1.1.77: a question in the bar counts as use of its opened locked chat, as the window's requests do."""
        is_locked, closed, above = lock_view.gate(thread)
        if is_locked and not closed:
            lock_view.touch(thread, above)

    def lens_bar_save(
        thread: str | None, title: str, turns: list[dict[str, Any]], picture: bytes
    ) -> str:
        made = thread is None
        if thread is None:
            thread = lens_thread(title, bar=True)
        try:
            picture_id = (
                images.save_upload(thread, picture)["id"]
                if images is not None and picture
                else None
            )
        except StateError as exc:
            if made:
                lens_unmade(thread)
            raise lens_refused(exc) from None
        attached = {"images": [picture_id]} if picture_id else {}
        lens_chat_used(thread)
        with store.batch():
            for turn in turns:
                if turn["role"] == "user":
                    extra = attached if turn.get("picture") is True else {}
                    store.append(thread, "user", {"text": turn["text"][:8000]} | extra)
                else:
                    store.append(thread, "assistant", {"text": turn["text"][:40000]})
        return thread

    # BARTOOLS (W615, the owner 2026-11-02: "a tools button ... so you could enable web, computer
    # use"): the bar's Tools show the selected bot's own switches, read only (None: no bot; desktop
    # None on a host without desktop control). A question with a tool on is a turn of the bar's kept
    # chat, the bot's own conversation, made by the main manager as Do's is (its approvals,
    # lockdown and desktop worker), with only the families switched on in the bar (bar_scope). The
    # chat isn't opened and the selection doesn't move (as the bar's saves).
    bar_families = {"web": "browser", "desktop": "desktop", "commands": "shell", "pictures": imagine_chat.FAMILY}  # BARKIT

    def bar_approval_reason(thread: str) -> str | None:
        """Why the bar can't change this conversation's approval mode now, or None: "lockdown", a Code
        project automation's run or a program's conversation (always Ask, as main chat)."""
        if lockdown.active():
            return "lockdown"
        if approval_modes.code_run(store, thread):
            return "automation"
        if approval_modes.program_conversation(store, thread):
            return "program"
        return None

    def bar_approval_view(thread: str | None) -> dict[str, Any]:
        """W768 (BARBADGE): the bar's approval-mode badge for the bar's conversation: the mode main chat
        shows for it (approval_modes.mode), its label, the modes to choose from, and whether the bar can
        change it. Before the bar has a conversation: the bot's default, which a new chat starts in."""
        labels = {
            "ask": i18n.text("mode.ask", "Ask every time"),  # Main chat's own names (composer.js MODES).
            "auto": i18n.text("mode.auto", "Approve for me"),
            "full": i18n.text("mode.full", "Full access"),
        }
        if thread is None:
            bot = lens_bot()
            mode = approval_modes.bot_default(store, bot) if bot is not None else "ask"
            reason: str | None = "no_chat"
        else:
            mode = approval_modes.mode(store, thread)
            reason = bar_approval_reason(thread)
        return {
            "mode": mode,
            "label": labels[mode].text,
            "label_key": labels[mode].key,
            "choices": [
                {"value": choice, "label": labels[choice].text, "label_key": labels[choice].key}
                for choice in approval_modes.MODES
            ],
            "can_change": reason is None,
            "reason": reason,
            "full_known": chat_web.ui_preferences(store)["full_access_known"] is True,
        }

    def bar_set_approval(thread: str, value: Any, confirm: Any) -> dict[str, Any]:
        """W768: the bar's approval-mode change, through set_approval_mode (main chat's setter and checks).
        Refused with a fixed code (lockdown, or the chat's own rule) or the setter's own words."""
        if bar_approval_reason(thread) == "lockdown":
            raise assist_module.AssistError("lockdown")
        try:
            set_approval_mode(thread, value, confirm)
        except HTTPException as exc:
            refused = assist_module.AssistError("confirm", 400)
            refused.extra = {"message": str(exc.detail)[:300]}  # type: ignore[attr-defined]
            raise refused from None
        except StateError as exc:
            refused = assist_module.AssistError("refused", 409)
            refused.extra = {"message": str(exc)[:300]}  # type: ignore[attr-defined]
            raise refused from None
        return bar_approval_view(thread)

    def lens_bar_access() -> dict[str, Any]:
        bot = lens_bot()
        # BARKIT (1.1.74): PC commands (the bot's own switch, as main chat's) and Pictures (Imagine on this host; the bot
        # has a tool on, as imagine_chat.offered asks). None: not on this host.
        pictures = getattr(app.state, "imagine_quick", None) is not None
        if bot is None:
            off = False if desktop is not None else None
            return {"bot": False, "web": False, "desktop": off, "commands": off, "pictures": False if pictures else None}
        tools = store.bot(bot)["tools"]
        web_on = any(name in ("search_web", "read_url") or name.startswith("browser_") for name in tools)
        return {
            "bot": True,
            "web": web_on,
            "desktop": "desktop_observe" in tools if desktop is not None else None,
            "commands": "desktop_command" in tools if desktop is not None else None,
            "pictures": bool(tools) if pictures else None,
        }

    async def lens_speak(piece: dict[str, Any]) -> speech_engine.Spoken:
        """BARREADALOUD: one piece with the voice chosen for Read aloud, as the main chat's /api/voice/natural/speak
        speaks it (a voice that speaks in Foldmate's own window answers here as its fallback does)."""
        service = getattr(app.state, "natural_voice", None)
        if service is None:
            raise StateError("Read aloud isn't available")
        return await service.speak_piece(piece)

    def lens_speech() -> dict[str, Any]:
        """The chat bar reads as the main window does: the same speed, languages and voices (1.1.77)."""
        service, ui = getattr(app.state, "natural_voice", None), chat_web.ui_preferences(store)
        return {
            "languages": [] if service is None else service.speaks(),
            "rate": ui.get("read_aloud_rate") or 1,
            "voice": "",
            "chosen": None if service is None else voice_natural_web.chosen_voice(service),
        }

    def lens_picture_choice() -> dict[str, Any]:
        quick = getattr(app.state, "imagine_quick", None)
        if quick is None:
            raise StateError("Imagine isn't available")
        return quick.chat_choice()

    def lens_set_picture_choice(model: Any) -> dict[str, Any]:
        quick = getattr(app.state, "imagine_quick", None)
        if quick is None:
            raise StateError("Imagine isn't available")
        return quick.set_chat_choice(model)

    async def lens_bar_task(
        thread: str | None,
        title: str,
        message: str,
        picture: bytes | None,
        tools: frozenset[str],
        notes: bool = False,
    ) -> str:
        made = thread is None
        try:
            if thread is not None and locks.companion_chat_closed(store, thread):
                raise StateError(CHAT_LOCKED)  # C3: the bar never continues a closed companion's chat.
            if thread is None:
                thread = lens_thread(title, bar=True)
            if notes:  # BAR-06 (W768): the notebook is attached before this turn's first step sees the tools.
                default = notebooks.default_id(store)
                if default is None:
                    raise StateError("no_notebook")
                notebooks.set_attached(store, thread, default)
            pictures = (
                [images.save_upload(thread, picture)["id"]]
                if picture and images is not None
                else []
            )
            # The bar's view of the chat starts at this question: an earlier answer never shows as its.
            lens_task_view(thread)
            lens_seen[thread] = (lens_seen[thread][0], "", None)
            bar_scope[thread] = frozenset(bar_families[name] for name in tools) | (
                frozenset({"notebook"}) if notes else frozenset()
            )  # The notebook family only when Ask my notes is on (its tools under their normal policy).
            lens_chat_used(thread)
            send_message(thread, message, [], pictures, keep_selection=True)
        except (StateError, HTTPException) as exc:
            if made and thread is not None:
                with contextlib.suppress(StateError):
                    if not store.events(thread, limit=1):
                        lens_unmade(thread)
            raise lens_refused(exc) from None
        return thread

    def lens_open_view(view: str) -> None:
        """The chat bar picker's + menu: this window forward with its Cloud models sheet open (W536,
        API provider: "cloud_models") or on Models (W615, Model browser: "models"), once and only
        while fresh (attention_opened), as the tray's Settings."""
        app.state.open_view = {
            "view": view,
            "until": time.monotonic() + assist_module.OPEN_VIEW_SECONDS,
        }
        raise_window = getattr(app.state, "assist_raise", None)
        if callable(raise_window):
            raise_window()

    lens = lens_module.Lens(
        assist,
        vision=lens_vision,
        cloud=cloud,
        hooks=lens_module.Hooks(
            can_do=lens_can_do,
            start_task=lens_start,
            task_view=lens_task_view,
            task_decide=lens_decide,
            task_stop=stop_thread,
            keep=lens_keep,
            show_thread=assist_show,
            show_draft=assist_show_draft,
            can_search=lens_can_search,
            search=lens_start,
            last_model=lens_last_model,
            load_last=lens_load_last,
            models_list=lens_models,  # BARPICK
            load_model=lens_load_model,
            save=lens_bar_save,
            zero_retention=lambda: zero_retention.on(store),
            chat_read=compact_panel.read,  # BARCTX: the bar's popover, the PC page's own reads.
            chat_begin=compact_panel.begin,
            add_provider=lambda: lens_open_view("cloud_models"),  # W536: the bar picker's + menu's API provider.
            open_models=lambda: lens_open_view("models"),  # W615: its Model browser.
            bar_access=lens_bar_access,  # BARTOOLS (W615)
            bar_task=lens_bar_task,
            bar_approval=bar_approval_view,  # W768: the approval-mode badge.
            picture_choice=lens_picture_choice,  # BARKIT (1.1.74)
            set_picture_choice=lens_set_picture_choice,
            speak=lens_speak,  # BARREADALOUD (1.1.74)
            speech=lens_speech,
            bar_set_approval=bar_set_approval,
            chat_closed=lock_view.chat_closed,
        ),
    )
    locks.on_shut(store, lens.forget_closed)  # 1.1.77: the bar ends with a chat that is locked now,
    on_thread_gone(lens.forget)  # and with one that is deleted.
    locks.CLOSERS.setdefault(store, []).append(lens.lock_now)
    # Assist's Search the web (ASSISTSEARCH): the same start and the same check as Lens's.
    assist.can_search, assist.search_web = lens_can_search, lens_start
    assist.lens = lens
    app.state.lens = lens
    lens.sight = manager.sight

    # Transcribe a window (TRANS, transcribe.py): a finished transcript is kept as a conversation
    # with the selected bot, its text attached as a document (so the bot answers questions about
    # it), and nothing sent to a model until the person asks. Called on the recorder's thread.
    def transcript_keep(kept: Any) -> str:
        if documents is None:
            raise StateError("Transcripts need the encrypted desktop host")
        when = time.strftime("%Y-%m-%d %H.%M")
        minutes = max(1, round(float(kept.seconds) / 60))
        app_name = str(kept.app)[:60]
        thread = lens_thread(f"Transcript · {app_name}")
        saved = None
        try:
            saved = documents.save(
                kept.text().encode("utf-8"),
                f"Transcript - {app_name} - {when}.txt",
                captions=list(kept.captions) or list(kept.pieces),
            )
            refs = documents.bind(thread, [saved["id"]], None)
        except StateError:
            # Not bound, so no conversation has it: the saved text goes too (B1162-199). Try again
            # on the pill saves it afresh.
            if saved is not None:
                try:
                    with documents.lock, store.db() as db:
                        documents.forget(db, [saved["id"]])
                except StateError:
                    pass
            lens_unmade(thread)
            raise
        text = f"Transcript of {app_name}, about {minutes} minute{'s' if minutes != 1 else ''}."
        if kept.failed:
            text += " Some speech couldn't be transcribed, so parts of it are missing."
        if kept.ended in ("closed", "limit", "behind", "capture"):  # MODEL-FACING: read by the bot.
            text += " Recording stopped on its own, so the end may be missing."
        if kept.dropped > 0:  # MODEL-FACING: read by the bot.
            text += " Some audio was missed while recording, so parts of it are missing."
        try:
            store.append(thread, "user", {"text": text, "documents": refs})
        except StateError:
            # No message, no transcript: the bound document and the empty chat go too (as above). A
            # failed snapshot poisons the store, so nothing more can be removed then; the error stands.
            try:
                with documents.lock, store.db() as db:
                    documents.forget(db, [saved["id"]])
            except StateError:
                pass
            try:
                lens_unmade(thread)
            except StateError:
                pass
            raise
        return thread

    # 1.1.77: Summary and to-dos, the button beside a transcript (transcript_summary.py).
    def summary_model(chat: str) -> Any:
        return cloud.model(chat) if cloud is not None and cloud.is_cloud(chat) else None

    async def summary_measure(chat: str, text: str) -> int:
        return int((await (summary_model(chat) or manager.model).measure([{"role": "user", "content": text}], []))["tokens"])

    async def summary_room(chat: str, text: str) -> dict[str, Any]:
        """What a message like this leaves free for its documents, beside the bot's instructions, its tools and the reply."""
        same, asked = temporary_chats.temporary(store, chat), summary_model(chat)
        if asked is None:
            found = await manager.measure_draft(chat, text, [])
            return {"capacity": found["capacity"], "free": found["input_limit"] - found["alone_tokens"], "same": same}
        schemas = await manager.schemas(chat)
        messages = [{"role": "system", "content": manager.system_prompt(chat, schemas)}, {"role": "user", "content": text}]
        found = await asked.measure(messages, schemas)
        return {"capacity": found["capacity"], "free": context_budget(found)[1] - found["tokens"], "same": same}

    async def summary_ask(chat: str, messages: list[dict[str, str]], tokens: int) -> tuple[str, bool]:
        from bot_shell.assist import QuietView  # noqa: PLC0415

        asked = summary_model(chat)
        if asked is not None:
            answer = await asked.complete(messages, [])
        else:
            asked = QuietView(manager.model, tokens)  # Thinking off, in the one inference queue.
            answer = await router.inference.run(lambda: asked.complete(messages, []))
        stats = getattr(asked, "last_stats", None)
        cut = isinstance(stats, dict) and stats.get("finish") == "length"
        return (str(answer.get("content") or "") if isinstance(answer, dict) else ""), cut

    def summary_beside(chat: str, title: str) -> str:
        """The new chat, private as its source is: the same bot, folder, lock and cloud model. A temporary chat's own."""
        if temporary_chats.temporary(store, chat):
            return chat
        with store.batch():
            made = create_thread(store.thread(chat)["bot_id"], title)
            approval_modes.inherit(store, made)
            with store.db() as db:
                for prefix in ("folder:", locks.CHAT):
                    row = db.execute("SELECT value FROM shell_meta WHERE key=?", (prefix + chat,)).fetchone()
                    if row is not None:
                        db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (prefix + made, row[0]))
            picked = cloud.live(chat) if cloud is not None and cloud.is_cloud(chat) else None
            if picked is not None:
                apply_pick(made, {"provider": picked["provider"], "model": picked["model"]})
        if locks.VIEWS.get(store) is not None:
            locks.VIEWS[store].opened_copy(chat, made)
        return made

    def summary_undo(source: str, made: str, saved: list[str]) -> None:
        with contextlib.suppress(Exception), documents.lock, store.db() as db:
            documents.forget(db, saved)
        if made != source and not store.events(made, limit=1):
            lens_unmade(made)

    @app.post("/api/threads/{thread}/documents/{document}/summary")
    async def transcript_summary_route(thread: str, document: str, request: Request) -> Any:
        authorize(request)
        from starlette.responses import StreamingResponse  # noqa: PLC0415

        from bot_shell import transcript_summary  # noqa: PLC0415

        text, title = transcript_summary.checked(await body(request))
        store.thread(thread)
        if documents is None or not documents.used_in(thread, document) or await asyncio.to_thread(documents.transcript, document) is None:
            raise transcript_summary.gone()
        shared = cloud.optins(thread) if cloud is not None else None
        if shared is not None and "attachments" not in shared:
            raise attachments_refused(cloud, thread)
        if thread in jobs and not jobs[thread].done() and temporary_chats.temporary(store, thread):
            raise StateError("Wait for the current reply to finish before sending attached files")
        if shared is None and await assist_model_ready() is not None:
            raise StateError("No model is loaded yet. Load one from the model picker at the top, then send.")
        host = transcript_summary.Host(
            documents, summary_measure, summary_room, summary_ask, summary_beside,
            lambda chat, said, ids, modes: send_message(chat, said, [], docs=ids, doc_modes=modes, keep_selection=True) and None,
            summary_undo,
        )  # fmt: skip
        steps = transcript_summary.told(transcript_summary.summary(host, thread, document, text, title), {"started": True})

        async def counted() -> AsyncIterator[str]:
            with track():  # Running work until it ends or the page leaves: a model switch or the idle unload cut it off.
                async for step in steps:
                    yield step

        return StreamingResponse(
            counted(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    app.state.transcript_keep = transcript_keep
    app.state.transcript_open = assist_show
    lens_module.install(app, lens, authorize=authorize, body=body)
    # Notes (NOTES, 520): Options > Notes here, and the notes panel beside the bar (its session).
    notes_web.install(app, store, authorize=authorize, body=body, overlay=assist.overlay)
    code_terminal.install(app, store, terminals, authorize=authorize, body=body)  # The Code tab's terminal.
    app.state.code_terminals = terminals  # For the host's own tests: they replace its OS layer (terminals.runner).
    # Notebooks (NB1): folders of Markdown pages, attached to a conversation (notebooks_web.py).
    notebooks_web.install(
        app,
        store,
        authorize=authorize,
        body=body,
        overlay=assist.overlay,
        private_home=recovery.profiles.home if recovery else store.path.parent,
    )

    # Start in the tray at Windows sign-in (App settings); see bot_shell/sign_in_start.py.
    # Desktop session only: the phone has no route to it.
    from bot_shell import sign_in_start

    if PLATFORM != "darwin":  # Windows' sign-in entry; a Mac's LaunchAgent comes later (295).

        @app.get("/api/sign-in-start")
        async def sign_in_start_status(request: Request) -> dict[str, Any]:
            authorize(request)
            return await asyncio.to_thread(sign_in_start.view)

        @app.post("/api/sign-in-start")
        async def sign_in_start_change(request: Request) -> dict[str, Any]:
            authorize(request)
            enabled = (await body(request)).get("enabled")
            return await asyncio.to_thread(sign_in_start.set_enabled, enabled)

    if startup is not None:

        def admit_startup_load() -> None:
            # At least the rule of a manual load: no turn, approval, coding run, connection
            # call, bot removal, settings change, backup/recovery or Lock & stop in flight.
            if lifecycle.closing:
                raise StateError("Foldmate is stopping.")
            if recovery is not None and recovery.busy:
                raise i18n.error(
                    StateError,
                    "error.load_after_recovery",
                    "A backup or recovery is running. Load the model afterwards.",
                )
            try:
                require_idle(model=True)
            except StateError:
                raise i18n.error(
                    StateError,
                    "error.load_after_chat",
                    "Foldmate is still working in a chat. Load the model when it has finished.",
                ) from None
            manager.context_manager.invalidate_usage()

        startup.admit = admit_startup_load

    @contextmanager
    def track() -> Iterator[None]:
        """Phone actions count as running requests for Lock & stop and recovery."""
        task = asyncio.current_task()
        if task is not None:
            lifecycle.requests.add(task)
            mutations.add(task)
        try:
            yield
        finally:
            if task is not None:
                lifecycle.requests.discard(task)
                mutations.discard(task)

    def read_image(thread: str, identifier: str) -> bytes:
        if images is None or not identity(identifier):
            raise HTTPException(404, "Screenshot unavailable")
        try:
            return images.read(thread, identifier)
        except (OSError, StateError):
            raise HTTPException(404, "Screenshot unavailable") from None

    def note(thread: str, text: str) -> None:
        store.append(thread, "decision", {"text": text, "remote": True})

    async def model_summary() -> dict[str, Any] | None:
        """The loaded model for the phone's header: file name only, never a path."""
        if models is None:
            return None
        status = await models.status()
        summary = {
            key: status.get(key) for key in ("status", "name", "label", "capacity", "vision")
        } | ({"strata": True} if status.get("engine") == local_runtime.STRATA else {})
        if status.get("status") == "ready":
            # The loaded model's thinking levels and the PC's choice for it (1.1.8): the
            # composer's own view, with the desktop's labels.
            key = status.get("model_key")
            summary["reasoning"] = reasoning.view(
                status.get("reasoning_controls"), reasoning.saved(store, key), key
            )
        # A load or switch is running: the phone offers Cancel, as the PC's Eject does then. Its own load counts from
        # the press, while the model folders are still read: the phone follows it only while this says so.
        summary["loading"] = phone_loading() or (
            bool(status.get("busy")) and status.get("operation") in ("load", "switch")
        )
        summary["cancelling"] = bool(status.get("cancelling"))
        # A load the phone started that failed after its answer (Load my last model): why, keyed,
        # until the model is ready or anything loads, ejects or switches it after that failure
        # (models.changes moved; the lead's review). Its engine lines stay on the PC.
        started = phone_load["task"]
        if (
            started is not None
            and started.done()
            and not started.cancelled()
            and started.exception() is not None
            and not summary["loading"]
            and status.get("status") != "ready"
            and getattr(models, "changes", 0) == phone_load["changes"]
        ):
            failure = started.exception()
            code = getattr(failure, "code", None)
            summary["load_failed"] = {
                "code": code if isinstance(code, str) else "model_load_failed",
                "detail": str(failure)[:300],
                "at": phone_load["at"],
            } | i18n.keyed(failure)
        if status.get("status") != "ready":
            # A fixed code only: the last model needs PrismML's engine or Strata (set up on the PC).
            try:
                await asyncio.to_thread(autoload_request)
            except AutoloadUnavailable as exc:
                if exc.code in remote_web.MODEL_HINTS:
                    summary["hint"] = exc.code
        return summary

    def phone_load_ended(done: asyncio.Future[Any]) -> None:
        """Its exception retrieved here (never "never retrieved"), and if it failed, the change
        count then: a later load, eject or switch makes that failure old news (model_summary)."""
        if not done.cancelled() and done.exception() is not None:
            phone_load["changes"] = getattr(models, "changes", 0)

    async def reload_last_from_phone() -> dict[str, Any]:
        """The phone's "Load my last model" (1.1.7, the owner's OK): last_model_request's checks,
        then the load starts and the phone gets the model's state as GET /api/model shows it, and
        polls that. models.change awaits the whole load (tens of seconds), longer than a request
        over Tor should wait. A refusal at the load's start (the memory guardrail, another app's
        model) still answers this request: it waits up to PHONE_LOAD_GRACE seconds for one."""
        load = await last_model_request()
        task = asyncio.ensure_future(models.change("load", load))
        task.add_done_callback(phone_load_ended)
        phone_load.update(task=task, at=time.time())
        await asyncio.wait({task}, timeout=PHONE_LOAD_GRACE)
        if task.done():
            task.result()  # Its refusal, keyed, for the phone; or the model, ready.
        return dict(await model_summary() or {})

    async def cancel_model_load() -> dict[str, Any]:
        """The phone's Cancel while a model loads: the PC's Eject then. It never loads one."""
        if models is None:
            raise i18n.error(StateError, "error.nothing_loading", "No model is loading any more.")
        if phone_loading() and not models.busy:  # Its load still reads the model folders: nothing has started.
            phone_load["task"].cancel()
            return {"cancelled": True, "stopped": True}
        return await models.cancel_load()

    # The paired phone's versions of the turn-starting operations: each marks the user message
    # it sends, starts or edits as the phone's, so MCP Always allow never applies to that turn
    # (security review M2). Same parameters, so the phone's feature checks still see them.
    def send_from_phone(
        thread: str,
        text: Any,
        supplied: Any,
        pictures: Any = (),
        research: Any = None,
        route: Any = None,
        docs: Any = None,
        device: str | None = None,
        chosen_skills: Any = None,
        camera_note: Any = None,
        scans: Any = None,
        live_view: bool = True,
        on_screen: bool = False,
    ) -> dict[str, Any]:
        bar_scope.pop(thread, None)
        return send_message(
            thread,
            text,
            supplied,
            pictures,
            research,
            route,
            docs,
            phone=True,
            device=device,
            chosen_skills=chosen_skills,
            camera_note=camera_note,
            scans=scans,
            live_view=live_view,
            on_screen=on_screen,
        )

    # ---- TEXTBAR (1.1.77, screen_work.py): the text bar over the screen on the phone -------------------------------
    def turn_state(thread: str) -> dict[str, Any]:
        """Whether a conversation's turn runs, how its last one ended, and what it does beside the desktop's steps."""
        now = activity.active.get(thread)
        stage = None if now is None else "model" if now[0] == "model" else "browser" if now[1] == SPECIALISTS["browser"] else now[0]
        return {
            "busy": thread in deciding or (thread in jobs and not jobs[thread].done()),
            "outcome": turn_outcomes.get(thread),
            "stage": "person" if thread in activity.person_using else stage,
        }

    def screen_thread(bot_id: str, text: str, approves: bool) -> str:
        """The text bar's new chat: a phone's, in the approval mode the person gave this bot, while phones may follow
        a chat's mode at all (the PC's setting) and this one ``approves`` (its Approve actions: a mode with fewer cards
        needs it, as raising a chat's mode does). Else it asks, as any chat a phone starts."""
        thread = phone_thread(bot_id, text)
        if approves and approval_modes.phones_follow(store):
            approval_modes.inherit(store, thread)
        return thread

    async def screen_model_ready(thread: str) -> bool:
        if models is None or not local_turn(thread, {"research": None, "route": None}):
            return True
        listening = getattr(models, "listening", None)
        return not models.busy and not (callable(listening) and listening() is False)

    async def screen_model_load() -> None:
        """The model used last, loaded as the phone's own Load my last model does; a load that already runs is waited for."""
        if not models.busy and not phone_loading():
            await reload_last_from_phone()
        while True:
            found = await model_summary() or {}
            if found.get("status") == "ready" and not models.busy:
                return
            failed = found.get("load_failed")
            if failed:
                problem = StateError(str(failed["detail"]))
                problem.key, problem.vars = failed.get("key"), failed.get("vars") or {}  # type: ignore[attr-defined]
                raise problem
            if not found.get("loading") and not models.busy:
                raise i18n.error(StateError, "work.no_model", "No model could be loaded. Load one on the computer, then send again.")
            await asyncio.sleep(screen_work.LOAD_LOOK)

    def may_use_desktop(bot_id: str) -> bool:
        return "desktop_observe" in store.bot(bot_id)["tools"]

    def lend_desktop(thread: str, on: bool) -> None:
        """Desktop control for this conversation's turn, from a phone that may control the computer itself."""
        if desktop is not None:
            (desktop.lent.add if on else desktop.lent.discard)(thread)

    async def send_now_from_phone(thread: str, identifier: str) -> dict[str, bool]:
        return await send_queued_now_op(thread, identifier, phone=True)

    def edit_from_phone(
        thread: str, event: Any, text: Any, device: str | None = None
    ) -> dict[str, Any]:
        # device: the phone's upload tag, so a room's bots are those this phone may use.
        result = dict(chat_actions.edit(thread, event, text, phone=True, device=device))
        phone_started(thread, event)  # PHONETURN (1.1.68): its reply reads as this phone may.
        # Marked once the edit is accepted (a refused edit changes nothing). The new turn only
        # starts after this synchronous step, long before it could reach an MCP call.
        with store.db() as db:
            db.execute(
                "UPDATE events SET body=json_set(body,'$.phone',json('true')) WHERE id=? AND thread_id=? AND kind='user'",
                (event, thread),
            )
        return result

    def generate_from_phone(thread: str, event: Any) -> dict[str, Any]:
        """Generate AI response, or Regenerate the latest reply, from the paired phone. The
        message is marked as the phone's before its turn starts, so MCP Always allow never
        applies to that turn (security review M2)."""

        def mark(thread: str, user_event: int) -> None:
            phone_started(thread, user_event)  # PHONETURN (1.1.68): its reply reads as this phone may.
            with store.db() as db:
                db.execute(
                    "UPDATE events SET body=json_set(body,'$.phone',json('true')) WHERE id=? AND thread_id=? AND kind='user'",
                    (user_event, thread),
                )

        return dict(chat_actions.generate(thread, event, before_start=mark))

    # The paired phone's attachments (2026-09-30): the same validators and storage as the PC's.
    # Photos arrive as PNG re-encoded by the phone's browser; save_upload strips optional PNG
    # chunks (EXIF, text) again. Documents use the PC's one reader. device is the phone's upload
    # tag: its unsent uploads are bounded, and only it can send or remove its unsent documents.
    def upload_image_op(thread: str, png: bytes, device: str | None = None) -> dict[str, Any]:
        if images is None:
            raise StateError("Images need the encrypted desktop host")
        return images.save_upload(thread, png, device=device)

    async def upload_document_op(
        data: bytes, name: str, thread: str | None, device: str | None = None
    ) -> dict[str, Any]:
        if documents is None or documents.receive is None:
            raise StateError("Documents need the encrypted desktop host")
        return await documents.receive(data, name, thread, device)

    def discard_document_op(identifier: str, device: str | None = None) -> dict[str, Any]:
        if documents is None:
            raise StateError("Documents need the encrypted desktop host")
        documents.discard(identifier, device=device)
        return {"discarded": True, "cleanup": retention.cleanup()}

    def upload_kinds() -> dict[str, bool]:
        from bot_shell import documents as document_parsing

        return {
            "image": images is not None,
            "document": documents is not None,
            "pdf": documents is not None and document_parsing.pdf_available(),
        }

    # ---- 1.1.8: the paired phone's control of this PC's session (remote_control.py) ------------
    PHONE_MODELS = 100  # The phone's model list, recent first.
    PHONE_FIT_SECONDS = 3.0  # Each fit estimate validates a load: past this, "fits" is null.
    seen_reasoning: dict[str, Any] = {"key": None, "at": 0.0, "value": (None, None)}

    async def loaded_reasoning() -> tuple[dict[str, Any] | None, str | None]:
        """The loaded model's thinking controls and its key, as the composer's switch reads them
        (models.status), kept for 5 s per model change: the phone's thread page reads them on
        every update. (None, None) while no model is ready."""
        if models is None:
            return manager.model.template_controls, manager.model.model_name
        key = (getattr(models, "changes", 0), bool(models.busy))
        if seen_reasoning["key"] == key and time.monotonic() - seen_reasoning["at"] < 5:
            return seen_reasoning["value"]
        status = await models.status()
        value = (
            (status.get("reasoning_controls"), status.get("model_key"))
            if status.get("status") == "ready"
            else (None, None)
        )
        seen_reasoning.update(key=key, at=time.monotonic(), value=value)
        return value

    async def phone_thinking_check(
        level: Any, thread: str | None = None
    ) -> tuple[dict[str, Any] | None, str | None]:
        """A chat's own thinking level as the phone picks it: one the loaded model offers (the
        composer's own rule), and not for a cloud chat, whose model thinks on its own terms."""
        if level is not None and level not in chat_thinking.LEVELS:
            raise HTTPException(400, "Choose a thinking level the model offers")
        if (
            level is not None
            and thread is not None
            and cloud is not None
            and cloud.is_cloud(thread)
        ):
            raise coded(
                i18n.error(
                    StateError,
                    "phone.thinking_cloud",
                    "This chat uses a cloud model; its thinking level is set on your computer.",
                ),
                "cloud_chat",
            )
        ctl, key = await loaded_reasoning()
        if level is not None and ctl is None:
            raise coded(
                i18n.error(
                    StateError,
                    "phone.no_model",
                    "No model is loaded on your computer. Load one first.",
                ),
                "no_model",
            )
        if level is not None and (
            not ctl or not ctl.get("thinking") or level not in ctl["options"]
        ):
            raise coded(
                i18n.error(
                    StateError,
                    "phone.thinking_unavailable",
                    "The loaded model doesn't offer that thinking level.",
                ),
                "thinking_unavailable",
            )
        return ctl, key

    async def phone_thinking_set(thread: str, level: Any) -> dict[str, Any]:
        ctl, key = await phone_thinking_check(level, thread)
        chat_thinking.choose(store, thread, level, ctl)
        return chat_thinking.view(store, thread, ctl, key)

    async def phone_thinking_view(thread: str) -> dict[str, Any]:
        ctl, key = await loaded_reasoning()
        return chat_thinking.view(store, thread, ctl, key)

    def phone_busy() -> StateError:
        return coded(
            i18n.error(
                StateError,
                "model.pc_busy",
                "Foldmate is still working. Let that finish, then load or eject the model.",
            ),
            "pc_busy",
        )

    def controls_off() -> StateError:
        return coded(
            i18n.error(StateError, "model.controls_off", "Model controls are off in this host."),
            "controls_off",
        )

    async def phone_models() -> dict[str, Any]:
        """The phone's model picker: installed chat models, recent first, at most PHONE_MODELS,
        each with a shown name, its size in bytes, whether it is loaded and whether it fits beside
        the other apps now (the memory guardrail's estimate, as the Load sheet's, for as many as
        PHONE_FIT_SECONDS allows; null after them or when it can't tell). No path, folder or
        setting leaves the PC."""
        if models is None:
            raise controls_off()
        controls = models
        from bot_shell import model_memory
        from bot_shell.developer_api import is_loaded, load_settings

        def read() -> dict[str, Any]:
            catalog = controls.catalog()
            try:
                running = controls.listening() is True
                loaded = local_runtime.read_config().get("model") if running else None
            except (OSError, ValueError, KeyError, TypeError):
                loaded = None
            listed = sorted(
                catalog["models"],
                key=lambda item: (-(item.get("loaded_at") or 0), str(item.get("name")).lower()),
            )[:PHONE_MODELS]
            settings = model_memory.read(store)
            budget = time.monotonic() + PHONE_FIT_SECONDS
            shown = []
            for item in listed:
                fits = None
                if time.monotonic() < budget:
                    request = {"model_id": item["id"]} | load_settings(catalog, item)
                    with suppress(StateError, OSError, ValueError, KeyError, TypeError):
                        report = model_memory.estimate(controls, request, settings)
                        fits = bool(report["guardrail"]["allowed"])
                name = str(item.get("label") or item.get("name") or "")
                shown.append(
                    {
                        "id": item["id"],
                        "name": name.replace("\\", "/").rsplit("/", 1)[-1][:120],
                        "size": int(item.get("total_bytes") or item.get("bytes") or 0),
                        "current": bool(loaded) and is_loaded(item, str(loaded)),
                        "recent": item.get("loaded_at") is not None,
                        "strata": item.get("strata") is True,
                        "fits": fits,
                    }
                )
            return {
                "models": shown,
                "loaded": next((item["id"] for item in shown if item["current"]), None),
            }

        return await asyncio.to_thread(read)

    async def load_from_phone(identifier: str) -> dict[str, Any]:
        """Load an installed model from the phone (Send, as Load my last model): the chat bar
        picker's path (load_installed, bar=True): installed only, its own preset, ownership, the
        memory guardrail, never "Load anyway" or a download, the previous model back if it fails.
        Refused while the PC writes a reply or a phone's job runs: never a swap mid-reply. It
        answers within PHONE_LOAD_GRACE seconds; the phone follows GET /api/model."""
        if models is None:
            raise controls_off()
        if models.busy or models.loading() or phone_loading():
            raise coded(
                i18n.error(
                    StateError,
                    "model.already_loading",
                    "A model is already loading on this computer.",
                ),
                "model_loading",
            )
        if remote_jobs.running() or manager.router.inference.busy():
            raise phone_busy()
        try:
            require_idle(reviewing=True, model=True)
        except StateError:
            raise phone_busy() from None
        catalog = await installed_catalog(models)
        if not any(item["id"] == identifier for item in catalog["models"]):
            raise coded(
                i18n.error(
                    StateError,
                    "phone.model_unknown",
                    "That model isn't installed on your computer any more.",
                ),
                "model_unknown",
            )
        phone_load["task"] = None  # A new load starts: an earlier phone failure is old news.
        task = asyncio.ensure_future(load_installed(identifier, bar=True))
        task.add_done_callback(phone_load_ended)
        lifecycle.track(task)  # Quit's stop of the host's work cancels it, as the tray's load.
        phone_load.update(task=task, at=time.time())
        await asyncio.wait({task}, timeout=PHONE_LOAD_GRACE)
        if task.done() and not task.cancelled():  # Cancelled: the phone's own Cancel, before anything started.
            task.result()  # Its refusal, keyed, for the phone; or the model, ready.
        return dict(await model_summary() or {})

    async def phone_infer_ready() -> str | None:
        """None when this PC's model can answer a phone's own chat now (remote_control.py)."""
        if models is None:
            return None if manager.model.model_name else "no_model"
        if models.busy or phone_loading():
            return "model_loading"
        state = (await models.status()).get("status")
        return None if state == "ready" else "model_loading" if state == "loading" else "no_model"

    # 1.2 (PHONE-CAMERA-LIVE-1132.md, phone_live_camera.py): a paired phone's live camera in a chat, for this PC's own
    # model only: whether this chat's model may take its pictures, a frame held for one look (memory only), a look's
    # frame saved as the chat's picture, and the turn its looks are counted in.
    def camera_model(thread: str) -> str | None:
        lead = manager.fusion.lead(thread) if manager.fusion is not None else None
        links = manager.cloud
        if lead == "cloud" or (lead is None and links is not None and links.is_cloud(thread)):
            return "cloud"
        # A Code conversation whose project uses a cloud model (a link, OpenCode Zen or Fusion): an attached picture
        # is described by this PC's model and that description goes into OpenCode's task (manager.coder_images),
        # so what the camera showed would reach the cloud as text (the security review's first finding).
        if phone_live_camera.code_cloud_route(store, coding, manager, thread):
            return "cloud"
        if not getattr(manager.model, "model_name", None):
            return "no_model"
        return None if manager.sees_images() or (manager.sight is not None and manager.sight.can()) else "no_vision"

    def camera_idle(thread: str) -> bool:
        """No reply running, no decision being taken and nothing queued: a message may carry a picture now
        (send_message's own rule for attachments)."""
        return not (
            thread in deciding
            or (thread in jobs and not jobs[thread].done())
            or message_queue.view(thread)["items"]
        )

    def camera_hold(thread: str, frame: bytes) -> str | None:
        return str(images.hold_service(thread, frame, "image/jpeg")["id"]) if images is not None else None

    def camera_save(thread: str, png: bytes) -> str:
        if images is None:
            raise StateError("Images need the encrypted desktop host")
        return images.save_camera(thread, png)

    # Reactions (camera_reactions.py): when a reaction turn may start (idle exactly as an automation's run needs, no
    # card waiting, a model loaded), the person's last message, the turn itself, whether it still runs, and the
    # silent turn's rows and picture put away.
    def camera_ready(thread: str) -> bool:
        listening = getattr(models, "listening", None)
        return (
            automation_idle(thread)
            and not message_queue.view(thread)["items"]
            and not approval_open(thread)
            and not (callable(listening) and listening() is False)
        )

    def camera_spoke(thread: str) -> float:
        at = person_spoke_in.get(thread)
        return time.monotonic() - at if at else math.inf

    def camera_send(thread: str, text: str, picture: str | None, source: str | None = None) -> int:
        with store.deferred():  # STALL (1.1.69): Foldmate's own note and its turn's mark, on disk a moment later.
            send_message(thread, text, [], [picture] if picture else [], camera=True, camera_source=source)
        return camera_turns[thread]

    def camera_running(thread: str) -> bool:
        return thread in deciding or (thread in jobs and not jobs[thread].done())

    def camera_discard(thread: str, picture: str) -> None:
        remove_images(thread, [picture])

    async def queued_picture(
        thread: str, identifier: str | None = None, *, resume: bool = False
    ) -> tuple[dict[str, Any] | None, Any]:
        """QUEUEPIC (1.1.69; VIDEOIDLE's "every prompt ... triggers a screenshot"): the live view's picture of now for the
        queued message that goes next (``identifier``: that one; ``resume``: from a paused queue too), as
        message_queue.advance takes it ({"for": its id, "images": [id], "camera_note": note}), and the caution mark it
        replaced; (None, None) without one. Never for a message that said no ("watch": false, "camera": false), and a
        phone's message takes only that phone's own camera: never this PC's screen (the phone may not see it) nor
        another phone's camera. A picture shown to the model makes its turn cautious (phone_live_camera.saw)."""
        cameras = getattr(app.state, "live_camera", None)
        live = cameras.live(thread) if cameras is not None else None
        if live is None:
            return None, None
        try:
            item = message_queue.peek(thread, identifier, resume=resume)
        except (StateError, OSError):
            return None, None
        if item is None or item.get("no_picture") is True:
            return None, None
        if item.get("phone") is True and (
            live.kind != phone_live_camera.PHONE
            or item.get("phone_owner") != remote_web.upload_owner({"id": live.device})
        ):
            return None, None
        picture = await cameras.attach_screen(thread, queued=True)
        if picture is None:
            return None, None
        note = cameras.note(thread, picture)
        found = {"for": item["id"], "images": [picture]} | ({"camera_note": note} if note else {})
        return found, cameras.saw(thread, sending=True)

    def queued_picture_done(thread: str, picture: dict[str, Any] | None, mark: Any) -> None:
        """After advance: the picture went with its message (its turn is the cautious one), or it didn't (another
        message went, none did, or the start failed): then nothing of it is kept and the mark is as before."""
        if picture is None:
            return
        used = picture.get("used") is True
        cameras = getattr(app.state, "live_camera", None)
        if cameras is not None:
            cameras.sent(thread, mark, used)
        if not used:
            with contextlib.suppress(Exception):
                camera_discard(thread, picture["images"][0])

    # C3 (phone_mic.py, docs/phone-mic-c3.md): a paired phone's speech for a call, turned into text by this PC's own
    # dictation (dictation_web.install put it on app.state); never kept, never logged.
    def speech_state() -> str | None:
        service = getattr(app.state, "dictation", None)
        if service is None or not service.ready():
            return "no_dictation"
        return "busy" if service.lock.locked() else None

    def speech_warm() -> None:
        service = getattr(app.state, "dictation", None)
        if service is not None:
            service.warm()

    async def phone_transcribe(audio: bytes) -> str:
        service = getattr(app.state, "dictation", None)
        if service is None:
            raise StateError("Set up dictation first: it installs a local speech model")
        return str((await service.transcribe(audio)).get("text") or "")

    remote_jobs.track = lifecycle.track
    screen = desktop.screen if desktop is not None else None
    if screen is not None:
        screen.closing = lambda: lifecycle.closing

    async def screen_done(thread: str, call: str, note: str | None) -> dict[str, Any]:
        """The phone's "Done, hand back" (remote_screen.py): the hand-over card's own Done, with
        the person's words for the agent when that phone may send messages."""
        service = desktop_service()
        if note:
            service.person_said(thread, call, note)
        return await decide_desktop(thread, call, True)

    operations = SimpleNamespace(
        store=store,
        instance_id=lifecycle.instance_id,
        closing=lambda: lifecycle.closing,
        recovery_busy=lambda: bool(recovery and recovery.busy),
        track=track,
        bots=list_bots,
        threads=list_threads,
        bot_threads=bot_threads,
        thread_data=thread_data,
        create_thread=phone_thread,
        send=send_from_phone,
        stop=stop_thread,
        queue_remove=remove_queued_message,
        # QSTOP (1.1.68): the phone's Stop holds only what it queued (its upload tag), until its message box has them.
        queue_hold=lambda thread, identifier, owner: remove_queued_message(thread, identifier, hold=True, by=owner),
        queue_release=lambda thread, identifier, owner: message_queue.release(thread, identifier, owner),
        queue_resume=lambda thread: resume_queue(thread, phone=True),
        coding_review=review_coding,
        coding_decide=decide_coding,
        desktop_review=lambda thread, call: desktop_service().review(thread, call),
        desktop_decide=decide_desktop,
        # The paired phone's view and control of this PC (remote_screen.py, W542); None without
        # desktop control.
        screen=screen,
        screen_done=screen_done,
        # The phone's Imagine tab (phone_imagine.py, 1.1.21): this PC's own Imagine service, or None
        # where it has none (macOS).
        imagine=getattr(app.state, "imagine", None),
        desktop_acting=lambda: desktop.acting() if desktop is not None else [],
        desktop_phone_waits=lambda: sorted(desktop.phone_waits) if desktop is not None and not desktop.person_holds() else [],
        # Undo of a coding turn from the phone runs the PC's own path (code_undo_web).
        code_undo_review=undo_ops.review,
        code_undo=undo_ops.perform,
        browser_review=browser_review,
        browser_decide=decide_browser,
        domain_pending=lambda thread: domains.pending(thread) if domains else [],
        domain_review=lambda thread, call: domains.review(thread, call),
        domain_decide=decide_domain,
        image=read_image,
        note=note,
        delete_messages=delete_messages,
        thread_status=thread_status_view,
        # The phone's approval counts (remote_web.py): the cards thread_data lists, by kind.
        approval_ids=approval_ids,
        # The agent team's members for the phone's bots (agents_web.phone_members): no text. 1.1.67 (PL67-02):
        # ``closed`` is the phone's own view of a locked chat.
        agents_list=lambda bots, closed=None: agents_web.phone_members(store, bots, closed),
        queue_send_now=send_now_from_phone,
        edit_message=edit_from_phone,
        # PHONEEDIT (1.1.72): a Code message edited from the phone, files kept (the PC's own Edit and resend, code_undo_web).
        code_edit=lambda thread, event, text, device: undo_ops.resend(
            thread, event, text, undo=False, device=device, phone_edit=edit_from_phone
        ),
        continue_reply=chat_actions.continue_reply,
        generate_reply=generate_from_phone,
        model_status=model_summary,
        model_cancel=cancel_model_load,
        model_reload=reload_last_from_phone,  # Load my last model (remote_web.py, 1.1.7).
        pin_thread=chat_actions.pin,
        # 1.1.71 (N1171j, phone_code.py): the Code tab's phone routes run the PC's own functions (see those modules).
        archive_thread=app.state.thread_archive,
        context_parts=compact_panel.parts,
        **(
            {"code_tools_view": app.state.code_views["tools"], "code_abilities": app.state.code_views["abilities"],
             "code_tools_set": app.state.code_views["set"]}  # 1.1.72: the phone sets the Code tools row too.
            if hasattr(app.state, "code_views")
            else {}
        ),
        # 1.1.72 (PHONETERM, phone_code.py): the Code tab's terminal for a Code chat's project, the PC's own functions.
        **code_terminal.phone_operations(store, terminals),
        upload_image=upload_image_op,
        camera_model=camera_model,
        # sight.py: Vision on where the model has it, and whether it could be.
        camera_see=manager.sight.see if manager.sight is not None else None,
        camera_look=functools.partial(asyncio.to_thread, manager.sight.look) if manager.sight is not None else None,
        camera_idle=camera_idle,
        camera_hold=camera_hold,
        camera_save=camera_save,
        camera_turn=manager.request_id,
        camera_ready=camera_ready,
        camera_spoke=camera_spoke,
        camera_send=camera_send,
        camera_running=camera_running,
        camera_discard=camera_discard,
        camera_delete=delete_messages,
        saved_off_loop=saved_off_loop,  # MSGOFFLOOP: the phone's message route writes its message as the PC's does.
        speech_state=speech_state,
        speech_warm=speech_warm,
        transcribe=phone_transcribe,
        upload_document=upload_document_op,
        discard_document=discard_document_op,
        upload_kinds=upload_kinds,
        skill_list=lambda: skills.library(store),
        # 1.1.23: a character deleted from the phone (remote_web.py), with every check of the PC's own bot delete.
        # 1.1.67 (PL67-01): ``closed`` is the phone's own view of the bot's locked chats (remote_web.character_delete).
        character_delete=lambda bot, name, closed=None: delete_bot_now(
            bot, {"confirm_name": name, "delete_saved_sessions": True}, closed
        ),
        history_tools=lambda: {t.name for t in router.tools.values() if t.family == "history"},
        # 1.1.23: what a character's switch grants, so the phone can say whether it's on (it can't change it).
        power_tools=lambda: {t.name for t in router.tools.values() if t.family in ("browser", "desktop", "shell")},
        # 1.1.67 (PL67-02): ``closed`` is the phone's own view of a locked chat (remote_web.automation_list).
        automations_list=lambda bots, closed=None: automation_runner.listing(bots, full=False, closed=closed)
        if automation_runner is not None
        else [],
        automation_pause=lambda identifier, paused: automation_runner.pause(identifier, paused)
        if automation_runner is not None
        else None,
        # 1.1.8 (remote_control.py): the long poll's wake-up, the per-chat controls (the PC's own
        # Steer and Compact now, a chat's thinking level, its approval mode from the person's tap
        # on the phone), the model picker, and the phone's own chat on this PC's model.
        live_signal=manager.live_signal,
        steer_queued=steer_queued_message,
        # TEXTBAR (1.1.77, screen_work.py): the text bar over the screen on the phone.
        turn_state=turn_state,
        screen_thread=screen_thread,
        screen_model_ready=screen_model_ready,
        screen_model_load=screen_model_load,
        may_use_desktop=may_use_desktop,
        lend_desktop=lend_desktop,
        listen_steps=lambda heard: setattr(desktop, "on_step", heard) if desktop is not None else None,
        compact_begin=compact_panel.begin,
        compact_read=compact_panel.read,
        compact_undo=compact_panel.undo,  # 1.1.72 (hunt k parity): the phone undoes the last compaction too.
        chat_thinking_view=phone_thinking_view,
        chat_thinking_set=phone_thinking_set,
        chat_thinking_check=phone_thinking_check,
        approval_mode_from_phone=lambda thread, mode, confirm, name: approval_modes.set_from_phone(
            store, thread, mode, confirm=confirm, phone=name
        ),
        phones_follow=lambda: approval_modes.phones_follow(store),
        model_list=phone_models,
        model_load=load_from_phone,
        remote_jobs=remote_jobs,
        infer_ready=phone_infer_ready,
        model=manager.model,
        inference=manager.router.inference,
    )
    if cloud is not None:
        picker = cloud  # For the closures below.

        def phone_cloud_choices() -> list[dict[str, Any]]:
            """The picker's cloud models for the phone (batch 153): each provider's name, route
            and listed models. Its key, address and settings stay on the PC, where it's set up."""
            return [
                {
                    "id": item["id"],
                    "label": item["label"],
                    "route": item["route"],
                    # Newest first; one that ended, only for the chat that is on it (phone.js).
                    "models": [
                        {key: row[key] for key in ("model", "context", "ended") if key in row}
                        for row in item["pick"]
                    ],
                }
                for item in picker.providers()
                if item["pick"]
            ]

        operations.cloud_choices = phone_cloud_choices
        # The phone's switch is the PC's own: its confirmation and its wait for a running reply.
        def choose_model(thread: str, data: Any) -> dict[str, Any]:
            chosen = cloud_web.choose(picker, thread, data, switch_ready)
            manager.context_manager.invalidate_usage(thread)  # The phone's pick ends the window counted before it (B1157-31).
            return chosen

        operations.choose_model = choose_model
    # 1.1.69 (PHONEVOICE): the phone's voice mode speaks with the PC's voices (phone_voice.py): the list, and a WAV.
    from bot_shell import phone_voice

    phone_voices = phone_voice.PhoneVoice(store, natural_voice, voice_engines)
    operations.voice_options = phone_voices.options
    operations.voice_speak = phone_voices.speak
    operations.voice_library = voice_engines
    if manager.fusion is not None:
        from bot_shell import fusion_web

        fused = manager.fusion  # For the closures below.
        # Fusion 2 on the paired phone (PHONEFUSION, remote_web.py): a fan-out's waiting card, its Run or Don't
        # run, the worker rows and their Stop, each through the very function the PC's own routes call.
        operations.fusion_plan = lambda thread, plan: fusion_web.plan_card(fused, thread, plan)
        operations.fusion_plan_decide = lambda thread, plan, approve: fusion_web.decide_plan(
            fused, thread, plan, approve
        )
        operations.fusion_workers = lambda thread: fusion_web.worker_rows(fused, thread)
        operations.fusion_stop = lambda thread, row: fusion_web.stop_workers(fused, thread, row)
    # The PC's Stop for "A phone is using this model" (remote_control.py, 1.1.8).
    remote_control.install_desktop(app, remote_jobs, authorize=authorize, body=body)
    if remote is not None and gateway is not None and not recovery_only:
        # camera_look, for this host's live cameras (phone_live_camera.py): offered only while one is live in a chat.
        manager.router.register_camera(phone_live_camera.tools(phone_live_camera.shared(operations, remote)))
        # Reactions to what a live camera shows (camera_reactions.py): its watcher starts with the host (lifespan).
        camera_reactions.shared(phone_live_camera.shared(operations, remote), operations)
        phone_app = remote_web.create_remote_app(remote, operations)
        remote_web.install_desktop(
            app,
            remote,
            gateway,
            phone_app,
            operations,
            authorize=authorize,
            body=body,
            link=private_link,
        )
        # Watch together (watch_together.py): this PC's screen or a window as a chat's live view, captured here.
        watch_together.install_desktop(
            app,
            phone_live_camera.shared(operations, remote),
            authorize=authorize,
            body=body,
            thread_check=store.thread,
            track=lifecycle.track,
        )
    app.state.operations = operations
    app.state.phone_app = phone_app
    app.state.developer = developer
    app.state.jobs = jobs
    app.state.compact_ahead = compacting_ahead  # Its task, for Quit's wait and the tests.
    app.state.lifecycle = lifecycle
    # No gzip here (W616): only this PC's own windows reach this app, over loopback, where packing
    # 3 MB of scripts at level 9 cost each first page load after a start ~0.1 s on the event loop
    # and saved nothing. The phone's apps keep it (remote_web.py).
    # 1.1.77: the page's own scripts and styles are answered first, before the boundary and the routes (page_files.py).
    own_files = page_files.listed(ASSETS) | {address: ASSETS / name for address, name in i18n.SCRIPTS.items()}
    if getattr(app.state, "imagine", None) is not None:
        own_files |= imagine_web.feature_files(app.state.imagine)
    app.add_middleware(page_files.PageFiles, files=own_files, host=lambda: f"127.0.0.1:{PORT}", headers=HEADERS)
    return app
