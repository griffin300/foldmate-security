"""The paired phone's HTTPS surface (reached through Tailscale Serve) and the desktop panel.

The phone app is a separate FastAPI application with its own listener, cookies and CSRF.
It only calls a short list of existing host operations, so there is still one manager, one
inference queue and one state owner. Pairing, device permissions, model loading, backups,
files, commands and other administration exist only on the desktop app.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import hashlib
import hmac
import inspect
import json
import math
import re
import time
from collections.abc import Awaitable, Callable
from itertools import pairwise
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response

from bot_shell import (
    bot_looks,
    canvas,
    characters,
    chat_archive,
    chat_web,
    code_bounds,
    command_view,
    companion_cards,
    companion_guard,
    companion_ledger,
    documents,
    hidden_chars,
    history,
    i18n,
    lockdown,
    locks,
    made_files,
    phone_camera,
    phone_imagine,
    phone_imagine_imports,
    phone_imagine_media,
    phone_imagine_voices,
    phone_live_camera,
    phone_mic,
    phone_scans,
    phone_timers,
    phone_voice,
    pro,
    pro_rooms,
    read_views,
    ranges,
    refusals,
    remote_access,
    research_route,
    room_records,
    skills,
    temporary_chats,
    tor_bundle,
    workspaces,
    zero_retention,
)
from bot_shell.documents import MAX_PER_MESSAGE, MAX_UPLOAD
from bot_shell.image_artifacts import UPLOAD_IMAGE_BYTES, UPLOAD_SIDE, identity
from bot_shell.lazy_routes import LazyAPIRoute
from bot_shell.message_queue import MessageQueue
from bot_shell.remote_access import (
    CLAIM_SECONDS,
    KEEP_ALIVE_SECONDS,
    LABELS,
    LAN_OFF,
    LINK_CONCURRENCY,
    LINK_PORT,
    ONION,
    REQUEST_ID,
    SESSION_SECONDS,
    Gateway,
    RemoteError,
    RemoteStore,
    canonical,
    not_permitted,
    usable_bots,
)
from bot_shell.store import StateError
from bot_shell.voice_natural_web import spoken_answer, while_heard

ASSETS = Path(__file__).parent / "ui"
COOKIE = "__Host-lb_remote"
CLAIM_COOKIE = "__Host-lb_pair"
# The private link's cookies (plain HTTP inside the onion, which WebKit doesn't count as a
# secure context, so Secure cookies would be dropped): host-only, HttpOnly, SameSite=Strict,
# not Secure, and named apart, so a browser never mixes the two ways in. An onion connection
# is encrypted end to end and authenticated by its address.
LINK_COOKIE = "lb_remote"
LINK_CLAIM_COOKIE = "lb_pair"
BODY_LIMIT = 49152  # 8000 characters of any script, JSON-escaped.
# A message with attached text files (at most ~40 KB of text), JSON-escaped (2026-09-30).
MESSAGE_LIMIT = 131072
# Attachments from the + sheet: the same bounds as the PC's routes. They are read only after
# the paired device, its CSRF token and its "send" permission check out.
UPLOADS = {
    # PHONEPHOTO (1.1.69; the owner, 2026-12-01: the PC couldn't take the phone camera's photos, "the size limit is way
    # too low"): a photo as the PC's own image store takes it (image_artifacts: a PNG up to 4096 px on its longest side
    # and UPLOAD_IMAGE_BYTES, 32 MB), not 2 MB, which held a phone photo's PNG to about a megapixel.
    "image": ("image/png", 32 * 1024 * 1024 + 65536),
    "document": ("application/octet-stream", MAX_UPLOAD + 65536),
}
UPLOAD_PATH = re.compile(r"/api/threads/[a-f0-9]{32}/uploads")
CHARACTER_PICTURE_PATH = re.compile(r"/api/characters/[a-f0-9]{32}/picture")  # 1.1.23: a portrait's bytes.
CHARACTER_PICTURE_TYPES = {"image/png", "image/jpeg", "image/webp"}
MESSAGE_PATH = re.compile(r"/api/threads(/[a-f0-9]{32}/messages)?")
HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Connection": "close",  # No idle phone connection outlives a response.
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; media-src 'self'; manifest-src 'self'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
}
# Keep-alive (1.1.7, the iPhone app's proposal 11): on the private link only, a response to a phone
# whose session is still valid leaves its connection open (a new Tor stream costs ~4 s). Remove,
# Revoke all, the phone's own Sign out and Unpair close that phone's kept connections at once
# (RemoteStore.on_revoke, Gateway.close_device); turning the link off ends its listener. The pages
# and every refusal still close.
# 1.1.8 (W538): the pairing poll of a phone holding a live claim is kept too (owner "claim:<id>"),
# so the poll that collects the session and the first /api/session ride the same Tor stream; a
# denial closes it at once. Kept answers say how long they stay open (Keep-Alive: timeout=N), and
# the Foldmate app keeps its side N-1 seconds (the iOS session's proposal).
KEPT_HEADERS = {name: value for name, value in HEADERS.items() if name != "Connection"} | {
    "Keep-Alive": f"timeout={KEEP_ALIVE_SECONDS}"
}
CLAIM_OWNER = "claim:"  # Gateway.keep's owner for a claim's connection; device ids are hex.
# C3: Keep the private link on heals a link a failure turned off: tries after these many seconds
# (from the failure, or the previous try), then one after each last wait (1.1.77: it gave up for good after
# these, so an outage longer than about half an hour locked the phone out until someone was at the PC); a start
# that then stays on and published for LINK_STEADY_SECONDS starts the waits again.
LINK_RETRY_SECONDS = (15, 60, 180, 600)
LINK_STEADY_SECONDS = 300
FILES = {
    "/": ("phone.html", "text/html"),
    "/pair": ("phone.html", "text/html"),
    "/phone.js": ("phone.js", "text/javascript"),
    "/phone-canvas.js": ("phone-canvas.js", "text/javascript"),
    "/phone-imagine.js": ("phone-imagine.js", "text/javascript"),  # 1.1.22: the Imagine tab
    "/phone.css": ("phone.css", "text/css"),
    "/formatted-text.js": ("formatted-text.js", "text/javascript"),
    "/tool-words.js": ("tool-words.js", "text/javascript"),
    "/step-words.js": ("step-words.js", "text/javascript"),
    "/lock-try.js": ("lock-try.js", "text/javascript"),
    "/katex.min.js": ("katex.min.js", "text/javascript"),
    "/code-diffs.js": ("code-diffs.js", "text/javascript"),
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
    "/phone-icon-192.png": ("phone-icon-192.png", "image/png"),
    "/phone-icon-512.png": ("phone-icon-512.png", "image/png"),
    "/apple-touch-icon.png": ("apple-touch-icon.png", "image/png"),
    "/foldmate-mark.js": ("foldmate-mark.js", "text/javascript"),
    "/foldmate-avatars.js": ("foldmate-avatars.js", "text/javascript"),
    "/foldmate.css": ("foldmate.css", "text/css"),
    "/foldmate.svg": ("foldmate.svg", "image/svg+xml"),
    # UI languages (2026-10-01): the helper, its stylesheet and the fixed list's language files.
    "/i18n.js": ("i18n.js", "text/javascript"),
    "/i18n.css": ("i18n.css", "text/css"),
    **{path: (name, "text/javascript") for path, name in i18n.SCRIPTS.items()},
}
# Said on the phone in its language: a fixed one is found by its English (i18n.answered; refusal below).
LINK_OFF = i18n.fixed(i18n.text("phone.link_off", "The private link is off on the PC."))
RELAY_OFF = i18n.fixed(i18n.text("phone.relay_off", "The account connection is off on the PC."))
REMOTE_OFF = i18n.fixed(i18n.text("phone.remote_off", "Remote access is turned off on the PC."))
WRONG_ADDRESS = i18n.fixed(i18n.text("phone.wrong_address", "This is not the address set in Foldmate's Remote access panel."))
BACKUP_RUNNING = i18n.fixed(i18n.text("phone.backup_running", "Backup or recovery is running on the PC. Try again later."))
UNPAIRED = i18n.fixed(
    i18n.text(
        "phone.unpaired", "This phone is not paired, or its access was revoked. Pair it again from the PC."
    )
)
OLD_PAGE = i18n.fixed(i18n.text("phone.reload_page", "This page is out of date. Reload it, then try again."))
NOT_HERE = i18n.fixed(
    i18n.text("phone.chat_not_here", "This conversation is not available on this phone.")
)
# A missing permission's refusal, where the label isn't a phrase to put after "may not" (W542).
NOT_PERMITTED_WORDS = {
    "screen": "see this computer's screen",
    "screen_control": "control this computer",
    "camera": "send its camera to a chat",
    "mic": "send its microphone to a call",
    "terminal": "run commands in a Code terminal",
}
# LOCKS on the phone (the lead's review of W532, 2026-10-31): the PC's startup password and its
# locked chats hold for a paired phone too, through the host's own Locks view (locks.VIEWS; 1.1.67:
# each phone's own openings, Locks.device_state), never a copy of its rules. Lockdown needs nothing
# here: it stops the listeners.
APP_PASSWORD = i18n.text(
    "phone.app_password", "Foldmate on your computer is locked. Open it on the computer."
)
# 1.1.67 (PHONELOCK; the owner, 2026-11-29: "mobile should be able to use locked chats by entering the password normally
# of course"): a closed locked chat opens on this phone with the PC's lock password (POST /api/threads/{t}/unlock), for this
# phone only (locks.Locks.open_for_device), and a chat the PC opened stays closed here until this phone opens it too. Its
# 423 and its list row say so ("can_unlock"). 1.1.68 (PHONECOMP): under a locked companion too, which this phone opens
# the same way (POST /api/characters/{ref}/unlock, or with the chat's unlock, as on the PC), never by the PC's opening.
CHAT_LOCKED = i18n.text("phone.chat_locked", "This chat is locked. Type the password for your chats to open it on this phone.")
WRONG_PASSWORD = i18n.text("hosterr.lock_wrong_password", "That password isn't right")  # The PC page's own words.
# 1.1.68 (PHONECOMP): a companion the Companions group shows is seen and used on the phone; it is changed on the PC.
CHANGED_ON_PC = i18n.text("phone.companion_changed_on_pc", "Change this companion on your computer.")
# Stop still works on a closed locked chat: it reveals nothing and halts work (the lead's call). Unlock is how it opens.
# Left (1.1.67, PL67-04) reveals nothing and only closes: leaving a chat already closed here still closes its folders.
LOCKED_CHAT_OPEN = frozenset({"stop", "unlock", "left"})
SHUT = (locks.SHUT, locks.COMPANION_SHUT)  # A chat this phone may not read now (locks.Locks.device_state).
# What the phone's list keeps of a closed locked chat's row: never its title, goal or any text.
LOCKED_ROW = ("id", "bot_id", "updated", "position", "workspace", "pinned")
# What the PC's list blanks of a chat closed there (web.py list_threads), back for a phone that opened it.
BLANKED = ("title", "goal", "summary", "decisions", "issues")

def payload_visible(text: str) -> str:
    """The PC card's own text rule (ui/app.js payloadVisible, with the hidden characters of
    bot_shell/hidden_chars.py): a tab and a line break as they are; any other control character, and any
    hidden character, named as ⟦U+XXXX⟧. The phone's card shows what the PC's card shows (1.1.10)."""
    from bot_shell.hidden_chars import PATTERN as HIDDEN

    out = []
    for char in text:
        number = ord(char)
        if number in (9, 10):
            out.append(char)
        elif number < 32 or 127 <= number < 160 or HIDDEN.fullmatch(char):
            out.append(f"⟦U+{number:04X}⟧")
        else:
            out.append(char)
    return "".join(out)


# A program's canvas suggestions are reviewed on the PC (2026-10-01): the phone's canvas text says so.
PC_ONLY = {
    # Round 06, Wallet W4: a fill is never approved from the phone (the phone work is on hold).
    "wallet": "Wallet actions are approved on your computer.",
    # W576: a private form's entries are typed on the PC, and a screenshot has its own PC
    # confirmation (web.browser_decide): an Approve on the phone could only fail.
    "browser": "Private forms and screenshots are handled on the PC.",
}
# Newcomer audit #15 (2026-10-01): a card the phone can't decide says where to decide it and how
# long the task waits: a queued action or OpenCode's request 5 minutes, a browser step 2.
PC_OPEN = "Open Foldmate on your computer to approve or deny. This task waits up to {minutes} minutes."
PC_OPEN_NOW = "Open Foldmate on your computer to approve or deny."
PC_WAIT_MINUTES = {"browser": 2, "coding": None}  # OpenCode's card waits as long as its task (coding_service.CARD_WAIT).
NO_APPROVE = (
    "This phone may not approve actions (on your computer: Settings & tools → Remote → "
    "Permissions)."
)
# What became of a card that left the phone's list (a call's state, store.calls).
OUTCOMES = {
    "approved": "approved",
    "running": "approved",
    "returned": "approved",
    "uncertain": "approved",
    "denied": "denied",
    "expired": "expired",
}
# Why no model answers, as fixed codes only (the phone has its own wording; never PC text or
# paths): the last model needs PrismML's engine or Strata, set up on the PC (Models > Runtimes).
MODEL_HINTS = {"needs_engine", "needs_strata"}
# Each reason's catalog key, so the phone shows it in its own language (the fork's cross-feature
# review, 2026-10-02); the English stays the text and the fallback.
PC_ONLY_KEYS = {
    PC_ONLY["browser"]: "phone.pc_only_private_browser",
    NO_APPROVE: "phone.pc_only_no_approve",
}
# What a card shows on the phone at most; a longer one says its start is shown, and is still approved here (1.1.77, the
# owner, 2026-12-22, "few safeguards": connections, emails with a warning and anything over 6,000 characters could only be
# approved at the PC, which the person had left). What is approved is always the whole action (approval_version).
PHONE_TEXT = 60_000
PHONE_SUMMARY = 6000  # A coding turn's report in the phone's chat, which it reads again and again.
PHONE_CHATS = 100  # The chats a phone's list holds at first (phone_list); "Show older chats" asks for more.
TERMINAL_TEXT = 8000  # The phone's copy of a running command's output (its tail).


def phone_live_text(status: dict[str, Any]) -> str:
    """PHONETHINK (1.1.70): the live reply's words for a phone; none while they are only the thinking's mirror
    (manager.live_mirror), whose text the phone has as live_reasoning. The owner: the thinking was "put as text ...
    and then it suddenly changes to the response". The stored reply (a thought-only one included) is unchanged."""
    text = status.get("live_text")
    return "" if status.get("live_mirror") or not isinstance(text, str) else text


def live_speaker(value: Any) -> dict[str, str] | None:
    """In a room, the bot answering now, in a fixed shape (its name's hidden characters named)."""
    if not isinstance(value, dict) or not all(
        isinstance(value.get(key), str) for key in ("id", "name")
    ):
        return None
    return {"id": value["id"][:64], "name": hidden_chars.named(value["name"])[:80]}


def round_shown(value: Any) -> dict[str, Any] | None:
    """A room's round in progress, in a fixed shape (names' hidden characters named)."""
    if (
        not isinstance(value, dict)
        or type(value.get("at")) is not int
        or type(value.get("of")) is not int
        or not isinstance(value.get("names"), list)
    ):
        return None
    names = [hidden_chars.named(str(name))[:80] for name in value["names"][:8]]
    return {"at": value["at"], "of": value["of"], "names": names}


def plan_view(steps: Any) -> list[dict[str, str]] | None:
    """PHONEPLAN (1.1.71): OpenCode's to-do list, the Code tab's Steps (manager.live_plan, memory only), for the phone:
    each step's text and status in a fixed shape, as the PC cleaned and bounded them (coding_service.plan_update); None
    without a list."""
    from bot_shell.coding_service import PLAN_LIMIT, PLAN_STATUSES, PLAN_TEXT

    if not isinstance(steps, list):
        return None
    shown = [
        {"content": step["content"][:PLAN_TEXT], "status": step["status"]}
        for step in steps[:PLAN_LIMIT]
        if isinstance(step, dict) and isinstance(step.get("content"), str) and step.get("status") in PLAN_STATUSES
    ]
    return shown or None


def plan_total(total: Any) -> dict[str, int] | None:
    """PLANWINDOW (1.1.72): a long plan's real totals (manager.live_plan_total) for the phone: three whole numbers."""
    if not isinstance(total, dict):
        return None
    shown = {key: total.get(key) for key in ("total", "done", "from")}
    if not all(type(value) is int and 0 <= value <= 100_000 for value in shown.values()):
        return None
    return shown


def terminal_view(view: Any) -> dict[str, str] | None:
    """The Code tab's running command for the phone, in a fixed shape: its step (run, call),
    the command line and its output, cleaned as a terminal shows it (again: the PC cleaned it
    too) and bounded; hidden characters named as in diffs (coding_service.visible)."""
    if not isinstance(view, dict) or not all(
        isinstance(view.get(key), str) for key in ("run", "call", "command", "output")
    ):
        return None
    from bot_shell.coding_service import terminal_text, visible

    return {
        "run": view["run"][:200],
        "call": view["call"][:200],
        "command": visible(" ".join(view["command"].split())[:300]),
        "output": terminal_text(view["output"], TERMINAL_TEXT),
    }


# Fusion 2 on the phone (PHONEFUSION, 2026-11-23): a fan-out's card is worded as the PC's (cloud-picker.js
# fusionPlanCard, the same keys and English), and its worker rows carry what the PC's rows show.
FUSION_PLAN_TITLE = i18n.text("fusion.plan_title", "Run these tasks on this computer?")
FUSION_PLAN_FOLDERS = i18n.text("fusion.plan_folders", "Folders the workers may write in:")
FUSION_PLAN_NO_FOLDERS = i18n.text(
    "fusion.plan_no_folders", "No folder: these tasks write no files and run no PC commands."
)
FUSION_PLAN_NOTE = i18n.text(
    "fusion.plan_note",
    "Each task runs on this computer's model, in this chat's approval mode. A step that would ask you is refused for the workers instead. A yes also covers later plans in this reply inside these folders.",
)
FUSION_ACTIVE = frozenset({"queued", "waiting", "running"})
FUSION_STATUSES = frozenset({"ok", "no_changes", "needs_input", "failed", "timed_out", "cancelled"})


def seconds_of(value: Any) -> float | None:
    return float(value) if isinstance(value, int | float) and not isinstance(value, bool) and value >= 0 else None


def fusion_plan_card(raw: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """A waiting fan-out card (fusion_web.plan_card's row) as the phone shows it, and what its version binds:
    the task titles and the folders workers may write in (hidden characters named), round N of its most, and
    when it ends. Too long to show whole, its start is shown (``truncated``)."""
    row = raw if isinstance(raw, dict) else {}
    titles = [str(item) for item in row.get("titles") or [] if isinstance(item, str)]
    folders = [str(item) for item in row.get("folders") or [] if isinstance(item, str)]
    numbers = {
        key: row[key] if type(row.get(key)) is int else 0 for key in ("round", "rounds_max", "tasks_turn", "tasks_max")
    }
    expires = seconds_of(row.get("expires")) or 0.0
    shown_titles = [payload_visible(item) for item in titles]
    shown_folders = [payload_visible(item) for item in folders]
    lines = [f"{index}. {title}" for index, title in enumerate(shown_titles, 1)]
    lines.append("")
    lines += [FUSION_PLAN_FOLDERS.text, *shown_folders] if shown_folders else [FUSION_PLAN_NO_FOLDERS.text]
    whole = "\n".join(lines)
    label = i18n.text(
        "fusion.plan_kind",
        "Fusion's plan · round {round} of {max}",
        round=str(numbers["round"]),
        max=str(numbers["rounds_max"]),
    )
    shown = {
        "label": label.text,
        "label_key": label.key,
        "label_vars": dict(label.vars),
        "summary": FUSION_PLAN_TITLE.text,
        "summary_key": FUSION_PLAN_TITLE.key,
        "text": whole[:PHONE_TEXT],
        "detail": FUSION_PLAN_NOTE.text,
        "detail_key": FUSION_PLAN_NOTE.key,
        "titles": shown_titles,
        "folders": shown_folders,
        **numbers,
        "expires": expires,
        "expires_in": max(0, math.ceil(expires - time.time())),
        "truncated": len(whole) > PHONE_TEXT,
    }
    bound = {"titles": titles, "folders": folders, "round": numbers["round"], "expires": expires}
    return shown, bound


def fusion_workers(rows: Any, now: float) -> list[dict[str, Any]]:
    """The running fan-out's worker rows (fusion_web.worker_rows) as the phone shows them, as the PC's page draws
    them (cloud-picker.js renderFusionLive): each task's title (hidden characters named), its state, steps, time
    working and time queued, then its status; counts only, never a brief or a reply. ``elapsed_seconds`` ticks by
    itself (remote_control.VOLATILE): the phone counts on from it while the row runs or waits."""
    shown = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            continue
        state = str(row.get("state") or "")[:20]
        started, since = seconds_of(row.get("started")), seconds_of(row.get("waiting_since"))
        if state == "running" and started is not None:
            elapsed = now - started
        elif state == "waiting" and since is not None:
            elapsed = now - since
        else:
            elapsed = seconds_of(row.get("seconds")) or 0.0
        steps_max = row.get("steps_max") if type(row.get("steps_max")) is int else None
        shown.append(
            {
                "id": row["id"][:80],
                "task": payload_visible(str(row.get("task") or ""))[:80],
                "title": payload_visible(str(row.get("title") or ""))[:400],
                "state": state,
                "status": state if state in FUSION_STATUSES else None,
                "steps": row["steps"] if type(row.get("steps")) is int else 0,
                "steps_max": steps_max,
                "elapsed_seconds": round(max(0.0, elapsed), 1),
                "queued": round(seconds_of(row.get("queued")) or 0.0, 1),
                "tokens": row["tokens"] if type(row.get("tokens")) is int else 0,
                # The PC's Stop shows on a task still queued, waiting or working (its rows' own rule).
                "stoppable": steps_max is not None and state in FUSION_ACTIVE,
            }
        )
    return shown


# The phone's browser cards (2026-10-01): what approving allows, in the PC card's own meaning.
BROWSER_WORDS = {
    "navigate": (
        "Open this page in your signed-in account",
        "This opens the page above once, in your signed-in session for this site.",
    ),
    "use_person_browser": (
        "Let the AI use your browser",
        "This lets the AI read and work in the Browser panel, on the page shown and with whatever "
        "you are signed in to there. Each click or new page still asks you first, unless Full "
        "access is on. It ends when you close the panel.",
    ),
    "open_account": (
        "Open a signed-in account session for this site",
        "A separate signed-in session over Tor. The site knows it is you. Cookies aren't saved "
        "automatically.",
    ),
    "click": (
        "Click this on the page",
        "This allows one click on this one control.",
    ),
    "fill": (
        "Type this into the page",
        "This types this text once, into this one box.",
    ),
}


def pointed(screen: Any) -> dict[str, Any] | None:
    """A desktop card's target on the latest screenshot (agentic item 15): the image id, its
    size and at most two boxes (a drag's second is the drop place), numbers only."""
    if not isinstance(screen, dict) or not isinstance(screen.get("id"), str):
        return None
    if not re.fullmatch(r"[0-9a-f]{32}", screen["id"]):
        return None
    size, boxes = screen.get("size"), screen.get("boxes")

    def number(value: Any) -> bool:
        """A finite number: NaN or inf would fail the JSON reply and the phone's parse."""
        return (
            isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value)
        )

    if not (
        isinstance(size, list | tuple)
        and len(size) == 2
        and all(number(v) and v > 0 for v in size)
        and isinstance(boxes, list | tuple)
        and 1 <= len(boxes) <= 2
    ):
        return None
    clean = []
    for box in boxes:
        if not (
            isinstance(box, list | tuple)
            and len(box) == 4
            and all(number(v) for v in box)
            and box[2] >= box[0]
            and box[3] >= box[1]  # Not inside out.
        ):
            return None
        clean.append([float(v) for v in box])
    return {"id": screen["id"], "size": [float(v) for v in size], "boxes": clean}


def diff_others(diff: str, path: str) -> list[str]:
    """Files a unified diff's header pairs (a --- line then a +++ line) name besides `path`,
    with a/, b/ and /project/ taken off and /dev/null ignored; at most three (Inspector, 85 L4)."""
    lines, found = diff.splitlines(), []
    for top, bottom in pairwise(lines):
        if not (top.startswith("--- ") and bottom.startswith("+++ ")):
            continue
        for header in (top, bottom):
            name = header[4:].split("\t", 1)[0].strip()
            if name[:2] in ("a/", "b/"):
                name = name[2:]
            name = name.removeprefix("/project/")
            if name and name != "/dev/null" and name != path and name not in found:
                found.append(name)
    return found[:3]


def refusal(
    status: int, detail: str, code: str | None = None, keyed: dict[str, Any] | None = None
) -> JSONResponse:
    # keyed: the error's catalog key and values (i18n.keyed), for the phone's language; a fixed sentence's own otherwise.
    if keyed is None and (said := i18n.found(detail)) is not None:
        keyed = {"key": said.key}
    content = {"detail": detail} | ({"code": code} if code else {}) | (keyed or {})
    return JSONResponse(content, status_code=status, headers=HEADERS)


def scan_refusal(status: int, code: str, message: str) -> JSONResponse:
    """A 3D scan's refusal (phone_scans.py): the phone's shape, {detail, code} (refusal), with the security headers."""
    return refusal(status, message, code)


# Document text a phone may not read (batch 266): the person's inline text attachments, and the
# model's re-reads of the conversation (history_read / history_search render a message's
# documents). Their names and rows stay; only the text is withheld.
ATTACHMENT_WITHHELD = (
    "[An attached file's text stays on the PC: this phone may not read documents.]"
)
HISTORY_TOOLS = frozenset({"history_read", "history_search"})


def phone_shown(rows: list[Any]) -> list[Any]:
    """The rows the phone gets. A host-only step line (W624, steps.web_waking) is the PC's own
    and never sent: it has no text, and the phone would show it raw."""
    return [row for row in rows if not history.host_only(row["kind"], row["body"])]


def has_older(rows: list[Any], oldest: int) -> bool:
    """Whether older messages exist than these rows. Computed from the rows, not from the ones the
    phone gets: a hidden first row must not make the next page look like it has more."""
    return bool(rows) and rows[0]["id"] > oldest


def phone_event(event: dict[str, Any], *, documents: bool = False) -> dict[str, Any]:
    """An event as the phone gets it. ``documents``: the phone may read documents (257c); without
    it, document text that rides in messages and history re-reads is withheld (batch 266)."""
    body = event["body"]
    if event["kind"] == "user" and isinstance(body, dict) and body.get("camera") == "reaction":
        # CAMERAROW (1.1.51; the owner, 2026-11-18: "The idle prompt occurred in normal chat window"): a quiet moment's or
        # a reaction's message is Foldmate's note to the model (camera_reactions), never the person's words. The phone
        # showed its whole text as "You" said it. It gets the line the PC shows instead (voice-mode.js
        # cameraReactionLine), keyed so it is in the phone's language, with its picture.
        source = body.get("camera_source")
        key, words = (
            ("room.spoke_first", "Spoke first")
            if source == "quiet"
            else ("voice_mode.watch_looked", "Watching with you")
            if source == "screen"
            else ("voice_mode.camera_looked", "Looked through the camera")
        )
        line: dict[str, Any] = {"text": words, "key": key, "camera": "reaction"}
        if isinstance(body.get("images"), list):
            line["images"] = body["images"]
        return {"id": event["id"], "kind": "notice", "created": event["created"], "body": line}
    if event["kind"] == "assistant" and isinstance(body.get("sources"), list):
        # A bot's knowledge files stay on the PC, names and headings included (REV447).
        kept = [
            item
            for item in body["sources"]
            if not (isinstance(item, dict) and item.get("knowledge") is True)
        ]
        if len(kept) != len(body["sources"]):
            body = {key: value for key, value in body.items() if key != "sources"}
            if kept:
                body["sources"] = kept
    if not documents and event["kind"] == "user" and isinstance(body.get("attachments"), list):
        body = body | {
            "attachments": [
                {"name": item.get("name"), "text": ATTACHMENT_WITHHELD}
                if isinstance(item, dict)
                else item
                for item in body["attachments"]
            ]
        }
    if (
        not documents
        and event["kind"] == "specialist"
        and body.get("tool") in HISTORY_TOOLS
        and "response" in body
    ):
        body = body | {"response": {"withheld": True}}
    if event["kind"] == "specialist" and len(canonical(body)) > 65536:
        body = shortened(body)
    if event["kind"] == "specialist" and isinstance(body.get("note"), str):
        # OpenCode's words before an action (coding_service): plain text, hidden characters
        # named as the PC names them.
        from bot_shell.coding_service import visible

        body = body | {"note": visible(body["note"])[:2000]}
    return {"id": event["id"], "kind": event["kind"], "created": event["created"], "body": body}


def short_evidence(evidence: Any) -> dict[str, Any] | None:
    """A command record kept to what the phone's terminal needs: its step, state, command, exit
    code and output tail, cleaned as a terminal shows it; and the files it names. An edit's diff
    isn't kept here."""
    if not isinstance(evidence, dict):
        return None
    from bot_shell.coding_service import terminal_text, visible

    def part(value: Any) -> dict[str, Any]:
        return value if isinstance(value, dict) else {}

    given, raw = part(evidence.get("rawInput")), part(evidence.get("rawOutput"))
    meta = part(raw.get("metadata"))
    output = next(
        (
            text
            for text in (raw.get("output"), meta.get("output"), raw.get("error"))
            if isinstance(text, str)
        ),
        "",
    )
    command = given.get("command")
    # The files it names (round 05 U): without them a long edit was missing from the phone's
    # "Changed N files" card. Paths only, bounded; never its texts.
    named = evidence.get("locations")
    locations = [
        {"path": item["path"][:1024]}
        for item in (named if isinstance(named, list) else [])
        if isinstance(item, dict) and isinstance(item.get("path"), str)
    ][:20]
    return {
        "toolCallId": str(evidence.get("toolCallId") or "")[:200],
        "kind": str(evidence.get("kind") or "")[:40],
        "status": str(evidence.get("status") or "")[:40],
        "title": visible(str(evidence.get("title") or ""))[:500],
        "locations": locations,
        "rawInput": {"command": visible(command)[:2000]} if isinstance(command, str) else {},
        "rawOutput": {
            "output": terminal_text(output, TERMINAL_TEXT),
            "metadata": {"exit": meta["exit"] if type(meta.get("exit")) is int else None},
        },
    }


def shortened(body: dict[str, Any]) -> dict[str, Any]:
    """A tool record too long for the phone: what it was and, for a coding turn, its report and
    file lists (the phone's "Files changed" and "Made N files"), bounded. made_files keeps its
    order: the phone's thumbnails name a file by its place in the list (made_files.made_image)."""
    short: dict[str, Any] = {
        "tool": body.get("tool"),
        "status": body.get("status"),
        "truncated": True,
    }
    if body.get("tool") == "opencode_evidence":
        # A command with a long output: its step and what the terminal shows (Inspector, 76 M1).
        return short | {
            "run_id": str(body.get("run_id") or "")[:200],
            "evidence": short_evidence(body.get("evidence")),
        }
    response = body.get("response")
    if body.get("tool") != "opencode_prompt" or not isinstance(response, dict):
        return short
    result = response.get("result")
    if not isinstance(result, dict):
        return short
    args = body.get("args")
    task = args.get("task") if isinstance(args, dict) else None
    changed = result.get("files_changed")
    made = result.get("made_files")
    summary = result.get("summary")
    return short | {
        "direct": body.get("direct") is True,
        "args": {"task": task[:200]} if isinstance(task, str) else {},
        "response": {
            "status": response.get("status"),
            "result": {
                "summary": summary[:PHONE_SUMMARY] if isinstance(summary, str) else "",
                "files_changed": [str(item)[:1024] for item in changed[:30]]
                if isinstance(changed, list)
                else [],
                "made_files": [
                    {
                        "path": str(item.get("path") or "")[:1024],
                        "size": item.get("size") if type(item.get("size")) is int else None,
                    }
                    if isinstance(item, dict)
                    else {"path": "", "size": None}
                    for item in made[:20]
                ]
                if isinstance(made, list)
                else [],
            },
        },
    }


RESEARCH = ("quick", "deep")
UPDATE_PC = i18n.fixed(i18n.text("phone.update_pc", "Update Foldmate on the PC to use this from the phone."))


def empty_chats(ops: Any) -> dict[tuple[str, str], str]:
    """EMPTYCHAT (1.1.69): the chat this host made empty for a phone and a bot and that has no message yet: memory
    only, one per host (every way in shares it)."""
    kept = getattr(ops, "phone_empty_chats", None)
    if not isinstance(kept, dict):
        kept = {}
        with contextlib.suppress(AttributeError):
            ops.phone_empty_chats = kept
    return kept


def upload_owner(found: dict[str, Any]) -> str:
    """The tag a paired phone's uploads are recorded with, so its unsent ones are bounded and
    only it can send or remove them. One-way: never the device's own id."""
    digest = hashlib.sha256(b"origami-upload-owner:" + str(found["id"]).encode()).hexdigest()
    return "phone-" + digest[:24]


ATTACHMENT_ID = re.compile(r"[a-f0-9]{32}")


def supports(ops: Any, parameter: str) -> bool:
    """Whether this PC's send operation takes a parameter (an older host may not)."""
    try:
        return parameter in inspect.signature(ops.send).parameters
    except (TypeError, ValueError, AttributeError):
        return False


def supports_research(ops: Any) -> bool:
    return supports(ops, "research")


ROUTES = ("chat", "plan", "build")


def route_choice(data: dict[str, Any]) -> str | None:
    """In a Code session: "plan" (OpenCode only reads and proposes), "build" (1.1.71: say Build outright; no route keeps
    the conversation's mode, web.py) or "chat" (the bot first)."""
    value = data.get("route")
    if value is None:
        return None
    if value not in ROUTES:
        raise HTTPException(400, "Route is chat, plan or build")
    return str(value)


def research_choice(data: dict[str, Any]) -> str | None:
    value = data.get("research")
    if value is None:
        return None
    if value not in RESEARCH:
        raise HTTPException(400, "Research is quick or deep")
    return str(value)


def create_remote_app(
    remote: RemoteStore,
    ops: Any,
    *,
    listener: str = "tailnet",
    link: Any = None,
    kept: Gateway | None = None,
    lan: Any = None,
    relay: Any = None,
) -> FastAPI:
    """The phone app for one way in: the tailnet's (Tailscale Serve, __Host- Secure cookies)
    or the private link's (listener="onion": only the onion address ``link.address`` holds
    while the link is on, its own cookies, no Tailscale identity). Sessions and pairing codes
    work only on the way in they were made on (RemoteStore). kept: the onion listener, which
    can close a phone's connections; only with it is a paired phone's connection kept alive.
    lan: the private link's same Wi-Fi door (lan_link.LanLink, W543), or None. relay: its relay door
    (relay_link.RelayLink, RELAY), or None."""
    if listener not in {"tailnet", "onion"}:
        raise ValueError("Unknown phone listener")
    onion = listener == "onion"
    cookie, claim_cookie = (LINK_COOKIE, LINK_CLAIM_COOKIE) if onion else (COOKIE, CLAIM_COOKIE)
    secure = not onion
    store = ops.store

    def operation(name: str) -> Any:
        """An operation the PC may not offer yet (older host): refuse clearly instead of failing."""
        found = getattr(ops, name, None)
        if found is None:
            raise StateError(UPDATE_PC)
        return found

    def send(
        thread: str,
        text: str,
        research: str | None,
        route: str | None = None,
        files: dict[str, Any] | None = None,
        owner: str | None = None,
    ) -> dict[str, Any]:
        extra: dict[str, Any] = {}
        if research is not None and supports(ops, "research"):
            extra["research"] = research
        if route is not None and supports(ops, "route"):
            extra["route"] = route
        files = files or {}
        if files.get("images"):
            extra["pictures"] = files["images"]
        if files.get("documents"):
            if not supports(ops, "docs"):
                raise StateError(UPDATE_PC)
            extra["docs"] = files["documents"]
        if owner is not None and supports(ops, "device"):
            extra["device"] = owner  # This phone sends only documents it uploaded itself.
        if files.get("skills"):
            if not supports(ops, "chosen_skills"):
                raise StateError(UPDATE_PC)
            extra["chosen_skills"] = files["skills"]  # Existing skills only; checked by the PC.
        if files.get("camera_note") and supports(ops, "camera_note"):
            extra["camera_note"] = files["camera_note"]  # How to read its camera picture (phone_live_camera.note).
        if files.get("live_view") is False and supports(ops, "live_view"):
            extra["live_view"] = False  # QUEUEPIC (1.1.69): "camera": false holds when it waits in the queue too.
        if files.get("on_screen") is True and supports(ops, "on_screen"):
            extra["on_screen"] = True  # The text bar over the screen (TEXTBAR, 1.1.77).
        if files.get("scans"):
            # 1.1.60 (phone_scans.py): the scans it names, as the message keeps them (never their bytes); another
            # conversation's, or one not kept here, is refused by for_message (400).
            if not supports(ops, "scans"):
                raise StateError(UPDATE_PC)
            if scan_service is None:
                raise StateError(phone_scans.UNAVAILABLE)
            extra["scans"] = scan_service.for_message(thread, files["scans"])
        # The PC's own validators run in send_message: text files, image ownership, documents.
        # PHONETURN (1.1.68; PL67-02's model-side readers, "known and kept" in 1.1.67): the turn this starts runs on the
        # PC, and its readers of OTHER chats (a chat reference, chat_reference.py; the team brief, team_brief.py; an
        # agent chat's answer posted into its parent, agents_web.tell_parent) judge a locked chat by this phone's own
        # openings: device() noted this phone (locks.REQUEST_PHONE), the PC notes it beside the message, and web.py's
        # work sets locks.TURN_PHONE around the reply. The chat sent to is this phone's own (thread_for checked it).
        return dict(ops.send(thread, text, files.get("attachments") or [], **extra))

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.router.route_class = LazyAPIRoute  # Each route is analysed at its first request (lazy_routes.py).
    app.state.lan_door = lan  # The routes that tell the door's connections apart (W572).
    app.state.relay_door = relay  # RELAY: the relay door's connections, told apart the same way.

    def door_of(request: Request) -> tuple[Any, Any]:
        """(door, near) for a connection one of the private link's doors opened (the same Wi-Fi door's or
        the relay door's, told by its loopback socket alone), else (None, None): Tor's, or a program's."""
        client = request.scope.get("client")
        for found in (lan, relay):
            near = found.near(client) if found is not None else None
            if near is not None:
                return found, near
        return None, None
    from bot_shell import remote_control, remote_screen  # 1.1.8: they import this module.

    background: set[asyncio.Task[Any]] = set()
    # (device, "image" | "document"): one upload body at a time per phone and kind, so parallel
    # uploads can't pile up large bodies on the PC (security review batch 4, item 1).
    uploading: set[tuple[str, str]] = set()
    earlier_revoke = remote.on_revoke

    def revoked(device_id: str | None) -> None:
        """1.1.67 (PHONELOCK): a phone's revoke, sign-out or Unpair (None: every phone, as Revoke all and remote access
        off) closes the locked chats it opened at once."""
        try:
            earlier_revoke(device_id)
        finally:
            view = locks.VIEWS.get(store)
            if view is not None:
                view.close_device(device_id)

    remote.on_revoke = revoked

    def chat_state(found: dict[str, Any], thread: str, *, touch: bool = False) -> str:
        """1.1.67 (PHONELOCK): a chat as this phone may see it (locks.Locks.device_state; no host view: any locked chat
        is closed). ``touch``: a request for it (its idle clock on this phone starts again)."""
        view = locks.VIEWS.get(store)
        if view is None:
            return locks.SHUT if locks.locked(store, thread) else locks.FREE
        return view.device_state(str(found["id"]), thread, touch=touch)

    def locked_said() -> dict[str, Any]:
        """A closed chat's answer: chat_locked, in words that say how it opens, and that this phone's password opens it
        (can_unlock; 1.1.68, PHONECOMP: under a locked companion too, which opens with it)."""
        return {"detail": CHAT_LOCKED.text, "code": "chat_locked", "key": CHAT_LOCKED.key, "can_unlock": True}

    def chat_locked() -> RemoteError:
        shown = locked_said()
        exc = RemoteError(423, shown["detail"], "chat_locked")
        exc.key, exc.vars = shown["key"], {}  # type: ignore[attr-defined]
        exc.fields = {"can_unlock": shown["can_unlock"]}  # type: ignore[attr-defined]
        return exc

    def lock_refusal(request: Request) -> JSONResponse | None:
        """The startup password stops every phone /api/ route, pairing too (no one could approve
        it); the pages still load. A locked chat's routes (its id in the path) answer 423 while it is
        closed for this phone (1.1.67: its own opening, never the PC's), Stop and Unlock excepted, and
        only to a paired phone: one that isn't learns nothing of the lock. thread_for checks again,
        for a chat named in a query or body."""
        path = request.url.path
        if not path.startswith("/api/"):
            return None
        view = locks.VIEWS.get(store)
        if view is not None and view.app_locked():
            return refusal(423, APP_PASSWORD.text, "app_password", {"key": APP_PASSWORD.key})
        found = locks.THREAD.match(path)
        if (
            found is None
            or path[found.end() :].strip("/") in LOCKED_CHAT_OPEN
            or not locks.locked(store, found.group(1))
        ):
            return None
        paired = scoped(remote.authenticate(request.cookies.get(cookie), login(request), listener))
        if paired is None:
            return refusal(401, UNPAIRED, "unpaired")
        try:  # Another bot's chat (or one gone): its route answers 404, nothing of its lock (review 534).
            thread_for(paired, found.group(1), closed_ok=True)
        except RemoteError:
            return None
        state = chat_state(paired, found.group(1), touch=True)
        if state not in SHUT:
            return None
        if view is not None and request.method == "GET" and not path[found.end() :].strip("/"):
            # 1.1.67 (PL67-04): the phone shows this chat's view, closed for it: the switch option closes what it opened
            # for any other chat, as the PC's Locks.left does whatever is selected next.
            view.device_left(str(paired["id"]), found.group(1))
        shown = locked_said()
        return refusal(423, shown.pop("detail"), shown.pop("code"), shown)

    @app.middleware("http")
    async def boundary(request: Request, call_next: Any) -> Any:
        ranges.short_range(request.scope)
        if onion:
            # W543, the same Wi-Fi link: a connection its forwarder opened for one device's client
            # certificate (lan_link.py) has that door's own address as Host and Origin, and only
            # that device's session. It needs no onion address: the door serves while Tor starts
            # and after it failed (W555). Every other connection is Tor's: the onion address
            # only, the one Tor gave the link once it's on, never one learnt from a request;
            # forwarding headers are ignored (Tor adds none) and trusted for nothing. RELAY: the relay
            # door's connections alike (relay_link.py): https://<pc id>.pc.relay.foldmate is their Host and
            # Origin, and only theirs.
            door, near = door_of(request)
            if near is not None:
                stopped = door.refusal(request, near, cookie)
                if stopped is not None:
                    return stopped
                # RELAY: the relay door also takes its Origin with the explicit :443 (what iOS sends on
                # a POST through the relay hop); only on its own recorded connections.
                allowed_origin = door.origins(near) if hasattr(door, "origins") else {near.origin}
            else:
                address = link.address if link is not None else None
                if not isinstance(address, str) or not ONION.fullmatch(address):
                    return refusal(403, LINK_OFF, "link_off")
                if (request.headers.get("host") or "").lower() not in {address, f"{address}:80"}:
                    return refusal(403, "This is not this computer's private link.")
                allowed_origin = {f"http://{address}"}
        else:
            allowed_origin = {remote.origin}
        expected = remote.host
        if not onion and (not remote.enabled or expected is None):
            return refusal(403, REMOTE_OFF, "remote_off")
        if not onion and request.headers.get("tailscale-funnel-request"):
            # Tailscale Serve marks requests from the public internet (Funnel) this way.
            return refusal(
                403,
                "Phone access works only inside your tailnet. Turn off Tailscale Funnel for this address.",
                "funnel",
            )
        if not onion and (
            request.headers.get("host") != expected
            or request.headers.get("x-forwarded-host", expected) != expected
            or request.headers.get("x-forwarded-proto", "https") != "https"
        ):
            return refusal(421, WRONG_ADDRESS)
        if request.method not in {"GET", "POST"}:
            return refusal(405, "Method unavailable")
        # 1.1.68 (PHONECOMP): a locked companion is open here only where this phone opened it (locks.viewer): the guard
        # below, the routes and the data layer they call read this phone's own openings for this request (its own
        # context, as REQUEST_PHONE). A request no paired phone made, and every page, reads none. A request to a
        # companion's own routes that this phone opened starts its idle clock again (the PC's Locks.touch_character).
        locks.PHONE_VIEW.set("")
        if request.url.path.startswith("/api/"):
            viewer = remote.authenticate(request.cookies.get(cookie), login(request), listener)
            locks.PHONE_VIEW.set(str(viewer["id"]) if viewer is not None else "")
            seen_by = locks.VIEWS.get(store)
            if viewer is not None and seen_by is not None:
                seen_by.device_touch_character(str(viewer["id"]), request.url.path)
        # 1.1.38: a hidden companion's chat named in the path or query reads as unknown, before the chat-lock gate.
        companion_guard.disguise(request, companion_guard.hidden(store, request.url.path))
        locked = lock_refusal(request)  # Before any body is read or any route runs.
        if locked is not None:
            return locked
        slot: tuple[str, str] | None = None
        limit = BODY_LIMIT
        too_large: tuple[str, i18n.Text] | None = None  # A path's own code and words for a body past its limit.
        shaped = False  # A 3D scan (phone_scans.py): its refusals keep their own shape, {error, message}.
        infer = False
        if request.method == "POST":
            sent = request.headers.get("origin")
            if (sent.lower() if onion and sent else sent) not in allowed_origin or request.headers.get(
                "sec-fetch-site", "same-origin"
            ) != "same-origin":
                return refusal(403, "Same-origin request required")
            path, kind = request.url.path, request.headers.get("content-type", "")
            kind = kind.split(";")[0].strip()
            upload = (
                "image"
                if UPLOAD_PATH.fullmatch(path)
                else "document"
                if path == "/api/documents"
                else None
            )
            if upload is not None:
                mime, limit = UPLOADS[upload]
                # PHONEPHOTO3 (1.1.71): a chat photo may also come as the camera's own JPEG; the PC shrinks it to the
                # store's PNG (upload_photo).
                if kind != mime and not (upload == "image" and kind == "image/jpeg"):
                    return refusal(415, "Upload the file's bytes")
                # A large body is read only for this paired phone (security review L14's rule).
                found = remote.authenticate(request.cookies.get(cookie), login(request), listener)
                if found is None:
                    return refusal(401, UNPAIRED, "unpaired")
                if not remote.check_csrf(found, request.headers.get("x-csrf-token")):
                    return refusal(403, OLD_PAGE)
                if "send" not in found["capabilities"]:
                    return refusal(403, "This phone may not send messages.", "not_permitted")
                slot = (str(found["id"]), upload)
                if slot in uploading:
                    return refusal(
                        429, "This phone is still sending another file. Try again when it finishes."
                    )
                uploading.add(slot)
            elif path == phone_imagine.UPLOAD_PATH or phone_camera.PHOTO_PATH.fullmatch(path):
                # The Imagine tab's starting picture (1.1.21, W719): its raw bytes, read only for a paired
                # phone with Imagine (as uploads above), at most UPLOAD_LIMIT, one at a time per phone.
                # W731: the photo the desktop asked for (phone_camera.py) is read the same way.
                found = remote.authenticate(request.cookies.get(cookie), login(request), listener)
                if found is None:
                    return refusal(401, UNPAIRED, "unpaired")
                if not remote.check_csrf(found, request.headers.get("x-csrf-token")):
                    return refusal(403, OLD_PAGE)
                if "imagine" not in found["capabilities"]:
                    said = phone_imagine.NO_IMAGINE
                    return refusal(403, said.text, "capability", {"key": said.key, "need": "imagine"})
                if kind not in phone_imagine.UPLOAD_TYPES:
                    return refusal(415, "Upload the picture's bytes")
                slot = (str(found["id"]), "imagine")
                if slot in uploading:
                    return refusal(
                        429, "This phone is still sending another file. Try again when it finishes."
                    )
                uploading.add(slot)
                limit = phone_imagine.UPLOAD_LIMIT
            elif CHARACTER_PICTURE_PATH.fullmatch(path):
                # A character's portrait (1.1.23): its raw bytes, read only for a paired phone that may send, at most
                # characters.PICTURE_LIMIT (an empty body removes it).
                found = remote.authenticate(request.cookies.get(cookie), login(request), listener)
                if found is None:
                    return refusal(401, UNPAIRED, "unpaired")
                if not remote.check_csrf(found, request.headers.get("x-csrf-token")):
                    return refusal(403, OLD_PAGE)
                if "send" not in found["capabilities"]:
                    return refusal(403, "This phone may not send messages.", "not_permitted")
                # An empty body removes the portrait, whatever type it says (1.1.24, the iOS session's report).
                if kind not in CHARACTER_PICTURE_TYPES and request.headers.get("content-length") != "0":
                    return refusal(415, "Upload the picture's bytes")
                limit = characters.PICTURE_LIMIT
            elif phone_live_camera.FRAME_PATH.fullmatch(path):
                # 1.2 (PHONE-CAMERA-LIVE-1132.md): a live camera's frame, its raw JPEG, read only for a paired phone with
                # the camera permission (and send), at most MAX_BYTES, one at a time per phone; never kept on disk.
                found = remote.authenticate(request.cookies.get(cookie), login(request), listener)
                if found is None:
                    return refusal(401, UNPAIRED, "unpaired")
                if not remote.check_csrf(found, request.headers.get("x-csrf-token")):
                    return refusal(403, OLD_PAGE)
                if not {"camera", "send"} <= set(found["capabilities"]):
                    said = phone_live_camera.SAID["permission"]
                    return refusal(403, said.text, "not_permitted", {"key": said.key})
                if kind != phone_live_camera.FRAME_TYPE:
                    said = phone_live_camera.SAID["frame"]
                    return refusal(415, said.text, "frame", {"key": said.key})
                slot = (str(found["id"]), "camera")
                if slot in uploading:
                    said = phone_live_camera.SAID["too_soon"]
                    held = refusal(429, said.text, "too_soon", {"key": said.key})
                    held.headers["Retry-After"] = "1"
                    return held
                uploading.add(slot)
                limit = phone_live_camera.MAX_BYTES
            elif phone_mic.SPEECH_PATH.fullmatch(path):
                # C3 (phone_mic.py): one speech clip for a PC call, its raw WAV, read only for a paired phone with the
                # microphone permission (and the camera and send it needs), at most MAX_BYTES, one at a time per phone.
                found = remote.authenticate(request.cookies.get(cookie), login(request), listener)
                if found is None:
                    return refusal(401, UNPAIRED, "unpaired")
                if not remote.check_csrf(found, request.headers.get("x-csrf-token")):
                    return refusal(403, OLD_PAGE)
                if not phone_mic.permitted(found):
                    said = phone_mic.SAID["permission"]
                    return refusal(403, said.text, "not_permitted", {"key": said.key})
                if kind != phone_mic.TYPE:
                    said = phone_mic.SAID["audio"]
                    return refusal(415, said.text, "audio", {"key": said.key})
                slot = (str(found["id"]), "mic")
                if slot in uploading:
                    said = phone_mic.SAID["too_soon"]
                    held = refusal(429, said.text, "too_soon", {"key": said.key})
                    held.headers["Retry-After"] = "1"
                    return held
                uploading.add(slot)
                limit = phone_mic.MAX_BYTES
            elif path == phone_imagine_voices.CLIP_PATH:
                # 1.1.59 (phone_imagine_voices.py): a voice's clip for Imagine's voice cloning, its raw WAV, read only
                # for a paired phone with Imagine, at most the desktop's own clip limit, one at a time per phone.
                found = remote.authenticate(request.cookies.get(cookie), login(request), listener)
                if found is None:
                    return refusal(401, UNPAIRED, "unpaired")
                if not remote.check_csrf(found, request.headers.get("x-csrf-token")):
                    return refusal(403, OLD_PAGE)
                if "imagine" not in found["capabilities"]:
                    said = phone_imagine.NO_IMAGINE
                    return refusal(403, said.text, "capability", {"key": said.key, "need": "imagine"})
                said = phone_imagine_voices.BAD_CLIP
                if kind != phone_imagine_voices.CLIP_TYPE:
                    return refusal(415, said.text, "clip", {"key": said.key})
                slot = (str(found["id"]), "voice")
                if slot in uploading:
                    return refusal(
                        429, "This phone is still sending another file. Try again when it finishes."
                    )
                uploading.add(slot)
                limit, too_large = phone_imagine_voices.CLIP_LIMIT, ("clip", said)
            elif path in (phone_imagine_imports.PHOTO_PATH, phone_imagine_imports.MEDIA_PATH):
                # 1.1.59 (phone_imagine_imports.py): a photo, sound or clip from the phone into Imagine's gallery, its
                # raw bytes, read only for a paired phone with Imagine and a type the path takes, at most that type's
                # limit, one at a time per phone (with the Imagine tab's uploads).
                found = remote.authenticate(request.cookies.get(cookie), login(request), listener)
                if found is None:
                    return refusal(401, UNPAIRED, "unpaired")
                if not remote.check_csrf(found, request.headers.get("x-csrf-token")):
                    return refusal(403, OLD_PAGE)
                if "imagine" not in found["capabilities"]:
                    said = phone_imagine.NO_IMAGINE
                    return refusal(403, said.text, "capability", {"key": said.key, "need": "imagine"})
                taken = phone_imagine_imports.limit_of(path, kind)
                if taken is None:
                    code, said = phone_imagine_imports.wrong_type(path)
                    return refusal(415, said.text, code, {"key": said.key} | ({"vars": dict(said.vars)} if said.vars else {}))
                slot = (str(found["id"]), "imagine")
                if slot in uploading:
                    return refusal(
                        429, "This phone is still sending another file. Try again when it finishes."
                    )
                uploading.add(slot)
                limit, too_large = taken, phone_imagine_imports.too_large(path)
            elif path == phone_scans.PATH:
                # 3D scans (1.1.60, phone_scans.py): one ZIP or USDZ file, read only for a paired phone that may send
                # scans, for a conversation of its own, within its kind's limit, one at a time per phone. Refused in the
                # scans' own shape ({error, message}) before the body is read.
                found = scoped(remote.authenticate(request.cookies.get(cookie), login(request), listener))
                if found is None:
                    return refusal(401, UNPAIRED, "unpaired")
                if not remote.check_csrf(found, request.headers.get("x-csrf-token")):
                    return refusal(403, OLD_PAGE)
                refused = scan_gate(found, request)
                if refused is not None:
                    return refused
                slot = (str(found["id"]), "scan")
                if slot in uploading:
                    return scan_refusal(429, "busy", phone_scans.BUSY)
                uploading.add(slot)
                limit = phone_scans.LIMITS[phone_scans.kind_of(request.headers.get("x-scan-kind"))]
                shaped = True
            elif kind != "application/json":
                return refusal(415, "JSON request required")
            elif path == "/api/infer":
                # The phone's own chat on this PC's model (remote_control.py, 1.1.8): its larger
                # body is read only for a paired phone that may use the model, as uploads above.
                found = remote.authenticate(request.cookies.get(cookie), login(request), listener)
                if found is None:
                    return refusal(401, UNPAIRED, "unpaired")
                if not remote.check_csrf(found, request.headers.get("x-csrf-token")):
                    return refusal(403, OLD_PAGE)
                if "model_use" not in found["capabilities"]:
                    return refusal(
                        403, "This phone may not use this computer's model.", "not_permitted"
                    )
                # Photos (1.1.12): up to INFER_IMAGE_LIMIT is read; without them, the body keeps
                # INFER_LIMIT, checked below once it is read (remote_control.text_over).
                limit, infer = remote_control.INFER_IMAGE_LIMIT, True
            else:
                limit = MESSAGE_LIMIT if MESSAGE_PATH.fullmatch(path) else BODY_LIMIT
        try:
            if request.method == "POST":
                parts: list[bytes] = []
                size = 0
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > limit:
                        if shaped:
                            return scan_refusal(413, "too_large", phone_scans.TOO_LARGE)
                        if too_large is not None:
                            said = too_large[1]
                            shown = {"key": said.key} | ({"vars": dict(said.vars)} if said.vars else {})
                            return refusal(413, said.text, too_large[0], shown)
                        return refusal(413, "Request too large")
                    parts.append(chunk)
                # Joined once and the chunks let go: one copy of the body while it is handled.
                request._body = b"".join(parts)
                parts.clear()
                if (
                    infer
                    and size > remote_control.INFER_LIMIT
                    and remote_control.text_over(request._body)
                ):
                    return refusal(413, "Request too large")  # As before photos.
                if ops.recovery_busy():
                    return refusal(409, BACKUP_RUNNING)
            if ops.closing():
                return refusal(
                    423,
                    "Foldmate on the PC has quit or is quitting. Open it on the PC.",
                    "pc_locked",
                )
            # C3: a closed locked companion (companion_guard.py), refused with its body read, and scrubbed below.
            companions_closed = companion_guard.hidden(store, request.url.path)  # /api/ only; cached ids.
            companion_guard.disguise(request, companions_closed)  # 1.1.38: a hidden companion's chat reads as unknown.
            named = companion_guard.refusal(
                request.url.path,
                request.url.query,
                getattr(request, "_body", b"") or b"",
                companions_closed,
                store,  # Review 4: a card or picture of its room steps too.
            )
            if named is not None:
                shown = companion_guard.refused_body(named)
                # 1.1.68 (PHONECOMP): a closed companion opens on this phone with the lock password (its ref, from the
                # list: POST /api/characters/{ref}/unlock); a hidden one is "not found", as one that doesn't exist.
                opens = {"can_unlock": True} if shown["code"] == "companion_locked" else {}
                return refusal(named[0], shown["detail"], shown["code"], {"key": shown["key"]} | opens)
            response = await call_next(request)
            response = await companion_guard.scrubbed(response, companions_closed)
        finally:
            if slot is not None:
                uploading.discard(slot)
        device = getattr(request.state, "device", None)
        if device is not None and not remote.still_valid(device):
            # Revoked or turned off while this request ran: show nothing more.
            return refusal(401, UNPAIRED, "unpaired")
        owner = str(device["id"]) if device is not None else None
        claim = getattr(request.state, "claim", None)
        if owner is None and isinstance(claim, str) and remote.claim_open(claim):
            owner = CLAIM_OWNER + claim  # A pairing poll with a live claim (1.1.8).
        if (
            onion  # Redundant today (only the onion app gets kept); kept as the rule.
            and kept is not None
            and owner is not None
            # Checked and recorded with no await between: a revoke after this closes it.
            and kept.keep(request.scope.get("client"), owner)
        ):
            response.headers.update(KEPT_HEADERS)
        else:
            response.headers.update(HEADERS)
        if response.status_code in (200, 304) and request.url.path.startswith("/api/imagine/models/"):
            # 1.1.21 (W737): bundled model art, cached privately.
            from bot_shell import phone_imagine_pictures

            if phone_imagine_pictures.PATH.fullmatch(request.url.path):
                response.headers["Cache-Control"] = phone_imagine_pictures.HEADERS["Cache-Control"]
        return response

    @app.exception_handler(RemoteError)
    async def remote_refused(_: Request, exc: RemoteError) -> JSONResponse:
        fields = getattr(exc, "fields", None)  # 1.1.67: a closed chat's can_unlock (chat_locked).
        shown = i18n.answered(exc) | (fields if isinstance(fields, dict) else {})
        return refusal(exc.status, str(exc), getattr(exc, "code", None), shown)

    app.add_exception_handler(HTTPException, refusals.answer)  # Its sentence's key too, when it has one.

    @app.exception_handler(StateError)
    async def invalid(_: Request, exc: StateError) -> JSONResponse:
        code = getattr(exc, "code", None)
        status = 423 if isinstance(exc, locks.CompanionLocked) else 409  # C3: as the gate answers.
        return refusal(status, str(exc), code if isinstance(code, str) else None, i18n.answered(exc))

    @app.exception_handler(Exception)
    async def crashed(_: Request, exc: Exception) -> JSONResponse:
        # Keeps the security headers on unexpected errors; never echoes exception text.
        return refusal(500, "Something went wrong on the PC. Nothing was retried.")

    async def body(request: Request, *, whole_text: bool = True) -> dict[str, Any]:
        try:
            data = json.loads(await request.body())
            if not isinstance(data, dict):
                raise ValueError
            # A lone surrogate (JSON "\ud800") can't be stored or hashed: a 400, not a crash (N1171k probe). The
            # unlock route reads it itself: a lone surrogate there is a wrong password, a counted try (1.1.67).
            if whole_text:
                json.dumps(data, ensure_ascii=False).encode("utf-8")
            return data
        except (ValueError, UnicodeError):
            raise HTTPException(400, "Invalid request") from None

    def login(request: Request) -> str | None:
        if onion:
            return None  # No Tailscale identity on the private link, whatever is sent.
        value = request.headers.get("tailscale-user-login")
        return value[:256] if value else None

    def scoped(found: dict[str, Any] | None) -> dict[str, Any] | None:
        """1.1.68 (PHONECOMP): a paired phone with the bots it may see and use ("bots": with "companions", every companion
        of this PC; remote_access.usable_bots) and its own ("own_bots": the ones ticked for it and the characters it made
        or added; only these does it change, as before 1.1.68)."""
        if found is None:
            return None
        own = [bot for bot in found.get("bots") or [] if isinstance(bot, str)]
        return found | {"own_bots": own, "bots": usable_bots(found, characters.ids(store))}

    def device(request: Request, capability: str = "view") -> dict[str, Any]:
        found = scoped(remote.authenticate(request.cookies.get(cookie), login(request), listener))
        if found is None:
            raise RemoteError(401, UNPAIRED, "unpaired")
        request.state.device = found
        # PHONETURN (1.1.68): this request's phone, for the turn it may start (locks.REQUEST_PHONE; this request only).
        locks.REQUEST_PHONE.set(str(found["id"]))
        # The Foldmate app names itself ("ios/0.1 (1)"): kept as this device's label for the PC's
        # list only, when it has the allowed shape; it decides nothing.
        remote.note_client(found["id"], request.headers.get("x-foldmate-client"))
        if request.method == "POST" and not remote.check_csrf(
            found, request.headers.get("x-csrf-token")
        ):
            raise RemoteError(403, OLD_PAGE)
        if capability not in found["capabilities"]:
            raise not_permitted(NOT_PERMITTED_WORDS.get(capability) or LABELS[capability].lower())
        return found

    def thread_for(
        found: dict[str, Any], thread: str, *, closed_ok: bool = False
    ) -> dict[str, Any]:
        try:
            saved = store.thread(thread)
        except StateError:
            saved = None
        if (
            saved is None
            or temporary_chats.temporary(store, thread)
            or saved["bot_id"] not in found["bots"]
            or not room_records.phone_bots(store, [saved])[thread] <= set(found["bots"])
        ):
            raise RemoteError(404, NOT_HERE)
        if not closed_ok:
            state = chat_state(found, thread, touch=True)
            if state in SHUT:
                raise chat_locked()  # LOCKS: every route that names a chat comes through here.
        return dict(saved)

    def scan_gate(found: dict[str, Any], request: Request) -> JSONResponse | None:
        """A 3D scan's checks before its body is read (phone_scans.py): the permission, the conversation, the file's
        type and the two headers. Refused in the scans' own shape; None when the body may be read."""
        if not phone_scans.permitted(found):
            return scan_refusal(403, "not_permitted", phone_scans.NOT_PERMITTED)
        try:
            thread_for(found, request.query_params.get("thread") or "")
        except RemoteError as exc:
            if exc.status == 423:  # 1.1.67 (PL67-05): thread_for's own words (a locked companion's) and can_unlock.
                fields = getattr(exc, "fields", None)
                shown = i18n.answered(exc) | (fields if isinstance(fields, dict) else {})
                return refusal(423, str(exc), "chat_locked", shown)
            return scan_refusal(404, "not_found", phone_scans.NOT_HERE)
        if phone_scans.mime_of(request.headers.get("content-type")) not in phone_scans.TYPES:
            return scan_refusal(415, "wrong_type", phone_scans.WRONG_TYPE)
        try:
            phone_scans.kind_of(request.headers.get("x-scan-kind"))
            phone_scans.name_of(request.headers.get("x-scan-name"))
        except phone_scans.Refused as exc:
            return scan_refusal(exc.status, exc.code, exc.message)
        return None

    def phone_row(found: dict[str, Any], row: dict[str, Any]) -> dict[str, Any]:
        """A locked chat closed for this phone keeps its row in the phone's list, with nothing of its text, and says
        that this phone's password opens it (can_unlock; 1.1.68: under a locked companion too). One this phone opened
        has its text back, though the PC's list blanked it (closed there); "open" is this phone's."""
        thread = str(row.get("id"))
        state = chat_state(found, thread)
        shut = {key: row[key] for key in LOCKED_ROW if key in row} | {"title": "", "goal": "", "locked": True, "open": False}
        if state in SHUT:
            return shut | {"can_unlock": True}
        if state != locks.OPENED or row.get("open") is not False:
            return row
        try:
            saved = store.thread(thread)
        except StateError:  # Gone since the list was read: nothing of it.
            return shut | {"can_unlock": False}
        return row | {key: saved[key] for key in BLANKED if key in row and key in saved} | {"open": True}

    def on_phone(found: dict[str, Any], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """The conversations this phone may open (Rooms, "The phone"): every bot that is or
        was in a room, and every reply's author, must be among the phone's bots."""
        bots = set(found["bots"])
        with store.db() as db:
            hidden = temporary_chats.ids(db)  # A temporary chat stays on the PC (TEMPCHAT).
        candidates = [row for row in rows if row["bot_id"] in bots and row["id"] not in hidden]
        scopes = room_records.phone_bots(store, candidates)
        return [row for row in candidates if scopes[str(row["id"])] <= bots]

    def phone_threads(found: dict[str, Any]) -> list[dict[str, Any]]:
        """Every conversation this phone may open, newest first. 1.1.77: its own bots' chats, not what is left of the
        PC's 200 newest: with 200 newer chats of other bots, this phone's list was empty and said it had none."""
        return on_phone(found, ops.bot_threads(set(found["bots"])))

    def phone_list(
        found: dict[str, Any], request: Request, mine: list[dict[str, Any]]
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """What this phone lists of ``mine`` (phone_threads): pinned first (a stable sort, so an older pinned one is
        still listed), the newest PHONE_CHATS or as many as it asks for ("Show older chats"), and of each bot at least
        a fifth of that, so one busy bot never empties another's list; and the bots with more than that. 1.1.59: a
        hidden companion's chats leave the list before it is cut, so a short list never hints that they exist
        (companion_guard drops them from the answer too, but only after they had been counted)."""
        asked = request.query_params.get("threads") or ""
        limit = max(PHONE_CHATS, min(int(asked) if re.fullmatch(r"\d{1,6}", asked) else 0, read_views.MAX_SHOWN))
        closed = companion_guard.hidden(store, request.url.path)
        unseen = {thread for info in closed.values() if info.get("drop") for thread in info.get("threads", ())}
        pinned = chat_web.pinned_threads(store)
        rows = [row for row in mine if str(row["id"]) not in unseen]
        rows.sort(key=lambda row: row["id"] not in pinned)
        listed: list[dict[str, Any]] = []
        more: set[str] = set()
        count = dict.fromkeys(found["bots"], 0)
        for at, row in enumerate(rows):
            count[row["bot_id"]] += 1
            if at < limit or count[row["bot_id"]] <= limit // 5:
                listed.append(row)
            else:
                more.add(row["bot_id"])
        return listed, sorted(more)

    async def once(
        request: Request,
        found: dict[str, Any],
        action: str,
        payload: Any,
        operation: Callable[[], Awaitable[dict[str, Any]]],
        *,
        ok: int = 200,  # The status of a success (phone_scans: 201, a created scan).
    ) -> JSONResponse:
        """Run a phone action at most once per request ID, independent of the connection."""
        request_id = request.headers.get("x-request-id")
        record = remote.begin_request(found, request_id, action, payload)
        if record is not None:
            if record["state"] != "done":
                return refusal(
                    409,
                    "The PC received this earlier but has not confirmed the outcome. Check the conversation before trying again.",
                    "uncertain",
                )
            return JSONResponse(
                record["response"] | {"repeated": True}, status_code=record["status"]
            )

        async def run() -> tuple[int, dict[str, Any]]:
            with ops.track():
                try:
                    status, result = ok, await operation()
                except StateError as exc:  # Includes RemoteError with its own status.
                    status = exc.status if isinstance(exc, RemoteError) else 409
                    result = {"detail": str(exc)}
                    code = getattr(exc, "code", None)
                    if isinstance(code, str):
                        result["code"] = code
                    result |= i18n.keyed(exc)
                    fields = getattr(exc, "fields", None)  # 1.1.67: a closed chat's can_unlock (chat_locked).
                    result |= fields if isinstance(fields, dict) else {}
                except HTTPException as exc:
                    status, result = exc.status_code, {"detail": str(exc.detail)}
                except Exception:
                    status, result = (
                        500,
                        {
                            "detail": "The PC could not confirm this action. Check the conversation before trying again.",
                            "code": "uncertain",
                        },
                    )
                remote.finish_request(found, str(request_id), status, result)
                return status, result

        # Shielded: a phone that disconnects or sleeps never cancels work on the PC.
        task = asyncio.ensure_future(run())
        background.add(task)
        task.add_done_callback(background.discard)
        status, result = await asyncio.shield(task)
        return JSONResponse(result, status_code=status)

    # Undo a coding turn's changes from the phone, restore only (Code-tab audit #10, 2026-10-02):
    # the PC's own review and undo, bound to the plan shown (code_undo_phone.py).
    from bot_shell import code_undo_phone

    code_undo_phone.install(
        app,
        remote,
        ops,
        device=device,
        thread_for=thread_for,
        body=body,
        once=once,
        operation=operation,
    )
    # 1.1.71 (N1171j, phone_code.py): a Code chat's Plan or Build, rename, archive and the read-only Code views.
    from bot_shell import phone_code

    phone_code.install(
        app, ops, store, device=device, thread_for=thread_for, body=body, once=once, operation=operation
    )

    def theme() -> str:
        """The PC's App settings theme: dark, light or auto (the phone's own light/dark setting)."""
        try:
            value = chat_web.ui_preferences(store).get("theme")
        except Exception:  # A locked or unreadable profile shows dark.
            return "dark"
        return value if value in chat_web.THEMES else "dark"

    def language() -> str:
        """The PC's App settings language: a listed code, or auto (each device's own)."""
        try:
            value = chat_web.ui_preferences(store).get("language")
        except Exception:  # A locked or unreadable profile: the phone's own language.
            return "auto"
        return value if value in i18n.LANGUAGES else "auto"

    def static(path: str, name: str, media: str) -> None:
        async def serve(request: Request) -> Response:
            if media != "text/html":
                return FileResponse(ASSETS / name, media_type=media)
            # A paired phone whose PC saved Light gets it before the first paint (no dark flash),
            # and the PC's chosen language. Only those two choices are embedded, and never for
            # an unpaired visitor, whose page follows its own browser's language (2026-10-01).
            light, chosen = theme() == "light", language()
            paired = (light or chosen != "auto") and remote.authenticate(
                request.cookies.get(cookie), login(request), listener
            ) is not None
            code = i18n.choose(chosen if paired else None, request.headers.get("accept-language"))
            if not (paired and light) and code == "en":
                return FileResponse(ASSETS / name, media_type=media)
            page = (ASSETS / name).read_text(encoding="utf-8")
            for dark, bright in (
                ('<html lang="en">', '<html lang="en" data-theme="light">'),
                ('"theme-color" content="#121315"', '"theme-color" content="#ffffff"'),
                ('"color-scheme" content="dark"', '"color-scheme" content="light"'),
            ):
                if paired and light:
                    page = page.replace(dark, bright, 1)
            page = i18n.localize(page, code)
            return Response(page, media_type=media, headers={"Cache-Control": "no-store"})

        app.add_api_route(path, serve, methods=["GET"], include_in_schema=False)

    for path, (name, media) in FILES.items():
        static(path, name, media)

    # ---- pairing (no device yet) -----------------------------------------------------
    @app.post("/api/pair/claim")
    async def pair_claim(request: Request) -> JSONResponse:
        data = await body(request)
        token, claim = remote.claim(
            data.get("code"), data.get("name"), login(request), listener, client_key=data.get("client_key")
        )
        request.state.claim = claim["id"]  # Its polls may ride this connection (the middleware).
        response = JSONResponse(
            {"state": "waiting", "verification": claim["verification"], "expires_in": CLAIM_SECONDS}
        )
        response.set_cookie(
            claim_cookie,
            token,
            max_age=CLAIM_SECONDS,
            httponly=True,
            secure=secure,
            samesite="strict",
            path="/",
        )
        return response

    @app.get("/api/pair/status")
    async def pair_status(request: Request) -> JSONResponse:
        state, claim, session = remote.claim_status(request.cookies.get(claim_cookie))
        if claim is not None and state in {"waiting", "approved"}:
            request.state.claim = claim["id"]  # Its connection may stay open (the middleware).
        content: dict[str, Any] = {"state": state}
        if state == "waiting" and claim:
            content["verification"] = claim["verification"]
        response = JSONResponse(content)
        if state != "waiting":
            response.delete_cookie(
                claim_cookie, path="/", secure=secure, httponly=True, samesite="strict"
            )
        if session:
            response.set_cookie(
                cookie,
                session,
                max_age=SESSION_SECONDS,
                httponly=True,
                secure=secure,
                samesite="strict",
                path="/",
            )
        return response

    # ---- paired phone ----------------------------------------------------------------
    @app.get("/api/session")
    async def session(request: Request) -> dict[str, Any]:
        found = device(request)
        allowed = set(found["bots"])
        looks, kinds = bot_looks.all_looks(store), workspaces.bot_kinds(store)
        closed = companion_guard.hidden(store, request.url.path)
        listed, more = phone_list(found, request, phone_threads(found))
        return {
            "device": {
                "id": found["id"],
                "name": found["name"],
                "capabilities": found["capabilities"],
            },
            "csrf": remote.csrf(found),
            "bots": [
                b
                | {
                    "look": looks.get(b["id"]),
                    "kind": kinds.get(b["id"], "bot"),
                    # Plan mode and "Ask the bot first" need OpenCode, as on the PC. 1.1.68 (PHONECOMP): never of a
                    # companion closed for this phone (its tools are its settings, blanked as its row is).
                    "coding": b["id"] not in closed and "opencode_prompt" in (store.bot(b["id"]).get("tools") or []),
                    # Searches the web: the phone says so while Private search (Tor) is off.
                    "web": b["id"] not in closed and bool(research_route.WEB & set(store.bot(b["id"]).get("tools") or [])),
                }
                for b in ops.bots()
                if b["id"] in allowed
            ],
            # 1.1.77: whether the PC has bots this phone wasn't given, so a missing one is explained. Only yes or no, and a
            # companion never counts: nothing here tells of one that is hidden or locked.
            "bots_more": bool({b["id"] for b in ops.bots()} - allowed - characters.ids(store)),
            "threads": [phone_row(found, row) for row in ops.threads(listed)],
            # 1.1.77: this phone's bots that have older chats than these; ?threads=N lists more of them.
            "threads_more": more,
            "instance_id": ops.instance_id,
            # The Remote tab's "Name shown on your phone" (1.1.7): to a paired phone only, never
            # on the pairing page before approval.
            "computer_name": remote.computer_name,
            "theme": theme(),  # The PC's App settings choice; the phone paints it.
            # Private search (Tor) turned off on the PC (research_route.py): this phone's searches
            # go directly too, and it says so beside the message box.
            "tor_off": not research_route.tor_on(store),
            # 1.1.77: Zero data retention is on, but temporary chats stay on the PC: a chat started here is kept, and the phone says so.
            "zero_retention": zero_retention.on(store),
            # What this PC offers the phone, so older hosts hide what they cannot do.
            "features": {
                "thread_status": hasattr(ops, "thread_status"),
                "queue_send_now": hasattr(ops, "queue_send_now"),
                "edit_message": hasattr(ops, "edit_message"),
                # PHONEEDIT (1.1.72): a Code message edits from the phone with {"files": "keep", "confirm": true}.
                "code_edit_keep": hasattr(ops, "code_edit"),
                "continue_reply": hasattr(ops, "continue_reply"),
                # Generate AI response, and Regenerate the latest reply (versions stay on the PC).
                "generate_reply": hasattr(ops, "generate_reply"),
                "model_status": hasattr(ops, "model_status"),
                # Cancel a model that is still loading (the PC's Eject while it loads).
                "model_cancel": hasattr(ops, "model_cancel"),
                # Load my last model (1.1.7): the PC's Reload last used model, from here.
                "model_reload": hasattr(ops, "model_reload"),
                "deep_research": supports_research(ops),
                "message_route": supports(ops, "route"),
                "pin_thread": hasattr(ops, "pin_thread"),
                # The + sheet's Upload: which kinds this PC can take (photo, file, PDF).
                "uploads": ops.upload_kinds() if hasattr(ops, "upload_kinds") else {},
                # PHONEPHOTO (1.1.69): a chat photo's limits (POST /api/threads/{t}/uploads: a PNG this large at most, its
                # longest side this long), so the phone sends its photo once at the size the PC takes.
                "photo_max_bytes": UPLOAD_IMAGE_BYTES,
                "photo_max_side": UPLOAD_SIDE,
                # PHONEPHOTO3 (1.1.71): a JPEG photo is taken as the camera made it (at most photo_max_bytes and
                # photo_jpeg_max_pixels); the PC shrinks it to the limits above.
                "photo_types": ["image/png", "image/jpeg"],
                "photo_jpeg_max_pixels": phone_imagine_media.MAX_SOURCE_PIXELS,
                # Skills: the phone picks existing ones for a message; it can't make or edit them.
                "skills": hasattr(ops, "skill_list") and supports(ops, "chosen_skills"),
                # Automations: a read-only list and pause/resume; made and run on the PC.
                "automations": hasattr(ops, "automations_list"),
                # 1.1.23: Characters (GET /api/characters and its routes); delete needs the PC's op.
                "characters": True,
                # 1.1.68 (PHONECOMP): a locked companion opens on this phone (POST /api/characters/{ref}/unlock), and the
                # hidden ones with this phone's own Hidden view (POST /api/companions/hidden). Store only: always on.
                "companion_unlock": True,
                "companions_hidden": True,
                # PHONECOMP-5: the Hidden tab's Lock now on this phone (POST /api/companions/lock).
                "companions_lock": True,
                # 1.1.69 (PHONEVOICE): the voice mode speaks with the PC's voices (GET /api/voice/options, POST
                # /api/voice/speak). Store only: always on, as the companion flags; an older PC answers 409 to them.
                "voice_speak": True,
                # VOICEOFF (1.1.70): POST /api/threads/{t}/messages, and POST /api/threads with its first words, take
                # "voice": true from the voice mode: that turn is a call's (spoken words; thinking off unless the chat
                # has its own level). An older PC ignores it.
                "voice_turns": True,
                # EMPTYCHAT (1.1.69): POST /api/threads takes {"bot_id", "empty": true}: a chat with no message yet, so
                # the phone's voice mode can start its camera before the call's first words. Store only: always on.
                "empty_chat": True,
                "character_delete": hasattr(ops, "character_delete"),
                # Agent teams (Foldmate Pro): the team's members, read-only (GET /api/agents).
                "agents": pro.unlocked(store) and hasattr(ops, "agents_list"),
                # Undo a coding turn's changes, restore only (code_undo_phone.py).
                "code_undo": hasattr(ops, "code_undo"),
                # The model picker's cloud models: picked here, set up on the PC (batch 153).
                "cloud_models": hasattr(ops, "choose_model"),
                # Fusion 2 (PHONEFUSION): a fan-out's card (approvals kind "fusion_plan"), the worker
                # rows ("fusion" in a conversation) and their Stop one and Stop all.
                "fusion": hasattr(ops, "fusion_stop"),
                # 1.1.8 (remote_control.py): one long poll, the chat's thinking level, Steer,
                # Compact now, the approval mode, installed models, the phone's own chat.
                "wait": True,
                "thinking": hasattr(ops, "chat_thinking_set"),
                "steer": hasattr(ops, "steer_queued"),
                "compact": hasattr(ops, "compact_begin"),
                # 1.1.72 (hunt k parity): POST /api/threads/{thread}/compaction/undo.
                "compact_undo": getattr(ops, "compact_undo", None) is not None,
                "approval_mode": hasattr(ops, "approval_mode_from_phone"),
                "models": hasattr(ops, "model_list") and hasattr(ops, "model_load"),
                "infer": hasattr(ops, "remote_jobs"),
                # 1.1.12 (INFER-IMAGE-1111): /api/infer takes photos, whatever model is loaded;
                # the phone offers them when GET /api/model also says "vision".
                **(
                    {"infer_images": remote_control.infer_images()}
                    if hasattr(ops, "remote_jobs")
                    else {}
                ),
                # 1.1.8 (W542, remote_screen.py): this PC's screen, when it has desktop control.
                "screen": getattr(ops, "screen", None) is not None,
                # 1.1.21 (W719, phone_imagine.py): the Imagine tab, when this PC has Imagine.
                "imagine": phone_imagine.available(ops),
                # 1.1.21 (W731, phone_camera.py): the desktop may ask for a photo (/api/wait "camera").
                "camera_requests": phone_camera.available(ops),
                # 1.2 (PHONE-CAMERA-LIVE-1132.md, phone_live_camera.py): a live camera in a chat.
                "camera_live": phone_live_camera.available(ops),
                # PHONEACTIVE (1.1.69): the phone's voice mode may say the person is speaking or being read to
                # (POST /api/threads/{t}/camera/{session}/active), so the camera's idle prompt waits for them.
                "camera_active": phone_live_camera.available(ops),
                # C3 (phone_mic.py, docs/phone-mic-c3.md): the phone's microphone into a PC call, on its live camera.
                "phone_mic": phone_mic.available(ops),
                # 1.1.22: /api/wait carries "imagine" (gallery stamp, this phone's jobs, other work), so no polling.
                "imagine_wait": phone_imagine.available(ops),
                # 1.1.59 (phone_imagine_voices.py): Your voices from the phone's microphone, for voice cloning.
                "imagine_voices": phone_imagine_voices.available(ops),
                # 1.1.59 (phone_imagine_imports.py): a photo, or a sound or clip, from the phone into the gallery.
                "imagine_upload_photo": phone_imagine_imports.available(ops),
                "imagine_upload_media": phone_imagine_imports.available(ops),
                # 1.1.60 (phone_scans.py): a 3D scan (an object, a room or a space) from the phone, for a conversation.
                "scans": phone_scans.available(store),
                # 1.1.77 (LIDARWORLD, scan_capture.py): kind "capture", a room walk for a photo-real world (192 MB at most).
                "scan_capture": phone_scans.available(store),
                # 1.1.60 (scan_tools.py): the 3D results a PC made from a scan, fetched by the phone (GET .../files/...).
                "scan_files": phone_scans.available(store),
                # 1.1.60 (phone_timers.py): a companion's stopwatches and countdowns, and a finished one removed.
                "timers": True,
                # 1.1.71 (N1171j, phone_code.py): a Code chat's Plan or Build, rename and archive (the PC's own
                # functions, store-only ones always on), and the read-only Code setup, Code tools and context breakdown.
                "code_mode": True,
                # 1.1.71 (lead's P1 fix): the PC accepts route "build", and a phone message with no route keeps the chat's mode.
                "code_mode_keep": True,
                "rename_thread": True,
                "archive_thread": hasattr(ops, "archive_thread"),
                # 1.1.72 (hunt k F2): GET /api/archived, the archived chats this phone may bring back.
                "archived_list": hasattr(ops, "archive_thread"),
                # 1.1.72 (hunt k parity): GET/POST /api/threads/{thread}/code-effort, a Code chat's own effort.
                "code_effort": True,
                "code_setup": hasattr(ops, "code_abilities"),
                "code_tools_view": hasattr(ops, "code_tools_view"),
                # 1.1.72 (hunt k parity): POST /api/bots/{bot}/code-tools, one switch (turning on needs "approve").
                "code_tools_set": hasattr(ops, "code_tools_set"),
                "context_meter": hasattr(ops, "context_parts"),
                # 1.1.72 (PHONETERM, phone_code.py): a Code chat's project terminal from the phone (GET and POST
                # .../code-terminal: reading needs view; a line, Stop and Clear need the "terminal" permission).
                "code_terminal": phone_code.terminal_ready(ops),
            },
            # What this PC's plan unlocks on the phone (screen: Plus and up; imagine: Pro and up): all of
            # it until Foldmate Pro is on sale (pro.unlocked). The phone follows this, never decides.
            "pro": phone_imagine.pro_view(store),
        }

    @app.post("/api/logout")
    async def logout(request: Request) -> JSONResponse:
        found = device(request)
        remote.end_session(found)
        request.state.device = None
        response = JSONResponse({"signed_out": True})
        response.delete_cookie(cookie, path="/", secure=secure, httponly=True, samesite="strict")
        return response

    @app.post("/api/pair/cancel")
    async def pair_cancel(request: Request) -> JSONResponse:
        """The phone's own cancel (1.1.10): its waiting request ends. The state is the whole answer."""
        state = remote.cancel_by_phone(request.cookies.get(claim_cookie))
        response = JSONResponse({"state": state})
        if state == "cancelled":
            response.delete_cookie(claim_cookie, path="/", secure=secure, httponly=True, samesite="strict")
        return response

    @app.post("/api/pair/forget")
    async def pair_forget(request: Request) -> JSONResponse:
        """The Foldmate app's Unpair (1.1.7, proposal 10): this phone leaves the PC's list. Only
        the device of this request's own session (Origin, CSRF and X-Request-ID as for any
        action); nothing in the body names another one."""
        found = device(request)
        await body(request)
        if not REQUEST_ID.fullmatch(request.headers.get("x-request-id") or ""):
            raise RemoteError(400, "This phone request is missing its request ID", "request_id")
        request.state.device = None
        remote.forget(found)
        response = JSONResponse({"forgotten": True})
        response.delete_cookie(cookie, path="/", secure=secure, httponly=True, samesite="strict")
        return response

    @app.get("/api/thread-status")
    async def thread_status(request: Request) -> dict[str, Any]:
        """Working and newest-reply markers for this phone's conversations (the list's dots), and
        how many approval cards each one is waiting on: the cards the phone lists there."""
        found = device(request)
        mine = phone_threads(found)
        allowed = {t["id"] for t in mine}
        listed = {t["id"] for t in phone_list(found, request, mine)[0]}
        status = operation("thread_status")()
        threads = status.get("threads", {}) if isinstance(status, dict) else {}
        waiting = operation("approval_ids")
        # Hand-over cards waiting (the agent gave the person a step): the list says so, and the
        # phone offers its screen (W542).
        handing = remote_screen.hand_overs(store) if getattr(ops, "screen", None) else {}
        phone_waits = set(ops.desktop_phone_waits()) if hasattr(ops, "desktop_phone_waits") else set()
        shown: dict[str, Any] = {}
        for thread, value in threads.items():
            if thread not in allowed or not isinstance(value, dict):
                continue
            if thread not in listed and not value.get("busy"):
                continue  # 1.1.77: an older chat the phone doesn't list has no row to mark.
            if chat_state(found, thread) in SHUT:
                shown[thread] = {"locked": True}  # No work, reply or approvals marker.
                continue
            try:
                approvals = len(approval_cards(thread, waiting(thread)))
            except StateError:  # Gone since the list was read: no card waits in it.
                approvals = 0
            shown[thread] = {
                "busy": bool(value.get("busy")),
                "reply": int(value.get("reply") or 0),
                "approvals": approvals,
            }
            if value.get("removed"):  # 1.1.66 (GONEPHONE): a message deleted or rewritten elsewhere.
                shown[thread]["removed"] = int(value["removed"])
            if thread in handing:
                shown[thread]["hand_over"] = True
            if thread in phone_waits:
                shown[thread]["waiting_for_phone"] = True
        for thread in sorted(set(handing) & allowed - set(shown)):
            if chat_state(found, thread) in SHUT:
                continue
            try:  # A hand-over waits here though the list had no marker for it (W542).
                approvals = len(approval_cards(thread, waiting(thread)))
            except StateError:
                continue
            shown[thread] = {"busy": False, "reply": 0, "approvals": approvals, "hand_over": True}
        return {"threads": shown}

    def model_view(status: Any) -> dict[str, Any]:
        """The loaded model's name and state for the header chip; no paths or settings."""
        if not isinstance(status, dict):  # This PC does not manage a local model.
            return {"status": "not_managed", "name": None, "capacity": None, "vision": False}
        name, label = status.get("name"), status.get("label")
        # A download's own file name (its file is model.gguf); a file name only, like name.
        shown = {"label": str(label).replace("\\", "/").rsplit("/", 1)[-1][:120]} if label else {}
        return {
            "status": str(status.get("status") or "unavailable")[:40],
            "name": str(name).replace("\\", "/").rsplit("/", 1)[-1][:120] if name else None,
            "capacity": status.get("capacity") if isinstance(status.get("capacity"), int) else None,
            "vision": bool(status.get("vision")),
        } | (
            shown
            | ({"hint": status["hint"]} if status.get("hint") in MODEL_HINTS else {})
            # A load or switch is running (the phone offers Cancel), and Cancel was pressed.
            # The loaded model runs on Strata: the phone puts its tag beside the name (1.1.77).
            | {key: True for key in ("loading", "cancelling", "strata") if status.get(key) is True}
            | failed_load(status.get("load_failed"))
            # The loaded model's thinking levels, the desktop's labels (remote_control, 1.1.8).
            | (
                {"reasoning": shown_reasoning}
                if (shown_reasoning := remote_control.phone_reasoning(status.get("reasoning")))
                else {}
            )
        )

    def failed_load(value: Any) -> dict[str, Any]:
        """Why a load the phone started failed after its answer: a code, the English, its key."""
        if not isinstance(value, dict) or not isinstance(value.get("code"), str):
            return {}
        shown = {
            "code": value["code"][:40],
            "detail": str(value.get("detail") or "")[:300],
            "at": value.get("at") if isinstance(value.get("at"), int | float) else None,
        }
        keyed = {key: value[key] for key in ("key", "vars") if key in value}
        return {"load_failed": shown | keyed}

    @app.get("/api/model")
    async def model_status(request: Request) -> dict[str, Any]:
        """The loaded model's name and state for the header chip; no paths or settings."""
        device(request)
        return model_view(await operation("model_status")())

    if hasattr(ops, "model_cancel"):

        @app.post("/api/model/cancel")
        async def model_cancel(request: Request) -> JSONResponse:
            """Cancel a model that is still loading, as the PC's Eject does then: that load
            stops and no model is loaded. It never loads, unloads or picks one; a "Stop work"
            permission, like stopping a reply."""
            found = device(request, "stop")

            async def run() -> dict[str, Any]:
                return dict(await operation("model_cancel")())

            return await once(request, found, "model_cancel", {}, run)

    if hasattr(ops, "model_reload"):

        @app.post("/api/model/reload")
        async def model_reload(request: Request) -> JSONResponse:
            """Load my last model (1.1.7, the owner's OK): the model last used on the computer,
            through the PC's own Reload last used model checks (web.py last_model_request). Nothing
            here names a model: the body is {} and anything else is refused. A Send permission, as
            starting a reply is. Once per request ID; it answers with the model's state at once
            and the phone polls GET /api/model. Local-only lockdown needs nothing here: it stops
            both phone listeners (tests/security/test_lockdown_services.py)."""
            found = device(request, "send")
            if await body(request) != {}:
                raise HTTPException(400, "Load my last model takes no settings")

            async def run() -> dict[str, Any]:
                return model_view(await operation("model_reload")())

            return await once(request, found, "model_reload", {}, run)

    # The model picker (batch 153): only when the PC has cloud models to offer; otherwise the
    # routes don't exist, as for the PC's other optional services.
    if hasattr(ops, "choose_model") and hasattr(ops, "cloud_choices"):

        @app.get("/api/cloud/models")
        async def cloud_models(request: Request) -> dict[str, Any]:
            """The cloud models the PC's picker lists, to pick from on this phone (batch 153). They
            are set up on the PC only: no key, address or setting comes here."""
            device(request, "send")
            return {"providers": operation("cloud_choices")()}

        @app.post("/api/threads/{thread}/model")
        async def choose_model(thread: str, request: Request) -> Any:
            """This PC's model or a listed cloud one, for a conversation this phone may use: the PC's
            own switch, with its confirmation (a 409 naming the provider, its route and what stays
            on the PC) and its wait for a running reply."""
            found = device(request, "send")
            thread_for(found, thread)
            data = await body(request)
            try:
                return operation("choose_model")(thread, data)
            except HTTPException as exc:
                if exc.status_code == 409 and isinstance(exc.detail, dict):
                    return refusal(
                        409, "Confirm the cloud model first", "confirm", {"confirm": exc.detail}
                    )
                raise

    @app.get("/api/requests/{request_id}")
    async def request_status(request_id: str, request: Request) -> dict[str, Any]:
        return remote.request_status(device(request), request_id)

    def browser_handles(thread: str) -> list[str]:
        with store.db() as db:
            return [
                row[0]
                for row in db.execute(
                    "SELECT handle FROM specialist_handles WHERE kind='browser_approval' AND thread_id=? ORDER BY rowid DESC LIMIT 3",
                    (thread,),
                )
            ]

    def approval_cards(thread: str, waiting: dict[str, Any]) -> list[dict[str, str]]:
        """The approval cards the phone lists in a conversation: coding, desktop (never the
        Wallet's), browser, connection and Fusion 2's fan-out card (PHONEFUSION; never ask_cloud's,
        which stays the PC's). The conversation's list and the thread-status counts both come from
        here, so they always agree."""
        wallet_cards = set(waiting.get("wallet_approvals") or [])
        return (
            [{"kind": "coding", "id": i} for i in waiting["coding_approvals"]]
            + [
                {"kind": "desktop", "id": i}
                for i in waiting["desktop_approvals"]
                if i not in wallet_cards
            ]
            + [{"kind": "browser", "id": i} for i in browser_handles(thread)]
            + [{"kind": "connection", "id": i} for i in waiting["domain_approvals"]]
            + [{"kind": "fusion_plan", "id": str(i)} for i in waiting.get("fusion_plans") or []]
        )

    @app.get("/api/archived")
    async def archived_chats(request: Request) -> dict[str, Any]:
        """1.1.72 (hunt k F2): the archived chats this phone may see, so one archived from the phone can come back
        (POST /api/threads/{thread}/unarchive). The session list's own rules: this phone's bots and rooms (on_phone, no
        temporary chat), a locked chat's row without its text (phone_row), a hidden companion's chats left out before
        the cap, at most 100, most recently archived first. Each row names its tab (workspace), as the PC's does."""
        found = device(request)
        closed = companion_guard.hidden(store, request.url.path)
        unseen = {thread for info in closed.values() if info.get("drop") for thread in info.get("threads", ())}
        rows = await asyncio.to_thread(chat_archive.listed, store)
        places = await asyncio.to_thread(workspaces.thread_workspaces, store)
        shown = [
            phone_row(found, row | {"workspace": places.get(str(row["id"]), "chat")})
            for row in on_phone(found, rows)
            if str(row["id"]) not in unseen
        ]
        return {"chats": shown[:100]}

    @app.get("/api/threads/{thread}")
    async def thread_view(
        thread: str, request: Request, after: int = 0, before: int = 0, since: int = 0
    ) -> dict[str, Any]:
        found = device(request)
        view = locks.VIEWS.get(store)
        try:
            saved = thread_for(found, thread)
        except RemoteError as exc:
            if exc.status == 423 and view is not None:  # 1.1.67 (PL67-04): shown though closed here (the long poll too).
                view.device_left(str(found["id"]), thread)
            raise
        if view is not None:  # 1.1.67 (PHONELOCK): the switch option, as on the PC: shown here, what it opened elsewhere closes.
            view.device_left(str(found["id"]), thread)
        if after < 0 or before < 0 or since < 0:
            raise HTTPException(400, "Invalid event page")
        with store.db() as db:
            newest = db.execute(
                "SELECT COALESCE(MAX(id),0) FROM events WHERE thread_id=?", (thread,)
            ).fetchone()[0]
            if before:
                rows = db.execute(
                    "SELECT * FROM events WHERE thread_id=? AND id<? ORDER BY id DESC LIMIT 60",
                    (thread, before),
                ).fetchall()[::-1]
            elif after:
                rows = db.execute(
                    "SELECT * FROM events WHERE thread_id=? AND id>? ORDER BY id LIMIT 101",
                    (thread, after),
                ).fetchall()
            else:  # First open: the latest page, older pages on request.
                rows = db.execute(
                    "SELECT * FROM events WHERE thread_id=? ORDER BY id DESC LIMIT 60", (thread,)
                ).fetchall()[::-1]
            oldest = db.execute(
                "SELECT COALESCE(MIN(id),0) FROM events WHERE thread_id=?", (thread,)
            ).fetchone()[0]
            # Which messages the phone has on screen still exist (deleted on the PC or phone).
            present = (
                [
                    row[0]
                    for row in db.execute(
                        "SELECT id FROM events WHERE thread_id=? AND id>=? ORDER BY id LIMIT 1001",
                        (thread, since),
                    )
                ]
                if since
                else None
            )
        more = bool(after) and len(rows) > 100
        documents = "documents" in found["capabilities"]  # Read documents (257c, batch 266).
        shut = locks.closed_companions(store)  # Review 4, R4-1: a closed companion's room reply, withheld here too.
        shown = [dict(row) | {"body": locks.withheld_event(row["kind"], json.loads(row["body"]), shut)} for row in phone_shown(rows)[:100]]
        shown = companion_ledger.hide_steps(store, thread, shown)  # 1.1.39: a companion's locked ledger or memory.
        events = [phone_event(event, documents=documents) for event in shown]
        status = ops.thread_data(thread, 2**62)
        # The Wallet's cards are not on the phone's list at all (round 06, W4): approval_cards
        # leaves them out, as it does for the counts.
        approvals = approval_cards(thread, status)
        return {
            "thread": {"id": thread, "title": saved["title"], "bot_id": saved["bot_id"]},
            "events": events,
            "newest": newest,
            "has_older": has_older(rows, oldest),
            "more": more,
            "resync": after > newest,  # e.g. the conversation was restored or replaced.
            "busy": status["busy"],
            # The turn is acting on the PC (desktop.js's "using this PC" bar): the phone says so.
            "desktop_acting": bool(status.get("desktop_acting")),
            # Its desktop step waits while a phone holds control of the PC (W542).
            "desktop_phone_wait": bool(status.get("desktop_phone_wait")),
            # Windows' administrator prompt waits on the PC's own screen (command_admin.py).
            "desktop_admin_ask": bool(status.get("desktop_admin_ask")),
            # 1.1.77: the session's flag, so an open chat follows a change on the PC without reading the session again.
            "tor_off": not research_route.tor_on(store),
            "approvals": approvals,
            "approval_mode": status["approval_mode"],
            # A program started this conversation (native_chat.py): its cards say so.
            "program_conversation": bool(status.get("program_conversation")),
            # QSTOP (1.1.68): what this phone queued is marked "mine"; "held" is only what its Stop holds for its box.
            "message_queue": MessageQueue(store).for_phone(thread, status["message_queue"], upload_owner(found))
            if isinstance(status["message_queue"], dict)
            else status["message_queue"],
            # 1.1.66 (GONEPHONE): GONEHERE's count of deletes and rewrites (Edit reply, Change role, ...) made in
            # another view: a client that sees it change without its own action reads the chat again.
            "removed": int(status.get("removed") or 0),
            "live_text": phone_live_text(status),  # PHONETHINK: never the thinking's mirror.
            "live_reasoning": status.get("live_reasoning", ""),
            "live_stats": status.get("live_stats"),
            "live_progress": status.get("live_progress"),
            # The Code tab's terminal view: the running command and its output, drawn on its step.
            "live_terminal": terminal_view(status.get("live_terminal")),
            "pc_running": command_view.phone_rows(status.get("pc_running")),  # PSVIEW: the PC commands running now.
            # PHONEPLAN (1.1.71, hunt k F3): the Code tab's Steps, so the phone follows a long task as the PC does.
            "live_plan": plan_view(status.get("live_plan")),
            "live_plan_total": plan_total(status.get("live_plan_total")),  # PLANWINDOW (1.1.72): a long plan's totals.
            # Who writes the live reply when it is not the bot (e.g. "OpenCode" in a Code session).
            "live_author": str(status["live_author"])[:40]
            if isinstance(status.get("live_author"), str)
            else None,
            # In a room, the bot answering now (Rooms): its id and name.
            "live_speaker": live_speaker(status.get("live_speaker")),
            "room_round": round_shown(status.get("room_round")),
            # A room's members this phone may call by @Name (it never adds one).
            "room": phone_room(found, thread),
            # The Canvas button and its badge (phone-canvas.js): {revision, pending} or None,
            # read by SQLite without loading the record.
            "canvas": canvas.summary(store, thread),
            # OpenCode turns Undo can review (code_undo_phone.py): numbers and flags only.
            "code_undo": code_undo_phone.turns(status.get("code_undo")),
            # 1.1.71 (phone_code.py): a Code chat's Plan or Build ("code_mode"); a plain chat's view has none.
            **phone_code.thread_fields(store, thread),
            # Fusion 2's worker rows under the running reply, with Stop and Stop all (PHONEFUSION); None on a
            # PC without Fusion. Its waiting card is in "approvals" (kind "fusion_plan").
            "fusion": {"workers": fusion_workers(ops.fusion_workers(thread), time.time())}
            if hasattr(ops, "fusion_workers")
            else None,
            "activity": status["activity"],
            "runtime_notice": status["runtime_notice"],
            "image_ids": status["image_ids"],
            # The live computer-control screen, held in memory only (batch 239): the same
            # pictures the PC shows, through this phone's own image route. The latest few, as before 1.1.77: a
            # whole task's (HELD_PER_THREAD) stay on the PC, for its replay.
            "held_image_ids": [
                image for image in status.get("held_image_ids") or [] if identity(image)
            ][-4:],
            "present": present if present is not None and len(present) <= 1000 else None,
            # 1.1.8: the chat's own thinking level, the one its next reply uses and the loaded
            # model's levels (chat_thinking.py); whether its approval mode applies to the phone's
            # own turns (the PC's Security setting, approval_modes.phones_follow).
            **(await ops.chat_thinking_view(thread) if hasattr(ops, "chat_thinking_view") else {}),
            "approval_mode_applies_to_phone": bool(getattr(ops, "phones_follow", lambda: False)()),
        }

    def browser_card(intent: dict[str, Any], message: Any) -> dict[str, Any]:
        """A browser action in plain words: the exact address (and text, or the page's own
        label, marked untrusted), and what approving allows. Invisible and right-to-left
        characters show as \\uXXXX. An action without words here stays the exact JSON."""
        from bot_shell.router import HIDDEN

        action = str(intent.get("action") or "action")
        words = BROWSER_WORDS.get(action)
        if words is None:
            # As the PC's card shows it (app.js payloadVisible): hidden characters named (W576).
            full = payload_visible(json.dumps(intent, indent=2, ensure_ascii=False))
            return {
                "summary": f"Private browser: {action}"[:200],
                "text": full[:PHONE_TEXT],
                "detail": str(message or "")[:1000],
                "truncated": len(full) > PHONE_TEXT,
            }
        summary, detail = words
        lines: list[str] = []
        if action == "fill":
            lines.append(f"Text to enter:\n{intent.get('value') or ''}")
        if action in ("click", "fill") and intent.get("label"):
            lines.append(f"On the page it is called: {intent['label']}")
        given = intent.get("form")
        form: dict[str, object] = given if isinstance(given, dict) else {}
        if action == "click" and intent.get("target"):
            lines.append(f"The link goes to: {intent['target']}")
        elif action == "click" and form.get("action"):
            method = str(form.get("method") or "get").upper()[:10]
            lines.append(f"Sends the page's form ({method}) to: {form['action']}")
        lines.append(
            (f"On the page: {intent.get('url') or ''}")
            if action in ("click", "fill")
            else str(intent.get("url") or "")
        )
        if intent.get("money") is True:
            summary, detail = "This may spend money", "It looks like it buys or pays. It runs once if you approve."
        if action == "open_account" and intent.get("restore_cookies"):
            summary += ", restoring its saved cookies"
            detail += " Unlock the cookie vault on the PC first."
        text = HIDDEN.sub(lambda found: f"\\u{ord(found.group()):04x}", "\n\n".join(lines))
        return {
            "summary": summary,
            "text": text[:PHONE_TEXT],
            "detail": detail,
            "truncated": len(text) > PHONE_TEXT,
        }

    async def review_for(
        kind: str, thread: str, identifier: str
    ) -> tuple[dict[str, Any], Any, str | None]:
        """(what the phone shows, what the version binds, why only the PC can decide)."""
        shown, bound, pc_only = await phone_review(kind, thread, identifier)
        truncated = bool(shown.pop("truncated", False))
        if truncated:
            # The text is cut to the phone's length: the phone shows it as written, not as a
            # coloured, counted diff of part of the change (Inspector's 106 review, #4).
            shown["shortened"] = True
        return shown | asking(kind, thread, identifier), bound, pc_only

    def phone_room(found: dict[str, Any], thread: str) -> dict[str, Any] | None:
        """A room's members this phone may call by @Name, owner first; None outside a room or
        without Pro's source (the phone's @ list is shown only when calling works)."""
        if not pro_rooms.available():
            return None
        room = room_records.read(store, thread)
        if room is None:
            return None
        members = []
        for bot in room.members:
            if bot not in found["bots"]:
                continue
            try:
                name = str(store.bot(bot)["name"])
            except StateError:
                continue
            members.append({"id": bot, "name": hidden_chars.named(name)[:80]})
        return {"members": members}

    def asking(kind: str, thread: str, identifier: str) -> dict[str, Any]:
        """In a room, the card names the bot that asked (Inspector's condition 4 for P2a)."""
        if not room_records.involved(store, thread):
            return {}
        owner = str(store.thread(thread)["bot_id"])
        try:
            if kind in {"desktop", "connection"}:
                bot = store.call(thread, identifier).get("speaker") or owner
            elif kind == "browser":
                bot = store.handle_speaker(thread, "browser_approval", identifier) or owner
            else:
                bot = owner
            name = str(store.bot(bot)["name"])
        except StateError:
            return {}
        return {"speaker": {"id": bot, "name": hidden_chars.named(name)[:80]}}

    async def phone_review(
        kind: str, thread: str, identifier: str
    ) -> tuple[dict[str, Any], Any, str | None]:
        if kind == "coding":
            raw = ops.coding_review(thread, identifier)
            action = raw["action"] if isinstance(raw["action"], dict) else {}
            given = action.get("rawInput", action)
            # As the PC's technical details show it (app.js shownText): hidden characters named (W576).
            exact = payload_visible(canonical(given))
            from bot_shell.router import HIDDEN

            def escaped(text: str) -> str:
                return HIDDEN.sub(lambda found: f"\\u{ord(found.group()):04x}", text)

            others: list[str] = []
            if (
                isinstance(given, dict)
                and set(given) in ({"diff", "filepath"}, {"diff", "filePath"})
                and isinstance(given["diff"], str)
                and isinstance(given.get("filepath", given.get("filePath")), str)
            ):
                # An edit OpenCode sent as a file and a unified diff: those two, as lines, are
                # the whole action, so they read better than one escaped JSON line. Invisible
                # and right-to-left characters show as \uXXXX, as in JSON. The file is
                # named as in the project, without the container's /project/ (Inspector, 85 L4).
                path = str(given.get("filepath", given.get("filePath"))).removeprefix("/project/")
                exact = escaped(f"{path}\n\n{given['diff']}")
                others = diff_others(given["diff"], path)
            elif (
                isinstance(given, dict)
                and isinstance(given.get("patchText"), str)
                and set(given) <= {"patchText", "path", "filePath", "filepath"}
            ):
                # OpenCode 2.x's patch edit (patchText, with the file it names): its text as written,
                # never as escaped JSON (the phone's approval shows what the PC shows).
                named = next(
                    (
                        given[key]
                        for key in ("path", "filePath", "filepath")
                        if isinstance(given.get(key), str) and given[key]
                    ),
                    "",
                )
                path = str(named).removeprefix("/project/")
                exact = escaped(f"{path}\n\n{given['patchText']}" if path else given["patchText"])
                others = diff_others(given["patchText"], path)
            # Titled by its effect, with one plain line naming the folder rather than its path,
            # and the exact action folded as technical details unless it is a file and its diff
            # (newcomer audit #4, 2026-10-01; coding_service.review gives the title and line).
            title = raw.get("title")
            shown = {
                "summary": str(title)[:200]
                if isinstance(title, str) and title
                else f"OpenCode wants to {action.get('kind', 'act')}: {str(action.get('title') or '')[:200]}",
                "text": exact[:PHONE_TEXT],
                "detail": str(raw.get("message") or "")
                + "".join(f" This change also names another file: {escaped(o)}." for o in others),
                "technical": exact.startswith(("{", "[")),
                # Also what the record itself had to cut (code_bounds): never shown as if it were the whole change.
                "truncated": len(exact) > PHONE_TEXT or code_bounds.in_part(given),
            }
            # The detail in the phone's language: the message's key and folder, and each other
            # file named ("phone.names_another_file"), with the English above as the fallback.
            from bot_shell.coding_service import TITLE_KEYS

            if raw.get("title_key") in TITLE_KEYS and isinstance(raw.get("title_values"), dict):
                # The title in the phone's language (the fork's #3b); "summary" stays English.
                shown["summary_key"] = raw["title_key"]
                shown["summary_values"] = {
                    key: value if isinstance(value, int) else escaped(str(value))
                    for key, value in raw["title_values"].items()
                    if key in {"command", "file", "more", "connection", "tool"}  # PHONETITLES: an MCP card's.
                }
            # A sealed edit or delete, and a move, have their own lines (batch 301; Undo can't
            # put a move back): the phone says them too (coding_service.CARD_LINES).
            lines = {
                "coding.sealed_box",
                "coding.native_line",
                "coding.sealed_change",
                "coding.sealed_move",
            }
            if raw.get("message_key") in lines and isinstance(raw.get("message_values"), dict):
                shown["detail_key"] = raw["message_key"]
                folder = escaped(str(raw["message_values"].get("folder", "")))  # As other_files.
                shown["detail_values"] = {"folder": folder}
                shown["other_files"] = [escaped(o) for o in others]
            elif raw.get("message_key") in {"coding.mcp_line2", "coding.money_line", "coding.secret_line", "coding.outside_line"} and isinstance(
                raw.get("message_values"), dict
            ):
                # PHONETITLES (1.1.72, P5): a connection's line in the phone's language too, and a look at a file that isn't
                # the project's or that holds secrets.
                shown["detail_key"] = raw["message_key"]
                shown["detail_values"] = {
                    key: escaped(str(value))[:200]
                    for key, value in raw["message_values"].items()
                    if key in {"connection", "provider", "folder"}
                }
            linked = raw.get("cloud")
            if isinstance(linked, dict):
                # A project linked to a cloud model: whose model asked (code_cloud.py).
                shown["cloud"] = {
                    "label": escaped(str(linked.get("label") or ""))[:120],
                    "model": escaped(str(linked.get("model") or ""))[:200],
                }
            # A command shows whole, every line, in the open; only the raw JSON folds away
            # (Inspector, deploy 85 M).
            command = given.get("command") if isinstance(given, dict) else None
            if action.get("kind") == "execute" and isinstance(command, str) and command.strip():
                # As the PC shows it (coding_service.visible): control characters dropped, and
                # invisible or direction characters named, the Arabic letter mark too (Inspector,
                # deploy 85 re-review).
                from bot_shell.coding_service import visible

                whole = visible(command).replace(chr(0x061C), "⟦U+061C⟧")
                shown["command"] = whole[:PHONE_TEXT]
                shown["truncated"] = shown["truncated"] or len(whole) > PHONE_TEXT
            # An edit's diff, as the PC shows it (Code-tab audit #3, 2026-10-02): from the bound
            # record only, each file's before and after with hidden characters named.
            content = action.get("content")
            diffs = [
                item
                for item in (content if isinstance(content, list) else [])
                if isinstance(item, dict) and item.get("type") == "diff"
            ]
            if diffs:
                from bot_shell.coding_service import visible

                changes, size, unreadable = [], 0, False
                for item in diffs[:20]:
                    named, old, new = item.get("path"), item.get("oldText"), item.get("newText")
                    if (
                        not isinstance(named, str)
                        or not isinstance(new, str)
                        or (old is not None and not isinstance(old, str))
                    ):
                        unreadable = True  # Said on the card (shortened): part of the change isn't shown.
                        continue
                    shown_path, shown_old, shown_new = (
                        visible(named.removeprefix("/project/")),
                        None if old is None else visible(old),
                        visible(new),
                    )
                    # Measured as shown: naming hidden characters makes the text longer.
                    size += len(shown_path) + len(shown_old or "") + len(shown_new)
                    changes.append({"path": shown_path, "oldText": shown_old, "newText": shown_new})
                if size > PHONE_TEXT or len(diffs) > 20 or unreadable or code_bounds.in_part(diffs):
                    shown["truncated"] = True
                elif changes:
                    shown["changes"] = changes
            # OpenCode on this PC (native_coder.py) acts as the person, outside the container. Its
            # cards are approvable on the phone like the others (1.1.10), with the exact text shown.
            return shown, raw, None
        if kind == "desktop":
            raw = ops.desktop_review(thread, identifier)
            # As the PC's card shows them (desktop.js payloadVisible): a PC command's summary names
            # its folder, which the model chose (W576).
            shown = {
                "summary": payload_visible(str(raw["summary"])),
                "detail": payload_visible(str(raw.get("detail", ""))),
            }
            # And by key, for the phone's language (1.1.77). A detail that ends with why it asks in Full access stays
            # English: its key has no words for that.
            for part in ("summary", "detail"):
                if isinstance(raw.get(f"{part}_key"), str) and not (part == "detail" and raw.get("asks_because")):
                    values = {name: payload_visible(str(value)) for name, value in (raw.get(f"{part}_vars") or {}).items()}
                    shown[f"{part}_words"] = {"key": raw[f"{part}_key"], "vars": values}
            from bot_shell.desktop_service import COMMAND_TOOLS, HAND_OVER, MAIL_SEND, NAMES, VISUAL
            from bot_shell.wallet_tools import NAMES as WALLET_NAMES

            # The Wallet's cards: PC only, whatever the phone grant. A press in a window where the
            # Wallet filled a card (its purchase card, wallet_tools.press_card) pays: the Wallet's
            # card too (W576: the phone approved it and the press paid).
            if raw["tool"] in WALLET_NAMES or isinstance(raw.get("purchase"), dict):
                return shown, raw, PC_ONLY["wallet"]
            from bot_shell.automation_chat import CARDED as AUTOMATION_CARDS

            # 1.1.64: an automation set up by chatting is named too, so the phone's card says "Automation", not "Desktop control".
            if raw["tool"] in NAMES | COMMAND_TOOLS | {VISUAL, MAIL_SEND} | AUTOMATION_CARDS:
                shown["tool"] = raw["tool"]  # A known name the phone words its card by (email: its fields).
            if raw["tool"] == HAND_OVER:
                # The person's turn (agentic controls, 2026-10-02): "Your turn: <reason>" with
                # Done, continue and Stop; the reason as the PC shows it, hidden characters named.
                from bot_shell.coding_service import visible

                shown["reason"] = visible(str(raw["arguments"].get("reason") or "").strip())
                # W609: the step as the PC's card names it (its title and line, in the phone's
                # language by key) and where it is; Show me and the Wallet stay on the PC.
                facts = raw.get("hand_over") if isinstance(raw.get("hand_over"), dict) else {}
                shown["hand_over"] = {
                    "case": facts.get("case", "step"),
                    "title": shown["summary"],
                    "title_key": raw.get("summary_key"),
                    "title_vars": raw.get("summary_vars") or {},
                    "line": facts.get("line"),
                    "line_key": facts.get("line_key"),
                    "line_vars": facts.get("line_vars") or {},
                    "where": payload_visible(str(facts.get("where") or "")),
                    "expires": facts.get("expires"),
                }
            if raw["tool"] in COMMAND_TOOLS:  # Managed jobs too: approved on the PC only.
                shown["label"] = "PC command · your computer"
            if target := pointed(raw.get("screen")):
                shown["screen"] = target
            if isinstance(raw.get("text"), str):
                # The PC card's own text (payload_visible): the same characters, hidden ones named.
                whole = payload_visible(raw["text"])
                shown["text"] = whole[:PHONE_TEXT]
                shown["truncated"] = len(whole) > PHONE_TEXT
            if raw.get("kind") == "mail" and isinstance(raw.get("warning"), str) and raw["warning"]:
                # An email's warning (W560), as the PC words it: its English, key and values,
                # and the address it names.
                vars_ = raw.get("warning_vars")
                shown |= {
                    "warning": raw["warning"][:PHONE_TEXT],
                    "warning_key": raw.get("warning_key") if isinstance(raw.get("warning_key"), str) else None,
                    "warning_vars": {k: str(v)[:400] for k, v in vars_.items()} if isinstance(vars_, dict) else {},
                    "unknown": str(raw.get("unknown") or "")[:400],
                }
                return shown, raw, None
            if raw.get("task_offer") is True:  # W539: "Allow for this task", and what it covers.
                shown["task_offer"] = True
                for key in ("task_note", "task_note_key", "task_note_vars"):
                    shown[key] = raw.get(key)
            return shown, raw, None
        if kind == "browser":
            if identifier not in browser_handles(thread):
                raise i18n.error(
                    StateError,
                    "error.approval_gone",
                    "This approval has expired or was already answered.",
                )
            data = await ops.browser_review(thread, identifier)
            intent = data["intent"] if isinstance(data.get("intent"), dict) else {}
            shown = browser_card(intent, data.get("message"))
            bound = {"intent": intent, "message": data.get("message")}  # Never the browser's CSRF.
            private = intent.get("action") in {"submit_form", "capture_screenshot", "wallet_fill"}  # WALLETBROWSER: on this PC only.
            return shown, bound, PC_ONLY[kind] if private else None
        if kind == "connection":
            if identifier not in ops.domain_pending(thread):
                raise i18n.error(
                    StateError,
                    "error.approval_gone",
                    "This approval has expired or was already answered.",
                )
            # 1.1.77: the PC card's own review: the service, the tool and the exact inputs.
            raw = operation("domain_review")(thread, identifier)
            whole = payload_visible(json.dumps(raw["arguments"], indent=2, ensure_ascii=False))
            shown = {
                "summary": payload_visible(f"{raw['connection']} · {raw['tool']}")[:300],
                "text": whole[:PHONE_TEXT],
                "detail": payload_visible(str(raw.get("endpoint") or ""))[:400],
                "truncated": len(whole) > PHONE_TEXT,
            }
            bound = {key: raw[key] for key in ("connection", "endpoint", "tool", "arguments")}
            return shown, bound, None
        if kind == "fusion_plan":
            # Fusion 2's fan-out card (PHONEFUSION): still waiting, or the PC's own fixed refusal
            # ("fusion.plan_gone") for one decided or ended.
            shown, bound = fusion_plan_card(operation("fusion_plan")(thread, identifier))
            return shown, bound, None
        raise RemoteError(404, "Unknown approval")

    @app.get("/api/threads/{thread}/approvals/{kind}/{identifier}")
    async def approval_view(
        thread: str, kind: str, identifier: str, request: Request
    ) -> dict[str, Any]:
        found = device(request)
        thread_for(found, thread)
        shown, bound, pc_only = await review_for(kind, thread, identifier)
        result = shown | {"kind": kind, "id": identifier, "pc_only": pc_only}
        caps = set(found["capabilities"])
        # A hand-over card (W542): the phone may open the screen to do the step, and Done goes
        # through POST /api/screen/control {"take": false, "done": id} for a phone with control
        # (or Approve), so "Done, hand back" works without Approve.
        handing = (
            kind == "desktop"
            and shown.get("tool") == "desktop_hand_over"
            and getattr(ops, "screen", None) is not None
        )
        if handing:
            result["screen"] = {
                "view": "screen" in caps,
                "control": "screen_control" in caps,
                "done": bool({"screen_control", "approve"} & caps),
            }
        if pc_only is None and "approve" in caps:
            result["version"] = remote.approval_version(found, thread, kind, identifier, bound)
        elif pc_only is None and not (handing and "screen_control" in caps):
            # PHONEDENY: without Approve the phone still gets the card's version, for Deny alone (deny_only); its Approve
            # is refused at POST. A hand-over card for a screen-control phone keeps its own Done, as before.
            result["version"] = remote.approval_version(found, thread, kind, identifier, bound)
            result["deny_only"] = True
        if result["pc_only"]:
            reason, minutes = result["pc_only"], PC_WAIT_MINUTES.get(kind, 5)
            result["pc_only"] = f"{reason} {PC_OPEN_NOW if minutes is None else PC_OPEN.format(minutes=minutes)}"
            # For the phone's own language: the reason's key, its English, and the wait.
            result["pc_only_reason"] = reason
            result["pc_wait_minutes"] = minutes
            if reason in PC_ONLY_KEYS:
                result["pc_only_key"] = PC_ONLY_KEYS[reason]
        return result

    @app.get("/api/threads/{thread}/approvals/{kind}/{identifier}/outcome")
    async def approval_outcome(
        thread: str, kind: str, identifier: str, request: Request
    ) -> dict[str, str]:
        """What became of an approval that left the phone's list: approved, denied or expired
        (newcomer audit #15). Only a call of this conversation; a browser step's decision isn't
        kept, so it reads unknown."""
        found = device(request)
        thread_for(found, thread)
        if kind not in {"coding", "desktop", "connection"}:
            return {"outcome": "unknown"}
        try:
            saved = store.call(thread, identifier)
        except (StateError, KeyError, ValueError):
            return {"outcome": "unknown"}
        state = saved["state"]
        if state == "pending":
            return {"outcome": "expired" if saved["expires"] <= time.time() else "pending"}
        return {"outcome": OUTCOMES.get(state, "unknown")}

    @app.post("/api/threads/{thread}/approvals/{kind}/{identifier}")
    async def approval_decide(
        thread: str, kind: str, identifier: str, request: Request
    ) -> JSONResponse:
        # PHONEDENY (1.1.72, the owner's OK 2026-12-04): refusing is always safe, so a denial needs only "view", which
        # every paired phone has. Approving needs "approve": checked below, once the body says which of the two this is.
        found = device(request)
        thread_for(found, thread)
        data = await body(request)
        # "task": "Allow for this task" (W539), a desktop card's approval only.
        task = data.pop("task", False) if isinstance(data, dict) else False
        # "cannot": a hand-over card's "I can't do this" (W609), with approve only.
        cannot = data.pop("cannot", False) if isinstance(data, dict) else False
        if (
            set(data) != {"approve", "version"}
            or type(data["approve"]) is not bool
            or not isinstance(data["version"], str)
            or type(task) is not bool
            or (task and (kind != "desktop" or data["approve"] is not True))
            or type(cannot) is not bool
            or (cannot and (kind != "desktop" or data["approve"] is not True or task))
        ):
            raise HTTPException(400, "Choose approve or deny for the approval shown")
        if data["approve"]:
            device(request, "approve")  # A phone without Approve is refused here, before anything is decided.

        async def operation() -> dict[str, Any]:
            unread = False
            try:
                _shown, bound, pc_only = await review_for(kind, thread, identifier)
            except StateError as exc:
                if data["approve"] or getattr(exc, "code", None) != "browser_silent":
                    raise
                # 1.1.77: the private browser gives no answer, so the card can't be compared with the one shown. A denial
                # needs no comparison (nothing runs), and the PC's own counts then too (web.browser_decide).
                unread, bound, pc_only = True, None, None
            if pc_only:
                raise RemoteError(403, pc_only, "pc_only")
            expected = remote.approval_version(found, thread, kind, identifier, bound)
            if not unread and not hmac.compare_digest(data["version"].encode(), expected.encode()):
                raise remote_access.refused(
                    409,
                    i18n.text(
                        "phone.approval_changed",
                        "This approval changed after your phone showed it. Review it again.",
                    ),
                    "approval_changed",
                )
            if not remote.still_valid(found):
                raise RemoteError(401, UNPAIRED, "unpaired")
            remote.use_approval(kind, thread, identifier)
            try:
                if kind == "coding":
                    ops.coding_decide(thread, identifier, data["approve"])
                    outcome = "approved" if data["approve"] else "denied"
                elif kind == "desktop" and task:
                    decided = await ops.desktop_decide(thread, identifier, True, task=True)
                    outcome = decided["outcome"]
                elif kind == "desktop" and cannot:
                    decided = await ops.desktop_decide(thread, identifier, True, cannot=True)
                    outcome = decided["outcome"]
                elif kind == "desktop":
                    decided = await ops.desktop_decide(thread, identifier, data["approve"])
                    outcome = decided["outcome"]
                elif kind == "connection":
                    decided = await ops.domain_decide(thread, identifier, {"approve": data["approve"]})
                    outcome = decided["outcome"]
                elif kind == "fusion_plan":
                    # The PC's own Run or Don't run (fusion_web.decide_plan): the lead's turn goes on.
                    ops.fusion_plan_decide(thread, identifier, data["approve"])
                    outcome = "approved" if data["approve"] else "denied"
                else:
                    await ops.browser_decide(thread, identifier, {"approve": data["approve"]})
                    outcome = "approved" if data["approve"] else "denied"
            except (StateError, HTTPException):
                # Refused before deciding (the PC was busy or full): this card can be answered
                # again; a service's own approval is still single-use (cross-feature review).
                remote.release_approval(kind, thread, identifier)
                raise
            ops.note(
                thread,
                f"{'Approved' if data['approve'] else 'Denied'} from the paired phone “{found['name']}”.",
            )
            return {"decided": True, "outcome": outcome}

        payload = (
            {"thread": thread, "kind": kind, "id": identifier}
            | data
            | ({"task": True} if task else {})
            | ({"cannot": True} if cannot else {})
        )
        return await once(request, found, "approval", payload, operation)

    @app.post("/api/threads")
    async def new_thread(request: Request) -> JSONResponse:
        found = device(request, "send")
        data = await body(request)
        bot, text = data.get("bot_id"), data.get("text")
        if bot not in found["bots"]:
            raise remote_access.refused(
                403,
                i18n.text(
                    "phone.bot_not_here",
                    "This phone may not use that bot. Change its permissions on your computer, under Remote.",
                ),
                "not_permitted",
            )
        if "empty" in data:
            return await empty_thread(request, found, data, bot)
        if not isinstance(text, str) or not 1 <= len(text.strip()) <= 8000:
            raise refusals.Refused(400, i18n.text("hosterr.message_length", "Message must be 1-8000 characters"))

        research = research_choice(data)
        files = attached(data, photos=False)  # A photo needs its conversation first.
        # VOICEOFF (1.1.70): a call's first words start the chat as a call's turn, as POST /messages's "voice" does.
        voice = data.get("voice", False)
        if type(voice) is not bool:
            raise HTTPException(400, "voice is true or false")
        # The new chat's own thinking level (1.1.8, chat_thinking.py), checked before it exists.
        level = data.get("thinking")
        if level is not None:
            await operation("chat_thinking_check")(level)
        picked = data.get("cloud")  # A cloud model picked for this new chat (batch 153).
        if picked is not None:
            if not hasattr(ops, "choose_model"):
                raise StateError(UPDATE_PC)
            from bot_shell import cloud_web

            picked = cloud_web.new_chat_pick(picked)

        async def start() -> dict[str, Any]:
            if picked is not None:
                thread = ops.create_thread(bot, text.strip(), pick=picked)
            else:
                thread = ops.create_thread(bot, text.strip())
            if level is not None:
                await ops.chat_thinking_set(thread, level)
            from bot_shell import companion_rp

            before = companion_rp.voice_now(thread)
            companion_rp.mark_mode(thread, voice)  # VOICEOFF: its first turn is a call's when the words were spoken.
            try:
                return {"thread": thread} | send(
                    thread, text, research, files=files, owner=upload_owner(found)
                )
            except BaseException:
                companion_rp.mark_mode(thread, before)  # The review of 14387c9e: a refused first message, as below.
                raise

        return await once(
            request,
            found,
            "new_thread",
            {"bot": bot, "text": text, "research": research}
            | files
            | ({"cloud": picked} if picked is not None else {})
            | ({"thinking": level} if level is not None else {})
            | ({"voice": voice} if "voice" in data else {}),
            start,
        )

    async def empty_thread(request: Request, found: dict[str, Any], data: dict[str, Any], bot: str) -> JSONResponse:
        """EMPTYCHAT (1.1.69; the iOS session, 2026-12-02, after the owner's "I want the iPhone app's voice mode to have
        the camera too"): a chat with no message yet, so the phone can start its live camera before the first words of
        a voice call and that first prompt carries its picture too (a new chat is otherwise made WITH its first
        message, and a camera needs its conversation first). {"bot_id", "empty": true} and at most "thinking";
        answers {"thread", "empty": true}.

        One at a time: while the chat made for this phone and bot still has nothing in it, asking again answers the
        same chat, so calls that end before a word leave at most one empty chat behind (memory only: a restart forgets
        which one it was). Its first message names it as a new chat's first words do (first_words). It is made by the
        host's own create_thread, so a closed locked companion refuses it as it refuses any new chat."""
        if data["empty"] is not True or set(data) - {"bot_id", "empty", "thinking"}:
            raise HTTPException(400, "An empty chat takes bot_id, empty: true and thinking only")
        level = data.get("thinking")
        if level is not None:
            await operation("chat_thinking_check")(level)
        made, key = empty_chats(ops), (str(found["id"]), bot)

        async def start() -> dict[str, Any]:
            thread = made.get(key)
            if thread is not None:
                try:
                    thread_for(found, thread)
                    with store.db() as db:
                        used = db.execute("SELECT 1 FROM events WHERE thread_id=? LIMIT 1", (thread,)).fetchone()
                except StateError:  # Deleted, locked or no longer this phone's: a new one.
                    used = True
                if used:
                    thread = None
            if thread is None:
                thread = ops.create_thread(bot, "")
                made[key] = thread
            if level is not None:
                await ops.chat_thinking_set(thread, level)
            return {"thread": thread, "empty": True}

        return await once(
            request, found, "new_thread_empty", {"bot": bot} | ({"thinking": level} if level is not None else {}), start
        )

    def first_words(thread: str, text: str) -> None:
        """EMPTYCHAT: the first message in a chat a phone asked for empty names it as a new chat's first words name
        theirs (web.create_thread: the title is their first 100 characters and the goal column is the message), so it
        reads in the sidebar, is given its automatic name and is shown to the model like any chat a phone starts."""
        made = empty_chats(ops)
        key = next((key for key, kept in made.items() if kept == thread), None)
        if key is None:
            return
        del made[key]
        goal = text.strip()
        with contextlib.suppress(StateError):
            saved = store.thread(thread)
            # Only what is still the empty chat's own: a name the person gave it on the PC, or a goal set with /goal,
            # stays as it is.
            if not saved["goal"]:
                store.set_goal(thread, goal)
            if saved["title"] == "New chat":
                store.set_title(thread, " ".join(goal[:100].split()))

    @app.post("/api/threads/{thread}/messages")
    async def message(thread: str, request: Request) -> JSONResponse:
        found = device(request, "send")
        thread_for(found, thread)
        data = await body(request)
        text, research, route = data.get("text"), research_choice(data), route_choice(data)
        if not isinstance(text, str) or not 1 <= len(text.strip()) <= 8000:
            raise refusals.Refused(400, i18n.text("hosterr.message_length", "Message must be 1-8000 characters"))
        if route == "build" and phone_code.mode_of(store, thread) == "plan":
            # N1171 finding F1 (1.1.71): a message's route "build" turns a Plan chat into Build, as the code-mode route does,
            # so it needs the "approve" capability too. A message with no route keeps the chat's mode (N1171i P1).
            found = device(request, "approve")
        files = attached(data)
        # 1.2 (phone_live_camera.py): the newest fresh frame of this phone's live camera goes with it, as its picture,
        # unless the message says "camera": false.
        camera = data.get("camera", True)
        if type(camera) is not bool:
            raise HTTPException(400, phone_live_camera.SAID["camera_flag"].text)
        # VOICEOFF (1.1.70, features.voice_turns): "voice": true from the phone's voice mode, as the PC's voice mode
        # sends it; the chat's next turn is a call's (companion_rp.mark_mode): spoken words, thinking off by default.
        voice = data.get("voice", False)
        if type(voice) is not bool:
            raise HTTPException(400, "voice is true or false")

        async def deliver() -> dict[str, Any]:
            return await camera_message(
                found, thread, text, research, route, files, data if camera else None, voice=voice
            )

        return await once(
            request,
            found,
            "message",
            {"thread": thread, "text": text, "research": research, "route": route}
            | files
            | ({"camera": camera} if "camera" in data else {})
            | ({"voice": voice} if "voice" in data else {}),
            deliver,
        )

    def camera_unkeep(thread: str, picture: str | None) -> None:
        discard = getattr(ops, "camera_discard", None)
        if picture and callable(discard):
            with contextlib.suppress(Exception):
                discard(thread, picture)

    async def camera_message(
        found: dict[str, Any],
        thread: str,
        text: str,
        research: str | None,
        route: str | None,
        files: dict[str, Any],
        camera: dict[str, Any] | None,
        *,
        voice: bool = False,
    ) -> dict[str, Any]:
        """A phone's message, with its live camera's newest fresh frame as its picture unless ``camera`` is None (the
        message said "camera": false). POST /messages and the microphone's speech (phone_mic.py) send this way.
        ``voice``: it came by voice (VOICEOFF), so the chat's next turn is a call's; a typed one ends that, as on the PC."""
        sent: dict[str, Any] = dict(files) | ({} if camera is not None else {"live_view": False})
        cameras, mark, carried = phone_live_camera.shared(ops, remote), None, False
        if camera is not None:
            picture = await cameras.attach(found, thread, camera)
            # Idle again, right before sending (the second review): the conversion and the save above take a
            # moment, and a reply that began meanwhile would refuse the whole message for its picture.
            if picture is not None and cameras.idle(thread):
                sent = files | {"images": [*files.get("images", []), picture]}
                note = cameras.note(thread, picture)
                if note:
                    sent = sent | {"camera_note": note}
                # A camera can show text: the turn this message starts is cautious (phone_live_camera.saw).
                mark, carried = cameras.saw(thread, sending=True), True
            elif picture is not None:
                # PICKEEP (1.1.69, the bug review's L4): a turn began while the picture was saved, so the message goes
                # without it (queued; its own turn takes a picture then): the one just saved is removed, as the PC's
                # route does. It stayed an unsent upload for a day.
                camera_unkeep(thread, picture)
        # MSGOFFLOOP (1.1.69): the message is committed now and written from a worker thread before this answers
        # (web.py saved_off_loop): the phone's own send no longer holds the PC's event loop for a whole-profile save.
        deferred = getattr(getattr(ops, "store", None), "deferred", None)
        written = getattr(ops, "saved_off_loop", None)
        from bot_shell import companion_rp

        before = companion_rp.voice_now(thread)
        companion_rp.mark_mode(thread, voice)  # VOICEOFF: as the PC's own send marks each message (web.py message).
        try:
            with deferred() if callable(deferred) and callable(written) else contextlib.nullcontext():
                result = send(thread, text, research, route, sent, upload_owner(found))
                first_words(thread, text)  # EMPTYCHAT: an empty chat's first words name it, in the same write.
        except BaseException:
            # 1.1.71 (the 1.1.70 review): a message refused or not sent leaves the chat's call mode as it was; a turn
            # that starts without a message (an idle prompt) never reads a refused one's mode.
            companion_rp.mark_mode(thread, before)
            if carried:
                cameras.sent(thread, mark, False)
                camera_unkeep(thread, picture)  # The message wasn't sent: nothing of its picture is kept.
            raise
        if carried:
            cameras.sent(thread, mark, True)
        if callable(written):
            await written()
        return result

    def attached(data: dict[str, Any], *, photos: bool = True) -> dict[str, list[Any]]:
        """The message's attachments, shaped like the PC's; their contents are checked by the
        PC's own send (text size, image ownership, document ids)."""
        files: dict[str, list[Any]] = {}
        for name, limit in (
            ("attachments", 5),
            ("images", 4),
            ("documents", MAX_PER_MESSAGE),
            ("skills", skills.MAX_PER_MESSAGE),
            ("scans", phone_scans.MAX_PER_MESSAGE),  # 1.1.60: a message names at most four 3D scans it sent.
        ):
            value = data.get(name)
            if value is None or value == []:
                continue
            if name == "images" and not photos:
                raise HTTPException(400, "Send the first message, then add photos")
            if not isinstance(value, list) or len(value) > limit:
                raise HTTPException(400, f"At most {limit} {name} per message")
            if name != "attachments" and not all(
                isinstance(item, str) and ATTACHMENT_ID.fullmatch(item) for item in value
            ):  # Photos, documents and skills are sent by their ids only.
                raise HTTPException(400, f"Invalid {name} in this message")
            files[name] = value
        return files

    # ---- Characters (1.1.23, with the iOS app): this phone's characters, Foldmate's starters, their portraits ----
    # A phone sees and changes only the characters among its own bots; a character it makes or adds becomes one of
    # its bots. Characters are private to the person: nothing here shares or publishes one.
    # 1.1.68 (PHONECOMP): with the Companions group it sees and uses every companion of this PC (scoped); it still
    # changes, or deletes, only its own (ticked for it, or made or added on it): the owner's words cover seeing and using.
    def seen_character(found: dict[str, Any], bot: str) -> None:
        if bot not in found["bots"] or characters.voice_of(store, bot) is None:
            raise remote_access.refused(
                404,
                i18n.text("phone.character_not_here", "That character is not available on this phone."),
            )

    def own_character(found: dict[str, Any], bot: str) -> None:
        seen_character(found, bot)
        if bot not in found["own_bots"]:
            exc = RemoteError(403, CHANGED_ON_PC.text, "not_permitted")
            exc.key, exc.vars = CHANGED_ON_PC.key, {}  # type: ignore[attr-defined]
            raise exc

    async def give_bot(found: dict[str, Any], bot: str, known: set[str]) -> None:
        """``known``: the PC's bots from before this request. A starter the person already has is given to the phone too."""
        try:
            remote.add_bot(found["id"], bot, known)
        except Exception:
            # 1.1.77: a new one can't be this phone's, so it goes again: each new try left another one on the PC. One that
            # was there before, with its chats, always stays.
            if bot not in known:
                with contextlib.suppress(Exception):
                    await operation("character_delete")(bot, store.bot(bot)["name"])
            raise

    def voice_character(found: dict[str, Any], token: Any) -> str | None:
        """1.1.69 (PHONEVOICE): a companion this phone may see and use, by its id or its ref; None for none. Any other one,
        hidden or unknown, answers as the companion gate's own "Not found" (companion_guard.NOT_FOUND), so they match."""
        if token is None:
            return None
        real = companion_guard.resolve(store, token) if isinstance(token, str) else None
        if real is None or real not in found["bots"] or characters.voice_of(store, real) is None:
            raise phone_voice.Refused(404, "not_found", companion_guard.NOT_FOUND[2])
        return real

    @app.get("/api/characters")
    async def character_list(request: Request) -> dict[str, Any]:
        found = device(request)
        mine = [row for row in characters.list_characters(store) if row["id"] in found["bots"]]
        # 1.1.23: whether its tools switch is on, read only (only the PC changes it). An older PC sends no flag.
        powers = getattr(ops, "power_tools", None)
        powers = powers() if powers is not None else None
        # 1.1.68 (PHONECOMP): closed for this phone (locks.viewer); scrubbed below by the middleware (companion_guard): its
        # row is the PC list's "Locked companion" tile (its ref for an id), plus can_unlock. Nothing more is added to it.
        closed = companion_guard.hidden(store, request.url.path)
        with store.db() as db:
            locked = locks.character_locked_ids(db)
        for row in mine:
            thumb = characters.picture(store, row["id"], "thumb")
            row["thumb"] = characters.etag(thumb[1]).strip('"') if thumb else None
            if powers is not None:
                row["powers"] = characters.has_powers(store.bot(row["id"])["tools"], powers)
            # As the PC's list (characters_web.with_locks): its own lock, open for this phone, and the ref it follows.
            row["locked"], row["open"] = row["id"] in locked, row["id"] not in closed
            row["ref"] = companion_guard.ref(row["id"])
            if row["id"] in closed:
                row["can_unlock"] = True
            else:  # Its own may be changed here; the others are only used.
                row["editable"] = row["id"] in found["own_bots"]
        view = locks.VIEWS.get(store)
        shown = characters.voices_view(store, getattr(ops, "voice_library", None), mine, full=True)
        said = characters.starters_in(i18n.choose(language(), request.headers.get("accept-language")))
        shown["starters"] = [item | said[item["id"]] for item in shown["starters"]]  # 1.1.77: in the phone's language.
        return {"characters": mine, "categories": list(characters.CATEGORIES), **shown,
                # 1.1.68 (PHONECOMP): Hide locked companions, as the PC's list says it: the switch, and whether this
                # phone's own Hidden view is open (POST /api/companions/hidden). Never a count.
                "hide_locked": locks.hide_on(store),
                "hidden_open": view is not None and view.device_hidden_open(str(found["id"]))}

    @app.post("/api/companions/hidden")
    async def companions_hidden(request: Request) -> JSONResponse:
        """1.1.68 (PHONECOMP): the Companions window's Hidden tab, for this phone only (locks.Locks.open_hidden_for_device):
        {"password"} opens it and every locked companion with it, with the PC's lock password, its tries and its waits,
        as every phone unlock: never kept, logged or answered. The same answer whether any companion is locked or none,
        and with the switch off: 200 {"open": true}; 403 wrong_password; 429 too_many_tries (retry_after, Retry-After);
        423 companion_locked when a closing (Lock now, this phone's revoke) came while it was checked."""
        found = device(request)
        data = await body(request, whole_text=False)
        if set(data) - {"password"}:
            raise HTTPException(400, "Type the lock password")
        view = locks.VIEWS.get(store)
        if view is None:  # No host view (a PC still starting): nothing can open here yet.
            raise remote_access.refused(
                409,
                i18n.text("phone.pc_starting", "Foldmate on the PC is still starting. Try again in a moment."),
            )
        try:
            opened = await asyncio.to_thread(view.open_hidden_for_device, str(found["id"]), data.get("password"))
        except locks.TooManyTries as exc:
            return too_many(exc)
        except locks.WrongPassword:
            return refusal(403, WRONG_PASSWORD.text, "wrong_password", {"key": WRONG_PASSWORD.key})
        if not remote.still_valid(found):  # Revoked while it was checked: nothing stays open for it.
            view.close_device(str(found["id"]))
            raise RemoteError(401, UNPAIRED, "unpaired")
        if not opened:
            said = companion_guard.LOCKED_MESSAGE
            return refusal(423, said.text, "companion_locked", {"key": said.key, "can_unlock": True})
        return JSONResponse({"open": True})

    @app.post("/api/companions/lock")
    async def companions_lock(request: Request) -> JSONResponse:
        """1.1.68 (PHONECOMP-5; the owner, 2026-12-01: the phone's Companions tab "should have a hidden tab"): Lock now on
        this phone, as the PC Hidden tab's Lock now: closes at once everything this phone opened with the lock password
        (its Hidden view, the locked companions and the locked chats it opened), never the PC's or another phone's. No
        password and no body; the same answer whether anything was open or not: 200 {"open": false}."""
        found = device(request)
        view = locks.VIEWS.get(store)
        if view is not None:
            view.close_device(str(found["id"]))
        return JSONResponse({"open": False})

    @app.post("/api/characters/{bot}/unlock")
    async def character_unlock(bot: str, request: Request) -> JSONResponse:
        """1.1.68 (PHONECOMP): {"password"} opens a locked companion (``bot``: its ref from the list, or its id) for this
        phone only (locks.Locks.open_character_for_device), with the PC's lock password, its tries and its waits, as the
        chat unlock (POST /api/threads/{t}/unlock): never kept, logged or answered, no request record. 200 {"locked",
        "open", "ref"}; 403 wrong_password; 429 too_many_tries (retry_after, Retry-After); 423 companion_locked when a
        closing (Lock now, the PC's Lock, this phone's revoke) came while it was checked. A companion this phone may not
        see, one hidden from it now (Hide locked companions; its Hidden view, POST /api/companions/hidden, opens those),
        or a ref of none: 404, the same answer, with no try counted."""
        found = device(request)
        data = await body(request, whole_text=False)
        if set(data) - {"password"}:
            raise HTTPException(400, "Type the lock password")
        real = companion_guard.resolve(store, bot)
        if real is None or real not in found["bots"] or characters.voice_of(store, real) is None:
            raise remote_access.refused(
                404,
                i18n.text("phone.character_not_here", "That character is not available on this phone."),
            )
        shown = {"ref": companion_guard.ref(real)}
        if not locks.character_locked(store, real):
            return JSONResponse({"locked": False, "open": True} | shown)
        view = locks.VIEWS.get(store)
        if view is not None and real in view.device_companions(str(found["id"])):
            return JSONResponse({"locked": True, "open": True} | shown)
        if locks.hiding(store):  # This phone's own view (locks.viewer): left out of its lists, so not here either.
            raise remote_access.refused(
                404,
                i18n.text("phone.character_not_here", "That character is not available on this phone."),
            )
        if view is None:  # No host view (a PC still starting): nothing can open here yet.
            raise remote_access.refused(
                409,
                i18n.text("phone.pc_starting", "Foldmate on the PC is still starting. Try again in a moment."),
            )
        try:
            opened = await asyncio.to_thread(view.open_character_for_device, str(found["id"]), real, data.get("password"))
        except locks.TooManyTries as exc:
            return too_many(exc)
        except locks.WrongPassword:
            return refusal(403, WRONG_PASSWORD.text, "wrong_password", {"key": WRONG_PASSWORD.key})
        if not remote.still_valid(found):  # Revoked while it was checked: nothing stays open for it.
            view.close_device(str(found["id"]))
            raise RemoteError(401, UNPAIRED, "unpaired")
        if not opened:
            said = companion_guard.LOCKED_MESSAGE
            return refusal(423, said.text, "companion_locked", {"key": said.key, "can_unlock": True})
        return JSONResponse({"locked": True, "open": True} | shown)

    @app.get("/api/characters/{bot}/picture")
    async def character_picture(bot: str, request: Request, size: str = "full") -> Response:
        found = device(request)
        seen_character(found, bot)
        from bot_shell.characters_web import picture_response

        return picture_response(characters.picture(store, bot, "thumb" if size == "thumb" else "full"), request)

    @app.get("/characters/{name}.webp")
    async def starter_picture(name: str, request: Request) -> Response:
        device(request)
        data = characters.starter_picture(name)
        if data is None:
            raise RemoteError(404, "Not found")
        from bot_shell.characters_web import picture_response

        return picture_response(("image/webp", data), request)

    @app.get("/api/voice/options")
    async def voice_options(request: Request) -> JSONResponse:
        """1.1.69 (PHONEVOICE): the speech engines and voices the PC can speak with now, its read-aloud default and, for
        ``character`` (a companion this phone sees, by id or ref), that companion's voice (phone_voice.py). A closed
        companion answers 423; a hidden or unknown one 404, as the companion gate does."""
        found = device(request)
        character = voice_character(found, request.query_params.get("character"))
        shown_in = i18n.choose(language(), request.headers.get("accept-language"))
        return JSONResponse(operation("voice_options")(character, shown_in))

    @app.post("/api/voice/speak")
    async def voice_speak(request: Request) -> Response:
        """1.1.69 (PHONEVOICE): {"text", "character"?, "engine"?, "voice"?} as audio/wav, spoken on the PC (phone_voice.py): the
        PC route's own synthesis, never a window's plan. Without an engine and voice: the companion's voice, else the
        read-aloud default; with them, only one from the options list (anything else 400). Over 1000 characters 413; a closed
        companion 423; a hidden or unknown one 404; one speak at a time per phone 429. Neither the text nor the audio is kept
        or logged, so there is no request record: the answer is audio."""
        found = device(request)
        data = await body(request)
        if set(data) - {"text", "character", "engine", "voice"}:
            raise HTTPException(400, "Invalid request")
        character = voice_character(found, data.pop("character", None))
        # The speed the phone still applies and which voice spoke, as the PC route sends them.
        return spoken_answer(await while_heard(request, operation("voice_speak")(str(found["id"]), data, character)))

    @app.post("/api/characters")
    async def character_make(request: Request) -> JSONResponse:
        found = device(request, "send")
        data = await body(request)
        if set(data) - {"name", "prompt", "voice", "card", "starter"}:
            raise HTTPException(400, "Invalid companion")
        tools = operation("history_tools")() if hasattr(ops, "history_tools") else set()

        async def apply() -> dict[str, Any]:
            with store.db() as db:
                known = {str(row[0]) for row in db.execute("SELECT id FROM bots")}
            try:
                if data.get("starter") is not None:
                    said = characters.starters_in(i18n.choose(language(), request.headers.get("accept-language")))
                    words = said.get(data["starter"]) if isinstance(data["starter"], str) else None
                    bot = characters.add_starter(store, data["starter"], tools, words)
                else:
                    card = characters.checked_card(data["card"]) if "card" in data else None
                    bot = characters.create(store, data.get("name"), data.get("prompt"), data.get("voice"), tools)
                    if card is not None:
                        characters.set_card(store, bot, card)
            except characters.CharacterError as error:
                raise refusals.of(400, error) from None
            await give_bot(found, bot, known)
            return {"id": bot}

        return await once(request, found, "character_make", data, apply)

    @app.post("/api/characters/{bot}/card")
    async def character_card(bot: str, request: Request) -> JSONResponse:
        found = device(request, "send")
        own_character(found, bot)
        data = await body(request)
        if set(data) - {"card", "name", "prompt"}:
            raise HTTPException(400, "Invalid companion")

        async def apply() -> dict[str, Any]:
            try:
                companion_cards.save_card(store, bot, data.get("card", {}), data.get("name"))
                if "prompt" in data:
                    store.set_prompt(bot, characters.checked_prompt(data["prompt"]))
            except (characters.CharacterError, companion_cards.CardError) as error:
                raise refusals.of(400, error) from None
            return {"saved": True}

        return await once(request, found, "character_card", {"bot": bot} | data, apply)

    @app.post("/api/characters/{bot}/voice")
    async def character_voice(bot: str, request: Request) -> JSONResponse:
        found = device(request, "send")
        own_character(found, bot)
        voice = (await body(request)).get("voice")

        async def apply() -> dict[str, Any]:
            try:
                characters.set_voice(store, bot, voice)
            except characters.CharacterError as error:
                raise refusals.of(400, error) from None
            return {"saved": True}

        return await once(request, found, "character_voice", {"bot": bot, "voice": voice}, apply)

    @app.post("/api/characters/{bot}/picture")
    async def character_picture_save(bot: str, request: Request, size: str = "full") -> JSONResponse:
        found = device(request, "send")
        own_character(found, bot)
        data = await request.body()
        chosen = "thumb" if size == "thumb" else "full"

        async def apply() -> dict[str, Any]:
            try:
                characters.set_picture(store, bot, data or None, chosen)
            except characters.CharacterError as error:
                raise refusals.of(400, error) from None
            return {"saved": True}

        payload = {"bot": bot, "size": chosen, "sha256": hashlib.sha256(data).hexdigest()}
        return await once(request, found, "character_picture", payload, apply)

    @app.post("/api/characters/{bot}/delete")
    async def character_delete(bot: str, request: Request) -> JSONResponse:
        """A character of this phone's, with the PC's own bot delete (its checks, its cleanup); never another bot."""
        found = device(request, "send")
        own_character(found, bot)
        name = (await body(request)).get("confirm_name")
        if name != store.bot(bot)["name"]:
            raise HTTPException(400, "Type the character's exact name to delete it")
        remove = operation("character_delete")

        async def apply() -> dict[str, Any]:
            # 1.1.67 (PL67-01): its locked chats count as open only where this phone opened them, never the PC: the
            # PC's opening alone no longer lets a phone that never typed the password delete them.
            result = await remove(bot, name, closed=lambda thread: chat_state(found, thread) in SHUT)
            return {"deleted": bool(result.get("deleted"))}

        return await once(request, found, "character_delete", {"bot": bot}, apply)

    @app.get("/api/skills")
    async def skill_list(request: Request) -> dict[str, Any]:
        """The PC's skills to pick for a message: names and sizes, not their instructions."""
        device(request, "send")
        listed = operation("skill_list")()
        return {
            "skills": [
                {key: item.get(key) for key in ("id", "name", "slug", "description", "tokens")}
                for item in listed
                if isinstance(item, dict)
            ][:64]
        }

    AGENT_FIELDS = (
        "id",
        "name",
        "bot_id",
        "thread",
        "status",
        "queued",
        "last",
        "updated",
        "escalation",
    )

    @app.get("/api/agents")
    async def agent_list(request: Request) -> dict[str, Any]:
        """The agent team's members for this phone's bots (Foldmate Pro): names, status words,
        counts and times. Never a mission, task, result, note or escalation text. A conversation
        is named only when this phone may open it, as in its own list."""
        found = device(request)
        if not pro.unlocked(store):
            raise remote_access.refused(
                404,
                i18n.text("phone.teams_pro", "Agent teams need Foldmate Pro on your computer."),
            )
        bots = set(found["bots"])
        allowed = {t["id"] for t in phone_threads(found)}
        members = []
        # 1.1.67 (PL67-02): a member whose chat or parent chat is closed for this phone has no name here, whatever the
        # PC has open (agents_web.phone_members).
        for item in operation("agents_list")(bots, closed=lambda chat: chat_state(found, chat) in SHUT):
            if not isinstance(item, dict) or item.get("bot_id") not in bots:
                continue
            shown = {key: item.get(key) for key in AGENT_FIELDS}
            shown["thread"] = item.get("thread") if item.get("thread") in allowed else None
            members.append(shown)
        return {"agents": members[:20]}

    AUTOMATION_FIELDS = ("id", "name", "bot_id", "summary", "paused", "next", "last", "state")

    def phone_automation(found: dict[str, Any], item: dict[str, Any]) -> dict[str, Any]:
        """1.1.67 (PL67-02): an automation's fields for this phone. Its last run keeps only when and how it ended while
        the chat it ran in (its thread, the chat it answered in, or its Code run's thread) is closed for this phone,
        whatever the PC has open: the rule the PC's list applies to the PC's openings (automations_web.listing)."""
        shown = {key: item.get(key) for key in AUTOMATION_FIELDS if key in item}
        last = shown.get("last")
        if not isinstance(last, dict) or last.get("locked") is True:
            return shown
        code = last.get("code") if isinstance(last.get("code"), dict) else {}
        chats = [chat for chat in (last.get("thread"), last.get("chat"), code.get("thread")) if isinstance(chat, str)]
        if any(chat_state(found, chat) in SHUT for chat in chats):
            shown["last"] = {key: last[key] for key in ("at", "status", "finished") if key in last} | {"locked": True}
        return shown

    @app.get("/api/automations")
    async def automation_list(request: Request) -> dict[str, Any]:
        """This phone's bots' automations: names, schedules and results, never their prompts."""
        found = device(request)
        listed = operation("automations_list")(
            set(found["bots"]), closed=lambda chat: chat_state(found, chat) in SHUT  # 1.1.67 (PL67-02)
        )
        allowed = {t["id"] for t in phone_threads(found)}

        def opens(item: dict[str, Any]) -> dict[str, str]:
            """1.1.64 (PHN-4): for a run waiting for an approval only, the chat it waits in, when this phone may open
            it anyway (its list has it) and it isn't locked: the phone answers the card there. No other row names a chat."""
            if not isinstance(item.get("last"), dict) or item["last"].get("status") != "waiting":
                return {}
            chat = (item.get("opens") or {}).get("thread") if isinstance(item.get("opens"), dict) else None
            ok = isinstance(chat, str) and chat in allowed and chat_state(found, chat) not in SHUT
            return {"thread": chat} if ok else {}

        def clock(item: dict[str, Any]) -> dict[str, Any]:
            """1.1.64: a clock schedule's parts, so the phone words it in its own language and clock (the summary is
            the host's English, "Daily at 09:00"). Never a folder, its patterns or a one-time run's date."""
            schedule = item.get("schedule") if isinstance(item.get("schedule"), dict) else {}
            if schedule.get("kind") not in {"daily", "weekly", "monthly", "hourly", "minutes", "startup"}:
                return {}
            keep = ("kind", "time", "days", "every", "day", "zone")
            return {"schedule": {key: schedule[key] for key in keep if key in schedule}}

        return {
            "automations": [
                dict.fromkeys(AUTOMATION_FIELDS) | phone_automation(found, item) | opens(item) | clock(item)
                for item in listed
                if isinstance(item, dict) and item.get("bot_id") in found["bots"]
            ][:20]
        }

    @app.post("/api/automations/{identifier}/pause")
    async def automation_pause(identifier: str, request: Request) -> JSONResponse:
        """Pause or resume one of this phone's bots' automations. Nothing else is changed here."""
        found = device(request, "send")
        paused = (await body(request)).get("paused")
        if type(paused) is not bool:
            raise HTTPException(400, "Choose pause or resume")
        listed = operation("automations_list")(set(found["bots"]))
        if not any(isinstance(item, dict) and item.get("id") == identifier for item in listed):
            raise remote_access.refused(
                403,
                i18n.text(
                    "phone.automation_not_here",
                    "This phone may not change that automation. Change it on your computer.",
                ),
                "not_permitted",
            )
        change = operation("automation_pause")

        async def apply() -> dict[str, Any]:
            result = change(identifier, paused) or {}
            return phone_automation(found, result)  # 1.1.67 (PL67-02): the saved record's last run, as the list shows it.

        payload = {"automation": identifier, "paused": paused}
        return await once(request, found, "automation_pause", payload, apply)

    @app.post("/api/threads/{thread}/uploads")
    async def upload_photo(thread: str, request: Request) -> JSONResponse:
        """One photo from the + sheet: a bounded PNG, or (PHONEPHOTO3, 1.1.71) the camera's JPEG as taken, which the PC
        turns upright and shrinks to the store's PNG (at most UPLOAD_SIDE on its long side and UPLOAD_IMAGE_BYTES)."""
        found = device(request, "send")
        thread_for(found, thread)
        data = await request.body()
        upload = operation("upload_image")

        async def keep() -> dict[str, Any]:
            picture = data
            if data.startswith(b"\xff\xd8"):
                # The owner, 2026-12-03: "Can we make it compress it down some?" A standard iPhone photo (24 or 48 MP) is
                # sent whole and made to fit here, never refused for its size. Decoded off the event loop, one at a time.
                picture = await asyncio.to_thread(
                    phone_imagine_media.photo_png, data, UPLOAD_SIDE, UPLOAD_IMAGE_BYTES
                )
                if picture is None:
                    raise refusals.Refused(
                        400,
                        i18n.text("phone.photo_unreadable", "This photo couldn't be read. Send a JPEG or PNG photo."),
                    )
            return dict(upload(thread, picture, device=upload_owner(found)))

        payload = {"thread": thread, "sha256": hashlib.sha256(data).hexdigest()}
        return await once(request, found, "upload_image", payload, keep)

    @app.post("/api/documents")
    async def upload_file(request: Request) -> JSONResponse:
        """One file from the + sheet (Word, PDF or a long text file), read on the PC."""
        found = device(request, "send")
        thread = request.query_params.get("thread") or None
        if thread is not None:
            thread_for(found, thread)
        name = unquote(request.headers.get("x-document-name", ""))[:400]
        data = await request.body()
        upload = operation("upload_document")

        async def keep() -> dict[str, Any]:
            result = dict(await upload(data, name, thread, device=upload_owner(found)))
            # The phone shows its own copy of the name; the reply kept for retries (24 hours, in
            # remote-access.dpapi) never holds it.
            result.pop("name", None)
            return result

        payload = {"thread": thread, "name": name, "sha256": hashlib.sha256(data).hexdigest()}
        return await once(request, found, "upload_document", payload, keep)

    @app.post("/api/documents/{identifier}/discard")
    async def discard_file(identifier: str, request: Request) -> JSONResponse:
        """A file removed from the message before sending: an unsent document goes at once."""
        found = device(request, "send")
        await body(request)
        discard = operation("discard_document")

        async def drop() -> dict[str, Any]:
            return dict(discard(identifier, device=upload_owner(found)))

        return await once(request, found, "discard_document", {"id": identifier}, drop)

    @app.post("/api/threads/{thread}/messages/edit")
    async def edit_message(thread: str, request: Request) -> JSONResponse:
        """Edit a prompt and resend it, as on the PC: the later replies are replaced."""
        found = device(request, "send")
        thread_for(found, thread)
        coded = workspaces.workspace_of(store, thread) == "code"
        data = await body(request)
        if coded and (data.get("files") != "keep" or data.get("confirm") is not True or not hasattr(ops, "code_edit")):
            # 1.1.71 (the phone review, N1171i P2): on the PC, editing a Code message asks whether to undo OpenCode's
            # file changes from the removed turns and starts a fresh OpenCode session (code_undo_web); a plain edit here
            # would leave those files changed. N1171 finding F2: a Code chat is one in the Code tab (the PC's own check,
            # code_undo_web.editable), not one with a project id: a plain chat on a bot that has a project edits as before.
            # PHONEEDIT (1.1.72): the phone's edit says files "keep" (the files stay as OpenCode left them, as the PC's
            # Keep files) with confirm; undoing them while editing (it may delete what OpenCode made) stays on the PC.
            if data.get("files") == "undo":
                raise refusals.Refused(
                    409,
                    i18n.text(
                        "error.undo_on_pc",
                        "OpenCode's file changes can only be undone on your computer. Here, choose to keep the files.",
                    ),
                )
            raise refusals.Refused(
                409,
                i18n.text(
                    "error.edit_on_pc",
                    "Edit this message on your computer, where its file changes can be undone too.",
                ),
            )
        event, text = data.get("event"), data.get("text")
        if (
            type(event) is not int
            or not isinstance(text, str)
            or not 1 <= len(text.strip()) <= 8000
        ):
            raise refusals.Refused(400, i18n.text("phone.edit_length", "Write a message of up to 8,000 characters."))
        if coded:
            code_edit = operation("code_edit")

            async def keep_and_resend() -> dict[str, Any]:
                started = code_edit(thread, event, text.strip(), upload_owner(found))
                return dict(await started if inspect.isawaitable(started) else started)

            return await once(
                request, found, "code_edit", {"thread": thread, "event": event, "text": text, "files": "keep"},
                keep_and_resend,
            )
        edit = operation("edit_message")

        # No "decision" note here or for send-now: one after a prompt blocks editing it again.
        # Rooms: this phone's upload tag, so the edit calls only bots this phone may use.
        tagged = (
            {"device": upload_owner(found)}
            if "device" in inspect.signature(edit).parameters
            else {}
        )

        async def resend() -> dict[str, Any]:
            return dict(
                await edit(thread, event, text.strip(), **tagged)
                if inspect.iscoroutinefunction(edit)
                else edit(thread, event, text.strip(), **tagged)
            )

        return await once(
            request, found, "edit_message", {"thread": thread, "event": event, "text": text}, resend
        )

    @app.post("/api/threads/{thread}/messages/continue")
    async def continue_message(thread: str, request: Request) -> JSONResponse:
        """Continue a reply cut off at the answer limit, as on the PC (the model writes on)."""
        found = device(request, "send")
        thread_for(found, thread)
        event = (await body(request)).get("event")
        if type(event) is not int:
            raise HTTPException(400, "Choose a reply")
        go = operation("continue_reply")

        async def run() -> dict[str, Any]:
            return dict(
                await go(thread, event) if inspect.iscoroutinefunction(go) else go(thread, event)
            )

        return await once(request, found, "continue_reply", {"thread": thread, "event": event}, run)

    @app.post("/api/threads/{thread}/messages/generate")
    async def generate_reply(thread: str, request: Request) -> JSONResponse:
        """Answer the latest message, as on the PC: Generate AI response when the conversation
        ends with it, or Regenerate its reply (the earlier one is kept as a version on the PC).
        Only the latest message, with plain chat after it and nothing running, queued or
        waiting for approval (the PC's own redo checks)."""
        found = device(request, "send")
        thread_for(found, thread)
        data = await body(request)
        event = data.get("event")
        if type(event) is not int:
            raise HTTPException(400, "Choose your latest message")
        if "reply" in data:
            # Bound to the reply the phone showed (None: no reply yet), so a stale view never
            # regenerates a reply it didn't see (cross-feature review, 2026-10-01).
            seen = data["reply"]
            if seen is not None and type(seen) is not int:
                raise HTTPException(400, "Choose the reply shown")
            try:
                _user, after = store.last_turn(thread, None)
            except StateError:
                after = []
            replies = [item["id"] for item in after if item["kind"] == "assistant"]
            if (replies[-1] if replies else None) != seen:
                raise remote_access.refused(
                    409,
                    i18n.text(
                        "phone.chat_changed",
                        "This conversation changed on your computer. Look at the latest reply first.",
                    ),
                    "changed",
                )
        go = operation("generate_reply")

        async def run() -> dict[str, Any]:
            return dict(
                await go(thread, event) if inspect.iscoroutinefunction(go) else go(thread, event)
            )

        payload = {"thread": thread, "event": event, "reply": data.get("reply")}
        return await once(request, found, "generate_reply", payload, run)

    @app.post("/api/threads/{thread}/messages/delete")
    async def delete_messages(thread: str, request: Request) -> JSONResponse:
        """Delete prompts, replies or tool results, as on the PC; it frees their context."""
        found = device(request, "send")
        thread_for(found, thread)
        events = (await body(request)).get("events")
        if (
            not isinstance(events, list)
            or not 1 <= len(events) <= 200
            or any(type(item) is not int for item in events)
        ):
            raise HTTPException(400, "Choose the messages to delete")

        # As on the PC: no record in the conversation (a "decision" there would also block
        # editing earlier prompts). The request log keeps which phone did it.
        async def operation() -> dict[str, Any]:
            return dict(await ops.delete_messages(thread, events))

        return await once(
            request, found, "delete_messages", {"thread": thread, "events": events}, operation
        )

    # ---- canvas (bot_shell/canvas.py): read it and review the bot's suggestions; editing
    # stays on the PC. Reviewing changes the conversation's content, so it needs "send".
    @app.get("/api/threads/{thread}/canvas")
    async def canvas_view(thread: str, request: Request) -> dict[str, Any]:
        found = device(request)
        thread_for(found, thread)
        return canvas.current(store, thread)

    @app.post("/api/threads/{thread}/canvas/suggestions/{proposal}")
    async def canvas_review(thread: str, proposal: str, request: Request) -> JSONResponse:
        found = device(request, "send")
        thread_for(found, thread)
        data = await body(request)
        parsed = canvas.review_args(data)
        if parsed is None or parsed[2] is None:  # The phone always names the revision it showed.
            raise HTTPException(400, "Accept or reject the suggestion shown")
        accept, index, base = parsed

        async def operation() -> dict[str, Any]:
            record = canvas.review(store, thread, proposal[:40], accept, index, base)
            return {"revision": record["revision"]}

        payload = {"thread": thread, "proposal": proposal[:40]} | data
        return await once(request, found, "canvas", payload, operation)

    @app.post("/api/threads/{thread}/pin")
    async def pin(thread: str, request: Request) -> JSONResponse:
        """Pin a conversation to the top of the list, on the PC and the phone alike."""
        found = device(request, "send")
        thread_for(found, thread)
        pinned = (await body(request)).get("pinned")
        if type(pinned) is not bool:
            raise HTTPException(400, "Choose pin or unpin")
        change = operation("pin_thread")

        async def apply() -> dict[str, Any]:
            return dict(change(thread, pinned))

        return await once(request, found, "pin", {"thread": thread, "pinned": pinned}, apply)

    @app.post("/api/threads/{thread}/stop")
    async def stop(thread: str, request: Request) -> JSONResponse:
        found = device(request, "stop")
        # Stop works on a closed locked chat too: it reveals nothing and halts work.
        thread_for(found, thread, closed_ok=True)

        async def operation() -> dict[str, Any]:  # No record, so the prompt stays editable.
            return dict(ops.stop(thread))

        return await once(request, found, "stop", {"thread": thread}, operation)

    @app.post("/api/threads/{thread}/unlock")
    async def unlock(thread: str, request: Request) -> JSONResponse:
        """1.1.67 (PHONELOCK): {"password"} opens a locked chat for this phone only (locks.Locks.open_for_device): the PC's
        lock password, with the PC's own tries and waits, so this phone can't guess faster. The password is never kept,
        logged or answered: no request record (``once`` keeps a digest of what it is sent), and only fixed words back.
        Another bot's chat, or one gone: 404 as for any route. 200 {"locked", "open"}; 403 wrong_password; 429
        too_many_tries (retry_after, Retry-After); 423 chat_locked when a closing (Lock now, this phone's revoke) came
        while it was checked. 1.1.68 (PHONECOMP): a locked companion over it opens with it, for this phone only, as the
        PC's chat unlock opens it there."""
        found = device(request)
        thread_for(found, thread, closed_ok=True)
        data = await body(request, whole_text=False)
        if set(data) - {"password"}:
            raise HTTPException(400, "Type the lock password")
        state = chat_state(found, thread)
        view = locks.VIEWS.get(store)
        if state == locks.FREE:
            return JSONResponse({"locked": False, "open": True})
        if view is None:  # No host view (a PC still starting): nothing can open here yet.
            raise remote_access.refused(
                409,
                i18n.text("phone.pc_starting", "Foldmate on the PC is still starting. Try again in a moment."),
            )
        try:
            opened = await asyncio.to_thread(view.open_for_device, str(found["id"]), thread, data.get("password"))
        except locks.TooManyTries as exc:
            return too_many(exc)
        except locks.WrongPassword:
            return refusal(403, WRONG_PASSWORD.text, "wrong_password", {"key": WRONG_PASSWORD.key})
        if not remote.still_valid(found):  # Revoked while it was checked: nothing stays open for it.
            view.close_device(str(found["id"]))
            raise RemoteError(401, UNPAIRED, "unpaired")
        if not opened:
            shown = locked_said()
            return refusal(423, shown.pop("detail"), shown.pop("code"), shown)
        return JSONResponse({"locked": True, "open": True})

    def too_many(exc: Exception) -> JSONResponse:
        """The lock's wait (locks.TooManyTries), as every phone unlock answers it: 429 too_many_tries with retry_after
        (seconds) and the Retry-After header."""
        shown = i18n.keyed(exc)
        wait = shown.get("vars", {}).get("seconds") if isinstance(shown.get("vars"), dict) else None
        seconds = int(wait) if isinstance(wait, str) and wait.isdigit() else locks.WAIT_SECONDS
        held = refusal(429, str(exc), "too_many_tries", shown | {"retry_after": seconds})
        held.headers["Retry-After"] = str(seconds)
        return held

    @app.post("/api/threads/{thread}/left")
    async def left_chat(thread: str, request: Request) -> dict[str, Any]:
        """1.1.67 (PL67-04): this phone left the chat's view for its list ({"to": null}, phone.js's Back) or for another
        chat ({"to": id}), the mirror of the PC page's /api/locks/left. With the switch option on ("lock a chat when
        another is selected"), what this phone opened closes (locks.Locks.device_left); never the PC's or another
        phone's openings. It answers the same whether anything closed, and works on a chat already closed here
        (LOCKED_CHAT_OPEN), so its folders close too."""
        found = device(request)
        thread_for(found, thread, closed_ok=True)  # Another bot's chat, or one gone: 404, as every route.
        data = await body(request)
        to = data.get("to")
        if set(data) - {"to"} or not (to is None or isinstance(to, str)):
            raise HTTPException(400, "Invalid request")
        view = locks.VIEWS.get(store)
        if view is not None:
            await asyncio.to_thread(view.device_left, str(found["id"]), to)
        return {"left": True}

    if hasattr(ops, "fusion_stop"):

        @app.post("/api/threads/{thread}/fusion-workers/stop")
        async def fusion_stop_all(thread: str, request: Request) -> JSONResponse:
            """Fusion 2 (PHONEFUSION): Stop all workers of the running fan-out, the PC's own
            (fusion_web.stop_workers): a running one is cancelled, a queued one never starts, and
            the lead goes on and reads them as cancelled. A "Stop work" permission; once per
            request ID. Stop on the conversation still ends the whole turn."""
            found = device(request, "stop")
            thread_for(found, thread)

            async def run() -> dict[str, Any]:
                return {"stopped": int(ops.fusion_stop(thread, None))}

            return await once(request, found, "fusion_stop", {"thread": thread, "row": None}, run)

        @app.post("/api/threads/{thread}/fusion-workers/{row}/stop")
        async def fusion_stop_one(thread: str, row: str, request: Request) -> JSONResponse:
            """Fusion 2 (PHONEFUSION): Stop one worker (its row's id, from "fusion"."workers"), the
            PC's own; "fusion.worker_gone" once its fan-out has ended."""
            found = device(request, "stop")
            thread_for(found, thread)

            async def run() -> dict[str, Any]:
                return {"stopped": int(ops.fusion_stop(thread, row))}

            return await once(request, found, "fusion_stop", {"thread": thread, "row": row}, run)

    @app.post("/api/threads/{thread}/queue/remove")
    async def queue_remove(thread: str, request: Request) -> JSONResponse:
        """{"id"}: remove a queued message. QSTOP (1.1.68), added: {"id", "hold": true}, Stop's return: only a message
        this phone queued ("mine" in its queue), held on the PC until this phone's message box has it, then
        {"id", "release": true} (no request ID needed: it only lets go of what this phone's Stop held, so a repeat
        changes nothing). Until then the chat's queue lists it under "held" for this phone alone."""
        found = device(request, "send")
        thread_for(found, thread)
        data = await body(request)
        identifier = data.get("id")
        if not isinstance(identifier, str):
            raise HTTPException(400, "Choose a queued message")
        hold, release = data.get("hold", False), data.get("release", False)
        if type(hold) is not bool or type(release) is not bool or (hold and release):
            raise HTTPException(400, "Invalid request")
        owner = upload_owner(found)
        if release:
            # The words are in this phone's box: what its Stop held for it goes (never the PC's or another phone's).
            operation("queue_release")(thread, identifier, owner)
            return JSONResponse({"removed": True})
        if hold:
            held = operation("queue_hold")

            async def keep() -> dict[str, Any]:
                return dict(held(thread, identifier, owner))

            return await once(
                request, found, "queue_hold", {"thread": thread, "id": identifier}, keep
            )

        async def remove() -> dict[str, Any]:
            return dict(ops.queue_remove(thread, identifier))

        return await once(request, found, "queue_remove", {"thread": thread, "id": identifier}, remove)

    @app.post("/api/threads/{thread}/queue/send-now")
    async def queue_send_now(thread: str, request: Request) -> JSONResponse:
        """Send one queued message now: the running reply stops first, as on the PC."""
        found = device(request, "send")
        thread_for(found, thread)
        identifier = (await body(request)).get("id")
        if not isinstance(identifier, str):
            raise HTTPException(400, "Choose a queued message")
        now = operation("queue_send_now")

        async def jump() -> dict[str, Any]:
            return dict(await now(thread, identifier))

        return await once(
            request, found, "queue_send_now", {"thread": thread, "id": identifier}, jump
        )

    @app.post("/api/threads/{thread}/queue/resume")
    async def queue_resume(thread: str, request: Request) -> JSONResponse:
        found = device(request, "send")
        thread_for(found, thread)

        async def operation() -> dict[str, Any]:
            return dict(ops.queue_resume(thread))

        return await once(request, found, "queue_resume", {"thread": thread}, operation)

    @app.get("/api/threads/{thread}/made/{event}/{index}")
    async def made_image(thread: str, event: int, index: int, request: Request) -> Response:
        """A picture this conversation's coding turn reported making (made_files.py)."""
        found = device(request)
        thread_for(found, thread)
        try:
            data, media = await asyncio.to_thread(
                made_files.made_image, store, thread, event, index
            )
        except OSError:  # Removed or locked since the turn: as on the PC, not a server error.
            raise refusals.Refused(
                409,
                i18n.text(
                    "phone.picture_gone",
                    "That picture can't be opened: its file was removed or another program is using it.",
                ),
            ) from None
        return Response(
            data,
            media_type=media,
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    @app.get("/api/threads/{thread}/images/{identifier}")
    async def image(thread: str, identifier: str, request: Request) -> Response:
        found = device(request)
        thread_for(found, thread)
        pixels = ops.image(thread, identifier)
        return Response(pixels, media_type="image/png", headers={"Cache-Control": "no-store"})

    @app.get("/api/threads/{thread}/sources/{event}/{index}/{spot}")
    async def source_passage(
        thread: str, event: int, index: int, spot: int, request: Request
    ) -> dict[str, Any]:
        """One recorded source passage of a reply, as on the PC (citations, 253; the phone, 257):
        read from that reply's own record, for a document this conversation attached. Only for
        a phone the PC allows "Read documents" (257c); the list of sources needs only "view"."""
        found = device(request, "documents")
        thread_for(found, thread)
        service = documents.ACTIVE
        if service is None or getattr(service, "store", None) is not store:
            raise remote_access.refused(
                409,
                i18n.text("phone.documents_off", "Documents aren't available on this computer"),
            )
        # A bot's knowledge files stay on the PC: the phone's "Read documents" covers attachments.
        return await asyncio.to_thread(
            functools.partial(service.passage, knowledge=False), thread, event, index, spot
        )

    def open_now(request: Request) -> JSONResponse | None:
        """A long poll's re-check of this way in (remote_control): the link or remote access off.
        A forwarded connection is checked as its door is (lan_link.still_open): W555."""
        if onion:
            door, near = door_of(request)
            if near is not None:
                if door.still_open(near):
                    return None
                if door is relay:
                    return refusal(403, RELAY_OFF, "relay_off")
                return refusal(403, LAN_OFF, "lan_off")
            address = link.address if link is not None else None
            if not isinstance(address, str) or not ONION.fullmatch(address):
                return refusal(403, LINK_OFF, "link_off")
            return None
        return None if remote.enabled else refusal(403, REMOTE_OFF, "remote_off")

    # 1.1.8, the owner's OK (remote_control.py): the long poll, the per-chat controls, models and
    # the phone's own chat on this PC's model.
    remote_control.install(
        app,
        remote,
        ops,
        device=device,
        thread_for=thread_for,
        thread_view=thread_view,
        thread_status=thread_status,
        model_view=model_view,
        body=body,
        once=once,
        operation=operation,
        lock_refusal=lock_refusal,
        open_now=open_now,
    )
    if lan is not None:  # W543: GET /api/link/lan and POST /api/link/lan/enroll (lan_link.py).
        from bot_shell import lan_link

        lan_link.install(app, lan, device=device, body=body)
    if relay is not None:  # RELAY: GET /api/link/relay (relay_link.py).
        from bot_shell import relay_link

        relay_link.install(app, relay, device=device)
    # 1.1.77 (TEXTBAR, screen_work.py): one line over the screen starts, steers or continues the AI's work on it.
    def text_bar() -> remote_screen.TextBar | None:
        screen = getattr(ops, "screen", None)
        if screen is None or not hasattr(ops, "turn_state"):
            return None
        from bot_shell import screen_work

        def reason(call: str) -> str:
            with store.db() as db:
                row = db.execute(
                    "SELECT json_extract(args,'$.reason') FROM calls WHERE id=? AND tool=?", (call, remote_screen.HAND_OVER)
                ).fetchone()
            return str(row[0]) if row is not None and isinstance(row[0], str) else ""

        work = screen_work.ScreenWork(
            store,
            turn=ops.turn_state,
            cards=lambda thread: approval_cards(thread, operation("approval_ids")(thread)),
            reason=reason,
            waits=lambda: set(ops.desktop_phone_waits()),
            held=lambda: screen.control is not None,
            person=lambda: screen.here is not None,
            wake=screen.wake_viewers,
        )
        ops.listen_steps(work.step)

        def bots(found: dict[str, Any]) -> list[str]:
            """This phone's bots for ordinary work, the one used last first: no companion, no Code project."""
            kinds, seen = workspaces.bot_kinds(store), dict.fromkeys(str(row["bot_id"]) for row in phone_threads(found))
            return [
                bot
                for bot in dict.fromkeys([*seen, *(str(row["id"]) for row in ops.bots())])
                if bot in found["bots"] and kinds.get(bot, "chat") == "chat" and characters.voice_of(store, bot) is None
            ]

        def say(found: dict[str, Any], thread: str, text: str) -> dict[str, Any]:
            """The phone's own send; with desktop control lent to the turn where the bot has none and the phone may."""
            lend = "screen_control" in found["capabilities"] and not ops.may_use_desktop(str(store.thread(thread)["bot_id"]))
            if lend:
                ops.lend_desktop(thread, True)
            try:
                return send(thread, text, None, None, {"on_screen": True}, upload_owner(found))
            except BaseException:
                if lend:
                    ops.lend_desktop(thread, False)
                raise

        def may(device_id: str, capability: str) -> bool:
            held = remote.data["devices"].get(device_id)
            return isinstance(held, dict) and capability in (held.get("capabilities") or [])

        return remote_screen.TextBar(work, ops, once=once, send=say, bots=bots, may=may, sees=seen_open)

    def seen_open(found: dict[str, Any], thread: str) -> bool:
        """Whether this phone may read a conversation now, without touching a lock's idle clock (a stream asks)."""
        try:
            thread_for(found, thread, closed_ok=True)
        except StateError:
            return False
        return chat_state(found, thread) not in SHUT

    # 1.1.8 (W542): this PC's screen, seen and used from the phone (remote_screen.py).
    remote_screen.install(
        app, remote, ops, device=device, thread_for=thread_for, phone_threads=phone_threads, body=body, text_bar=text_bar()
    )
    # 1.1.10 (W571): this PC's sound for the phone watching it (screen_audio.py).
    from bot_shell import screen_audio

    screen_audio.install(app, remote, ops, device=device, body=body, lan=lan)
    # 1.1.21 (W719): the phone's Imagine tab, on the desktop's own Imagine and its queue (phone_imagine.py).
    phone_imagine.install(app, remote, ops, device=device, body=body, refusal=refusal)
    # 1.1.21 (W731): a photo for the desktop's Imagine, when the PC asks for one (phone_camera.py).
    phone_camera.install(app, remote, ops, device=device, body=body, refusal=refusal)
    # 1.2 (PHONE-CAMERA-LIVE-1132.md): a live camera in a chat, for this PC's own model.
    phone_live_camera.install(app, remote, ops, device=device, thread_for=thread_for, body=body, refusal=refusal)

    async def spoken(found: dict[str, Any], thread: str, text: str) -> dict[str, Any]:
        """The phone's speech, as the phone's own message with its camera's fresh frame (phone_mic.py): by voice."""
        return await camera_message(found, thread, text, None, None, {}, {}, voice=True)

    phone_mic.install(
        app, remote, ops, device=device, thread_for=thread_for, body=body, once=once, said=spoken
    )
    # 1.1.60 (phone_scans.py): a 3D scan from the phone (object, room or space), kept encrypted for its conversation.
    scan_service = phone_scans.install(app, store, device=device, once=once, check_thread=thread_for)
    # 1.1.60 (phone_timers.py): a companion's timers as the PC's Ledger tab shows them; a finished one removed.
    phone_timers.install(app, store, device=device, once=once, body=body)
    app.state.background = background
    from bot_shell.static_gzip import StaticGzip

    # Scripts and styles only; no-store and the security headers stay.
    app.add_middleware(StaticGzip)
    return app


def install_desktop(
    app: FastAPI,
    remote: RemoteStore,
    gateway: Gateway,
    phone_app: FastAPI,
    ops: Any,
    *,
    authorize: Callable[[Request], None],
    body: Callable[[Request], Awaitable[dict[str, Any]]],
    link: Any = None,
    link_gateway: Gateway | None = None,
    lan: Any = None,
    relay: Any = None,
) -> None:
    """The desktop Remote access panel. Only the launcher-authenticated PC session can pair.
    link: the private link (private_link.PrivateLink), or None where this host has none; its
    onion listener is link_gateway, by default 127.0.0.1:LINK_PORT. lan: its same Wi-Fi door
    (lan_link.LanLink, W543); by default one beside the link's own files. relay: its relay door
    (relay_link.RelayLink, RELAY); by default one beside the Wi-Fi door's keys."""

    def known_bots() -> set[str]:
        return {b["id"] for b in ops.bots()}

    def view() -> dict[str, Any]:
        # 1.1.68 (PHONECOMP): companions aren't bots here: the Companions group gives a phone every one of them, so
        # neither "Bots it can use" nor a phone's chips name one (a locked one's name never reaches this tab).
        companions = characters.ids(ops.store)
        bots = [b for b in ops.bots() if b["id"] not in companions]
        shown = remote.view({b["id"]: b["name"] for b in bots}, gateway) | {
            "bots": [{"id": b["id"], "name": b["name"]} for b in bots]
        }
        for item in shown["devices"]:
            kept = [(bot, name) for bot, name in zip(item["bots"], item["bot_names"], strict=False) if bot not in companions]
            item["bots"], item["bot_names"] = [bot for bot, _ in kept], [name for _, name in kept]
        screen = getattr(ops, "screen", None)
        if screen is not None:  # Each phone viewing or controlling this PC now (W542).
            states = screen.device_states()
            for item in shown["devices"]:
                item["screen"] = states.get(item["id"])
            shown["share_control"] = screen.shared()  # Only where the screen can be shared (W608).
        shown["lockdown"] = lockdown.active()  # 1.1.21: a listener stopped by lockdown isn't a fault.
        return shown

    @app.get("/api/remote")
    async def remote_view(request: Request) -> dict[str, Any]:
        authorize(request)
        return view()

    @app.post("/api/remote/settings")
    async def remote_settings(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        if not set(data) <= {"enabled", "origin", "computer_name", "share_control"}:
            raise HTTPException(400, "Invalid remote access settings")
        if "share_control" in data:
            # "Share control with this computer" (1.1.14, W608), on its own: kept in this file, as the Wi-Fi
            # door's switch; screen_share reads it live (the next take, or a control's next check).
            if set(data) != {"share_control"} or type(data["share_control"]) is not bool:
                raise HTTPException(400, "Invalid remote access settings")
            with remote.lock:
                remote.data["share_control"] = data["share_control"]
                remote.save()
            return view()
        if "computer_name" in data:
            # The Remote tab's "Name shown on your phone" (1.1.7), on its own or with the rest.
            remote.set_computer_name(data["computer_name"])
            if set(data) == {"computer_name"}:
                return view()
        if data.get("enabled") is True:
            lockdown.refuse("phone")  # Local-only lockdown: no phone listener starts.
        remote.configure(enabled=data.get("enabled"), origin=data.get("origin"))
        if remote.enabled:
            await gateway.start(phone_app)
        else:
            await gateway.stop()
        return view()

    @app.post("/api/remote/listener/retry")
    async def remote_listener_retry(request: Request) -> dict[str, Any]:
        """1.1.21 (iOS, after the owner's "my phone and computer cant connect"): the Remote tab's Retry, when Remote
        access is on and the phone listener isn't running. Starts it now instead of at the next 20-second try; a port
        still busy answers with its reason. Nothing to do when it runs or Remote access is off."""
        authorize(request)
        lockdown.refuse("phone")
        if remote.enabled and not gateway.running:
            await gateway.start(phone_app)
        return view()

    @app.post("/api/remote/pairing")
    async def remote_pairing(request: Request) -> dict[str, Any]:
        authorize(request)
        lockdown.refuse("phone")
        if not gateway.running:
            if not remote.enabled:
                raise i18n.error(StateError, "remote.needs_remote", "Turn on remote access first")
            await gateway.start(phone_app)
        return remote.create_offer()

    @app.post("/api/remote/pairing/cancel")
    async def remote_pairing_cancel(request: Request) -> dict[str, Any]:
        authorize(request)
        remote.cancel_offer()
        return view()

    @app.post("/api/remote/claims/{claim}")
    async def remote_claim(claim: str, request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        remote.decide_claim(
            claim,
            approve=data.get("approve"),
            verification=data.get("verification"),
            name=data.get("name"),
            bots=data.get("bots"),
            capabilities=data.get("capabilities"),
            known_bots=known_bots(),
        )
        return view()

    def permissions_of(device: str) -> tuple[list[str], list[str]] | None:
        """A paired phone's bots and permissions as saved (None: not paired), to tell whether an edit changed them."""
        with remote.lock:
            found = remote.data["devices"].get(device)
            if found is None:
                return None
            return sorted(found.get("bots") or []), sorted(found.get("capabilities") or [])

    @app.post("/api/remote/devices/{device}")
    async def remote_device(device: str, request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        before = permissions_of(device)
        bots, caps = data.get("bots"), data.get("capabilities")
        if isinstance(bots, list) and isinstance(caps, list):
            # 1.1.68 (PHONECOMP): this tab lists no companion, so the characters a phone made or added stay its own while
            # it keeps the Companions group, and go with it: the group off leaves that phone no companion at all.
            companions = characters.ids(ops.store)
            bots = [bot for bot in bots if bot not in companions]
            if "companions" in caps and before is not None:
                bots += [bot for bot in before[0] if bot in companions]
        remote.update_device(
            device,
            name=data.get("name"),
            bots=bots,
            capabilities=caps,
            known_bots=known_bots(),
        )
        lock_view = locks.VIEWS.get(ops.store)
        if lock_view is not None and permissions_of(device) != before:
            # 1.1.67 (PL67-06): its bots or permissions changed: the locked chats it opened close, so a bot taken off
            # it and put back (or a permission) doesn't bring an opening back without the password. A rename keeps them.
            lock_view.close_device(device)
        return view()

    @app.post("/api/remote/devices/{device}/revoke")
    async def remote_revoke(device: str, request: Request) -> dict[str, Any]:
        authorize(request)
        remote.revoke(device)
        return view()

    @app.post("/api/remote/revoke-all")
    async def remote_revoke_all(request: Request) -> dict[str, Any]:
        authorize(request)
        if (await body(request)).get("confirm") is not True:
            raise HTTPException(400, "Confirm revoking every paired phone")
        remote.revoke_all()
        return view()

    @app.post("/api/remote/reset")
    async def remote_reset(request: Request) -> dict[str, Any]:
        authorize(request)
        if (await body(request)).get("confirm") is not True:
            raise HTTPException(400, "Confirm resetting remote access")
        await gateway.stop()
        remote.reset()
        return view()

    # 1.1.21 (W731): the desktop Imagine's "Take a photo with your phone" (phone_camera.py).
    phone_camera.install_desktop(app, remote, ops, authorize=authorize, body=body)
    # 1.2: the indicator's Stop for a phone's live camera in a chat (phone_live_camera.py).
    phone_live_camera.install_desktop(app, remote, ops, authorize=authorize, body=body)
    install_private_link(
        app,
        remote,
        ops,
        authorize=authorize,
        body=body,
        link=link,
        link_gateway=link_gateway,
        lan=lan,
        relay=relay,
    )


def install_private_link(
    app: FastAPI,
    remote: RemoteStore,
    ops: Any,
    *,
    authorize: Callable[[Request], None],
    body: Callable[[Request], Awaitable[dict[str, Any]]],
    link: Any,
    link_gateway: Gateway | None,
    lan: Any = None,
    relay: Any = None,
) -> None:
    """Remote → the private link (no account): nothing starts by itself. On: the onion
    listener (loopback only), then Tor and the onion service in the background (private_link);
    off, Lock & stop and Exit: stop_private_link. The address shows only on this page, never in
    a log, notice or error."""
    if link is None:

        @app.get("/api/remote/private-link")
        async def no_private_link(request: Request) -> dict[str, Any]:
            authorize(request)
            return {"available": False}

        return
    listener = link_gateway or Gateway(
        LINK_PORT,
        options={"limit_concurrency": LINK_CONCURRENCY, "timeout_keep_alive": KEEP_ALIVE_SECONDS},
    )
    from bot_shell import lan_link  # W543: the same Wi-Fi door in front of this listener.

    if lan is None:
        lan = lan_link.beside(remote, link, listener, store=ops.store)
    from bot_shell import relay_link  # RELAY: the relay door, in front of this listener too.

    if relay is None:
        relay = relay_link.beside(remote, link, listener, store=ops.store, lan=lan)
    if lan is not None:
        lan.relay = relay  # One certificate per phone serves both doors (enroll, and its closing).
    doors = [door for door in (lan, relay) if door is not None]
    onion_app = create_remote_app(
        remote, ops, listener="onion", link=link, kept=listener, lan=lan, relay=relay
    )
    # A phone's access or sessions ending closes its kept-alive connections at once.
    earlier = remote.on_revoke

    def revoked(device_id: str | None) -> None:
        try:
            earlier(device_id)
        finally:
            listener.close_device(device_id)

    remote.on_revoke = revoked
    remote.on_claim_end = lambda claim_id: listener.close_device(CLAIM_OWNER + claim_id)
    app.state.private_link = (link, listener)
    app.state.onion_app = onion_app  # The private link's phone app, as phone_app is the tailnet's.
    if lan is not None:  # W543: its switch and state; a device's end closes its LAN connections.
        lan.follow()
        lan_link.install_desktop(app, lan, authorize=authorize, body=body)
        app.state.lan_link = lan
    if relay is not None:  # RELAY: its switch, settings and state; a device's end closes its connections.
        relay.follow()
        relay_link.install_desktop(app, relay, authorize=authorize, body=body)
        app.state.relay_link = relay

    async def doors_ended() -> None:
        """W555: the doors' wish ends with the link's (off, a new address, a failed start), and they and
        their connections close now."""
        for door in doors:
            await door.link_ended()

    # Tor's download on the first "on": its percent for the panel, and its task, so "off" can
    # stop it rather than wait for 22 MB. "seconds": how long the latest one took (timings only).
    download: dict[str, Any] = {"percent": None, "task": None, "seconds": None}
    from bot_shell import private_link  # W575: single onion mode's constants.

    def faster() -> bool:
        """Single onion mode (W575): the person's choice, kept in phone access's own
        file like the Wi-Fi door's switch (no profile change); the default until they choose, or
        while that file can't be read. Never while the switch isn't offered (SHOW_SINGLE)."""
        if not private_link.SHOW_SINGLE:
            return False
        value = remote.data.get("single_onion")
        if remote.load_error or type(value) is not bool:
            return private_link.SINGLE_DEFAULT
        return value

    def link_view() -> dict[str, Any]:
        status = link.status()
        tor = getattr(link, "tor", None)
        percent = download["percent"]
        state = "downloading" if percent is not None else status.get("state", "off")
        # Seconds per stage of the latest start (private_link.PrivateLink.timings), numbers only.
        timings = {
            name: value
            for name, value in (getattr(link, "timings", None) or {}).items()
            if isinstance(name, str) and type(value) in {int, float}
        }
        if download["seconds"] is not None:
            timings["download"] = download["seconds"]
        # While publishing: Tor's descriptor uploads answered of those started (1.1.8), numbers.
        counted = getattr(link, "uploads", None)
        found = counted() if callable(counted) else None
        uploads = (
            {"answered": found[0], "started": found[1]}
            if isinstance(found, tuple)
            and len(found) == 2
            and all(type(n) is int and 0 <= n <= 64 for n in found)
            and found[0] <= found[1]
            else None
        )
        return {
            "available": True,
            "state": "downloading" if percent is not None else status.get("state", "off"),
            "download_percent": percent,  # 0-100 while Tor downloads, otherwise None.
            "progress": int(status.get("progress") or 0),
            "error": status.get("error"),
            "address": link.address,  # Only while on; for this page's QR and copy button.
            # On, and Tor's descriptor uploads have landed: a phone can find this computer now
            # (1.1.8). A link without the flag counts as published once on.
            "published": state == "on" and bool(getattr(link, "published", True)),
            "uploads": uploads if state == "on" else None,
            "timings": timings,
            "listener": f"127.0.0.1:{listener.port}",
            "running": listener.running,
            "tor_installed": bool(tor is not None and (Path(tor) / "tor.exe").is_file()),
            # 1.1.77: the bytes of the newer Tor this version pins, while the link runs on an earlier one; else None.
            "tor_update": tor_bundle.SIZE if state == "on" and getattr(link, "pins", None) in tor_bundle.EARLIER else None,
            # Single onion mode (W575): the setting (None while it isn't offered: no switch), and
            # the mode the running Tor has (None while off or before the service is added).
            "faster": faster() if private_link.SHOW_SINGLE else None,
            "faster_running": getattr(link, "running_single", None),
            "keep_on": keep_on(),  # 1.1.24: the link starts with Foldmate.
            # C3: whole seconds until Keep the private link on tries again after a failure
            # ("Reconnecting"), or None when no try is scheduled.
            "retry_in": None if (due := retry_in()) is None else math.ceil(due),
        }

    # C3: Keep the private link on's tries after a failure: how many in a row, and the clock time
    # (the link's own clock) of the latest one.
    retry: dict[str, Any] = {"tries": 0, "last": None}

    def link_clock() -> float:
        clock = getattr(link, "clock", None)
        return float(clock()) if callable(clock) else time.monotonic()

    def retry_reset() -> None:
        """The person's own switch: the count of tries in a row starts again."""
        retry["tries"], retry["last"] = 0, None

    def retry_in() -> float | None:
        """Seconds until the kept link's next try (0: due now), or None: none is scheduled. Only
        for a link a failure turned off (off, with an error) while Keep the private link on is
        set: never after the person's own Off (no error), in lockdown, while Tor downloads, after
        an error a try can't fix (Tor not installed or not matching its pins, an unreadable saved
        address), or without tor.exe."""
        status = link.status()
        error, failed = status.get("error"), getattr(link, "failed_at", None)
        if (
            not keep_on()
            or lockdown.active()
            or status.get("state") != "off"
            or not error
            or error in private_link.LASTING
            or type(failed) not in {int, float}
            or download["percent"] is not None
        ):
            return None
        tor = getattr(link, "tor", None)
        if tor is not None and not (Path(tor) / private_link.TOR).is_file():
            return None
        since = failed if retry["last"] is None else max(failed, retry["last"])
        delay = LINK_RETRY_SECONDS[min(retry["tries"], len(LINK_RETRY_SECONDS) - 1)]
        return max(0.0, since + delay - link_clock())

    async def heal() -> float | None:
        """C3, from the host's keeper (web.py keep_phone_listener): a kept link a failure turned
        off starts again by itself when its try is due (as the start at launch does: never a
        download). A link on and published for LINK_STEADY_SECONDS resets the count. Returns the
        seconds until the next try, or None."""
        steady = getattr(link, "published_at", None)
        if (
            link.status().get("state") == "on"
            and getattr(link, "published", False) is True
            and type(steady) in {int, float}
            and link_clock() - steady >= LINK_STEADY_SECONDS
        ):
            retry_reset()
        wait = retry_in()
        if wait is None or wait > 0 or switching.locked():
            return wait  # Held by a switch in progress: looked at again soon.
        async with switching:
            if retry_in() != 0:
                return retry_in()
            retry["tries"] += 1
            retry["last"] = link_clock()
            with contextlib.suppress(StateError, lockdown.LockdownError, OSError):
                await turn_on(download_tor=False)
        return retry_in()

    app.state.private_link_heal = heal

    def keep_on() -> bool:
        """Keep the private link on (1.1.24): the person's choice in phone access's own file; off until chosen."""
        return not remote.load_error and remote.data.get("keep_link") is True

    switching = asyncio.Lock()  # One on, off or new at a time.
    app.state.private_link_switching = switching  # stop_private_link waits for it too.

    def stop_fetch() -> None:
        """Tor's download, when one is running, ends now: the "on" waiting for it ends too, and frees the switch."""
        fetching = download["task"]
        if fetching is not None and not fetching.done():
            fetching.cancel()

    app.state.private_link_stop_fetch = stop_fetch

    @app.get("/api/remote/private-link")
    async def private_link_view(request: Request) -> dict[str, Any]:
        authorize(request)
        keep = any(door.keeps_listener() for door in doors)  # W555: a failed Tor keeps the doors.
        if not switching.locked() and link.status().get("state") == "off" and listener.running:
            if not keep:
                await listener.stop()  # Tor failed or ended by itself: its listener ends too.
        return link_view()

    @app.post("/api/remote/private-link")
    async def private_link_set(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        action = data.get("action")
        if set(data) != {"action"} or action not in {"on", "off", "new", "update"}:
            raise HTTPException(400, "Choose on, off or a new address")
        if action == "off":
            stop_fetch()
        async with switching:
            retry_reset()  # C3: the person's own switch.
            if action == "on":
                await turn_on()
            elif action == "update":
                if link_view()["tor_update"] is not None:  # The running tor.exe can't be replaced: off, then on with the new one.
                    await doors_ended()
                    await end_link(link, listener)
                    if failed := await turn_on():
                        raise StateError(failed)  # Said, with the link back on as it was.
            elif action == "off":
                await doors_ended()  # W555: the doors and their connections close now.
                await end_link(link, listener)
            else:
                # A new address: everything paired through the old one ends; the tailnet's stays.
                remote.revoke_via("onion")
                await doors_ended()  # W555: as "off".
                await end_link(link, listener)
                await link.new_address()
        return link_view()

    async def turn_on(download_tor: bool = True) -> str | None:
        """The link on (the panel's switch, Keep the private link on, and the start at launch): Tor (fetched on the
        first start when ``download_tor``), the loopback listener, then the onion service. The caller holds
        ``switching``.

        1.1.77: a Foldmate update can pin a newer Tor than the one in place. The person's own switch fetches it. At
        launch nothing is fetched: the link starts with the one it has, checked against its own pins, so a phone away
        from home still gets through, and Remote offers the newer one. The same when it can't be fetched; why is
        returned then."""
        lockdown.refuse("phone")  # Local-only lockdown: the link stays off.
        tor, failed = getattr(link, "tor", None), None
        if tor is not None and not await asyncio.to_thread(tor_bundle.installed, Path(tor)):
            pins = await asyncio.to_thread(tor_bundle.earlier, Path(tor))
            if pins is None and not download_tor:
                raise i18n.error(
                    StateError,
                    "remote.tor_missing",
                    "Tor isn't installed yet, so the private link stays off.",
                )
            if download_tor:
                try:
                    await fetch_tor(Path(tor))
                    pins = tor_bundle.FILES
                except OSError as exc:
                    failed = str(exc)
                    if pins is None:
                        raise StateError(failed) from None
            link.pins = pins
        elif tor is not None:
            link.pins = tor_bundle.FILES  # A stopped download can still have finished installing: not the earlier pins.
        # The listener first, so Tor's first connection finds it; loopback only.
        await listener.start(onion_app)
        link.single = faster()  # W575: the mode this start uses.
        try:
            link.begin(listener.port)
        except OSError as exc:
            await doors_ended()  # W555: nothing is wanted now.
            await listener.stop()
            raise StateError(str(exc)) from None
        for door in doors:
            door.link_wanted = True  # W555: the doors serve while Tor starts.
            door.wake()  # W543, RELAY: their switches on, the doors follow the link.
        return failed

    async def fetch_tor(tor: Path) -> None:
        """The pinned Tor Expert Bundle, checked against its pins before anything is kept (bot_shell/tor_bundle.py).
        The panel's refresh shows "downloading" and the percent meanwhile; Off stops it (StateError). Raises OSError
        when it couldn't be fetched."""

        def downloaded(percent: int) -> None:
            download["percent"] = percent

        download["percent"], download["seconds"] = 0, None
        fetching = asyncio.ensure_future(tor_bundle.fetch(tor, progress=downloaded))
        download["task"] = fetching
        began = time.monotonic()
        try:
            await fetching
            download["seconds"] = round(time.monotonic() - began, 2)
        except asyncio.CancelledError:
            current = asyncio.current_task()
            if not fetching.cancelled() or (current and current.cancelling()):
                raise  # This request itself was cancelled.
            raise i18n.error(
                StateError,
                "remote.tor_stopped",
                "Tor's download was stopped, so the private link stays off.",
            ) from None
        finally:
            download["percent"] = download["task"] = None

    @app.post("/api/remote/private-link/keep")
    async def private_link_keep(request: Request) -> dict[str, Any]:
        """Keep the private link on (1.1.24): saved at once. On also turns the link on now (Tor fetched on the first
        start, as the panel's switch does); off only stops remembering."""
        authorize(request)
        data = await body(request)
        if set(data) != {"on"} or type(data["on"]) is not bool:
            raise HTTPException(400, "Choose keep on or off")
        async with switching:
            retry_reset()  # C3: the person's own switch.
            if data["on"] and link.status().get("state") not in {"starting", "on"}:
                await turn_on()
            with remote.lock:
                remote.data["keep_link"] = data["on"]
                remote.save()
        return link_view()

    async def autostart() -> None:
        """At launch (web.py's lifespan): the kept link starts by itself, only with Tor already installed and
        lockdown off. Its error shows in Remote as any start's does."""
        if not keep_on() or lockdown.active():
            return
        async with switching:
            if link.status().get("state") in {"starting", "on"}:
                return
            with contextlib.suppress(StateError, lockdown.LockdownError, OSError):
                await turn_on(download_tor=False)

    app.state.private_link_autostart = autostart

    @app.post("/api/remote/private-link/pairing")
    async def private_link_pairing(request: Request) -> dict[str, Any]:
        authorize(request)
        lockdown.refuse("phone")
        address = link.address
        if address is None or not listener.running:
            raise i18n.error(StateError, "remote.private_link_first", "Turn on the private link first")
        offer = remote.create_offer("onion", address)
        return offer | {"address": address}


async def stop_private_link(app: Any) -> None:
    """Lock & stop, Exit and the host's shutdown: Tor and the onion service end, then its
    listener. It waits for a switch the panel has in progress, so one landing mid-"on" can't race
    the listener's start (Inspector's D). A Tor download in progress ends first (1.1.77), so
    Exit never waits for it. Safe to call again, and on a host without a private
    link."""
    state = getattr(app, "state", None)
    # W543, RELAY: the same Wi-Fi door and the relay door in front of the link end first.
    for door in (getattr(state, "relay_link", None), getattr(state, "lan_link", None)):
        if door is None:
            continue
        with contextlib.suppress(Exception):
            await door.link_ended()  # W555: the link's wish ends too (lockdown, Lock & stop).
        with contextlib.suppress(Exception):
            await door.stop()
    pair = getattr(state, "private_link", None)
    if not pair:
        return
    stop_fetch = getattr(state, "private_link_stop_fetch", None)
    if callable(stop_fetch):
        stop_fetch()
    switching = getattr(state, "private_link_switching", None)
    async with switching if switching is not None else contextlib.nullcontext():
        await end_link(*pair)


async def end_link(link: Any, listener: Any) -> None:
    """The panel's off and new address (holding its switch) and stop_private_link."""
    try:
        await link.stop()
    except Exception:  # noqa: S110 -- never keeps the other stops from running (Inspector)
        pass  # Tor's job is killed at exit anyway.
    finally:
        await listener.stop()
