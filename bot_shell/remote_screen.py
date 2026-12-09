"""The paired phone's view and control of this PC's screen (1.1.8, W542): its routes on each way in
(create_remote_app installs them), over the controller in screen_share.py.

  GET  /api/screen/state     Displays, whether the screen can be seen now and why not, who holds
                             control, the agent's work and hand-overs in this phone's chats.  screen
  GET  /api/screen/stream    One long response of messages (screen_share.message): a key frame,
                             the changed tiles, crisp refreshes, the pointer, state, pings. screen
  GET  /api/screen/frame     One whole picture now (image/jpeg), for a client without the stream.
                             X-Frame-Seq, X-Frame-Width/Height, X-Native-Width/Height, X-Display.
                                                                                           screen
  POST /api/screen/ack       {"seq": n}: the phone drew up to n (its window opens again).  screen
                             With "key": true, its next video message is a key frame (VIDEO-1111).
  POST /api/screen/control   {"take": true}: take control.                         screen_control
                             {"take": false}: hand it back; with "done": a hand-over card's id,
                             that card's Done too (screen_control or approve), and "note": the
                             person's words for the agent (kept only with send).
  POST /api/screen/input     One input from the phone holding control; "ack" may ride with it.
                             "type" (1.1.11): "items", texts and combos typed in order.
                                                                                   screen_control

Every POST needs the session's CSRF token and an X-Request-ID. Inputs and acks are deduplicated
in memory only: the durable request records keep a digest of each payload, and typed text is never
kept, hashed or logged. Nothing here stores a picture.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response, StreamingResponse
from starlette.background import BackgroundTask

from bot_shell import hidden_chars, locks, screen_capture
from bot_shell.remote_access import REQUEST_ID, RemoteError, RemoteStore
from bot_shell.screen_share import (
    DONE_NOTE,
    INPUT_FEATURES,
    MEDIA_TYPE,
    NO_CARD,
    TYPE,
    ScreenShare,
    refused,
)
from bot_shell.store import StateError

CARD = re.compile(r"[a-f0-9]{32}")  # A call's id (store.Store.identifier).
INPUT_KEYS = frozenset(
    {"frame", "kind", "x", "y", "x2", "y2", "dx", "dy", "fine", "text", "keys", "items", "ack"}
)
HAND_OVER = "desktop_hand_over"  # desktop_service.HAND_OVER


def hand_overs(store: Any) -> dict[str, list[str]]:
    """The hand-over cards waiting now, by conversation (their call ids only)."""
    with store.db() as db:
        rows = db.execute(
            "SELECT thread_id, id FROM calls WHERE state='pending' AND tool=? AND expires>? "
            "ORDER BY created LIMIT 64",
            (HAND_OVER, time.time()),
        ).fetchall()
    found: dict[str, list[str]] = {}
    for thread, call in rows:
        found.setdefault(str(thread), []).append(str(call))
    return found


def install(
    app: FastAPI,
    remote: RemoteStore,
    ops: Any,
    *,
    device: Callable[..., dict[str, Any]],
    thread_for: Callable[..., dict[str, Any]],
    on_phone: Callable[[dict[str, Any], list[dict[str, Any]]], list[dict[str, Any]]],
    body: Callable[[Request], Awaitable[dict[str, Any]]],
) -> None:
    screen: ScreenShare | None = getattr(ops, "screen", None)
    if screen is None:
        return
    # The private link's same-Wi-Fi door (lan_link.LanLink, remote_web sets it), or None. A connection
    # its forwarder opened (lan.near: the socket itself, never a header or anything the phone sends)
    # gets the door's cap, window, tick and ladder (screen_capture.DOOR, W572); every other one Tor's.
    lan = getattr(app.state, "lan_door", None)
    store = ops.store

    def allowed(device_id: str, capability: str) -> bool:
        """Read live from the trust in memory: a permission removed ends sharing at once."""
        found = remote.data["devices"].get(device_id)
        return isinstance(found, dict) and capability in (found.get("capabilities") or [])

    screen.allowed = allowed
    # "Share control with this computer" (1.1.14, W608): off until the person turns it on, and while the file
    # can't be read.
    screen.shared = lambda: remote.data.get("share_control") is True and not remote.load_error
    earlier = remote.on_revoke
    host: dict[str, asyncio.AbstractEventLoop | None] = {"loop": None}

    def revoked(device_id: str | None) -> None:
        """Revoke, sign-out, Unpair or remote access off: its view and control end, on the host's
        loop (a revoke may come from another thread)."""
        try:
            earlier(device_id)
        finally:
            loop = host["loop"]
            try:
                running = asyncio.get_running_loop()
            except RuntimeError:
                running = None
            if loop is not None and running is not loop and not loop.is_closed():
                loop.call_soon_threadsafe(screen.end_device, device_id)
            else:
                screen.end_device(device_id)

    remote.on_revoke = revoked

    def number(request: Request, name: str, default: int | None, low: int, high: int) -> int | None:
        value = request.query_params.get(name)
        if value is None:
            return default
        if not value.isdigit() or not low <= int(value) <= high:
            raise HTTPException(400, f"Invalid {name}")
        return int(value)

    def door(request: Request) -> bool:
        return lan is not None and lan.near(request.scope.get("client")) is not None

    def width(request: Request) -> int:
        """The picture's max_w: 320..2560 asked on any way in, clamped to this connection's cap
        (never refused above it, so a phone that moves from the door to Tor keeps working)."""
        asked = number(request, "max_w", 1280, 320, screen_capture.MAX_WIDTH) or 1280
        cap = screen_capture.DOOR.max_width if door(request) else screen_capture.TOR_MAX_WIDTH
        return min(int(asked), cap)

    def seen(found: dict[str, Any]) -> dict[str, Any]:
        host["loop"] = asyncio.get_running_loop()
        return found

    def request_id(request: Request) -> str:
        found = request.headers.get("x-request-id") or ""
        if not REQUEST_ID.fullmatch(found):
            raise RemoteError(400, "This phone request is missing its request ID", "request_id")
        return found

    def offered(request: Request, device_id: str, offer: dict[str, Any] | None) -> dict[str, Any]:
        """GET /api/screen/state's offers for this way in: "type" (W584), "video" while this PC can encode
        (VIDEO-1111; ``offer``, None when the screen can't be seen) and "audio" where it can send its sound
        (W571, W585). A 1.1.11+ phone's stream state messages carry the same (1.1.12, W588)."""
        return {
            # Typing as one batch (1.1.11, W584): its limits. A PC without it has no "type".
            "type": dict(TYPE),
            # H.264 video (VIDEO-1111, 1.1.11): only while this PC can encode; else the tiles, as before.
            **({"video": screen.video_state(offer, door(request))} if offer else {}),
            # This PC's sound (W571, screen_audio.py): no "audio" where it can't send it.
            **(audio.offer(request, device_id) if (audio := getattr(screen, "audio", None)) else {}),
        }

    def visible(found: dict[str, Any]) -> set[str]:
        return {
            str(row["id"])
            for row in on_phone(found, ops.threads())
            if not locks.device_closed(store, str(found["id"]), str(row["id"]))  # 1.1.67: this phone's own openings.
        }

    @app.get("/api/screen/state")
    async def screen_state(request: Request) -> dict[str, Any]:
        """Whether this phone can see the screen now, and why not as a fixed code; the displays;
        who holds control; the agent's work in this phone's chats (never another bot's)."""
        found = device(request, "screen")
        reason = screen.problem(found["id"])
        if reason is None and screen.clock() < screen.stopped_until:
            reason = "stopped_on_pc"
        displays: list[dict[str, Any]] = []
        offer: dict[str, Any] | None = None
        if reason is None:
            try:
                state, offer = await screen.state_and_offer()
            except StateError:
                state, reason = {}, "unavailable"
            displays = [
                {"index": n, "rect": item["rect"], "primary": item["primary"]}
                for n, item in enumerate(state.get("displays") or [])
                if isinstance(item, dict)
            ]
            desktop = state.get("desktop")
            if reason is None and desktop != "Default":
                locked = desktop == "Screen-saver" or state.get("locked") is not False
                reason = "pc_locked" if locked else "secure_desktop"
        mine = visible(found)
        waiting = hand_overs(store)
        acting = set(ops.desktop_acting()) if hasattr(ops, "desktop_acting") else set()
        held = set(ops.desktop_phone_waits()) if hasattr(ops, "desktop_phone_waits") else set()
        caps = set(found["capabilities"])
        offers = offered(request, found["id"], offer if reason is None else None)
        return {
            "available": reason is None,
            "reason": reason,
            "displays": displays,
            # What the PC takes beyond taps, keys and drags (W559): an older phone ignores it.
            "inputs": list(INPUT_FEATURES),
            # Typing (W584), video (VIDEO-1111) and sound (W571, W585): offered(), as the stream's states say.
            "type": offers["type"],
            **({"video": offers["video"]} if "video" in offers else {}),
            **screen.status(found["id"]),
            **({"audio": offers["audio"]} if "audio" in offers else {}),
            "may_control": "screen_control" in caps,
            # Control shared with the PC (W608): the person there keeps using it, and Esc there takes it back.
            "share_control": screen.shared(),
            "agent": {
                # Foldmate is working on this PC; which chat only if it is one of this phone's.
                "working": bool(acting),
                "threads": sorted(acting & mine),
                "waiting_for_phone": sorted(held & mine),
            },
            "hand_overs": [
                {"thread": thread, "id": call}
                for thread, calls in sorted(waiting.items())
                if thread in mine
                for call in calls
            ],
            # The widest picture this connection gets (W572): the phone asks min(wanted, max_w).
            "max_w": screen_capture.DOOR.max_width if door(request) else screen_capture.TOR_MAX_WIDTH,
        }

    @app.get("/api/screen/stream")
    async def screen_stream(request: Request) -> StreamingResponse:
        found = seen(device(request, "screen"))
        max_width = width(request)
        display = number(request, "display", None, 0, 7)
        # Updates and KB in flight unacknowledged (tuning and the bench; the PC's own otherwise),
        # and copy=0: a client that can't draw CopyRect copies gets the tiles instead. All read
        # before the viewer opens, so a refused request leaves none behind.
        window = number(request, "window", None, 1, 8)
        window_kb = number(request, "window_kb", None, 64, 1024)
        copies = number(request, "copy", 1, 0, 1) == 1
        # codec=h264 (VIDEO-1111): video when this PC can encode, else tiles; any other value is tiles,
        # never an error. Without it the stream is exactly 1.1.10's.
        codec = request.query_params.get("codec")
        viewer = screen.open(found["id"], found["name"], max_width, display)
        if codec is not None:
            viewer.codec_asked = codec if codec == "h264" else "jpeg"
            # A phone that names a codec (1.1.11+) hears GET /api/screen/state's offers in each state message
            # too (1.1.12, W588); without one, the stream stays 1.1.10's byte for byte.
            device_id = found["id"]
            viewer.offers = lambda offer: offered(request, device_id, offer)
        if door(request):  # The door's window; an explicit window or window_kb still wins.
            viewer.door = True
            viewer.window_updates, viewer.window_bytes = screen_capture.DOOR.window
            viewer.rate = screen_capture.VIDEO_DOOR
            viewer.kbps = viewer.rate.kbps
        if window is not None:
            viewer.window_updates = window
        elif codec == "h264":  # Video's own window while it runs (1.1.12, W592: screen_capture.VideoRate).
            viewer.video_window = True
        if window_kb is not None:
            viewer.window_bytes = window_kb * 1024
        viewer.copies = copies

        async def ended() -> None:  # Async, so it runs on the loop's thread (a plain function goes to a worker thread).
            screen.end_viewer(viewer, "viewer_closed")

        return StreamingResponse(
            screen.stream(viewer),
            media_type=MEDIA_TYPE,
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
            # A phone gone before the stream started (Starlette then never starts it, so its own end never runs):
            # the viewer ends with the response all the same (W595). After a stream that ran, it has ended already.
            background=BackgroundTask(ended),
        )

    @app.get("/api/screen/frame")
    async def screen_frame(request: Request) -> Response:
        found = device(request, "screen")
        max_width = width(request)
        display = number(request, "display", None, 0, 7)
        data, shot = await screen.snapshot(found["id"], max_width, display)
        return Response(
            data,
            media_type="image/jpeg",
            headers={
                "Cache-Control": "no-store",
                "X-Frame-Seq": str(shot.seq),
                "X-Frame-Width": str(shot.size[0]),
                "X-Frame-Height": str(shot.size[1]),
                "X-Native-Width": str(shot.region[2]),
                "X-Native-Height": str(shot.region[3]),
                "X-Display": str(shot.display),
            },
        )

    @app.post("/api/screen/ack")
    async def screen_ack(request: Request) -> dict[str, Any]:
        found = device(request, "screen")
        request_id(request)
        data = await body(request)
        if set(data) not in ({"seq"}, {"seq", "key"}) or type(data.get("key", False)) is not bool:
            raise HTTPException(400, "Send the last update drawn")
        unacked = screen.ack(found["id"], data["seq"])
        if data.get("key") is True:  # A video key frame next (at most one a second).
            screen.ask_key(found["id"])
        return {"unacked": unacked}

    @app.post("/api/screen/control")
    async def screen_control(request: Request) -> dict[str, Any]:
        found = seen(device(request, "screen"))
        request_id(request)
        data = await body(request)
        take = data.get("take")
        if type(take) is not bool or not set(data) <= {"take", "done", "note"}:
            raise HTTPException(400, "Choose take or hand back")
        caps = set(found["capabilities"])
        if take:
            if set(data) != {"take"}:
                raise HTTPException(400, "Choose take or hand back")
            if "screen_control" not in caps:
                device(request, "screen_control")  # Its refusal, in the permission's words.
            return await screen.take(found["id"], found["name"])
        if "screen_control" in caps:
            screen.release(found["id"], "released")
        card = data.get("done")
        if card is None:
            if "note" in data:
                raise HTTPException(400, "A note goes with Done")
            if "screen_control" not in caps:
                device(request, "screen_control")
            return screen.status(found["id"])
        if not {"screen_control", "approve"} & caps:
            device(request, "screen_control")
        if not isinstance(card, str) or not CARD.fullmatch(card):
            raise HTTPException(400, "Choose the hand-over to finish")
        note = data.get("note")
        if note is not None and (
            not isinstance(note, str)
            or len(note.strip()) > DONE_NOTE
            or not note.strip().isprintable()
            or hidden_chars.PATTERN.search(note)
        ):
            raise HTTPException(400, f"Keep the note to {DONE_NOTE} plain characters")
        thread = next(
            (thread for thread, calls in hand_overs(store).items() if card in calls), None
        )
        if thread is None:
            raise refused(409, "no_card", NO_CARD)
        thread_for(found, thread)  # Another bot's chat answers 404; a locked one 423.
        # The person's words go to the model, so only from a phone that may send messages.
        said = note.strip() if isinstance(note, str) and note.strip() and "send" in caps else None
        remote.use_approval("desktop", thread, card)
        try:
            decided = await ops.screen_done(thread, card, said)
        except (StateError, HTTPException):
            remote.release_approval("desktop", thread, card)
            raise
        ops.note(thread, f"Done from the paired phone “{found['name']}”.")
        return screen.status(found["id"]) | {
            "done": card,
            "outcome": str(decided.get("outcome") or "approved"),
            "note_sent": said is not None,
        }

    @app.post("/api/screen/input")
    async def screen_input(request: Request) -> dict[str, Any]:
        found = device(request, "screen_control")
        identifier = request_id(request)
        data = await body(request)
        # A drop (button_up) needs no picture: it is never refused for one (1.1.10).
        drop = data.get("kind") == "button_up"
        if not set(data) <= INPUT_KEYS or "kind" not in data or ("frame" not in data and not drop):
            raise HTTPException(400, "Send one input with the picture it is for")
        try:
            return await screen.input(found["id"], identifier, data)
        finally:
            data.clear()  # The typed text goes with the request, nowhere else.
