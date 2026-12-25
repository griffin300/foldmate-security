"""The paired phone's control of this PC's session (1.1.8, the owner's OK, 2026-10-31).

"Full level control of the PC's Foldmate session in remote", and the phone's own chat on this
PC's model. Every path is client-neutral, so a paired Foldmate desktop can use the same API later.
create_remote_app installs these on each way in (install()); the desktop's indicator and its Stop
come from install_desktop().

  GET  /api/wait                        One long poll per device: the open chat, the home list's
                                        markers (status=1) and its /api/infer job.        view
  POST /api/threads/{t}/thinking        A chat's own thinking level (chat_thinking.py).   send
  POST /api/threads/{t}/approval-mode   A chat's approval mode, the person's tap.         send
  POST /api/threads/{t}/queue/steer     A queued message joins the running reply.          send
  GET  /api/threads/{t}/compaction      Compact now's state: numbers and flags only.      view
  POST /api/threads/{t}/compact         Compact now, the PC's own (compact_web.Panel).     send
  GET  /api/models                      Installed chat models: names, sizes, fit.          send
  POST /api/model/load                  Load one, through the chat bar picker's path.      send
  POST /api/infer                       The phone's chat on this PC's model.          model_use
  GET  /api/infer/{job}, POST /api/infer/{job}/stop                                   model_use

/api/infer stores nothing on the PC: no chat, no log, no request record (remote_access's durable
records hash their payload, so infer keeps its request ID in memory only), and the prompt is never
written anywhere. Its job lives in memory (Jobs). The PC adds nothing of its own to the prompt:
no system prompt, memory, tool, bot or bar instructions; only the model's own chat template (and a
template without tool support gets the client's own tools written in, prompted_tools.py) and the
thinking switch. It runs through LocalModel.complete unchanged (assist.ChosenView, the chat bar's
view), so streaming, the thinking level and the reasoning-only fallback are the PC chat's own.
The model's tool calls are returned to the client and never run here: no Router, store or
manager turn is involved. The PC's own work comes first: a PC request that needs the model while
a phone job holds it stops that job ("preempted"), and a phone job never waits in a queue.

Photos (INFER-IMAGE-1111, 1.1.12): the newest user message may carry up to MAX_IMAGES JPEG or PNG
photos, checked from their bytes and headers (never decoded into pixels here) and sent to the
loaded model as image_url parts after the text, in order. Only a model GET /api/model reports as
seeing takes them; they are held in memory only, as the text is, and never written anywhere.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import json
import re
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from bot_shell import approval_modes, chat_thinking, control_marks, i18n, locks, reasoning
from bot_shell.remote_access import REQUEST_ID, RemoteError, RemoteStore, canonical
from bot_shell.store import StateError

# ---- the long poll ---------------------------------------------------------------------------
WAIT_SECONDS = 25  # The longest wait; each one holds one of the link's 32 connections.
WAIT_TICK = 1.0  # Locks, approvals, new events and revokes are seen within this.
WAIT_COALESCE = 0.25  # At least this long between two reads for one device while a reply streams.
THREAD_ID = re.compile(r"[a-f0-9]{32}")
CURSOR = re.compile(r"[a-f0-9]{16}")
# Ticks every second while a turn runs; the phone counts it itself (it never wakes a wait).
VOLATILE = ("elapsed_seconds",)

# ---- /api/infer ------------------------------------------------------------------------------
INFER_LIMIT = 512 * 1024  # The request body (the lead's OK, Q5).
INFER_MESSAGES = 400
INFER_SYSTEM = 16000
INFER_MAX_TOKENS = 32768
INFER_TOKENS = 4096  # max_tokens when the request names none.
TOOLS = 32
TOOL_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
CALL_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
TOOL_DESCRIPTION = 4000
TOOL_SCHEMA = 16384
TOOLS_TOTAL = 65536
CALLS = 8  # Tool calls returned per reply.
CALL_ARGUMENTS = 16384
TEXT_LIMIT = 65536 - 64  # The job's reasoning, its tail (as the PC's live view keeps it).
JOB_SECONDS = 1800  # LocalModel's own request timeout: a job never outlives it.
JOB_ABANDON = 300  # A running job its device hasn't read for this long is stopped.
JOB_KEEP = 600  # A finished job its device hasn't read is kept this long.
# A failed reply's kind (manager.failure) as the code the phone words itself.
FAILURES = {
    "context": "context_full",
    "loading": "model_loading",
    "memory": "out_of_memory",
    "stopped": "model_gone",
    "timeout": "timeout",
}
# Why a running job was stopped: the job's code. None: the phone's own Stop.
STOPS = {"stopped": None, "pc": "stopped_on_pc", "preempted": "preempted", "abandoned": "abandoned"}

QUITTING = i18n.fixed(
    i18n.text("phone.pc_closing", "Foldmate on the PC has quit or is quitting. Open it on the PC.")
)
# Each refusal's key and plain English (an older phone shows the English for a code it doesn't
# know): the catalog collects them (scripts/i18n_check.py).
PC_BUSY = i18n.text(
    "phone.pc_busy", "This computer's model is busy with another reply. Try again when it finishes."
)
NO_MODEL = i18n.text("phone.no_model", "No model is loaded on your computer. Load one first.")
MODEL_LOADING = i18n.text(
    "phone.model_loading", "A model is loading on your computer. Try again in a moment."
)
JOB_RUNNING = i18n.text(
    "phone.job_running", "Your phone's last reply is still being written. Stop it first."
)
JOB_UNKNOWN = i18n.text("phone.job_unknown", "That reply is no longer on your computer.")
THINKING_UNAVAILABLE = i18n.text(
    "phone.thinking_unavailable", "The loaded model doesn't offer that thinking level."
)

# ---- photos in /api/infer (INFER-IMAGE-1111, 1.1.12; the lead's decisions) --------------------
# The body when it carries photos. Without any, or once its photos' data is set aside, it keeps
# INFER_LIMIT (remote_web reads at most this much, then text_over()).
INFER_IMAGE_LIMIT = 8 * 1024 * 1024
MAX_IMAGES = 4  # In one request, all on its newest user message.
MAX_IMAGE_BYTES = 1536 * 1024  # One photo, decoded (1,572,864 bytes).
MAX_IMAGE_SIDE = 2048  # Pixels on the long side, read from the header.
MAX_IMAGE_PIXELS = 4_000_000  # Width times height, from the header.
# Each type's magic bytes: JPEG's SOI and the next marker's FF; PNG's whole signature.
IMAGE_MAGIC = {"image/jpeg": b"\xff\xd8\xff", "image/png": b"\x89PNG\r\n\x1a\n"}
# The JPEG frame headers (SOF0-SOF15) that give a size: not DHT (C4), JPG (C8) or DAC (CC).
JPEG_FRAMES = frozenset(range(0xC0, 0xD0)) - {0xC4, 0xC8, 0xCC}
IMAGE_UNSUPPORTED = i18n.text(
    "phone.infer_image_unsupported",
    "Your computer's model can't see photos. Load one that can, or send without the photo.",
)
IMAGE_BAD = i18n.text(
    "phone.infer_image_bad",
    "Your computer couldn't read this photo. Send a JPEG or PNG photo, or send without it.",
)
IMAGE_TOO_LARGE = i18n.text(
    "phone.infer_image_too_large",
    "This photo is too large for your computer's model. Send at most {max_images} photos, each up to {max_side} pixels on its longest side and {max_bytes} bytes.",
    max_images=MAX_IMAGES,
    max_side=MAX_IMAGE_SIDE,
    max_bytes=MAX_IMAGE_BYTES,
)


def infer_images() -> dict[str, Any]:
    """GET /api/session's features.infer_images: what /api/infer takes, whatever is loaded."""
    return {
        "types": list(IMAGE_MAGIC),
        "max_images": MAX_IMAGES,
        "max_bytes": MAX_IMAGE_BYTES,
        "max_side": MAX_IMAGE_SIDE,
    }


CONTEXT_MARGIN = 64  # Tokens kept free past the reply.
CONTEXT_FLOOR = 1024  # Less room than this (or than max_tokens) for the reply: too long.


def context_full(tokens: int, capacity: int) -> RemoteError:
    """The conversation doesn't fit the loaded model's window with room for a reply: the phone
    cuts its history (GET /api/model's capacity) and asks again."""
    said = i18n.text(
        "phone.context_full",
        "This chat is too long for the loaded model ({tokens} of {capacity} tokens). Shorten it and try again.",
        tokens=tokens,
        capacity=capacity,
    )
    return coded(409, "context_full", said)


def coded(status: int, code: str, said: i18n.Text) -> RemoteError:
    """A refusal with its code, its key and its plain English (an older phone shows the English)."""
    error = RemoteError(status, said.text, code)
    error.key, error.vars = said.key, dict(said.vars)  # type: ignore[attr-defined]
    return error


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode()).hexdigest()[:16]


def steady(value: Any) -> Any:
    """What the cursor is taken over: the answer without the fields that tick by themselves."""
    if isinstance(value, dict):
        return {key: steady(item) for key, item in value.items() if key not in VOLATILE}
    if isinstance(value, list):
        return [steady(item) for item in value]
    return value


class Signal:
    """Wakes waiting long polls when a job changes (as manager.LiveSignal does for replies)."""

    def __init__(self) -> None:
        self.version = 0
        self.changed = asyncio.Event()

    def bump(self) -> None:
        self.version += 1
        changed, self.changed = self.changed, asyncio.Event()
        changed.set()

    async def wait(self, seen: int, seconds: float) -> int:
        if self.version == seen:
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(seconds):
                    await self.changed.wait()
        return self.version


# ---- jobs ------------------------------------------------------------------------------------
@dataclass
class Job:
    id: str
    device: str
    name: str  # The device's name, for the PC's "a phone is using your model".
    request: str  # Its X-Request-ID and the request's digest: a retry gets the same job.
    fingerprint: str
    started: float
    read: float
    since: float = field(default_factory=time.time)
    state: str = "running"
    text: str = ""
    reasoning: str = ""
    thinking: bool = False
    finish: str | None = None
    code: str | None = None
    stats: dict[str, Any] = field(default_factory=dict)
    tool_calls: list[dict[str, Any]] | None = None
    fallback: bool = False
    first: float | None = None
    ended: float | None = None
    why: str | None = None  # The stop's reason, set before the cancel.
    delivered: str | None = None  # The cursor of the wait answer that carried it finished.
    task: asyncio.Future[Any] | None = None


class Jobs:
    """The phones' /api/infer jobs, in memory only: one per device, shared by both ways in. A
    running job its device hasn't read for JOB_ABANDON seconds is stopped; a finished one goes once
    its device has read it, or JOB_KEEP seconds after it ended. A revoked device's job, or one whose
    device no longer has model_use, is stopped at once (install's on_revoke, and the sweep)."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.jobs: dict[str, Job] = {}
        self.starting: set[str] = set()  # Devices whose job is being admitted (no await race).
        self.signal = Signal()
        self.allowed: Callable[[str], bool] = lambda _device: True
        self.track: Callable[[asyncio.Task[Any]], None] = lambda _task: None
        self.sweeper: asyncio.Task[None] | None = None

    def get(self, device: str) -> Job | None:
        return self.jobs.get(device)

    def running(self) -> bool:
        return any(job.state == "running" for job in self.jobs.values()) or bool(self.starting)

    def in_use(self) -> list[dict[str, Any]]:
        """The PC's indicator: which phone uses the model now, never what it asked."""
        return [
            {"job": job.id, "device": job.name, "since": job.since}
            for job in self.jobs.values()
            if job.state == "running"
        ]

    def stop(self, job: Job, why: str) -> bool:
        if job.state != "running" or job.task is None:
            return False
        job.why = job.why or why
        job.task.cancel()
        return True

    def stop_id(self, identifier: Any, why: str) -> bool:
        job = next((j for j in self.jobs.values() if j.id == identifier), None)
        return job is not None and self.stop(job, why)

    def end_device(self, device: str | None) -> None:
        """Revoked, signed out or unpaired (None: every device): its job stops and goes."""
        for key, job in list(self.jobs.items()):
            if device is None or key == device:
                self.stop(job, "revoked")
                self.jobs.pop(key, None)
        self.signal.bump()

    def drop(self, job: Job) -> None:
        if self.jobs.get(job.device) is job and job.state == "done":
            self.jobs.pop(job.device, None)

    def sweep(self) -> None:
        now = self.clock()
        for key, job in list(self.jobs.items()):
            if job.state == "running":
                if not self.allowed(key):
                    self.stop(job, "revoked")
                    self.jobs.pop(key, None)
                elif now - job.read > JOB_ABANDON:
                    self.stop(job, "abandoned")
            elif job.ended is not None and now - job.ended > JOB_KEEP:
                self.jobs.pop(key, None)

    async def sweeping(self) -> None:
        try:
            while self.jobs or self.starting:
                self.sweep()
                await asyncio.sleep(1)
        finally:
            self.sweeper = None

    def watch(self) -> None:
        if self.sweeper is None or self.sweeper.done():
            self.sweeper = asyncio.ensure_future(self.sweeping())
            self.track(self.sweeper)

    def view(self, job: Job) -> dict[str, Any]:
        """A job as the phone gets it: its text and thinking, never anything of the prompt."""
        shown: dict[str, Any] = {
            "id": job.id,
            "state": job.state,
            "done": job.state == "done",
            "text": job.text,
            "reasoning": job.reasoning,
            "thinking": job.thinking,
            "finish": job.finish,
            "stats": dict(job.stats),
        }
        if job.code is not None:
            shown["code"] = job.code
        if job.tool_calls:
            shown["tool_calls"] = [dict(call) for call in job.tool_calls]
        if job.fallback:
            shown["reasoning_only"] = True  # No answer came: the text is the thinking's end.
        return shown


async def take_model(inference: Any, cost: int) -> Callable[[], None] | None:
    """The PC's model for one phone job, now or never (no queue), as a skill draft takes it
    (web.py skill_draft_reply): a shared slot when requests at once is on and this one fits now,
    else the exclusive hold while nothing at all runs or waits. Nothing awaits between the check
    and the hold (both take their fast path), so no other request can come between. Returns the
    release, or None when the model is busy."""
    gate = getattr(inference, "gate", None)
    lock = inference.lock
    if gate is not None and gate.shared():
        if not inference.free() or not gate.fits(cost):
            return None
        ticket = await gate.enter(cost, priority="chat")
        return lambda: gate.finish(ticket)
    if inference.busy() or lock.waiting or (gate is not None and gate.waiters):
        return None
    await lock.acquire()
    return lock.release


# ---- the request ---------------------------------------------------------------------------
def tool_calls_in(value: Any, where: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not 1 <= len(value) <= CALLS:
        raise HTTPException(400, f"{where}: at most {CALLS} tool calls")
    calls = []
    for call in value:
        if (
            not isinstance(call, dict)
            or set(call) != {"id", "name", "arguments"}
            or not isinstance(call["id"], str)
            or not CALL_ID.fullmatch(call["id"])
            or not isinstance(call["name"], str)
            or not TOOL_NAME.fullmatch(call["name"])
            or not isinstance(call["arguments"], str)
            or len(call["arguments"]) > CALL_ARGUMENTS
        ):
            raise HTTPException(400, f"{where}: a tool call is {{id, name, arguments}}")
        calls.append(
            {
                "id": call["id"],
                "type": "function",
                "function": {"name": call["name"], "arguments": call["arguments"]},
            }
        )
    return calls


def image_bad() -> RemoteError:
    return coded(400, "image_bad", IMAGE_BAD)


def image_too_large() -> RemoteError:
    return coded(413, "image_too_large", IMAGE_TOO_LARGE)


def png_size(data: bytes) -> tuple[int, int] | None:
    """A PNG's width and height from IHDR, which must be its first chunk (13 bytes long)."""
    if len(data) < 24 or data[12:16] != b"IHDR" or int.from_bytes(data[8:12], "big") != 13:
        return None
    return int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")


def jpeg_size(data: bytes) -> tuple[int, int] | None:
    """A JPEG's width and height from its frame header (SOFn), found by walking the segments
    before the scan by their lengths: nothing is decoded. Each step moves forward, so the walk
    ends within the data. None when no frame header comes before the scan or the end."""
    at = 2  # After SOI.
    while at + 4 <= len(data):
        if data[at] != 0xFF:
            return None
        marker = data[at + 1]
        if marker == 0xFF:  # A fill byte before the marker.
            at += 1
            continue
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:  # TEM and RSTn have no length.
            at += 2
            continue
        if marker in (0xD8, 0xD9, 0xDA):  # SOI again, EOI, or the scan before any frame header.
            return None
        length = int.from_bytes(data[at + 2 : at + 4], "big")  # Counts itself, not the marker.
        if length < 2:
            return None
        if marker in JPEG_FRAMES:
            if length < 7 or at + 9 > len(data):
                return None
            # The length, the sample precision, then the height and the width.
            height = int.from_bytes(data[at + 5 : at + 7], "big")
            width = int.from_bytes(data[at + 7 : at + 9], "big")
            return width, height
        at += 2 + length
    return None


def image_part(entry: Any) -> dict[str, Any]:
    """One photo, checked (its type, its base64, its size, its magic bytes, its header's width
    and height) and shaped as the OpenAI content part llama-server takes. Nothing is decoded
    into pixels and nothing is kept: the part lives in the job's messages only."""
    if (
        not isinstance(entry, dict)
        or set(entry) != {"type", "data"}
        or entry["type"] not in IMAGE_MAGIC
        or not isinstance(entry["data"], str)
    ):
        raise image_bad()
    kind, data = entry["type"], entry["data"]
    if len(data) > 4 * -(-MAX_IMAGE_BYTES // 3):  # Over the cap, whatever it decodes to.
        raise image_too_large()
    try:
        # Standard base64 only: a data: prefix, a line break or URL-safe letters are refused.
        raw = base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError):
        raise image_bad() from None
    if len(raw) > MAX_IMAGE_BYTES:
        raise image_too_large()
    if not raw.startswith(IMAGE_MAGIC[kind]):
        raise image_bad()
    size = png_size(raw) if kind == "image/png" else jpeg_size(raw)
    if size is None or 0 in size:
        raise image_bad()
    if max(size) > MAX_IMAGE_SIDE or size[0] * size[1] > MAX_IMAGE_PIXELS:
        raise image_too_large()
    url = "data:" + kind + ";base64," + base64.b64encode(raw).decode("ascii")
    return {"type": "image_url", "image_url": {"url": url}}


def text_over(raw: bytes) -> bool:
    """remote_web's check of an /api/infer body over INFER_LIMIT: whether it is still over once
    its photos' base64 is set aside. A text-only body (or one that isn't JSON) is judged by its
    whole size, exactly as before photos; the text beside photos keeps the same limit."""
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeError):
        return True
    photos = 0
    given = data.get("messages") if isinstance(data, dict) else None
    for item in given if isinstance(given, list) else []:
        listed = item.get("images") if isinstance(item, dict) else None
        for entry in listed if isinstance(listed, list) else []:
            if isinstance(entry, dict) and isinstance(entry.get("data"), str):
                photos += len(entry["data"])
    return len(raw) - photos > INFER_LIMIT


def photos_in(given: list[Any]) -> tuple[int | None, list[dict[str, Any]]]:
    """The request's photos as content parts, and the index of the message carrying them (the
    lead's rule: only the newest user message, and every message after it is that turn's tool
    calls and their results). Anywhere else is image_bad; more than MAX_IMAGES is too large."""
    carrying = [n for n, item in enumerate(given) if isinstance(item, dict) and "images" in item]
    if not carrying:
        return None, []
    users = [
        n for n, item in enumerate(given) if isinstance(item, dict) and item.get("role") == "user"
    ]
    newest = users[-1] if users else None
    if newest is None or carrying != [newest]:
        raise image_bad()
    for item in given[newest + 1 :]:
        role = item.get("role") if isinstance(item, dict) else None
        if not (role == "tool" or (role == "assistant" and "tool_calls" in item)):
            raise image_bad()  # The model answered after the photos: a later turn.
    listed = given[newest]["images"]
    if not isinstance(listed, list) or not listed:
        raise image_bad()
    if len(listed) > MAX_IMAGES:
        raise image_too_large()
    return newest, [image_part(entry) for entry in listed]


def infer_request(data: dict[str, Any]) -> dict[str, Any]:
    """The client's request, checked and shaped for LocalModel.complete: its own messages and
    tools only. The last message is the person's or a tool result: the model answers next. The
    newest user message may carry photos (photos_in): its text part first, then each photo."""
    if not set(data) <= {"messages", "system", "thinking", "max_tokens", "tools"}:
        raise HTTPException(400, "Unknown field in this request")
    given, system = data.get("messages"), data.get("system")
    if not isinstance(given, list) or not 1 <= len(given) <= INFER_MESSAGES:
        raise HTTPException(400, f"Send 1-{INFER_MESSAGES} messages")
    if system is not None and (not isinstance(system, str) or len(system) > INFER_SYSTEM):
        raise HTTPException(400, f"The system text is at most {INFER_SYSTEM} characters")
    pictured, photos = photos_in(given)
    messages: list[dict[str, Any]] = [{"role": "system", "content": system}] if system else []
    asked: set[str] = set()  # The tool call ids the latest assistant message made.
    for n, item in enumerate(given):
        if not isinstance(item, dict) or not isinstance(item.get("text"), str):
            raise HTTPException(400, "Each message is {role, text}")
        role, text = item.get("role"), item["text"]
        if n == pictured and role == "user" and set(item) == {"role", "text", "images"}:
            said = [{"type": "text", "text": text}] if text.strip() else []  # A photo alone.
            messages.append({"role": "user", "content": said + photos})
            asked = set()
        elif role == "user" and set(item) == {"role", "text"} and text.strip():
            messages.append({"role": "user", "content": text})
            asked = set()
        elif role == "assistant" and set(item) <= {"role", "text", "tool_calls"}:
            entry: dict[str, Any] = {"role": "assistant", "content": text}
            asked = set()
            if "tool_calls" in item:
                entry["tool_calls"] = tool_calls_in(item["tool_calls"], "assistant")
                asked = {call["id"] for call in entry["tool_calls"]}
            messages.append(entry)
        elif (
            role == "tool"
            and set(item) == {"role", "text", "tool_call_id"}
            and item["tool_call_id"] in asked
        ):
            # What a tool of the phone's read can't end its own answer.
            messages.append({"role": "tool", "tool_call_id": item["tool_call_id"], "content": control_marks.plain(text)})
        else:
            raise HTTPException(400, "Each message is the person's, the model's or a tool result")
    if messages[-1]["role"] not in {"user", "tool"}:
        raise HTTPException(400, "The last message is the person's or a tool result")
    thinking = data.get("thinking")
    if thinking is not None and thinking not in chat_thinking.LEVELS:
        raise HTTPException(400, "Choose a thinking level the model offers")
    limit = data.get("max_tokens", INFER_TOKENS)
    if type(limit) is not int or not 1 <= limit <= INFER_MAX_TOKENS:
        raise HTTPException(400, f"max_tokens is 1-{INFER_MAX_TOKENS}")
    tools, names = [], set()
    listed = data.get("tools") or []
    if not isinstance(listed, list) or len(listed) > TOOLS:
        raise HTTPException(400, f"At most {TOOLS} tools")
    for tool in listed:
        if (
            not isinstance(tool, dict)
            or not set(tool) <= {"name", "description", "parameters"}
            or not isinstance(tool.get("name"), str)
            or not TOOL_NAME.fullmatch(tool["name"])
            or tool["name"] in names
            or not isinstance(tool.get("description", ""), str)
            or len(tool.get("description", "")) > TOOL_DESCRIPTION
            or not isinstance(tool.get("parameters", {}), dict)
            or len(canonical(tool.get("parameters", {}))) > TOOL_SCHEMA
        ):
            raise HTTPException(400, "Each tool is {name, description, parameters}")
        names.add(tool["name"])
        tools.append(
            {
                "type": "function",
                "function": {
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "parameters": tool.get("parameters") or {"type": "object", "properties": {}},
                },
            }
        )
    if len(canonical(tools)) > TOOLS_TOTAL:
        raise HTTPException(400, "The tools are too large")
    return {
        "messages": messages,
        "tools": tools,
        "thinking": thinking,
        "max_tokens": limit,
        "images": len(photos),
    }


def returned_calls(calls: Any) -> list[dict[str, Any]]:
    """The model's tool calls as the client gets them: id, name and the arguments as written."""
    found = []
    for call in calls if isinstance(calls, list) else []:
        function = call.get("function") if isinstance(call, dict) else None
        if not isinstance(function, dict):
            continue
        name, arguments = function.get("name"), function.get("arguments")
        arguments = arguments if isinstance(arguments, str) else canonical(arguments or {})
        shown = {
            "id": str(call.get("id") or "call_" + secrets.token_hex(6))[:64],
            "name": str(name or "")[:64],
            "arguments": arguments if len(arguments) <= CALL_ARGUMENTS else "",
        }
        if len(arguments) > CALL_ARGUMENTS:
            shown["too_long"] = True  # Never a cut JSON the client might run.
        found.append(shown)
        if len(found) >= CALLS:
            break
    return found


def failure_code(error: BaseException) -> str:
    return FAILURES.get(str(getattr(error, "kind", "")), "failed")


async def run_job(
    job: Job,
    spec: dict[str, Any],
    view: Any,
    release: Callable[[], None],
    lock: Any,
    preempt: Callable[[], None],
    jobs: Jobs,
) -> None:
    """One phone job on this PC's model: LocalModel.complete through the view, its text, thinking
    and stats into the job as they come. A PC request that wants the model meanwhile stops it
    (preempt, in the lock's wanted hooks from the moment the job holds the model)."""

    def text(shown: str) -> None:
        if job.first is None:
            job.first = time.monotonic()
        if getattr(view, "mirroring", False):
            job.thinking = True  # Until the answer starts, LocalModel mirrors the thinking here.
        else:
            job.thinking, job.text = False, shown
        jobs.signal.bump()

    def thought(tail: str) -> None:
        if job.first is None:
            job.first = time.monotonic()
        job.reasoning = tail
        job.thinking = job.thinking or not job.text
        jobs.signal.bump()

    def counted(live: dict[str, Any]) -> None:
        job.stats = {key: live[key] for key in ("tokens", "tokens_per_second") if key in live} | (
            {"first_token_seconds": round(job.first - job.started, 2)} if job.first else {}
        )
        jobs.signal.bump()

    view.on_text, view.on_reasoning, view.on_stats = text, thought, counted
    try:
        try:
            async with asyncio.timeout(JOB_SECONDS):
                # The messages (photos included) are handed over, not kept: from here only
                # LocalModel.complete's own request to llama-server holds them, until it ends.
                result = await view.complete(spec.pop("messages"), spec["tools"])
        except asyncio.CancelledError:
            job.finish, job.code = "stopped", STOPS.get(job.why or "stopped")
            if job.why is None:
                raise  # The host itself is stopping (Lock & stop, Quit): it ends too.
        except TimeoutError:
            job.finish, job.code = "error", "timeout"
        except Exception as error:  # The model's own failure: a fixed code, never its words.
            job.finish, job.code = "error", failure_code(error)
        else:
            from bot_shell.manager import tail

            job.text = str(result.get("content") or "")
            job.thinking = False
            job.fallback = result.get("reasoning_fallback") is True
            job.reasoning = tail(str(view.last_reasoning or job.reasoning or ""), TEXT_LIMIT)
            job.tool_calls = returned_calls(result.get("tool_calls")) or None
            stats = view.last_stats if isinstance(view.last_stats, dict) else {}
            job.stats = {
                key: stats[key]
                for key in (
                    "seconds",
                    "first_token_seconds",
                    "tokens",
                    "tokens_per_second",
                    "prompt_tokens",
                    "prompt_cached_tokens",
                )
                if key in stats
            }
            job.finish = "tool_calls" if job.tool_calls else str(stats.get("finish") or "stop")
    finally:
        settle(job, view, release, lock, preempt, jobs)


def settle(
    job: Job,
    view: Any,
    release: Callable[[], None],
    lock: Any,
    preempt: Callable[[], None],
    jobs: Jobs,
) -> None:
    """A job's end, once: the model given back, its callbacks gone, its prompt let go."""
    if job.state == "done":
        return
    with contextlib.suppress(ValueError):
        lock.wanted.remove(preempt)
    view.on_text = view.on_reasoning = view.on_stats = None
    job.state, job.ended = "done", jobs.clock()
    if job.finish is None:
        job.finish, job.code = "stopped", STOPS.get(job.why or "stopped")
    release()
    jobs.signal.bump()


def phone_reasoning(value: Any) -> dict[str, Any] | None:
    """The loaded model's thinking levels for the phone (GET /api/model): fixed ids, the desktop's
    labels and hints, its default and the PC's choice for it."""
    if not isinstance(value, dict) or value.get("available") is not True:
        return None
    options = [
        {
            "id": item["id"],
            "label": str(item.get("label"))[:80],
            "hint": str(item.get("hint"))[:200],
        }
        for item in value.get("options") or []
        if isinstance(item, dict) and item.get("id") in chat_thinking.LEVELS
    ]
    pick = {key: value.get(key) for key in ("default", "selected")}
    return {
        "options": options,
        **{key: item if item in chat_thinking.LEVELS else None for key, item in pick.items()},
    }


# ---- the routes ------------------------------------------------------------------------------
class Waiter:
    def __init__(self) -> None:
        self.event = asyncio.Event()
        self.superseded = False


def install(
    app: FastAPI,
    remote: RemoteStore,
    ops: Any,
    *,
    device: Callable[..., dict[str, Any]],
    thread_for: Callable[..., dict[str, Any]],
    thread_view: Callable[..., Awaitable[dict[str, Any]]],
    thread_status: Callable[[Request], Awaitable[dict[str, Any]]],
    model_view: Callable[[Any], dict[str, Any]],
    body: Callable[[Request], Awaitable[dict[str, Any]]],
    once: Callable[..., Awaitable[JSONResponse]],
    operation: Callable[[str], Any],
    lock_refusal: Callable[[Request], JSONResponse | None],
    open_now: Callable[[Request], JSONResponse | None],
) -> None:
    from bot_shell import phone_camera  # 1.1.21 (W731): "camera", the PC's photo request.
    from bot_shell.remote_web import UNPAIRED, UPDATE_PC

    jobs: Jobs | None = getattr(ops, "remote_jobs", None)
    waiters: dict[str, Waiter] = {}
    # What this way in last sent each device, so an unchanged prefix comes as an append.
    sent: dict[str, dict[str, Any]] = {}
    # 1.1.77: which chat each device's last read was of, and when it ended: a client that asks again at once is paced too.
    paced: dict[str, tuple[str | None, float]] = {}
    host: dict[str, asyncio.AbstractEventLoop | None] = {"loop": None}

    if jobs is not None:

        def allowed(device_id: str) -> bool:
            found = remote.data["devices"].get(device_id)
            return isinstance(found, dict) and "model_use" in found.get("capabilities", [])

        jobs.allowed = allowed

    earlier = remote.on_revoke

    def revoked(device_id: str | None) -> None:
        """Revoke, sign-out, Unpair or remote access off: the waits end (401) and jobs stop."""
        try:
            earlier(device_id)
        finally:
            loop = host["loop"]
            try:
                running = asyncio.get_running_loop()
            except RuntimeError:
                running = None
            if loop is not None and running is not loop and not loop.is_closed():
                loop.call_soon_threadsafe(ended, device_id)
            else:
                ended(device_id)

    def ended(device_id: str | None) -> None:
        for key, waiter in list(waiters.items()):
            if device_id is None or key == device_id:
                waiter.event.set()
        if device_id is None:
            sent.clear()
            paced.clear()
        else:
            sent.pop(device_id, None)
            paced.pop(device_id, None)
        if jobs is not None:
            jobs.end_device(device_id)

    remote.on_revoke = revoked

    async def sees() -> bool:
        """Whether the loaded model takes photos: the same "vision" GET /api/model reports
        (llama-server's modalities, read live), so the phone's button and this check agree."""
        status = getattr(ops, "model_status", None)
        return status is not None and model_view(await status()).get("vision") is True

    def timed(content: dict[str, Any], started: float, status: int = 200) -> JSONResponse:
        """X-Foldmate-Server-Ms: the PC's own time on this answer, never a wait's."""
        spent = int((time.perf_counter() - started) * 1000)
        return JSONResponse(
            content, status_code=status, headers={"X-Foldmate-Server-Ms": str(spent)}
        )

    # ---- the long poll ---------------------------------------------------------------------
    def number(request: Request, name: str, default: int, top: int) -> int:
        value = request.query_params.get(name)
        if value is None:
            return default
        if not value.isdigit() or int(value) > top:
            raise HTTPException(400, f"Invalid {name}")
        return int(value)

    def appended(base: dict[str, Any], keys: tuple[str, ...], before: dict[str, Any]) -> None:
        """Each text the phone already has the start of comes as its new end only."""
        for key, mark in keys:
            old, new = before.get(mark), base.get(key)
            if isinstance(old, str) and old and isinstance(new, str) and new.startswith(old):
                base[key + "_append"] = new[len(old) :]
                del base[key]

    @app.get("/api/wait")
    async def wait(request: Request) -> Any:
        """One long poll per device (1.1.8; it replaces the phone's 1.2-2.5 s polling). It answers
        at once when anything the phone shows changed since its cursor, else when something does,
        or after `wait` seconds. thread: the open chat, as GET /api/threads/{t}?after=&since= has
        it. status=1: the home list's markers, as GET /api/thread-status has them. Its device's
        /api/infer job is always in it. A newer wait from the same device ends this one."""
        started = time.perf_counter()
        spent = 0.0
        found = device(request)
        host["loop"] = asyncio.get_running_loop()
        thread = request.query_params.get("thread") or None
        if thread is not None and not THREAD_ID.fullmatch(thread):
            raise HTTPException(400, "Invalid conversation")
        after = number(request, "after", 0, 2**62)
        since = number(request, "since", 0, 2**62)
        seconds = number(request, "wait", WAIT_SECONDS, 3600)
        seconds = min(seconds, WAIT_SECONDS)
        status = request.query_params.get("status") == "1"
        cursor = request.query_params.get("cursor") or ""
        if cursor and not CURSOR.fullmatch(cursor):
            raise HTTPException(400, "Invalid cursor")
        if thread is not None:
            try:
                thread_for(found, thread)  # 404 or 423 now.
            except RemoteError as exc:
                view = locks.VIEWS.get(ops.store) if exc.status == 423 else None
                if view is not None:  # 1.1.67 (PL67-04): the chat it shows, closed for it: the switch option, as its view.
                    view.device_left(str(found["id"]), thread)
                raise
        key = str(found["id"])
        if jobs is not None and (job := jobs.get(key)) is not None and job.delivered == cursor:
            jobs.drop(job)  # Its device has the finished job: the answer carrying it arrived.
        previous = waiters.get(key)
        if previous is not None:
            previous.superseded = True
            previous.event.set()
        waiter = Waiter()
        waiters[key] = waiter
        deadline = time.monotonic() + seconds
        # A first read, or another chat's, is answered at once.
        shown, ended_at = paced.get(key, (None, 0.0))
        last = ended_at if cursor and shown == thread else 0.0
        try:
            while True:
                if waiter.superseded:
                    return timed({"changed": False, "superseded": True}, started)
                if not remote.still_valid(found):
                    raise RemoteError(401, UNPAIRED, "unpaired")
                if ops.closing():
                    raise RemoteError(423, QUITTING, "pc_locked")
                closed = lock_refusal(request) or open_now(request)
                if closed is not None:
                    return closed
                pause = WAIT_COALESCE - (time.monotonic() - last)
                if last and pause > 0:
                    await asyncio.sleep(pause)
                began = time.perf_counter()
                parts: dict[str, Any] = {}
                if thread is not None:
                    parts["thread"] = dict(
                        await thread_view(thread, request, after=after, before=0, since=since)
                    )
                if status:
                    parts["status"] = dict(await thread_status(request))
                job = jobs.get(key) if jobs is not None else None
                if job is not None:
                    job.read = jobs.clock()  # type: ignore[union-attr]
                    parts["job"] = jobs.view(job)  # type: ignore[union-attr]
                camera = phone_camera.of(ops)
                if camera is not None:  # Null, or the open request this phone may answer.
                    parts["camera"] = camera.offer(key)
                shared = getattr(ops, "phone_imagine", None)
                if shared is not None and hasattr(shared, "wait_part"):
                    # 1.1.22: Imagine's changes (gallery stamp, this phone's jobs, other work), looked at each tick.
                    imagine_part = None
                    with contextlib.suppress(Exception):
                        imagine_part = shared.wait_part(found)
                    if imagine_part is not None:
                        parts["imagine"] = imagine_part
                now = digest(steady(parts))
                spent += time.perf_counter() - began
                # From the read's end (1.1.77): counted from its start, reads longer than the pause ran back to back.
                last = time.monotonic()
                paced[key] = (thread, last)
                if now != cursor:
                    answer = answered(key, cursor, now, thread, parts, job)
                elif time.monotonic() >= deadline:
                    answer = {"cursor": now, "changed": False}  # The phone has all of it.
                else:
                    answer = None
                if answer is not None:
                    response = JSONResponse(answer)
                    response.headers["X-Foldmate-Server-Ms"] = str(int(spent * 1000))
                    return response
                live = getattr(ops, "live_signal", None)
                waiter.event.clear()
                sources = [asyncio.ensure_future(waiter.event.wait())]
                if live is not None:
                    sources.append(asyncio.ensure_future(live.wait(live.version, WAIT_TICK)))
                if jobs is not None:
                    sources.append(
                        asyncio.ensure_future(jobs.signal.wait(jobs.signal.version, WAIT_TICK))
                    )
                if camera is not None:  # Asked, opened, taken, declined, cancelled or replaced.
                    sources.append(
                        asyncio.ensure_future(camera.signal.wait(camera.signal.version, WAIT_TICK))
                    )
                left = max(0.0, deadline - time.monotonic())
                try:
                    await asyncio.wait(
                        sources, timeout=min(WAIT_TICK, left), return_when=asyncio.FIRST_COMPLETED
                    )
                finally:
                    for source in sources:
                        source.cancel()
                    await asyncio.gather(*sources, return_exceptions=True)
        finally:
            if waiters.get(key) is waiter:
                del waiters[key]

    def answered(
        key: str,
        cursor: str,
        now: str,
        thread: str | None,
        parts: dict[str, Any],
        job: Job | None,
    ) -> dict[str, Any]:
        """The answer, with appends where the phone has the text's start (the iOS session's rule:
        never across a reply's boundary), and what was sent kept for the next one."""
        before = sent.get(key) if cursor else None
        same = before is not None and before.get("cursor") == cursor
        shown = parts.get("thread")
        kept: dict[str, Any] = {"cursor": now, "thread": thread}
        answer: dict[str, Any] = {"cursor": now, "changed": True}
        if isinstance(shown, dict):
            speaker = shown.get("live_speaker")
            actor = [
                shown.get("live_author"),
                speaker.get("id") if isinstance(speaker, dict) else None,
            ]
            kept |= {
                "newest": shown.get("newest"),
                "actor": actor,
                "live_text": shown.get("live_text"),
                "live_reasoning": shown.get("live_reasoning"),
            }
            shown = dict(shown)
            if (
                same
                and before is not None
                and before.get("thread") == thread
                and before.get("newest") == shown.get("newest")
                and before.get("actor") == actor
            ):
                appended(
                    shown,
                    (("live_text", "live_text"), ("live_reasoning", "live_reasoning")),
                    before,
                )
            answer["thread"] = shown
        if "status" in parts:
            answer["status"] = parts["status"]
        if "camera" in parts:
            answer["camera"] = parts["camera"]
        if "imagine" in parts:
            answer["imagine"] = parts["imagine"]
        if job is not None:
            view = dict(parts["job"])
            kept |= {"job": job.id, "job_text": view["text"], "job_reasoning": view["reasoning"]}
            if same and before is not None and before.get("job") == job.id:
                appended(view, (("text", "job_text"), ("reasoning", "job_reasoning")), before)
            answer["job"] = view
            if job.state == "done":
                job.delivered = now  # Dropped once the next wait shows this answer arrived.
        sent[key] = kept
        return answer

    # ---- per chat ----------------------------------------------------------------------------
    @app.post("/api/threads/{thread}/thinking")
    async def thinking(thread: str, request: Request) -> JSONResponse:
        """This chat's own thinking level (chat_thinking.py), or null: it follows the PC's level
        for the loaded model. Only a level the loaded model offers; from the next reply."""
        found = device(request, "send")
        thread_for(found, thread)
        data = await body(request)
        if set(data) != {"level"}:
            raise HTTPException(400, "Choose a thinking level, or null for the model's")
        level = data["level"]
        if level is not None and level not in chat_thinking.LEVELS:
            raise HTTPException(400, "Choose a thinking level the model offers")
        choose = operation("chat_thinking_set")

        async def apply() -> dict[str, Any]:
            return dict(await choose(thread, level))

        return await once(request, found, "thinking", {"thread": thread, "level": level}, apply)

    @app.post("/api/threads/{thread}/approval-mode")
    async def approval_mode(thread: str, request: Request) -> JSONResponse:
        """The chat's approval mode, from the person's tap on the phone (the owner, 2026-10-31):
        lowering always works; raising needs the PC's Security setting on, and (W623, the owner's
        OK 2026-11-04) the phone's Approve actions: a raise lets the agent act without the cards
        that permission answers. A model has no tool for it. Recorded in the conversation; the
        bot's remembered default stays the PC's."""
        found = device(request, "send")
        thread_for(found, thread)
        data = await body(request)
        if not set(data) <= {"mode", "confirm"} or "mode" not in data:
            raise HTTPException(400, "Choose Ask every time, Approve for me or Full access")
        choose = operation("approval_mode_from_phone")
        follows = operation("phones_follow")

        async def apply() -> dict[str, Any]:
            # Checked against the saved mode with no await before the change: a raise needs approve.
            if approval_modes.raises(ops.store, thread, data["mode"]):
                device(request, "approve")  # Its refusal: 403 not_permitted, in the permission's words.
            chosen = choose(thread, data["mode"], data.get("confirm"), str(found["name"]))
            return {"approval_mode": chosen, "approval_mode_applies_to_phone": bool(follows())}

        payload = {"thread": thread, "mode": data["mode"], "confirm": data.get("confirm")}
        return await once(request, found, "approval_mode", payload, apply)

    @app.post("/api/threads/{thread}/queue/steer")
    async def steer(thread: str, request: Request) -> JSONResponse:
        """A queued message joins the running reply at its next step, as the PC's Steer does."""
        found = device(request, "send")
        thread_for(found, thread)
        identifier = (await body(request)).get("id")
        if not isinstance(identifier, str) or not 1 <= len(identifier) <= 64:
            raise HTTPException(400, "Choose a queued message")
        go = operation("steer_queued")

        async def apply() -> dict[str, Any]:
            return dict(go(thread, identifier))

        return await once(request, found, "steer", {"thread": thread, "id": identifier}, apply)

    @app.get("/api/threads/{thread}/compaction")
    async def compaction(thread: str, request: Request) -> dict[str, Any]:
        """Compact now's state for this chat: numbers and flags, never what was kept."""
        found = device(request)
        thread_for(found, thread)
        read = operation("compact_read")
        return dict(await read(thread, False))

    @app.post("/api/threads/{thread}/compact")
    async def compact(thread: str, request: Request) -> JSONResponse:
        """Compact now, the PC's own (compact_web.Panel.begin): it runs as the chat's job."""
        found = device(request, "send")
        thread_for(found, thread)
        if await body(request) != {}:
            raise HTTPException(400, "Compact now takes no settings")
        begin = operation("compact_begin")

        async def apply() -> dict[str, Any]:
            return dict(begin(thread))

        return await once(request, found, "compact", {"thread": thread}, apply)

    @app.post("/api/threads/{thread}/compaction/undo")
    async def compaction_undo(thread: str, request: Request) -> JSONResponse:
        """1.1.72 (hunt k parity): the last compaction undone, the PC's own (compact_web.Panel.undo): the messages it
        folded come back to what the model reads. Not while a reply reads this context (the PC's own refusal)."""
        found = device(request, "send")
        thread_for(found, thread)
        if await body(request) != {}:
            raise HTTPException(400, "Undo takes no settings")
        undo = operation("compact_undo")

        async def apply() -> dict[str, Any]:
            return dict(await undo(thread))

        return await once(request, found, "compact_undo", {"thread": thread}, apply)

    # ---- models --------------------------------------------------------------------------------
    @app.get("/api/models")
    async def models(request: Request) -> dict[str, Any]:
        """This PC's installed chat models: a name, its size in bytes, whether it is loaded and
        whether it fits beside the other apps now. No path or setting (Send, as loading)."""
        device(request, "send")
        return dict(await operation("model_list")())

    @app.post("/api/model/load")
    async def model_load(request: Request) -> JSONResponse:
        """Load an installed model, through the chat bar picker's path: its own preset, the
        guardrail, never Load anyway or a download; refused while the PC writes a reply. Answers
        at once with the model's state; the phone follows GET /api/model."""
        found = device(request, "send")
        data = await body(request)
        chosen = data.get("model")
        if (
            set(data) != {"model"}
            or not isinstance(chosen, str)
            or not re.fullmatch(r"[a-f0-9]{64}", chosen)
        ):
            raise HTTPException(400, "Choose an installed model")
        load = operation("model_load")

        async def apply() -> dict[str, Any]:
            return model_view(await load(chosen))

        return await once(request, found, "model_load", {"model": chosen}, apply)

    # ---- the phone's own chat on this PC's model ----------------------------------------------
    @app.post("/api/infer")
    async def infer(request: Request) -> JSONResponse:
        started = time.perf_counter()
        found = device(request, "model_use")
        if jobs is None:
            raise StateError(UPDATE_PC)
        request_id = request.headers.get("x-request-id")
        if not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id):
            raise RemoteError(400, "This phone request is missing its request ID", "request_id")
        data = await body(request)
        spec = infer_request(data)
        fingerprint = hashlib.sha256(canonical(data).encode()).hexdigest()  # In memory only.
        key = str(found["id"])
        current = jobs.get(key)
        if current is not None and current.request == request_id:
            if current.fingerprint != fingerprint:
                raise RemoteError(409, "This request ID was already used for another action", "request_reused")
            return timed({"job": current.id, "state": current.state, "repeated": True}, started)
        if key in jobs.starting or (current is not None and current.state == "running"):
            raise coded(409, "job_running", JOB_RUNNING)
        jobs.starting.add(key)
        try:
            reason = await operation("infer_ready")()
            if reason == "model_loading":
                raise coded(409, "model_loading", MODEL_LOADING)
            if reason is not None:
                raise coded(409, "no_model", NO_MODEL)
            # Photos only for a model that sees, before any model work: the phone can resend
            # without them. Never another model: this route runs the PC's loaded one only.
            see = getattr(ops, "camera_see", None)  # GOODSTART: a model that has Vision is loaded with it for them.
            if spec["images"] and not await sees() and not (see is not None and await see()):
                raise coded(409, "image_unsupported", IMAGE_UNSUPPORTED)
            from bot_shell.assist import ChosenView
            from bot_shell.context import ContextError

            model, inference = ops.model, ops.inference
            level = spec["thinking"]
            # Measured first, as a PC reply is (the template and tokenizer, no generation): it
            # reads the loaded model's template now, and the prompt's exact size. Each photo
            # counts as the server's image token cap (LocalModel.measure's own rule).
            try:
                measured = await ChosenView(model, 1, level).measure(
                    spec["messages"], spec["tools"]
                )
            except ContextError:
                raise coded(409, "no_model", NO_MODEL) from None
            except StateError:
                # measure's own bound on what it sends (8 MiB) refused it before llama-server
                # was asked: only photos at the body limit can reach it.
                if spec["images"]:
                    raise image_too_large() from None
                raise coded(409, "no_model", NO_MODEL) from None
            ctl = model.template_controls
            if level is not None and level not in (ctl["options"] if ctl else ("off", "on")):
                raise coded(409, "thinking_unavailable", THINKING_UNAVAILABLE)
            if level is None:
                level = model.preference(model.model_name)  # The PC's level for this model.
            thinks = reasoning.thinking(ctl, reasoning.template_kwargs(ctl, level))
            limit = spec["max_tokens"] + (reasoning.THINKING_TOKENS if thinks else 0)
            tokens, capacity = int(measured["tokens"]), int(measured["capacity"])
            room = capacity - tokens - CONTEXT_MARGIN
            if room < min(spec["max_tokens"], CONTEXT_FLOOR):
                raise context_full(tokens, capacity)
            limit = min(limit, room)  # The reply, thinking included, ends within the window.
            view = ChosenView(model, limit, level)
            release = await take_model(inference, tokens + limit)
            if release is None:
                raise coded(409, "pc_busy", PC_BUSY)
        finally:
            jobs.starting.discard(key)
        now = jobs.clock()
        job = Job(
            id=secrets.token_hex(16),
            device=key,
            name=str(found["name"]),
            request=request_id,
            fingerprint=fingerprint,
            started=time.monotonic(),
            read=now,
        )
        given = {"done": False}

        def give_back() -> None:
            if not given["done"]:
                given["done"] = True
                release()

        def preempt() -> None:
            jobs.stop(job, "preempted")  # type: ignore[union-attr]

        # The PC's own work comes first (the lead's decision, 2026-10-31): from now, a request
        # that wants the model stops this job. Nothing awaited since the model was taken.
        inference.lock.wanted.append(preempt)
        jobs.jobs[key] = job
        task = asyncio.ensure_future(
            run_job(job, spec, view, give_back, inference.lock, preempt, jobs)
        )
        job.task = task
        # A task cancelled before it starts never runs its finally: its end is settled here too.
        task.add_done_callback(
            lambda _done: settle(job, view, give_back, inference.lock, preempt, jobs)
        )
        jobs.track(task)
        jobs.watch()
        jobs.signal.bump()
        return timed({"job": job.id, "state": job.state}, started)

    def own_job(found: dict[str, Any], identifier: str) -> Job:
        job = jobs.get(str(found["id"])) if jobs is not None else None
        if job is None or job.id != identifier:
            raise coded(404, "job_unknown", JOB_UNKNOWN)
        return job

    @app.get("/api/infer/{identifier}")
    async def infer_job(identifier: str, request: Request) -> dict[str, Any]:
        """This phone's job (its whole text so far); a finished one goes once read."""
        found = device(request, "model_use")
        job = own_job(found, identifier)
        job.read = jobs.clock()  # type: ignore[union-attr]
        shown = jobs.view(job)  # type: ignore[union-attr]
        if job.state == "done":
            jobs.drop(job)  # type: ignore[union-attr]
        return shown

    @app.post("/api/infer/{identifier}/stop")
    async def infer_stop(identifier: str, request: Request) -> dict[str, Any]:
        found = device(request, "model_use")
        if not REQUEST_ID.fullmatch(request.headers.get("x-request-id") or ""):
            raise RemoteError(400, "This phone request is missing its request ID", "request_id")
        await body(request)
        job = own_job(found, identifier)
        jobs.stop(job, "stopped")  # type: ignore[union-attr]
        return {"job": job.id, "state": job.state, "stopping": job.state == "running"}


def install_desktop(
    app: FastAPI,
    jobs: Jobs,
    *,
    authorize: Callable[[Request], None],
    body: Callable[[Request], Awaitable[dict[str, Any]]],
) -> None:
    """The PC's side: "A phone is using this model" (GET /api/model's remote_use) has a Stop."""

    @app.post("/api/remote/model-use/stop")
    async def stop_phone_job(request: Request) -> dict[str, Any]:
        authorize(request)
        identifier = (await body(request)).get("job")
        if not isinstance(identifier, str):
            raise HTTPException(400, "Choose the phone's reply to stop")
        return {"stopped": jobs.stop_id(identifier, "pc"), "remote_use": jobs.in_use()}
