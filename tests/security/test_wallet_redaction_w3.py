"""Wallet redaction on every surface (round 06, Wallet W3; design section 2.3).

Each surface the model, the person's chat history, the logs or a picture can see is fed a saved
Wallet value (a password, a username, a card number in three spellings). No canary may show in
what comes out, and with no Wallet unlocked every surface comes out exactly as before. The OS layer
is stubbed the way tests/security/test_desktop_*.py stub it: no real desktop, clipboard, PowerShell
or screen is touched. Synthetic values only."""

from __future__ import annotations

import asyncio
import base64
import ctypes
import json
import secrets
import struct
import zlib
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell import approval_modes, chat_web, desktop_timeline, history, support_report, wallet_session
from bot_shell import desktop_worker as worker
from bot_shell.command_jobs import CommandJob, CommandJobs
from bot_shell.desktop_service import NAMES, Desktop
from bot_shell.manager import Manager
from bot_shell.router import InferenceQueue, Router
from bot_shell.secure_store import EncryptedStore
from bot_shell.store import StateError
from bot_shell.wallet import Wallet
from bot_shell.wallet_redact import FIELD_MASK, card_like, digits
from bot_shell.web import ORIGIN, create_app

PHRASE = "synthetic wallet phrase 2026"
PW = "Canary-Passw0rd-7Qz"
USER = "canary.user.7Qz"
CARD = "4242424242424242"
CARD_SPACED = "4242 4242 4242 4242"
CARD_DASHED = "4242-4242-4242-4242"
SECRET_MASK = "\u2022" * 8  # A login value's mask (wallet_redact.SECRET_MASK).
CARD_MASK = "\u2022\u2022\u2022\u2022 4242"  # A card's mask in text.
WHITE = (0xFF, 0xFF, 0xFF)
DARK = (0x22, 0x22, 0x26)  # The blackout colour, as RGB.
WIDTH, HEIGHT = 400, 200
_KEY = AESGCM.generate_key(bit_length=256)


_KEY_CIPHER = AESGCM(_KEY)


def fake_protect(data: bytes, *, decrypt: bool = False) -> bytes:
    """Stands in for DPAPI: authenticated, never the plain bytes on disk."""
    if decrypt:
        return _KEY_CIPHER.decrypt(data[:12], data[12:], b"w3-fixture")
    nonce = secrets.token_bytes(12)
    return nonce + _KEY_CIPHER.encrypt(nonce, data, b"w3-fixture")


def unlocked_wallet(folder) -> Wallet:
    """A new Wallet with one login and one card, unlocked (Wallet.setup leaves it unlocked)."""
    folder.mkdir(parents=True, exist_ok=True)
    vault = Wallet(folder, protect=fake_protect)
    vault.setup(passphrase=PHRASE, currency="USD", per_purchase=10_000, monthly=50_000)
    vault.add(
        "login",
        {"label": "Mail", "sites": ["github.com"], "username": USER, "password": PW},
    )
    vault.add(
        "card",
        {
            "label": "Visa",
            "sites": ["shop.example"],
            "holder": "Canary Holder",
            "number": CARD_SPACED,
            "expiry": "12/30",
        },
    )
    return vault


@pytest.fixture(autouse=True)
def nothing_held():
    """Every test starts and ends with no Wallet values held on this host."""
    wallet_session.release()
    yield
    wallet_session.release()


def shown(value) -> str:
    return (
        value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)
    )


def assert_clean(value) -> None:
    """No canary in any spelling: the password exactly, the username in any case, the card with any
    spacing or dashes (its digits, read in order)."""
    text = shown(value)
    assert PW not in text
    assert USER.lower() not in text.lower()
    assert CARD_SPACED not in text and CARD_DASHED not in text
    assert CARD not in digits(text)


# ---- A look at the desktop: observation lines, the screen after, the card --------------------------
def look() -> dict:
    """A made-up look: the window's title holds the password, the fields hold the username, a card
    number and a note with the password in it, and a button is named after the username."""
    return {
        "windows": [
            {
                "hwnd": 111,
                "pid": 50,
                "title": f"Vault {PW} - Chrome",
                "app": "chrome.exe",
                "focused": True,
                "minimized": False,
                "rect": [0, 0, 800, 600],
            },
            {
                "hwnd": 222,
                "pid": 60,
                "title": "Notes",
                "app": "notepad.exe",
                "focused": False,
                "minimized": False,
                "rect": [0, 0, 400, 300],
            },
        ],
        "target": 111,
        "elements": [
            {
                "role": "Edit",
                "name": "Account",
                "rect": [10, 10, 300, 30],
                "enabled": True,
                "focused": True,
                "offscreen": False,
                "password": False,
                "value": USER,
                "actions": ["set_text"],
            },
            {
                "role": "Edit",
                "name": "Card number",
                "rect": [10, 50, 300, 70],
                "enabled": True,
                "focused": False,
                "offscreen": False,
                "password": False,
                "value": CARD_DASHED,
                "actions": ["set_text"],
            },
            {
                "role": "Edit",
                "name": "Notes",
                "rect": [10, 90, 300, 110],
                "enabled": True,
                "focused": False,
                "offscreen": False,
                "password": False,
                "value": f"my password is {PW}",
                "actions": ["set_text"],
            },
            {
                "role": "Button",
                "name": f"Signed in as {USER}",
                "rect": [400, 10, 600, 30],
                "enabled": True,
                "focused": False,
                "offscreen": False,
                "password": False,
                "actions": ["press"],
            },
            {
                "role": "Edit",
                "name": "Password",
                "rect": [10, 130, 300, 150],
                "enabled": True,
                "focused": False,
                "offscreen": False,
                "password": True,
                "actions": [],
            },
        ],
        "truncated": False,
    }


class Desk:
    """A host with one conversation, a desktop whose helper answers from a made-up look, and a
    record of every helper request."""

    def __init__(self, store, desktop, router, thread, requests, view, clipboard):
        self.store, self.desktop, self.router = store, desktop, router
        self.thread, self.requests, self.view = thread, requests, view
        self.clipboard = clipboard


@pytest.fixture
def desk(tmp_path):
    store = EncryptedStore(tmp_path / "w3.enc", AESGCM.generate_key(bit_length=256))
    desktop = Desktop(store)
    requests: list[dict] = []
    state = Desk(store, desktop, None, None, requests, look(), "")

    async def helper(request):
        requests.append(request)
        if request["op"] == "observe":
            return json.loads(json.dumps(state.view))
        if request["op"] == "clipboard":
            return {"text": state.clipboard}
        return {"done": request["op"]}

    desktop.worker = helper
    router = Router(store, [], InferenceQueue())
    router.register_desktop(desktop.tools())
    bot = store.create_bot("Aster", "", None, set(NAMES))
    thread = store.create_thread(bot, "Order supplies", "goal")
    store.append(thread, "user", {"text": "Do the task"})
    state.router, state.thread = router, thread
    yield state
    store.close()


def act(desk: Desk, name: str, args: dict):
    return asyncio.run(desk.router.dispatch(desk.thread, name, args))


def wallet_on(tmp_path) -> int:
    """Unlocks a Wallet with the canaries and holds its values; returns how many were held."""
    return wallet_session.register(unlocked_wallet(tmp_path / "wallet"))


# ---- The host's one redactor -----------------------------------------------------------------------
def test_the_unlocked_wallet_holds_its_login_and_card_values(tmp_path):
    assert wallet_on(tmp_path) == 3  # The username, the password and the card.
    assert wallet_session.mask(f"{PW} {USER} {CARD_SPACED}") == (
        f"{SECRET_MASK} {SECRET_MASK} {CARD_MASK}"
    )


@pytest.mark.parametrize("card", [CARD, CARD_SPACED, CARD_DASHED, "4242 4242-4242 4242"])
def test_every_spelling_of_a_card_is_masked(tmp_path, card):
    wallet_on(tmp_path)
    assert wallet_session.mask(f"card {card} end") == f"card {CARD_MASK} end"


def test_nothing_held_means_every_function_returns_its_input(tmp_path):
    value = {"text": f"{PW} {CARD}", "nested": [USER]}
    assert wallet_session.mask(value["text"]) is value["text"]
    assert wallet_session.mask_tree(value) is value
    assert wallet_session.field_text(("a",) * 5, "shown") == "shown"
    assert wallet_session.masks() is None
    assert (
        wallet_session.mark_field(wallet_session.field_key(1, 2, "Edit", "x", [1, 2, 3, 4]))
        is False
    )
    assert wallet_session.mark_window(1) is False


def test_a_locked_wallet_drops_every_value_and_keeps_its_masks(tmp_path):
    vault = unlocked_wallet(tmp_path / "wallet")
    assert wallet_session.register(vault) == 3
    wallet_session.mark_window(111)
    vault.lock()
    assert wallet_session.mask(PW) == PW  # Dropped at the lock: no value held.
    assert wallet_session.current() is None
    # The masks outlast the lock (review L1): a filled form may still be on screen.
    assert wallet_session.masks() == {"windows": [111], "fields": []}


def test_registering_a_locked_wallet_holds_nothing(tmp_path):
    vault = unlocked_wallet(tmp_path / "wallet")
    vault.lock()
    assert wallet_session.register(vault) == 0
    assert wallet_session.mask(PW) == PW


def test_the_fields_and_windows_that_are_marked_are_masked_in_text(tmp_path):
    wallet_on(tmp_path)
    key = wallet_session.field_key(111, 50, "Edit", "Notes", [10, 90, 300, 110])
    assert wallet_session.mark_field(key) is True
    assert wallet_session.field_text(key, f"my password is {PW}") == FIELD_MASK
    other = wallet_session.field_key(111, 50, "Edit", "Notes", [10, 91, 300, 110])
    assert wallet_session.field_text(other, "plain") == "plain"  # Another rectangle: no mask.
    assert wallet_session.masks() == {
        "windows": [],
        "fields": [
            {"hwnd": 111, "pid": 50, "role": "Edit", "name": "Notes", "rect": [10, 90, 300, 110]}
        ],
    }


# ---- Surface 1 and 2: observation lines, window titles, the screen after an action -----------------
def test_observation_lines_hide_values_names_and_window_titles(desk, tmp_path):
    before = asyncio.run(desk.desktop.observe(desk.thread, {}))
    assert PW in json.dumps(before)  # Control: with no Wallet the look is what it was.
    assert USER in json.dumps(before)
    wallet_on(tmp_path)
    after = asyncio.run(desk.desktop.observe(desk.thread, {}))
    assert_clean(after)
    assert after["windows"][0].startswith("1. Vault " + SECRET_MASK + " - Chrome")
    assert "value=“" + SECRET_MASK + "”" in after["elements"][0]  # The username.
    assert "value=“" + CARD_MASK + "”" in after["elements"][1]  # The card.
    assert "my password is " + SECRET_MASK in after["elements"][2]
    assert "Signed in as " + SECRET_MASK in after["elements"][3]


def test_the_screen_after_an_action_is_the_same_masked_look(desk, tmp_path):
    wallet_on(tmp_path)
    result = asyncio.run(desk.desktop.look_after(desk.thread, "desktop_click", 111, None))
    assert "screen_after" in result
    assert_clean(result)


def test_a_filled_field_shows_its_mask_and_no_value(desk, tmp_path):
    wallet_on(tmp_path)
    key = wallet_session.field_key(111, 50, "Edit", "Card number", [10, 50, 300, 70])
    wallet_session.mark_field(key)
    look_after = asyncio.run(desk.desktop.observe(desk.thread, {}))
    assert "value=“" + FIELD_MASK + "”" in look_after["elements"][1]
    assert_clean(look_after)


# ---- Surface 3 and 4: the approval card, and the arguments a review shows --------------------------
def test_the_approval_card_masks_the_text_it_names(desk, tmp_path):
    wallet_on(tmp_path)
    asyncio.run(desk.desktop.observe(desk.thread, {}))
    typed = desk.desktop.describe(desk.thread, "desktop_type", {"text": f"login {CARD_DASHED}"})
    assert_clean(typed)
    pressed = desk.desktop.describe(desk.thread, "desktop_press", {"element": 4})
    assert_clean(pressed)
    assert "Signed in as " + SECRET_MASK in pressed["summary"]
    assert "Vault " + SECRET_MASK in pressed["summary"]  # The window's title.
    text = desk.desktop.describe(desk.thread, "desktop_set_text", {"element": 3, "text": PW})
    assert_clean(text)


def test_a_review_shows_masked_arguments_and_stores_them_as_sent(desk, tmp_path):
    wallet_on(tmp_path)
    call = desk.store.queue(
        desk.thread, "desktop_type", {"text": f"use {CARD_SPACED}"}, approval=True
    )
    review = desk.desktop.review_card(desk.thread, call, desk.store.call(desk.thread, call))
    assert_clean(review["arguments"])
    assert_clean(review["summary"] + review.get("text", ""))
    assert desk.store.call(desk.thread, call)["args"] == {"text": f"use {CARD_SPACED}"}


# ---- Surface 5 and 6: the timeline rows, and the router's auto-approval note -----------------------
def test_the_timeline_rows_mask_what_was_typed(desk, tmp_path):
    wallet_on(tmp_path)
    approval_modes.set_mode(desk.store, desk.thread, "full")
    act(desk, "desktop_observe", {})
    act(desk, "desktop_type", {"text": f"login {PW} {CARD_SPACED}"})
    entries = desktop_timeline.timeline(desk.store, desk.thread)
    typed = [entry for entry in entries if entry["tool"] == "desktop_type"]
    assert typed and typed[0]["text"].startswith("login " + SECRET_MASK)
    assert_clean(entries)


def test_the_auto_approval_note_masks_the_arguments(desk, tmp_path):
    wallet_on(tmp_path)
    approval_modes.set_mode(desk.store, desk.thread, "full")
    act(desk, "desktop_observe", {})
    act(desk, "desktop_type", {"text": PW})
    notes = [
        event["body"] for event in desk.store.events(desk.thread) if event["kind"] == "decision"
    ]
    assert notes and "Auto-approved (Full access): desktop_type" in notes[-1]["text"]
    assert_clean(notes)


# ---- Surface 7: the specialist record, written before it is saved ---------------------------------
def test_the_specialist_record_is_masked_before_it_is_saved(tmp_path, monkeypatch):
    store = EncryptedStore(tmp_path / "web.enc", AESGCM.generate_key(bit_length=256))
    desktop = Desktop(store)
    view = look()

    async def helper(request):
        return (
            json.loads(json.dumps(view)) if request["op"] == "observe" else {"done": request["op"]}
        )

    desktop.worker = helper
    manager = Manager(store, Router(store, [], InferenceQueue()))
    manager.schemas = AsyncMock(return_value=[])
    manager.model.complete = AsyncMock(return_value={"role": "assistant", "content": "ok"})
    manager.model.measure = AsyncMock(return_value={"tokens": 100, "capacity": 131072})
    app = create_app(store, "key", manager=manager, desktop=desktop)
    router = manager.router
    bot = store.create_bot("Aster", "", None, set(NAMES))
    thread = store.create_thread(bot, "Desk", "goal")

    async def leaky_continue(thread_id, call_id):
        # A result that carries a value: the record must not keep it, whatever the source.
        return {
            "status": "returned",
            "call_id": call_id,
            "result": {"clipboard_text": f"{PW} {CARD_DASHED}", "note": f"login {USER}"},
        }

    monkeypatch.setattr(router, "continue_call", leaky_continue)
    wallet_on(tmp_path)
    with TestClient(app, base_url=ORIGIN) as client:
        csrf = client.post("/api/unlock", json={"key": "key"}, headers={"Origin": ORIGIN}).json()[
            "csrf"
        ]
        headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf}
        access = {
            "web": False,
            "coding": False,
            "desktop": True,
            "folder": "",
            "projects": {},
            "confirm": True,
        }
        assert (
            client.post(f"/api/bots/{bot}/access", json=access, headers=headers).status_code == 200
        )
        first = client.portal.call(router.dispatch, thread, "desktop_observe", {})
        approved = client.post(
            f"/api/threads/{thread}/desktop-approvals/{first['call_id']}",
            json={"approve": True},
            headers=headers,
        )
        assert approved.status_code == 200
    records = [event["body"] for event in store.events(thread) if event["kind"] == "specialist"]
    assert records and records[-1]["response"]["call_id"] == first["call_id"]  # Ids are kept.
    assert_clean(records)
    store.close()


# ---- Surface 8 and 9 and 10: clipboard read, PC command output, command job output ---------------
def test_the_clipboard_read_masks_the_text(desk, tmp_path):
    wallet_on(tmp_path)
    desk.clipboard = f"copied {PW} and {CARD_SPACED}"
    result = asyncio.run(desk.desktop.use_clipboard(desk.thread, {"action": "read"}))
    assert_clean(result)
    desk.clipboard = "a plain note"
    control = asyncio.run(desk.desktop.use_clipboard(desk.thread, {"action": "read"}))
    assert control["clipboard_text"] == "a plain note"


class FakeJob:
    """Stands in for the Windows job object: wraps nothing, closes nothing."""

    def wrap(self, argv):
        return argv

    def close(self):
        pass


class FakeStream:
    def __init__(self, data: bytes) -> None:
        self.data = data

    async def read(self, size: int) -> bytes:
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk


class FakeProcess:
    def __init__(self, output: bytes) -> None:
        self.stdout = FakeStream(output)
        self.returncode = 0

    async def wait(self) -> int:
        return self.returncode


def spawn_with(output: bytes):
    async def spawn(*args, **kwargs):
        return FakeProcess(output)

    return spawn


def test_pc_command_output_masks_what_the_script_printed(desk, tmp_path, monkeypatch):
    wallet_on(tmp_path)
    monkeypatch.setattr("bot_shell.command_jobs.WindowsJob", FakeJob)
    monkeypatch.setattr(
        asyncio, "create_subprocess_exec", spawn_with(f"token {PW}\ncard {CARD_SPACED}\n".encode())
    )
    result = asyncio.run(
        desk.desktop.run_command(
            desk.thread, {"command": "Write-Output hello", "timeout_seconds": 10}
        )
    )
    assert "token " in result["output"]
    assert_clean(result)


def test_pc_command_job_output_masks_what_the_job_printed(tmp_path):
    wallet_on(tmp_path)
    data = f"login {USER} card {CARD_DASHED}\n".encode()
    row = CommandJob(
        owner=("thread", "bot"),
        cwd="C:\\",
        output=bytearray(data),
        total=len(data),
        state="completed",
        finished=1.0,
    )
    result = CommandJobs.result(row, "job-1", 0, 4096)
    assert "login " in result["output"]
    assert_clean(result)


# ---- Surface 11 and 12: memory suggestions (a card number, a held value) --------------------------
def suggest(desk, fact: str):
    tool = next(entry for entry in history.tools(desk.store) if entry.name == "suggest_memory")
    return asyncio.run(tool.handler(desk.thread, {"fact": fact}))


def test_a_memory_suggestion_with_a_card_number_is_dropped(desk):
    assert card_like(f"pay with {CARD_SPACED} please") and not card_like("order 12345678")
    suggest(desk, f"My card is {CARD_SPACED} for shopping")
    assert history.suggestions(desk.store, desk.thread) == []
    suggest(desk, "Prefers short answers in English")  # Control: an ordinary fact is kept.
    assert history.suggestions(desk.store, desk.thread) == ["Prefers short answers in English"]


def test_a_memory_suggestion_with_a_held_value_is_dropped(desk, tmp_path):
    wallet_on(tmp_path)
    suggest(desk, f"Mail login is {USER} with {PW}")
    assert history.suggestions(desk.store, desk.thread) == []


# ---- Surface 13: the live view's window title ------------------------------------------------------
def test_the_live_view_title_is_masked(desk, tmp_path, monkeypatch):
    wallet_on(tmp_path)
    desk.desktop.background_target[desk.thread] = {
        "hwnd": 111,
        "pid": 50,
        "title": f"Vault {PW}",
        "app": "chrome.exe",
    }
    monkeypatch.setattr(desk.desktop, "acting", lambda: [desk.thread])
    chat_web.save_ui_preferences(desk.store, {"desktop_where": "background"})  # The live view follows it.
    info = desk.desktop.live_info(desk.thread)
    assert info == {"title": "Vault " + SECRET_MASK, "app": "chrome.exe"}


# ---- Surface 14: the support report (no change: a test that it holds no values) -------------------
def test_the_support_report_takes_codes_not_messages(tmp_path):
    wallet_on(tmp_path)
    failure = RuntimeError(f"could not fill {PW} with {CARD_SPACED} for {USER}")
    code = support_report.error_code(failure)
    assert code == "runtimeerror"  # A class name, never the message.
    kept = support_report.keep(
        {"error": code, "message": str(failure)},
        {"error": support_report.code},
    )
    assert kept == {"error": "runtimeerror"}  # Only schema keys are carried.
    assert_clean(kept)


# ---- Pictures: captures, windows, live and background views, visual targets, zoom -----------------
class FakeUser32:
    """The screen's and a window's calls that a picture needs; nothing is read from the PC."""

    def GetDC(self, _hwnd):
        return 1

    def ReleaseDC(self, *_args):
        return 1

    def PrintWindow(self, *_args):
        return 1

    def IsIconic(self, _hwnd):
        return False

    def IsWindow(self, _hwnd):
        return True


class FakeGdi:
    """Device contexts that draw nothing: GetDIBits hands back the screen's pixels as they are."""

    def __init__(self, pixels: bytes) -> None:
        self.pixels = pixels

    def CreateCompatibleDC(self, _dc):
        return 1

    def CreateCompatibleBitmap(self, *_args):
        return 1

    def SelectObject(self, *_args):
        return 1

    def SetStretchBltMode(self, *_args):
        return 1

    def StretchBlt(self, *_args):
        return 1

    def DeleteObject(self, *_args):
        return 1

    def DeleteDC(self, *_args):
        return 1

    def GetDIBits(self, _dc, _bitmap, _start, lines, raw, _header, _flag):
        size = ctypes.sizeof(raw)
        ctypes.memmove(raw, self.pixels[:size], size)
        return lines


class FakeAutomation:
    def close(self):
        pass


def fake_screen(monkeypatch) -> None:
    """A white screen WIDTH x HEIGHT with one black pixel, so it is not one flat colour."""
    pixels = bytearray(b"\xff\xff\xff\xff" * (WIDTH * HEIGHT))
    pixels[0:4] = b"\x00\x00\x00\xff"
    monkeypatch.setattr(worker, "user32", FakeUser32())
    monkeypatch.setattr(worker, "gdi32", FakeGdi(bytes(pixels)))
    monkeypatch.setattr(worker, "owned_popups", lambda hwnd: [])
    monkeypatch.setattr(worker, "CachedAutomation", FakeAutomation)
    monkeypatch.setattr(worker, "elements", lambda automation, hwnd, limit=worker.MAX_ELEMENTS: ([], False))


def under_masks(monkeypatch, payload) -> None:
    """The worker's picture masks for the request in hand, as handle() sets them."""
    monkeypatch.setattr(worker, "WALLET_MASKS", worker.parse_masks(payload))


def rgb_at(rows: bytes, x: int, y: int) -> tuple[int, int, int]:
    """One pixel of PNG scanlines (a filter byte, then RGB, per row)."""
    start = y * (1 + 3 * WIDTH) + 1 + 3 * x
    return tuple(rows[start : start + 3])


def png_scanlines(png: bytes) -> bytes:
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    data, at = b"", 8
    while at < len(png):
        length, kind = struct.unpack(">I4s", png[at : at + 8])
        if kind == b"IDAT":
            data += png[at + 8 : at + 8 + length]
        at += 12 + length
    return zlib.decompress(data)


def field(hwnd: int, pid: int, role: str, name: str, rect: list[int]) -> dict:
    return {"hwnd": hwnd, "pid": pid, "role": role, "name": name, "rect": rect}


def test_captures_black_out_masked_windows_and_filled_fields(monkeypatch, tmp_path):
    fake_screen(monkeypatch)
    monkeypatch.setattr(worker, "hidden_parts", lambda: [])
    boxes = {111: (0, 0, 200, 200), 222: (0, 0, WIDTH, HEIGHT)}
    monkeypatch.setattr(worker, "window_box", lambda hwnd: boxes.get(hwnd))
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: {111: 50, 222: 60}[hwnd])
    wallet_on(tmp_path)
    wallet_session.mark_window(111)
    wallet_session.mark_field(
        wallet_session.field_key(222, 60, "Edit", "Password", [250, 50, 390, 70])
    )
    under_masks(monkeypatch, wallet_session.masks())
    pictured: dict = {}
    worker.screenshot(None, region=(0, 0, WIDTH, HEIGHT), pixels=pictured)
    rows = pictured["rows"]
    assert rgb_at(rows, 100, 100) == DARK  # A masked window.
    assert rgb_at(rows, 300, 60) == DARK  # A filled field.
    assert rgb_at(rows, 300, 150) == WHITE  # The rest of the screen is as it was.
    # Control: with no masks the same screen is pictured as it is.
    under_masks(monkeypatch, None)
    pictured = {}
    worker.screenshot(None, region=(0, 0, WIDTH, HEIGHT), pixels=pictured)
    assert rgb_at(pictured["rows"], 100, 100) == WHITE


def test_window_pictures_black_out_a_masked_window_and_its_filled_field(monkeypatch):
    fake_screen(monkeypatch)
    monkeypatch.setattr(worker, "window_box", lambda hwnd: (0, 0, WIDTH, HEIGHT))
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: {111: 50, 222: 60}[hwnd])
    under_masks(
        monkeypatch,
        {
            "windows": [111],
            "fields": [field(222, 60, "Edit", "Password", [250, 50, 390, 70])],
        },
    )
    rows, _width, _height, _pictured = worker.window_rows(222)
    assert rgb_at(rows, 300, 60) == DARK
    assert rgb_at(rows, 300, 150) == WHITE
    rows, _width, _height, _pictured = worker.window_rows(111)  # Masked: the whole picture.
    assert rgb_at(rows, 0, 0) == DARK and rgb_at(rows, 300, 150) == DARK


def test_live_and_background_pictures_use_the_same_masks(monkeypatch):
    fake_screen(monkeypatch)
    monkeypatch.setattr(worker, "window_box", lambda hwnd: (0, 0, WIDTH, HEIGHT))
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    monkeypatch.setattr(worker, "process_name", lambda hwnd: "chrome.exe")
    monkeypatch.setattr(worker, "window_text", lambda hwnd: "Vault")
    monkeypatch.setattr(worker, "cloaked", lambda hwnd: False)
    under_masks(monkeypatch, {"windows": [111], "fields": []})
    dark_rows = (b"\x00" + bytes(DARK) * WIDTH) * HEIGHT
    live = worker.live({"hwnd": 111, "pid": 50})
    assert live["state"] == "ok" and live["crc"] == zlib.crc32(dark_rows)
    shot = worker.background_shot(111, None, None)["screenshot"]
    assert png_scanlines(base64.b64decode(shot["png_base64"])) == dark_rows


def test_a_visual_target_under_a_filled_field_or_a_masked_window_is_refused(monkeypatch):
    boxes = {111: (0, 0, 200, 200), 222: (0, 0, WIDTH, HEIGHT)}
    monkeypatch.setattr(worker, "window_box", lambda hwnd: boxes[hwnd])
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: {111: 50, 222: 60}[hwnd])
    monkeypatch.setattr(worker, "CachedAutomation", FakeAutomation)
    monkeypatch.setattr(worker, "elements", lambda automation, hwnd, limit=worker.MAX_ELEMENTS: ([], False))
    read = []

    class Automation:
        def __init__(self):
            read.append(True)
            raise worker.WorkerError("probe: the screen was read")

    monkeypatch.setattr(worker, "Automation", Automation)
    under_masks(
        monkeypatch,
        {"windows": [111], "fields": [field(222, 60, "Edit", "Password", [250, 50, 390, 70])]},
    )
    with pytest.raises(worker.WorkerError, match="filled from the Wallet"):
        worker.visual_private([(300, 60)])
    with pytest.raises(worker.WorkerError, match="filled from the Wallet"):
        worker.visual_private([(100, 100)])
    assert read == []  # Refused before the screen is read.
    with pytest.raises(worker.WorkerError, match="probe"):
        worker.visual_private([(300, 150)])  # Elsewhere, the usual checks run.


def test_zoom_into_a_filled_field_is_refused_before_any_read(desk, tmp_path):
    wallet_on(tmp_path)
    asyncio.run(desk.desktop.observe(desk.thread, {}))
    wallet_session.mark_field(
        wallet_session.field_key(111, 50, "Edit", "Card number", [10, 50, 300, 70])
    )
    seen = len(desk.requests)
    with pytest.raises(StateError, match="filled from the Wallet"):
        asyncio.run(desk.desktop.observe(desk.thread, {"zoom": 2}))
    assert len(desk.requests) == seen  # Nothing was sent to the helper.
    asyncio.run(desk.desktop.observe(desk.thread, {"zoom": 4}))  # Another element: allowed.
    assert desk.requests[-1]["zoom"] == [400, 10, 600, 30]


# ---- The worker's request and the host's request -----------------------------------------------------
def test_the_worker_takes_well_formed_masks_and_clears_them(monkeypatch):
    monkeypatch.setattr(worker, "input_desktop", lambda: "Default")
    monkeypatch.setattr(worker, "windows", lambda: [])
    monkeypatch.setattr(worker, "monitors", lambda: [])
    for bad in ({"windows": "111"}, {"windows": [True]}, {"fields": [{"hwnd": 1}]}, "all"):
        answer = worker.handle(
            json.dumps({"op": "observe", "screenshot": False, "masks": bad}).encode()
        )
        assert answer["ok"] is False and "Wallet" in answer["error"]
    good = {"windows": [111], "fields": [field(222, 60, "Edit", "Password", [1, 2, 3, 4])]}
    answer = worker.handle(
        json.dumps({"op": "observe", "screenshot": False, "masks": good}).encode()
    )
    assert answer["ok"] is True
    assert worker.WALLET_MASKS == worker.NO_MASKS  # Cleared when the request ends.


class FakeHelper:
    """A helper that records what the host sent and answers with an empty look."""

    def __init__(self) -> None:
        self.sent: list[bytes] = []
        self.stdin = self
        self.stdout = self

    def write(self, data: bytes) -> None:
        self.sent.append(data)

    async def drain(self) -> None:
        return None

    async def readline(self) -> bytes:
        return b'{"ok": true, "result": {"windows": [], "elements": [], "truncated": false}}\n'


def test_the_host_sends_masks_only_when_there_are_some(desk, tmp_path, monkeypatch):
    helper = FakeHelper()

    async def warm(self):
        return helper

    monkeypatch.setattr(Desktop, "warm_helper", warm)
    # Only the worker() method is the real one here: the desk's stub is replaced for this test.
    real = Desktop.worker
    monkeypatch.setattr(desk.desktop, "worker", real.__get__(desk.desktop))
    asyncio.run(desk.desktop.worker({"op": "observe", "screenshot": False}))
    assert json.loads(helper.sent[-1]) == {"op": "observe", "screenshot": False}  # Unchanged.
    wallet_on(tmp_path)
    wallet_session.mark_window(111)
    asyncio.run(desk.desktop.worker({"op": "observe", "screenshot": False}))
    sent = json.loads(helper.sent[-1])
    assert sent["masks"] == {"windows": [111], "fields": []}
    asyncio.run(desk.desktop.worker({"op": "observe", "screenshot": False, "masks": "x"}))
    assert json.loads(helper.sent[-1])["masks"] == {"windows": [111], "fields": []}
