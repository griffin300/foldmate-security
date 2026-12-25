"""Wallet W4: the model's two tools and every gate in front of them (round 06; design sections
2.1, 2.2, 3.3, 3.4, 6.1-6.3, and the USER DECISIONS 1, 2, 3 and 9).

The desktop helper is a stub that answers from a made-up look and records every request. Nothing
reaches UI Automation, SendInput, PowerShell or the real desktop. The canaries are synthetic. None of
them may appear in a result, an error, a stored row, a card, an audit row or a log: the one place a
value may appear is the request to the helper's wallet_fill op, which these tests read.
"""

from __future__ import annotations

import asyncio
import copy
import json
import secrets
import time
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell import approval_modes, desktop_service, desktop_timeline, lockdown, wallet_session
from bot_shell.desktop_service import COMMAND, COMMAND_TOOLS, NAMES, Desktop, element_line
from bot_shell.manager import Manager
from bot_shell.native_coder import NativeCoder
from bot_shell.router import InferenceQueue, Router, Tool
from bot_shell.secure_store import EncryptedStore
from bot_shell.store import StateError
from bot_shell.wallet import Wallet
from bot_shell.wallet_redact import FIELD_MASK, digits
from bot_shell.wallet_tools import (
    FIELDS,
    FILL,
    FILL_SCHEMA,
    LIST,
    LIST_SCHEMA,
    WalletTools,
)
from bot_shell.wallet_tools import (
    NAMES as WALLET_NAMES,
)

PHRASE = "synthetic wallet phrase 2026"
PW = "Canary-Passw0rd-7Qz"
USER = "canary.user.7Qz"
CARD = "4242424242424242"
CARD_SPACED = "4242 4242 4242 4242"
CARD_DASHED = "4242-4242-4242-4242"
LOCKED_TEXT = "Unlock the Wallet first."
PICK_TEXT = "Pick the field this is for, or fill it yourself."
DESIGN_FIELDS = [
    "username",
    "password",
    "totp_code",  # WALLETTOTP: the one-time code, computed at fill (never a stored value).
    "email_code",  # MAILCODE: a code the site emailed, read from the person's own mail connection.
    "card_number",
    "card_holder",
    "card_expiry",
    "card_cvc",
    "address_line1",
    "address_city",
    "address_postal",
    "address_country",
    "address_phone",
    "address_email",
]
CHROME = {
    "hwnd": 111,
    "pid": 50,
    "title": "Shop - Chrome",
    "app": "chrome.exe",
    "focused": True,
    "minimized": False,
    "rect": [0, 0, 800, 600],
}
SECURITY = {
    "hwnd": 222,
    "pid": 60,
    "title": "Windows Security",
    "app": "securityhealthui.exe",
    "focused": False,
    "minimized": False,
    "rect": [0, 0, 400, 300],
}
MANAGER = {
    "hwnd": 444,
    "pid": 80,
    "title": "Vault",
    "app": "1password.exe",
    "focused": False,
    "minimized": False,
    "rect": [0, 0, 300, 300],
}
OWN = {
    "hwnd": 333,
    "pid": 70,
    "title": "Foldmate",
    "app": "foldmate.exe",
    "focused": False,
    "minimized": False,
    "rect": [0, 0, 300, 300],
}
_CIPHER = AESGCM(AESGCM.generate_key(bit_length=256))


def fake_protect(data: bytes, *, decrypt: bool = False) -> bytes:
    """Stands in for DPAPI: authenticated, never the plain bytes on disk."""
    if decrypt:
        return _CIPHER.decrypt(data[:12], data[12:], b"w4-fixture")
    nonce = secrets.token_bytes(12)
    return nonce + _CIPHER.encrypt(nonce, data, b"w4-fixture")


class Clock:
    """A clock the idle lock reads: tests move it on."""

    def __init__(self) -> None:
        self.now = 1_000_000.0

    def monotonic(self) -> float:
        return self.now

    def wall(self) -> float:
        return self.now


def look_elements() -> list[dict]:
    def element(role, name, rect, password=False):
        return {
            "role": role,
            "name": name,
            "rect": list(rect),
            "enabled": True,
            "focused": False,
            "offscreen": False,
            "password": password,
            "actions": ["set_text"] if role == "Edit" else ["press"],
        }

    return [
        element("Edit", "Email", (10, 10, 300, 30)),  # 1
        element("Edit", "Password", (10, 50, 300, 70), password=True),  # 2
        element("Edit", "Search", (10, 90, 300, 110)),  # 3
        element("Edit", "Card number", (10, 130, 300, 150)),  # 4
        element("Edit", "Expiration date", (10, 170, 300, 190)),  # 5
        element("Edit", "Security code", (10, 210, 300, 230)),  # 6
        element("Edit", "Street address", (10, 250, 300, 270)),  # 7
        element("Button", "Pay now", (10, 290, 300, 310)),  # 8
    ]


class Helper:
    """Stands in for the desktop helper: answers bar and wallet_fill, records every request."""

    def __init__(self) -> None:
        self.requests: list[dict] = []
        self.site = "github.com"
        self.bar_error: str | None = None
        self.fill_error: Exception | None = None
        self.same = True

    async def __call__(self, request: dict) -> dict:
        self.requests.append(copy.deepcopy(request))
        op = request["op"]
        if op == "bar":
            if self.bar_error:
                raise StateError(self.bar_error)
            return {"site": self.site}
        if op == "wallet_fill":
            if self.fill_error is not None:
                raise self.fill_error
            return {"filled": True, "verified": True, "method": "value", "page_same": self.same}
        return {"done": op}

    def ops(self, name: str) -> list[dict]:
        return [request for request in self.requests if request["op"] == name]


class Host:
    """One conversation with a bot that holds the Wallet tools, a Wallet with three items, and a
    desktop whose helper is the stub above."""

    store: EncryptedStore
    wallet: Wallet
    desktop: Desktop
    helper: Helper
    router: Router
    thread: str
    login: str
    card: str
    address: str


@pytest.fixture(autouse=True)
def nothing_held():
    wallet_session.release()
    yield
    wallet_session.release()


@pytest.fixture
def host(tmp_path):
    store = EncryptedStore(tmp_path / "w4.enc", AESGCM.generate_key(bit_length=256))
    folder = tmp_path / "wallet"
    folder.mkdir()
    wallet = Wallet(folder, protect=fake_protect, listener=wallet_session.follow)
    wallet.setup(passphrase=PHRASE, currency="USD", per_purchase=10_000, monthly=50_000)
    h = Host()
    h.login = wallet.add(
        "login", {"label": "GitHub", "sites": ["github.com"], "username": USER, "password": PW}
    )
    h.card = wallet.add(
        "card",
        {
            "label": "Visa",
            "sites": ["shop.example"],
            "holder": "Canary Holder",
            "number": CARD_SPACED,
            "expiry": "12/30",
        },
    )
    h.address = wallet.add(
        "address",
        {
            "label": "Home",
            "sites": ["shop.example"],
            "line1": "1 Test Road",
            "city": "Testville",
            "postal": "12345",
            "country": "US",
            "phone": "+1 555 0100",
            "email": "home@example.test",
        },
    )
    desktop = Desktop(store)
    h.helper = Helper()
    desktop.worker = h.helper
    router = Router(store, [], InferenceQueue())
    router.register_desktop(desktop.tools())
    tools = WalletTools(store, desktop, wallet)
    router.register_wallet(tools.tools())
    router.chat_only = lambda thread: True
    bot = store.create_bot("Aster", "", None, set(NAMES) | COMMAND_TOOLS | WALLET_NAMES)
    thread = store.create_thread(bot, "Shop", "goal")
    store.append(thread, "user", {"text": "Buy the thing"})
    h.store, h.wallet, h.desktop, h.router, h.thread = store, wallet, desktop, router, thread
    h.tools = tools
    yield h
    store.close()


def observe(h: Host, target: int = 111, windows: list[dict] | None = None) -> None:
    """A look as desktop_observe stores it: the windows, the numbered elements, the target."""
    listed = windows if windows is not None else [CHROME, SECURITY, MANAGER, OWN]
    h.desktop.observed[h.thread] = {
        "windows": copy.deepcopy(listed),
        "elements": copy.deepcopy(look_elements()),
        "target": target,
        "expires": time.time() + 600,
        "look": 1,
    }


def send(h: Host, name: str, args: dict):
    return asyncio.run(h.router.dispatch(h.thread, name, args))


def decide(h: Host, call_id: str):
    h.store.decide(h.thread, call_id, approve=True)
    return asyncio.run(h.router.continue_call(h.thread, call_id))


def set_mode(h: Host, value: str) -> None:
    approval_modes.set_mode(h.store, h.thread, value)


def offered(h: Host) -> set[str]:
    return {tool["name"] for tool in h.router.available(h.thread)}


def fill_args(h: Host, element: int = 2, field: str = "password", handle: str | None = None):
    return {"element": element, "handle": handle or h.login, "field": field}


def calls(h: Host) -> list[tuple[str, str]]:
    with h.store.db() as db:
        return [
            (row[0], row[1])
            for row in db.execute("SELECT tool, state FROM calls WHERE thread_id=?", (h.thread,))
        ]


def stored(h: Host) -> dict:
    """Everything this conversation keeps: its events and its call rows, as they are saved."""
    with h.store.db() as db:
        rows = [
            dict(row) for row in db.execute("SELECT * FROM calls WHERE thread_id=?", (h.thread,))
        ]
    return {"events": h.store.events(h.thread, limit=100), "calls": rows}


def shown(value) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def assert_clean(*values) -> None:
    """No canary in any spelling: the password exactly, the username in any case, the card with any
    spacing or dashes, and its digits read in order."""
    for value in values:
        text = shown(value)
        assert PW not in text
        assert USER.lower() not in text.lower()
        assert CARD_SPACED not in text and CARD_DASHED not in text
        assert CARD not in digits(text)


def mark(h: Host, key: str) -> None:
    with h.store.db() as db:
        db.execute("INSERT INTO shell_meta VALUES (?,?)", (key, "1"))


# ---- The two tools' shape: no value can be sent to them -------------------------------------------
def test_the_schemas_take_handles_and_field_names_and_nothing_else():
    fill = FILL_SCHEMA["function"]["parameters"]
    assert FILL_SCHEMA["function"]["name"] == FILL
    assert fill["additionalProperties"] is False
    assert set(fill["properties"]) == {"element", "handle", "field"}
    assert set(fill["required"]) == {"element", "handle", "field"}
    assert "text" not in fill["properties"] and "value" not in fill["properties"]
    assert fill["properties"]["field"]["enum"] == DESIGN_FIELDS
    assert tuple(FIELDS) == tuple(DESIGN_FIELDS)
    listing = LIST_SCHEMA["function"]["parameters"]
    assert listing["additionalProperties"] is False and listing["properties"] == {}


@pytest.mark.parametrize(
    "extra", [{"text": PW}, {"value": PW}, {"secret": PW}, {"cvc": "123"}, {"card_cvc": "123"}]
)
def test_a_fill_with_a_value_or_any_other_key_is_refused_before_any_card(host, extra):
    observe(host)
    with pytest.raises(StateError):
        send(host, FILL, fill_args(host) | extra)
    assert host.helper.ops("wallet_fill") == [] and calls(host) == []


def test_a_list_with_arguments_is_refused(host):
    with pytest.raises(StateError):
        send(host, LIST, {"text": PW})
    assert calls(host) == []


@pytest.mark.parametrize(
    "args",
    [
        {"element": True, "handle": "0" * 32, "field": "password"},
        {"element": 0, "handle": "0" * 32, "field": "password"},
        {"element": 2, "handle": "NOT-A-HANDLE", "field": "password"},
        {"element": 2, "handle": "0" * 32, "field": "address_name"},
        {"element": 2, "handle": "0" * 32},
    ],
)
def test_a_fill_with_a_bad_number_handle_or_field_is_refused(host, args):
    with pytest.raises(StateError):
        send(host, FILL, args)
    assert calls(host) == []


def test_the_tools_are_the_wallet_family_and_always_ask_first(host):
    tools = {tool.name: tool for tool in host.tools.tools()}
    assert set(tools) == {LIST, FILL}
    assert all(tool.family == "wallet" and tool.approval for tool in tools.values())
    with pytest.raises(StateError):
        host.router.register_wallet([Tool("desktop_click", "desktop", host.tools.run_list)])


# ---- Gates: each one hides the tools and refuses a call, before any card or helper request --------
def cloud_link(h: Host) -> None:
    h.router.cloud_optins = lambda thread: frozenset({"desktop", "commands", "opencode", "mcp"})


def phone_turn(h: Host) -> None:
    h.store.append(h.thread, "user", {"text": "from the phone", "phone": True})


def automation(h: Host) -> None:
    mark(h, "automation-thread:" + h.thread)


def program(h: Host) -> None:
    mark(h, "api-thread:" + h.thread)


def code_tab(h: Host) -> None:
    h.router.chat_only = lambda thread: False


@pytest.mark.parametrize(
    "gate", [cloud_link, phone_turn, automation, program, code_tab], ids=lambda f: f.__name__
)
def test_each_gate_hides_and_refuses_the_wallet(host, gate):
    observe(host)
    set_mode(host, "full")
    gate(host)
    assert not (WALLET_NAMES & offered(host))
    with pytest.raises(StateError):
        send(host, FILL, fill_args(host))
    with pytest.raises(StateError):
        send(host, LIST, {})
    assert host.helper.ops("wallet_fill") == [] and calls(host) == []


def test_a_cloud_link_opted_into_desktop_cannot_reach_the_wallet(host):
    cloud_link(host)
    observe(host)
    with pytest.raises(StateError, match="local model"):
        send(host, FILL, fill_args(host))


def test_a_bot_without_the_wallet_grant_is_refused(host):
    other = host.store.create_bot("Bea", "", None, set(NAMES) | COMMAND_TOOLS)
    thread = host.store.create_thread(other, "Shop 2", "goal")
    host.store.append(thread, "user", {"text": "hello"})
    with pytest.raises(StateError, match="not available to this bot"):
        asyncio.run(host.router.dispatch(thread, LIST, {}))


def test_lockdown_pauses_the_wallet_for_the_model(host, monkeypatch):
    monkeypatch.setattr(lockdown, "_active", True)
    observe(host)
    assert not (WALLET_NAMES & offered(host))
    with pytest.raises(lockdown.LockdownError):
        send(host, LIST, {})
    with pytest.raises(lockdown.LockdownError):
        send(host, FILL, fill_args(host))
    assert host.helper.ops("wallet_fill") == []


def test_the_wallet_is_offered_to_the_model_in_a_local_chat_only(host):
    assert WALLET_NAMES <= offered(host)


def test_the_model_is_offered_the_wallet_schemas(host, monkeypatch):
    monkeypatch.setenv("FOLDMATE_LEAN_CONTEXT", "0")  # 1.1.8's request shape: the wallet's schemas at once.
    schemas = asyncio.run(Manager(host.store, host.router).schemas(host.thread))
    names = {schema["function"]["name"] for schema in schemas}
    assert WALLET_NAMES <= names


def test_a_locked_wallet_refuses_before_any_card(host):
    observe(host)
    host.wallet.lock()
    with pytest.raises(StateError) as info:
        send(host, FILL, fill_args(host))
    assert str(info.value) == LOCKED_TEXT
    assert calls(host) == [] and host.helper.ops("wallet_fill") == []


@pytest.mark.parametrize("mode", ["ask", "full"])
@pytest.mark.parametrize(
    "site", ["evil.example", "github.com.evil.net", "paypa1.com", "githu8.com", "gith-ub.com"]
)
def test_an_unbound_page_is_refused_before_any_card_in_every_mode(host, mode, site):
    observe(host)
    set_mode(host, mode)
    host.helper.site = site
    with pytest.raises(StateError) as info:
        send(host, FILL, fill_args(host))
    assert str(info.value) == f"No Wallet item is bound to {site}. Add it in Wallet & passwords."
    assert calls(host) == [] and host.helper.ops("wallet_fill") == []
    assert [row["outcome"] for row in host.wallet.activity()][:1] == ["unbound"]


@pytest.mark.parametrize(
    "message",
    [
        "Fills work only on https pages.",
        "Foldmate can't tell which site this page is, so nothing was filled.",
    ],
)
def test_a_page_that_is_not_a_plain_https_host_is_refused(host, message):
    observe(host)
    host.helper.bar_error = message
    with pytest.raises(StateError) as info:
        send(host, FILL, fill_args(host))
    assert str(info.value) == message
    assert host.helper.ops("wallet_fill") == []


def test_a_field_whose_name_does_not_match_its_kind_is_refused(host):
    observe(host)
    with pytest.raises(StateError) as info:
        send(host, FILL, fill_args(host, element=3, field="password"))  # "Search"
    assert str(info.value) == PICK_TEXT
    assert calls(host) == []


def test_a_card_field_on_a_login_item_is_refused(host):
    observe(host)
    with pytest.raises(StateError, match="not in this kind of item"):
        send(host, FILL, {"element": 4, "handle": host.login, "field": "card_number"})


def test_the_security_code_is_never_a_model_value(host):
    observe(host)
    with pytest.raises(StateError) as info:
        send(host, FILL, {"element": 6, "handle": host.card, "field": "card_cvc"})
    # W600: the person types it at a hand-over; no purchase card types it (base-r1-X1).
    assert str(info.value) == (
        "The Wallet never stores a security code, so nothing was filled: the person types it. Hand that "
        "field over with desktop_hand_over."
    )
    assert host.helper.ops("wallet_fill") == []


@pytest.mark.parametrize("window", [SECURITY, MANAGER, OWN], ids=["security", "manager", "own"])
def test_a_sensitive_or_own_window_is_never_filled(host, window):
    observe(host, target=window["hwnd"], windows=[window])
    with pytest.raises(StateError):
        send(host, FILL, fill_args(host))
    assert host.helper.ops("wallet_fill") == []


def test_a_fill_with_no_observation_or_an_element_out_of_range_is_refused(host):
    with pytest.raises(StateError):
        send(host, FILL, fill_args(host))
    observe(host)
    with pytest.raises(StateError):
        send(host, FILL, fill_args(host, element=99))
    assert calls(host) == []


# ---- The Full-access matrix (design 6.1; USER DECISION 1) -----------------------------------------
def test_a_bound_login_fill_runs_without_a_card_in_full_access(host):
    set_mode(host, "full")
    observe(host)
    sent = send(host, FILL, fill_args(host))
    assert sent["status"] == "returned"
    assert sent["result"]["filled"] == "Password for github.com"
    assert sent["result"]["verified"] is True
    [request] = host.helper.ops("wallet_fill")
    assert request["value"] == PW
    assert request["site"] == "github.com"
    assert (request["hwnd"], request["role"], request["name"]) == (111, "Edit", "Password")
    assert request["expected"] == {"pid": 50, "app": "chrome.exe"}
    assert_clean(sent["result"], stored(host), desktop_timeline.timeline(host.store, host.thread))


def test_a_bound_address_fill_runs_without_a_card_in_full_access(host):
    host.helper.site = "shop.example"
    set_mode(host, "full")
    observe(host)
    sent = send(host, FILL, {"element": 7, "handle": host.address, "field": "address_line1"})
    assert sent["status"] == "returned"
    assert sent["result"]["filled"] == "Address line for shop.example"
    [request] = host.helper.ops("wallet_fill")
    assert request["value"] == "1 Test Road"


def test_a_card_fill_asks_in_full_access_and_fills_once_approved(host):
    host.helper.site = "shop.example"
    set_mode(host, "full")
    observe(host)
    waiting = send(host, FILL, {"element": 4, "handle": host.card, "field": "card_number"})
    assert waiting["status"] == "approval_required"
    assert host.helper.ops("wallet_fill") == []
    card = host.desktop.review(host.thread, waiting["call_id"])
    assert card["tool"] == FILL
    assert "Card number" in card["summary"] and "Visa" in card["summary"]
    assert "shop.example" in card["summary"] and card["version"]
    assert_clean(card, waiting)
    result = decide(host, waiting["call_id"])
    assert result["status"] == "returned"
    assert result["result"]["filled"] == "Card number for shop.example"
    [request] = host.helper.ops("wallet_fill")
    assert request["value"] == CARD
    assert_clean(result, stored(host))


def test_a_login_fill_asks_when_the_turn_is_tainted_in_full_access(host):
    set_mode(host, "full")
    observe(host)
    host.desktop.tainted[host.thread] = host.desktop.latest_user(host.thread)
    sent = send(host, FILL, fill_args(host))
    assert sent["status"] == "approval_required"
    assert host.helper.ops("wallet_fill") == []


@pytest.mark.parametrize("mode", ["ask", "auto"])
def test_a_login_fill_asks_in_ask_and_approve_for_me(host, mode):
    set_mode(host, mode)
    observe(host)
    waiting = send(host, FILL, fill_args(host))
    assert waiting["status"] == "approval_required"
    assert host.helper.ops("wallet_fill") == []
    result = decide(host, waiting["call_id"])
    assert (
        result["status"] == "returned" and result["result"]["filled"] == "Password for github.com"
    )
    assert_clean(result, stored(host))


def test_the_auto_approval_note_names_the_call_and_never_a_value(host):
    set_mode(host, "full")
    observe(host)
    send(host, FILL, fill_args(host))
    notes = [
        event["body"] for event in host.store.events(host.thread) if event["kind"] == "decision"
    ]
    assert notes and notes[-1]["text"].startswith("Auto-approved (Full access): wallet_fill")
    assert_clean(notes)


def test_the_list_runs_without_a_card_in_full_access(host):
    set_mode(host, "full")
    sent = send(host, LIST, {})
    assert sent["status"] == "returned"


def test_the_list_asks_once_per_conversation_in_ask_mode(host):
    waiting = send(host, LIST, {})
    assert waiting["status"] == "approval_required"
    assert decide(host, waiting["call_id"])["status"] == "returned"
    again = send(host, LIST, {})
    assert again["status"] == "returned"


@pytest.mark.parametrize(
    ("mode", "name", "args", "expected"),
    [
        ("ask", FILL, {"element": 2, "handle": "a" * 32, "field": "password"}, None),
        ("auto", FILL, {"element": 2, "handle": "a" * 32, "field": "password"}, None),
        ("full", FILL, {"element": 2, "handle": "a" * 32, "field": "password"}, "login"),
        ("full", FILL, {"element": 4, "handle": "a" * 32, "field": "card_number"}, None),
        ("full", FILL, {"element": 7, "handle": "a" * 32, "field": "address_line1"}, "login"),
        ("full", LIST, {}, "login"),
        ("ask", LIST, {}, None),
    ],
)
def test_the_approval_matrix_for_the_wallet_family(host, mode, name, args, expected):
    set_mode(host, mode)
    observe(host)
    label = approval_modes.allows_tool(host.store, host.thread, name, "wallet", args)
    if expected is None:
        assert label is None
    else:
        assert label == approval_modes.LABELS["full"]


def test_a_tainted_full_access_login_fill_keeps_its_card(host):
    set_mode(host, "full")
    observe(host)
    host.desktop.tainted[host.thread] = host.desktop.latest_user(host.thread)
    assert (
        approval_modes.allows_tool(host.store, host.thread, FILL, "wallet", fill_args(host)) is None
    )


# ---- The bar and the list ---------------------------------------------------------------------------
def test_the_list_shows_no_username_or_password_and_marks_the_bound_page(host):
    set_mode(host, "full")
    observe(host)
    sent = send(host, LIST, {})
    items = sent["result"]["items"]
    assert [item["label"] for item in items] == ["GitHub", "Visa", "Home"]
    for item in items:
        assert set(item) <= {
            "handle",
            "kind",
            "label",
            "shown",
            "bound_sites",
            "bound_here",
            "has_code",
        }
    by_label = {item["label"]: item for item in items}
    assert by_label["GitHub"]["bound_here"] is True
    assert by_label["Visa"]["bound_here"] is False
    assert by_label["Visa"]["shown"].endswith("4242") and CARD not in by_label["Visa"]["shown"]
    assert_clean(sent["result"], stored(host))


def test_the_list_still_lists_when_the_page_is_not_a_browser(host):
    set_mode(host, "full")
    observe(host)
    host.helper.bar_error = (
        "Foldmate reads an address bar only in a browser, so nothing was filled."
    )
    sent = send(host, LIST, {})
    assert sent["status"] == "returned"
    assert all(item["bound_here"] is False for item in sent["result"]["items"])


def test_the_bar_is_read_by_the_helper_for_the_window_observed(host):
    set_mode(host, "full")
    observe(host)
    send(host, FILL, fill_args(host))
    bars = host.helper.ops("bar")
    assert bars and bars[0]["hwnd"] == 111
    assert bars[0]["expected"] == {"pid": 50, "app": "chrome.exe"}


# ---- What a fill leaves behind -----------------------------------------------------------------------
def test_a_fill_marks_the_field_and_the_next_look_shows_no_value(host):
    set_mode(host, "full")
    observe(host)
    send(host, FILL, fill_args(host))
    key = wallet_session.field_key(111, 50, "Edit", "Password", [10, 50, 300, 70])
    assert wallet_session.field_masked(key)
    line = element_line(2, look_elements()[1], 111, [CHROME])
    assert FIELD_MASK in line and PW not in line


def test_a_fill_is_audited_with_its_handle_field_site_and_outcome_only(host):
    set_mode(host, "full")
    observe(host)
    send(host, FILL, fill_args(host))
    row = host.wallet.activity()[0]
    assert row["outcome"] == "filled"
    assert (row["field"], row["site"], row["handle"]) == ("password", "github.com", host.login)
    assert_clean(host.wallet.activity())


def test_a_page_that_changes_during_a_fill_is_reported_and_nothing_is_undone(host):
    set_mode(host, "full")
    observe(host)
    host.helper.same = False
    sent = send(host, FILL, fill_args(host))
    assert sent["status"] == "returned"
    assert sent["result"]["page_changed"] is True
    assert len(host.helper.ops("wallet_fill")) == 1
    assert host.desktop.observed.get(host.thread) is None  # Numbers start over from a look.


def test_a_refused_fill_says_nothing_of_the_value(host):
    set_mode(host, "full")
    observe(host)
    host.helper.fill_error = StateError("The Wallet could not fill that field; nothing was filled.")
    sent = send(host, FILL, fill_args(host))
    assert sent["status"] == "rejected"
    assert_clean(sent, stored(host))


def test_an_unexpected_helper_failure_carries_no_value_either(host):
    set_mode(host, "full")
    observe(host)
    host.helper.fill_error = RuntimeError(f"helper said {PW} {CARD}")
    sent = send(host, FILL, fill_args(host))
    assert sent["status"] == "uncertain"
    assert_clean(sent, stored(host))


def test_the_approval_card_names_the_item_and_field_but_never_the_value(host):
    set_mode(host, "ask")
    observe(host)
    waiting = send(host, FILL, fill_args(host))
    card = host.desktop.review(host.thread, waiting["call_id"])
    assert "Password" in card["summary"] and "GitHub" in card["summary"]
    assert_clean(card, waiting, stored(host))


def test_a_fill_approved_after_the_wallet_locked_refuses_and_fills_nothing(host):
    set_mode(host, "ask")
    observe(host)
    waiting = send(host, FILL, fill_args(host))
    host.wallet.lock()
    sent = decide(host, waiting["call_id"])
    assert sent["status"] == "rejected"
    assert host.helper.ops("wallet_fill") == []
    assert_clean(sent)


def test_a_card_fill_without_limits_is_refused_after_approval(host):
    host.wallet.set_limits(currency="USD", per_purchase=None, monthly=None)
    host.helper.site = "shop.example"
    set_mode(host, "full")
    observe(host)
    waiting = send(host, FILL, {"element": 4, "handle": host.card, "field": "card_number"})
    sent = decide(host, waiting["call_id"])
    assert sent["status"] == "rejected"
    assert "Set the per-purchase and monthly limits" in sent.get("error", "")
    assert host.helper.ops("wallet_fill") == []


# ---- Decision 3: PC commands and unsandboxed OpenCode pause while the Wallet is unlocked ------------
def test_an_unlocked_wallet_pauses_pc_commands_until_it_locks(host):
    assert wallet_session.current() is not None
    with pytest.raises(StateError) as info:
        send(host, COMMAND, {"command": "Get-Date"})
    assert str(info.value) == wallet_session.PC_PAUSED
    host.wallet.lock()
    # Get-Clipboard: a command that still asks in Ask mode (Get-Date is read-only, PSFIXB D3).
    sent = send(host, COMMAND, {"command": "Get-Clipboard"})
    assert sent["status"] == "approval_required"


def test_an_unlocked_wallet_stops_command_jobs_and_unsandboxed_opencode(host, tmp_path):
    owner = host.desktop.command_owner(host.thread)
    assert host.desktop.command_authorized(owner) is False
    with pytest.raises(StateError) as info:
        asyncio.run(NativeCoder.launch(tmp_path, None, None, None, None))
    assert str(info.value) == wallet_session.PC_PAUSED
    assert wallet_session.pc_work_paused() is True
    host.wallet.lock()
    assert wallet_session.pc_work_paused() is False


class RunningPowerShell:
    """A synthetic PowerShell: it prints nothing and runs until it is stopped. Its job's close ends
    it when ``job_ends_it`` (the real job kills the whole tree); otherwise only a stopped wait can
    end it, as for a process that had left its job."""

    def __init__(self, job_ends_it: bool) -> None:
        self.job_ends_it = job_ends_it
        self.gate = asyncio.Event()
        self.returncode: int | None = None
        self.stdout = self.stdin = self
        self.reads, self.data = 0, b""

    def write(self, data: bytes) -> None:
        self.data += data

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass

    async def read(self, size: int) -> bytes:
        self.reads += 1
        await self.gate.wait()
        return b""

    async def wait(self) -> int:
        await self.gate.wait()
        return 0


def fake_powershell(monkeypatch, job_ends_it: bool):
    """Stands in for the Windows job and the PowerShell spawn: (processes, jobs, started)."""
    from bot_shell import command_shell, windows_job
    from tests.fixtures import pc_shell

    processes, jobs, started = [], [], asyncio.Event()

    class Job:
        def __init__(self, **limits) -> None:
            self.closed = 0
            jobs.append(self)

        def hold(self, process) -> None:
            pass

        def close(self) -> None:
            self.closed += 1
            if job_ends_it:
                for process in processes:
                    process.gate.set()

    async def spawn(*args, **kwargs):
        process = RunningPowerShell(job_ends_it)
        processes.append(process)
        started.set()
        return process

    monkeypatch.setattr(windows_job, "WindowsJob", Job)
    monkeypatch.setattr(command_shell, "Pipe", pc_shell.Pipe)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    return processes, jobs, started


def command_args(folder) -> dict:
    return {
        "command": "Start-Sleep -Seconds 600",
        "working_folder": str(folder),
        "timeout_seconds": 600,
    }


@pytest.mark.parametrize("job_ends_it", [True, False], ids=["job ends it", "only the stop ends it"])
async def test_an_unlock_stops_a_pc_command_already_running(
    host, monkeypatch, tmp_path, job_ends_it
):
    """Decision 3 (round 06, 2026-10-22): an unlock stops a PC command that is running now, not only
    one that would start: its job closes, its wait ends, and the answer says so in fixed words."""
    processes, jobs, started = fake_powershell(monkeypatch, job_ends_it)
    command = asyncio.create_task(host.desktop.run_command(host.thread, command_args(tmp_path)))
    await asyncio.wait_for(started.wait(), 5)
    host.desktop.stop_commands_now()  # The unlock's listener makes this same call.
    result = await asyncio.wait_for(command, 5)
    assert result["stopped"] == desktop_service.COMMAND_STOPPED
    assert result["timed_out"] is False and result["exit_code"] is None
    assert [job.closed for job in jobs] == [1]
    assert host.desktop.commands_running == set()
    assert PW not in str(result)


async def test_an_unlock_while_powershell_starts_stops_the_command_before_it_waits(
    host, monkeypatch, tmp_path
):
    processes, jobs, _ = fake_powershell(monkeypatch, True)
    start = asyncio.create_subprocess_exec

    async def unlocking_start(*args, **kwargs):
        host.desktop.stop_commands_now()  # The unlock lands while PowerShell is starting.
        return await start(*args, **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", unlocking_start)
    result = await asyncio.wait_for(
        host.desktop.run_command(host.thread, command_args(tmp_path)), 5
    )
    assert result["stopped"] == desktop_service.COMMAND_STOPPED
    assert processes[0].reads == 0 and [job.closed for job in jobs] == [1]


# ---- The host's hold: one Wallet, registered on unlock and every change, released on lock ----------
def test_unlock_holds_the_values_and_a_lock_drops_them(tmp_path):
    folder = tmp_path / "w"
    folder.mkdir()
    wallet = Wallet(folder, protect=fake_protect, clock=Clock(), listener=wallet_session.follow)
    wallet.setup(passphrase=PHRASE)
    assert wallet_session.current() is not None
    wallet.add("login", {"label": "GitHub", "sites": ["github.com"], "password": PW})
    assert wallet_session.mask(PW) != PW
    wallet.lock()
    assert wallet_session.current() is None
    assert wallet_session.mask(PW) == PW


def test_an_idle_lock_drops_the_values(tmp_path):
    folder = tmp_path / "w"
    folder.mkdir()
    clock = Clock()
    wallet = Wallet(folder, protect=fake_protect, clock=clock, listener=wallet_session.follow)
    wallet.setup(passphrase=PHRASE)
    wallet.add("login", {"label": "GitHub", "sites": ["github.com"], "password": PW})
    clock.now += 901
    assert wallet_session.current() is None


def test_a_change_holds_the_new_value_and_keeps_the_field_masks(tmp_path):
    folder = tmp_path / "w"
    folder.mkdir()
    wallet = Wallet(folder, protect=fake_protect, listener=wallet_session.follow)
    wallet.setup(passphrase=PHRASE)
    key = wallet_session.field_key(1, 2, "Edit", "Password", [1, 2, 3, 4])
    assert wallet_session.mark_field(key) is True
    wallet.add(
        "login", {"label": "Mail", "sites": ["mail.example"], "password": "NewPw-Canary-9Zq"}
    )
    assert wallet_session.mask("NewPw-Canary-9Zq") != "NewPw-Canary-9Zq"
    assert wallet_session.field_masked(key)


def test_the_target_of_an_item_is_its_kind_sites_and_label_only(host):
    assert host.wallet.target(host.login) == {
        "kind": "login",
        "sites": ["github.com"],
        "label": "GitHub",
    }


def test_the_lockdown_refusal_for_the_wallet_is_a_lockdown_error():
    assert isinstance(lockdown.REFUSALS["wallet"](), lockdown.LockdownError)


def test_the_phone_is_told_wallet_actions_are_approved_on_the_pc():
    from bot_shell import remote_web

    # "this computer" wording (batch 519).
    assert remote_web.PC_ONLY["wallet"] == "Wallet actions are approved on your computer."


def test_the_host_registers_the_wallet_tools_beside_the_desktop(tmp_path):
    """create_app with a desktop registers the two tools in the router (round 06, W4): the
    model is then offered them where the gates allow, and never without the desktop."""
    from bot_shell.web import create_app

    store = EncryptedStore(tmp_path / "wiring.enc", AESGCM.generate_key(bit_length=256))
    manager = Manager(store, Router(store, [], InferenceQueue()))
    create_app(store, "key", manager=manager, desktop=Desktop(store))
    assert WALLET_NAMES <= set(manager.router.tools)
    assert manager.router.tools[FILL].family == "wallet"
    store.close()


def test_the_wallet_is_granted_to_a_bot_only_when_the_person_says_so(host):
    """The access route grants the Wallet's tools as it does PC commands: off for a bot until the
    person turns it on, kept as it was when they don't say (round 06, W4)."""
    from bot_shell import recovery_access

    other = host.store.create_bot("Cora", "", None, set(NAMES))
    base = {"web": False, "coding": False, "confirm": True}
    args = {"private_home": host.store.path.parent, "coding": False}
    recovery_access.grant(host.store, host.router, other, base, **args)
    assert not (WALLET_NAMES & set(host.store.bot(other)["tools"]))
    recovery_access.grant(host.store, host.router, other, base | {"wallet": True}, **args)
    assert WALLET_NAMES <= set(host.store.bot(other)["tools"])
    recovery_access.grant(host.store, host.router, other, base, **args)  # Not said: kept.
    assert WALLET_NAMES <= set(host.store.bot(other)["tools"])
    with pytest.raises(StateError):
        recovery_access.grant(host.store, host.router, other, base | {"wallet": "yes"}, **args)


def test_an_unlocked_wallet_refuses_a_command_job_before_it_starts(host):
    """Decision 3 for command jobs: a job's start is refused while the Wallet is open, before any
    card or script, and the job's own authority check stops a running one."""
    from bot_shell.desktop_service import COMMAND_START

    with pytest.raises(StateError) as info:
        host.desktop.validate(host.thread, COMMAND_START, {"script": "Get-Date"})
    assert str(info.value) == wallet_session.PC_PAUSED
    host.wallet.lock()
    host.desktop.validate(host.thread, COMMAND_START, {"script": "Get-Date"})  # Now it may ask.


def test_the_approval_route_refuses_a_changed_card_and_fills_only_what_was_approved(tmp_path):
    """The PC's decision route (web.py): a card whose text changed since it was shown is refused
    with nothing filled; the card as shown, approved, fills once, and the record keeps no value."""
    from unittest.mock import AsyncMock

    from fastapi.testclient import TestClient

    from bot_shell.web import ORIGIN, create_app

    seeded = Wallet(tmp_path, protect=fake_protect)  # The file the host's own Wallet opens.
    seeded.setup(passphrase=PHRASE, currency="USD", per_purchase=10_000, monthly=50_000)
    seeded.add(
        "login", {"label": "GitHub", "sites": ["github.com"], "username": USER, "password": PW}
    )
    store = EncryptedStore(tmp_path / "route.enc", AESGCM.generate_key(bit_length=256))
    desktop = Desktop(store)
    helper = Helper()
    desktop.worker = helper
    manager = Manager(store, Router(store, [], InferenceQueue()))
    manager.schemas = AsyncMock(return_value=[])
    manager.model.complete = AsyncMock(return_value={"role": "assistant", "content": "ok"})
    manager.model.measure = AsyncMock(return_value={"tokens": 100, "capacity": 131072})
    app = create_app(store, "key", manager=manager, desktop=desktop)
    router = manager.router
    tools = router.tools[FILL].handler.__self__  # The host's WalletTools, with its own Wallet.
    tools.wallet._protect_fn = fake_protect
    tools.wallet.unlock(PHRASE)
    bot = store.create_bot("Aster", "", None, set())
    thread = store.create_thread(bot, "Shop", "goal")
    store.append(thread, "user", {"text": "Log in"})
    desktop.observed[thread] = {
        "windows": copy.deepcopy([CHROME, SECURITY, MANAGER, OWN]),
        "elements": copy.deepcopy(look_elements()),
        "target": 111,
        "expires": time.time() + 600,
        "look": 1,
    }
    args = {"element": 2, "handle": seeded_handle(tools.wallet), "field": "password"}
    with TestClient(app, base_url=ORIGIN) as client:
        csrf = client.post("/api/unlock", json={"key": "key"}, headers={"Origin": ORIGIN})
        headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf.json()["csrf"]}
        access = {"web": False, "coding": False, "wallet": True, "folder": "", "projects": {}}
        granted = client.post(
            f"/api/bots/{bot}/access", json=access | {"confirm": True}, headers=headers
        )
        assert granted.status_code == 200
        waiting = client.portal.call(router.dispatch, thread, FILL, args)
        assert waiting["status"] == "approval_required"
        shown = client.get(f"/api/threads/{thread}/desktop-approvals/{waiting['call_id']}")
        version = shown.json()["version"]
        assert shown.json()["tool"] == FILL and version
        changed = client.post(
            f"/api/threads/{thread}/desktop-approvals/{waiting['call_id']}",
            json={"approve": True, "version": "0" * 24},
            headers=headers,
        )
        assert (
            changed.status_code == 409 and "changed" in changed.text
        )  # The version check, as decide_desktop words it.
        assert helper.ops("wallet_fill") == []
        approved = client.post(
            f"/api/threads/{thread}/desktop-approvals/{waiting['call_id']}",
            json={"approve": True, "version": version},
            headers=headers,
        )
        assert approved.status_code == 200
    fills = helper.ops("wallet_fill")
    assert len(fills) == 1 and fills[0]["value"] == PW
    records = [event["body"] for event in store.events(thread) if event["kind"] == "specialist"]
    assert_clean(records, store.events(thread), shown.json())
    store.close()


def seeded_handle(wallet) -> str:
    """The handle of the one login in a Wallet (the route test's item)."""
    return wallet.list_items()[0]["handle"]


def test_a_failed_fill_still_masks_its_field(host):
    """A helper failure may have typed part of the value: the field shows its mask all the same."""
    set_mode(host, "full")
    observe(host)
    host.helper.fill_error = RuntimeError("the helper stopped part way")
    sent = send(host, FILL, fill_args(host))
    assert sent["status"] == "uncertain"
    key = wallet_session.field_key(111, 50, "Edit", "Password", [10, 50, 300, 70])
    assert wallet_session.field_masked(key)


def test_the_pc_lists_a_wallet_card_and_the_wallet_only_list_names_it(host):
    """The PC's waiting cards include the Wallet's; wallet_pending names them, which is how the
    phone's list leaves them out (remote_web.py approvals)."""
    set_mode(host, "ask")
    observe(host)
    waiting = send(host, FILL, fill_args(host))
    assert waiting["call_id"] in host.desktop.pending(host.thread)
    assert host.desktop.wallet_pending(host.thread) == [waiting["call_id"]]


LOAD_DESKTOP_WALLET = {"role": "assistant", "content": "", "tool_calls": [{"id": "c0", "type": "function", "function": {"name": "load_tools", "arguments": json.dumps({"families": ["desktop"]})}}]}


def test_the_wallet_schemas_wait_for_load_tools_at_level_2(host, monkeypatch):
    # LEANCONTEXT level 2 (the default, unset): the wallet's tools come with the desktop family.
    monkeypatch.delenv("FOLDMATE_LEAN_CONTEXT", raising=False)
    manager = Manager(host.store, host.router)
    waiting = {s["function"]["name"] for s in asyncio.run(manager.schemas(host.thread))}
    assert waiting == {"load_tools"}
    # The model's load_tools call is the real load: its next step is offered the wallet's tools.
    manager.model.measure = AsyncMock(return_value={"tokens": 100, "capacity": 131072})
    offered = []
    replies = iter(
        [
            LOAD_DESKTOP_WALLET,
            {"role": "assistant", "content": "Done."},
        ]
    )

    async def complete(messages, schemas):
        offered.append({s["function"]["name"] for s in schemas})
        return next(replies)

    manager.model.complete = complete
    host.store.append(host.thread, "user", {"text": "Use the wallet"})
    assert asyncio.run(manager.reply(host.thread)) == "answered"
    assert WALLET_NAMES <= offered[1]
