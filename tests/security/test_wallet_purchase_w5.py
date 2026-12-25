"""Wallet W5: the purchase guard (round 06; design section 4; USER DECISION 4 and the added opt-out
"Allow purchases in Full access without asking").

A card fill arms its browser window. In an armed window, a press that could buy (a click or a press
on any control, Enter or Space, a typed newline) needs a purchase card, whatever the mode, unless the
person's own switches waive it. The amount comes from the page and is checked against the
per-purchase, day and month limits before any card; an unknown amount needs typing on the card.

The desktop helper is a stub that answers from a made-up look and records every request. Nothing
reaches UI Automation, SendInput, PowerShell or the real desktop. The canaries are synthetic: no
card, toast, result, timeline row, error or stored row may carry them.
"""

from __future__ import annotations

import asyncio
import copy
import json
import re
import time

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell import approval_modes, toast, wallet_session
from bot_shell.desktop_service import COMMAND_TOOLS, NAMES, Desktop
from bot_shell.desktop_worker import NOT_IN_FRONT
from bot_shell.router import InferenceQueue, Router
from bot_shell.secure_store import EncryptedStore
from bot_shell.store import StateError
from bot_shell.wallet import Wallet
from bot_shell.wallet_redact import digits
from bot_shell.wallet_tools import FILL, WalletTools
from bot_shell.wallet_tools import NAMES as WALLET_NAMES

PHRASE = "synthetic wallet phrase 2026"
PW = "Canary-Passw0rd-7Qz"
USER = "canary.user.7Qz"
CARD = "4242424242424242"
CARD_SPACED = "4242 4242 4242 4242"
CARD_DASHED = "4242-4242-4242-4242"
SHOP = "shop.example"
PAGE_SAYS = "Total: $42.00"
CHROME = {
    "hwnd": 111,
    "pid": 50,
    "title": "Shop - Chrome",
    "app": "chrome.exe",
    "focused": True,
    "minimized": False,
    "rect": [0, 0, 800, 600],
}
OTHER_CHROME = {
    "hwnd": 112,
    "pid": 51,
    "title": "Other - Chrome",
    "app": "chrome.exe",
    "focused": False,
    "minimized": False,
    "rect": [0, 0, 800, 600],
}
_CIPHER = AESGCM(AESGCM.generate_key(bit_length=256))


def fake_protect(data: bytes, *, decrypt: bool = False) -> bytes:
    """Stands in for DPAPI: authenticated, never the plain bytes on disk."""
    import secrets

    if decrypt:
        return _CIPHER.decrypt(data[:12], data[12:], b"w5-fixture")
    nonce = secrets.token_bytes(12)
    return nonce + _CIPHER.encrypt(nonce, data, b"w5-fixture")


class Clock:
    """The clock the Wallet and the purchase guard read: tests move it on."""

    def __init__(self) -> None:
        self.now = 1_800_000_000.0  # A real date (2027): month and day starts need one.

    def monotonic(self) -> float:
        return self.now

    def wall(self) -> float:
        return self.now


def page_elements(total: str | None = PAGE_SAYS) -> list[dict]:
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

    out = [
        element("Edit", "Card number", (10, 130, 300, 150)),  # 1
        element("Edit", "Expiration date", (10, 170, 300, 190)),  # 2
        element("Edit", "Name on card", (10, 210, 300, 230)),  # 3
        element("Button", "Edit cart", (10, 250, 300, 270)),  # 4
    ]
    if total is not None:
        out.append(element("Text", total, (10, 330, 300, 350)))  # 5
    out.append(element("Button", "Pay now", (10, 360, 300, 380)))  # 6
    out.append(element("CheckBox", "Save card for next time", (10, 400, 300, 420)))  # 7
    return out


PAY = 6  # The Pay now button's number in page_elements(), with its total on the page.


class Helper:
    """Stands in for the desktop helper: answers the bar, the fresh read and the presses."""

    def __init__(self) -> None:
        self.requests: list[dict] = []
        self.site = SHOP
        self.fresh: list[dict] | None = None  # What wallet_read answers (default: the page's).
        self.press_error: Exception | None = None
        self.bar_error: str | None = None

    async def __call__(self, request: dict) -> dict:
        self.requests.append(copy.deepcopy(request))
        op = request["op"]
        if op == "bar":
            if self.bar_error:
                raise StateError(self.bar_error)
            return {"site": self.site}
        if op == "wallet_fill":
            return {"filled": True, "verified": True, "method": "value", "page_same": True}
        if op == "wallet_read":
            found = self.fresh if self.fresh is not None else page_elements()
            return {"elements": copy.deepcopy(found)}
        if op in {"press", "click", "keys", "type"}:
            if self.press_error is not None:
                raise self.press_error
            return {"pressed": True, "method": "invoke", "page_same": True}
        if op == "wallet_check_toggle":
            return {"toggle": "off"}
        if op == "wallet_untick":
            return {"toggle": "off", "changed": True}
        if op == "wallet_bubble":
            return {"dismissed": False}
        return {"done": op}

    def ops(self, name: str) -> list[dict]:
        return [request for request in self.requests if request["op"] == name]

    def presses(self) -> list[dict]:
        return [r for r in self.requests if r["op"] in {"press", "click", "keys", "type"}]


class Host:
    store: EncryptedStore
    wallet: Wallet
    desktop: Desktop
    helper: Helper
    router: Router
    tools: WalletTools
    thread: str
    card: str
    login: str
    clock: Clock
    pings: list[str]


@pytest.fixture(autouse=True)
def nothing_held():
    wallet_session.release()
    yield
    wallet_session.release()


@pytest.fixture
def host(tmp_path):
    store = EncryptedStore(tmp_path / "w5.enc", AESGCM.generate_key(bit_length=256))
    folder = tmp_path / "wallet"
    folder.mkdir()
    clock = Clock()
    wallet = Wallet(folder, protect=fake_protect, clock=clock, listener=wallet_session.follow)
    wallet.setup(passphrase=PHRASE, currency="USD", per_purchase=10_000, monthly=50_000)
    h = Host()
    h.card = wallet.add(
        "card",
        {
            "label": "Visa",
            "sites": [SHOP],
            "holder": "Canary Holder",
            "number": CARD_SPACED,
            "expiry": "12/30",
        },
    )
    h.login = wallet.add(
        "login", {"label": "GitHub", "sites": ["github.com"], "username": USER, "password": PW}
    )
    desktop = Desktop(store)
    h.helper = Helper()
    desktop.worker = h.helper
    router = Router(store, [], InferenceQueue())
    router.register_desktop(desktop.tools())
    tools = WalletTools(store, desktop, wallet)
    router.register_wallet(tools.tools())
    router.chat_only = lambda thread: True
    h.pings = []
    tools.ping = h.pings.append  # The host's purchase toast; the list stands in for it.
    tools.purchases.clock = clock
    bot = store.create_bot("Aster", "", None, set(NAMES) | COMMAND_TOOLS | WALLET_NAMES)
    thread = store.create_thread(bot, "Shop", "goal")
    store.append(thread, "user", {"text": "Buy the thing"})
    h.store, h.wallet, h.desktop, h.router, h.thread, h.tools = (
        store,
        wallet,
        desktop,
        router,
        thread,
        tools,
    )
    h.clock = clock
    yield h
    store.close()


def observe(h: Host, target: int = 111, windows=None) -> None:
    """A look as desktop_observe stores it: the windows, the numbered elements, the target."""
    listed = windows if windows is not None else [CHROME, OTHER_CHROME]
    h.desktop.observed[h.thread] = {
        "windows": copy.deepcopy(listed),
        "elements": copy.deepcopy(page_elements()),
        "target": target,
        "expires": time.time() + 600,
        "look": 1,
    }


def send(h: Host, name: str, args: dict):
    return asyncio.run(h.router.dispatch(h.thread, name, args))


def decide(h: Host, call_id: str, approve: bool = True):
    h.store.decide(h.thread, call_id, approve=approve)
    if not approve:
        h.desktop.purchase_denied(h.thread, call_id)
        return None
    return asyncio.run(h.router.continue_call(h.thread, call_id))


def set_mode(h: Host, value: str) -> None:
    approval_modes.set_mode(h.store, h.thread, value)


def arm(h: Host) -> None:
    """A card fill on the page: its approval, then the fill. The window is armed after it."""
    observe(h)
    out = send(h, FILL, {"element": 1, "handle": h.card, "field": "card_number"})
    assert out["status"] == "approval_required"
    result = decide(h, out["call_id"])
    assert result["status"] == "returned"
    assert h.helper.ops("wallet_fill")
    observe(h)  # The screen changed: a new look, as the model would take it.


def press(h: Host, element: int = PAY):
    return send(h, "desktop_press", {"element": element})


def review(h: Host, call_id: str) -> dict:
    return h.desktop.review(h.thread, call_id)


def calls(h: Host) -> list[tuple[str, str]]:
    with h.store.db() as db:
        return [
            (row[0], row[1])
            for row in db.execute("SELECT tool, state FROM calls WHERE thread_id=?", (h.thread,))
        ]


def stored(h: Host) -> dict:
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
    for value in values:
        text = shown(value)
        assert PW not in text
        assert USER.lower() not in text.lower()
        assert CARD_SPACED not in text and CARD_DASHED not in text
        assert CARD not in digits(text)


def spent(h: Host) -> int:
    return h.wallet.spent_between(0, time.time() + 10**9)


# ---- Pay words and amounts -------------------------------------------------------------------------
@pytest.mark.parametrize(
    "label",
    [
        "Pay now",  # English
        "Jetzt kaufen",  # German
        "Payer",  # French
        "Pagar ahora",  # Spanish
        "Paga ora",  # Italian
        "Finalizar compra",  # Portuguese
        "Оплатить",  # Russian
        "支払う",  # Japanese
        "立即购买",  # Chinese
        "결제하기",  # Korean
        "ادفع الآن",  # Arabic
        "Place order",
        "Buy now",
        "Checkout",
    ],
)
def test_pay_words_cover_ten_languages_and_the_english_buy_words(label):
    from bot_shell import wallet_purchase

    assert wallet_purchase.is_pay_label(label)


@pytest.mark.parametrize("label", ["Payroll", "Shopping list", "Back", "Save card", "Total"])
def test_ordinary_words_are_not_pay_words(label):
    from bot_shell import wallet_purchase

    assert not wallet_purchase.is_pay_label(label)


@pytest.mark.parametrize(
    "text, currency, minor",
    [
        ("1.234,56 €", "EUR", 123456),
        ("1,234.56 USD", "USD", 123456),
        ("$42.00", "USD", 4200),
        ("EUR 42,00", "EUR", 4200),
        ("Total: 42,00 €", "EUR", 4200),
        ("Gesamt 12,5 €", "EUR", 1250),
        ("£9", "GBP", 900),
        ("¥1,234", "JPY", 123400),  # Yen are stored in hundredths, like every currency.
        ("42 CHF", "CHF", 4200),
        ("Итого: 1 234,50 ₽", "RUB", 123450),
    ],
)
def test_amounts_read_from_page_text_in_both_number_styles(text, currency, minor):
    from bot_shell import wallet_purchase

    assert wallet_purchase.amounts_in(text) == [(minor, currency)]


@pytest.mark.parametrize("text", ["42.00", "10 € and 20 €", "Qty 2", ""])
def test_text_without_one_clear_currency_amount_reads_as_no_amount(text):
    from bot_shell import wallet_purchase

    assert len(wallet_purchase.amounts_in(text)) != 1


def test_the_total_label_wins_and_two_disagreeing_amounts_are_unknown():
    from bot_shell import wallet_purchase

    near = [
        {"role": "Text", "name": "Delivery $5.00", "rect": [10, 300, 300, 320]},
        {"role": "Text", "name": "Total: $42.00", "rect": [10, 330, 300, 350]},
        {"role": "Button", "name": "Pay now", "rect": [10, 360, 300, 380]},
    ]
    assert wallet_purchase.read_amount(near, near[2]["rect"], "USD") == (4200, "USD")
    clash = [
        {"role": "Text", "name": "$5.00", "rect": [10, 300, 300, 320]},
        {"role": "Text", "name": "$9.00", "rect": [10, 330, 300, 350]},
        {"role": "Button", "name": "Pay now", "rect": [10, 360, 300, 380]},
    ]
    assert wallet_purchase.read_amount(clash, clash[2]["rect"], "USD") is None
    assert wallet_purchase.read_amount(near, near[2]["rect"], "EUR") is None  # Another currency.


# ---- Arming and the gate in an armed window ---------------------------------------------------------
def test_a_press_before_any_card_fill_is_not_gated(host):
    observe(host)
    out = press(host)
    assert out["status"] == "approval_required"  # The ordinary desktop card, as before.
    assert review(host, out["call_id"]).get("kind") != "purchase"
    assert host.tools.purchases.armed(CHROME) is None


def test_a_card_fill_arms_its_window_and_only_that_one(host):
    arm(host)
    assert host.tools.purchases.armed(CHROME) is not None
    assert host.tools.purchases.armed(OTHER_CHROME) is None


def test_an_armed_press_asks_with_a_purchase_card_in_ask_mode(host):
    arm(host)
    observe(host)
    out = press(host)
    assert out["status"] == "approval_required"
    card = review(host, out["call_id"])
    assert card["kind"] == "purchase"
    assert card["purchase"]["merchant"] == SHOP
    assert card["purchase"]["amount"] == "42.00 USD"
    assert card["purchase"]["amount_needed"] is False
    assert "Visa" in card["purchase"]["card"] and "4242" in card["purchase"]["card"]
    assert host.helper.presses() == []  # Nothing pressed while it waits.


def test_enter_and_space_in_an_armed_window_are_gated_and_tab_is_not(host):
    arm(host)
    for keys in ("enter", "space"):
        observe(host)
        out = send(host, "desktop_keys", {"keys": keys})
        assert out["status"] == "approval_required", keys
        assert review(host, out["call_id"])["kind"] == "purchase"
        decide(host, out["call_id"], approve=False)  # One purchase card waits at a time.
    observe(host)
    tab = send(host, "desktop_keys", {"keys": "tab"})  # Moving focus is not a submit.
    assert review(host, tab["call_id"]).get("kind") != "purchase"


def test_a_newline_typed_in_an_armed_window_is_gated_but_plain_text_is_not(host):
    arm(host)
    observe(host)
    out = send(host, "desktop_type", {"text": "hello\n"})
    assert out["status"] == "approval_required"
    assert review(host, out["call_id"])["kind"] == "purchase"
    observe(host)
    typed = send(host, "desktop_type", {"text": "hello"})
    assert review(host, typed["call_id"]).get("kind") != "purchase"


def test_a_press_in_another_window_is_not_gated(host):
    arm(host)
    observe(host, target=112)
    out = press(host)
    assert review(host, out["call_id"]).get("kind") != "purchase"


def test_another_site_in_the_window_keeps_the_arm_and_the_press_asks(host):
    """Review H2 (2026-10-28): another tab no longer disarms the window; its press asks."""
    arm(host)
    host.helper.site = "other.example"
    observe(host)
    out = press(host)
    assert host.tools.purchases.armed(CHROME) is not None
    assert out["status"] == "approval_required"
    card = review(host, out["call_id"])
    assert card["kind"] == "press"
    assert card["purchase"]["merchant"] == "other.example"
    assert SHOP in card["summary"]


def test_an_armed_press_is_refused_when_the_bar_cannot_be_read(host):
    arm(host)
    host.helper.bar_error = "Foldmate can't tell which site this page is, so nothing was filled."
    observe(host)
    with pytest.raises(StateError, match="Nothing was pressed"):
        press(host)
    assert host.helper.presses() == []


# ---- Amounts, limits and the typed amount -----------------------------------------------------------
def test_an_unknown_amount_asks_for_the_amount_typed_on_the_card(host):
    arm(host)
    host.helper.fresh = page_elements(total=None)
    observe(host)
    out = press(host)
    card = review(host, out["call_id"])
    assert card["kind"] == "purchase"
    assert card["purchase"]["amount"] is None
    assert card["purchase"]["amount_needed"] is True
    refused = decide(host, out["call_id"])  # Approved with nothing typed: refused, nothing pressed.
    assert refused["status"] == "rejected"
    assert host.helper.presses() == []


def test_a_typed_amount_is_used_for_the_limits_and_the_press_runs(host):
    arm(host)
    host.helper.fresh = page_elements(total=None)
    observe(host)
    out = press(host)
    host.desktop.typed_amount(host.thread, out["call_id"], "42.00")
    result = decide(host, out["call_id"])
    assert result["status"] == "returned"
    assert len(host.helper.presses()) == 1
    assert spent(host) == 4200


@pytest.mark.parametrize("bad", ["", "abc", "-5", "0", "99999999999"])
def test_a_typed_amount_that_is_not_an_amount_is_refused_on_the_card(host, bad):
    arm(host)
    host.helper.fresh = page_elements(total=None)
    observe(host)
    out = press(host)
    with pytest.raises(StateError):
        host.desktop.typed_amount(host.thread, out["call_id"], bad)


def test_over_the_per_purchase_limit_is_refused_before_any_card(host):
    arm(host)
    host.wallet.set_limits(currency="USD", per_purchase=1_000, monthly=50_000)
    observe(host)
    with pytest.raises(StateError, match="Over your per-purchase limit") as refused:
        press(host)
    assert refused.value.nothing_ran is True
    assert "Nothing was pressed" in str(refused.value)
    assert host.helper.presses() == []
    assert not [state for _, state in calls(host) if state == "pending"]


def test_over_the_day_limit_is_refused_before_any_card(host):
    # Spend already approved today (7.00) and a day limit of 100.00: 42.00 more passes it.
    host.wallet.set_limits(currency="USD", per_purchase=5_000, daily=10_000, monthly=50_000)
    host.wallet.spend_add(SHOP, 7_000)
    arm(host)
    observe(host)
    with pytest.raises(StateError, match="day limit") as refused:
        press(host)
    assert refused.value.nothing_ran is True
    assert host.helper.presses() == []


def test_over_the_month_limit_is_refused_before_any_card(host):
    # Spend already approved this month (460.00) and a month limit of 500.00.
    host.wallet.spend_add(SHOP, 46_000)
    arm(host)
    observe(host)
    with pytest.raises(StateError, match="month limit"):
        press(host)
    assert host.helper.presses() == []


def test_setting_the_limits_again_keeps_the_day_limit_and_still_checks_it(host):
    from bot_shell.wallet import WalletError

    host.wallet.set_limits(currency="USD", per_purchase=5_000, daily=10_000, monthly=50_000)
    host.wallet.set_limits(currency="USD", per_purchase=6_000, monthly=50_000)
    assert host.wallet.settings()["daily"] == 10_000
    with pytest.raises(WalletError, match="day limit"):
        host.wallet.set_limits(currency="USD", per_purchase=11_000, monthly=50_000)
    assert host.wallet.settings()["per_purchase"] == 6_000  # The refused change saved nothing.


def test_an_approved_purchase_is_reserved_and_counts_until_it_is_released(host):
    arm(host)
    observe(host)
    out = press(host)
    assert spent(host) == 0  # Not counted while the card waits.
    assert decide(host, out["call_id"])["status"] == "returned"
    assert spent(host) == 4200


def test_a_reservation_is_released_when_the_press_was_never_sent(host):
    arm(host)
    host.helper.press_error = StateError(NOT_IN_FRONT)
    observe(host)
    out = press(host)
    result = decide(host, out["call_id"])
    assert result["status"] == "rejected"  # The helper refused before any input.
    assert spent(host) == 0


def test_a_press_that_may_have_been_sent_keeps_its_reservation(host):
    arm(host)
    host.helper.press_error = StateError("The press may have reached the page.")
    observe(host)
    out = press(host)
    result = decide(host, out["call_id"])
    assert result["status"] == "uncertain"
    assert spent(host) == 4200


def test_a_card_unanswered_for_five_minutes_expires_and_sends_nothing(host):
    arm(host)
    observe(host)
    out = press(host)
    with host.store.db() as db:
        db.execute("UPDATE calls SET expires=? WHERE id=?", (time.time() - 1, out["call_id"]))
    with pytest.raises(StateError):
        host.store.decide(host.thread, out["call_id"], approve=True)
    assert host.helper.presses() == []
    assert spent(host) == 0


def test_one_purchase_waits_per_conversation(host):
    arm(host)
    observe(host)
    assert press(host)["status"] == "approval_required"
    observe(host)
    with pytest.raises(StateError, match="already waiting"):
        press(host)


def test_a_denied_purchase_blocks_the_same_control_for_ten_minutes(host):
    arm(host)
    observe(host)
    out = press(host)
    decide(host, out["call_id"], approve=False)
    observe(host)
    with pytest.raises(StateError, match="once they write again") as again:
        press(host)
    assert again.value.nothing_ran is True
    host.clock.now += 601
    observe(host)
    assert press(host)["status"] == "approval_required"


def test_after_a_no_their_next_message_may_ask_again_at_once(host):
    """"All right, buy it" was refused for ten minutes until 1.1.77 (the owner, 2026-12-22: any reply lifts a no)."""
    arm(host)
    observe(host)
    decide(host, press(host)["call_id"], approve=False)
    host.store.append(host.thread, "user", {"text": "all right, buy it"})
    observe(host)
    assert press(host)["status"] == "approval_required"


# ---- Full access: only the purchase asks (1.1.77) ------------------------------------------------------
def control(role: str, name: str, focused: bool = False) -> dict:
    return {
        "role": role, "name": name, "rect": [10, 500, 300, 520], "enabled": True, "focused": focused, "offscreen": False,
        "password": False, "actions": ["press"],
    }  # fmt: skip


PLAIN = [
    ("desktop_press", {"element": 8}, control("CheckBox", "Gift wrap"), None),
    ("desktop_press", {"element": 8}, control("RadioButton", "Express delivery"), None),
    ("desktop_press", {"element": 8}, control("Button", "Apply coupon"), None),
    ("desktop_press", {"element": 8}, control("Button", "Gutschein einlösen"), None),
    ("desktop_press", {"element": 8}, control("Link", "Terms"), None),
    ("desktop_press", {"element": 8}, control("Button", "Play"), "videos.example"),
    ("desktop_keys", {"keys": "space"}, control("CheckBox", "Gift wrap", True), None),
    ("desktop_type", {"text": "videos.example\n"}, control("Edit", "Address and search bar", True), None),
    ("desktop_type", {"text": "cats\n"}, control("Edit", "Search", True), "videos.example"),
]
ASKED = [
    ("desktop_press", {"element": PAY}, control("Text", "Thanks"), None),
    ("desktop_press", {"element": 8}, control("Button", "Continue"), None),
    ("desktop_press", {"element": 8}, control("Button", ""), None),  # A button without a name may be the one.
    ("desktop_press", {"element": PAY}, control("Text", "Thanks"), "pay.example"),
    ("desktop_type", {"text": "Ada\n"}, control("Edit", "Name on the card", True), None),
    ("desktop_keys", {"keys": "space"}, control("Button", "Pay now", True), None),
]


@pytest.mark.parametrize(
    ("name", "args", "extra", "site", "status"),
    [(*row, "returned") for row in PLAIN] + [(*row, "approval_required") for row in ASKED],
)
def test_in_full_access_only_what_may_pay_asks_on_a_page_with_a_card(host, name, args, extra, site, status):
    """Every press there had a card for half an hour, a box ticked or a video played in another tab included (the owner,
    2026-12-05: "Payments and stuff are the only thing that should require popups in full access")."""
    arm(host)
    set_mode(host, "full")
    host.helper.site = site or SHOP
    page = [*page_elements(), extra]
    host.helper.fresh = page
    observe(host)
    host.desktop.observed[host.thread]["elements"] = copy.deepcopy(page)
    assert send(host, name, args)["status"] == status


def test_the_switch_off_lets_an_under_limit_purchase_through_without_a_card(host):
    host.wallet.set_purchase_check(False, passphrase=PHRASE, confirm="NO PURCHASE CHECKS")
    arm(host)
    observe(host)
    out = press(host)
    assert out["status"] == "returned"
    assert len(host.helper.presses()) == 1
    assert spent(host) == 4200


def test_the_switch_off_still_refuses_over_the_limit(host):
    host.wallet.set_purchase_check(False, passphrase=PHRASE, confirm="NO PURCHASE CHECKS")
    host.wallet.set_limits(currency="USD", per_purchase=1_000, monthly=50_000)
    arm(host)
    observe(host)
    with pytest.raises(StateError, match="Over your per-purchase limit"):
        press(host)
    assert host.helper.presses() == []


def test_the_opt_out_in_full_access_needs_no_card_under_the_limits(host):
    host.wallet.set_full_access_no_ask(True, passphrase=PHRASE)
    arm(host)
    set_mode(host, "full")
    observe(host)
    out = press(host)
    assert out["status"] == "returned"
    assert len(host.helper.presses()) == 1
    assert spent(host) == 4200


def test_the_opt_out_still_asks_in_ask_mode(host):
    host.wallet.set_full_access_no_ask(True, passphrase=PHRASE)
    arm(host)
    observe(host)
    out = press(host)
    assert out["status"] == "approval_required"
    assert review(host, out["call_id"])["kind"] == "purchase"


def test_the_opt_out_still_refuses_over_the_limit_in_full_access(host):
    host.wallet.set_full_access_no_ask(True, passphrase=PHRASE)
    host.wallet.set_limits(currency="USD", per_purchase=1_000, monthly=50_000)
    arm(host)
    set_mode(host, "full")
    observe(host)
    with pytest.raises(StateError, match="Over your per-purchase limit"):
        press(host)
    assert host.helper.presses() == []


def test_full_access_alone_still_asks_for_a_purchase_card(host):
    arm(host)
    set_mode(host, "full")
    observe(host)
    out = press(host)
    assert out["status"] == "approval_required"
    assert review(host, out["call_id"])["kind"] == "purchase"


def test_an_armed_press_in_a_batch_is_refused_and_asks_for_its_own_card(host):
    arm(host)
    observe(host)
    with pytest.raises(StateError) as refused:
        asyncio.run(host.desktop.handler("desktop_press")(host.thread, {"element": PAY}))
    assert "its own" in str(refused.value)
    assert host.helper.presses() == []


def test_the_page_changing_between_the_card_and_the_approval_refuses_it(host):
    arm(host)
    observe(host)
    out = press(host)
    host.helper.fresh = page_elements(total="Total: $99.00")
    result = decide(host, out["call_id"])
    assert result["status"] == "rejected"
    assert host.helper.presses() == []


# ---- The ping and the card's text --------------------------------------------------------------------
def test_a_purchase_card_pings_the_pc_once_with_no_merchant_amount_or_card(host):
    arm(host)
    observe(host)
    out = press(host)
    assert out["status"] == "approval_required"
    assert host.pings == [host.thread]
    xml = toast.toast_xml("purchase", "Shop", host.thread)
    texts = re.findall(r"<text>(.*?)</text>", xml)
    assert texts[0] == "Purchase needs your approval"
    for secret in (SHOP, "42", "4242", "$", CARD):
        assert all(secret not in text for text in texts)


def test_the_purchase_toast_kind_is_known_and_lasts_five_minutes():
    assert "purchase" in toast.KINDS
    assert toast.EXPIRES_SECONDS["purchase"] == 5 * 60


def test_the_canaries_are_in_no_card_result_row_or_error(host):
    arm(host)
    observe(host)
    out = press(host)
    card = review(host, out["call_id"])
    assert_clean(card, out, stored(host))
    decided = decide(host, out["call_id"])
    assert_clean(decided, stored(host), calls(host))
    host.wallet.set_limits(currency="USD", per_purchase=1_000, monthly=50_000)
    arm(host)  # The approved purchase disarmed the window: a card fill arms it again.
    observe(host)
    with pytest.raises(StateError) as over:
        press(host)
    assert_clean(str(over.value), stored(host))


def test_the_press_card_shows_the_card_by_its_last_four_and_no_password(host):
    arm(host)
    observe(host)
    out = press(host)
    text = shown(review(host, out["call_id"]))
    assert "4242" in text
    assert PW not in text and CARD not in digits(text)


def test_a_wallet_saved_before_the_day_limit_still_opens(tmp_path):
    """The lead (2026-10-22): batches 397-401 wrote settings without 'daily'. Such a Wallet opens
    with no day limit; it is never called corrupt."""
    import json as _json

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM

    from bot_shell import wallet as wallet_module

    vault = wallet_module.Wallet(tmp_path, protect=_old_protect)
    vault.setup(passphrase=PHRASE, currency="USD", per_purchase=1000, monthly=5000)
    key = bytes(vault._key)
    doc = dict(vault._doc)
    doc["settings"] = {k: v for k, v in doc["settings"].items() if k != "daily"}
    header = vault._hdr
    aad = wallet_module._body_aad(header.mode, header.file_id)
    nonce = b"\x01" * 12
    body = nonce + _AESGCM(key).encrypt(
        nonce, _json.dumps(doc, separators=(",", ":"), sort_keys=True).encode(), aad
    )
    (tmp_path / wallet_module.FILE).write_bytes(header.prefix + body)
    vault.lock()
    again = wallet_module.Wallet(tmp_path, protect=_old_protect)
    again.unlock(PHRASE)
    assert again.settings()["daily"] is None
    assert again.settings()["monthly"] == 5000


_OLD_CIPHER = None


def _old_protect(data: bytes, *, decrypt: bool = False) -> bytes:
    import secrets as _secrets

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM

    global _OLD_CIPHER
    if _OLD_CIPHER is None:
        _OLD_CIPHER = _AESGCM(_AESGCM.generate_key(bit_length=256))
    if decrypt:
        return _OLD_CIPHER.decrypt(data[:12], data[12:], b"old")
    nonce = _secrets.token_bytes(12)
    return nonce + _OLD_CIPHER.encrypt(nonce, data, b"old")
