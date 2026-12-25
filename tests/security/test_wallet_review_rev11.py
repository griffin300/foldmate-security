"""The Wallet and automations security review (REVWALLET, 2026-10-28): its probes, turned into
regression tests of the fixed behaviour.

H1: the model's password fill goes only into a box the page marks as a password field.
H2: the purchase guard keeps its arm when another tab is shown, past its time for a pay control,
and for every conversation pressing in the armed window.
M1: an automation's conversation can't use message_agent, and can't be a linked chat's parent.

The W5 harness: a real Wallet with temp storage and a fake DPAPI, a real WalletTools and purchase
Guard, and a stub helper. Nothing reaches the real desktop.
"""

# ruff: noqa: F811  (the W5 harness's fixtures are requested by name, as the other wallet tests do)
from __future__ import annotations

import asyncio
import copy
import time

import pytest
from test_wallet_purchase_w5 import (  # The W5 harness (fixtures host and nothing_held).
    CHROME,
    PAY,
    SHOP,
    arm,
    decide,
    host,  # noqa: F401  (fixture)
    nothing_held,  # noqa: F401  (autouse fixture)
    observe,
    page_elements,
    press,
    review,
    send,
    set_mode,
)

from bot_shell import approval_modes, wallet_session
from bot_shell.store import StateError
from bot_shell.wallet_purchase import ARM_SECONDS
from bot_shell.wallet_tools import FILL, PICK_FIELD

EDIT_CART = 4  # "Edit cart" in page_elements(): an ordinary button, not a pay control.
OTHER = "other.example"


def spent(h) -> int:
    return h.wallet.spent_between(0, h.clock.now + 10)


def later(h, seconds: float) -> None:
    """Moves the clock on while the Wallet stays unlocked (its idle lock is at most an hour; the
    person keeps using it), so only the arm's own time passes."""
    h.wallet.set_idle(3600)
    while seconds > 0:
        step = min(seconds, 3000)
        h.clock.now += step
        seconds -= step
        h.wallet.settings()  # The person's use: the idle timer starts again.


# ---- H1: a password only into a password field --------------------------------------------------
def login_look(h, *elements: dict) -> None:
    h.helper.site = "github.com"
    h.desktop.observed[h.thread] = {
        "windows": [dict(CHROME)],
        "elements": [copy.deepcopy(element) for element in elements],
        "target": CHROME["hwnd"],
        "expires": time.time() + 600,
        "look": 1,
    }


def edit(name: str, *, password: bool, top: int = 130) -> dict:
    return {
        "role": "Edit",
        "name": name,
        "rect": [10, top, 300, top + 20],
        "enabled": True,
        "focused": False,
        "offscreen": False,
        "password": password,
        "actions": ["set_text"],
    }


def test_a_model_password_fill_into_a_plain_box_named_password_is_refused(host):
    """The review's probe: a plain text box labelled "Password" (an issue form) on a bound site."""
    set_mode(host, "full")
    login_look(host, edit("Password (paste it here to verify)", password=False))
    with pytest.raises(StateError, match="Pick the field") as refused:
        send(host, FILL, {"element": 1, "handle": host.login, "field": "password"})
    assert str(refused.value) == PICK_FIELD
    assert refused.value.nothing_ran is True
    assert host.helper.ops("wallet_fill") == []  # Nothing typed, no value sent to the helper.


def test_a_model_password_fill_into_a_password_box_sends_password_field_true(host):
    set_mode(host, "full")
    login_look(host, edit("Password", password=True))
    out = send(host, FILL, {"element": 1, "handle": host.login, "field": "password"})
    assert out["status"] == "returned"
    fills = host.helper.ops("wallet_fill")
    assert len(fills) == 1
    assert fills[0]["password_field"] is True  # The helper checks the box's flag again.


def test_a_model_username_fill_into_a_text_box_works_and_sends_password_field_false(host):
    set_mode(host, "full")
    login_look(host, edit("Username or email address", password=False))
    out = send(host, FILL, {"element": 1, "handle": host.login, "field": "username"})
    assert out["status"] == "returned"
    fills = host.helper.ops("wallet_fill")
    assert len(fills) == 1
    assert fills[0]["password_field"] is False


def test_a_model_username_fill_into_a_password_box_is_refused(host):
    set_mode(host, "full")
    login_look(host, edit("Username", password=True))
    with pytest.raises(StateError, match="Pick the field"):
        send(host, FILL, {"element": 1, "handle": host.login, "field": "username"})
    assert host.helper.ops("wallet_fill") == []


def test_a_card_fill_is_unchanged_and_sends_no_password_field(host):
    arm(host)  # The card fill asks and runs (W5 harness).
    fills = host.helper.ops("wallet_fill")
    assert fills and "password_field" not in fills[-1]


# ---- H2: another tab, the arm's time, another conversation ------------------------------------
def test_the_probe_tab_switch_no_longer_disarms_and_pay_is_still_checked(host):
    """The review's probe: card filled (armed), one press while the bar shows another site,
    back to the shop's tab, Pay: the limits still refuse it, and nothing is pressed."""
    host.wallet.set_limits(currency="USD", per_purchase=1_000, monthly=50_000)  # $10 < $42.
    arm(host)
    set_mode(host, "full")
    host.helper.site = OTHER
    observe(host)
    assert press(host, element=EDIT_CART)["status"] == "returned"  # 1.1.77 (the owner, 2026-12-22): it can't pay.
    observe(host)
    out = press(host)
    assert out["status"] == "approval_required"  # A card, even in Full access.
    card = review(host, out["call_id"])
    assert card["kind"] == "press" and card["purchase"]["merchant"] == OTHER
    assert SHOP in card["summary"]  # The card names where the card was filled.
    assert host.tools.purchases.armed(CHROME) is not None  # Still armed.
    decide(host, out["call_id"], approve=False)
    host.helper.site = SHOP
    observe(host)
    before = len(host.helper.presses())
    with pytest.raises(StateError, match="per-purchase"):
        press(host)
    assert len(host.helper.presses()) == before
    assert spent(host) == 0


def test_back_in_the_shops_tab_pay_gets_its_purchase_card_in_full_access(host):
    arm(host)
    set_mode(host, "full")
    host.helper.site = OTHER
    observe(host)
    assert press(host, element=EDIT_CART)["status"] == "returned"  # 1.1.77: no card for what can't pay.
    assert len(host.helper.presses()) == 1
    assert host.tools.purchases.armed(CHROME) is not None  # Not a purchase: the arm stays.
    host.helper.site = SHOP
    observe(host)
    out = press(host)
    assert out["status"] == "approval_required"
    assert review(host, out["call_id"])["kind"] == "purchase"
    assert host.pings == [host.thread]  # The owner's purchase toast.
    assert len(host.helper.presses()) == 1  # Pay waits for its card.
    assert decide(host, out["call_id"])["status"] == "returned"
    assert spent(host) == 4200  # Recorded against the limits.
    assert host.tools.purchases.armed(CHROME) is None  # The approved purchase disarmed it.


def test_an_other_tab_card_approved_after_the_tab_changed_back_runs_nothing(host):
    arm(host)
    set_mode(host, "full")
    host.helper.site = OTHER
    observe(host)
    out = press(host)
    host.helper.site = SHOP  # Back in the shop's tab while the card waited.
    assert decide(host, out["call_id"])["status"] == "rejected"
    assert host.helper.presses() == []


def test_unguarded_keys_in_the_armed_window_still_run_and_keep_the_arm(host):
    arm(host)
    set_mode(host, "full")
    observe(host)
    out = send(host, "desktop_keys", {"keys": "ctrl+t"})  # A new tab: not a submit key.
    assert out["status"] == "returned"
    assert host.tools.purchases.armed(CHROME) is not None


def test_past_the_arms_time_a_pay_press_still_asks_and_an_ordinary_one_does_not(host):
    arm(host)
    set_mode(host, "full")
    later(host, ARM_SECONDS + 1)
    assert host.tools.purchases.armed(CHROME) is None  # Past its time: no mask, no full guard.
    assert host.tools.purchases.held(CHROME) is not None  # Kept: the card may still be there.
    assert (wallet_session.masks() or {}).get("windows", []) == []
    observe(host)
    ordinary = press(host, element=EDIT_CART)
    assert ordinary["status"] == "returned"  # Not a pay control: unguarded, as in Full access.
    observe(host)
    out = press(host)
    assert out["status"] == "approval_required"
    assert review(host, out["call_id"])["kind"] == "purchase"
    assert decide(host, out["call_id"])["status"] == "returned"
    assert spent(host) == 4200
    assert host.tools.purchases.held(CHROME) is None  # The approved purchase ended it.


def test_past_the_arms_time_the_limits_still_refuse_a_pay_press(host):
    arm(host)
    set_mode(host, "full")
    host.wallet.set_limits(currency="USD", per_purchase=1_000, monthly=50_000)
    later(host, 24 * 3600)
    observe(host)
    with pytest.raises(StateError, match="per-purchase"):
        press(host)
    assert host.helper.presses() == []


def test_past_the_arms_time_enter_on_a_focused_pay_button_is_guarded(host):
    arm(host)
    set_mode(host, "full")
    later(host, ARM_SECONDS + 1)
    observe(host)
    host.desktop.observed[host.thread]["elements"][PAY - 1]["focused"] = True
    out = send(host, "desktop_keys", {"keys": "enter"})
    assert out["status"] == "approval_required"
    assert review(host, out["call_id"])["kind"] == "purchase"


def second_conversation(h) -> str:
    with h.store.db() as db:
        bot = db.execute("SELECT bot_id FROM threads WHERE id=?", (h.thread,)).fetchone()[0]
    thread = h.store.create_thread(bot, "Other chat", "goal")
    h.store.append(thread, "user", {"text": "Finish the order"})
    approval_modes.set_mode(h.store, thread, "full")
    h.desktop.observed[thread] = {
        "windows": [dict(CHROME)],
        "elements": page_elements(),
        "target": CHROME["hwnd"],
        "expires": time.time() + 600,
        "look": 1,
    }
    return thread


def test_another_conversation_pressing_pay_in_the_armed_window_is_guarded(host):
    arm(host)
    other = second_conversation(host)
    out = asyncio.run(host.router.dispatch(other, "desktop_press", {"element": PAY}))
    assert out["status"] == "approval_required"  # Full access in that chat: still a card.
    card = host.desktop.review(other, out["call_id"])
    assert card["kind"] == "purchase" and card["purchase"]["amount"] == "42.00 USD"
    assert host.helper.presses() == []


def test_another_conversation_is_held_to_the_limits_too(host):
    arm(host)
    host.wallet.set_limits(currency="USD", per_purchase=1_000, monthly=50_000)
    other = second_conversation(host)
    with pytest.raises(StateError, match="per-purchase"):
        asyncio.run(host.router.dispatch(other, "desktop_press", {"element": PAY}))
    assert host.helper.presses() == []


def test_a_window_handle_now_used_by_another_program_is_not_armed(host):
    arm(host)
    reused = dict(CHROME, pid=999, app="notepad.exe")
    assert host.tools.purchases.held(reused) is None
    assert host.tools.purchases.held(CHROME) is None  # The card's window is gone: dropped.


# ---- Final review (2026-10-28): a click by picture in a window holding a card --------------------
def test_a_click_by_picture_is_refused_while_a_card_window_is_open(host):
    """desktop_visual has no control name and no limits: in the window the Wallet armed, it's refused before any card.
    Not in another one (1.1.77; the owner, 2026-12-22), nor past the arm's time: the helper masks that page itself."""
    from bot_shell.desktop_service import CARD_WINDOW_VISUAL_REFUSAL

    observe(host)
    assert host.desktop.card_window_open(host.thread) is False  # Control: no card filled yet.
    arm(host)
    assert host.desktop.card_window_open(host.thread) is True
    args = {"frame_id": "0" * 32, "action": "click", "x": 10, "y": 10}
    with pytest.raises(StateError) as refused:
        host.desktop.validate(host.thread, "desktop_visual", args)
    assert str(refused.value) == CARD_WINDOW_VISUAL_REFUSAL
    assert getattr(refused.value, "nothing_ran", False) is True
    observe(host, target=112)
    assert host.desktop.card_in_browser(host.thread, "desktop_visual", args) is False  # A game in another window.
    observe(host)
    assert host.desktop.card_in_browser(host.thread, "desktop_visual", args) is True
    later(host, ARM_SECONDS + 60)  # Past the arm's time the card may still be in the form.
    assert host.desktop.card_window_open(host.thread) is True
    assert host.desktop.card_in_browser(host.thread, "desktop_visual", args) is False
    # Another window in the look (the browser closed): no longer refused for the card.
    observe(host, target=222, windows=[dict(CHROME, hwnd=222, pid=4242)])
    assert host.desktop.card_window_open(host.thread) is False
    assert host.helper.presses() == []
