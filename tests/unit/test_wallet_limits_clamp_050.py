"""Round 06 (Wallet W5; design 4.3): the purchase card's "Left after this" subtracts this purchase's
amount, shows no figure while the amount is still unknown, and never shows less than zero.

Pure card builder with a synthetic ledger, as test_wallet_limits_after_050.py. No card, input or
network is used.
"""

import time
from types import SimpleNamespace

from bot_shell.wallet_purchase import Guard, Offer, offer_key
from bot_shell.wallet_tools import WalletTools

THREAD, ARGS = "synthetic-thread", {"element": 1}


def tools_with(*, minor, typed=None):
    tools = object.__new__(WalletTools)
    tools.wallet = SimpleNamespace(
        settings=lambda: {
            "currency": "USD",
            "per_purchase": 10000,
            "daily": 20000,
            "monthly": 50000,
        },
        shown_of=lambda handle: "Synthetic card ending 0000",
        spent_between=lambda start, end: 1000,  # Ten dollars already recorded in this day/month.
    )
    tools.purchases = Guard()
    tools.purchases.put(
        offer_key(THREAD, "desktop_press", ARGS),
        Offer(
            host="synthetic.example", control="Pay now", handle="0" * 32, purchase=True, card=True,
            minor=minor, currency="USD", expires=time.monotonic() + 300, typed=typed,
        ),
    )  # fmt: skip
    return tools


def test_a_typed_amount_comes_off_the_limits_too():
    card = tools_with(minor=None, typed=4200).press_card(THREAD, "desktop_press", ARGS)
    assert card["purchase"]["limits_after"] == {"day": "148.00 USD", "month": "448.00 USD"}


def test_without_an_amount_no_left_figure_is_shown():
    card = tools_with(minor=None).press_card(THREAD, "desktop_press", ARGS)
    assert card["purchase"]["amount_needed"] is True
    assert card["purchase"]["limits_after"] == {}


def test_a_purchase_over_the_limits_leaves_zero_never_a_negative_figure():
    card = tools_with(minor=None, typed=60000).press_card(THREAD, "desktop_press", ARGS)
    assert card["purchase"]["limits_after"] == {"day": "0.00 USD", "month": "0.00 USD"}
    assert "-" not in card["detail"]
