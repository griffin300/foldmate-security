"""Issue-only: the purchase card's 'Left after this' must include the displayed purchase.

Pure actual card builder with synthetic guard state/ledger answers. No real card or input.
"""

import time
from types import SimpleNamespace

import pytest

from bot_shell.wallet_purchase import Guard, Offer, offer_key
from bot_shell.wallet_tools import WalletTools


@pytest.mark.parametrize(
    ("amount", "day", "month"),
    [
        (4200, "148.00 USD", "448.00 USD"),
        (7500, "115.00 USD", "415.00 USD"),
    ],
)
def test_purchase_card_remaining_limits_include_this_purchase(amount, day, month):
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
    args = {"element": 1}
    key = offer_key("synthetic-thread", "desktop_press", args)
    tools.purchases.put(
        key,
        Offer(
            host="synthetic.example",
            control="Pay now",
            handle="0" * 32,
            purchase=True,
            card=True,
            minor=amount,
            currency="USD",
            expires=time.monotonic() + 300,
        ),
    )
    card = tools.press_card("synthetic-thread", "desktop_press", args)
    print({"card": card, "expected_after": {"day": day, "month": month}})
    assert card["purchase"]["limits_after"] == {"day": day, "month": month}
