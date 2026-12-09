"""Round 06 (Wallet W5; design sections 2.3 and 4.1): after a successful card fill, the armed browser
window is blacked out whole in every picture, not only the filled field. The mask is the host's
(wallet_session.masks, sent with each worker request), and it lasts while the arm does: an approved
purchase lifts it. 1.1.1: past the arm's time the helper masks it while it shows the armed site,
and the Wallet's lock no longer lifts it (review L1).

The W5 harness: a real Wallet with temp storage and a fake DPAPI, a real WalletTools and purchase
Guard, and a stub helper. Nothing reaches the real desktop or a picture.
"""

# ruff: noqa: F811  (the W5 harness's fixtures are requested by name, as the other wallet tests do)
from __future__ import annotations

from test_wallet_purchase_w5 import (  # The W5 harness (fixtures host and nothing_held).
    CHROME,
    OTHER_CHROME,
    arm,
    decide,
    host,  # noqa: F401  (fixture)
    nothing_held,  # noqa: F401  (autouse fixture)
    observe,
    press,
)

from bot_shell import desktop_worker as worker
from bot_shell import wallet_session
from bot_shell.wallet_purchase import ARM_SECONDS


def masked_windows() -> list[int]:
    return list((wallet_session.masks() or {}).get("windows", []))


def test_a_card_fill_blacks_out_the_whole_armed_window_in_pictures(host):
    arm(host)
    masks = wallet_session.masks()
    assert masks is not None
    assert masks["windows"] == [CHROME["hwnd"]]  # The whole window, as design 2.3 requires.
    assert len(masks["fields"]) == 1  # The filled field keeps its own mask as well.
    assert OTHER_CHROME["hwnd"] not in masks["windows"]  # Another window is not armed.
    # The worker takes the masks as the host sends them: the window is in the parsed set.
    assert worker.parse_masks(masks).windows == frozenset({CHROME["hwnd"]})


def test_a_window_that_was_never_filled_is_not_masked(host):
    observe(host)
    assert masked_windows() == []


def test_the_window_mask_lifts_when_its_purchase_is_approved(host):
    arm(host)
    assert masked_windows() == [CHROME["hwnd"]]  # Masked while armed.
    out = press(host)  # "Pay now": a purchase card asks first.
    assert out["status"] == "approval_required"
    assert decide(host, out["call_id"])["status"] == "returned"
    assert masked_windows() == []  # The approved purchase disarmed the window.


def test_past_the_arms_time_the_window_is_masked_by_its_site(host):
    """1.1.1: past its time the guard still holds the arm (the card may still be in the form), so
    the window goes to the helper's held list, masked while it shows the armed site
    (test_wallet_review_111fix has the rule's cases)."""
    arm(host)
    assert masked_windows() == [CHROME["hwnd"]]
    host.wallet.set_idle(3600)
    host.clock.now += ARM_SECONDS + 1
    host.wallet.settings()  # The person's use: the Wallet stays open.
    assert masked_windows() == []
    assert wallet_session.masks()["held"] == [
        {"hwnd": CHROME["hwnd"], "pid": CHROME["pid"], "host": "shop.example"}
    ]


def test_the_window_masks_outlast_the_lock(host):
    """1.1.1 (review L1): a lock drops the values, not the masks: the card may still be filled."""
    arm(host)
    assert masked_windows() == [CHROME["hwnd"]]
    host.wallet.lock()
    assert masked_windows() == [CHROME["hwnd"]]
