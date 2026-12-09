"""The held window's hold-down (2026-10-28, the W-heldurl review's residual 1). Chromium may keep a
page's pixels on screen briefly after the next page commits (paint holding): right after a held
window leaves the shop, its bar and its page can both name another site while the card is still
drawn. So every held window is "sticky" until it has read as another site for
wallet_session.SHOP_HOLD_SECONDS: the helper still reads it, masks it whatever it shows, and reports
it "away"; the host starts its time at the first such read. A window that sat on the shop, idle,
and then left is masked its first moments away too (batch 496 covered rapid requests only). Never
read yet counts as on the shop: fail closed. Synthetic Wallet, fake helper and screen; nothing real
is read or captured."""

from __future__ import annotations

import asyncio
import json

import pytest
from test_wallet_purchase_w5 import (  # The W5 harness (fixtures host and nothing_held).
    CHROME,
    arm,
    host,  # noqa: F401  (fixture)
    nothing_held,  # noqa: F401  (autouse fixture)
)
from test_wallet_redaction_w3 import FakeHelper, desk  # noqa: F401  (fixture)
from test_wallet_review_111fix import HELD, OTHER, Showing, past_the_arm

from bot_shell import desktop_worker as worker
from bot_shell import wallet_session
from bot_shell.desktop_service import Desktop

HWND = CHROME["hwnd"]


def test_a_held_window_stays_masked_until_it_has_read_as_another_site_a_moment(
    host,  # noqa: F811 -- the fixture
    monkeypatch,
):
    now = {"t": 1000.0}
    monkeypatch.setattr(wallet_session, "clock", lambda: now["t"])
    arm(host)
    past_the_arm(host)
    masks = wallet_session.masks()
    # Never read yet: the helper reads it (held) but masks it whatever it shows (sticky).
    assert masks["windows"] == [] and masks["held"] == HELD and masks["sticky"] == [HWND]
    wallet_session.shop_report([], [HWND, "111", True, -5, 0])  # Another site: its time starts.
    now["t"] += wallet_session.SHOP_HOLD_SECONDS - 0.1
    wallet_session.shop_report([], [HWND])  # A later read doesn't start it again.
    assert wallet_session.masks()["sticky"] == [HWND]
    now["t"] += 0.2
    masks = wallet_session.masks()
    assert "sticky" not in masks and masks["held"] == HELD  # Masked again only on the shop.
    assert wallet_session._AWAY_SINCE == {HWND: 1000.0}  # Handles only; the rest ignored.
    wallet_session.shop_report([HWND], [])  # Back on the shop: sticky again, whatever comes next.
    assert wallet_session.masks()["sticky"] == [HWND]
    wallet_session.shop_report([], [HWND])
    assert wallet_session.masks()["sticky"] == [HWND]
    now["t"] += wallet_session.SHOP_HOLD_SECONDS
    assert "sticky" not in wallet_session.masks()
    wallet_session.shop_report([], [999])  # Not a held window: forgotten at the next masks.
    wallet_session.masks()
    assert set(wallet_session._AWAY_SINCE) == {HWND}


def test_a_fresh_start_forgets_what_was_read(host, monkeypatch):  # noqa: F811 -- the fixture
    now = {"t": 1000.0}
    monkeypatch.setattr(wallet_session, "clock", lambda: now["t"])
    arm(host)
    past_the_arm(host)
    wallet_session.shop_report([], [HWND])
    now["t"] += 10
    assert "sticky" not in wallet_session.masks()
    wallet_session.release()
    assert wallet_session._AWAY_SINCE == {}


def ask(masks) -> dict:
    return worker.handle(json.dumps({"op": "probe_111", "masks": masks}).encode())


@pytest.fixture
def probe(monkeypatch) -> list:
    """A helper request that records the windows its picture would black out."""
    seen: list = []
    monkeypatch.setattr(worker, "input_desktop", lambda: "Default")
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: CHROME["pid"])
    monkeypatch.setitem(
        worker.OPERATIONS, "probe_111", lambda request: seen.append(sorted(worker.mask_windows()))
    )
    return seen


def test_the_helper_masks_a_sticky_window_whatever_it_shows_and_says_so(probe, monkeypatch):
    showing = Showing(monkeypatch)
    sticky = {"windows": [], "fields": [], "held": HELD, "sticky": [HWND]}
    assert ask(sticky) == {"ok": True, "result": None, "held_masked": [HWND]}  # The shop.
    showing.show(OTHER, (OTHER,))
    # Another site, masked all the same, and reported away.
    assert ask(sticky) == {"ok": True, "result": None, "held_away": [HWND]}
    assert ask({**sticky, "sticky": []}) == {"ok": True, "result": None}  # Not sticky: pictured.
    assert probe == [[HWND], [HWND], []]
    assert showing.reads == [HWND, HWND, HWND]  # Read each time, sticky or not.
    assert worker.HELD_SEEN is None and worker.HELD_AWAY is None  # Nothing carries over.


@pytest.mark.parametrize("sticky", [[HWND + 1], [str(HWND)], [True], HWND, None])
def test_a_sticky_window_must_be_a_held_one(sticky):
    payload = {"windows": [], "fields": [], "held": HELD, "sticky": sticky}
    with pytest.raises(worker.WorkerError, match="masks were not valid"):
        worker.parse_masks(payload)


def test_sticky_is_read_as_sent():
    payload = {"windows": [], "fields": [], "held": HELD}
    assert worker.parse_masks(payload).sticky == frozenset()
    assert worker.parse_masks({**payload, "sticky": [HWND]}).sticky == frozenset({HWND})


def test_a_window_that_sat_on_the_shop_then_left_is_masked_its_first_moments_away(
    host,  # noqa: F811 -- the fixture
    probe,
    monkeypatch,
):
    """Host and helper together: the shop, ten idle minutes, then another site. The first picture
    after it left is masked (496 would have pictured it); a moment later it is pictured."""
    now = {"t": 1000.0}
    monkeypatch.setattr(wallet_session, "clock", lambda: now["t"])
    showing = Showing(monkeypatch)
    arm(host)
    past_the_arm(host)

    def step() -> None:
        answer = ask(wallet_session.masks())
        wallet_session.shop_report(answer.get("held_masked", []), answer.get("held_away", []))

    step()  # The shop.
    now["t"] += 600
    showing.show(OTHER, (OTHER,))
    step()  # Its first moment away.
    now["t"] += wallet_session.SHOP_HOLD_SECONDS - 0.5
    step()
    now["t"] += 1.0
    step()
    assert probe == [[HWND], [HWND], [HWND], []]


class ReportingHelper(FakeHelper):
    async def readline(self) -> bytes:
        return b'{"ok": true, "result": {}, "held_masked": [111, "x"], "held_away": [222, null]}\n'


def test_the_host_keeps_what_the_helper_reports(desk, monkeypatch):  # noqa: F811 -- the fixture
    monkeypatch.setattr(wallet_session, "clock", lambda: 50.0)
    wallet_session.shop_report([], [111])  # Read away before; on the shop now (held_masked).
    helper = ReportingHelper()

    async def warm(self):
        return helper

    monkeypatch.setattr(Desktop, "warm_helper", warm)
    real = Desktop.worker
    monkeypatch.setattr(desk.desktop, "worker", real.__get__(desk.desktop))
    asyncio.run(desk.desktop.worker({"op": "observe", "screenshot": False}))
    assert wallet_session._AWAY_SINCE == {222: 50.0}
