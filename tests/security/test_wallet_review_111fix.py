"""Wallet fixes for 1.1.1 (2026-10-28): the held arm's picture mask, the masks across an idle lock and
the model's calls and the idle timer (review L1), and Show code asking what Copy code asks (L6).

Held arm: past its 30 minutes a card fill's arm is kept and still guards a pay press, so its window
stays blacked out while its address bar shows the site the card was filled on (or can't be read),
and is pictured again while it shows another site (another tab) or once the window is gone. The host
sends such a window as "held" (window, process, site); the helper reads the bar at each picture,
before the capture and after it (desktop_worker.held_masked, mask_windows). 1.1.1 review: it reads
the pages' own addresses as well (the bar runs ahead of the page drawn while a new one loads, and a
split view shows two pages under one bar), only the held windows that can show in the picture, and
within one time budget per request: out of time is masked.

L1: a lock drops the Wallet's values, not its field and window masks (kept, valueless, for 30
minutes and given back at the next unlock), and the purchase guard's windows don't depend on the
lock. The model's own Wallet calls never refresh the idle timer; the person's still do.

L6: Show code is a POST that asks for the master passphrase exactly when Copy code does.

The W5 harness (a real Wallet, temp storage, fake DPAPI, a stub helper) and the Wallet page's own
fixtures; the worker's Windows calls are fakes. Nothing reaches the real desktop.
"""

# ruff: noqa: F811  (the harnesses' fixtures are requested by name, as the other wallet tests do)
from __future__ import annotations

import json

import pytest
from test_wallet_purchase_w5 import (  # The W5 harness (fixtures host and nothing_held).
    CHROME,
    SHOP,
    arm,
    decide,
    host,  # noqa: F401  (fixture)
    nothing_held,  # noqa: F401  (autouse fixture)
    observe,
    press,
    send,
    set_mode,
)
from test_wallet_redaction_w3 import (
    DARK,
    HEIGHT,
    WHITE,
    WIDTH,
    fake_screen,
    rgb_at,
    under_masks,
)

from bot_shell import desktop_worker as worker
from bot_shell import wallet, wallet_session
from bot_shell.wallet_purchase import ARM_SECONDS
from bot_shell.wallet_redact import FIELD_MASK
from tests.security import test_wallet_web as web_fixtures
from tests.security.test_wallet_totp_web_06 import add_key_login
from tests.security.test_wallet_web import PHRASE, setup_wallet, sign_in

client = web_fixtures.client
IDLE = 900  # The Wallet's default idle lock (wallet.IDLE_DEFAULT), in seconds.


def past_the_arm(h) -> None:
    """Moves past the arm's 30 minutes while the person keeps the Wallet open."""
    h.wallet.set_idle(3600)
    h.clock.now += ARM_SECONDS + 1
    h.wallet.settings()  # The person's use: the idle timer starts again.


HELD = [{"hwnd": CHROME["hwnd"], "pid": CHROME["pid"], "host": SHOP}]


# ---- 1. The held arm's mask (host side) ----------------------------------------------------------
def test_past_its_time_the_armed_window_is_sent_as_held_with_its_site(host):
    arm(host)
    masks = wallet_session.masks()
    assert masks["windows"] == [CHROME["hwnd"]] and "held" not in masks  # Within its time.
    past_the_arm(host)
    masks = wallet_session.masks()
    assert masks["windows"] == []  # Not blacked out whatever it shows ...
    assert masks["held"] == HELD  # ... but while it shows the shop (the helper reads the bar).
    assert host.tools.purchases.held(CHROME) is not None  # The guard still holds the arm.


def test_an_approved_purchase_past_its_time_ends_the_held_mask(host):
    arm(host)
    past_the_arm(host)
    observe(host)
    out = press(host)  # "Pay now", past the arm's time: still guarded, the purchase card asks.
    assert out["status"] == "approval_required"
    assert decide(host, out["call_id"])["status"] == "returned"
    assert "held" not in (wallet_session.masks() or {})  # Disarmed: nothing held for it.


def test_a_lock_past_its_time_keeps_the_held_mask(host):
    arm(host)
    past_the_arm(host)
    host.wallet.lock()
    assert wallet_session.masks()["held"] == HELD


def test_held_windows_count_toward_the_cap_and_fail_closed(host):
    arm(host)
    past_the_arm(host)
    for number in range(wallet_session.MAX_WINDOWS):
        wallet_session.mark_window(1000 + number)
    assert wallet_session.masks() == {"all": True}  # 32 marked + 1 held: every picture black.


# ---- 1. The held arm's mask (helper side) --------------------------------------------------------
def test_the_helper_takes_well_formed_held_windows_only():
    parsed = worker.parse_masks({"windows": [], "fields": [], "held": HELD})
    assert parsed.held == ((CHROME["hwnd"], CHROME["pid"], SHOP),)
    for bad in (
        "x",
        [{"hwnd": 1, "pid": 2}],
        [{"hwnd": 1, "pid": 2, "host": SHOP, "extra": 1}],
        [{"hwnd": "1", "pid": 2, "host": SHOP}],
        [{"hwnd": 1, "pid": True, "host": SHOP}],
        [{"hwnd": 1, "pid": 2, "host": ""}],
        [{"hwnd": 1, "pid": 2, "host": 5}],
        [{"hwnd": n, "pid": 2, "host": SHOP} for n in range(worker.MAX_MASK_WINDOWS + 1)],
    ):
        with pytest.raises(worker.WorkerError, match="masks were not valid"):
            worker.parse_masks({"windows": [], "fields": [], "held": bad})


OTHER = "other.example"


class Showing:
    """The worker's held_view, faked: what a held window's bar and pages show, and each read."""

    def __init__(self, monkeypatch, bar: str | None = SHOP, pages=(SHOP,)) -> None:
        self.bar, self.pages, self.reads = bar, pages, []
        monkeypatch.setattr(worker, "held_view", self.read)

    def show(self, bar: str | None, pages) -> None:
        self.bar, self.pages = bar, pages

    def read(self, hwnd: int, seconds: float):
        self.reads.append(hwnd)
        return worker.HeldView(self.bar, self.pages)


def new_request(monkeypatch, payload) -> None:
    """The masks of a fresh request, as handle() sets them: nothing seen yet, the whole budget."""
    under_masks(monkeypatch, payload)
    monkeypatch.setattr(worker, "HELD_SEEN", None)
    monkeypatch.setattr(worker, "HELD_LEFT", worker.HELD_REQUEST_SECONDS)


@pytest.mark.parametrize(
    ("pid", "bar", "pages", "masked"),
    [
        (50, SHOP, (SHOP,), True),  # The shop's tab: the card may be on screen.
        (50, OTHER, (OTHER,), False),  # Another tab: the card's tab isn't on screen.
        (50, None, (OTHER,), True),  # Bar unreadable, focused (being typed in) or not https.
        (51, SHOP, (SHOP,), False),  # The window is gone: its handle is another process's now.
        (0, SHOP, (SHOP,), False),  # The window is closed.
    ],
)
def test_a_held_window_is_masked_while_it_shows_the_armed_site(
    monkeypatch, pid, bar, pages, masked
):
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: pid)
    Showing(monkeypatch, bar, pages)
    assert worker.held_masked(111, 50, SHOP) is masked


def test_a_bar_that_fails_to_read_keeps_the_held_window_masked(monkeypatch):
    def broken(hwnd, seconds):
        raise OSError("UI Automation failed")

    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    monkeypatch.setattr(worker, "held_view", broken)
    assert worker.held_masked(111, 50, SHOP) is True


class Bar:
    """The worker's UI Automation pieces for bar_shown: a bar, its focus and its text."""

    def __init__(self, text: str, *, focused: bool = False, protected: bool = False) -> None:
        self.text, self.focused_bar, self.protected = text, focused, protected

    def install(self, monkeypatch):
        bar = self

        class Automation:
            value_limit = worker.VALUE_LIMIT

            def focused(self):
                return "bar" if bar.focused_bar else "page"

            def same(self, first, second):
                return first == second

            def close(self):
                pass

        monkeypatch.setattr(worker, "CachedAutomation", Automation)
        monkeypatch.setattr(worker, "release", lambda pointer: None)
        monkeypatch.setattr(
            worker.Automation, "checked_flag", staticmethod(lambda element, index: bar.protected)
        )
        monkeypatch.setattr(
            worker.Automation, "value", staticmethod(lambda element, limit=200: bar.text)
        )
        return Automation()


@pytest.mark.parametrize(
    ("bar", "shown"),
    [
        (Bar("shop.example/checkout"), SHOP),
        (Bar("https://other.example/"), OTHER),
        (Bar("shop.example/checkout", focused=True), None),  # The person may be typing.
        (Bar("other.example", protected=True), None),
        (Bar("http://other.example/"), None),  # Not one plain https host: can't be told.
        (Bar(""), None),  # A new tab's empty bar.
    ],
)
def test_the_bar_read_for_a_held_window(monkeypatch, bar, shown):
    automation = bar.install(monkeypatch)
    assert worker.bar_shown(automation, "bar") == shown


def test_pictures_black_out_a_held_window_only_while_it_shows_the_shop(monkeypatch):
    fake_screen(monkeypatch)
    monkeypatch.setattr(worker, "hidden_parts", lambda: [])
    monkeypatch.setattr(worker, "window_box", lambda hwnd: (0, 0, 200, 200))
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    showing = Showing(monkeypatch)
    payload = {"windows": [], "fields": [], "held": [{"hwnd": 111, "pid": 50, "host": SHOP}]}
    for bar, pages, colour in (
        (SHOP, (SHOP,), DARK),
        (OTHER, (OTHER,), WHITE),
        (None, (SHOP,), DARK),
        (OTHER, (SHOP,), DARK),  # 1.1.1 review: a new address typed, the card's page still drawn.
        (OTHER, (OTHER, SHOP), DARK),  # 1.1.1 review: a split view, the bar the other pane's.
        (OTHER, None, DARK),  # 1.1.1 review: the pages can't be read.
    ):
        showing.show(bar, pages)
        new_request(monkeypatch, payload)
        pictured: dict = {}
        worker.screenshot(None, region=(0, 0, WIDTH, HEIGHT), pixels=pictured)
        assert rgb_at(pictured["rows"], 100, 100) == colour, (bar, pages)
        assert rgb_at(pictured["rows"], 300, 150) == WHITE  # The rest of the screen.


def test_a_tab_switched_during_the_capture_still_masks_the_picture(monkeypatch):
    """Read before the capture (the shop) and after it (another tab): masked, since the picture may
    have been taken while the shop's tab showed."""
    fake_screen(monkeypatch)
    monkeypatch.setattr(worker, "hidden_parts", lambda: [])
    monkeypatch.setattr(worker, "window_box", lambda hwnd: (0, 0, 200, 200))
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    views = iter([worker.HeldView(SHOP, (SHOP,)), worker.HeldView(OTHER, (OTHER,))])
    monkeypatch.setattr(worker, "held_view", lambda hwnd, seconds: next(views))
    new_request(monkeypatch, {"windows": [], "fields": [], "held": HELD})
    pictured: dict = {}
    worker.screenshot(None, region=(0, 0, WIDTH, HEIGHT), pixels=pictured)
    assert rgb_at(pictured["rows"], 100, 100) == DARK


def test_a_visual_action_in_a_held_window_showing_the_shop_is_refused(monkeypatch):
    monkeypatch.setattr(worker, "window_box", lambda hwnd: (0, 0, 200, 200))
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    showing = Showing(monkeypatch)
    payload = {"windows": [], "fields": [], "held": [{"hwnd": 111, "pid": 50, "host": SHOP}]}
    new_request(monkeypatch, payload)
    assert worker.wallet_covers([(50, 50)]) is True
    showing.show(OTHER, (OTHER,))
    new_request(monkeypatch, payload)
    assert worker.wallet_covers([(50, 50)]) is False
    showing.show(OTHER, (SHOP,))  # 1.1.1 review: the bar ahead of the page that is drawn.
    new_request(monkeypatch, payload)
    assert worker.wallet_covers([(50, 50)]) is True


def test_each_request_reads_the_held_windows_afresh(monkeypatch):
    seen: list = []
    monkeypatch.setattr(worker, "input_desktop", lambda: "Default")
    monkeypatch.setitem(
        worker.OPERATIONS, "probe_111", lambda request: seen.append(sorted(worker.mask_windows()))
    )
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    showing = Showing(monkeypatch)
    masks = {"windows": [], "fields": [], "held": [{"hwnd": 111, "pid": 50, "host": SHOP}]}
    answer = worker.handle(json.dumps({"op": "probe_111", "masks": masks}).encode())
    assert answer["ok"] is True
    showing.show(OTHER, (OTHER,))
    assert worker.handle(json.dumps({"op": "probe_111", "masks": masks}).encode())["ok"] is True
    assert seen == [[111], []]  # Masked on the shop, pictured again on another tab.
    assert worker.HELD_SEEN is None and worker.WALLET_MASKS == worker.NO_MASKS  # Cleared.
    assert worker.HELD_LEFT == worker.HELD_REQUEST_SECONDS


# ---- 1.1.1 review: a held window's pages, not only its bar -----------------------------------------
@pytest.mark.parametrize(
    ("bar", "pages", "masked"),
    [
        (OTHER, (OTHER,), False),  # The bar and the page drawn: another site.
        (OTHER, (OTHER, "third.example"), False),  # A split view of two other sites.
        (OTHER, (SHOP,), True),  # A new address typed (or back/forward): the card still drawn.
        (SHOP, (OTHER,), True),  # The bar on the shop: never lifted.
        (OTHER, (OTHER, SHOP), True),  # A split view: the card's page in the other pane.
        (OTHER, (SHOP, OTHER), True),
        (OTHER, (None,), True),  # A page that isn't plain https (about:blank, chrome://newtab).
        (OTHER, (OTHER, None), True),
        (OTHER, (), True),  # No page found.
        (OTHER, None, True),  # The pages couldn't all be read (cut short, unreadable).
        (None, None, True),
    ],
)
def test_a_held_window_lifts_only_when_its_bar_and_every_page_show_another_site(
    monkeypatch, bar, pages, masked
):
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    Showing(monkeypatch, bar, pages)
    assert worker.held_masked(111, 50, SHOP) is masked
    assert worker.held_lifted(worker.HeldView(bar, pages), SHOP) is not masked


@pytest.mark.parametrize(
    ("value", "host"),
    [
        ("https://shop.example/checkout?step=pay", SHOP),
        ("HTTPS://Shop.Example/", SHOP),
        ("https://shop.example", SHOP),
        ("https://shop.example#top", SHOP),
        pytest.param("https://other.example/" + "p" * 5000, OTHER, id="long-path"),  # Host whole.
        pytest.param("https://" + "a" * 2100, None, id="cut-host"),  # Cut: can't be told.
        ("http://shop.example/", None),
        ("shop.example/checkout", None),  # A page's own address always has its scheme.
        ("about:blank", None),
        ("chrome://newtab/", None),
        ("edge://newtab/", None),
        ("devtools://devtools/bundled/inspector.html", None),
        ("https://shop.example:8443/", None),
        ("https://203.0.113.5/", None),
        ("https://user@shop.example/", None),
        (" https://shop.example/", None),
        ("", None),
        (None, None),
    ],
)
def test_a_pages_own_address_names_its_site(value, host):
    assert worker.document_host(value) == host


class Tree:
    """walk, faked: a browser window's controls as (element, item, depth), and how it was asked."""

    def __init__(self, monkeypatch, rows, *, browser: str = "chrome.exe", bar: str = OTHER) -> None:
        self.rows, self.asked, self.automations = rows, [], []
        tree = self

        class Automation:
            def __init__(self) -> None:
                self.value_limit = worker.VALUE_LIMIT
                self.closed = False
                tree.automations.append(self)

            def focused(self):
                return "page"

            def same(self, first, second):
                return first == second

            def close(self):
                self.closed = True

        def walk(automation, hwnd, max_depth=worker.MAX_DEPTH, descend=None):
            tree.asked.append(
                {"max_depth": max_depth, "descend": descend, "limit": automation.value_limit}
            )
            yield from tree.rows

        monkeypatch.setattr(worker, "CachedAutomation", Automation)
        monkeypatch.setattr(worker, "walk", walk)
        monkeypatch.setattr(worker, "process_name", lambda hwnd: browser)
        monkeypatch.setattr(worker, "address_bar", lambda hwnd, element: element == "bar")
        monkeypatch.setattr(worker, "keep", lambda element: element)
        monkeypatch.setattr(worker, "release", lambda pointer: None)
        monkeypatch.setattr(worker.Automation, "checked_flag", staticmethod(lambda e, i: False))
        monkeypatch.setattr(
            worker.Automation, "value", staticmethod(lambda element, limit=200: bar)
        )


def row(element, role, value=None, depth=1):
    item = {"role": role, "name": "", "offscreen": False}
    if value is not None:
        item["value"] = value
    return (element, item, depth)


CHROME_ROWS = [
    row("tabs", "Tab"),
    row("bar", "Edit", "other.example/next", 3),
    row("page", "Document", "https://shop.example/checkout", 4),  # Still drawn: not committed.
]


def test_the_helper_reads_the_bar_and_each_page_in_one_walk_that_never_opens_a_page(monkeypatch):
    tree = Tree(monkeypatch, CHROME_ROWS)
    view = worker.held_view(111, 3.0)
    assert view == worker.HeldView(OTHER, (SHOP,))
    assert tree.asked == [
        {
            "max_depth": None,
            "descend": worker.not_webpage,
            "limit": worker.wallet_rules().MAX_BAR + 1,
        }
    ]
    assert tree.automations[0].closed is True
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    assert worker.held_masked(111, 50, SHOP) is True  # The bar ran ahead of the page.


def test_a_split_view_reads_both_pages(monkeypatch):
    Tree(
        monkeypatch,
        [
            row("bar", "Edit", "other.example", 3),
            row("left", "Document", "https://other.example/", 4),
            row("right", "Document", "https://shop.example/pay", 4),
        ],
    )
    assert worker.held_view(111, 3.0) == worker.HeldView(OTHER, (OTHER, SHOP))


@pytest.mark.parametrize(
    "rows",
    [
        [row("bar", "Edit", "other.example", 3)],  # No page found.
        [row("bar", "Edit", "x", 3), (None, None, 4), row("p", "Document", "https://o.example/")],
        [row("bar", "Edit", "x", 3)] + [row("pane", "Pane")] * 5 + [row("p", "Document", "x")],
    ],
)
def test_pages_that_cant_all_be_read_are_unread(monkeypatch, rows):
    monkeypatch.setattr(worker, "MAX_VISITED", 4)  # The third case's walk is cut by it.
    Tree(monkeypatch, rows)
    assert worker.held_view(111, 3.0).pages is None


def test_a_walk_past_its_time_leaves_the_pages_unread(monkeypatch):
    clock = {"now": 100.0}

    def now():
        clock["now"] += 1.0  # Each look at the clock: a second gone.
        return clock["now"]

    monkeypatch.setattr(worker, "held_now", now)
    Tree(monkeypatch, [row("bar", "Edit", "x", 3), row("p", "Document", "https://o.example/")])
    assert worker.held_view(111, 1.5).pages is None
    clock["now"] = 100.0
    assert worker.held_view(111, 30.0).pages == ("o.example",)  # Control: time enough.


def test_a_window_that_isnt_a_browser_stays_masked(monkeypatch):
    Tree(monkeypatch, CHROME_ROWS, browser="notepad.exe")
    with pytest.raises(worker.WorkerError):
        worker.held_view(111, 3.0)
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    assert worker.held_masked(111, 50, SHOP) is True


# ---- 1.1.1 review: what is read, and the request's time budget ------------------------------------
PICTURE = (0, 0, WIDTH, HEIGHT)


def held(*hwnds: int) -> dict:
    return {
        "windows": [],
        "fields": [],
        "held": [{"hwnd": hwnd, "pid": 50, "host": SHOP} for hwnd in hwnds],
    }


def test_a_window_found_masked_is_not_read_again_in_the_request(monkeypatch):
    fake_screen(monkeypatch)
    monkeypatch.setattr(worker, "hidden_parts", lambda: [])
    monkeypatch.setattr(worker, "window_box", lambda hwnd: (0, 0, 200, 200))
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    showing = Showing(monkeypatch)  # On the shop: masked at the first read.
    new_request(monkeypatch, held(111))
    for _ in range(3):
        worker.screenshot(None, region=PICTURE, pixels={})
    assert showing.reads == [111]  # One read for three pictures.
    showing.show(OTHER, (OTHER,))  # Control: a window that may be pictured is read each time.
    showing.reads.clear()
    new_request(monkeypatch, held(111))
    for _ in range(3):
        worker.screenshot(None, region=PICTURE, pixels={})
    assert showing.reads == [111] * 6  # Before and after each capture.


def test_a_window_pictured_by_itself_reads_only_its_own_held_site(monkeypatch):
    fake_screen(monkeypatch)
    monkeypatch.setattr(worker, "window_box", lambda hwnd: PICTURE)
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    showing = Showing(monkeypatch)
    new_request(monkeypatch, held(111))
    rows, *_ = worker.window_rows(222)  # Another window: the held one can't be in its picture.
    assert showing.reads == [] and rgb_at(rows, 100, 100) == WHITE
    rows, *_ = worker.window_rows(111)
    assert showing.reads == [111] and rgb_at(rows, 100, 100) == DARK


def test_a_held_window_off_the_picture_is_not_read(monkeypatch):
    fake_screen(monkeypatch)
    monkeypatch.setattr(worker, "hidden_parts", lambda: [])
    boxes = {111: (WIDTH, 0, WIDTH + 300, HEIGHT), 222: (0, 0, 200, 200), 333: None}
    monkeypatch.setattr(worker, "window_box", lambda hwnd: boxes[hwnd])
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    showing = Showing(monkeypatch, OTHER, (OTHER,))
    new_request(monkeypatch, held(111, 222, 333))
    worker.screenshot(None, region=PICTURE, pixels={})
    # 111 is on another monitor; 333's rectangle can't be read, so it is read (fail closed).
    assert showing.reads == [222, 333, 222, 333]


def test_a_held_window_moved_into_the_picture_during_its_capture_is_masked_unread(monkeypatch):
    fake_screen(monkeypatch)
    monkeypatch.setattr(worker, "hidden_parts", lambda: [])
    places = iter([(WIDTH, 0, WIDTH + 300, HEIGHT)])  # Off the picture at the first look only.
    monkeypatch.setattr(worker, "window_box", lambda hwnd: next(places, (0, 0, 200, 200)))
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    showing = Showing(monkeypatch, OTHER, (OTHER,))  # It would be pictured if it were read.
    new_request(monkeypatch, held(111))
    pictured: dict = {}
    worker.screenshot(None, region=PICTURE, pixels=pictured)
    assert showing.reads == [] and rgb_at(pictured["rows"], 100, 100) == DARK


def test_a_visual_action_reads_only_the_held_windows_under_its_points(monkeypatch):
    boxes = {111: (0, 0, 200, 200), 222: (200, 0, 400, 200)}
    monkeypatch.setattr(worker, "window_box", lambda hwnd: boxes[hwnd])
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    showing = Showing(monkeypatch)  # Both on the shop.
    new_request(monkeypatch, held(111, 222))
    assert worker.wallet_covers([(50, 50)]) is True
    assert showing.reads == [111]
    assert worker.wallet_covers([(250, 50)]) is True
    assert showing.reads == [111, 222]


class SlowViews:
    """held_view, faked with a clock: each read takes ``cost`` seconds, or as long as it was given
    and then counts its pages unread."""

    def __init__(self, monkeypatch, cost: float) -> None:
        self.now, self.cost, self.given = 0.0, cost, []
        monkeypatch.setattr(worker, "held_now", lambda: self.now)
        monkeypatch.setattr(worker, "held_view", self.read)

    def read(self, hwnd: int, seconds: float):
        self.given.append((hwnd, seconds))
        self.now += min(self.cost, seconds)
        return worker.HeldView(OTHER, (OTHER,) if self.cost <= seconds else None)


def test_the_held_reads_share_one_budget_per_request_and_fail_closed(monkeypatch):
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    slow = SlowViews(monkeypatch, cost=2.5)
    new_request(monkeypatch, held(1, 2, 3))
    assert worker.mask_windows() == {3}  # 3 had 1.0 s left of the request's 6: cut, masked.
    assert slow.given == [(1, 3.0), (2, 3.0), (3, pytest.approx(1.0))]
    assert worker.mask_windows() == {1, 2, 3}  # Spent: every held window masked, none read.
    assert len(slow.given) == 3
    assert worker.HELD_LEFT <= 0


def test_a_slow_window_gets_its_own_cap_and_the_next_one_still_reads(monkeypatch):
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    slow = SlowViews(monkeypatch, cost=10.0)  # A bar that never answers in time.
    new_request(monkeypatch, held(1, 2))
    assert worker.mask_windows() == {1, 2}
    assert slow.given == [(1, worker.HELD_WINDOW_SECONDS), (2, worker.HELD_WINDOW_SECONDS)]
    assert slow.now == 2 * worker.HELD_WINDOW_SECONDS <= worker.HELD_REQUEST_SECONDS


def test_the_budget_bounds_a_request_with_many_held_windows(monkeypatch):
    """Twelve held windows with slow bars: the held reads of a capture stay within the budget,
    well inside the host's 30-second wait for the helper (desktop_service.WORKER_SECONDS)."""
    from bot_shell.desktop_service import WORKER_SECONDS

    fake_screen(monkeypatch)
    monkeypatch.setattr(worker, "hidden_parts", lambda: [])
    monkeypatch.setattr(worker, "window_box", lambda hwnd: (0, 0, 200, 200))
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    slow = SlowViews(monkeypatch, cost=1.5)
    new_request(monkeypatch, held(*range(1, 13)))
    pictured: dict = {}
    worker.screenshot(None, region=PICTURE, pixels=pictured)
    # Four reads before the capture spend the 6 seconds; the rest, and every read after the
    # capture, are masked unread.
    assert [hwnd for hwnd, _ in slow.given] == [1, 2, 3, 4]
    assert slow.now == worker.HELD_REQUEST_SECONDS < WORKER_SECONDS
    assert rgb_at(pictured["rows"], 100, 100) == DARK
    assert worker.HELD_SEEN == frozenset(range(1, 13))


def test_a_gone_window_is_not_masked_even_out_of_budget(monkeypatch):
    """A closed window's handle isn't read at all (as before): out of budget changes nothing."""
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 0)
    assert worker.held_masked(111, 50, SHOP, 0.0) is False
    monkeypatch.setattr(worker, "window_pid", lambda hwnd: 50)
    assert worker.held_masked(111, 50, SHOP, 0.0) is True  # Open, no time left: masked unread.


# ---- 2. L1: the masks across an idle lock ---------------------------------------------------------
def test_an_idle_lock_mid_task_keeps_the_card_fields_and_window_masked(host):
    arm(host)
    before = wallet_session.masks()
    assert before["windows"] == [CHROME["hwnd"]] and len(before["fields"]) == 1
    host.clock.now += IDLE + 1  # Nobody used the Wallet: it locks itself.
    assert host.wallet.unlocked is False
    after = wallet_session.masks()
    assert after is not None
    assert after["windows"] == [CHROME["hwnd"]]  # The guard's window, locked or not.
    assert after["fields"] == before["fields"]  # The filled field's own mask, kept.
    key = wallet_session.field_key(
        CHROME["hwnd"], CHROME["pid"], "Edit", "Card number", [10, 130, 300, 150]
    )
    assert wallet_session.field_masked(key) is True
    assert wallet_session.field_text(key, "4242 4242 4242 4242") == FIELD_MASK
    assert wallet_session.window_masked(CHROME["hwnd"]) is True


def test_kept_masks_come_back_at_the_next_unlock_and_lapse_after_their_time(host, monkeypatch):
    now = {"t": 1000.0}
    monkeypatch.setattr(wallet_session, "clock", lambda: now["t"])
    arm(host)
    host.wallet.lock()
    fields = wallet_session.masks()["fields"]
    host.wallet.unlock(PHRASE)  # The person unlocks again: the hold takes the kept masks back.
    assert wallet_session.masks()["fields"] == fields
    host.wallet.lock()
    now["t"] += wallet_session.KEEP_SECONDS - 1
    assert wallet_session.masks()["fields"] == fields  # Still kept.
    now["t"] += 2
    host.tools.purchases.disarm(CHROME["hwnd"])
    assert wallet_session.masks() is None  # Past their time, and no arm: nothing left.


def test_a_fill_that_ends_after_the_lock_adds_to_the_kept_masks(host):
    arm(host)
    host.wallet.lock()
    key = wallet_session.field_key(111, 50, "Edit", "Name on card", [10, 210, 300, 230])
    assert wallet_session.mark_field(key) is True
    assert wallet_session.field_masked(key) is True


def test_the_page_s_lock_now_keeps_the_masks(client):
    test_client, app, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    key = wallet_session.field_key(111, 50, "Edit", "Card number", [1, 2, 3, 4])
    assert wallet_session.mark_field(key) is True
    locked = test_client.post("/api/wallet/lock", json={}, headers=headers)
    assert locked.status_code == 200 and locked.json()["unlocked"] is False
    assert wallet_session.current() is None  # No value held.
    assert wallet_session.field_masked(key) is True  # The mask is.


def test_the_model_s_wallet_calls_never_refresh_the_idle_timer(host):
    set_mode(host, "full")
    observe(host)
    host.clock.now += IDLE - 100
    out = send(host, "wallet_list", {})  # The model's own call, inside the idle time.
    assert out["status"] == "returned"
    host.clock.now += 101  # Past the idle time counted from the person's last use.
    assert host.wallet.unlocked is False


def test_the_model_s_fill_never_refreshes_the_idle_timer(host):
    host.clock.now += IDLE - 100
    arm(host)  # A card fill: its approval and the fill, by the model.
    host.clock.now += 101
    assert host.wallet.unlocked is False


def test_the_person_s_own_use_still_refreshes_the_idle_timer(host):
    host.clock.now += IDLE - 100
    host.wallet.settings()  # The Wallet page's call.
    host.clock.now += 101
    assert host.wallet.unlocked is True


def test_the_model_s_calls_still_meet_the_idle_lock(host):
    set_mode(host, "full")
    observe(host)
    host.clock.now += IDLE + 1
    out = send(host, "wallet_list", {})
    assert out["status"] == "rejected" and out["nothing_ran"] is True
    assert out["error"] == "Unlock the Wallet first."
    assert host.wallet.unlocked is False


# ---- 3. L6: Show code asks what Copy code asks -------------------------------------------------
def test_show_code_is_a_post_and_the_old_get_is_gone(client):
    test_client, app, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    handle = add_key_login(test_client, headers)
    assert test_client.get(f"/api/wallet/items/{handle}/code", headers=headers).status_code == 405
    shown = test_client.post(f"/api/wallet/items/{handle}/code", json={}, headers=headers)
    assert shown.status_code == 200, shown.text  # The setup's passphrase is two minutes fresh.


def test_show_code_asks_the_passphrase_exactly_when_copy_code_does(client):
    test_client, app, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    handle = add_key_login(test_client, headers)
    app.state.wallet._phrase_at = None  # The passphrase window has lapsed.
    asked = test_client.post(f"/api/wallet/items/{handle}/code", json={}, headers=headers)
    assert asked.status_code >= 400
    assert asked.json()["code"] == "wallet_passphrase"
    assert "code" not in asked.json() or not str(asked.json()["code"]).isdigit()
    assert asked.json()["detail"] == wallet.PHRASE_SHOW_CODE
    copy = test_client.post(
        f"/api/wallet/items/{handle}/copy", json={"field": "totp_code"}, headers=headers
    )
    assert copy.json()["code"] == "wallet_passphrase"  # The same rule as Copy code.
    shown = test_client.post(
        f"/api/wallet/items/{handle}/code", json={"passphrase": PHRASE}, headers=headers
    )
    assert shown.status_code == 200, shown.text
    assert set(shown.json()) == {"code", "seconds", "digits", "period"}
    assert PHRASE not in shown.text
    again = test_client.post(f"/api/wallet/items/{handle}/code", json={}, headers=headers)
    assert again.status_code == 200  # Within two minutes it isn't asked again.


def test_a_wrong_passphrase_shows_no_code_and_counts_toward_the_wait(client):
    test_client, app, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    handle = add_key_login(test_client, headers)
    app.state.wallet._phrase_at = None
    failures = app.state.wallet._failures
    wrong = test_client.post(
        f"/api/wallet/items/{handle}/code",
        json={"passphrase": "not the synthetic phrase at all"},
        headers=headers,
    )
    assert wrong.status_code >= 400
    assert wrong.json()["detail"] == wallet.PHRASE_WRONG_SHOW
    assert "seconds" not in wrong.json()
    assert app.state.wallet._failures == failures + 1


def test_the_wallet_itself_asks_the_passphrase_for_show_code(tmp_path):
    from test_wallet_purchase_w5 import Clock, fake_protect

    clock = Clock()
    vault = wallet.Wallet(tmp_path, protect=fake_protect, clock=clock)
    vault.setup(passphrase=PHRASE, currency="USD", per_purchase=10_000, monthly=50_000)
    handle = vault.add(
        "login",
        {
            "label": "Two-step",
            "sites": ["github.com"],
            "username": "canary.user",
            "password": "Canary-Passw0rd-7Qz",
            "totp": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        },
    )
    vault.confirm_passphrase(PHRASE)
    assert vault.totp_view(handle)["code"].isdigit()
    clock.now += wallet.PHRASE_WINDOW + 1
    vault.settings()
    with pytest.raises(wallet.WalletPhraseNeeded, match="show this code"):
        vault.totp_view(handle)


# ---- 1.1.1 review: card numbers in text while locked; old held arms ---------------------------
OTHER_CARD = "4111 1111 1111 1111"  # Luhn-valid, not the Wallet's card.


def test_a_locked_wallet_masks_any_card_number_while_a_card_may_be_on_screen(host):
    """A kept field mask is keyed on the field's rectangle: after a scroll the field's text would
    show the number. Locked, while a card it filled may be on screen, any card number is masked."""
    host.wallet.lock()
    # Control: nothing filled, so a card number in text is just text.
    assert wallet_session.mask(f"Card {OTHER_CARD}") == f"Card {OTHER_CARD}"
    from test_wallet_purchase_w5 import PHRASE as W5_PHRASE

    host.wallet.unlock(W5_PHRASE)
    arm(host)
    host.clock.now += IDLE + 1  # The Wallet locks itself mid-task.
    assert host.wallet.unlocked is False
    assert wallet_session.mask(f"Card {OTHER_CARD}, ref 12345") == "Card •••• 1111, ref 12345"
    assert wallet_session.mask("Order 1234 5678 9012") == "Order 1234 5678 9012"  # Not a card.
    moved = wallet_session.field_key(
        CHROME["hwnd"], CHROME["pid"], "Edit", "Card number", [10, 430, 300, 450]
    )
    assert wallet_session.field_text(moved, "4111-1111-1111-1111") == "•••• 1111"
    assert wallet_session.mask_tree({"text": "4111111111111111", "n": 3}) == {
        "text": "•••• 1111",
        "n": 3,
    }


def test_old_held_windows_never_black_out_every_picture(host):
    """Arms past their time are kept until a purchase or a reused handle, so closed windows pile
    up: only the newest MAX_HELD go to the helper, and the cap never turns every picture black."""
    for number in range(40):
        host.tools.purchases.arm(host.thread, dict(CHROME, hwnd=5000 + number), SHOP, host.card)
    past_the_arm(host)
    held = wallet_session.held_windows()
    assert [item[0] for item in held] == list(range(5040 - wallet_session.MAX_HELD, 5040))
    assert wallet_session.masks() != {"all": True}
