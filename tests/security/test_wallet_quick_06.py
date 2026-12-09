"""PWQUICK (2026-10-25): the Wallet's quick access, Ctrl+Alt+P from any app.

The shortcut opens the Assist panel on the Wallet's logins: a search, at most eight rows (label,
host, a fixed username mask), this site's logins first, and per row Fill (only for the browser in
front, on the login's exact host, with a login field there), Copy password and Copy username. A
locked Wallet shows its unlock with the Wallet's own backoff. The list never carries a password, a
username or a handle; Fill is Alt+right-click's fill with all its checks; the copies are
wallet_clipboard's with its passphrase window. Lock and Quit close the popup; no Wallet, no popup and
no shortcut.

Through the real routes on a synthetic encrypted store and a fake DPAPI. The desktop helper's ops
run in this process against the fake UI Automation tree of test_wallet_worker_ops (the same JSON
each way), the clipboard is test_assist_289's fake Windows layer, the hotkey is that fake's
RegisterHotKey and the 30-second clear is a timer the test fires. Nothing reaches the real desktop,
clipboard, hotkeys or UI Automation.
"""

from __future__ import annotations

import asyncio
import json
from typing import ClassVar

import pytest
from fastapi.testclient import TestClient

from bot_shell import assist as assist_module
from bot_shell import assist_shell, lockdown, wallet, wallet_menu, wallet_quick, wallet_session
from bot_shell import desktop_worker as worker
from bot_shell.assist_shell import CF_UNICODETEXT
from bot_shell.web import ORIGIN
from tests.security.test_assist_289 import Windows
from tests.security.test_command_gates_psfixb import setup, unlock
from tests.security.test_wallet_copy_06 import Clock, Timers, excluded, text_on
from tests.security.test_wallet_menu_fill_06 import (
    PASS_RECT,
    USER_RECT,
    InProcessDesktop,
    page,
    screen,  # noqa: F401 -- fixture
)
from tests.security.test_wallet_web import PHRASE, PW, USER, WRONG, clean_state  # noqa: F401
from tests.security.test_wallet_worker_ops import CHROME, WINDOW, Node, desk  # noqa: F401

pytestmark = pytest.mark.windows_only

MASK = wallet_quick.USERNAME_MASK
ROW_KEYS = {"row", "label", "host", "username", "this_site", "fill", "fill_code"}


@pytest.fixture
def board(monkeypatch):
    fake = Windows()
    monkeypatch.setattr(assist_shell, "api", fake)
    monkeypatch.setattr(assist_shell, "OPEN_TRIES", 2)
    return fake


@pytest.fixture
def host(tmp_path, screen, board):  # noqa: F811
    store, _desktop, _manager, app = setup(tmp_path)
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        helper = InProcessDesktop()
        app.state.wallet_menu.desktop = helper
        timers = Timers()
        app.state.wallet_copies.schedule = timers
        clock = Clock()
        app.state.wallet._clock = clock
        yield client, app, headers, helper, timers, clock
    store.close()
    lockdown._active = False


def make_wallet(client, headers, logins=(("Work login", ("github.com",)),), *, phrase=PHRASE):
    choice = {"passphrase": phrase} if phrase else {"windows_only": True}
    made = client.post(
        "/api/wallet/setup",
        json=choice | {"currency": "USD", "per_purchase": "", "monthly": ""},
        headers=headers,
    )
    assert made.status_code == 200, made.text
    handles = []
    for label, sites, *user in logins:
        fields = {"label": label, "sites": list(sites), "password": PW}
        if not user or user[0]:
            fields["username"] = USER
        added = client.post(
            "/api/wallet/items", json={"kind": "login", "fields": fields}, headers=headers
        )
        assert added.status_code == 200, added.text
        handles.append(added.json()["handle"])
    return handles


def press(app):
    """Ctrl+Alt+P as the hotkey's worker makes it: the probe on the host's loop, then the panel."""
    assert app.state.wallet_quick.pressed() is True
    panel = app.state.assist.overlay.panel
    assert panel is not None and panel["anchor"] == "center"
    return panel["request"]


def listing(client, headers, identifier, query=""):
    return client.post(
        "/api/assist/wallet-quick/list", json={"id": identifier, "query": query}, headers=headers
    )


def rows_of(client, headers, identifier, query=""):
    answer = listing(client, headers, identifier, query)
    assert answer.status_code == 200, answer.text
    return answer.json()


def fill(client, headers, identifier, row):
    return client.post(
        "/api/assist/wallet-quick/fill", json={"id": identifier, "row": row}, headers=headers
    )


def copy(client, headers, identifier, row, field, **extra):
    return client.post(
        "/api/assist/wallet-quick/copy",
        json={"id": identifier, "row": row, "field": field} | extra,
        headers=headers,
    )


def unlock_popup(client, headers, identifier, passphrase=None):
    data = {"id": identifier} | ({} if passphrase is None else {"passphrase": passphrase})
    return client.post("/api/assist/wallet-quick/unlock", json=data, headers=headers)


def activity(client, headers):
    return client.get("/api/wallet/activity", headers=headers).json()["rows"]


def assert_clean(*texts, handles=()):
    for text in texts:
        for secret in (PW, USER, PHRASE, WRONG, *handles):
            assert secret not in text, secret


def quick_of(app, identifier):
    return app.state.assist.requests.get(identifier).quick


# ---- the list ---------------------------------------------------------------------------------
def test_the_list_holds_labels_hosts_and_a_fixed_mask_never_a_value_or_handle(host):
    client, app, headers, helper, _timers, _clock = host
    handles = make_wallet(
        client, headers, [("Work login", ("github.com",)), ("No name", ("gitlab.com",), False)]
    )
    identifier = press(app)
    answer = listing(client, headers, identifier)
    view = answer.json()
    assert view["locked"] is False and view["site"] == "github.com"
    assert [set(row) for row in view["rows"]] == [ROW_KEYS, ROW_KEYS]
    assert [row["username"] for row in view["rows"]] == [MASK, ""]  # No username saved: no mask.
    assert [row["host"] for row in view["rows"]] == ["github.com", "gitlab.com"]
    assert_clean(answer.text, json.dumps(helper.requests), handles=handles)
    # The request's own view tells the page it is the popup, and nothing else.
    seen = client.get(f"/api/assist/request/{identifier}", headers=headers)
    assert seen.json() == {"id": identifier, "source": "wallet"}
    # Only the site leaves the helper as text.
    assert [request["op"] for request in helper.requests] == ["wallet_front"]


def test_this_sites_logins_come_first_marked_and_only_they_offer_fill(host):
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(
        client,
        headers,
        [
            ("Gitlab", ("gitlab.com",)),
            ("Work", ("github.com",)),
            ("Shop", ("shop.example.org",)),
            ("Personal", ("example.net", "github.com")),
        ],
    )
    rows = rows_of(client, headers, press(app))["rows"]
    assert [(r["label"], r["this_site"], r["fill"]) for r in rows] == [
        ("Work", True, True),
        ("Personal", True, True),
        ("Gitlab", False, False),
        ("Shop", False, False),
    ]
    assert rows[1]["host"] == "github.com"  # The site it matched, not its first host.


def test_the_filter_is_label_or_host_case_insensitive_and_at_most_eight_rows(host):
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(
        client,
        headers,
        [(f"Login {n}", (f"site{n}.example.com",)) for n in range(10)]
        + [("Mail", ("mail.example.org",))],
    )
    identifier = press(app)
    everything = rows_of(client, headers, identifier)
    assert len(everything["rows"]) == wallet_quick.MAX_ROWS and everything["more"] is True
    assert [r["label"] for r in rows_of(client, headers, identifier, "MAIL")["rows"]] == ["Mail"]
    by_host = rows_of(client, headers, identifier, "SITE3.EXAMPLE")["rows"]
    assert [r["label"] for r in by_host] == ["Login 3"]
    none = rows_of(client, headers, identifier, "zzz")
    assert none["rows"] == [] and none["empty"] is False and none["more"] is False
    for bad in (7, None, "x" * 101):
        assert listing(client, headers, identifier, bad).status_code == 400


def test_the_filter_reads_the_label_as_shown_so_it_tells_nothing_of_a_username(host):
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers, [(f"Mine {USER}", ("github.com",))])
    identifier = press(app)
    [row] = rows_of(client, headers, identifier)["rows"]
    assert USER not in row["label"]  # Masked as the sheet masks it.
    assert rows_of(client, headers, identifier, USER[:9])["rows"] == []


def test_no_logins_yet(host):
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers, [])
    view = rows_of(client, headers, press(app))
    assert view["rows"] == [] and view["empty"] is True


# ---- when Fill is offered -----------------------------------------------------------------------
@pytest.mark.parametrize(
    "bar",
    [
        "https://gist.github.com/login",  # A subdomain of the bound host.
        "http://github.com/login",  # Not https.
        "https://github.com.evil.net/login",  # A lookalike ending.
        "https://g\u0456thub.com/login",  # A Cyrillic i: an IDN lookalike.
        "https://xn--gthub-n4a.com/login",  # Its punycode form.
        "https://140.82.112.3/login",  # An IP address.
        "https://github.com:8443/login",  # Another port.
        "https://localhost/login",
    ],
)
def test_no_fill_and_no_this_site_but_the_exact_bound_host(host, screen, bar):  # noqa: F811
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    page(screen, bar)
    view = rows_of(client, headers, press(app))
    [row] = view["rows"]
    assert row["this_site"] is False and row["fill"] is False
    assert view["site"] != "github.com"  # Another host, or none at all.


def test_no_fill_outside_a_supported_browser_or_in_foldmates_own_window(host, monkeypatch):
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    monkeypatch.setattr(worker, "process_name", lambda hwnd: "notepad.exe")
    assert rows_of(client, headers, press(app))["rows"][0]["fill"] is False
    monkeypatch.setattr(worker, "process_name", lambda hwnd: CHROME)
    monkeypatch.setattr(worker, "window_text", lambda hwnd: "Wallet · Foldmate")
    view = rows_of(client, headers, press(app))
    assert view["site"] is None and view["rows"][0]["fill"] is False


def test_a_page_with_no_login_field_is_this_site_without_fill(host, screen):  # noqa: F811
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    screen.roots[1].children = [Node("Edit", "Search", (400, 600, 700, 630))]
    [row] = rows_of(client, headers, press(app))["rows"]
    assert row["this_site"] is True and row["fill"] is False


def test_a_login_form_in_a_frame_of_another_site_offers_no_fill(host, screen):  # noqa: F811
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    fields = list(screen.roots[1].children)
    frame = Node(
        "Document", "Ad", (0, 200, 1280, 400), value="https://ads.example.net/x", children=fields
    )
    screen.roots[1].children = [frame]
    [row] = rows_of(client, headers, press(app))["rows"]
    assert row["this_site"] is True and row["fill"] is False


def test_the_focused_field_counts_and_else_the_first_password_field(host, screen):  # noqa: F811
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    search = Node("Edit", "Search", (400, 600, 700, 630))
    page(screen, extra=[search])
    screen.focus = search  # Focus on a search box: the page's login form is still there.
    identifier = press(app)
    front = quick_of(app, identifier).front
    assert front.password["rect"] == list(PASS_RECT) and front.username["rect"] == list(USER_RECT)
    screen.focus = screen.user  # Focus on the username field: its password field with it.
    front = quick_of(app, press(app)).front
    assert front.password["rect"] == list(PASS_RECT) and front.username["rect"] == list(USER_RECT)


def test_the_helper_sends_back_the_site_and_field_shapes_only(screen):  # noqa: F811
    found = worker.wallet_front({"op": "wallet_front"})
    assert set(found) == {"found", "hwnd", "pid", "app", "site", "password", "username"}
    assert found["site"] == "github.com" and found["app"] == CHROME and found["hwnd"] == WINDOW
    for part in ("password", "username"):
        assert found[part]["name"].startswith(worker.NAME_KEY)
    assert_clean(json.dumps(found))
    assert "Username or email" not in json.dumps(found) and "Password" not in json.dumps(found)
    assert "wallet_front" in worker.OPERATIONS


# ---- Fill ---------------------------------------------------------------------------------------
def test_fill_goes_through_wallet_fill_username_then_password_once(host, screen):  # noqa: F811
    client, app, headers, helper, _timers, _clock = host
    [handle] = make_wallet(client, headers)
    identifier = press(app)
    [row] = rows_of(client, headers, identifier)["rows"]
    handoffs = app.state.assist.overlay.panel["handoff"]
    done = fill(client, headers, identifier, row["row"])
    assert done.status_code == 200, done.text
    assert done.json() == {"filled": ["username", "password"], "site": "github.com"}
    assert screen.set_values == [(screen.user, USER), (screen.password, PW)]
    fills = [request for request in helper.requests if request["op"] == "wallet_fill"]
    assert [(r["site"], r["password_field"]) for r in fills] == [
        ("github.com", False),
        ("github.com", True),
    ]
    assert app.state.assist.overlay.panel["handoff"] == handoffs + 1  # The browser gets focus back.
    rows = activity(client, headers)
    assert [(r["field"], r["outcome"], r["handle"]) for r in rows[:2]] == [
        ("password", "filled", handle),
        ("username", "filled", handle),
    ]
    assert_clean(done.text, json.dumps(rows), json.dumps(helper.requests))
    # One fill per popup.
    assert fill(client, headers, identifier, row["row"]).json() == {"code": "wallet_expired"}
    assert len(screen.set_values) == 2
    assert rows_of(client, headers, identifier)["rows"][0]["fill"] is False


def test_a_changed_bar_between_press_and_fill_fills_nothing(host, screen):  # noqa: F811
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    identifier = press(app)
    [row] = rows_of(client, headers, identifier)["rows"]
    screen.bar.value = "https://github.com.evil.net/login"
    assert fill(client, headers, identifier, row["row"]).json() == {"code": "wallet_site_changed"}
    assert screen.set_values == []
    assert activity(client, headers)[0]["outcome"] == "refused:page"


def test_a_password_never_goes_into_a_field_that_is_not_a_password_field(host, screen):  # noqa: F811
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    page(screen, user=False)
    identifier = press(app)
    [row] = rows_of(client, headers, identifier)["rows"]
    screen.password.password = False
    assert fill(client, headers, identifier, row["row"]).json() == {"code": "wallet_failed"}
    assert screen.set_values == [] and screen.typed == []


def test_a_forged_row_of_another_sites_login_is_refused_and_recorded(host, screen):  # noqa: F811
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers, [("Work", ("github.com",)), ("Other", ("gitlab.com",))])
    identifier = press(app)
    rows = rows_of(client, headers, identifier)["rows"]
    other = next(row for row in rows if row["label"] == "Other")
    assert other["fill"] is False
    assert fill(client, headers, identifier, other["row"]).json() == {"code": "wallet_unbound"}
    assert screen.set_values == []
    assert activity(client, headers)[0]["outcome"] == "unbound"


def test_no_fill_without_a_login_field_or_for_an_unknown_row(host, screen):  # noqa: F811
    client, app, headers, _helper, _timers, _clock = host
    [handle] = make_wallet(client, headers)
    screen.roots[1].children = []
    identifier = press(app)
    [row] = rows_of(client, headers, identifier)["rows"]
    assert fill(client, headers, identifier, row["row"]).json() == {"code": "wallet_no_fill"}
    for forged in (handle, "", None, 7, ["x"], "z" * 16):
        assert fill(client, headers, identifier, forged).json() == {"code": "wallet_expired"}
    assert fill(client, headers, "no-such-request", row["row"]).status_code == 404
    assert screen.set_values == []


def test_a_stale_popup_fills_nothing(host, screen):  # noqa: F811
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    identifier = press(app)
    [row] = rows_of(client, headers, identifier)["rows"]
    quick_of(app, identifier).created -= wallet_menu.ROW_SECONDS + 1
    assert fill(client, headers, identifier, row["row"]).json() == {"code": "wallet_expired"}
    assert screen.set_values == []


def test_lockdown_keeps_copy_but_sends_no_fill(host, screen, board):  # noqa: F811
    # Assist's rule A5: under lockdown no input goes to another app; the clipboard is not input.
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    lockdown._active = True
    identifier = press(app)
    [row] = rows_of(client, headers, identifier)["rows"]
    assert row["fill"] is False
    assert copy(client, headers, identifier, row["row"], "username").status_code == 200
    assert text_on(board) == USER
    assert fill(client, headers, identifier, row["row"]).status_code != 200
    assert screen.set_values == []


# ---- Copy --------------------------------------------------------------------------------------
def test_copy_goes_through_the_wallets_clipboard_with_its_passphrase_window(host, board):
    client, app, headers, _helper, timers, clock = host
    make_wallet(client, headers)
    identifier = press(app)
    [row] = rows_of(client, headers, identifier)["rows"]
    user = copy(client, headers, identifier, row["row"], "username")
    assert user.json() == {"copied": "username", "clear_seconds": 30}
    assert text_on(board) == USER and excluded(board)
    # Within two minutes of the setup's passphrase: the password copies with no question.
    password = copy(client, headers, identifier, row["row"], "password")
    assert password.json() == {"copied": "password", "clear_seconds": 30}
    assert text_on(board) == PW and excluded(board)
    timers.fire()
    assert text_on(board) is None  # Cleared 30 seconds later: it still held this copy.
    # Past the window: the popup asks; a wrong passphrase copies nothing; the right one does.
    clock.now += wallet.PHRASE_WINDOW + 1
    asked = copy(client, headers, identifier, row["row"], "password")
    assert asked.status_code == 409 and asked.json() == {"code": "wallet_passphrase"}
    wrong = copy(client, headers, identifier, row["row"], "password", passphrase=WRONG)
    assert wrong.json() == {"code": "wallet_phrase_wrong"} and text_on(board) is None
    right = copy(client, headers, identifier, row["row"], "password", passphrase=PHRASE)
    assert right.json() == {"copied": "password", "clear_seconds": 30} and text_on(board) == PW
    assert_clean(user.text, password.text, asked.text, wrong.text, right.text)
    for bad in ({"field": "card_number"}, {"field": None}, {"passphrase": 7}):
        data = {"id": identifier, "row": row["row"], "field": "password"} | bad
        sent = client.post("/api/assist/wallet-quick/copy", json=data, headers=headers)
        assert sent.status_code == 400


def test_five_wrong_passphrases_at_copy_mean_a_wait(host):
    client, app, headers, _helper, _timers, clock = host
    make_wallet(client, headers)
    identifier = press(app)
    [row] = rows_of(client, headers, identifier)["rows"]
    clock.now += wallet.PHRASE_WINDOW + 1
    for _ in range(wallet.LOCK_AFTER_FAILURES):
        copy(client, headers, identifier, row["row"], "password", passphrase=WRONG)
    waiting = copy(client, headers, identifier, row["row"], "password", passphrase=PHRASE)
    assert waiting.status_code == 429
    assert waiting.json() == {"code": "wallet_wait", "seconds": 30}


def test_a_login_with_no_username_says_so(host, board):
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers, [("Pin only", ("github.com",), False)])
    identifier = press(app)
    [row] = rows_of(client, headers, identifier)["rows"]
    answer = copy(client, headers, identifier, row["row"], "username")
    assert answer.json() == {"code": "wallet_no_value"} and text_on(board) == "Theirs"


# ---- locked, unlock, lock ----------------------------------------------------------------------
def test_a_locked_wallet_shows_its_unlock_with_the_wallets_backoff(host):
    client, app, headers, _helper, _timers, clock = host
    make_wallet(client, headers)
    client.post("/api/wallet/lock", json={}, headers=headers)
    identifier = press(app)
    locked = rows_of(client, headers, identifier)
    assert locked == {"locked": True, "passphrase": True, "site": "github.com"}
    for _ in range(wallet.LOCK_AFTER_FAILURES):
        wrong = unlock_popup(client, headers, identifier, WRONG)
        assert wrong.json() == {"code": "wallet_wrong"}
    waiting = unlock_popup(client, headers, identifier, PHRASE)
    assert waiting.status_code == 429 and waiting.json() == {"code": "wallet_wait", "seconds": 30}
    assert app.state.wallet.unlocked is False
    clock.now += 31
    assert unlock_popup(client, headers, identifier, "").json() == {"code": "wallet_needs_phrase"}
    opened = unlock_popup(client, headers, identifier, PHRASE)
    assert opened.status_code == 200, opened.text
    view = opened.json()
    assert view["locked"] is False and [r["label"] for r in view["rows"]] == ["Work login"]
    assert view["rows"][0]["fill"] is True
    assert PW not in wallet_session.mask(f"typed {PW} here")  # Held for masking, as the sheet does.
    assert_clean(json.dumps(locked), wrong.text, waiting.text, opened.text)


def test_a_windows_only_wallet_unlocks_with_no_passphrase(host):
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers, phrase=None)
    client.post("/api/wallet/lock", json={}, headers=headers)
    identifier = press(app)
    assert rows_of(client, headers, identifier)["passphrase"] is False
    assert unlock_popup(client, headers, identifier).json()["locked"] is False


def test_a_locked_wallet_copies_nothing_and_says_locked(host, board, monkeypatch):
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    identifier = press(app)
    [row] = rows_of(client, headers, identifier)["rows"]
    # A lock that lands while the copy is on its way (the lock's close of the popup comes after).
    monkeypatch.setattr(app.state.wallet_quick, "on_wallet", lambda event: None)
    app.state.wallet.lock()
    answer = copy(client, headers, identifier, row["row"], "username")
    assert answer.json() == {"code": "wallet_locked"} and text_on(board) == "Theirs"
    assert fill(client, headers, identifier, row["row"]).json() == {"code": "wallet_locked"}


def test_a_wallet_lock_closes_the_popup_and_drops_its_state(host):
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    identifier = press(app)
    rows_of(client, headers, identifier)
    client.post("/api/wallet/lock", json={}, headers=headers)
    assert app.state.assist.overlay.panel is None
    assert listing(client, headers, identifier).status_code == 404


def test_the_idle_lock_closes_the_popup_too(host):
    client, app, headers, _helper, _timers, clock = host
    make_wallet(client, headers)
    identifier = press(app)
    clock.now += wallet.IDLE_DEFAULT + 1
    assert listing(client, headers, identifier).status_code in (200, 404)
    assert app.state.assist.overlay.panel is None
    assert listing(client, headers, identifier).status_code == 404


def test_foldmates_lock_and_quit_close_the_popup(host):
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    identifier = press(app)
    app.state.assist.clear()  # What Lock & stop and Quit run (web.py assist_clear).
    assert app.state.assist.overlay.panel is None
    assert listing(client, headers, identifier).status_code == 404


def test_one_popup_at_a_time(host):
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    first = press(app)
    second = press(app)
    assert listing(client, headers, first).status_code == 404
    assert listing(client, headers, second).status_code == 200


# ---- the shortcut ------------------------------------------------------------------------------
def test_no_wallet_no_popup_and_no_helper_call(host):
    _client, app, _headers, helper, _timers, _clock = host
    assert app.state.wallet_quick.pressed() is False
    assert app.state.assist.overlay.panel is None and helper.requests == []


class Quick:
    def __init__(self, present=True):
        self.present, self.presses = present, 0

    def exists(self):
        return self.present

    def pressed(self):
        self.presses += 1


def wallet_keys(windows):
    return [
        keys
        for keys in windows.hotkeys
        if keys == (assist_shell.MOD_CONTROL | assist_shell.MOD_ALT, 0x50)
    ]


def test_the_shortcut_is_registered_only_with_a_wallet_and_the_switch_on(monkeypatch):
    windows = Windows()
    monkeypatch.setattr(assist_shell, "api", windows)
    monkeypatch.setattr(assist_shell.HookProcess, "start", lambda self: None)
    quick = Quick(present=False)
    shell = assist_shell.Shell(lambda captured, anchor: None, wallet_quick=quick)
    on = assist_module.DEFAULTS | {"alt_right_click": False}
    assert on["wallet_quick"] is True  # On by default.
    shell.settings_changed(on)
    assert shell.status()["wallet_quick"] == "no_wallet" and wallet_keys(windows) == []
    quick.present = True
    shell.conditions_changed()  # A Wallet set up meanwhile (QuickAccess.changed).
    assert shell.status()["wallet_quick"] == "on" and len(wallet_keys(windows)) == 1
    shell.settings_changed(on | {"wallet_quick": False})
    assert shell.status()["wallet_quick"] == "off" and shell.wallet_key is None
    windows.register_hotkey = lambda modifiers, vk, ident: False  # Another app holds it.
    shell.settings_changed(on)
    assert shell.status()["wallet_quick"] == "taken" and shell.wallet_key is None
    shell.stop()
    # A host with no Wallet at all reports nothing for it (App settings shows nothing).
    plain = assist_shell.Shell(lambda captured, anchor: None)
    plain.settings_changed(on)
    assert "wallet_quick" not in plain.status()


def test_a_press_opens_the_popup_but_not_while_foldmate_acts_on_the_pc(monkeypatch):
    acting = {"now": False}
    quick = Quick()
    shell = assist_shell.Shell(
        lambda captured, anchor: None, desktop_active=lambda: acting["now"], wallet_quick=quick
    )
    shell.wallet_pressed()
    assert quick.presses == 1
    lockdown._active = True  # Lockdown doesn't pause the person's own Wallet.
    shell.wallet_pressed()
    assert quick.presses == 2
    lockdown._active = False
    acting["now"] = True
    shell.wallet_pressed()
    assert quick.presses == 2


def test_the_switch_is_saved_as_on_or_off_only(host):
    client, _app, headers, _helper, _timers, _clock = host
    assert client.get("/api/assist/settings", headers=headers).json()["wallet_quick"] is True
    bad = client.post("/api/assist/settings", json={"wallet_quick": "yes"}, headers=headers)
    assert bad.status_code in (400, 409)
    off = client.post("/api/assist/settings", json={"wallet_quick": False}, headers=headers)
    assert off.json()["wallet_quick"] is False


def test_a_new_wallet_registers_the_shortcut(host):
    client, app, headers, _helper, _timers, _clock = host
    changed = []
    app.state.wallet_quick.changed = lambda: changed.append(True)
    make_wallet(client, headers)
    assert changed == [True]


def test_the_probe_gives_up_in_time_and_never_on_the_hosts_own_loop(monkeypatch):
    class Slow:
        async def worker(self, request):
            await asyncio.sleep(0.4)

    class Menu:
        desktop = Slow()

        def clock(self):
            return 0.0

    loop = asyncio.new_event_loop()
    import threading

    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setattr(wallet_menu, "PROBE_SECONDS", 0.2)
        quick = wallet_quick.QuickAccess(None, None, None, menu=Menu(), loop=lambda: loop)
        assert quick.probe() is None

        async def inside():
            return quick.probe()

        assert asyncio.run_coroutine_threadsafe(inside(), loop).result(5) is None
        asyncio.run_coroutine_threadsafe(asyncio.sleep(0.6), loop).result(5)
    finally:
        loop.call_soon_threadsafe(loop.stop)
        thread.join(5)
        loop.close()


@pytest.mark.parametrize(
    "found",
    [
        {"found": True, "hwnd": "1", "pid": 2, "app": "chrome.exe", "site": "github.com"},
        {"found": True, "hwnd": 1, "pid": 2, "app": "chrome.exe", "site": "GitHub.com"},
        {"found": True, "hwnd": 1, "pid": 2, "app": "chrome.exe", "site": "https://github.com"},
        {"found": False, "site": "github.com"},
        "github.com",
    ],
)
def test_a_helper_answer_of_the_wrong_shape_is_no_site(found):
    class Desktop:
        async def worker(self, request):
            return found

    class Menu:
        desktop = Desktop()

    quick = wallet_quick.QuickAccess(None, None, None, menu=Menu())
    assert asyncio.run(quick.read_front()) is None


def test_bad_field_shapes_mean_no_fill_but_the_site_stays():
    shape = {"role": "Edit", "name": "sha256:" + "0" * 32, "rect": [1, 2, 3, 4]}

    class Desktop:
        answer: ClassVar[dict] = {}

        async def worker(self, request):
            return self.answer

    class Menu:
        desktop = Desktop()

    quick = wallet_quick.QuickAccess(None, None, None, menu=Menu())
    base = {"found": True, "hwnd": 1, "pid": 2, "app": "chrome.exe", "site": "github.com"}
    Menu.desktop.answer = base | {"password": shape, "username": None}
    assert asyncio.run(quick.read_front()).password == shape
    for bad in (
        {"password": shape | {"name": "Password"}, "username": None},
        {"password": shape | {"role": "Document"}, "username": None},
        {"password": None, "username": shape},
        {"password": shape, "username": {"role": "Edit"}},
    ):
        Menu.desktop.answer = base | bad
        front = asyncio.run(quick.read_front())
        assert front.site == "github.com" and front.password is None and front.username is None


# ---- who may call ------------------------------------------------------------------------------
def test_the_overlays_assist_session_works_and_nothing_else_does(host):
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    identifier = press(app)
    ticket = app.state.assist.overlay.panel["ticket"]
    overlay = TestClient(app, base_url=ORIGIN)
    csrf = overlay.post("/api/assist/session", json={"ticket": ticket}, headers={"Origin": ORIGIN})
    assert csrf.status_code == 200
    session = {"Origin": ORIGIN, "X-CSRF-Token": csrf.json()["csrf"]}
    [row] = rows_of(overlay, session, identifier)["rows"]
    assert copy(overlay, session, identifier, row["row"], "username").status_code == 200
    # The assist session never opens the app's own routes.
    assert overlay.get("/api/wallet/items", headers=session).status_code in (401, 403)
    stranger = TestClient(app, base_url=ORIGIN)
    for path in ("list", "unlock", "copy", "fill"):
        answer = stranger.post(
            f"/api/assist/wallet-quick/{path}",
            json={"id": identifier, "row": row["row"], "field": "username", "query": ""},
            headers={"Origin": ORIGIN},
        )
        assert answer.status_code in (401, 403), path
    # A CSRF token that isn't the session's: refused too.
    forged = {"Origin": ORIGIN, "X-CSRF-Token": "forged"}
    assert listing(overlay, forged, identifier).status_code in (401, 403)


def test_the_popup_never_runs_the_model_or_opens_a_conversation(host):
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    identifier = press(app)
    run = client.post(
        "/api/assist/run",
        json={"id": identifier, "action": "ask", "question": "x"},
        headers=headers,
    )
    assert '"unknown_action"' in run.text
    went = client.post("/api/assist/continue", json={"id": identifier}, headers=headers)
    assert went.json() == {"code": "unavailable"}
    # And the Alt+right-click routes find no rows on it.
    assert client.post(
        "/api/assist/wallet-fill", json={"id": identifier, "row": "x"}, headers=headers
    ).json() == {"code": "wallet_expired"}
    # The popup's routes refuse a request that isn't the popup.
    other = app.state.assist.open("none", show=False)
    assert listing(client, headers, other.id).json() == {"code": "wallet_expired"}


def test_the_clipboards_text_is_the_wallets_own(host, board):
    """Nothing but the copy itself reaches the clipboard: CF_UNICODETEXT holds the value alone."""
    client, app, headers, _helper, _timers, _clock = host
    make_wallet(client, headers)
    identifier = press(app)
    [row] = rows_of(client, headers, identifier)["rows"]
    copy(client, headers, identifier, row["row"], "password")
    assert dict(board.board)[CF_UNICODETEXT].decode("utf-16-le").rstrip("\x00") == PW
