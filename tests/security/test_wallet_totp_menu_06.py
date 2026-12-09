"""Fill code (round 06, WALLETTOTP): a one-time code box, from Alt+right-click and Ctrl+Alt+P.

A login with a two-factor key gets "Fill code" rows where the field under the pointer (or the focused
field) is a code box: an enabled text field that is not a password field and whose own name asks for
a code (wallet_words.is_code_field). The code is computed when it is filled, typed through the same
wallet_fill op as a password, and never shown, logged or returned. These tests reuse the password
menu's fixtures (test_wallet_menu_fill_06): the same window, the same fake desktop tree and the same host.
"""

from __future__ import annotations

import asyncio
import json
import time

import pytest

from bot_shell import desktop_worker as worker
from bot_shell import wallet_menu, wallet_quick, wallet_totp
from tests.security import test_wallet_menu_fill_06 as menu_fill
from tests.security import test_wallet_worker_ops as worker_ops
from tests.security.test_wallet_menu_fill_06 import activity, click, fill, make_wallet, open_panel
from tests.security.test_wallet_web import PHRASE
from tests.security.test_wallet_worker_ops import WINDOW, Node

# The password menu's fixtures, reused as they are: the same window, desktop tree and host.
desk = worker_ops.desk
screen = menu_fill.screen
host = menu_fill.host

pytestmark = pytest.mark.windows_only

TOTP_KEY = (
    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # The RFC 6238 SHA1 key (ASCII "12345678901234567890").
)
CODE_NAME = "Verification code"
CODE_RECT = (400, 360, 700, 390)
IN_CODE = (500, 375)
BAR = "https://github.com/login"


def twofactor_page(world, name=CODE_NAME, bar=BAR, *, frame=None):
    """A two-step page: the browser's bar and one code box, and nothing else. With ``frame``, the box
    sits inside a frame whose address is that URL (an advert's or a widget's frame)."""
    world.bar = Node(
        "Edit",
        "Address and search bar",
        (300, 10, 1200, 40),
        value=bar,
        class_name="OmniboxViewViews",
    )
    world.password = None
    world.user = None
    world.code = Node("Edit", name, CODE_RECT)
    inside = [world.code]
    if frame is not None:
        inside = [Node("Document", "Frame", (380, 340, 720, 400), value=frame, children=inside)]
    world.roots = [
        Node("ToolBar", "", (0, 0, 1280, 50), children=[world.bar]),
        Node("Document", "Two-step verification", (0, 50, 1280, 720), children=inside),
    ]


def add_key(client, headers, handle, secret=TOTP_KEY):
    """Gives an existing login its two-factor key, as the item's Edit does."""
    saved = client.post(
        f"/api/wallet/items/{handle}", json={"fields": {"totp": secret}}, headers=headers
    )
    assert saved.status_code == 200, saved.text


def possible_codes(now):
    """The codes that may be current: one second before, now, and one second after."""
    stored = wallet_totp.parse(TOTP_KEY)
    return {wallet_totp.code_at(stored, now + delta) for delta in (-1, 0, 1)}


@pytest.fixture
def code_host(host, desk):
    client, app, headers, helper = host
    twofactor_page(desk)
    [handle] = make_wallet(client, headers, logins=(("Work login", ("github.com",)),))
    add_key(client, headers, handle)
    return client, app, headers, helper, handle


def quick_front(code, site="github.com"):
    return wallet_quick.Front(
        site, {"hwnd": WINDOW, "pid": 4001, "app": "chrome.exe"}, None, None, code
    )


# ---- which code boxes get a row ---------------------------------------------------------------
def test_a_code_box_under_the_pointer_gets_a_fill_code_row_and_no_value(code_host):
    client, app, headers, helper, handle = code_host
    menu = click(app, IN_CODE)
    assert menu is not None and menu.kind == "code"
    assert menu.password is None and menu.username is None
    assert menu.code is not None and menu.code["name"].startswith("sha256:")
    [row] = menu.view()["rows"]
    assert row["label"] == "Work login"
    identifier, seen = open_panel(client, app, headers, menu)
    assert seen.json()["wallet"]["kind"] == "code"
    text = json.dumps(seen.json())
    assert handle not in text and TOTP_KEY not in text and CODE_NAME not in text


def test_a_login_without_a_key_gets_no_code_row(code_host):
    client, app, headers, helper, handle = code_host
    removed = client.post(
        f"/api/wallet/items/{handle}", json={"fields": {"totp": None}}, headers=headers
    )
    assert removed.status_code == 200, removed.text
    assert click(app, IN_CODE) is None


def test_a_password_box_named_like_a_code_is_not_a_code_box(code_host, desk):
    client, app, headers, helper, handle = code_host
    desk.code.password = True  # Named like a code, but a password field: the password rules apply.
    menu = click(app, IN_CODE)
    assert menu is None or menu.kind != "code"


def test_a_code_box_in_a_frame_of_another_site_gets_no_row(code_host, desk):
    client, app, headers, helper, handle = code_host
    twofactor_page(desk, frame="https://ads.example/widget")
    assert click(app, IN_CODE) is None


def test_a_code_box_on_a_page_that_is_not_plain_https_gets_no_row(code_host, desk):
    client, app, headers, helper, handle = code_host
    twofactor_page(desk, bar="http://github.com/login")
    assert click(app, IN_CODE) is None


def test_a_locked_wallet_offers_only_the_unlock_row_for_a_code_box(code_host):
    client, app, headers, helper, handle = code_host
    assert client.post("/api/wallet/lock", json={}, headers=headers).status_code == 200
    menu = click(app, IN_CODE)
    assert menu is not None and menu.kind == "unlock"


# ---- the fill ----------------------------------------------------------------------------------
def test_fill_code_types_the_current_code_into_the_box_and_is_audited_as_a_code(code_host, desk):
    client, app, headers, helper, handle = code_host
    menu = click(app, IN_CODE)
    identifier, seen = open_panel(client, app, headers, menu)
    [row] = seen.json()["wallet"]["rows"]
    typed_before = len(desk.set_values)
    answered = fill(client, headers, identifier, row["row"])
    assert answered.status_code == 200, answered.text
    assert answered.json() == {"filled": ["totp_code"], "site": "github.com"}
    assert len(desk.set_values) == typed_before + 1
    node, value = desk.set_values[-1]
    assert node is desk.code
    assert len(value) == 6 and value.isdigit()
    assert value in possible_codes(time.time())
    request = [r for r in helper.requests if r.get("op") == "wallet_fill"][-1]
    assert request["password_field"] is False
    assert request["name"].startswith("sha256:") and request["name"] != CODE_NAME
    rows = activity(client, headers)
    assert rows[0]["field"] == "totp_code" and rows[0]["outcome"] == "filled"
    assert value not in json.dumps(answered.json()) and value not in json.dumps(rows)
    assert TOTP_KEY not in json.dumps(answered.json()) and TOTP_KEY not in json.dumps(rows)


def test_a_code_row_works_once(code_host):
    client, app, headers, helper, handle = code_host
    menu = click(app, IN_CODE)
    identifier, seen = open_panel(client, app, headers, menu)
    [row] = seen.json()["wallet"]["rows"]
    assert fill(client, headers, identifier, row["row"]).status_code == 200
    again = fill(client, headers, identifier, row["row"])
    assert again.status_code >= 400


def test_a_code_fill_aimed_at_a_password_box_types_nothing(code_host, desk):
    client, app, headers, helper, handle = code_host
    menu = click(app, IN_CODE)
    # The code row, aimed at a box the page now marks as a password field: the helper refuses a
    # request that is not for a password field (wallet_fill's rule), and nothing is typed.
    desk.code.password = True
    typed_before = len(desk.set_values)
    token = "x" * 16
    menu.rows = {token: {"handle": handle, "label": ""}}
    with pytest.raises(wallet_menu.MenuError):
        asyncio.run(app.state.wallet_menu.fill(menu, token))
    assert len(desk.set_values) == typed_before


def test_a_code_fill_for_a_login_no_longer_bound_to_the_page_is_refused(code_host):
    client, app, headers, helper, handle = code_host
    menu = click(app, IN_CODE)
    identifier, seen = open_panel(client, app, headers, menu)
    [row] = seen.json()["wallet"]["rows"]
    moved = client.post(
        f"/api/wallet/items/{handle}", json={"fields": {"sites": ["example.org"]}}, headers=headers
    )
    assert moved.status_code == 200, moved.text
    refused = fill(client, headers, identifier, row["row"])
    assert refused.status_code >= 400
    assert TOTP_KEY not in refused.text
    assert not [r for r in helper.requests if r.get("op") == "wallet_fill"]


# ---- Ctrl+Alt+P: the focused code box -----------------------------------------------------------
def test_the_quick_access_front_reads_a_focused_code_box(code_host, desk):
    client, app, headers, helper, handle = code_host
    desk.focus = desk.code
    found = worker.wallet_front({"op": "wallet_front"})
    assert found["found"] is True
    assert found["password"] is None and found["username"] is None
    assert found["code"]["name"].startswith("sha256:")
    assert found["site"] == "github.com"


def test_the_quick_popup_offers_fill_code_for_the_bound_login_only(code_host, desk):
    client, app, headers, helper, handle = code_host
    desk.focus = desk.code
    code = worker.wallet_front({"op": "wallet_front"})["code"]
    access = app.state.wallet_quick
    rows = access.view(wallet_quick.Quick(quick_front(code), created=0.0), "")["rows"]
    assert [(row["label"], row["fill"], row["fill_code"]) for row in rows] == [
        ("Work login", False, True)
    ]
    elsewhere = access.view(wallet_quick.Quick(quick_front(code, "example.org"), created=0.0), "")
    assert [row["fill_code"] for row in elsewhere["rows"]] == [False]


def test_the_quick_fill_refuses_an_unknown_field_before_anything_is_typed(code_host):
    client, app, headers, helper, handle = code_host
    quick = wallet_quick.Quick(quick_front(None), created=0.0)
    row = quick.row_id(handle)
    with pytest.raises(wallet_quick.QuickError) as info:
        asyncio.run(app.state.wallet_quick.fill("id", quick, row, "card_number"))
    assert info.value.code == "invalid"
    assert not quick.filled


def test_nothing_the_panel_or_helper_sees_carries_the_key_or_a_typed_code(code_host, desk):
    client, app, headers, helper, handle = code_host
    menu = click(app, IN_CODE)
    identifier, seen = open_panel(client, app, headers, menu)
    [row] = seen.json()["wallet"]["rows"]
    answered = fill(client, headers, identifier, row["row"])
    _node, value = desk.set_values[-1]
    shown = json.dumps(seen.json()) + json.dumps(menu.view()) + json.dumps(answered.json())
    assert TOTP_KEY not in shown and value not in shown
    logged = json.dumps(helper.requests)
    assert TOTP_KEY not in logged
    assert all("value" not in request for request in helper.requests)


def test_the_quick_copy_of_a_code_asks_the_passphrase_like_a_password(code_host, monkeypatch):
    client, app, headers, helper, handle = code_host
    access = app.state.wallet_quick
    access.wallet._phrase_at = None  # The passphrase window has lapsed.
    copied = []  # Nothing may reach the clipboard, even when the gate is missing.
    monkeypatch.setattr(access.keeper, "copy", lambda secret: copied.append(secret.use()))
    quick = wallet_quick.Quick(quick_front(None), created=0.0)
    row = quick.row_id(handle)
    for field in ("password", "totp_code"):
        with pytest.raises(wallet_quick.QuickError) as info:
            asyncio.run(access.copy(quick, row, field, None))
        assert info.value.code == "wallet_passphrase", field
    assert copied == []


def test_the_quick_copy_of_a_code_takes_the_passphrase_then_copies_the_code(code_host, monkeypatch):
    client, app, headers, helper, handle = code_host
    access = app.state.wallet_quick
    access.wallet._phrase_at = None  # The passphrase window has lapsed; the typed one opens it.
    copied = []
    monkeypatch.setattr(access.keeper, "copy", lambda secret: copied.append(secret.use()))
    quick = wallet_quick.Quick(quick_front(None), created=0.0)
    row = quick.row_id(handle)
    answer = asyncio.run(access.copy(quick, row, "totp_code", PHRASE))
    assert answer == {"copied": "totp_code", "clear_seconds": 30}
    assert len(copied) == 1 and copied[0].isdigit() and len(copied[0]) == 6
