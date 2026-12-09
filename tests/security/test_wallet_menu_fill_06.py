"""PWFILL part 1 (2026-10-25): "Fill login" in the Alt+right-click menu.

The person Alt+right-clicks a login field in their browser; the panel shows up to five "Fill login
for {host}" rows for logins bound to exactly that host (or one "Unlock Wallet to fill" row), and a
row fills through the Wallet's own wallet_fill op and checks. Rows only for an exact https host in
a supported browser and a login field; nothing at all otherwise (and no helper call with no
Wallet). A password only ever goes into a password field.

Through the real routes on a synthetic encrypted store and a fake DPAPI. The desktop helper's ops
run in this process against test_wallet_worker_ops' fake UI Automation tree: the same JSON request
and answer, its handle() and its ops, with every Windows call stood in. Nothing reaches the real
desktop, the clipboard, a hook or UI Automation.
"""

from __future__ import annotations

import asyncio
import json

import pytest
from fastapi.testclient import TestClient

from bot_shell import assist_shell, lockdown, wallet_menu, wallet_session
from bot_shell import desktop_worker as worker
from bot_shell.store import StateError
from bot_shell.web import ORIGIN
from tests.security.test_command_gates_psfixb import setup, unlock
from tests.security.test_wallet_web import PHRASE, PW, USER, clean_state  # noqa: F401
from tests.security.test_wallet_worker_ops import CHROME, WINDOW, Fake, Node, desk  # noqa: F401

pytestmark = pytest.mark.windows_only

USER_RECT = (400, 240, 700, 270)
PASS_RECT = (400, 300, 700, 330)
IN_PASSWORD = (500, 315)
IN_USER = (500, 255)
LABELS = ("Username or email address", "Password")


class PointFake(Fake):
    """The fake client, plus ElementFromPoint: the deepest element whose rectangle holds the point."""

    def from_point(self, x, y):
        found = None
        stack = list(self.world.roots)
        while stack:
            node = stack.pop()
            left, top, right, bottom = node.rect
            if left <= x < right and top <= y < bottom:
                found = node
                stack = list(node.children)
        return found

    def pointed(self, node):
        """Automation.pointed: the role and states read on the element under the pointer."""
        item = self.world.describe(node)
        return {key: item[key] for key in ("role", "enabled", "offscreen")}


class InProcessDesktop:
    """desktop_service.Desktop.worker's contract, with the helper's handle() run in this process:
    the session's masks added, one JSON line each way, refusals as StateError."""

    def __init__(self):
        self.requests = []

    async def worker(self, request):
        request = {key: value for key, value in request.items() if key != "masks"}
        masks = wallet_session.masks()
        if masks is not None:
            request["masks"] = masks
        self.requests.append({key: value for key, value in request.items() if key != "value"})
        answer = json.loads(json.dumps(worker.handle(json.dumps(request).encode())))
        if not answer.get("ok"):
            raise StateError(str(answer.get("error"))[:200])
        return answer["result"]


def page(world, bar="https://github.com/login", *, user=True, extra=()):
    """A sign-in page: the browser's bar, a username field above a password field."""
    world.bar = Node(
        "Edit", "Address and search bar", (300, 10, 1200, 40), value=bar,
        class_name="OmniboxViewViews",
    )  # fmt: skip
    fields = []
    if user:
        world.user = Node("Edit", LABELS[0], USER_RECT)
        fields.append(world.user)
    world.password = Node("Edit", LABELS[1], PASS_RECT, password=True)
    fields.append(world.password)
    fields += list(extra)
    world.roots = [
        Node("ToolBar", "", (0, 0, 1280, 50), children=[world.bar]),
        Node("Document", "Sign in", (0, 50, 1280, 720), children=fields),
    ]


@pytest.fixture
def screen(desk, monkeypatch):  # noqa: F811
    monkeypatch.setattr(worker, "CachedAutomation", lambda: PointFake(desk))
    monkeypatch.setattr(worker, "window_at", lambda x, y: WINDOW)
    page(desk)
    return desk


@pytest.fixture
def host(tmp_path, screen):
    store, _desktop, _manager, app = setup(tmp_path)
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        helper = InProcessDesktop()
        app.state.wallet_menu.desktop = helper
        yield client, app, headers, helper
    store.close()
    lockdown._active = False


def make_wallet(client, headers, logins=(("Work login", ("github.com",)),)):
    made = client.post(
        "/api/wallet/setup",
        json={"passphrase": PHRASE, "currency": "USD", "per_purchase": "", "monthly": ""},
        headers=headers,
    )
    assert made.status_code == 200, made.text
    handles = []
    for label, sites in logins:
        added = client.post(
            "/api/wallet/items",
            json={
                "kind": "login",
                "fields": {"label": label, "sites": list(sites), "username": USER, "password": PW},
            },
            headers=headers,
        )
        assert added.status_code == 200, added.text
        handles.append(added.json()["handle"])
    return handles


def click(app, point=IN_PASSWORD):
    """An Alt+right-click as the hook thread makes it: the probe, run on the host's loop."""
    return app.state.wallet_menu.probe(*point)


def open_panel(client, app, headers, menu):
    item = app.state.assist.open("selection", text="", wallet=menu, show=False)
    seen = client.get(f"/api/assist/request/{item.id}", headers=headers)
    assert seen.status_code == 200
    return item.id, seen


def fill(client, headers, identifier, row):
    return client.post(
        "/api/assist/wallet-fill", json={"id": identifier, "row": row}, headers=headers
    )


def activity(client, headers):
    return client.get("/api/wallet/activity", headers=headers).json()["rows"]


def assert_clean(*texts):
    for text in texts:
        assert PW not in text and USER not in text and PHRASE not in text
        for label in LABELS:
            assert label not in text


# ---- which clicks get rows ------------------------------------------------------------------
def test_an_exact_host_login_gets_a_row_and_the_panel_gets_no_handle_or_value(host):
    client, app, headers, helper = host
    [handle] = make_wallet(client, headers)
    menu = click(app)
    assert menu is not None and menu.kind == "fill" and menu.site == "github.com"
    _id, seen = open_panel(client, app, headers, menu)
    part = seen.json()["wallet"]
    assert part["kind"] == "fill" and part["site"] == "github.com"
    assert [row["label"] for row in part["rows"]] == ["Work login"]
    assert handle not in seen.text
    assert_clean(seen.text, json.dumps(helper.requests))
    assert [request["op"] for request in helper.requests] == ["wallet_target"]


def test_the_helper_sends_back_the_site_and_field_shapes_only(screen):
    found = worker.wallet_target({"op": "wallet_target", "x": IN_PASSWORD[0], "y": IN_PASSWORD[1]})
    assert set(found) == {"found", "hwnd", "pid", "app", "site", "password", "username"}
    assert found["site"] == "github.com" and found["app"] == CHROME
    assert found["password"]["rect"] == list(PASS_RECT)
    assert found["username"]["rect"] == list(USER_RECT)
    for part in ("password", "username"):
        assert found[part]["name"].startswith(worker.NAME_KEY)
    assert_clean(json.dumps(found))  # No label, no value, no page text.


def test_at_most_five_rows(host):
    client, app, headers, _helper = host
    make_wallet(client, headers, [(f"Login {n}", ("github.com",)) for n in range(7)])
    menu = click(app)
    assert [row["label"] for row in menu.view()["rows"]] == [f"Login {n}" for n in range(5)]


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
def test_no_row_for_anything_but_the_exact_bound_host(host, screen, bar):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    page(screen, bar)
    assert click(app) is None


def test_no_row_outside_a_supported_browser(host, screen, monkeypatch):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    monkeypatch.setattr(worker, "process_name", lambda hwnd: "notepad.exe")
    assert click(app) is None


def test_no_row_in_a_window_foldmate_never_acts_in(host, screen, monkeypatch):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    monkeypatch.setattr(worker, "window_text", lambda hwnd: "Wallet · Foldmate")
    assert click(app) is None


@pytest.mark.parametrize(
    "where",
    [
        (900, 600),  # The page itself, not a field.
        (20, 20),  # The toolbar.
        (500, 25),  # The browser's own address bar: never a login field.
    ],
)
def test_no_row_when_the_pointer_is_not_on_a_login_field(host, where):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    assert click(app, where) is None


def test_a_text_field_that_is_not_before_a_password_field_gets_no_row(host, screen):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    search = Node("Edit", "Search", (400, 600, 700, 630))
    page(screen, extra=[search])
    assert click(app, (500, 615)) is None
    # The username field above the password field does.
    assert click(app, IN_USER).kind == "fill"


def test_a_username_field_must_sit_above_or_beside_the_password_field(host, screen):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    far = Node("Edit", "Email", (400, 500, 700, 530))  # Below the password field.
    password = Node("Edit", "Password", (400, 300, 700, 330), password=True)
    page(screen, user=False)
    screen.roots[1].children = [password, far]
    assert click(app, (500, 515)) is None
    menu = click(app, IN_PASSWORD)
    assert menu is not None and menu.username is None  # The password field alone.


def test_no_login_for_the_host_means_no_row(host):
    client, app, headers, _helper = host
    make_wallet(client, headers, [("Elsewhere", ("gitlab.com",))])
    assert click(app) is None


def test_no_wallet_no_row_and_no_helper_call(host):
    _client, app, _headers, helper = host
    assert click(app) is None
    assert helper.requests == []


def test_a_locked_wallet_shows_only_the_unlock_row(host):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    client.post("/api/wallet/lock", json={}, headers=headers)
    menu = click(app)
    assert menu.kind == "unlock" and menu.rows == {}
    identifier, seen = open_panel(client, app, headers, menu)
    assert seen.json()["wallet"] == {"kind": "unlock", "site": "github.com", "rows": []}
    assert fill(client, headers, identifier, "anything").json() == {"code": "wallet_expired"}
    raised = []
    app.state.assist_raise = lambda: raised.append(True)
    opened = client.post("/api/assist/wallet-unlock", json={"id": identifier}, headers=headers)
    assert opened.json() == {"opened": True} and raised == [True]
    assert client.post("/api/attention/opened", json={}, headers=headers).json()["view"] == "wallet"


def test_the_menu_does_not_keep_the_wallet_unlocked(host):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    vault = app.state.wallet
    touched = vault._touched
    click(app)
    assert vault._touched == touched  # Only a fill counts as use.


# ---- a row's fill ---------------------------------------------------------------------------
def test_a_row_fills_the_username_then_the_password_through_wallet_fill(host, screen):
    client, app, headers, helper = host
    [handle] = make_wallet(client, headers)
    menu = click(app)
    identifier, seen = open_panel(client, app, headers, menu)
    row = seen.json()["wallet"]["rows"][0]["row"]
    done = fill(client, headers, identifier, row)
    assert done.status_code == 200, done.text
    assert done.json() == {"filled": ["username", "password"], "site": "github.com"}
    assert screen.set_values == [(screen.user, USER), (screen.password, PW)]
    fills = [request for request in helper.requests if request["op"] == "wallet_fill"]
    assert [(r["site"], r["password_field"]) for r in fills] == [
        ("github.com", False),
        ("github.com", True),
    ]
    rows = activity(client, headers)
    assert [(r["field"], r["site"], r["outcome"]) for r in rows[:2]] == [
        ("password", "github.com", "filled"),
        ("username", "github.com", "filled"),
    ]
    assert all(r["handle"] == handle for r in rows[:2])
    assert_clean(done.text, json.dumps(rows), json.dumps(helper.requests))
    # The redactor masks the values, and both fields are masked in pictures from now on.
    assert PW not in wallet_session.mask(f"typed {PW} here")
    for target in (menu.username, menu.password):
        key = wallet_session.field_key(WINDOW, 4001, target["role"], target["name"], target["rect"])
        assert wallet_session.field_masked(key)
    masks = wallet_session.masks()
    assert masks is not None and len(masks["fields"]) == 2


def test_a_password_alone_when_no_username_field_was_found(host, screen):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    page(screen, user=False)
    menu = click(app)
    identifier, _seen = open_panel(client, app, headers, menu)
    assert fill(client, headers, identifier, next(iter(menu.rows))).status_code == 200
    assert screen.set_values == [(screen.password, PW)]


def test_a_changed_bar_between_menu_and_click_fills_nothing(host, screen):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    menu = click(app)
    identifier, _seen = open_panel(client, app, headers, menu)
    screen.bar.value = "https://github.com.evil.net/login"
    refused = fill(client, headers, identifier, next(iter(menu.rows)))
    assert refused.json() == {"code": "wallet_site_changed"}
    assert screen.set_values == []
    assert activity(client, headers)[0]["outcome"] == "refused:page"


def test_a_password_never_goes_into_a_field_that_is_not_a_password_field(host, screen):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    page(screen, user=False)
    menu = click(app)
    identifier, _seen = open_panel(client, app, headers, menu)
    screen.password.password = False  # The page swapped the field for a plain text field.
    refused = fill(client, headers, identifier, next(iter(menu.rows)))
    assert refused.json() == {"code": "wallet_failed"}
    assert screen.set_values == [] and screen.typed == []


def test_a_username_never_goes_into_a_password_field(host, screen):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    menu = click(app)
    identifier, _seen = open_panel(client, app, headers, menu)
    screen.user.password = True
    refused = fill(client, headers, identifier, next(iter(menu.rows)))
    assert refused.json() == {"code": "wallet_failed"}
    assert screen.set_values == []  # Stopped at the username: the password isn't filled either.


def test_a_field_that_moved_since_the_menu_fills_nothing(host, screen):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    menu = click(app)
    identifier, _seen = open_panel(client, app, headers, menu)
    screen.user.rect = [400, 200, 700, 230]
    assert fill(client, headers, identifier, next(iter(menu.rows))).json() == {
        "code": "wallet_failed"
    }
    assert screen.set_values == []


def test_a_row_works_once(host, screen):
    client, app, headers, _helper = host
    make_wallet(client, headers, [("A", ("github.com",)), ("B", ("github.com",))])
    menu = click(app)
    identifier, _seen = open_panel(client, app, headers, menu)
    first, second = list(menu.rows)
    assert fill(client, headers, identifier, first).status_code == 200
    assert fill(client, headers, identifier, first).json() == {"code": "wallet_expired"}
    assert fill(client, headers, identifier, second).json() == {"code": "wallet_expired"}
    assert len(screen.set_values) == 2


def test_a_stale_menu_fills_nothing(host, screen):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    menu = click(app)
    identifier, _seen = open_panel(client, app, headers, menu)
    menu.created -= wallet_menu.ROW_SECONDS + 1
    assert fill(client, headers, identifier, next(iter(menu.rows))).json() == {
        "code": "wallet_expired"
    }
    assert screen.set_values == []


def test_a_wallet_locked_after_the_menu_fills_nothing(host, screen):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    menu = click(app)
    identifier, _seen = open_panel(client, app, headers, menu)
    client.post("/api/wallet/lock", json={}, headers=headers)
    assert fill(client, headers, identifier, next(iter(menu.rows))).json() == {
        "code": "wallet_locked"
    }
    assert screen.set_values == []


def test_a_login_rebound_after_the_menu_fills_nothing(host, screen):
    client, app, headers, _helper = host
    [handle] = make_wallet(client, headers)
    menu = click(app)
    identifier, _seen = open_panel(client, app, headers, menu)
    client.post(
        f"/api/wallet/items/{handle}", json={"fields": {"sites": ["gitlab.com"]}}, headers=headers
    )
    assert fill(client, headers, identifier, next(iter(menu.rows))).json() == {
        "code": "wallet_unbound"
    }
    assert screen.set_values == []
    assert activity(client, headers)[0]["outcome"] == "unbound"


def test_an_unknown_or_forged_row_fills_nothing(host, screen):
    client, app, headers, _helper = host
    [handle] = make_wallet(client, headers)
    menu = click(app)
    identifier, _seen = open_panel(client, app, headers, menu)
    for row in (handle, "", None, 7, ["x"], "z" * 16):
        assert fill(client, headers, identifier, row).json() == {"code": "wallet_expired"}
    assert fill(client, headers, "no-such-request", next(iter(menu.rows))).status_code == 404
    assert screen.set_values == []


def test_the_fill_routes_need_a_session(host, screen):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    menu = click(app)
    identifier, _seen = open_panel(client, app, headers, menu)
    client.cookies.clear()
    for path in ("/api/assist/wallet-fill", "/api/assist/wallet-unlock"):
        answer = client.post(path, json={"id": identifier, "row": next(iter(menu.rows))})
        assert answer.status_code in (401, 403)
    assert screen.set_values == []


def test_a_menu_opened_before_lockdown_fills_nothing_under_it(host, screen):
    """Assist's rule A5, as Ctrl+Alt+P's Fill and the help say (REVNIGHT L3, 2026-10-25): under
    lockdown nothing is typed. The hook is off then, so this is a menu that was already open; it
    answers "lockdown", and the same row still fills once lockdown is off again."""
    client, app, headers, helper = host
    make_wallet(client, headers)
    menu = click(app)
    identifier, _seen = open_panel(client, app, headers, menu)
    row = next(iter(menu.rows))
    lockdown._active = True
    refused = fill(client, headers, identifier, row)
    assert refused.status_code != 200 and refused.json().get("code") == "lockdown", refused.text
    assert screen.set_values == []
    assert [request["op"] for request in helper.requests] == ["wallet_target"]
    lockdown._active = False
    assert fill(client, headers, identifier, row).status_code == 200
    assert len(screen.set_values) == 2


def test_an_in_app_request_never_carries_wallet_rows(host):
    client, app, headers, _helper = host
    make_wallet(client, headers)
    menu = click(app)
    item = app.state.assist.open("selection", text="x", wallet=menu, in_app=True, show=False)
    assert item.wallet is None


# ---- the hook's side ------------------------------------------------------------------------
def test_alt_right_click_hands_the_probe_its_point_and_the_panel_its_rows(monkeypatch):
    from tests.security.test_assist_289 import Windows

    windows = Windows()
    monkeypatch.setattr(assist_shell, "api", windows)
    monkeypatch.setattr(assist_shell, "COPY_WAIT", 0.05)
    monkeypatch.setattr(assist_shell, "MODIFIER_WAIT", 0.05)
    windows.uia = "Selected"
    asked, opened = [], []
    rows = object()

    def probe(x, y):
        asked.append((x, y))
        return rows

    shell = assist_shell.Shell(
        lambda captured, anchor, **extra: opened.append(extra), wallet_probe=probe
    )
    shell.alt_right_click(10, 20)
    assert asked == [(10, 20)] and opened == [{"wallet": rows}]
    # No rows: the call is exactly as before (no wallet argument at all).
    shell.wallet_probe = lambda x, y: None
    shell.alt_right_click(10, 20)
    assert opened[-1] == {}
    # A probe that fails is no rows, never a lost menu.
    shell.wallet_probe = lambda x, y: 1 / 0
    shell.alt_right_click(10, 20)
    assert opened[-1] == {}


def test_the_probe_gives_up_in_time_and_never_on_the_hosts_own_loop(monkeypatch):
    class Slow:
        async def worker(self, request):
            await asyncio.sleep(0.4)

    class Present:
        unlocked = True

        def exists(self):
            return True

    loop = asyncio.new_event_loop()
    import threading

    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setattr(wallet_menu, "PROBE_SECONDS", 0.2)
        menu = wallet_menu.WalletMenu(Slow(), Present(), loop=lambda: loop)
        assert menu.probe(1, 2) is None

        async def inside():
            return menu.probe(1, 2)

        assert asyncio.run_coroutine_threadsafe(inside(), loop).result(5) is None
        # The late answer finishes on its own and is dropped (no cancel: it would end the helper).
        asyncio.run_coroutine_threadsafe(asyncio.sleep(0.6), loop).result(5)
    finally:
        loop.call_soon_threadsafe(loop.stop)
        thread.join(5)
        loop.close()


def test_the_menus_site_refusal_text_is_the_helpers():
    assert wallet_menu.SITE_CHANGED == worker.FILL_MISMATCH
