"""Wallet & passwords routes (round 06, W7; design section 7): the PC's own page only.

Synthetic canaries, a fake DPAPI and a real EncryptedStore in a temp folder. The rule under test:
no route body, in any answer, ever carries a password, a username, a card number, a security code
or a passphrase. Nothing here reaches the real DPAPI, the profile or the network."""

from __future__ import annotations

import secrets

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell import lockdown, wallet, wallet_session, wallet_web
from bot_shell.secure_store import EncryptedStore
from bot_shell.web import ORIGIN, create_app

PHRASE = "synthetic wallet phrase 2026"
OTHER = "replacement synthetic phrase 2026"
WRONG = "wrong synthetic phrase 2026"
PW = "Canary-Passw0rd-7Qz"
USER = "canary.user.7Qz"
CARD = "4242424242424242"
CARD_SPACED = "4242 4242 4242 4242"
HOLDER = "Canary Holder"
CVC = "CVC-Canary-5519"
STREET = "Canary Street 7Qz"
CANARIES = (PW, USER, CARD, CARD_SPACED, HOLDER, CVC, STREET, PHRASE, OTHER, WRONG)
HANDLE = "0" * 32
_CIPHER = AESGCM(AESGCM.generate_key(bit_length=256))

ROUTES = [
    ("GET", "/api/wallet"),
    ("GET", "/api/wallet/state"),
    ("POST", "/api/wallet/setup"),
    ("POST", "/api/wallet/unlock"),
    ("POST", "/api/wallet/lock"),
    ("POST", "/api/wallet/passphrase"),
    ("GET", "/api/wallet/items"),
    ("POST", "/api/wallet/items"),
    ("POST", f"/api/wallet/items/{HANDLE}"),
    ("POST", f"/api/wallet/items/{HANDLE}/delete"),
    ("POST", f"/api/wallet/items/{HANDLE}/restore"),
    ("POST", f"/api/wallet/items/{HANDLE}/purge"),
    ("POST", "/api/wallet/limits"),
    ("POST", "/api/wallet/idle"),
    ("POST", "/api/wallet/purchase-check"),
    ("POST", "/api/wallet/full-access-no-ask"),
    ("GET", "/api/wallet/activity"),
    ("GET", "/api/wallet/health"),
    # 1.2 chunk two: a recovery key and Windows Hello.
    ("POST", "/api/wallet/recovery-key"),
    ("POST", "/api/wallet/unlock-recovery"),
    ("POST", "/api/wallet/reset-passphrase"),
    ("POST", "/api/wallet/hello"),
    ("POST", "/api/wallet/unlock-hello"),
    ("POST", "/api/wallet/confirm-hello"),
    ("POST", "/api/wallet/set-aside"),
]


def fake_protect(data: bytes, *, decrypt: bool = False) -> bytes:
    """Stands in for DPAPI: authenticated, never the plain bytes on disk."""
    if decrypt:
        return _CIPHER.decrypt(data[:12], data[12:], b"fixture-wallet-web")
    nonce = secrets.token_bytes(12)
    return nonce + _CIPHER.encrypt(nonce, data, b"fixture-wallet-web")


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    monkeypatch.setattr(wallet_web, "PROTECT", fake_protect)
    lockdown._active = False
    wallet_session.release()
    yield
    lockdown._active = False
    lockdown._listeners.clear()
    wallet_session.release()


@pytest.fixture
def client(tmp_path):
    store = EncryptedStore(tmp_path / "state.enc", AESGCM.generate_key(bit_length=256))
    app = create_app(store, "key")
    with TestClient(app, base_url=ORIGIN) as test_client:
        yield test_client, app, tmp_path
    store.close()


def sign_in(test_client) -> dict[str, str]:
    csrf = test_client.post("/api/unlock", json={"key": "key"}, headers={"Origin": ORIGIN}).json()[
        "csrf"
    ]
    return {"Origin": ORIGIN, "X-CSRF-Token": csrf}


def setup_wallet(test_client, headers, passphrase=PHRASE, per="100.00", month="500.00"):
    choice = {"passphrase": passphrase} if passphrase else {"windows_only": True}
    return test_client.post(
        "/api/wallet/setup",
        json=choice | {"currency": "USD", "per_purchase": per, "monthly": month},
        headers=headers,
    )


def add_login(test_client, headers, label="Git host", sites=("github.com",)):
    return test_client.post(
        "/api/wallet/items",
        json={
            "kind": "login",
            "fields": {
                "label": label,
                "sites": list(sites),
                "username": USER,
                "password": PW,
            },
        },
        headers=headers,
    )


def add_card(test_client, headers, label="Everyday card", sites=("shop.example",)):
    return test_client.post(
        "/api/wallet/items",
        json={
            "kind": "card",
            "fields": {
                "label": label,
                "sites": list(sites),
                "number": CARD_SPACED,
                "holder": HOLDER,
                "expiry": "12/30",
            },
        },
        headers=headers,
    )


def handles(test_client):
    return [row["handle"] for row in test_client.get("/api/wallet/items").json()["items"]]


# ---- Who may call the routes ----


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_every_wallet_route_needs_the_pc_session(client, method, path):
    test_client, _, _ = client
    answer = test_client.request(
        method, path, json={} if method == "POST" else None, headers={"Origin": ORIGIN}
    )
    assert answer.status_code == 401


@pytest.mark.parametrize(("method", "path"), [route for route in ROUTES if route[0] == "POST"])
def test_every_wallet_post_needs_the_csrf_token(client, method, path):
    test_client, _, _ = client
    headers = sign_in(test_client)
    answer = test_client.post(path, json={}, headers={"Origin": ORIGIN})
    assert answer.status_code == 403
    assert headers["X-CSRF-Token"]


def test_the_wallet_script_is_served_as_a_plain_file(client):
    test_client, _, _ = client
    answer = test_client.get("/wallet.js")
    assert answer.status_code == 200
    assert "javascript" in answer.headers["content-type"]


# ---- Setup, unlock and the answers ----


def test_setup_needs_a_passphrase_or_an_explicit_windows_only_choice(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert test_client.post("/api/wallet/setup", json={}, headers=headers).status_code == 400
    both = {"passphrase": PHRASE, "windows_only": True}
    assert test_client.post("/api/wallet/setup", json=both, headers=headers).status_code == 400


def test_a_short_passphrase_gets_the_fixed_text_and_nothing_is_written(client):
    test_client, _, tmp_path = client
    headers = sign_in(test_client)
    answer = test_client.post(
        "/api/wallet/setup", json={"passphrase": "short", "currency": "USD"}, headers=headers
    )
    assert answer.status_code == 409
    assert answer.json()["detail"] == "Use a master passphrase of 16 to 256 characters."
    assert not (tmp_path / wallet.FILE).exists()


def test_status_says_whether_a_wallet_exists_and_what_protects_it(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert test_client.get("/api/wallet").json() == {
        "exists": False,
        "unlocked": False,
        "passphrase": None,
        # 1.2 chunk two: the other ways to open it, and whether Windows Hello is set up here.
        "recovering": False,
        "recovery": False,
        "recovery_lost": False,
        "hello_damaged": False,
        "hello": False,
        "hello_mode": None,
        "hello_blocked": False,
        "hello_ready": False,
        "hello_available": False,
    }
    assert setup_wallet(test_client, headers).status_code == 200
    status = test_client.get("/api/wallet").json()
    assert status["exists"] is True and status["unlocked"] is True and status["passphrase"] is True
    assert status["settings"]["purchase_check"] is True
    assert status["settings"]["full_access_no_ask"] is False
    assert status["limits_ready"] is True


def test_a_wrong_passphrase_gets_the_fixed_text_and_the_right_one_opens(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    assert test_client.post("/api/wallet/lock", json={}, headers=headers).status_code == 200
    answer = test_client.post("/api/wallet/unlock", json={"passphrase": WRONG}, headers=headers)
    assert answer.status_code == 409
    assert answer.json()["detail"] == wallet.MSG_WRONG_UNLOCK
    assert WRONG not in answer.text
    opened = test_client.post("/api/wallet/unlock", json={"passphrase": PHRASE}, headers=headers)
    assert opened.status_code == 200
    assert opened.json()["unlocked"] is True


def test_a_locked_wallet_answers_with_a_code_the_page_can_act_on(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    test_client.post("/api/wallet/lock", json={}, headers=headers)
    answer = test_client.get("/api/wallet/items")
    assert answer.status_code == 409
    assert answer.json()["code"] == "wallet_locked"
    assert answer.json()["detail"] == wallet.LOCKED


# ---- No route body carries a secret ----


def test_no_route_body_ever_carries_a_canary(client):
    test_client, app, _ = client
    headers = sign_in(test_client)
    bodies = []

    def keep(answer):
        bodies.append(answer.text)
        return answer

    keep(setup_wallet(test_client, headers))
    keep(add_login(test_client, headers))
    keep(add_card(test_client, headers))
    keep(
        test_client.post(
            "/api/wallet/items",
            json={"kind": "address", "fields": {"label": "Home", "line1": STREET, "country": "GB"}},
            headers=headers,
        )
    )
    item_ids = handles(test_client)
    keep(test_client.get("/api/wallet"))
    keep(test_client.get("/api/wallet/items"))
    keep(
        test_client.post(
            f"/api/wallet/items/{item_ids[0]}", json={"fields": {"label": "Git"}}, headers=headers
        )
    )
    # item_ids: the login, the card, the address (insertion order). The address goes to Recently deleted.
    keep(
        test_client.post(
            f"/api/wallet/items/{item_ids[2]}/delete", json={"confirm": True}, headers=headers
        )
    )
    keep(test_client.get("/api/wallet/items"))
    app.state.wallet.record(item_ids[0], "password", "github.com", "filled")
    keep(test_client.get("/api/wallet/activity"))
    keep(test_client.post("/api/wallet/lock", json={}, headers=headers))
    keep(test_client.post("/api/wallet/unlock", json={"passphrase": PHRASE}, headers=headers))
    keep(test_client.get("/api/wallet/items"))
    for body in bodies:
        for canary in CANARIES:
            assert canary not in body, canary
    listing = test_client.get("/api/wallet/items").json()
    card = next(row for row in listing["items"] if row["kind"] == "card")
    assert card["shown"] == "Visa •••• 4242"
    # CARDEXPIRY (2026-11-12): the person's own page also gets when the card expires, as saved; the tools' list
    # (what the model asks for) never does, and no other kind carries it.
    assert set(card) == {"handle", "kind", "label", "shown", "bound_sites", "has_code", "expires"}
    assert len(card["expires"]) == 5 and card["expires"][2] == "/" and card["expires"].replace("/", "").isdigit()
    assert all("expires" not in row for row in listing["items"] if row["kind"] != "card")
    assert all("expires" not in row for row in app.state.wallet.list_items())


def test_the_security_code_and_unknown_fields_are_refused_with_fixed_texts(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    with_cvc = test_client.post(
        "/api/wallet/items",
        json={
            "kind": "card",
            "fields": {
                "label": "Card",
                "sites": ["shop.example"],
                "number": CARD_SPACED,
                "holder": HOLDER,
                "expiry": "12/30",
                "card_cvc": CVC,
            },
        },
        headers=headers,
    )
    assert with_cvc.status_code == 409
    assert with_cvc.json()["detail"] == wallet.REFUSED_FIELDS["card_cvc"]
    assert CVC not in with_cvc.text
    unknown = test_client.post(
        "/api/wallet/items",
        json={"kind": "login", "fields": {"label": "x", "sites": ["a.example"], "notes": "n"}},
        headers=headers,
    )
    assert unknown.status_code == 409
    assert unknown.json()["detail"] == "That field is not part of this kind of item."


def test_a_card_needs_the_passphrase_before_it_is_saved(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers, passphrase=None).status_code == 200
    answer = add_card(test_client, headers)
    assert answer.status_code == 409
    assert answer.json()["detail"] == wallet.MSG_PHRASE_FIRST
    assert CARD not in answer.text
    assert add_login(test_client, headers).status_code == 200


def test_windows_only_setup_takes_the_explicit_choice(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    answer = test_client.post(
        "/api/wallet/setup",
        json={"windows_only": True, "currency": "USD"},
        headers=headers,
    )
    assert answer.status_code == 200
    assert answer.json()["passphrase"] is False


# ---- Lock, the redactor and the opt-out ----


def test_lock_releases_the_held_values_and_unlock_holds_them_again(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    assert add_login(test_client, headers).status_code == 200
    assert wallet_session.current() is not None
    assert wallet_session.mask(PW) != PW
    test_client.post("/api/wallet/lock", json={}, headers=headers)
    assert wallet_session.current() is None
    assert wallet_session.mask(PW) == PW
    test_client.post("/api/wallet/unlock", json={"passphrase": PHRASE}, headers=headers)
    assert wallet_session.mask(PW) != PW


def test_the_opt_out_needs_the_passphrase_to_turn_on_and_none_to_turn_off(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    bare = test_client.post(
        "/api/wallet/full-access-no-ask", json={"enabled": True}, headers=headers
    )
    assert bare.status_code == 409
    assert bare.json()["detail"] == wallet.MSG_NEEDS_PHRASE
    wrong = test_client.post(
        "/api/wallet/full-access-no-ask",
        json={"enabled": True, "passphrase": WRONG},
        headers=headers,
    )
    assert wrong.status_code == 409
    assert wrong.json()["detail"] == wallet.MSG_WRONG_UNLOCK
    assert test_client.get("/api/wallet").json()["settings"]["full_access_no_ask"] is False
    on = test_client.post(
        "/api/wallet/full-access-no-ask",
        json={"enabled": True, "passphrase": PHRASE},
        headers=headers,
    )
    assert on.status_code == 200
    assert on.json()["settings"]["full_access_no_ask"] is True
    off = test_client.post(
        "/api/wallet/full-access-no-ask", json={"enabled": False}, headers=headers
    )
    assert off.status_code == 200
    assert off.json()["settings"]["full_access_no_ask"] is False


def test_the_opt_out_on_a_windows_only_wallet_says_it_needs_a_passphrase(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers, passphrase=None).status_code == 200
    answer = test_client.post(
        "/api/wallet/full-access-no-ask", json={"enabled": True}, headers=headers
    )
    assert answer.status_code == 409
    assert answer.json()["detail"] == (
        "Allowing purchases without asking needs the master passphrase."
    )


def test_purchase_checks_go_off_only_with_the_passphrase_and_the_typed_words(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    no_words = test_client.post(
        "/api/wallet/purchase-check",
        json={"enabled": False, "passphrase": PHRASE},
        headers=headers,
    )
    assert no_words.status_code == 409
    assert "NO PURCHASE CHECKS" in no_words.json()["detail"]
    no_phrase = test_client.post(
        "/api/wallet/purchase-check",
        json={"enabled": False, "confirm": "NO PURCHASE CHECKS"},
        headers=headers,
    )
    assert no_phrase.status_code == 409
    assert no_phrase.json()["detail"] == wallet.MSG_NEEDS_PHRASE
    both = test_client.post(
        "/api/wallet/purchase-check",
        json={"enabled": False, "passphrase": PHRASE, "confirm": "NO PURCHASE CHECKS"},
        headers=headers,
    )
    assert both.status_code == 200
    assert both.json()["settings"]["purchase_check"] is False
    back_on = test_client.post(
        "/api/wallet/purchase-check", json={"enabled": True}, headers=headers
    )
    assert back_on.json()["settings"]["purchase_check"] is True


# ---- Items: add, edit, delete, restore, purge ----


def test_delete_restore_and_purge_need_their_confirmation_and_then_work(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    assert add_login(test_client, headers).status_code == 200
    handle = handles(test_client)[0]
    unconfirmed = test_client.post(f"/api/wallet/items/{handle}/delete", json={}, headers=headers)
    assert unconfirmed.status_code == 400
    assert handle in handles(test_client)
    assert (
        test_client.post(
            f"/api/wallet/items/{handle}/delete", json={"confirm": True}, headers=headers
        ).status_code
        == 200
    )
    assert handles(test_client) == []
    deleted = test_client.get("/api/wallet/items").json()["deleted"]
    assert deleted[0]["handle"] == handle and deleted[0]["purge_at"] > deleted[0]["deleted_at"]
    assert (
        test_client.post(
            f"/api/wallet/items/{handle}/restore", json={}, headers=headers
        ).status_code
        == 200
    )
    assert handles(test_client) == [handle]
    test_client.post(f"/api/wallet/items/{handle}/delete", json={"confirm": True}, headers=headers)
    assert (
        test_client.post(f"/api/wallet/items/{handle}/purge", json={}, headers=headers).status_code
        == 400
    )
    purged = test_client.post(
        f"/api/wallet/items/{handle}/purge", json={"confirm": True}, headers=headers
    )
    assert purged.status_code == 200
    assert test_client.get("/api/wallet/items").json()["deleted"] == []


def test_an_edit_changes_only_what_is_sent_and_a_missing_item_is_refused(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    assert add_login(test_client, headers).status_code == 200
    handle = handles(test_client)[0]
    edited = test_client.post(
        f"/api/wallet/items/{handle}", json={"fields": {"label": "Renamed host"}}, headers=headers
    )
    assert edited.status_code == 200
    assert edited.json()["items"][0]["label"] == "Renamed host"
    assert edited.json()["items"][0]["bound_sites"] == ["github.com"]
    missing = test_client.post(
        f"/api/wallet/items/{'1' * 32}", json={"fields": {"label": "x"}}, headers=headers
    )
    assert missing.status_code == 409
    assert missing.json()["detail"] == wallet.NO_ITEM


# ---- Limits, idle, activity ----


def test_limits_take_plain_amounts_and_the_monthly_limit_is_not_below_the_per_purchase(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers, per=None, month=None).status_code == 200
    for bad in ("1e3", "100.555", "-5", "0", "abc"):
        answer = test_client.post(
            "/api/wallet/limits",
            json={"currency": "USD", "per_purchase": bad, "monthly": "500"},
            headers=headers,
        )
        assert answer.status_code == 400, bad
    lower = test_client.post(
        "/api/wallet/limits",
        json={"currency": "USD", "per_purchase": "300", "monthly": "200"},
        headers=headers,
    )
    assert lower.status_code == 409
    assert lower.json()["detail"] == ("The monthly limit must be at least the per-purchase limit.")
    good = test_client.post(
        "/api/wallet/limits",
        json={"currency": "USD", "per_purchase": "100.5", "monthly": "500"},
        headers=headers,
    )
    assert good.status_code == 200
    assert good.json()["settings"]["per_purchase"] == 10050
    assert good.json()["settings"]["monthly"] == 50000


@pytest.mark.parametrize(("minutes", "status"), [(0, 400), (61, 400), ("15", 400), (30, 200)])
def test_the_idle_lock_takes_whole_minutes_from_one_to_sixty(client, minutes, status):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    answer = test_client.post("/api/wallet/idle", json={"minutes": minutes}, headers=headers)
    assert answer.status_code == status
    if status == 200:
        assert answer.json()["settings"]["idle_seconds"] == 1800


def test_activity_lists_rows_newest_first_without_values(client):
    test_client, app, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    assert add_login(test_client, headers).status_code == 200
    handle = handles(test_client)[0]
    app.state.wallet.record(handle, "password", "github.com", "filled")
    app.state.wallet.record(handle, "username", "", "refused:tainted")
    rows = test_client.get("/api/wallet/activity").json()["rows"]
    assert [row["outcome"] for row in rows] == ["refused:tainted", "filled"]
    assert set(rows[0]) == {"at", "handle", "field", "site", "outcome"}
    assert PW not in str(rows) and USER not in str(rows)


def test_lockdown_pauses_the_model_but_not_this_page(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    lockdown._active = True
    assert test_client.get("/api/wallet").status_code == 200
    assert test_client.get("/api/wallet/items").status_code == 200
    limits = test_client.post(
        "/api/wallet/limits", json={"currency": "USD", "per_purchase": "5"}, headers=headers
    )
    assert limits.status_code == 200


def test_the_profile_folder_is_the_wallet_folder(client):
    _, app, tmp_path = client
    assert app.state.wallet.root == tmp_path


def test_the_idle_poll_does_not_keep_the_wallet_unlocked(client, monkeypatch):
    test_client, app, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    assert (
        test_client.post("/api/wallet/idle", json={"minutes": 1}, headers=headers).status_code
        == 200
    )

    class Clock:
        now = 1_000.0

        def monotonic(self) -> float:
            return self.now

        def wall(self) -> float:
            return 1_781_000_000.0

    clock = Clock()
    app.state.wallet._clock = clock
    # The page's full view (settings included) refreshes the timer, as any real use does.
    for _ in range(3):
        clock.now += 30
        assert test_client.get("/api/wallet").json()["unlocked"] is True
    # Polls alone, past the one-minute idle limit, do not: the Wallet locks on its own.
    for _ in range(3):
        clock.now += 30
        assert test_client.get("/api/wallet/state").json()["unlocked"] in (True, False)
    assert test_client.get("/api/wallet/state").json()["unlocked"] is False
    assert test_client.get("/api/wallet/items").status_code == 409


def test_the_page_and_the_models_tools_share_one_wallet(tmp_path):
    """The lead (2026-10-22): an unlock on the page is the unlock the model's tools see, and a
    lock on the page locks them too (one Wallet object, web.create_app)."""
    from bot_shell.desktop_service import Desktop
    from bot_shell.manager import Manager
    from bot_shell.router import InferenceQueue, Router
    from bot_shell.wallet_tools import FILL

    store = EncryptedStore(tmp_path / "state.enc", AESGCM.generate_key(bit_length=256))
    manager = Manager(store, Router(store, [], InferenceQueue()))
    app = create_app(store, "key", manager=manager, desktop=Desktop(store))
    tools = manager.router.tools[FILL].handler.__self__
    with TestClient(app, base_url=ORIGIN) as test_client:
        headers = sign_in(test_client)
        assert setup_wallet(test_client, headers).status_code == 200
        assert tools.wallet.unlocked
        assert test_client.post("/api/wallet/lock", json={}, headers=headers).status_code == 200
        assert not tools.wallet.unlocked
    store.close()


def test_an_unlock_on_the_page_stops_the_pc_commands_running_now(tmp_path, monkeypatch):
    """Decision 3 (round 06, 2026-10-22): an unlock stops the PC commands running on this PC, as it
    stops the command jobs. A lock stops nothing."""
    from bot_shell.desktop_service import Desktop
    from bot_shell.manager import Manager
    from bot_shell.router import InferenceQueue, Router

    stops: list[Desktop] = []
    monkeypatch.setattr(Desktop, "stop_commands_now", lambda self: stops.append(self))
    store = EncryptedStore(tmp_path / "state.enc", AESGCM.generate_key(bit_length=256))
    manager = Manager(store, Router(store, [], InferenceQueue()))
    app = create_app(store, "key", manager=manager, desktop=Desktop(store))
    with TestClient(app, base_url=ORIGIN) as test_client:
        headers = sign_in(test_client)
        assert setup_wallet(test_client, headers).status_code == 200
        assert test_client.post("/api/wallet/lock", json={}, headers=headers).status_code == 200
        stops.clear()
        opened = test_client.post(
            "/api/wallet/unlock", json={"passphrase": PHRASE}, headers=headers
        )
        assert opened.status_code == 200
        assert len(stops) == 1
        assert test_client.post("/api/wallet/lock", json={}, headers=headers).status_code == 200
        assert len(stops) == 1
    store.close()


def test_the_limits_route_sets_keeps_and_checks_the_day_limit(client):
    """The lead (2026-10-22): the day limit (W5) is set on the page; a save without it keeps it."""
    test_client, _app, _tmp = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    base = {"currency": "USD", "per_purchase": "100.00", "monthly": "500.00"}
    saved = test_client.post("/api/wallet/limits", json=base | {"daily": "200.00"}, headers=headers)
    assert saved.status_code == 200
    assert saved.json()["settings"]["daily"] == 20000
    kept = test_client.post("/api/wallet/limits", json=base, headers=headers)
    assert kept.json()["settings"]["daily"] == 20000
    cleared = test_client.post("/api/wallet/limits", json=base | {"daily": ""}, headers=headers)
    assert cleared.json()["settings"]["daily"] is None
    over = test_client.post("/api/wallet/limits", json=base | {"daily": "900.00"}, headers=headers)
    assert over.status_code == 409  # The Wallet refuses a day limit over the month.
