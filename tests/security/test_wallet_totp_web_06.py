"""The Wallet page's routes for a two-factor code (round 06, WALLETTOTP).

POST /api/wallet/items/{handle}/code answers the code and its seconds left for the page's Show code:
the PC's own session only, an unlocked Wallet only, the master passphrase within two minutes (as
Copy code; review L6, test_wallet_review_111fix), and never the key. The copy route takes the code
field; the clipboard gets the code, and the answer carries no value. These use the Wallet page's own
fixtures (test_wallet_web): the same app, session and fake protector.
"""

from __future__ import annotations

import re

from bot_shell import wallet_clipboard
from tests.security import test_wallet_web as web_fixtures
from tests.security.test_wallet_web import PHRASE, PW, USER, setup_wallet, sign_in

# The Wallet page's own fixtures: the same app, session and fake protector.
clean_state = web_fixtures.clean_state
client = web_fixtures.client

TOTP_KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def add_key_login(test_client, headers, secret=TOTP_KEY):
    made = test_client.post(
        "/api/wallet/items",
        json={
            "kind": "login",
            "fields": {
                "label": "Two-step",
                "sites": ["github.com"],
                "username": USER,
                "password": PW,
                "totp": secret,
            },
        },
        headers=headers,
    )
    assert made.status_code == 200, made.text
    return made.json()["handle"]


def test_the_code_route_gives_the_code_and_its_seconds_and_never_the_key(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    handle = add_key_login(test_client, headers)
    answer = test_client.post(f"/api/wallet/items/{handle}/code", json={}, headers=headers)
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert set(body) == {"code", "seconds", "digits", "period"}
    assert re.fullmatch(r"[0-9]{6}", body["code"])
    assert body["digits"] == 6 and body["period"] == 30 and 1 <= body["seconds"] <= 30
    assert TOTP_KEY not in answer.text and "GEZDG" not in answer.text
    listing = test_client.get("/api/wallet/items", headers=headers).text
    assert TOTP_KEY not in listing


def test_the_code_route_needs_the_pc_session(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    handle = add_key_login(test_client, headers)
    test_client.cookies.clear()  # No session cookie: the route must refuse.
    anonymous = test_client.post(f"/api/wallet/items/{handle}/code", json={})
    assert anonymous.status_code in (401, 403)
    assert TOTP_KEY not in anonymous.text


def test_the_code_route_answers_a_locked_wallet_with_the_unlock_code(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    handle = add_key_login(test_client, headers)
    test_client.post("/api/wallet/lock", json={}, headers=headers)
    answer = test_client.post(f"/api/wallet/items/{handle}/code", json={}, headers=headers)
    assert answer.status_code == 409
    assert answer.json()["code"] == "wallet_locked"
    assert TOTP_KEY not in answer.text


def test_a_login_without_a_key_has_no_code_and_says_so_in_fixed_words(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    made = test_client.post(
        "/api/wallet/items",
        json={
            "kind": "login",
            "fields": {
                "label": "No key",
                "sites": ["gitlab.com"],
                "username": USER,
                "password": PW,
            },
        },
        headers=headers,
    )
    handle = made.json()["handle"]
    answer = test_client.post(f"/api/wallet/items/{handle}/code", json={}, headers=headers)
    assert answer.status_code == 409
    assert answer.json()["detail"] == "This item has no value for that field."
    assert PW not in answer.text


def test_the_copy_route_takes_the_code_field_and_the_answer_has_no_value(client, monkeypatch):
    test_client, app, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    handle = add_key_login(test_client, headers)
    written, scheduled = [], []

    def write(self, secret, token):
        written.append(secret.use())
        return 3

    class Timer:
        def cancel(self):
            pass

    monkeypatch.setattr(wallet_clipboard.Keeper, "_write", write)
    monkeypatch.setattr(
        wallet_clipboard.Keeper, "_clear_if", staticmethod(lambda token, seq: False)
    )
    monkeypatch.setattr(wallet_clipboard, "_windows_ready", lambda: True)
    keeper = app.state.wallet_copies
    keeper.schedule = lambda seconds, call: scheduled.append(seconds) or Timer()
    answer = test_client.post(
        f"/api/wallet/items/{handle}/copy", json={"field": "totp_code"}, headers=headers
    )
    assert answer.status_code == 200, answer.text
    assert answer.json() == {"copied": "totp_code", "clear_seconds": 30}
    assert len(written) == 1 and written[0].isdigit() and len(written[0]) == 6
    assert written[0] not in answer.text and scheduled == [30]
    assert TOTP_KEY not in answer.text


def test_the_copy_route_still_refuses_a_field_that_is_not_copyable(client):
    test_client, _, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    handle = add_key_login(test_client, headers)
    refused = test_client.post(
        f"/api/wallet/items/{handle}/copy", json={"field": "card_number"}, headers=headers
    )
    assert refused.status_code == 400
    assert refused.json()["detail"] == "Choose the username, the password or the code to copy."


def test_a_code_copy_asks_the_passphrase_exactly_when_a_password_copy_does(client, monkeypatch):
    test_client, app, _ = client
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    handle = add_key_login(test_client, headers)
    written, scheduled = [], []

    def write(secret, token):
        written.append(secret.use())
        return 3

    class Timer:
        def cancel(self):
            pass

    monkeypatch.setattr(wallet_clipboard.Keeper, "_write", staticmethod(write))
    monkeypatch.setattr(
        wallet_clipboard.Keeper, "_clear_if", staticmethod(lambda token, seq: False)
    )
    monkeypatch.setattr(wallet_clipboard, "_windows_ready", lambda: True)
    keeper = app.state.wallet_copies
    keeper.schedule = lambda seconds, call: scheduled.append(seconds) or Timer()
    app.state.wallet._phrase_at = None  # The passphrase window has lapsed (the Wallet's own clock).
    for field in ("password", "totp_code"):
        asked = test_client.post(
            f"/api/wallet/items/{handle}/copy", json={"field": field}, headers=headers
        )
        assert asked.status_code >= 400 and asked.json()["code"] == "wallet_passphrase", field
    assert written == [] and scheduled == []  # Nothing was copied before the passphrase.
    copied = test_client.post(
        f"/api/wallet/items/{handle}/copy",
        json={"field": "totp_code", "passphrase": PHRASE},
        headers=headers,
    )
    assert copied.status_code == 200, copied.text
    assert copied.json() == {"copied": "totp_code", "clear_seconds": 30}
    assert len(written) == 1 and written[0].isdigit()
    assert PHRASE not in copied.text and written[0] not in copied.text
