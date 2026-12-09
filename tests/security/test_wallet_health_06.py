"""The Wallet's password check (round 06, PWGEN; GET /api/wallet/health): weak and reused logins.

Synthetic canaries, a fake DPAPI and a real EncryptedStore in a temp folder, through the real
routes. The rules under test: each weak rule; reuse across two and three logins; deleted logins
are not counted; a locked Wallet says so; the route needs the PC session; the answer holds only
handles and flags (no password, username or site); and the check writes nothing. Nothing here
reaches the real DPAPI, the profile or the network."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell import lockdown, wallet, wallet_session, wallet_web
from bot_shell.secure_store import EncryptedStore
from bot_shell.web import ORIGIN, create_app
from tests.security.test_wallet_web import (
    PHRASE,
    PW,
    USER,
    fake_protect,
    setup_wallet,
    sign_in,
)

# Passwords that pass every rule (strong), then ones that each break one rule.
STRONG_A = "Zq7-Plum-Ring-88"
STRONG_B = "Vel9-Harbor-Quill!"
SHORT = "Ab3-xy!"  # Seven characters.
COMMON = "Password1!"  # In the common list (ten characters, four kinds).
ALEXIS = "Alexis-Quiet-Harbour-42"  # Holds the login's own username.
GITHUB = "GitHub-Forever-99!"  # Holds the login's own site name.
CANARIES = (PW, USER, STRONG_A, STRONG_B, SHORT, COMMON, ALEXIS, GITHUB, PHRASE)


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


def add(test_client, headers, label, password, *, username=USER, sites=("example.org",)):
    return test_client.post(
        "/api/wallet/items",
        json={
            "kind": "login",
            "fields": {
                "label": label,
                "sites": list(sites),
                "username": username,
                "password": password,
            },
        },
        headers=headers,
    )


def health(test_client):
    answer = test_client.get("/api/wallet/health")
    assert answer.status_code == 200
    return answer.json()


def flags_by_label(test_client):
    """(weak, reused) for each login, keyed by its label. Labels are unique in these tests."""
    labels = {
        row["handle"]: row["label"] for row in test_client.get("/api/wallet/items").json()["items"]
    }
    return {
        labels[row["handle"]]: (row["weak"], row["reused"]) for row in health(test_client)["logins"]
    }


def open_wallet(test_client):
    headers = sign_in(test_client)
    assert setup_wallet(test_client, headers).status_code == 200
    return headers


# ---- The weak rules ----


@pytest.mark.parametrize(
    ("password", "username", "sites"),
    [
        (SHORT, USER, ("example.org",)),  # Under ten characters.
        ("abcdefghij", USER, ("example.org",)),  # Ten characters, one kind.
        ("abcdefghijklm", USER, ("example.org",)),  # Under fourteen, one kind.
        ("abc-def-ghijk", USER, ("example.org",)),  # Thirteen, two kinds.
        (COMMON, USER, ("example.org",)),  # On the common list.
        ("PASSWORD1!", USER, ("example.org",)),  # The same, in capitals: compared in lowercase.
        ("Monkey123!", USER, ("example.org",)),  # On the common list, mixed case.
        (ALEXIS, "alexis", ("example.org",)),  # The username is inside it.
        (GITHUB, USER, ("github.com",)),  # The site's name is inside it.
        (GITHUB, USER, ("gist.github.com",)),  # The name before the .com counts too.
    ],
)
def test_each_weak_rule_flags_its_login(client, password, username, sites):
    test_client, _, _ = client
    headers = open_wallet(test_client)
    assert (
        add(test_client, headers, "Weak", password, username=username, sites=sites).status_code
        == 200
    )
    assert flags_by_label(test_client) == {"Weak": (True, False)}
    assert health(test_client)["weak"] == 1


@pytest.mark.parametrize(
    ("password", "username"),
    [
        ("abcdefg-hijklm", USER),  # Fourteen characters, two kinds: long enough.
        ("Abc1-defgh", USER),  # Ten characters, four kinds.
        (STRONG_A, USER),
        (PW, USER),
        (ALEXIS, "bob"),  # A three-character username is too short to count.
        ("Bob-Quiet-Harbour-7", "bob"),
    ],
)
def test_a_strong_login_is_not_flagged(client, password, username):
    test_client, _, _ = client
    headers = open_wallet(test_client)
    assert add(test_client, headers, "Strong", password, username=username).status_code == 200
    assert flags_by_label(test_client) == {"Strong": (False, False)}
    totals = health(test_client)
    assert totals["weak"] == 0 and totals["reused"] == 0


# ---- Reuse ----


def test_a_password_shared_by_two_logins_flags_both(client):
    test_client, _, _ = client
    headers = open_wallet(test_client)
    assert add(test_client, headers, "First", STRONG_A).status_code == 200
    assert add(test_client, headers, "Second", STRONG_A).status_code == 200
    assert add(test_client, headers, "Third", STRONG_B).status_code == 200
    assert flags_by_label(test_client) == {
        "First": (False, True),
        "Second": (False, True),
        "Third": (False, False),
    }
    totals = health(test_client)
    assert totals["reused"] == 2 and totals["weak"] == 0


def test_three_logins_sharing_one_password_flag_all_three(client):
    test_client, _, _ = client
    headers = open_wallet(test_client)
    for label in ("One", "Two", "Three"):
        assert add(test_client, headers, label, STRONG_A).status_code == 200
    assert set(flags_by_label(test_client).values()) == {(False, True)}
    assert health(test_client)["reused"] == 3


def test_passwords_that_only_look_alike_are_not_reused(client):
    test_client, _, _ = client
    headers = open_wallet(test_client)
    assert add(test_client, headers, "Plum", "Zq7-Plum-Ring-88").status_code == 200
    assert add(test_client, headers, "Ring", "Zq7-Plum-Ring-89").status_code == 200
    assert flags_by_label(test_client) == {"Plum": (False, False), "Ring": (False, False)}


def test_a_login_can_be_weak_and_reused_at_once(client):
    test_client, _, _ = client
    headers = open_wallet(test_client)
    assert add(test_client, headers, "A", COMMON).status_code == 200
    assert add(test_client, headers, "B", COMMON).status_code == 200
    assert flags_by_label(test_client) == {"A": (True, True), "B": (True, True)}
    totals = health(test_client)
    assert totals["weak"] == 2 and totals["reused"] == 2


# ---- Deleted logins, locks and the route ----


def test_deleted_logins_are_not_counted_and_restore_counts_again(client):
    test_client, _, _ = client
    headers = open_wallet(test_client)
    assert add(test_client, headers, "First", STRONG_A).status_code == 200
    assert add(test_client, headers, "Second", STRONG_A).status_code == 200
    assert add(test_client, headers, "Short", SHORT).status_code == 200
    assert health(test_client)["reused"] == 2 and health(test_client)["weak"] == 1
    items = {
        row["label"]: row["handle"] for row in test_client.get("/api/wallet/items").json()["items"]
    }
    deleted = test_client.post(
        f"/api/wallet/items/{items['Second']}/delete", json={"confirm": True}, headers=headers
    )
    assert deleted.status_code == 200
    assert flags_by_label(test_client) == {"First": (False, False), "Short": (True, False)}
    gone = test_client.post(
        f"/api/wallet/items/{items['Short']}/delete", json={"confirm": True}, headers=headers
    )
    assert gone.status_code == 200
    assert health(test_client) == {
        "logins": [{"handle": items["First"], "weak": False, "reused": False}],
        "weak": 0,
        "reused": 0,
    }
    restored = test_client.post(
        f"/api/wallet/items/{items['Second']}/restore", json={}, headers=headers
    )
    assert restored.status_code == 200
    assert flags_by_label(test_client) == {"First": (False, True), "Second": (False, True)}


def test_an_empty_wallet_has_no_logins_and_no_flags(client):
    test_client, _, _ = client
    open_wallet(test_client)
    assert health(test_client) == {"logins": [], "weak": 0, "reused": 0}


def test_a_locked_wallet_answers_with_the_locked_code(client):
    test_client, _, _ = client
    headers = open_wallet(test_client)
    test_client.post("/api/wallet/lock", json={}, headers=headers)
    answer = test_client.get("/api/wallet/health")
    assert answer.status_code == 409
    assert answer.json()["code"] == "wallet_locked"
    assert answer.json()["detail"] == wallet.LOCKED


def test_the_health_route_needs_the_pc_session(client):
    test_client, _, _ = client
    assert test_client.get("/api/wallet/health", headers={"Origin": ORIGIN}).status_code == 401


def test_the_answer_holds_handles_and_flags_only(client):
    test_client, _, _ = client
    headers = open_wallet(test_client)
    assert add(test_client, headers, "First", STRONG_A, sites=("bank.example",)).status_code == 200
    assert add(test_client, headers, "Second", STRONG_A, sites=("bank.example",)).status_code == 200
    assert add(test_client, headers, "Short", SHORT, sites=("bank.example",)).status_code == 200
    answer = test_client.get("/api/wallet/health")
    assert answer.status_code == 200
    assert set(answer.json()) == {"logins", "weak", "reused"}
    for row in answer.json()["logins"]:
        assert set(row) == {"handle", "weak", "reused"}
        assert isinstance(row["weak"], bool) and isinstance(row["reused"], bool)
    for secret in (*CANARIES, "bank.example", "bank"):
        assert secret not in answer.text, secret


def test_the_check_writes_nothing_to_the_file(client):
    test_client, _, tmp_path = client
    headers = open_wallet(test_client)
    assert add(test_client, headers, "First", COMMON).status_code == 200
    before = (tmp_path / wallet.FILE).read_bytes()
    assert health(test_client)["weak"] == 1
    assert (tmp_path / wallet.FILE).read_bytes() == before


def test_the_common_list_is_short_and_lowercase():
    assert 0 < len(wallet.COMMON_PASSWORDS) <= 200
    assert all(
        entry == entry.lower() and entry.strip() == entry for entry in wallet.COMMON_PASSWORDS
    )
