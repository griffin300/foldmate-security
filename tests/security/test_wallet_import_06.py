"""Import from a browser (round 06, PWIMPORT): a Chrome, Edge or Firefox passwords export is read on
this PC, reviewed as counts, and added in one Wallet write. Synthetic logins only: made-up sites
under .example, canary usernames and passwords, a fake DPAPI and a temporary profile folder. Nothing
reaches the real profile, the real DPAPI or the network."""

from __future__ import annotations

import csv
import io
import secrets

import pytest
from fastapi.testclient import TestClient

from bot_shell import wallet, wallet_import, wallet_session, wallet_web
from bot_shell.wallet import Wallet, WalletError, WalletLocked
from bot_shell.web import ORIGIN
from tests.security.test_command_gates_psfixb import setup, unlock
from tests.security.test_wallet_web import fake_protect

PW = "Canary-Passw0rd-Import-7Qz"
PW_TWO = "Canary-Second-Pass-9Lm"
USER = "canary.import.user.7Qz"
HOST = "canary-import.example"
CHROME = ["name", "url", "username", "password", "note"]
FIREFOX = [
    "url",
    "username",
    "password",
    "httpRealm",
    "formActionOrigin",
    "guid",
    "timeCreated",
    "timeLastUsed",
    "timePasswordChanged",
]
GENERIC = ["url", "username", "password"]
# Every value a route body must never carry. The host is not in it: the label is the host by design.
SECRETS = (PW, PW_TWO, USER)
BOM = b"\xef\xbb\xbf"
CONTROL = "bad\x01pass"  # A control character: the Wallet refuses it.


def line(header, **values):
    """One export row, its cells in the header's order (the other columns are blank)."""
    return [values.get(name.lower(), "") for name in header]


def export(rows, header=CHROME, bom=False):
    """The bytes of a CSV export with its header row, as a browser writes it."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(header)
    writer.writerows(rows)
    data = buffer.getvalue().encode("utf-8")
    return BOM + data if bom else data


def good_row(header=CHROME, host=HOST, user=USER, password=PW):
    return line(header, name=host, url=f"https://{host}/login", username=user, password=password)


@pytest.fixture(autouse=True)
def clean_state():
    wallet_import.forget()
    wallet_session.release()
    yield
    wallet_import.forget()
    wallet_session.release()


@pytest.fixture
def vault(tmp_path):
    """A Wallet of its own, Windows account only (no scrypt): for the rules, not the routes."""
    made = Wallet(tmp_path, protect=fake_protect)
    made.setup()
    yield made


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(wallet_web, "PROTECT", fake_protect)
    store, _desktop, _manager, app = setup(tmp_path)
    with TestClient(app, base_url=ORIGIN) as test_client:
        yield test_client, app
    store.close()


# ---- Formats and the header row ----


@pytest.mark.parametrize("header", [CHROME, FIREFOX, GENERIC], ids=["chrome", "firefox", "generic"])
def test_each_export_format_is_read(vault, header):
    answer = wallet_import.review(vault, export([good_row(header)], header))
    assert answer["logins"] == 1 and answer["existing"] == 0
    assert answer["skipped"] == dict.fromkeys(wallet_import.SKIPPED, 0)


def test_the_header_is_found_by_name_in_any_order_and_case(vault):
    header = ["PASSWORD", "Note", "URL", "Username", "Extra"]
    row = [PW, "n", f"https://{HOST}/", USER, "x"]
    assert wallet_import.review(vault, export([row], header))["logins"] == 1


def test_a_byte_order_mark_is_read(vault):
    assert wallet_import.review(vault, export([good_row()], bom=True))["logins"] == 1


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\n\n",
        b"just,some,text\n1,2,3\n",
        b"name,url,username\nx,https://a.example,u\n",  # No password column.
        b"\xff\xfe\x00\x41\x00",  # Not UTF-8.
    ],
    ids=["empty", "blank", "other-csv", "no-password-column", "not-utf8"],
)
def test_a_file_that_is_not_a_password_export_is_refused(vault, data):
    with pytest.raises(WalletError) as caught:
        wallet_import.review(vault, data)
    assert str(caught.value) == wallet_import.NOT_EXPORT


def test_a_file_over_five_mib_is_refused_before_it_is_read(vault):
    with pytest.raises(WalletError) as caught:
        wallet_import.review(vault, b"x" * (wallet_import.MAX_BYTES + 1))
    assert str(caught.value) == wallet_import.TOO_BIG


def test_more_than_5000_rows_are_refused_and_5000_are_read(vault):
    rows = [
        line(GENERIC, url=f"https://{HOST}/", username=f"u{n}", password=PW) for n in range(5000)
    ]
    assert wallet_import.review(vault, export(rows, GENERIC))["logins"] == 5000
    extra = line(GENERIC, url=f"https://{HOST}/", username="one.more", password=PW)
    with pytest.raises(WalletError) as caught:
        wallet_import.review(vault, export([*rows, extra], GENERIC))
    assert str(caught.value) == wallet_import.TOO_MANY


# ---- Site rules and the counts ----


def test_http_ip_local_and_other_names_are_left_out_and_counted(vault):
    rows = [
        line(CHROME, url="http://plain.example/", username="a", password=PW),
        line(CHROME, url="ftp://files.example/", username="b", password=PW),
        line(CHROME, url="android://abc123@com.example.app/", username="c", password=PW),
        line(CHROME, url="github.com", username="d", password=PW),
        line(CHROME, url="https://192.168.1.10/", username="e", password=PW),
        line(CHROME, url="https://[::1]/", username="f", password=PW),
        line(CHROME, url="https://localhost/", username="g", password=PW),
        line(CHROME, url="https://router.local/", username="h", password=PW),
        line(CHROME, url="https://user@host.example/", username="i", password=PW),
        line(CHROME, url="https://host.example:8443/", username="j", password=PW),
        good_row(),
    ]
    answer = wallet_import.review(vault, export(rows))
    assert answer["logins"] == 1
    assert answer["skipped"] == {
        "not_https": 4,
        "not_public": 6,
        "no_password": 0,
        "too_long": 0,
        "duplicate_in_file": 0,
    }


def test_the_scheme_any_case_and_www_name_the_same_site(vault):
    rows = [line(CHROME, url=f"HTTPS://WWW.{HOST.upper()}/Login?x=1", username=USER, password=PW)]
    assert wallet_import.review(vault, export(rows))["logins"] == 1
    wallet_import.forget()
    vault.add("login", {"label": "Shop", "sites": [HOST], "username": USER, "password": PW})
    assert wallet_import.review(vault, export(rows))["existing"] == 1


def test_a_row_without_a_password_is_left_out(vault):
    rows = [line(CHROME, url=f"https://{HOST}/", username=USER, password="")]
    answer = wallet_import.review(vault, export(rows))
    assert answer["logins"] == 0 and answer["skipped"]["no_password"] == 1


def test_a_field_the_wallet_cannot_store_is_left_out_as_too_long(vault):
    rows = [
        line(CHROME, url=f"https://{HOST}/", username=USER, password=CONTROL),
        line(CHROME, url=f"https://{HOST}/", username="u" * 257, password=PW),
        line(CHROME, url=f"https://{HOST}/", username=USER, password="p" * 257),
        line(CHROME, url=f"https://{'a' * 60}.{'b' * 20}.example/", username=USER, password=PW),
    ]
    answer = wallet_import.review(vault, export(rows))
    # A host longer than a label is imported with a shortened label (review 448, L8).
    assert answer["logins"] == 1 and answer["skipped"]["too_long"] == 3


# ---- Existing logins and duplicates ----


def test_a_login_the_wallet_has_for_the_same_site_and_username_is_existing(vault):
    vault.add("login", {"label": "Shop", "sites": [HOST], "username": USER, "password": PW})
    rows = [
        line(CHROME, url=f"https://{HOST}/login", username=USER, password=PW_TWO),
        line(CHROME, url=f"https://{HOST}/login", username="other.user.9", password=PW_TWO),
        line(CHROME, url="https://other-host.example/", username=USER, password=PW_TWO),
    ]
    answer = wallet_import.review(vault, export(rows))
    assert answer["existing"] == 1 and answer["logins"] == 2


def test_the_first_row_of_a_host_and_username_wins(vault):
    rows = [
        line(CHROME, url=f"https://{HOST}/a", username=USER, password=PW),
        line(CHROME, url=f"https://{HOST}/b", username=USER, password=PW_TWO),
        line(CHROME, url=f"HTTPS://{HOST.upper()}/", username=f" {USER} ", password=PW_TWO),
    ]
    answer = wallet_import.review(vault, export(rows))
    assert answer["logins"] == 1 and answer["skipped"]["duplicate_in_file"] == 2
    assert wallet_import.apply(vault, answer["token"]) == 1
    (row,) = vault.list_items(all_items=True)
    assert vault.secret_for(row["handle"], "password", purpose="fill").use() == PW


def test_a_login_added_after_the_review_is_not_added_twice(vault):
    answer = wallet_import.review(vault, export([good_row()]))
    vault.add("login", {"label": "Shop", "sites": [HOST], "username": USER, "password": PW})
    assert wallet_import.apply(vault, answer["token"]) == 0
    assert len(vault.list_items(all_items=True)) == 1


# ---- Room, one write and the token ----


def test_no_more_than_the_room_is_added_and_the_review_says_how_many_fit(vault, monkeypatch):
    monkeypatch.setattr(wallet, "MAX_ITEMS", 4)
    vault.add(
        "login", {"label": "Old", "sites": ["old.example"], "username": "old", "password": PW}
    )
    rows = [
        line(CHROME, url=f"https://site{n}.example/", username=f"user{n}", password=PW)
        for n in range(5)
    ]
    answer = wallet_import.review(vault, export(rows))
    assert answer["logins"] == 5 and answer["room"] == 3
    assert wallet_import.apply(vault, answer["token"]) == 3
    assert vault.room() == 0 and len(vault.list_items(all_items=True)) == 4


def test_an_import_is_one_wallet_write(vault, monkeypatch):
    answer = wallet_import.review(vault, export([good_row(), good_row(host="other.example")]))
    writes = []
    original = Wallet._write

    def counting(self, blob):
        writes.append(len(blob))
        original(self, blob)

    monkeypatch.setattr(Wallet, "_write", counting)
    assert wallet_import.apply(vault, answer["token"]) == 2
    assert len(writes) == 1


def test_a_review_is_single_use(vault):
    token = wallet_import.review(vault, export([good_row()]))["token"]
    assert wallet_import.apply(vault, token) == 1
    with pytest.raises(WalletError) as caught:
        wallet_import.apply(vault, token)
    assert str(caught.value) == wallet_import.GONE


def test_a_review_expires_after_ten_minutes_and_its_rows_are_dropped(vault, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(wallet_import, "_now", lambda: clock[0])
    token = wallet_import.review(vault, export([good_row()]))["token"]
    clock[0] += wallet_import.TTL_SECONDS + 1
    with pytest.raises(WalletError) as caught:
        wallet_import.apply(vault, token)
    assert str(caught.value) == wallet_import.GONE
    assert token not in wallet_import._HELD and vault.list_items(all_items=True) == []


def test_a_review_still_applies_just_inside_its_time(vault, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(wallet_import, "_now", lambda: clock[0])
    token = wallet_import.review(vault, export([good_row()]))["token"]
    clock[0] += wallet_import.TTL_SECONDS - 1
    assert wallet_import.apply(vault, token) == 1


def test_a_discarded_review_cannot_be_applied(vault):
    token = wallet_import.review(vault, export([good_row()]))["token"]
    wallet_import.discard(token)
    with pytest.raises(WalletError):
        wallet_import.apply(vault, token)


def test_review_and_apply_need_an_unlocked_wallet(vault):
    token = wallet_import.review(vault, export([good_row()]))["token"]
    vault.lock()
    with pytest.raises(WalletLocked):
        wallet_import.review(vault, export([good_row()]))
    with pytest.raises(WalletLocked):
        wallet_import.apply(vault, token)


def test_the_held_rows_are_cleared_when_an_import_is_applied(vault):
    token = wallet_import.review(vault, export([good_row()]))["token"]
    held = wallet_import._HELD[token]
    wallet_import.apply(vault, token)
    assert held.rows == [] and token not in wallet_import._HELD


def worst_case_doc(glyph):
    """MAX_ITEMS logins, each field at its longest: eight 253-character sites, an 80-character
    label, and a 256-character username and password, all of `glyph` (four bytes is the worst)."""
    items = []
    for n in range(wallet.MAX_ITEMS):
        sites = [
            f"{n:03d}{k}{'a' * 59}.{'b' * 63}.{'c' * 63}.{'d' * 61}"
            for k in range(wallet.MAX_SITES)
        ]
        fields = {
            "label": glyph * 80,
            "sites": sites,
            "username": glyph * 256,
            "password": glyph * 256,
        }
        items.append(wallet._new_item("login", fields, 1_760_000_000))
    doc = wallet._fresh(wallet._settings("USD", None, None, 900)) | {"items": items}
    doc["audit"] = [
        {
            "at": 1,
            "handle": "0" * 32,
            "field": "password",
            "site": "worst.example",
            "outcome": "filled",
        }
    ] * wallet.AUDIT_LIMIT
    doc["spend"] = [
        {"id": "0" * 32, "at": 1, "host": "worst.example", "minor": 1, "state": "released"}
    ] * wallet.SPEND_LIMIT
    return doc


@pytest.mark.parametrize("glyph", ["P", "\U0001f510"], ids=["ascii", "four-byte"])
def test_worst_case_logins_from_the_room_fit_the_wallet_file(vault, glyph):
    """The MAX_ITEMS decision (2026-10-25): a file with MAX_ITEMS worst-case logins, the audit and
    spend rows at their limits, loads back and stays under MAX_FILE."""
    doc = worst_case_doc(glyph)
    wallet._validate_doc(doc)
    key = secrets.token_bytes(32)
    header = vault._make_header(0, None, secrets.token_bytes(16), key)
    body = wallet._seal(key, wallet._body_aad(0, header.file_id), doc)
    assert len(header.prefix) + len(body) <= wallet.MAX_FILE


# ---- The routes ----


def bytes_post(test_client, path, data, headers, content_type="application/octet-stream"):
    return test_client.post(path, content=data, headers=headers | {"Content-Type": content_type})


def set_up_wallet(test_client, headers):
    answer = test_client.post(
        "/api/wallet/setup", json={"windows_only": True, "currency": "USD"}, headers=headers
    )
    assert answer.status_code == 200


def test_the_routes_need_the_pc_session_and_the_csrf_token(client):
    test_client, _app = client
    data = export([good_row()])
    for path in ("/api/wallet/import/review", "/api/wallet/import/apply"):
        assert bytes_post(test_client, path, data, {"Origin": ORIGIN}).status_code == 401
    headers = unlock(test_client)
    headers.pop("X-CSRF-Token")
    assert bytes_post(test_client, "/api/wallet/import/review", data, headers).status_code == 403


def test_the_review_route_needs_the_file_bytes_and_a_size_cap(client):
    test_client, _app = client
    headers = unlock(test_client)
    set_up_wallet(test_client, headers)
    wrong = bytes_post(test_client, "/api/wallet/import/review", b"a,b", headers, "text/csv")
    assert wrong.status_code == 415
    # Exactly the cap is read (then refused as not an export); one byte more is never read.
    at_cap = b"x" * wallet_import.MAX_BYTES
    refused = bytes_post(test_client, "/api/wallet/import/review", at_cap, headers)
    assert refused.status_code == 409 and refused.json()["detail"] == wallet_import.NOT_EXPORT
    big = b"x" * (wallet_import.MAX_BYTES + 1)
    answer = bytes_post(test_client, "/api/wallet/import/review", big, headers)
    assert answer.status_code == 413
    assert "x" * 64 not in answer.text


def test_the_review_and_apply_routes_add_the_logins_and_leak_no_value(client):
    test_client, _app = client
    headers = unlock(test_client)
    set_up_wallet(test_client, headers)
    data = export(
        [
            good_row(),
            line(CHROME, url="http://plain.example/", username=USER, password=PW_TWO),
            good_row(password=PW_TWO),
        ]
    )
    answer = bytes_post(test_client, "/api/wallet/import/review", data, headers)
    assert answer.status_code == 200
    review = answer.json()
    assert set(review) == {"logins", "existing", "skipped", "room", "token"}
    assert review["logins"] == 1 and review["skipped"]["not_https"] == 1
    assert review["skipped"]["duplicate_in_file"] == 1 and review["room"] == wallet.MAX_ITEMS
    for value in SECRETS:
        assert value not in answer.text
    applied = test_client.post(
        "/api/wallet/import/apply", json={"token": review["token"]}, headers=headers
    )
    assert applied.status_code == 200 and applied.json() == {"added": 1}
    listing = test_client.get("/api/wallet/items")
    assert [row["bound_sites"] for row in listing.json()["items"]] == [[HOST]]
    for value in SECRETS:
        assert value not in listing.text
    assert test_client.get("/api/wallet/activity").json() == {"rows": []}
    again = test_client.post(
        "/api/wallet/import/apply", json={"token": review["token"]}, headers=headers
    )
    assert again.status_code == 409 and again.json()["detail"] == wallet_import.GONE


def test_the_lock_drops_a_held_review_and_apply_needs_the_unlock(client):
    test_client, _app = client
    headers = unlock(test_client)
    set_up_wallet(test_client, headers)
    answer = bytes_post(test_client, "/api/wallet/import/review", export([good_row()]), headers)
    token = answer.json()["token"]
    assert token in wallet_import._HELD
    assert test_client.post("/api/wallet/lock", json={}, headers=headers).status_code == 200
    assert wallet_import._HELD == {}
    locked = test_client.post("/api/wallet/import/apply", json={"token": token}, headers=headers)
    assert locked.status_code == 409 and locked.json()["code"] == "wallet_locked"
    test_client.post("/api/wallet/unlock", json={}, headers=headers)
    gone = test_client.post("/api/wallet/import/apply", json={"token": token}, headers=headers)
    assert gone.status_code == 409 and gone.json()["detail"] == wallet_import.GONE
    assert test_client.get("/api/wallet/items").json()["items"] == []


def test_apply_needs_a_token_and_a_review_needs_an_unlock(client):
    test_client, _app = client
    headers = unlock(test_client)
    set_up_wallet(test_client, headers)
    bad = test_client.post("/api/wallet/import/apply", json={}, headers=headers)
    assert bad.status_code == 400
    assert test_client.post("/api/wallet/lock", json={}, headers=headers).status_code == 200
    locked = bytes_post(test_client, "/api/wallet/import/review", export([good_row()]), headers)
    assert locked.status_code == 409 and locked.json()["code"] == "wallet_locked"
    for value in SECRETS:
        assert value not in locked.text
