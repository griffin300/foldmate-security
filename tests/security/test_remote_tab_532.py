"""The Remote tab's host API (1.1.7, the iPhone app's design note and the lead's review): a phone
forgets only itself; a lost pairing answer is re-issued only to the same claim cookie, and never
after a removal, Unpair or the phone's own logout; X-Foldmate-Client is a strictly checked label;
the computer's name goes only to a paired phone; there is no Sign out on the computer (without
client keys it was a worse Remove, the lead's review); the device list's new fields; and a trust
file in the 1.1.6 format still loads. Synthetic profiles and mocked helpers only; no Tailscale,
Tor, phone or network."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from bot_shell.remote_access import (
    COMPUTER_NAME,
    ONLINE_SECONDS,
    RemoteStore,
    client_label,
    computer_name,
    digest,
)
from bot_shell.store import StateError
from bot_shell.web import ORIGIN
from tests.security.test_desktop_control import unlock
from tests.security.test_phone_claim_retry_521 import (
    SESSION,
    approved,
    close,
    lose_the_answer,
    sets,
)
from tests.security.test_remote_access import ALL, Clock, Phone, build, enable, pair

NAME = "Zebra-Desk 532"  # A name no page holds by accident.
RID = "forget-request-0001"


def remote_view(client):
    return client.get("/api/remote").json()


def device_of(client, device_id):
    return next(d for d in remote_view(client)["devices"] if d["id"] == device_id)


# ---- POST /api/pair/forget: a phone forgets only itself ----------------------------------


def test_a_phone_forgets_only_itself(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        mine, theirs = Phone(client, h.app), Phone(client, h.app)
        me = pair(client, headers, mine, [h.bot], name="Mine")
        them = pair(client, headers, theirs, [h.bot], name="Theirs")
        for found, rid in ((me, "a" * 16), (them, "b" * 16)):
            h.remote.begin_request({"id": found}, rid, "stop", {})
        # The usual rules: no CSRF, another origin, or no request ID changes nothing.
        assert mine.post("/api/pair/forget", {}, rid=RID, csrf=False).status_code == 403
        assert (
            mine.post(
                "/api/pair/forget", {}, rid=RID, headers={"Origin": "https://evil.example"}
            ).status_code
            == 403
        )
        assert mine.post("/api/pair/forget", {}).status_code == 400
        assert mine.post("/api/pair/forget", {}, rid="short").status_code == 400
        unpaired = Phone(client, h.app)
        assert unpaired.post("/api/pair/forget", {}, rid=RID, csrf=False).status_code in {401, 403}
        assert {d["id"] for d in remote_view(client)["devices"]} == {me, them}
        # Naming the other phone anywhere in the request still forgets only the asker.
        done = mine.post(
            f"/api/pair/forget?device={them}",
            {"device": them, "id": them, "device_id": them},
            rid=RID,
        )
        assert done.status_code == 200 and done.json() == {"forgotten": True}
        assert done.headers["connection"] == "close"
        assert any(
            line.startswith("__Host-lb_remote=") and "Max-Age=0" in line
            for line in done.headers.get_list("set-cookie")
        )
        assert [d["id"] for d in remote_view(client)["devices"]] == [them]
        assert mine.get("/api/session").status_code == 401
        assert theirs.get("/api/session").status_code == 200
        # Its sessions and request records went with it; the other phone's stay.
        assert {s["device"] for s in h.remote.data["sessions"].values()} == {them}
        assert {r["device"] for r in h.remote.data["requests"].values()} == {them}
        # Again: it is no longer paired, and the other phone is untouched.
        assert mine.post("/api/pair/forget", {}, rid=RID).status_code == 401
        assert [d["id"] for d in remote_view(client)["devices"]] == [them]
    h.store.close()


# ---- re-issue (proposal 9): the same claim cookie only, never after the phone's access ended


@pytest.mark.parametrize("ended_by", ["remove", "forget", "logout"])
def test_no_reissue_once_the_phones_access_or_session_ended(tmp_path, ended_by):
    clock, h, client, headers, phone, token = approved(tmp_path)
    try:
        session = lose_the_answer(phone, token)
        (device,) = h.remote.data["devices"]
        if ended_by == "remove":
            ended = client.post(f"/api/remote/devices/{device}/revoke", json={}, headers=headers)
        else:
            # The phone did get the session after all, used it, and then left.
            holder = Phone(client, h.app)
            holder.http.cookies.set(SESSION, session, domain="pc.tail1234.ts.net", path="/")
            holder.csrf = holder.get("/api/session").json()["csrf"]
            path = "/api/pair/forget" if ended_by == "forget" else "/api/logout"
            ended = holder.post(path, {}, rid=RID)
        assert ended.status_code == 200, ended.text
        again = phone.get("/api/pair/status")
        # 1.1.10 (W556): an ended session is "unknown", never "denied" (only an explicit Deny is).
        assert again.json()["state"] == "unknown" and sets(again, SESSION) is None
        assert h.remote.data["sessions"] == {}
    finally:
        close(h, client)


def test_reissue_is_the_same_session_to_the_same_cookie_only(tmp_path):
    clock, h, client, headers, phone, token = approved(tmp_path)
    try:
        session = lose_the_answer(phone, token)
        # The session cookie itself is not a claim cookie.
        stranger = Phone(client, h.app)
        stranger.http.cookies.set("__Host-lb_pair", session, domain="pc.tail1234.ts.net", path="/")
        assert stranger.get("/api/pair/status").json()["state"] == "unknown"
        again = phone.get("/api/pair/status")
        assert again.json()["state"] == "approved" and sets(again, SESSION) == session
        assert list(h.remote.data["sessions"]) == [digest(session)]
    finally:
        close(h, client)


# ---- X-Foldmate-Client: a strictly checked label ---------------------------------------


@pytest.mark.parametrize(
    "value",
    ["ios/0.1 (1)", "ios/0.1", "mac/1.2.3-beta (123456)", "android/A.b-C9", "ab/1"],
)
def test_client_labels_of_the_allowed_shape(value):
    assert client_label(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "ios",
        "ios/",
        "IOS/0.1 (1)",
        "i/0.1",
        "abcdefghijk/1",
        "ios/0.1 (1234567)",
        "ios/0.1 ()",
        "ios/0.1(1)",
        "ios/0.1  (1)",
        "ios/0.1 (1) ",
        " ios/0.1 (1)",
        "ios/0.1 (1)\n",
        "ios/0.1 (1)\nX-Admin: 1",
        "ios/0123456789abcdefg",
        "ios/0.1_2",
        "ios/<b>",
        "ios/0.1 (" + chr(0xFF11) + ")",  # A fullwidth digit one.
        "ios/" + chr(0xFF10) + ".1",  # A fullwidth digit zero.
        "íos/0.1",
        None,
        7,
        ["ios/0.1"],
    ],
)
def test_anything_else_is_not_a_client_label(value):
    assert client_label(value) is None


def test_the_client_header_is_kept_per_device_as_a_label_only(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        app, browser = Phone(client, h.app), Phone(client, h.app)
        # The header on the pairing claim names nothing yet: no device exists.
        app.extra["X-Foldmate-Client"] = "ios/0.1 (1)"
        mine = pair(client, headers, app, [h.bot], caps=["view"], name="App")
        app.extra.pop("X-Foldmate-Client")  # From here on, each request says what it sends.
        theirs = pair(client, headers, browser, [h.bot], caps=["view"], name="Browser")
        assert device_of(client, mine)["client"] == "ios/0.1 (1)"
        assert device_of(client, theirs)["client"] is None  # Browsers send nothing.
        # It decides nothing: the same permissions answer with any label, or a malformed one.
        session = app.get("/api/session").json()
        assert session["device"]["capabilities"] == ["view"]
        for label in ("ios/9.9 (99)", "admin/1", "ios/0.1 (1) ; approve", "x" * 300):
            answer = app.get("/api/session", headers={"X-Foldmate-Client": label})
            assert answer.status_code == 200
            assert answer.json()["device"]["capabilities"] == ["view"]
            assert answer.json()["csrf"] == session["csrf"]
        refused = app.post(f"/api/threads/{h.thread}/stop", {}, rid="s" * 16)
        assert refused.status_code == 403  # Still may not stop work, whatever it calls itself.
        # The last valid value is kept; malformed ones never replace it.
        assert device_of(client, mine)["client"] == "admin/1"
        assert h.remote.data["devices"][mine]["client"] == "admin/1"
        app.get("/api/session", headers={"X-Foldmate-Client": "ios/0.2 (7)"})
        app.get("/api/session", headers={"X-Foldmate-Client": "ios/0.2 (7) <script>"})
        assert device_of(client, mine)["client"] == "ios/0.2 (7)"
        # A label smuggled into the saved file by hand is not shown.
        h.remote.data["devices"][theirs]["client"] = "ios/0.1 (1)" + chr(0x202E)
        assert device_of(client, theirs)["client"] is None
    h.store.close()


# ---- computer_name: the person's own words, for paired phones only -------------------------


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        "x" * 41,
        "a\x00b",
        "a\nb",
        "a\tb",
        "a" + chr(0x202E) + "b",
        "a" + chr(0x200B) + "b",
        "a" + chr(0x2066) + "b",
        "a\U000e0041b",
        "a" + chr(0xAD) + "b",
        # Printable to str.isprintable(), caught only by hidden_chars: Hangul fillers, and a name
        # that looks blank (the lead's mutant).
        "a" + chr(0x3164) + "b",
        chr(0x3164) * 3,
        "a" + chr(0x115F) + "b",
        None,
        5,
        ["My PC"],
    ],
)
def test_a_computer_name_is_refused_not_cleaned(value):
    with pytest.raises(StateError):
        computer_name(value)


def test_a_computer_name_is_trimmed_and_kept_whole():
    assert computer_name("  Alex's PC  ") == "Alex's PC"
    assert computer_name("x" * 40) == "x" * 40
    assert computer_name("Büro · 2") == "Büro · 2"


def test_the_computer_name_reaches_only_a_paired_phone(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        assert remote_view(client)["computer_name"] == COMPUTER_NAME
        for bad in ("", "x" * 41, "a\nb", 3):
            refused = client.post(
                "/api/remote/settings", json={"computer_name": bad}, headers=headers
            )
            assert refused.status_code == 409, bad
        assert (
            client.post(
                "/api/remote/settings", json={"computer_name": NAME, "port": 1}, headers=headers
            ).status_code
            == 400
        )
        assert remote_view(client)["computer_name"] == COMPUTER_NAME
        saved = client.post(
            "/api/remote/settings", json={"computer_name": f"  {NAME} "}, headers=headers
        )
        assert saved.status_code == 200 and saved.json()["computer_name"] == NAME
        assert saved.json()["enabled"] is True  # Only the name changed.
        phone = Phone(client, h.app)
        seen: list[str] = []

        def record(response):
            seen.append(response.text)
            return response

        # Before approval: the pages, the claim, its waiting, a refusal and a denied claim.
        for path in ("/", "/pair", "/phone.js", "/api/session", "/api/thread-status"):
            record(phone.get(path))
        offer = client.post("/api/remote/pairing", json={}, headers=headers).json()
        claimed = record(phone.post("/api/pair/claim", {"code": offer["code"]}, csrf=False))
        record(phone.get("/api/pair/status"))
        claim = remote_view(client)["claims"][0]
        client.post(f"/api/remote/claims/{claim['id']}", json={"approve": False}, headers=headers)
        record(phone.get("/api/pair/status"))
        assert claimed.status_code == 200
        assert not [text for text in seen if NAME in text]
        # A paired phone gets it, in /api/session only.
        pair(client, headers, phone, [h.bot])
        assert phone.get("/api/session").json()["computer_name"] == NAME
        # Unpaired again (removed): nothing.
        (device,) = h.remote.data["devices"]
        client.post(f"/api/remote/devices/{device}/revoke", json={}, headers=headers)
        gone = phone.get("/api/session")
        assert gone.status_code == 401 and NAME not in gone.text
    h.store.close()


# ---- no Sign out on the computer; the phone's own logout leaves it listed, signed out ------


def test_no_computer_side_sign_out_and_a_logged_out_phone_stays_listed(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        mine, theirs = Phone(client, h.app), Phone(client, h.app)
        me = pair(client, headers, mine, [h.bot], name="Mine")
        them = pair(client, headers, theirs, [h.bot], name="Theirs")
        assert device_of(client, me)["sessions"] == 1
        assert not hasattr(RemoteStore, "sign_out")
        gone = client.post(f"/api/remote/devices/{me}/sign-out", json={}, headers=headers)
        assert gone.status_code in {404, 405}
        assert mine.get("/api/session").status_code == 200
        out = mine.post("/api/logout", {})
        assert out.status_code == 200 and out.json() == {"signed_out": True}
        shown = device_of(client, me)
        assert shown["sessions"] == 0 and shown["name"] == "Mine"
        assert shown["capabilities"] == ALL and shown["bots"] == [h.bot]
        assert mine.get("/api/session").status_code == 401
        assert theirs.get("/api/session").status_code == 200
        assert device_of(client, them)["sessions"] == 1
        # Still paired: its permissions can be changed, and it can be removed.
        edited = client.post(
            f"/api/remote/devices/{me}",
            json={"bots": [h.bot], "capabilities": ["view"]},
            headers=headers,
        )
        assert edited.status_code == 200
    h.store.close()


# ---- the device list's new fields ------------------------------------------------------


def test_device_fields_client_paired_at_online_and_sessions(tmp_path):
    clock = Clock()
    h = build(tmp_path, clock=clock)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        paired_at = clock.now
        device = pair(client, headers, phone, [h.bot])
        shown = device_of(client, device)
        assert shown["paired_at"] == paired_at and shown["client"] is None
        assert shown["sessions"] == 1 and shown["online"] is True
        clock.now += ONLINE_SECONDS + 1
        shown = device_of(client, device)
        assert shown["online"] is False and shown["last_seen"] == paired_at
        clock.now += 120
        phone.get("/api/session", headers={"X-Foldmate-Client": "ios/0.1 (1)"})
        shown = device_of(client, device)
        assert shown["online"] is True and shown["last_seen"] == clock.now
        assert shown["client"] == "ios/0.1 (1)" and shown["paired_at"] == paired_at
        # Nothing new is stored for "online": only the fields that were already kept.
        saved = h.remote.data["devices"][device]
        assert set(saved) == {
            "id",
            "name",
            "created",
            "last_seen",
            "tailnet_login",
            "via",
            "bots",
            "capabilities",
            "client",
            "imagine_on_1124",  # 1.1.24: Imagine was offered once (remote_access.IMAGINE_MARK); the view hides it.
            "companions_on_1168",  # 1.1.68: so were Companions (remote_access.COMPANIONS_MARK); hidden too.
            "terminal_on_1172",  # 1.1.72: and the Code terminal (remote_access.TERMINAL_MARK); hidden too.
        }
        assert "imagine_on_1124" not in shown and "companions_on_1168" not in shown
        assert "terminal_on_1172" not in shown
    h.store.close()


# ---- the trust file: 1.1.6's format loads -----------------------------------------------

# remote-access.dpapi as 1.1.6 (W510 = live 526) writes it, before its DPAPI seal (this test's
# protect adds "T"): one phone on the private link with a live session and a request record, and
# one on Tailscale. No computer_name, no client.
OLD_TOKEN = "s" * 43
OLD_FILE = {
    "version": 1,
    "enabled": True,
    "origin": "https://pc.tail1234.ts.net",
    "secret": "ab" * 32,
    "devices": {
        "0123456789abcdef": {
            "id": "0123456789abcdef",
            "name": "Alex's iPhone",
            "created": 1900000000.0,
            "last_seen": 1900000300.0,
            "tailnet_login": None,
            "via": "onion",
            "bots": ["bot-1"],
            "capabilities": ["view", "send", "stop"],
        },
        "fedcba9876543210": {
            "id": "fedcba9876543210",
            "name": "Tablet",
            "created": 1899990000.0,
            "last_seen": None,
            "tailnet_login": "me@example.com",
            "via": "tailnet",
            "bots": ["bot-1"],
            "capabilities": ["view"],
        },
    },
    "sessions": {
        digest(OLD_TOKEN): {
            "device": "0123456789abcdef",
            "created": 1900000000.0,
            "used": 1900000300.0,
            "expires": 1902592000.0,
            "via": "onion",
        }
    },
    "requests": {
        "0123456789abcdef:request-0000000001": {
            "device": "0123456789abcdef",
            "action": "stop",
            "digest": "0" * 64,
            "state": "done",
            "created": 1900000100.0,
            "status": 200,
            "response": {"stopped": True},
        }
    },
    "used": {},
}


def old_store(path, clock):
    return RemoteStore(path, protect=lambda d: b"T" + d, unprotect=lambda d: d[1:], clock=clock)


def test_a_trust_file_from_1_1_6_loads_and_keeps_working(tmp_path):
    path = tmp_path / "remote-access.dpapi"
    path.write_bytes(b"T" + json.dumps(OLD_FILE).encode())
    clock = Clock()
    clock.now = 1900000310.0
    store = old_store(path, clock)
    assert store.load_error is None and store.enabled
    assert store.computer_name == COMPUTER_NAME
    gateway = type("G", (), {"port": 1, "running": False, "error": None})()
    view = store.view({"bot-1": "Aster"}, gateway)
    assert view["computer_name"] == COMPUTER_NAME
    phone, tablet = sorted(view["devices"], key=lambda d: d["name"])
    assert phone["name"] == "Alex's iPhone" and phone["client"] is None
    assert phone["paired_at"] == 1900000000.0 and phone["sessions"] == 1
    assert phone["last_seen"] == 1900000300.0 and phone["online"] is True
    assert tablet["client"] is None and tablet["sessions"] == 0 and tablet["online"] is False
    assert tablet["last_seen"] is None
    # The old session still signs in, on its own way in; the new fields are written beside.
    found = store.authenticate(OLD_TOKEN, None, "onion")
    assert found is not None and found["id"] == "0123456789abcdef"
    store.note_client(found["id"], "ios/0.1 (1)")
    store.set_computer_name("Desk")
    reloaded = old_store(path, clock)
    assert reloaded.load_error is None and reloaded.computer_name == "Desk"
    assert reloaded.data["devices"]["0123456789abcdef"]["client"] == "ios/0.1 (1)"
    # 1.1.6's loader checks only these, so the new file still opens there (a downgrade).
    data = json.loads(path.read_bytes()[1:])
    assert data["version"] == 1 and len(data["secret"]) == 64
    assert all(isinstance(data[key], dict) for key in ("devices", "sessions", "requests", "used"))
    assert reloaded.request_status(found, "request-0000000001")["state"] == "done"
