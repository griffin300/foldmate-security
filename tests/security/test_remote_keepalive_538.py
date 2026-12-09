"""Keep-alive on the private link, 1.1.8 (W538): a phone holding a live pairing claim keeps its
connection from the claim through the polls to its first /api/session, so the moment Approve is
clicked costs no new Tor stream; a denial closes it at once. Kept answers say how long they stay
open (Keep-Alive: timeout=15, the iPhone app's proposal), and the idle limit is 15 s (was 5: the
phones' home list polls every 8 s, so it never reused a connection).

Real loopback sockets to the real uvicorn listener; Tor is faked (the PrivateLink interface); the
listener's keep-alive timeout is 30 s here, so a close within 2 s can only come from the code.
Synthetic profiles only; no network."""

from __future__ import annotations

import json
import time

import pytest
from fastapi.testclient import TestClient

from bot_shell import remote_access, remote_web
from bot_shell.remote_access import KEEP_ALIVE_SECONDS, RemoteStore
from bot_shell.web import ORIGIN
from tests.security.test_desktop_control import unlock
from tests.security.test_private_link_listener import LINK, FakeLink, turn_on
from tests.security.test_remote_keepalive_532 import (  # noqa: F401 -- the fixture
    AT_ONCE,
    closed_within,
    connect,
    kept,
    send,
)


def claim_on(sock, code, name="Claim phone"):
    """The phone's claim on a raw connection; its claim cookie and verification number."""
    status, head, body = send(
        sock,
        "POST",
        "/api/pair/claim",
        headers={"Origin": LINK},
        body={"code": code, "name": name},
    )
    assert status == 200, body
    cookie = head["set-cookie"].split(";")[0]
    return cookie, json.loads(body)["verification"], head


def offer(client, headers):
    made = client.post("/api/remote/private-link/pairing", json={}, headers=headers)
    assert made.status_code == 200, made.text
    return made.json()["code"]


def waiting_claim(client):
    return next(c for c in client.get("/api/remote").json()["claims"] if c["via"] == "onion")


def test_a_claim_keeps_its_connection_through_approval_into_its_session(kept):  # noqa: F811
    h = kept
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        turn_on(client, headers)
        sock = connect(h.listener.port)
        try:
            claim_cookie, verification, head = claim_on(sock, offer(client, headers))
            assert "connection" not in head and head["keep-alive"] == "timeout=60"
            status, head, body = send(sock, "GET", "/api/pair/status", cookie=claim_cookie)
            assert status == 200 and json.loads(body)["state"] == "waiting"
            assert "connection" not in head and closed_within(sock, 0.3) is None
            decided = client.post(
                f"/api/remote/claims/{waiting_claim(client)['id']}",
                json={
                    "approve": True,
                    "verification": verification,
                    "bots": [h.bot],
                    "capabilities": ["view"],
                },
                headers=headers,
            )
            assert decided.status_code == 200, decided.text
            assert closed_within(sock, 0.3) is None  # Approval leaves it open.
            status, head, body = send(sock, "GET", "/api/pair/status", cookie=claim_cookie)
            assert status == 200 and json.loads(body)["state"] == "approved"
            assert "connection" not in head
            session = next(
                part.split(";")[0]
                for part in head["set-cookie"].split(", ")
                if part.startswith("lb_remote=")
            )
            status, head, body = send(sock, "GET", "/api/session", cookie=session)
            assert status == 200 and "connection" not in head  # The same Tor stream, now paired.
            # From now on it's the device's connection: removing the phone closes it.
            device = json.loads(body)["device"]["id"]
            assert h.listener.kept[sock.getsockname()] == device
            client.post(f"/api/remote/devices/{device}/revoke", json={}, headers=headers)
            assert closed_within(sock, AT_ONCE) is not None
        finally:
            sock.close()


@pytest.mark.parametrize("ending", ["deny", "wrong_code_three_times"])
def test_a_denied_claims_connection_closes_at_once(kept, ending):  # noqa: F811
    h = kept
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        turn_on(client, headers)
        other = connect(h.listener.port)
        sock = connect(h.listener.port)
        try:
            claim_on(other, offer(client, headers), "Other phone")  # Someone else's: left alone.
            claim_cookie, verification, _ = claim_on(sock, offer(client, headers))
            assert closed_within(sock, 0.3) is None
            mine = next(
                c for c in client.get("/api/remote").json()["claims"] if c["name"] == "Claim phone"
            )
            wrong = "000000" if verification != "000000" else "111111"
            for attempt in range(1 if ending == "deny" else 3):
                body = (
                    {"approve": False}
                    if ending == "deny"
                    else {
                        "approve": True,
                        "verification": wrong,
                        "bots": [h.bot],
                        "capabilities": ["view"],
                    }
                )
                client.post(f"/api/remote/claims/{mine['id']}", json=body, headers=headers)
                if attempt < 2 and ending != "deny":
                    assert closed_within(sock, 0.2) is None  # Two mistakes: still waiting.
            assert closed_within(sock, AT_ONCE) is not None
            assert closed_within(other, 0.3) is None
        finally:
            sock.close()
            other.close()


def test_a_poll_without_a_live_claim_still_closes(kept):  # noqa: F811
    h = kept
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        turn_on(client, headers)
        for cookie in (None, "lb_pair=" + "x" * 43):
            sock = connect(h.listener.port)
            try:
                status, head, body = send(sock, "GET", "/api/pair/status", cookie=cookie)
                assert status == 200 and json.loads(body)["state"] == "unknown"
                assert head.get("connection") == "close"
                assert closed_within(sock, AT_ONCE) is not None
            finally:
                sock.close()
        # A wrong code is refused, and closes.
        sock = connect(h.listener.port)
        try:
            status, head, _ = send(
                sock,
                "POST",
                "/api/pair/claim",
                headers={"Origin": LINK},
                body={"code": "WRONGWRONG", "name": "x"},
            )
            assert status == 403 and head.get("connection") == "close"
        finally:
            sock.close()


def test_claim_open_is_waiting_or_approved_and_unexpired(tmp_path):
    now = [1000.0]
    store = RemoteStore(
        tmp_path / "remote-access.dpapi",
        protect=lambda data: b"T" + data,
        unprotect=lambda data: data[1:],
        clock=lambda: now[0],
    )
    made = store.create_offer("onion", "a" * 56 + ".onion")
    _, claim = store.claim(made["code"], "Phone", None, "onion")
    assert store.claim_open(claim["id"]) and not store.claim_open("nope")
    ended: list[str] = []
    store.on_claim_end = ended.append
    store.decide_claim(claim["id"], approve=False, known_bots=set())
    assert not store.claim_open(claim["id"]) and ended == [claim["id"]]
    made = store.create_offer("onion", "a" * 56 + ".onion")
    _, claim = store.claim(made["code"], "Phone", None, "onion")
    now[0] += remote_access.CLAIM_SECONDS + 1
    assert not store.claim_open(claim["id"])  # Expired.


def test_kept_answers_say_fifteen_seconds_and_the_listener_keeps_that_long(tmp_path, monkeypatch):
    assert KEEP_ALIVE_SECONDS == 60  # 1.1.59: 15 -> 60 (a tap after a minute reuses its Tor stream)
    assert remote_web.KEPT_HEADERS["Keep-Alive"] == "timeout=60"
    assert "Connection" not in remote_web.KEPT_HEADERS
    assert remote_web.HEADERS["Connection"] == "close" and "Keep-Alive" not in remote_web.HEADERS
    from tests.security.test_remote_access import build

    link = FakeLink()
    real = remote_web.install_desktop

    def with_link(*args, **kwargs):  # The default listener, as run.py wires it.
        return real(*args, **(kwargs | {"link": link, "link_gateway": None}))

    monkeypatch.setattr(remote_web, "install_desktop", with_link)
    h = build(tmp_path)
    listener = h.app.state.private_link[1]
    assert listener.port == remote_access.LINK_PORT
    assert listener.options["timeout_keep_alive"] == 60


def test_the_link_view_says_published_and_stage_seconds_only(kept):  # noqa: F811
    h = kept
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        view = client.get("/api/remote/private-link").json()
        assert view["published"] is False and view["timings"] == {}  # Off.
        turn_on(client, headers)
        view = client.get("/api/remote/private-link").json()
        assert view["published"] is True  # A link without the flag counts once on.
        h.link.published = False
        h.link.timings = {"launch": 0.4, "bootstrap": 3.25, "odd": "text", "flag": True}
        view = client.get("/api/remote/private-link").json()
        assert view["published"] is False and view["state"] == "on"
        assert view["timings"] == {"launch": 0.4, "bootstrap": 3.25}  # Numbers only.
        assert view["uploads"] is None  # A link without the count.
        h.link.uploads = lambda: (3, 8)  # Publishing: 3 of Tor's 8 uploads answered.
        assert client.get("/api/remote/private-link").json()["uploads"] == {
            "answered": 3,
            "started": 8,
        }
        for odd in ((9, 8), ("3", 8), (3, 8, 1), (-1, 2), [3, 8], None):
            h.link.uploads = lambda odd=odd: odd
            assert client.get("/api/remote/private-link").json()["uploads"] is None, odd
        h.link.published = True
        assert client.get("/api/remote/private-link").json()["published"] is True
        started = time.monotonic()
        client.post("/api/remote/private-link", json={"action": "off"}, headers=headers)
        assert client.get("/api/remote/private-link").json()["published"] is False
        assert time.monotonic() - started < 5
