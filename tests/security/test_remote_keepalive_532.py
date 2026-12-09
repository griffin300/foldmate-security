"""Keep-alive on the private link (1.1.7, the iPhone app's proposal 11, with the lead's condition):
a paired phone's connection to the onion listener stays open between requests, and Remove, Revoke
all, the phone's own Sign out and Unpair, and turning the link off still end it at once.
Pairing, the pages, refusals and the Tailscale listener still close after each response.

Why the listener sent "Connection: close" (remote_web.HEADERS, "No idle phone connection outlives a
response"): every request is authenticated again, so an idle connection never kept access, but a
revoked phone could still hold a socket into the PC until its timeout. Now each kept connection is
recorded with its device, and the device's end closes it (Gateway.close_device).

The connections here are real loopback sockets to the real uvicorn listener; Tor is faked (the
PrivateLink interface), and the listener's keep-alive timeout is 30 s, so a close within 2 s can
only come from the revoke. Synthetic profiles only; no network."""

from __future__ import annotations

import json
import socket
import time

import pytest
from fastapi.testclient import TestClient

from bot_shell import remote_web
from bot_shell.remote_access import LINK_CONCURRENCY, Gateway
from bot_shell.web import ORIGIN
from tests.security.test_desktop_control import unlock
from tests.security.test_private_link_listener import (
    ADDRESS,
    LINK,
    FakeLink,
    OnionPhone,
    free_port,
    pair_onion,
    turn_on,
)
from tests.security.test_remote_access import Phone, build, enable, pair

AT_ONCE = 2.0  # Seconds: well under the listener's 30-second keep-alive timeout.


@pytest.fixture
def kept(tmp_path, monkeypatch):
    link = FakeLink()
    listener = Gateway(
        free_port(), options={"limit_concurrency": LINK_CONCURRENCY, "timeout_keep_alive": 30}
    )
    real = remote_web.install_desktop

    def with_link(*args, **kwargs):
        return real(*args, **(kwargs | {"link": link, "link_gateway": listener}))

    monkeypatch.setattr(remote_web, "install_desktop", with_link)
    h = build(tmp_path)
    h.link, h.listener = link, listener
    return h


def connect(port: int) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return sock


def read_response(sock: socket.socket) -> tuple[int, dict[str, str], bytes]:
    buffer = b""
    while b"\r\n\r\n" not in buffer:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("closed before a response")
        buffer += chunk
    head, _, rest = buffer.partition(b"\r\n\r\n")
    status, *lines = head.decode("latin-1").split("\r\n")
    headers: dict[str, str] = {}
    for line in lines:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    length = int(headers.get("content-length", "0"))
    while len(rest) < length:
        chunk = sock.recv(65536)
        if not chunk:
            break
        rest += chunk
    return int(status.split()[1]), headers, rest[:length]


def send(sock, method, path, *, host=ADDRESS, cookie=None, headers=None, body=None):
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}"]
    if cookie:
        lines.append(f"Cookie: {cookie}")
    data = b""
    if method == "POST":
        data = json.dumps(body or {}).encode()
        lines += ["Content-Type: application/json", f"Content-Length: {len(data)}"]
    lines += [f"{name}: {value}" for name, value in (headers or {}).items()]
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + data)
    return read_response(sock)


def closed_within(sock: socket.socket, seconds: float) -> float | None:
    """Seconds until the server closed this connection, or None if it was still open then."""
    sock.settimeout(seconds)
    start = time.monotonic()
    try:
        data = sock.recv(1)
    except (ConnectionResetError, ConnectionAbortedError):
        return time.monotonic() - start
    except TimeoutError:
        return None
    assert data == b"", data  # Nothing unasked-for arrives on a kept connection.
    return time.monotonic() - start


def onion_phone(client, h, headers, name):
    """A phone paired over the link; returns its session cookie, CSRF token and device id."""
    phone = OnionPhone(client, h.app)
    pair_onion(client, headers, phone, [h.bot], name=name)
    session = phone.get("/api/session").json()
    return (
        f"lb_remote={phone.http.cookies.get('lb_remote')}",
        session["csrf"],
        session["device"]["id"],
    )


def kept_open(port, cookie):
    """A raw connection that made two requests with the phone's session and is still open."""
    sock = connect(port)
    for path in ("/api/session", "/api/thread-status"):
        status, head, _ = send(sock, "GET", path, cookie=cookie)
        assert status == 200 and "connection" not in head, (path, status, head)
    return sock


def phone_post(port, cookie, csrf, path):
    sock = connect(port)
    try:
        status, head, body = send(
            sock,
            "POST",
            path,
            cookie=cookie,
            headers={"Origin": LINK, "X-CSRF-Token": csrf, "X-Request-Id": "keepalive-req-0001"},
        )
        return status, head, json.loads(body)
    finally:
        sock.close()


ENDINGS = ["remove", "revoke_all", "phone_logout", "phone_forget", "link_off"]


@pytest.mark.parametrize("ending", ENDINGS)
def test_a_kept_connection_ends_at_once(kept, ending):
    h = kept
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        turn_on(client, headers)
        cookie, csrf, device = onion_phone(client, h, headers, "Kept phone")
        sock = kept_open(h.listener.port, cookie)
        try:
            assert closed_within(sock, 0.3) is None  # Open between requests.
            if ending == "remove":
                answer = client.post(
                    f"/api/remote/devices/{device}/revoke", json={}, headers=headers
                )
            elif ending == "revoke_all":
                answer = client.post(
                    "/api/remote/revoke-all", json={"confirm": True}, headers=headers
                )
            elif ending == "link_off":
                answer = client.post(
                    "/api/remote/private-link", json={"action": "off"}, headers=headers
                )
            else:
                path = "/api/logout" if ending == "phone_logout" else "/api/pair/forget"
                status, head, body = phone_post(h.listener.port, cookie, csrf, path)
                assert status == 200, body
                assert head.get("connection") == "close"  # Its own connection closes too.
                answer = None
            assert answer is None or answer.status_code == 200, answer.text
            elapsed = closed_within(sock, AT_ONCE)
            assert elapsed is not None, f"{ending}: the kept connection stayed open"
        finally:
            sock.close()


def test_only_the_ended_phones_connections_close(kept):
    h = kept
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        turn_on(client, headers)
        mine_cookie, _, mine = onion_phone(client, h, headers, "Mine")
        theirs_cookie, _, _ = onion_phone(client, h, headers, "Theirs")
        mine_socks = [kept_open(h.listener.port, mine_cookie) for _ in range(2)]
        theirs_sock = kept_open(h.listener.port, theirs_cookie)
        try:
            client.post(f"/api/remote/devices/{mine}/revoke", json={}, headers=headers)
            for sock in mine_socks:
                assert closed_within(sock, AT_ONCE) is not None
            assert closed_within(theirs_sock, 0.5) is None
            status, head, _ = send(theirs_sock, "GET", "/api/session", cookie=theirs_cookie)
            assert status == 200 and "connection" not in head
        finally:
            for sock in [*mine_socks, theirs_sock]:
                sock.close()


def test_pairing_pages_and_refusals_still_close(kept):
    h = kept
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        turn_on(client, headers)
        cookie, _, _ = onion_phone(client, h, headers, "Kept phone")
        for path, sent, expected in (
            ("/pair", None, 200),  # The pairing page.
            ("/phone.js", cookie, 200),  # A page's file, even for a paired phone.
            ("/api/session", None, 401),  # No session.
            ("/api/session", "lb_remote=" + "x" * 43, 401),  # A wrong one.
            ("/api/pair/status", None, 200),  # Pairing.
        ):
            sock = connect(h.listener.port)
            try:
                status, head, _ = send(sock, "GET", path, cookie=sent)
                assert status == expected and head.get("connection") == "close", (path, head)
                assert closed_within(sock, AT_ONCE) is not None, path
            finally:
                sock.close()
        # A paired phone's request to another host name is refused, and closes.
        sock = connect(h.listener.port)
        try:
            status, head, _ = send(
                sock, "GET", "/api/session", host="b" * 56 + ".onion", cookie=cookie
            )
            assert status == 403 and head.get("connection") == "close"
        finally:
            sock.close()


def test_the_tailscale_listener_never_keeps_a_connection(kept):
    h = kept
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        pair(client, headers, phone, [h.bot])
        cookie = f"__Host-lb_remote={phone.http.cookies.get('__Host-lb_remote')}"
        sock = connect(h.gateway.port)
        try:
            status, head, _ = send(
                sock, "GET", "/api/session", host="pc.tail1234.ts.net", cookie=cookie
            )
            assert status == 200 and head.get("connection") == "close"
            assert closed_within(sock, AT_ONCE) is not None
        finally:
            sock.close()


class Connection:
    """A uvicorn protocol as Gateway reads one: its peer address."""

    def __init__(self, client):
        self.client = client


def test_kept_connections_are_pruned_once_there_are_too_many():
    """Entries leave only in close_device otherwise: a link up for days would keep one per closed
    connection, and a reused port its old owner (the lead's review, 4)."""
    gateway = Gateway(free_port())
    open_now = [Connection(("127.0.0.1", 50000 + n)) for n in range(3)]
    state = type("State", (), {"connections": set(open_now)})()
    gateway.server = type("Server", (), {"server_state": state})()
    limit = LINK_CONCURRENCY * 2
    for n in range(limit):  # Up to the limit, nothing is dropped (closed ones included).
        assert gateway.keep(("127.0.0.1", 40000 + n), "old")
    assert len(gateway.kept) == limit
    for connection in open_now:
        gateway.keep(connection.client, "mine")
    # Past the limit: only what uvicorn still holds is kept, and the connection just recorded.
    assert gateway.kept == {c.client: "mine" for c in open_now}
    assert gateway.keep(("127.0.0.1", 60000), "theirs")
    assert len(gateway.kept) == 4  # Under the limit again: no pruning needed.
    # A reused port's earlier owner is replaced, never kept.
    gateway.keep(open_now[0].client, "theirs")
    assert gateway.kept[open_now[0].client] == "theirs"
    # The connection being recorded survives a pruning even if uvicorn's list doesn't show it yet.
    for n in range(limit):
        gateway.keep(("127.0.0.1", 30000 + n), "later")
    pruned_at = ("127.0.0.1", 30000 + limit - 4)  # The 65th entry: 4 kept + 61 new.
    assert pruned_at in gateway.kept and len(gateway.kept) == 3 + 4
    # Nothing is kept without a listener, or for an address it can't tell apart.
    assert not gateway.keep(None, "x") and not gateway.keep(("127.0.0.1", "80"), "x")
    gateway.server = None
    assert not gateway.keep(("127.0.0.1", 1), "x")
