"""Paired-phone access through Tailscale Serve: pairing, permissions, replay and revocation.

Synthetic profiles and mocked helpers only. No Tailscale, phone, network or real desktop is
used; the phone talks to the phone app in-process with the host header Tailscale would send.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import struct
import time
from contextlib import nullcontext
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell.desktop_service import COMMAND, NAMES, Desktop
from bot_shell.manager import Manager
from bot_shell.remote_access import Gateway, RemoteStore, normalize_origin
from bot_shell.remote_web import FILES, PHONE_TEXT, create_remote_app
from bot_shell.router import InferenceQueue, Router
from bot_shell.secure_store import EncryptedStore
from bot_shell.store import StateError
from bot_shell.web import ORIGIN, create_app
from local_llama.hardware import port_listening
from tests.security.test_desktop_control import OBSERVED, unlock

PHONE = "https://pc.tail1234.ts.net"
ALL = ["view", "send", "stop", "approve"]
UI = Path(__file__).resolve().parents[2] / "bot_shell" / "ui"


@pytest.fixture(autouse=True)
def front_not_automatic(monkeypatch):
    """Where Foldmate works is Automatic by default (W620): these tests are about something else, so
    FOLDMATE_PRESENT=0 places every step in front, as before the default changed (no input clock read)."""
    monkeypatch.setenv("FOLDMATE_PRESENT", "0")


class Clock:
    def __init__(self) -> None:
        self.now = 1_900_000_000.0

    def __call__(self) -> float:
        return self.now


def free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def build(tmp_path, *, clock=None, worker=None, complete=None):
    store = EncryptedStore(tmp_path / "remote.enc", AESGCM.generate_key(bit_length=256))
    desktop = Desktop(store)
    calls: list[dict] = []

    async def default_worker(request):
        calls.append(request)
        if request["op"] == "observe":
            return json.loads(json.dumps(OBSERVED))
        return {"done": request["op"]}

    desktop.worker = worker or default_worker
    manager = Manager(store, Router(store, [], InferenceQueue()))
    manager.schemas = AsyncMock(return_value=[])
    manager.model.complete = complete or AsyncMock(
        return_value={"role": "assistant", "content": "ok"}
    )
    manager.model.measure = AsyncMock(return_value={"tokens": 100, "capacity": 131072})
    remote = RemoteStore(
        tmp_path / "remote-access.dpapi",
        protect=lambda data: b"T" + data,
        unprotect=lambda data: data[1:],
        clock=clock or time.time,
    )
    gateway = Gateway(free_port())
    app = create_app(store, "key", manager=manager, desktop=desktop, remote=remote, gateway=gateway)
    bot = store.create_bot("Aster", "", None, set(NAMES) | {COMMAND})
    other = store.create_bot("Private", "", None, set())
    return SimpleNamespace(
        store=store,
        desktop=desktop,
        calls=calls,
        manager=manager,
        remote=remote,
        gateway=gateway,
        app=app,
        bot=bot,
        other=other,
        thread=store.create_thread(bot, "Phone chat", "goal"),
        hidden=store.create_thread(other, "Not for the phone", "goal"),
    )


class Phone:
    def __init__(self, client: TestClient, app, *, login: str | None = None, origin: str = PHONE):
        self.portal = client.portal
        self.origin = origin
        self.http = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app.state.phone_app), base_url=origin
        )
        self.csrf = ""
        self.extra = {"Tailscale-User-Login": login} if login else {}

    def get(self, path, headers=None):
        return self.portal.call(partial(self.http.get, path, headers=self.extra | (headers or {})))

    def post(self, path, data=None, *, rid=None, headers=None, csrf=True, raw=None):
        sent = {"Origin": self.origin, "Content-Type": "application/json"} | self.extra
        if csrf:
            sent["X-CSRF-Token"] = self.csrf
        if rid:
            sent["X-Request-Id"] = rid
        sent |= headers or {}
        body = raw if raw is not None else json.dumps({} if data is None else data)
        return self.portal.call(partial(self.http.post, path, content=body, headers=sent))


def enable(client, headers, origin=PHONE):
    response = client.post(
        "/api/remote/settings", json={"enabled": True, "origin": origin}, headers=headers
    )
    assert response.status_code == 200, response.text
    return response.json()


def pair(client, headers, phone, bots, caps=ALL, name="Test phone"):
    offer = client.post("/api/remote/pairing", json={}, headers=headers).json()
    claimed = phone.post("/api/pair/claim", {"code": offer["code"], "name": name}, csrf=False)
    assert claimed.status_code == 200, claimed.text
    claims = client.get("/api/remote").json()["claims"]
    assert len(claims) == 1 and "verification" not in claims[0]
    decided = client.post(
        f"/api/remote/claims/{claims[0]['id']}",
        json={
            "approve": True,
            "verification": claimed.json()["verification"],
            "bots": bots,
            "capabilities": list(caps),
        },
        headers=headers,
    )
    assert decided.status_code == 200, decided.text
    assert phone.get("/api/pair/status").json()["state"] == "approved"
    session = phone.get("/api/session")
    assert session.status_code == 200, session.text
    phone.csrf = session.json()["csrf"]
    return session.json()["device"]["id"]


def events(store, thread, kind=None):
    with store.db() as db:
        rows = db.execute(
            "SELECT kind, body FROM events WHERE thread_id=? ORDER BY id", (thread,)
        ).fetchall()
    return [json.loads(r[1]) for r in rows if kind is None or r[0] == kind]


def wait_for(client, predicate, seconds=5.0):
    async def poll():
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if predicate():
                return True
            await asyncio.sleep(0.02)
        return False

    assert client.portal.call(poll)


def pending_click(client, h):
    h.desktop.observed[h.thread] = OBSERVED | {"expires": 9e12}
    result = client.portal.call(
        h.manager.router.dispatch, h.thread, "desktop_click", {"element": 2}
    )
    assert result["status"] == "approval_required"
    return result["call_id"]


# ---- listener, settings and pairing -------------------------------------------------


def test_origin_must_be_a_private_tailscale_https_name():
    assert normalize_origin("https://PC.tail1234.ts.net/") == "https://pc.tail1234.ts.net"
    assert normalize_origin("https://pc.tail1234.ts.net:443") == "https://pc.tail1234.ts.net"
    assert normalize_origin("https://pc.tail1234.ts.net:8443") == "https://pc.tail1234.ts.net:8443"
    for bad in [
        "http://pc.tail1234.ts.net",
        "https://example.com",
        "https://pc.ts.net",
        "https://pc.tail1234.ts.net:8080",
        "https://user@pc.tail1234.ts.net",
        "https://pc.tail1234.ts.net/path",
        "https://pc.tail1234.ts.net.evil.com",
        "https://127.0.0.1",
        None,
    ]:
        with pytest.raises(StateError):
            normalize_origin(bad)


def test_listener_is_off_by_default_loopback_only_and_stops_when_disabled(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        assert client.get("/api/state").json()["capabilities"]["remote_access"] is True
        view = client.get("/api/remote").json()
        assert view["enabled"] is False and view["running"] is False and view["devices"] == []
        assert not port_listening(h.gateway.port)
        phone = Phone(client, h.app)
        assert phone.get("/api/session").json()["code"] == "remote_off"
        assert client.post("/api/remote/pairing", json={}, headers=headers).status_code == 409
        bad = client.post(
            "/api/remote/settings",
            json={"enabled": True, "origin": "https://example.com"},
            headers=headers,
        )
        assert bad.status_code == 409 and not port_listening(h.gateway.port)
        view = enable(client, headers)
        assert view["running"] is True and view["listener"] == f"127.0.0.1:{h.gateway.port}"
        assert view["serve_command"] == (
            f"tailscale serve --bg --https=443 http://127.0.0.1:{h.gateway.port}"
        )
        assert h.gateway.server.config.host == "127.0.0.1"  # Never all interfaces.
        assert port_listening(h.gateway.port)
        # The real listener answers only for the configured Tailscale name.
        with httpx.Client(base_url=f"http://127.0.0.1:{h.gateway.port}") as raw:
            assert raw.get("/api/session").status_code == 421
            answer = raw.get("/api/session", headers={"Host": "pc.tail1234.ts.net"})
            assert answer.status_code == 401 and answer.headers["connection"] == "close"
        off = client.post("/api/remote/settings", json={"enabled": False}, headers=headers)
        assert off.json()["running"] is False and not port_listening(h.gateway.port)
        assert phone.get("/api/session").json()["code"] == "remote_off"
    assert not port_listening(h.gateway.port)
    h.store.close()


def test_pairing_is_single_use_expires_and_needs_the_pc_to_confirm(tmp_path):
    clock = Clock()
    h = build(tmp_path, clock=clock)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        offer = client.post("/api/remote/pairing", json={}, headers=headers).json()
        assert offer["url"].startswith(PHONE + "/pair#") and offer["qr"]
        assert phone.post("/api/pair/claim", {"code": "AAAAA-AAAAA"}, csrf=False).status_code == 403
        claimed = phone.post("/api/pair/claim", {"code": offer["code"], "name": "Mine"}, csrf=False)
        assert claimed.status_code == 200
        again = Phone(client, h.app)
        assert again.post("/api/pair/claim", {"code": offer["code"]}, csrf=False).status_code == 403
        # Waiting for the PC grants nothing.
        assert phone.get("/api/pair/status").json()["state"] == "waiting"
        assert phone.get("/api/session").status_code == 401
        claim = client.get("/api/remote").json()["claims"][0]
        assert claim["name"] == "Mine" and "verification" not in claim
        client.post(f"/api/remote/claims/{claim['id']}", json={"approve": False}, headers=headers)
        assert phone.get("/api/pair/status").json()["state"] == "denied"
        assert phone.get("/api/session").status_code == 401
        assert client.get("/api/remote").json()["devices"] == []
        # Offers expire after five minutes.
        offer = client.post("/api/remote/pairing", json={}, headers=headers).json()
        clock.now += 301
        assert phone.post("/api/pair/claim", {"code": offer["code"]}, csrf=False).status_code == 403
        # Claims the PC never answers expire too, and cannot be approved late.
        offer = client.post("/api/remote/pairing", json={}, headers=headers).json()
        assert phone.post("/api/pair/claim", {"code": offer["code"]}, csrf=False).status_code == 200
        claim = client.get("/api/remote").json()["claims"][0]
        clock.now += 301
        late = client.post(
            f"/api/remote/claims/{claim['id']}",
            json={"approve": True, "bots": [h.bot], "capabilities": ALL},
            headers=headers,
        )
        assert late.status_code == 409
        assert phone.get("/api/pair/status").json()["state"] == "expired"
        # The session is handed out exactly once.
        device = pair(client, headers, phone, [h.bot])
        assert phone.get("/api/pair/status").json()["state"] == "unknown"
        assert phone.get("/api/session").json()["device"]["id"] == device
    h.store.close()


def test_guessing_burns_the_code_and_is_rate_limited(tmp_path):
    clock = Clock()
    h = build(tmp_path, clock=clock)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)

        def guesses(phone, times, code="BBBBBBBBBB"):
            return [
                phone.post("/api/pair/claim", {"code": code}, csrf=False).status_code
                for _ in range(times)
            ]

        def offer():
            return client.post("/api/remote/pairing", json={}, headers=headers).json()["code"]

        # One device that keeps guessing is stopped, without locking pairing for anyone else.
        code = offer()
        noisy = Phone(client, h.app, login="noisy@example.com")
        assert guesses(noisy, 5) == [403] * 5
        assert guesses(noisy, 1, code) == [429]
        assert guesses(Phone(client, h.app, login="me@example.com"), 1, code) == [200]
        # Ten wrong guesses in all burn a code.
        clock.now += 601
        code = offer()
        for login in ("a@example.com", "b@example.com"):
            assert guesses(Phone(client, h.app, login=login), 5) == [403] * 5
        assert guesses(Phone(client, h.app, login="c@example.com"), 1, code) == [403]
        # Devices without a Tailscale login share one allowance.
        clock.now += 601
        offer()
        assert guesses(Phone(client, h.app), 5) == [403] * 5
        assert guesses(Phone(client, h.app), 1) == [429]
        # And every device together has a backstop: 20 wrong guesses in 10 minutes.
        clock.now += 601
        for index in range(4):
            offer()
            assert guesses(Phone(client, h.app, login=f"d{index}@example.com"), 5) == [403] * 5
        assert guesses(Phone(client, h.app, login="e@example.com"), 1, offer()) == [429]
    h.store.close()


def test_the_pc_types_the_code_the_phone_shows(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app, login="me@example.com")
        offer = client.post("/api/remote/pairing", json={}, headers=headers).json()
        shown = phone.post(
            "/api/pair/claim", {"code": offer["code"], "name": "Mine"}, csrf=False
        ).json()["verification"]
        claim = client.get("/api/remote").json()["claims"][0]
        # The PC sees who is asking, never the code.
        assert claim["login"] == "me@example.com" and "verification" not in claim
        path = f"/api/remote/claims/{claim['id']}"
        allow = {"approve": True, "bots": [h.bot], "capabilities": ALL}
        wrong = f"{(int(shown) + 1) % 10**6:06d}"
        for typed in (None, wrong):
            refused = client.post(path, json=allow | {"verification": typed}, headers=headers)
            assert refused.status_code == 409 and "doesn't match" in refused.json()["detail"]
        assert phone.get("/api/pair/status").json()["state"] == "waiting"
        # Spaces are fine; the right code pairs the phone.
        done = client.post(
            path, json=allow | {"verification": f"{shown[:3]} {shown[3:]}"}, headers=headers
        )
        assert done.status_code == 200, done.text
        assert phone.get("/api/pair/status").json()["state"] == "approved"
        assert phone.get("/api/session").status_code == 200

        # Three wrong codes deny the request.
        other = Phone(client, h.app, login="me@example.com")
        offer = client.post("/api/remote/pairing", json={}, headers=headers).json()
        shown = other.post("/api/pair/claim", {"code": offer["code"]}, csrf=False).json()[
            "verification"
        ]
        claim = client.get("/api/remote").json()["claims"][0]
        wrong = f"{(int(shown) + 1) % 10**6:06d}"
        for _ in range(2):
            client.post(
                f"/api/remote/claims/{claim['id']}",
                json=allow | {"verification": wrong},
                headers=headers,
            )
        third = client.post(
            f"/api/remote/claims/{claim['id']}",
            json=allow | {"verification": wrong},
            headers=headers,
        )
        assert third.status_code == 409 and "three times" in third.json()["detail"]
        late = client.post(
            f"/api/remote/claims/{claim['id']}",
            json=allow | {"verification": shown},
            headers=headers,
        )
        assert late.status_code == 409
        assert other.get("/api/pair/status").json()["state"] == "code_mismatch"  # 1.1.10: not a denial.
        assert len(client.get("/api/remote").json()["devices"]) == 1
    h.store.close()


def test_unused_phones_sign_out_and_use_renews_them(tmp_path):
    clock = Clock()
    h = build(tmp_path, clock=clock)
    day = 86400
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        # Used every 13 days, a phone stays signed in until the 30-day cap.
        phone = Phone(client, h.app)
        pair(client, headers, phone, [h.bot])
        for _ in range(2):
            clock.now += 13 * day
            assert phone.get("/api/session").status_code == 200
        clock.now += 5 * day
        assert phone.get("/api/session").json()["code"] == "unpaired"
        # Unused for more than 14 days, it signs out, and the session is forgotten.
        idle = Phone(client, h.app)
        pair(client, headers, idle, [h.bot])
        clock.now += 14 * day + 60
        assert idle.get("/api/session").json()["code"] == "unpaired"
        assert h.remote.data["sessions"] == {}
        assert [d["sessions"] for d in client.get("/api/remote").json()["devices"]] == [0, 0]
    h.store.close()


# ---- authentication, permissions and forged requests --------------------------------


def test_unpaired_revoked_and_forged_phones_are_blocked(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        assert phone.get("/api/session").json()["code"] == "unpaired"
        phone.http.cookies.set("__Host-lb_remote", "x" * 43, domain="pc.tail1234.ts.net")
        assert phone.get("/api/session").status_code == 401
        phone.http.cookies.clear()
        device = pair(client, headers, phone, [h.bot])
        assert phone.get(f"/api/threads/{h.thread}").status_code == 200
        # The desktop session cookie means nothing to the phone app, and the reverse.
        stranger = Phone(client, h.app)
        stranger.http.cookies.set(
            "prm_shell", client.cookies.get("prm_shell"), domain="pc.tail1234.ts.net"
        )
        assert stranger.get("/api/session").status_code == 401
        assert client.get("/api/remote", cookies={"__Host-lb_remote": "x"}).status_code == 200
        client.post(f"/api/remote/devices/{device}/revoke", json={}, headers=headers)
        assert phone.get("/api/session").json()["code"] == "unpaired"
        assert phone.get(f"/api/threads/{h.thread}").status_code == 401
        second = Phone(client, h.app)
        pair(client, headers, second, [h.bot])
        client.post("/api/remote/revoke-all", json={"confirm": True}, headers=headers)
        assert second.get("/api/session").status_code == 401
        assert client.get("/api/remote").json()["devices"] == []
    h.store.close()


def test_host_origin_csrf_and_proxy_identity_are_enforced(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app, login="person@example.com")
        pair(client, headers, phone, [h.bot])
        send = f"/api/threads/{h.thread}/messages"
        text = {"text": "hello"}
        assert phone.get("/api/session").status_code == 200
        for forged in [
            {"Host": f"127.0.0.1:{h.gateway.port}"},
            {"Host": "pc.tail1234.ts.net.evil.com"},
            {"X-Forwarded-Host": "evil.tail1234.ts.net"},
            {"X-Forwarded-Proto": "http"},
        ]:
            assert phone.get("/api/session", headers=forged).status_code == 421
        assert (
            phone.post(
                send, text, rid="r" * 20, headers={"Origin": "https://evil.example"}
            ).status_code
            == 403
        )
        assert phone.post(send, text, rid="r" * 20, headers={"Origin": "null"}).status_code == 403
        assert (
            phone.post(
                send, text, rid="r" * 20, headers={"Sec-Fetch-Site": "cross-site"}
            ).status_code
            == 403
        )
        assert (
            phone.post(
                send,
                raw="text=hello",
                rid="r" * 20,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            ).status_code
            == 415
        )
        assert phone.post(send, text, rid="r" * 20, csrf=False).status_code == 403
        assert (
            phone.post(send, text, rid="r" * 20, headers={"X-CSRF-Token": "0" * 64}).status_code
            == 403
        )
        # Messages may carry attached text files (2026-09-30): their bound is 128 KB.
        assert phone.post(send, raw="x" * 140000, rid="r" * 20).status_code == 413
        # Tailscale Serve sets the login header and strips forged ones; it must match pairing.
        assert (
            phone.get(
                "/api/session", headers={"Tailscale-User-Login": "other@example.com"}
            ).status_code
            == 401
        )
        missing = Phone(client, h.app)
        missing.http.cookies = phone.http.cookies
        assert missing.get("/api/session").status_code == 401
        assert events(h.store, h.thread, "user") == []
        assert (
            client.get("/api/remote").json()["devices"][0]["tailnet_login"] == "person@example.com"
        )
    h.store.close()


def test_device_permissions_are_enforced_per_bot_and_capability(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        reader = Phone(client, h.app)
        device = pair(client, headers, reader, [h.bot], caps=["view"])
        session = reader.get("/api/session").json()
        assert [b["id"] for b in session["bots"]] == [h.bot]
        assert [t["id"] for t in session["threads"]] == [h.thread]
        assert session["device"]["capabilities"] == ["view"]
        assert reader.get(f"/api/threads/{h.thread}").status_code == 200
        assert reader.get(f"/api/threads/{h.hidden}").status_code == 404
        assert reader.get("/api/threads/nope").status_code == 404
        refused = reader.post(f"/api/threads/{h.thread}/messages", {"text": "hi"}, rid="a" * 20)
        assert refused.status_code == 403 and refused.json()["code"] == "not_permitted"
        assert reader.post(f"/api/threads/{h.thread}/stop", rid="b" * 20).status_code == 403
        assert (
            reader.post("/api/threads", {"bot_id": h.bot, "text": "x"}, rid="c" * 20).status_code
            == 403
        )
        call = pending_click(client, h)
        card = reader.get(f"/api/threads/{h.thread}/approvals/desktop/{call}").json()
        # PHONEDENY (1.1.72): a phone without Approve is shown the card to refuse it: its version, deny_only, no pc_only.
        assert card["version"] and card["deny_only"] is True and not card["pc_only"], card
        approve = reader.post(
            f"/api/threads/{h.thread}/approvals/desktop/{call}",
            {"approve": True, "version": card["version"]},
            rid="d" * 20,
        )
        assert approve.status_code == 403 and approve.json()["code"] == "not_permitted", approve.text
        # The PC can widen or narrow a phone at any time; it applies to the next request.
        client.post(
            f"/api/remote/devices/{device}",
            json={"bots": [h.bot, h.other], "capabilities": ["send"]},
            headers=headers,
        )
        assert reader.get(f"/api/threads/{h.hidden}").status_code == 200
        assert (
            reader.post(
                f"/api/threads/{h.hidden}/messages", {"text": "hi"}, rid="e" * 20
            ).status_code
            == 200
        )
        bad = client.post(
            f"/api/remote/devices/{device}",
            json={"bots": ["not-a-bot"], "capabilities": ["view"]},
            headers=headers,
        )
        assert bad.status_code == 409
        # Administration does not exist on the phone app at all.
        for path in [
            "/api/remote",
            "/api/remote/pairing",
            "/api/remote/settings",
            "/api/lock",
            "/api/unlock",
            "/api/pick-folder",
            "/api/new-project-folder",  # 1.1.20: a new Documents\Foldmate folder, PC only.
            "/api/recovery/export",
            "/api/storage/reclaim",
            "/api/bots",
            f"/api/bots/{h.bot}/access",
            f"/api/threads/{h.thread}/delete",
            f"/api/threads/{h.thread}/export",
            f"/api/threads/{h.thread}/desktop-approvals/{call}",
            "/api/state",
        ]:
            assert reader.get(path).status_code in {404, 405}, path
            assert reader.post(path, {"confirm": True}, rid="f" * 20).status_code in {404, 405}, (
                path
            )
        # 1.1.8 (the owner's OK, remote_control.py): loading a model and a chat's approval mode
        # are on the phone now, under Send (this phone has it here; this host has no model
        # controls, so the model routes answer their keyed refusal). Without Send they're refused:
        # tests/security/test_remote_control_540.py.
        assert reader.get("/api/models").json()["code"] == "controls_off"
        load = reader.post("/api/model/load", {"model": "a" * 64}, rid="reader-send-only-0001")
        assert load.status_code == 409 and load.json()["code"] == "controls_off"
        # W623 (the owner's OK, 2026-11-04): raising the mode needs Approve actions too, so this
        # send-only phone is refused (tests/security/test_phone_mode_raise_w623.py).
        mode = reader.post(
            f"/api/threads/{h.thread}/approval-mode", {"mode": "auto"}, rid="reader-send-only-0002"
        )
        assert mode.status_code == 403 and mode.json()["code"] == "not_permitted", mode.text
    h.store.close()


# ---- reliability: request IDs, disconnects, reconnects and concurrency --------------


def test_duplicate_sends_and_approvals_run_once(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        pair(client, headers, phone, [h.bot])
        path = f"/api/threads/{h.thread}/messages"
        assert phone.post(path, {"text": "once"}).status_code == 400  # A request ID is required.
        first = phone.post(path, {"text": "once"}, rid="send-0001-aaaa-bbbb")
        assert first.status_code == 200 and first.json()["started"] is True
        repeat = phone.post(path, {"text": "once"}, rid="send-0001-aaaa-bbbb")
        assert repeat.status_code == 200 and repeat.json()["repeated"] is True
        assert phone.post(path, {"text": "different"}, rid="send-0001-aaaa-bbbb").status_code == 409
        wait_for(client, lambda: events(h.store, h.thread, "assistant"))
        assert [e["text"] for e in events(h.store, h.thread, "user")] == ["once"]
        status = phone.get("/api/requests/send-0001-aaaa-bbbb").json()
        assert status["known"] and status["state"] == "done" and status["response"]["started"]
        # Request records keep a digest, never the message.
        assert "once" not in json.dumps(h.remote.data["requests"])
        wait_for(
            client, lambda: not h.app.state.jobs.get(h.thread) or h.app.state.jobs[h.thread].done()
        )
        call = pending_click(client, h)
        card = phone.get(f"/api/threads/{h.thread}/approvals/desktop/{call}").json()
        decide = f"/api/threads/{h.thread}/approvals/desktop/{call}"
        body = {"approve": True, "version": card["version"]}
        assert phone.post(decide, body, rid="decide-0001-aaaa").json()["outcome"] == "returned"
        assert phone.post(decide, body, rid="decide-0001-aaaa").json()["repeated"] is True
        assert phone.post(decide, body, rid="decide-0002-bbbb").status_code == 409
        assert [c["op"] for c in h.calls].count("click") == 1
        notes = [e["text"] for e in events(h.store, h.thread, "decision") if e.get("remote")]
        assert notes == ["Approved from the paired phone “Test phone”."]
    h.store.close()


def test_changed_expired_or_other_device_approvals_are_rejected(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        pair(client, headers, phone, [h.bot])
        other = Phone(client, h.app)
        pair(client, headers, other, [h.bot], name="Second phone")
        call = pending_click(client, h)
        path = f"/api/threads/{h.thread}/approvals/desktop/{call}"
        card = phone.get(path).json()
        assert card["summary"].startswith("Click Button “Sign in”") and card["version"]
        stolen = other.post(
            path, {"approve": True, "version": card["version"]}, rid="steal-0001-aaaaa"
        )
        assert stolen.status_code == 409 and stolen.json()["code"] == "approval_changed"
        # The screen changed after the phone showed the card: the action is no longer the same.
        changed = json.loads(json.dumps(OBSERVED))
        changed["elements"][1]["name"] = "Delete account"
        h.desktop.observed[h.thread] = changed | {"expires": 9e12}
        stale = phone.post(
            path, {"approve": True, "version": card["version"]}, rid="stale-0001-aaaaa"
        )
        assert stale.status_code == 409 and stale.json()["code"] == "approval_changed"
        assert "click" not in [c["op"] for c in h.calls]
        with h.store.db() as db:
            db.execute("UPDATE calls SET expires=? WHERE id=?", (time.time() - 1, call))
        assert phone.get(path).status_code == 409
        # 1.1.10: PC commands are approvable on the phone (Approve actions); the card shows the exact text.
        command = client.portal.call(
            h.manager.router.dispatch, h.thread, COMMAND, {"command": "Get-Date"}
        )["call_id"]
        card = phone.get(f"/api/threads/{h.thread}/approvals/desktop/{command}").json()
        assert card["text"] == "Get-Date" and not card["pc_only"] and card["version"]
        stale = phone.post(
            f"/api/threads/{h.thread}/approvals/desktop/{command}",
            {"approve": True, "version": "0" * 64},
            rid="command-0001-aaaa",
        )
        assert stale.status_code == 409 and stale.json()["code"] == "approval_changed"
        assert h.store.call(h.thread, command)["state"] == "pending"
    h.store.close()


def test_phone_hand_over_card_names_its_tool_and_reason(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        pair(client, headers, phone, [h.bot])
        # Every desktop card carries its known tool name, which the phone words its card by.
        click = pending_click(client, h)
        card = phone.get(f"/api/threads/{h.thread}/approvals/desktop/{click}").json()
        assert card["tool"] == "desktop_click" and "reason" not in card
        # The person's turn (agentic controls, 2026-10-02): "Your turn: <reason>" on the phone,
        # with the reason as the PC shows it, a direction character named, never raw.
        reason = "Sign in to the bank" + chr(0x202E) + " site"
        stop = client.portal.call(
            h.manager.router.dispatch, h.thread, "desktop_hand_over", {"reason": reason}
        )["call_id"]
        path = f"/api/threads/{h.thread}/approvals/desktop/{stop}"
        card = phone.get(path).json()
        assert card["tool"] == "desktop_hand_over" and card["version"] and not card["pc_only"]
        assert card["reason"] == "Sign in to the bank⟦U+202E⟧ site"
        # W609: the look shows a password field (pending_click's), so the card names the step.
        assert card["summary"] == card["hand_over"]["title"] == "Sign in"
        # Stop (deny) leaves the task waiting for the person.
        body = {"approve": False, "version": card["version"]}
        assert phone.post(path, body, rid="hand-0001-aaaa-bbbb").json()["outcome"] == "denied"
        notices = [e["text"] for e in events(h.store, h.thread, "notice")]
        assert "Stopped: the step wasn't handed back, so the task waits for you." in notices
        assert phone.get(f"{path}/outcome").json() == {"outcome": "denied"}
        # Done, continue (approve) hands the step back; nothing was read or used on the PC.
        done = client.portal.call(
            h.manager.router.dispatch, h.thread, "desktop_hand_over", {"reason": "Pay the bill"}
        )["call_id"]
        path = f"/api/threads/{h.thread}/approvals/desktop/{done}"
        card = phone.get(path).json()
        body = {"approve": True, "version": card["version"]}
        assert phone.post(path, body, rid="hand-0002-aaaa-bbbb").json()["outcome"] == "returned"
        assert h.calls == []
        # The poll says when the turn acts on the PC, for the phone's "Using your PC".
        h.desktop.activity.clear()
        assert phone.get(f"/api/threads/{h.thread}").json()["desktop_acting"] is False
        h.desktop.activity[h.thread] = time.monotonic()  # An action just ran.
        assert phone.get(f"/api/threads/{h.thread}").json()["desktop_acting"] is True
    h.store.close()


def test_phone_may_approve_a_clipboard_read_and_write(tmp_path):
    """1.1.10: a clipboard read is approved on the phone like a write; each card shows its own text."""
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        pair(client, headers, phone, [h.bot])
        read = client.portal.call(
            h.manager.router.dispatch, h.thread, "desktop_clipboard", {"action": "read"}
        )["call_id"]
        card = phone.get(f"/api/threads/{h.thread}/approvals/desktop/{read}").json()
        assert card["tool"] == "desktop_clipboard" and card["version"] and not card["pc_only"]
        write = client.portal.call(
            h.manager.router.dispatch,
            h.thread,
            "desktop_clipboard",
            {"action": "write", "text": "Meeting moved to 3pm"},
        )["call_id"]
        card = phone.get(f"/api/threads/{h.thread}/approvals/desktop/{write}").json()
        assert card["text"] == "Meeting moved to 3pm" and card["version"] and not card["pc_only"]
    h.store.close()


def test_phone_card_shows_where_a_desktop_action_points(tmp_path):
    from bot_shell.remote_web import pointed

    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        pair(client, headers, phone, [h.bot])
        call = pending_click(client, h)
        # Agentic item 15 (2026-10-02): the latest screenshot's id, size and the target's box.
        shot = {"id": "a" * 32, "region": [0, 0, 800, 600], "size": [800, 600]}
        h.desktop.observed[h.thread] = OBSERVED | {"expires": 9e12, "shot": shot}
        card = phone.get(f"/api/threads/{h.thread}/approvals/desktop/{call}").json()
        assert card["screen"]["id"] == "a" * 32 and card["screen"]["size"] == [800, 600]
        assert len(card["screen"]["boxes"]) == 1 and len(card["screen"]["boxes"][0]) == 4
        assert card["version"]
    h.store.close()
    # Only that shape reaches the phone: numbers, a hex id, at most two boxes.
    good = {"id": "b" * 32, "size": [10, 10], "boxes": [[1, 1, 5, 5]]}
    assert pointed(good) == {"id": "b" * 32, "size": [10.0, 10.0], "boxes": [[1.0, 1.0, 5.0, 5.0]]}
    assert pointed(good | {"id": "../x"}) is None
    assert pointed(good | {"size": [0, 10]}) is None
    assert pointed(good | {"boxes": [[1, 1, 5, "5"]]}) is None
    assert pointed(good | {"boxes": [[1, 1, 5, 5]] * 3}) is None
    # Finite numbers only (JSON has no NaN or inf), and no inside-out boxes (deploy 94).
    assert pointed(good | {"boxes": [[1, 1, float("nan"), 5]]}) is None
    assert pointed(good | {"boxes": [[1, float("-inf"), 5, 5]]}) is None
    assert pointed(good | {"size": [float("inf"), 10]}) is None
    assert pointed(good | {"size": [10, float("nan")]}) is None
    assert pointed(good | {"boxes": [[5, 1, 1, 5]]}) is None
    assert pointed(good | {"boxes": [[1, 5, 5, 1]]}) is None
    assert pointed(None) is None
    # OpenCode's words before an action reach the phone with hidden characters named.
    from bot_shell.remote_web import phone_event

    body = {"tool": "opencode", "status": "pending", "note": "Fix it" + chr(0x202E) + " now"}
    shown = phone_event({"id": 1, "kind": "specialist", "created": 0, "body": body})
    assert shown["body"]["note"] == "Fix it⟦U+202E⟧ now" and body["note"].endswith(" now")


def gated_worker(state):
    async def worker(request):
        if request["op"] == "observe":
            return json.loads(json.dumps(OBSERVED))
        state["entered"].set()
        await state["gate"].wait()
        state["done"].append(request["op"])
        return {"done": request["op"]}

    return worker


def test_phone_disconnect_or_revocation_never_cancels_work_on_the_pc(tmp_path):
    state = {"done": []}
    h = build(tmp_path, worker=gated_worker(state))
    with TestClient(h.app, base_url=ORIGIN) as client:

        async def events_():
            state["entered"], state["gate"] = asyncio.Event(), asyncio.Event()

        client.portal.call(events_)
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        device = pair(client, headers, phone, [h.bot])
        call = pending_click(client, h)
        path = f"/api/threads/{h.thread}/approvals/desktop/{call}"
        version = phone.get(path).json()["version"]
        sent = {
            "Origin": PHONE,
            "Content-Type": "application/json",
            "X-CSRF-Token": phone.csrf,
            "X-Request-Id": "gone-0001-aaaa-bbbb",
        }

        async def disconnect():
            request = asyncio.create_task(
                phone.http.post(
                    path, content=json.dumps({"approve": True, "version": version}), headers=sent
                )
            )
            await state["entered"].wait()
            request.cancel()  # The phone went to sleep mid-request.
            await asyncio.gather(request, return_exceptions=True)
            state["gate"].set()

        client.portal.call(disconnect)
        key = device + ":gone-0001-aaaa-bbbb"
        wait_for(client, lambda: h.remote.data["requests"][key]["state"] == "done")
        assert state["done"] == ["click"]
        record = phone.get("/api/requests/gone-0001-aaaa-bbbb").json()
        assert record["response"]["outcome"] == "returned"
        wait_for(client, lambda: events(h.store, h.thread, "assistant"))  # The turn continued.

        # Revoked while an approved action runs: the action finishes, the phone sees nothing.
        wait_for(client, lambda: h.app.state.jobs[h.thread].done())
        client.portal.call(events_)
        call = pending_click(client, h)
        path = f"/api/threads/{h.thread}/approvals/desktop/{call}"
        version = phone.get(path).json()["version"]
        sent["X-Request-Id"] = "revoked-0001-aaaa"

        async def revoke_midway():
            request = asyncio.create_task(
                phone.http.post(
                    path, content=json.dumps({"approve": True, "version": version}), headers=sent
                )
            )
            await state["entered"].wait()
            h.remote.revoke(device)
            state["gate"].set()
            return await request

        response = client.portal.call(revoke_midway)
        assert response.status_code == 401 and "outcome" not in response.json()
        assert state["done"] == ["click", "click"]
        assert phone.get("/api/session").status_code == 401
    h.store.close()


def test_reconnect_resumes_from_the_cursor_without_replaying(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        pair(client, headers, phone, [h.bot])
        for i in range(150):
            h.store.append(h.thread, "notice", {"text": f"n{i}"})
        tail = phone.get(f"/api/threads/{h.thread}").json()
        assert len(tail["events"]) == 60 and tail["has_older"] is True
        assert tail["events"][-1]["body"]["text"] == "n149"
        older = phone.get(f"/api/threads/{h.thread}?before={tail['events'][0]['id']}").json()
        assert [e["body"]["text"] for e in older["events"]] == [f"n{i}" for i in range(30, 90)]
        first = tail["events"][0]["id"] - 90  # The id of n0.
        page = phone.get(f"/api/threads/{h.thread}?after={first + 9}").json()
        assert len(page["events"]) == 100 and page["more"] is True
        assert page["events"][0]["body"]["text"] == "n10"
        newest = tail["newest"]
        sent = phone.post(
            f"/api/threads/{h.thread}/messages", {"text": "hi"}, rid="reconnect-0001-aa"
        )
        assert sent.json()["started"] is True
        wait_for(client, lambda: events(h.store, h.thread, "assistant"))
        # A fresh page (new connection) keeps the cookie and resumes after its cursor.
        again = Phone(client, h.app)
        again.http.cookies = phone.http.cookies
        again.csrf = again.get("/api/session").json()["csrf"]
        after = again.get(f"/api/threads/{h.thread}?after={newest}").json()
        assert [e["kind"] for e in after["events"]] == ["user", "assistant"]
        assert again.get(f"/api/threads/{h.thread}?after={after['newest']}").json()["events"] == []
        retry = again.post(
            f"/api/threads/{h.thread}/messages", {"text": "hi"}, rid="reconnect-0001-aa"
        )
        assert retry.json()["repeated"] is True
        assert [e["text"] for e in events(h.store, h.thread, "user")] == ["hi"]
        assert (
            again.get(f"/api/threads/{h.thread}?after={after['newest'] + 50}").json()["resync"]
            is True
        )
    h.store.close()


def test_desktop_and_phone_acting_together_reconcile_safely(tmp_path):
    state = {"done": []}
    release = {}

    async def slow(*_args, **_kwargs):
        await release["event"].wait()
        return {"role": "assistant", "content": "ok"}

    h = build(tmp_path, worker=gated_worker(state), complete=slow)
    with TestClient(h.app, base_url=ORIGIN) as client:

        async def events_():
            state["entered"], state["gate"] = asyncio.Event(), asyncio.Event()
            release["event"] = asyncio.Event()

        client.portal.call(events_)
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        pair(client, headers, phone, [h.bot])
        desk = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=h.app), base_url=ORIGIN, cookies=client.cookies
        )
        call = pending_click(client, h)
        path = f"/api/threads/{h.thread}/approvals/desktop/{call}"
        version = phone.get(path).json()["version"]
        phone_headers = {
            "Origin": PHONE,
            "Content-Type": "application/json",
            "X-CSRF-Token": phone.csrf,
            "X-Request-Id": "together-0001-aaaa",
        }

        async def both():
            first = asyncio.create_task(
                phone.http.post(
                    path,
                    content=json.dumps({"approve": True, "version": version}),
                    headers=phone_headers,
                )
            )
            second = asyncio.create_task(
                desk.post(
                    f"/api/threads/{h.thread}/desktop-approvals/{call}",
                    json={"approve": True},
                    headers=headers,
                )
            )
            await asyncio.sleep(0.2)
            state["gate"].set()
            return await asyncio.gather(first, second)

        results = client.portal.call(both)
        assert sorted(r.status_code for r in results) == [200, 409]
        assert state["done"] == ["click"]

        # While the reply is still running, a second sender queues instead of starting a turn.
        async def send_both():
            one = asyncio.create_task(
                phone.http.post(
                    f"/api/threads/{h.thread}/messages",
                    content=json.dumps({"text": "from phone"}),
                    headers=phone_headers | {"X-Request-Id": "together-0002-aaaa"},
                )
            )
            two = asyncio.create_task(
                desk.post(
                    f"/api/threads/{h.thread}/messages", json={"text": "from desk"}, headers=headers
                )
            )
            return [r.json() for r in await asyncio.gather(one, two)]

        sent = client.portal.call(send_both)
        assert all(r["queued"] is True and r["started"] is False for r in sent)
        queue = phone.get(f"/api/threads/{h.thread}").json()["message_queue"]
        assert sorted(item["text"] for item in queue["items"]) == ["from desk", "from phone"]

        async def finish():
            release["event"].set()

        client.portal.call(finish)
        wait_for(client, lambda: len(events(h.store, h.thread, "user")) == 2, 10)
        client.portal.call(desk.aclose)
    h.store.close()


def test_lock_and_recovery_close_the_phone_surface(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        pair(client, headers, phone, [h.bot])
        lifecycle = h.app.state.lifecycle
        lifecycle.closing = True
        try:
            locked = phone.get("/api/session")
            assert locked.status_code == 423 and locked.json()["code"] == "pc_locked"
        finally:
            lifecycle.closing = False
        assert phone.get("/api/session").status_code == 200
        # Changing the Tailscale address is a new boundary: old phone sessions end.
        client.post(
            "/api/remote/settings",
            json={"enabled": True, "origin": "https://pc.tail9999.ts.net"},
            headers=headers,
        )
        moved = Phone(client, h.app, origin="https://pc.tail9999.ts.net")
        moved.http.cookies = phone.http.cookies
        assert moved.get("/api/session").status_code == 401
    h.store.close()


# ---- coding and browser approvals through the same checks ---------------------------


def fake_operations(store, decided):
    async def browser_review(thread, identifier):
        return {
            "intent": {"action": review_action["value"], "url": "https://example.org"},
            "message": "Open a page",
            "csrf": "browser-secret-token",
        }

    async def browser_decide(thread, identifier, data):
        decided.append(("browser", identifier, data["approve"]))

    review_action = {"value": "navigate"}
    coding_kind = {"value": "edit"}

    def coding_review(thread, identifier):
        return {
            "id": identifier,
            "project": "C:/synthetic",
            "session_id": "s",
            "action": {
                "kind": coding_kind["value"],
                "title": "Edit app.py",
                "rawInput": coding_kind.get("raw", {"path": "app.py"}),
                **({"content": coding_kind["content"]} if "content" in coding_kind else {}),
            },
            "expires": 1,
            "message": "Allow once.",
            # OpenCode on this PC (coding_service.review): its cards say so.
            **(
                {
                    "native": True,
                    "message_key": "coding.native_line",
                    "message_values": {"folder": "synthetic"},
                }
                if coding_kind.get("native")
                else {}
            ),
        }

    ops = SimpleNamespace(
        store=store,
        instance_id="i",
        closing=lambda: False,
        recovery_busy=lambda: False,
        track=nullcontext,
        bots=lambda: [{"id": b, "name": b} for b in ("bot",)],
        threads=lambda rows=None: [],
        bot_threads=lambda bots: [],
        thread_data=lambda thread, after: {
            "busy": False,
            "coding_approvals": ["code1"],
            "desktop_approvals": [],
            "domain_approvals": ["dom1"],
            "approval_mode": "ask",
            "message_queue": {"items": [], "paused": False},
            "live_text": "",
            "activity": None,
            "runtime_notice": None,
            "image_ids": [],
        },
        coding_review=coding_review,
        coding_decide=lambda thread, identifier, approve: decided.append(
            ("coding", identifier, approve)
        ),
        browser_review=browser_review,
        browser_decide=browser_decide,
        domain_pending=lambda thread: ["dom1"],
        domain_review=lambda thread, identifier: {
            "connection": "Work notes", "endpoint": "https://notes.example.com/mcp", "tool": "create_note", "arguments": {"title": "Milk"},
        },
        note=lambda thread, text: None,
    )
    return ops, review_action, coding_kind


def test_coding_and_browser_approvals_follow_the_same_binding(tmp_path):
    store = EncryptedStore(tmp_path / "s.enc", AESGCM.generate_key(bit_length=256))
    with store.db() as db:
        db.execute("INSERT INTO bots(id,name,prompt,tools) VALUES ('bot','Bot','','[]')")
    thread = store.create_thread("bot", "t", "g")
    with store.db() as db:
        db.execute("INSERT INTO specialist_handles VALUES ('browser_approval','ap1',?)", (thread,))
    remote = RemoteStore(tmp_path / "r", protect=lambda d: d, unprotect=lambda d: d)
    remote.configure(enabled=True, origin=PHONE)
    offer = remote.create_offer()
    token, claim = remote.claim(offer["code"], "Phone", None)
    remote.decide_claim(
        claim["id"],
        approve=True,
        verification=claim["verification"],
        bots=["bot"],
        capabilities=ALL,
        known_bots={"bot"},
    )
    _state, _claim, session = remote.claim_status(token)
    decided: list = []
    ops, browser_action, coding_kind = fake_operations(store, decided)
    app = create_remote_app(remote, ops)

    async def run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=PHONE,
            cookies={"__Host-lb_remote": session},
        ) as http:
            csrf = (await http.get("/api/session")).json()["csrf"]
            post = {"Origin": PHONE, "Content-Type": "application/json", "X-CSRF-Token": csrf}
            view = (await http.get(f"/api/threads/{thread}")).json()
            assert view["approvals"] == [
                {"kind": "coding", "id": "code1"},
                {"kind": "browser", "id": "ap1"},
                {"kind": "connection", "id": "dom1"},
            ]
            coding = (await http.get(f"/api/threads/{thread}/approvals/coding/code1")).json()
            browser = (await http.get(f"/api/threads/{thread}/approvals/browser/ap1")).json()
            domain = (await http.get(f"/api/threads/{thread}/approvals/connection/dom1")).json()
            assert "browser-secret-token" not in json.dumps(browser)
            # The owner, 2026-12-22: a service's card is answered on the phone too (it said "on the PC").
            assert domain["pc_only"] is None and domain["version"] and '"title": "Milk"' in domain["text"]
            ok = await http.post(
                f"/api/threads/{thread}/approvals/coding/code1",
                content=json.dumps({"approve": True, "version": coding["version"]}),
                headers=post | {"X-Request-Id": "coding-0001-aaaa"},
            )
            assert ok.json() == {"decided": True, "outcome": "approved"}
            # The card changed after the phone read it (another step): its old version is refused.
            browser_action["value"] = "click"
            changed = (await http.get(f"/api/threads/{thread}/approvals/browser/ap1")).json()
            assert changed["version"] and not changed["pc_only"]
            stale = await http.post(
                f"/api/threads/{thread}/approvals/browser/ap1",
                content=json.dumps({"approve": True, "version": browser["version"]}),
                headers=post | {"X-Request-Id": "browser-0001-aaaa"},
            )
            assert stale.status_code == 409 and stale.json()["code"] == "approval_changed"
            browser_action["value"] = "navigate"
            ok = await http.post(
                f"/api/threads/{thread}/approvals/browser/ap1",
                content=json.dumps({"approve": False, "version": browser["version"]}),
                headers=post | {"X-Request-Id": "browser-0002-aaaa"},
            )
            assert ok.json()["outcome"] == "denied"
            # An edit OpenCode sends as a file and a unified diff reads as lines on the phone;
            # anything else with more fields stays the exact JSON.
            patch = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-old\n+new\n"
            coding_kind["raw"] = {"diff": patch, "filepath": "/project/app.py"}
            card = (await http.get(f"/api/threads/{thread}/approvals/coding/code1")).json()
            assert card["text"] == "app.py\n\n" + patch  # Without /project/.
            coding_kind["raw"] = {"diff": patch + "+x \u202e y\n", "filepath": "/project/app.py"}
            card = (await http.get(f"/api/threads/{thread}/approvals/coding/code1")).json()
            assert card["text"].endswith("+x \\u202e y\n") and "\u202e" not in card["text"]
            assert "names another file" not in card["detail"]
            # A diff whose headers name another file says so in the card's plain line.
            elsewhere = "--- a/other.py\n+++ b/other.py\n@@ -1 +1 @@\n-a\n+b\n"
            coding_kind["raw"] = {"diff": elsewhere, "filepath": "/project/app.py"}
            card = (await http.get(f"/api/threads/{thread}/approvals/coding/code1")).json()
            assert "This change also names another file: other.py." in card["detail"]
            coding_kind["raw"] = {"diff": patch, "filepath": "/project/app.py", "extra": 1}
            card = (await http.get(f"/api/threads/{thread}/approvals/coding/code1")).json()
            assert card["text"].startswith("{") and '"extra"' in card["text"]
            # Code-tab audit #3: an edit's diff reaches the phone from the bound record, its
            # hidden characters named; of one too long for the phone it shows the start and says so (2026-12-22).
            coding_kind["content"] = [
                {
                    "type": "diff",
                    "path": "/project/app.py",
                    "oldText": "a\n",
                    "newText": "b \u202e\n",
                },
                {"type": "diff", "path": "/project/new.py", "oldText": None, "newText": "x\n"},
            ]
            card = (await http.get(f"/api/threads/{thread}/approvals/coding/code1")).json()
            assert "shortened" not in card  # Whole: the phone may colour it.
            assert card["changes"] == [
                {"path": "app.py", "oldText": "a\n", "newText": "b ⟦U+202E⟧\n"},
                {"path": "new.py", "oldText": None, "newText": "x\n"},
            ]
            assert card["version"] and not card["pc_only"]
            coding_kind["content"] = [
                {"type": "diff", "path": "/project/app.py", "oldText": "", "newText": "x" * 70_000}
            ]
            card = (await http.get(f"/api/threads/{thread}/approvals/coding/code1")).json()
            assert card["pc_only"] is None and card["version"]
            assert "changes" not in card and card["shortened"] is True  # Shown as written.
            # A file the phone can't show is said on the card, and the size counts hidden characters
            # as named (10,000 marks are about 80,000 characters).
            coding_kind["content"] = [
                {"type": "diff", "path": "/project/app.py", "oldText": "a", "newText": "b"},
                {"type": "diff", "path": 7, "oldText": "a", "newText": "b"},
            ]
            card = (await http.get(f"/api/threads/{thread}/approvals/coding/code1")).json()
            assert card["shortened"] is True and "changes" not in card and card["version"]
            hidden = chr(0x202E) * 10_000
            coding_kind["content"] = [
                {"type": "diff", "path": "/project/app.py", "oldText": "", "newText": hidden}
            ]
            card = (await http.get(f"/api/threads/{thread}/approvals/coding/code1")).json()
            assert card["shortened"] is True and "changes" not in card and card["version"]
            coding_kind.pop("content")
            # Inspector, deploy 85: a command shows whole, every line, outside the folded JSON;
            # hidden characters are escaped, and one too long for the phone shows its start.
            coding_kind["value"] = "execute"
            coding_kind["raw"] = {"command": "npm test\nrm -rf src"}
            card = (await http.get(f"/api/threads/{thread}/approvals/coding/code1")).json()
            assert card["command"] == "npm test\nrm -rf src" and card["technical"] is True
            coding_kind["raw"] = {
                "command": "echo " + "".join(map(chr, (0x202E, 0x2060, 0x061C, 7))) + "x"
            }
            card = (await http.get(f"/api/threads/{thread}/approvals/coding/code1")).json()
            assert all(f"⟦U+{c}⟧" in card["command"] for c in ("202E", "2060", "061C"))
            assert not set(map(chr, (0x202E, 0x2060, 0x061C, 7))) & set(card["command"])
            coding_kind["raw"] = {"command": "x" * 70_000}
            card = (await http.get(f"/api/threads/{thread}/approvals/coding/code1")).json()
            assert card["shortened"] is True and card["version"] and len(card["command"]) == PHONE_TEXT
            coding_kind.pop("raw")
            coding_kind["value"] = "delete"
            card = (await http.get(f"/api/threads/{thread}/approvals/coding/code1")).json()
            # 1.1.10: a delete is approvable on the phone like any other card (Approve actions).
            assert card["version"] and not card["pc_only"]

    asyncio.run(run())
    assert decided == [("coding", "code1", True), ("browser", "ap1", False)]
    store.close()


def test_a_paired_phone_approves_a_native_card_with_its_exact_text(tmp_path):
    """1.1.10: OpenCode on this PC (native) cards are approvable on the phone like PC commands. The card
    shows the exact command, and an answer goes through the same version check as any card."""
    store = EncryptedStore(tmp_path / "s.enc", AESGCM.generate_key(bit_length=256))
    with store.db() as db:
        db.execute("INSERT INTO bots(id,name,prompt,tools) VALUES ('bot','Bot','','[]')")
    thread = store.create_thread("bot", "t", "g")
    remote = RemoteStore(tmp_path / "r", protect=lambda d: d, unprotect=lambda d: d)
    remote.configure(enabled=True, origin=PHONE)
    offer = remote.create_offer()
    token, claim = remote.claim(offer["code"], "Phone", None)
    remote.decide_claim(
        claim["id"],
        approve=True,
        verification=claim["verification"],
        bots=["bot"],
        capabilities=ALL,
        known_bots={"bot"},
    )
    _state, _claim, session = remote.claim_status(token)
    decided: list = []
    ops, _browser_action, coding_kind = fake_operations(store, decided)
    app = create_remote_app(remote, ops)
    url = f"/api/threads/{thread}/approvals/coding/code1"

    async def run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=PHONE,
            cookies={"__Host-lb_remote": session},
        ) as http:
            csrf = (await http.get("/api/session")).json()["csrf"]
            post = {"Origin": PHONE, "Content-Type": "application/json", "X-CSRF-Token": csrf}
            coding_kind["value"] = "execute"
            coding_kind["raw"] = {"command": "npm test"}
            coding_kind["native"] = True
            card = (await http.get(url)).json()
            assert card["version"] and not card["pc_only"]
            assert card["command"] == "npm test"
            assert card["detail_key"] == "coding.native_line"
            assert card["detail_values"] == {"folder": "synthetic"}
            ok = await http.post(
                url,
                content=json.dumps({"approve": True, "version": card["version"]}),
                headers=post | {"X-Request-Id": "coding-0002-aaaa"},
            )
            assert ok.json()["outcome"] == "approved"
            for other in ("read", "search", "fetch", "other", "move", "edit"):
                coding_kind["value"] = other
                assert (await http.get(url)).json()["version"], other

    asyncio.run(run())
    assert decided == [("coding", "code1", True)]
    store.close()


def test_a_long_action_and_a_programs_card_are_approvable(tmp_path):
    """The owner, 2026-12-22 (few safeguards): of a very long action the phone shows the start, says so, and may decide
    it (it went to the PC past 6,000 characters). 1.1.10: a conversation a program started is no longer a reason
    on its own: its cards are approvable on the phone like the others."""
    from bot_shell.native_chat import MARK

    store = EncryptedStore(tmp_path / "s.enc", AESGCM.generate_key(bit_length=256))
    with store.db() as db:
        db.execute("INSERT INTO bots(id,name,prompt,tools) VALUES ('bot','Bot','','[]')")
    thread = store.create_thread("bot", "t", "g")
    remote = RemoteStore(tmp_path / "r", protect=lambda d: d, unprotect=lambda d: d)
    remote.configure(enabled=True, origin=PHONE)
    offer = remote.create_offer()
    token, claim = remote.claim(offer["code"], "Phone", None)
    remote.decide_claim(
        claim["id"],
        approve=True,
        verification=claim["verification"],
        bots=["bot"],
        capabilities=ALL,
        known_bots={"bot"},
    )
    _state, _claim, session = remote.claim_status(token)
    decided: list = []
    ops, _browser_action, coding_kind = fake_operations(store, decided)
    app = create_remote_app(remote, ops)

    async def run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=PHONE,
            cookies={"__Host-lb_remote": session},
        ) as http:
            path = f"/api/threads/{thread}/approvals/coding/code1"
            card = (await http.get(path)).json()
            assert card["pc_only"] is None and "version" in card  # Short: the phone may decide.
            coding_kind["raw"] = {"path": "app.py", "content": "x" * 70_000}
            card = (await http.get(path)).json()
            assert card["pc_only"] is None and "version" in card and card["shortened"] is True
            assert len(card["text"]) == PHONE_TEXT
            coding_kind.pop("raw")
            with store.db() as db:
                db.execute("INSERT INTO shell_meta VALUES (?,?)", (MARK + thread, "{}"))
            card = (await http.get(path)).json()
            assert card["pc_only"] is None and "version" in card  # 1.1.10: approvable, as the others.

    asyncio.run(run())
    assert decided == []
    store.close()


# ---- storage, caching and the installable app ---------------------------------------


def test_sessions_saved_before_idle_sign_out_keep_working(tmp_path):
    clock = Clock()
    path = tmp_path / "remote-access.dpapi"
    remote = RemoteStore(path, protect=lambda d: d, unprotect=lambda d: d, clock=clock)
    remote.configure(enabled=True, origin=PHONE)
    token, claim = remote.claim(remote.create_offer()["code"], "Phone", None)
    remote.decide_claim(
        claim["id"],
        approve=True,
        verification=claim["verification"],
        bots=["b"],
        capabilities=["view"],
        known_bots={"b"},
    )
    session = remote.claim_status(token)[2]
    # An older file: no "used" stamp, paired 20 days ago.
    for saved in remote.data["sessions"].values():
        saved.pop("used")
        saved["created"] -= 20 * 86400
        saved["expires"] -= 20 * 86400
    remote.save()
    reloaded = RemoteStore(path, protect=lambda d: d, unprotect=lambda d: d, clock=clock)
    assert reloaded.authenticate(session, None) is not None
    clock.now += 11 * 86400  # Past its 30-day cap.
    assert reloaded.authenticate(session, None) is None


def test_trust_file_holds_only_hashes_and_unreadable_files_fail_closed(tmp_path):
    remote = RemoteStore(
        tmp_path / "remote-access.dpapi", protect=lambda d: d[::-1], unprotect=lambda d: d[::-1]
    )
    remote.configure(enabled=True, origin=PHONE)
    offer = remote.create_offer()
    token, claim = remote.claim(offer["code"], "Phone", None)
    remote.decide_claim(
        claim["id"],
        approve=True,
        verification=claim["verification"],
        bots=["b"],
        capabilities=["view"],
        known_bots={"b"},
    )
    _state, _claim, session = remote.claim_status(token)
    saved = (tmp_path / "remote-access.dpapi").read_bytes()[::-1].decode()
    assert (
        session not in saved and offer["code"].replace("-", "") not in saved and token not in saved
    )
    reloaded = RemoteStore(
        tmp_path / "remote-access.dpapi", protect=lambda d: d[::-1], unprotect=lambda d: d[::-1]
    )
    assert reloaded.authenticate(session, None)["name"] == "Phone"
    (tmp_path / "remote-access.dpapi").write_bytes(b"not a trust file")
    broken = RemoteStore(tmp_path / "remote-access.dpapi")
    assert broken.load_error and broken.enabled is False
    assert broken.authenticate(session, None) is None
    with pytest.raises(StateError):
        broken.configure(enabled=True, origin=PHONE)
    broken.reset()
    assert (tmp_path / "remote-access.unreadable").read_bytes() == b"not a trust file"
    assert broken.load_error is None and broken.devices() == []


@pytest.mark.skipif(os.name != "nt", reason="Windows DPAPI")
def test_trust_file_is_windows_user_protected(tmp_path):
    remote = RemoteStore(tmp_path / "remote-access.dpapi")
    remote.configure(enabled=True, origin=PHONE)
    raw = (tmp_path / "remote-access.dpapi").read_bytes()
    assert b"ts.net" not in raw and b"secret" not in raw
    assert RemoteStore(tmp_path / "remote-access.dpapi").origin == PHONE


def png_size(data: bytes) -> tuple[int, int]:
    assert data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR"
    return struct.unpack(">II", data[16:24])


def test_phone_app_caches_nothing_and_registers_no_service_worker(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        for path in FILES:
            response = phone.get(path)
            assert response.status_code == 200, path
            assert response.headers["cache-control"] == "no-store"
            assert "worker-src 'none'" in response.headers["content-security-policy"]
            assert response.headers["connection"] == "close"
        pair(client, headers, phone, [h.bot])
        for path in ["/api/session", f"/api/threads/{h.thread}"]:
            assert phone.get(path).headers["cache-control"] == "no-store"
    h.store.close()
    for name in ["phone.js", "phone.html", "remote-panel.js"]:
        text = (UI / name).read_text(encoding="utf-8")
        for forbidden in [
            "serviceWorker",
            "caches.",
            "localStorage",
            "sessionStorage",
            "indexedDB",
            "innerHTML",
            "eval(",
        ]:
            assert forbidden not in text, (name, forbidden)
    manifest = json.loads((UI / "manifest.webmanifest").read_text(encoding="utf-8"))
    assert manifest["display"] == "standalone" and manifest["start_url"] == "/"
    assert "serviceworker" not in json.dumps(manifest).lower()
    for icon in manifest["icons"]:
        size = int(icon["sizes"].split("x")[0])
        assert png_size((UI / icon["src"].lstrip("/")).read_bytes()) == (size, size)
    assert png_size((UI / "apple-touch-icon.png").read_bytes()) == (180, 180)
