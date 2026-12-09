"""Lead (1.1.21; iOS, after the owner's "my phone and computer cant connect"). The Remote tab's Retry, shown when Remote
access is on and the phone listener isn't running: POST /api/remote/listener/retry starts it now. A port still busy
answers with its reason and the listener stays off; Remote access off starts nothing; local-only lockdown refuses and
the view says lockdown is on (a listener stopped by lockdown isn't a fault). Loopback only, a free port, no network."""

from __future__ import annotations

import socket

from fastapi.testclient import TestClient

from bot_shell import lockdown
from tests.security.test_remote_access import ORIGIN, build, enable, port_listening, unlock


def test_retry_starts_a_listener_that_isnt_running(tmp_path):
    h = build(tmp_path)
    try:
        with TestClient(h.app, base_url=ORIGIN) as client:
            headers = unlock(client)
            retry = lambda: client.post("/api/remote/listener/retry", json={}, headers=headers)  # noqa: E731
            # Remote access off: nothing starts.
            off = retry()
            assert off.status_code == 200 and off.json()["running"] is False and off.json()["lockdown"] is False
            assert not port_listening(h.gateway.port)
            assert enable(client, headers)["running"] is True
            # It stopped, and another program holds its port: Retry says why; the listener stays off.
            client.portal.call(h.gateway.stop)
            holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                holder.bind(("127.0.0.1", h.gateway.port))
                holder.listen(1)
                busy = retry()
                assert busy.status_code == 409 and f"Port {h.gateway.port} is already used" in busy.text
                assert client.get("/api/remote").json()["running"] is False
            finally:
                holder.close()
            # The port is free again: Retry starts it at once.
            started = retry()
            assert started.status_code == 200 and started.json()["running"] is True
            assert port_listening(h.gateway.port)
            # Running already: nothing changes.
            assert retry().json()["running"] is True
            # Local-only lockdown: refused, and the view says so.
            client.portal.call(h.gateway.stop)
            lockdown._active = True
            try:
                refused = retry()
                assert refused.status_code >= 400 and not port_listening(h.gateway.port)
                assert client.get("/api/remote").json()["lockdown"] is True
            finally:
                lockdown._active = False
    finally:
        lockdown._active = False
        h.store.close()
