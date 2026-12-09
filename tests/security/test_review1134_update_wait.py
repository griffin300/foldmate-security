"""Review 1134 findings B1134-01, B1134-03 and B1134-12: "Restart when it finishes" in the updater.

- B1134-01: a work-status probe that raises counts as busy: the wait goes on, and an immediate restart asks.
- B1134-03: a second wait request while the wait runs joins it and never cancels it.
- B1134-12: a deferred restart that raises UpdateError is reported in the status the update window reads.

The installer is a recorder (routes() in test_update_stuck_c3); nothing is downloaded, installed or restarted.
"""

import time

from fastapi.testclient import TestClient

from bot_shell import updates
from tests.security.test_update_stuck_c3 import routes


class Work(dict):
    """routes()'s work flag: reading "now" fails while ``failing`` is set (the status check breaks)."""

    failing = False

    def __getitem__(self, key):
        if self.failing:
            raise RuntimeError("synthetic status failure")
        return super().__getitem__(key)


def _wait_until(predicate, attempts=200, pause=0.02):
    for _ in range(attempts):
        if predicate():
            return True
        time.sleep(pause)
    return False


def test_b1134_01_a_failed_busy_probe_keeps_the_wait_going(tmp_path, monkeypatch):
    work = Work(now=True)
    app, _live, restarts = routes(tmp_path, monkeypatch, work)
    with TestClient(app) as client:
        client.post("/api/updates/check", json={})
        client.post("/api/updates/download", json={})
        assert client.post("/api/updates/restart", json={"when_idle": True}).json()["waiting"] is True
        work.failing = True  # The status check now raises; the work is still running.
        time.sleep(0.3)  # Several polls go by.
        assert restarts == []
        assert client.get("/api/updates").json()["waiting"] is True
        work.failing = False
        time.sleep(0.1)
        assert restarts == []  # Still busy after the probe recovers.
        work["now"] = False  # The work has finished.
        assert _wait_until(lambda: len(restarts) == 1)


def test_b1134_01_a_failed_busy_probe_asks_before_an_immediate_restart(tmp_path, monkeypatch):
    work = Work(now=True)
    work.failing = True
    app, _live, restarts = routes(tmp_path, monkeypatch, work)
    with TestClient(app) as client:
        client.post("/api/updates/check", json={})
        client.post("/api/updates/download", json={})
        asked = client.post("/api/updates/restart", json={})
        assert asked.status_code == 200 and asked.json()["ask"] == "busy"
        assert asked.json()["state"] == "ready" and restarts == []


def test_b1134_03_a_second_wait_request_joins_the_wait(tmp_path, monkeypatch):
    work = Work(now=True)
    app, _live, restarts = routes(tmp_path, monkeypatch, work)
    with TestClient(app) as client:
        client.post("/api/updates/check", json={})
        client.post("/api/updates/download", json={})
        assert client.post("/api/updates/restart", json={"when_idle": True}).json()["waiting"] is True
        assert client.post("/api/updates/restart", json={"when_idle": True}).json()["waiting"] is True
        time.sleep(0.1)  # The first wait's cleanup, had it run, would have cleared the second one.
        assert client.get("/api/updates").json()["waiting"] is True
        assert restarts == []
        work["now"] = False
        assert _wait_until(lambda: len(restarts) == 1)
        assert len(restarts) == 1


def test_b1134_12_a_failed_deferred_restart_is_in_the_status(tmp_path, monkeypatch):
    work = Work(now=True)
    app, live, _restarts = routes(tmp_path, monkeypatch, work)
    attempted = []

    def fail(*_args, **_kwargs):
        attempted.append(True)
        raise updates.UpdateError("Synthetic installer could not start")

    monkeypatch.setattr(live, "restart", fail)
    with TestClient(app) as client:
        client.post("/api/updates/check", json={})
        client.post("/api/updates/download", json={})
        assert client.post("/api/updates/restart", json={"when_idle": True}).json()["waiting"] is True
        work["now"] = False
        assert _wait_until(lambda: bool(attempted))
        assert _wait_until(lambda: not client.get("/api/updates").json().get("waiting", False))
        status = client.get("/api/updates").json()
        assert status["state"] == "error"
        assert status["error"] == "Synthetic installer could not start"
        assert "waiting" not in status
