"""1.1.34: the update that got stuck (the owner, 2026-11-13: "The update couldn't be saved" after downloading
846 MB "a few times", and "a hidden janky dialog box beneath the window").

What happened in 1.1.31 to 1.1.33: "Restart to update" started the installer; a minute later Foldmate asked "Close
it now?" in a Windows box of its own because work was running; the box sat behind the app window, the installer
gave up after 90 s, and a new download then failed at its very end because the first installer still ran from the
file it was to replace.

Checked here, with synthetic keys and files; nothing is executed or fetched:
- an installer already downloaded and whole is the download (at a check, and at Download): nothing is fetched again;
- a file held open says so, a full drive says so before the download, and each has its own sentence;
- "Restart to update" never starts a second installer beside a running one;
- when work is running, the restart route answers ``{"ask": "busy"}`` for the sheet and starts nothing;
  ``force`` restarts, ``when_idle`` waits for the work and then restarts, ``when_idle: false`` stops waiting;
- the tray's close-for-setup shows no Windows box when this host's own update asks;
- the installer's wait keeps an older Foldmate's question in front (quit_signal.close's nudge).
"""

from __future__ import annotations

import asyncio
import errno
import shutil
import sys
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from bot_shell import quit_signal, tray, updates, updates_web
from tests.security.test_updates_installer import SETUP, packaged, with_installer

NAME = "Foldmate-Setup-2026.10.15.exe"


async def test_a_check_finds_the_installer_already_downloaded(tmp_path):
    key, channel, updater, home = packaged(tmp_path)
    with_installer(channel, key)
    await updater.check()
    assert (await updater.download())["state"] == "ready"
    # Foldmate is opened again: a new Updater, the same folder. Its check is ready at once.
    again = updates.Updater(updater.root, home, current="2026.09.30", packaged=True)
    (channel / NAME).unlink()  # Nothing can be fetched now.
    view = await again.check()
    assert view["state"] == "ready" and view["restart"] is True
    assert again.ready_installer is not None and again.ready_installer["name"] == NAME


async def test_download_uses_the_whole_installer_that_is_already_here(tmp_path):
    key, channel, updater, home = packaged(tmp_path)
    with_installer(channel, key)
    assert (await updater.check())["state"] == "available"
    (home / "updates").mkdir(parents=True, exist_ok=True)
    (home / "updates" / NAME).write_bytes(SETUP)  # From an earlier try.
    (channel / NAME).unlink()
    view = await updater.download()
    assert view["state"] == "ready" and not list((home / "updates").glob("*.part"))


async def test_a_file_that_is_not_the_signed_installer_is_fetched_again(tmp_path):
    key, channel, updater, home = packaged(tmp_path)
    with_installer(channel, key)
    await updater.check()
    (home / "updates").mkdir(parents=True, exist_ok=True)
    (home / "updates" / NAME).write_bytes(SETUP[:-1] + b"!")  # Same size, other bytes.
    assert (await updater.check())["state"] == "available"  # Not taken for the download.
    view = await updater.download()
    assert view["state"] == "ready" and (home / "updates" / NAME).read_bytes() == SETUP


@pytest.mark.skipif(sys.platform != "win32", reason="Windows refuses to replace a file held open")
async def test_a_file_held_open_says_so(tmp_path):
    key, channel, updater, home = packaged(tmp_path)
    with_installer(channel, key)
    await updater.check()
    (home / "updates").mkdir(parents=True, exist_ok=True)
    held = home / "updates" / NAME
    held.write_bytes(b"an older try's file, still running")
    with held.open("rb"):  # As a running installer holds its own file.
        failed = await updater.download()
    assert failed["state"] == "error" and failed["error"] == updates.IN_USE
    assert not list((home / "updates").glob("*.part"))
    assert (await updater.download())["state"] == "ready"  # Once it has ended.


async def test_a_full_drive_is_said_before_anything_is_fetched(tmp_path, monkeypatch):
    key, channel, updater, home = packaged(tmp_path)
    with_installer(channel, key)
    await updater.check()
    usage = shutil.disk_usage(tmp_path)
    monkeypatch.setattr(updates.shutil, "disk_usage", lambda _path: usage._replace(free=1024))
    failed = await updater.download()
    assert failed["state"] == "error" and failed["error"] == updates.NO_ROOM
    assert not list((home / "updates").glob("Foldmate-Setup-*"))
    monkeypatch.setattr(updates.shutil, "disk_usage", lambda _path: usage)
    assert (await updater.download())["state"] == "ready"


def test_why_a_download_could_not_be_written():
    assert updates.save_failure(OSError(errno.ENOSPC, "full")) == updates.NO_ROOM
    assert updates.save_failure(PermissionError(errno.EACCES, "held")) == updates.IN_USE
    sharing = OSError(errno.EACCES, "sharing")
    sharing.winerror = 32
    assert updates.save_failure(sharing) == updates.IN_USE
    assert updates.save_failure(OSError(errno.EIO, "other")) == updates.NOT_SAVED


class Running:
    """An installer process: running until ``ended``."""

    pid = 4242

    def __init__(self) -> None:
        self.ended = False

    def poll(self):
        return 0 if self.ended else None

    def wait(self):
        while not self.ended:
            import time

            time.sleep(0.01)
        return 0


async def test_restart_never_starts_a_second_installer_beside_a_running_one(tmp_path):
    key, channel, updater, home = packaged(tmp_path)
    with_installer(channel, key)
    await updater.check()
    await updater.download()
    process, started = Running(), []

    def spawn(args, **_options):
        started.append(args)
        return process if len(started) == 1 else None

    assert updater.restart(spawn=spawn)["state"] == "restarting"
    count = len(started)
    updater.state = {"state": "ready"}  # As after a page reload that read an older state.
    assert updater.restart(spawn=spawn)["state"] == "restarting"
    assert len(started) == count  # The same installer goes on; nothing new was started.
    process.ended = True
    for _ in range(200):
        if updater.installing is None:
            break
        await asyncio.sleep(0.01)
    assert updater.installing is None and updater.state["state"] == "ready"
    assert updater.state["note_code"] == "not_installed"


def routes(tmp_path, monkeypatch, working):
    key, channel, updater, home = packaged(tmp_path)
    with_installer(channel, key)
    app = FastAPI()
    monkeypatch.setattr(updates_web, "IDLE_POLL", 0.02)

    async def busy() -> bool:
        return working["now"]

    checker = updates_web.install(app, updater.root, home, authorize=lambda request: None, busy=busy)
    live = checker.updater
    live.current, live.packaged = "2026.09.30", True
    restarts = []

    def restart(*_args, **_kwargs):
        restarts.append(dict(live.state))
        live.waiting = False
        live.state = {"state": "restarting"}
        return live.view()

    monkeypatch.setattr(live, "restart", restart)
    return app, live, restarts


def test_the_restart_route_asks_in_the_sheet_when_work_is_running(tmp_path, monkeypatch):
    working = {"now": True}
    app, live, restarts = routes(tmp_path, monkeypatch, working)
    assert app.state.updater is live
    with TestClient(app) as client:
        assert client.post("/api/updates/check", json={}).json()["state"] == "available"
        assert client.post("/api/updates/download", json={}).json()["state"] == "ready"
        asked = client.post("/api/updates/restart", json={})
        assert asked.status_code == 200 and asked.json()["ask"] == "busy"
        assert asked.json()["state"] == "ready" and restarts == []  # Nothing started, nothing stopped.
        forced = client.post("/api/updates/restart", json={"force": True})
        assert forced.json()["state"] == "restarting" and len(restarts) == 1


def test_idle_work_restarts_without_a_question(tmp_path, monkeypatch):
    app, live, restarts = routes(tmp_path, monkeypatch, {"now": False})
    with TestClient(app) as client:
        client.post("/api/updates/check", json={})
        client.post("/api/updates/download", json={})
        done = client.post("/api/updates/restart")  # No body, as 1.1.33's page sent it.
        assert done.json()["state"] == "restarting" and "ask" not in done.json() and len(restarts) == 1


def test_when_it_finishes_waits_for_the_work_then_restarts(tmp_path, monkeypatch):
    import time

    working = {"now": True}
    app, live, restarts = routes(tmp_path, monkeypatch, working)
    with TestClient(app) as client:
        client.post("/api/updates/check", json={})
        client.post("/api/updates/download", json={})
        waiting = client.post("/api/updates/restart", json={"when_idle": True}).json()
        assert waiting["state"] == "ready" and waiting["waiting"] is True and restarts == []
        time.sleep(0.2)
        assert restarts == [] and client.get("/api/updates").json()["waiting"] is True  # Still working.
        working["now"] = False
        for _ in range(200):
            if restarts:
                break
            time.sleep(0.02)
        assert len(restarts) == 1 and client.get("/api/updates").json()["state"] == "restarting"


def test_dont_wait_stops_the_wait(tmp_path, monkeypatch):
    import time

    working = {"now": True}
    app, live, restarts = routes(tmp_path, monkeypatch, working)
    with TestClient(app) as client:
        client.post("/api/updates/check", json={})
        client.post("/api/updates/download", json={})
        assert client.post("/api/updates/restart", json={"when_idle": True}).json()["waiting"] is True
        stopped = client.post("/api/updates/restart", json={"when_idle": False}).json()
        assert stopped["state"] == "ready" and "waiting" not in stopped
        working["now"] = False
        time.sleep(0.2)
        assert restarts == []  # The work ended; nothing restarts by itself any more.


def test_this_hosts_own_update_closes_without_a_windows_box(monkeypatch):
    asked, called = [], []
    monkeypatch.setattr(tray, "confirm_exit", lambda text=tray.EXIT_QUESTION: asked.append(text) or False)
    monkeypatch.setattr(tray, "host_call", lambda app, name, timeout, *args: called.append(name) or True)
    monkeypatch.setattr(tray, "close_app_windows", lambda path: 0)
    monkeypatch.setattr(tray, "window_path", lambda: "")
    app = SimpleNamespace(state=SimpleNamespace(updater=SimpleNamespace(state={"state": "restarting"})))
    assert tray.own_update(app) is True
    assert tray.exit_for_setup(app) is None  # Closing: the person answered in the update sheet.
    assert asked == [] and called == ["lock"]  # No box, and not even the busy question.
    # An installer opened by hand, with work running: the box, as before; "No" keeps Foldmate.
    app.state.updater.state = {"state": "ready"}
    called.clear()
    assert tray.own_update(app) is False
    assert tray.exit_for_setup(app) == tray.SETUP_KEPT
    assert asked == [tray.SETUP_QUESTION] and called == ["busy"]
    assert tray.own_update(SimpleNamespace(state=SimpleNamespace())) is False  # A host without updates.


def test_the_installers_wait_keeps_an_older_question_in_front(tmp_path, monkeypatch):
    now, nudges, sleeps = [0.0], [], []
    monkeypatch.setattr(quit_signal, "running", lambda home: now[0] < 7)
    monkeypatch.setattr(quit_signal, "request", lambda home: True)

    def sleep(seconds):
        sleeps.append(seconds)
        now[0] += 0.5

    assert quit_signal.close(tmp_path, sleep=sleep, clock=lambda: now[0], nudge=lambda: nudges.append(now[0])) is True
    assert 2 <= len(nudges) <= 4 and nudges[0] >= 2  # About every two seconds while it waits.
    # A nudge that fails never ends the wait; without one, nothing changes.
    now[0] = 0.0

    def broken():
        raise OSError("no windows here")

    assert quit_signal.close(tmp_path, sleep=sleep, clock=lambda: now[0], nudge=broken) is True
    now[0] = 0.0
    assert quit_signal.close(tmp_path, sleep=sleep, clock=lambda: now[0]) is True


def test_raise_questions_touches_nothing_when_foldmate_is_not_running(tmp_path):
    assert quit_signal.raise_questions(tmp_path, find=lambda folder: set()) == 0
