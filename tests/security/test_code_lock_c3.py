"""A locked Code conversation (C3, the owner 2026-11-12: "if its technically feasible I'd like it an option on code
sessions too").

A Code-tab conversation is an ordinary thread of a coding bot, so the chats' lock (bot_shell/locks.py) is the lock: the
same password, open until Lock now or quit, its title hidden in the Code list, and every route under its own id answers
423 (Locks.refusal in the HTTP middleware; the phone's lock_refusal). These tests check that over the real route table:
every GET route of the real app (with the conversation's, its bot's and its project's ids in every place one goes)
returns nothing of a closed conversation; every route under the conversation's id refuses, POSTs included (no new task,
no OpenCode session, no undo, no approval answer, no project start); the phone too. What the lock does not cover (the
project's own files, its terminal, its preview) is the person's working folder, and the confirmation says so.
Synthetic profile and project folder; no container, no network."""

from __future__ import annotations

import json
import re
import time

from fastapi.testclient import TestClient
from starlette.routing import Route

from bot_shell import locks, opencode_sessions
from bot_shell.store import encode
from bot_shell.web import ORIGIN
from tests.security.test_bot_shell_web import fixture_app, unlock

PASSWORD = "synthetic code words"  # noqa: S105 -- a synthetic test value
CANARY = "CODECANARY"
PROJECT = "p" * 32
# The routes under a conversation's id that a closed one still answers: opening it.
STILL_OPEN = {"/api/threads/{thread}/unlock"}
# Long-lived streams: the middleware refuses them before they start (checked below by their status only).
STREAMS = re.compile(r"/(events|wait|stream)(/|$)")


def code_host(tmp_path):
    app, store, manager = fixture_app(tmp_path)
    project = tmp_path / "site"
    (project / "src").mkdir(parents=True)
    (project / "src" / "main.py").write_text("print('project file')\n", encoding="utf-8")
    bot = store.create_bot("Coder", "", project, {"opencode_prompt"})
    with store.db() as db:
        db.execute("INSERT INTO projects(id,bot_id,root) VALUES (?,?,?)", (PROJECT, bot, str(project)))
    return app, store, bot, project


def seed(client, headers, store, bot) -> str:
    made = client.post("/api/threads", json={"bot_id": bot, "goal": f"{CANARY} goal", "workspace": "code"}, headers=headers)
    thread = made.json()["id"]
    client.post(f"/api/threads/{thread}/rename", json={"title": f"{CANARY} title"}, headers=headers)
    store.append(thread, "user", {"text": f"{CANARY} please fix the login"})
    store.append(thread, "specialist", {"tool": "opencode_prompt", "response": {"status": "returned", "result": {
        "summary": f"{CANARY} summary", "files_changed": [f"/project/{CANARY}.py"]}}})
    with store.db() as db:  # An OpenCode session record and an undo record of this conversation.
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (opencode_sessions.PREFIX + thread, encode(
            {"project": PROJECT, "scope": "own", "session": f"ses_{CANARY}", "state": "saved", "at": time.time()})))
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (f"code-undo:{thread}:2", encode(
            {"event": 2, "thread": thread, "files": [{"path": f"{CANARY}.py"}], "created": time.time()})))
    return thread


def gets(app) -> list[str]:
    return sorted({route.path for route in app.routes if isinstance(route, Route) and "GET" in (route.methods or ())})


def fill(path: str, values: dict[str, str]) -> str | None:
    names = re.findall(r"\{([^}:]+)(?::[^}]+)?\}", path)
    if any(name not in values for name in names):
        return None
    return re.sub(r"\{([^}:]+)(?::[^}]+)?\}", lambda found: values[found.group(1)], path)


def test_a_closed_code_conversation_is_nowhere_in_any_get_route(tmp_path):
    app, store, bot, _project = code_host(tmp_path)
    with TestClient(app, base_url=ORIGIN, raise_server_exceptions=False) as client:
        headers = unlock(client)
        thread = seed(client, headers, store, bot)
        values = {"thread": thread, "bot": bot, "bot_id": bot, "project": PROJECT, "event": "2", "approval": "a" * 32,
                  "identifier": thread, "id": thread}
        assert CANARY in client.get(f"/api/threads/{thread}").text  # The control: open, it is shown.
        assert client.get(f"/api/threads/{thread}/code-undo/2").status_code != 423
        client.post("/api/locks/password", json={"password": PASSWORD}, headers=headers)
        assert client.post(f"/api/threads/{thread}/lock", json={}, headers=headers).status_code == 200
        swept = 0
        for path in gets(app):
            url = fill(path, values)
            if url is None or STREAMS.search(path):
                continue
            for target in (url, f"{url}?thread={thread}&bot={bot}&project={PROJECT}"):
                answer = client.get(target, headers=headers)
                assert CANARY not in answer.text, (path, answer.status_code, answer.text[:300])
                if "{thread}" in path and path not in STILL_OPEN:
                    assert answer.status_code == 423 and answer.json()["code"] == "chat_locked", path
            swept += 1
        assert swept > 100
        listed = next(row for row in client.get("/api/state", headers=headers).json()["threads"] if row["id"] == thread)
        assert listed["title"] == "" and listed["locked"] is True and listed["open"] is False
        assert listed["workspace"] == "code"


def test_no_task_session_undo_approval_or_project_start_runs_in_a_closed_one(tmp_path):
    app, store, bot, project = code_host(tmp_path)
    with TestClient(app, base_url=ORIGIN, raise_server_exceptions=False) as client:
        headers = unlock(client)
        thread = seed(client, headers, store, bot)
        client.post("/api/locks/password", json={"password": PASSWORD}, headers=headers)
        client.post(f"/api/threads/{thread}/lock", json={}, headers=headers)
        before = len(store.events(thread)) if hasattr(store, "events") else None
        posts = sorted({route.path for route in app.routes if isinstance(route, Route) and "POST" in (route.methods or ())
                        and route.path.startswith("/api/threads/{thread}")})
        assert {"/api/threads/{thread}/messages", "/api/threads/{thread}/opencode-session/new",
                "/api/threads/{thread}/code-undo/{event}", "/api/threads/{thread}/coding-approvals/{approval}",
                "/api/threads/{thread}/project/start", "/api/threads/{thread}/project/warm"} <= set(posts)
        values = {"thread": thread, "event": "2", "approval": "a" * 32}
        for path in posts:
            url = fill(path, values | {name: "x" for name in re.findall(r"\{([^}:]+)\}", path) if name not in values})
            answer = client.post(url, json={"text": f"{CANARY} more", "confirm": True}, headers=headers)
            if path in STILL_OPEN:
                continue
            assert answer.status_code == 423 and CANARY not in answer.text, (path, answer.status_code)
        if before is not None:
            assert len(store.events(thread)) == before
        # Opened with the password, it answers again (and Lock now closes it again).
        assert client.post(f"/api/threads/{thread}/unlock", json={"password": PASSWORD}, headers=headers).status_code == 200
        assert CANARY in client.get(f"/api/threads/{thread}", headers=headers).text
        client.post("/api/locks/close", json={}, headers=headers)
        assert client.get(f"/api/threads/{thread}", headers=headers).status_code == 423
        # The project's own files are not hidden by the lock (the confirmation says so): its file search still works.
        assert client.get(f"/api/bots/{bot}/files?q=main", headers=headers).json()["files"] == ["src/main.py"]


def test_a_paired_phone_gets_nothing_of_a_closed_code_conversation(tmp_path):
    from tests.security.test_desktop_control import unlock as host_unlock
    from tests.security.test_remote_access import ALL, Phone, build, enable, pair

    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = host_unlock(client)
        h.store.append(h.thread, "user", {"text": f"{CANARY} on the phone"})
        enable(client, headers)
        phone = Phone(client, h.app)
        pair(client, headers, phone, [h.bot], caps=ALL)
        assert CANARY in phone.get(f"/api/threads/{h.thread}").text  # The control.
        locks.set_password(h.store, PASSWORD)
        client.post(f"/api/threads/{h.thread}/lock", json={}, headers=headers)
        for path in (f"/api/threads/{h.thread}", f"/api/threads/{h.thread}/code-undo/2"):
            answer = phone.get(path)
            assert answer.status_code == 423 and CANARY not in answer.text, path
        listed = phone.get("/api/state").text if phone.get("/api/state").status_code == 200 else ""
        assert CANARY not in listed
    h.store.close()


def test_the_code_tab_offers_lock_conversation_with_its_note():
    from pathlib import Path

    layout = Path("bot_shell/ui/layout.js").read_text(encoding="utf-8")
    assert 'T("locks.lock_conversation","Lock conversation")' in layout
    assert "locks.code_lock_note" in layout and "project's own files" in layout
    app = Path("bot_shell/ui/app.js").read_text(encoding="utf-8")
    assert 'T("locks.locked_conversation","Locked conversation")' in app
    assert json.dumps  # The module is used above.


# ---- the security review's findings (C3 review, 2026-11-12) -----------------------------------------------------------
def test_review_5_a_locked_runs_conversation_shows_nothing_it_did_and_is_never_reused(tmp_path):
    from tests.security import test_code_automations_w703 as w703

    clock = w703.Clock(w703.T0)
    import pytest as _pytest

    patch = _pytest.MonkeyPatch()
    patch.setattr(w703.automations, "now", clock)
    patch.setattr(w703.automations, "ZONE", w703.UTC)
    try:
        store, _, bot, _project, _ = w703.project(tmp_path)
        host = w703.CodeHost(store)
        runner = host.runner(store)
        ident = w703.automations.save(store, w703.code_data(bot))["id"]
        clock.at = w703.T0 + 2 * w703.HOUR + 5
        runner.step()
        ((run, _message, _sent),) = host.sent
        store.append(run, "notice", w703.code_automations.refused("edit", f"src/{CANARY}.py"))
        host.answer(run)
        runner.step()
        assert CANARY in json.dumps(runner.listing())  # The control: open, the run's summary shows.
        locks.set_password(store, PASSWORD)
        locks.lock_chat(store, run)
        shown = runner.listing()[0]["last"]
        assert CANARY not in json.dumps(runner.listing()) and shown["locked"] is True and "code" not in shown
        # A run that couldn't be sent leaves its empty conversation for the next one, unless that is locked.
        clock.at = w703.T0 + 2 * w703.HOUR + 7 * w703.DAY + 5
        host.refuse = w703.StateError("No model is loaded yet.")
        runner.step()
        waiting = w703.automations.record(store, ident)["thread"]
        locks.lock_chat(store, waiting)
        host.refuse = None
        runner.scheduler.run_now(ident)
        runner.step()
        assert host.sent[-1][0] not in (waiting, run)
        store.close()
    finally:
        patch.undo()


def test_review_6_tries_made_at_the_same_time_still_wait(tmp_path, monkeypatch):
    import threading

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from bot_shell.secure_store import EncryptedStore

    store = EncryptedStore(tmp_path / "p" / "state.enc", AESGCM.generate_key(bit_length=256))
    view = locks.Locks(store)
    locks.set_password(store, PASSWORD)
    real = locks.verify
    gate = threading.Barrier(12)

    def slow(store_, password):
        result = real(store_, password)
        time.sleep(0.3)  # The scrypt check takes a while: every try starts before the first one ends.
        return result

    monkeypatch.setattr(locks, "verify", slow)
    answers: list[str] = []

    def guess():
        gate.wait()
        try:
            view.check("wrong words")
        except locks.StateError as exc:
            answers.append(str(exc))

    threads = [threading.Thread(target=guess) for _ in range(12)]
    for each in threads:
        each.start()
    for each in threads:
        each.join()
    assert sum("isn't right" in answer for answer in answers) <= locks.FREE_TRIES
    assert sum("Too many tries" in answer for answer in answers) >= 12 - locks.FREE_TRIES
    store.close()
