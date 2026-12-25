"""Undo a coding turn's changes from the paired phone (bot_shell/code_undo_phone.py).

The PC's real review and undo (code_undo_web.install) behind the real phone app, with a
synthetic encrypted store, a temporary project folder and a paired test phone. No container,
model or real profile.
"""

from __future__ import annotations

import asyncio
import json
from contextlib import nullcontext
from types import SimpleNamespace

import httpx
from fastapi import FastAPI

from bot_shell import code_undo_phone, code_undo_web
from bot_shell.remote_access import RemoteStore
from bot_shell.remote_web import create_remote_app
from bot_shell.store import StateError
from tests.security.test_code_undo import edit, fixture

PHONE = "https://pc.tail1234.ts.net"
ALL = ["view", "send", "stop", "approve"]
RLO = chr(0x202E)  # A right-to-left override: written by code point, never as the character.


def phone_for(tmp_path, *, files):
    """A real coding service with one finished turn, the phone app in front of it and a paired
    phone. ``files``: (path, before bytes or None, after bytes) for each file the turn changed."""
    store, service, _, root, thread = fixture(tmp_path)
    project = service.project(thread)
    event = store.append(thread, "user", {"text": "Change things"})
    for path, before, _after in files:
        target = root / path
        if before is not None:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(before)
        service.undo.capture(thread, event, project, edit("/project/" + path))
    for path, _before, after in files:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(after)
    service.undo.finish(thread, event)
    store.append(thread, "assistant", {"text": "Changed.", "author": "opencode"})
    busy = {"why": None}

    def ready_to_redo(thread):
        if busy["why"]:
            raise StateError(busy["why"])

    async def no_body(request):
        return {}

    undo = code_undo_web.install(
        FastAPI(),
        store,
        service,
        authorize=lambda request: None,
        body=no_body,
        ready_to_redo=ready_to_redo,
        deciding=set(),
    )
    bot = store.thread(thread)["bot_id"]
    ops = SimpleNamespace(
        store=store,
        instance_id="i",
        closing=lambda: False,
        recovery_busy=lambda: False,
        track=nullcontext,
        bots=lambda: [{"id": bot, "name": "Coder"}],
        threads=lambda rows=None: [],
        bot_threads=lambda bots: [],
        thread_data=lambda thread, after: {
            "busy": False,
            "coding_approvals": [],
            "desktop_approvals": [],
            "domain_approvals": [],
            "approval_mode": "ask",
            "message_queue": {"items": [], "paused": False},
            "live_text": "",
            "activity": None,
            "runtime_notice": None,
            "image_ids": [],
            "code_undo": service.undo.summary(thread),
        },
        code_undo_review=undo.review,
        code_undo=undo.perform,
    )
    remote = RemoteStore(tmp_path / "r", protect=lambda d: d, unprotect=lambda d: d)
    remote.configure(enabled=True, origin=PHONE)
    sessions = {}
    for name, caps in (("Test phone", ALL), ("Viewer", ["view", "send"])):
        offer = remote.create_offer()
        token, claim = remote.claim(offer["code"], name, None)
        remote.decide_claim(
            claim["id"],
            approve=True,
            verification=claim["verification"],
            bots=[bot],
            capabilities=caps,
            known_bots={bot},
        )
        sessions[name] = remote.claim_status(token)[2]
    app = create_remote_app(remote, ops)
    return SimpleNamespace(
        store=store,
        service=service,
        root=root,
        thread=thread,
        event=event,
        busy=busy,
        ops=ops,
        app=app,
        sessions=sessions,
    )


def client(case, name="Test phone"):
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=case.app),
        base_url=PHONE,
        cookies={"__Host-lb_remote": case.sessions[name]},
    )


async def headers(http, request_id):
    csrf = (await http.get("/api/session")).json()["csrf"]
    return {
        "Origin": PHONE,
        "Content-Type": "application/json",
        "X-CSRF-Token": csrf,
        "X-Request-Id": request_id,
    }


def notices(case):
    return [e["body"] for e in case.store.events(case.thread) if e["kind"] == "notice"]


def test_the_phone_restores_only_what_it_was_shown_and_names_itself(tmp_path):
    case = phone_for(tmp_path, files=[("a.txt", b"alpha", b"ALPHA")])
    path = f"/api/threads/{case.thread}/code-undo/{case.event}"
    page = case.root / "a.txt"

    async def run():
        async with client(case) as http:
            session = (await http.get("/api/session")).json()
            assert session["features"]["code_undo"] is True
            view = (await http.get(f"/api/threads/{case.thread}")).json()
            assert view["code_undo"] == [
                {"event": case.event, "files": 1, "undone": False, "commands": False}
            ]
            review = (await http.get(path)).json()
            assert review["files"] == [{"path": "a.txt", "action": "restore", "code": "restore"}]
            assert review["pc_only"] is None and review["version"]
            assert str(case.root) not in json.dumps(review) and "reason" not in json.dumps(review)
            assert page.read_bytes() == b"ALPHA"  # Reviewing changes nothing.

            bad = await http.post(
                path,
                content=json.dumps({"confirm": True, "version": "forged"}),
                headers=await headers(http, "undo-0001-forged"),
            )
            assert bad.status_code == 409 and bad.json()["code"] == "approval_changed"
            missing = await http.post(
                path,
                content=json.dumps({"version": review["version"]}),
                headers=await headers(http, "undo-0002-noconf"),
            )
            assert missing.status_code == 400

            page.write_bytes(b"the person's own edit")  # Changed since the review.
            stale = await http.post(
                path,
                content=json.dumps({"confirm": True, "version": review["version"]}),
                headers=await headers(http, "undo-0003-stale-review"),
            )
            assert stale.status_code == 409 and stale.json()["code"] == "approval_changed"
            assert page.read_bytes() == b"the person's own edit"
            page.write_bytes(b"ALPHA")

            case.busy["why"] = "Send or remove the queued messages first"
            queued = await http.post(
                path,
                content=json.dumps({"confirm": True, "version": review["version"]}),
                headers=await headers(http, "undo-0004-queued"),
            )
            assert queued.status_code == 409 and page.read_bytes() == b"ALPHA"
            case.busy["why"] = None
            case.service.active_thread = "another-conversation"
            working = await http.post(
                path,
                content=json.dumps({"confirm": True, "version": review["version"]}),
                headers=await headers(http, "undo-0005-working"),
            )
            assert working.status_code == 409 and "OpenCode is working" in working.text
            case.service.active_thread = None
            assert notices(case) == []

            ok_headers = await headers(http, "undo-0006-done-for-real")
            body = json.dumps({"confirm": True, "version": review["version"]})
            done = await http.post(path, content=body, headers=ok_headers)
            assert done.status_code == 200, done.text
            assert done.json() == {
                "counts": {"restored": 1},
                "files": [{"path": "a.txt", "outcome": "restored", "code": "restore"}],
            }
            assert page.read_bytes() == b"alpha"
            again = await http.post(path, content=body, headers=ok_headers)
            assert again.json()["repeated"] is True and again.json()["counts"] == {"restored": 1}
            [notice] = notices(case)
            assert notice["text"].startswith("Undid this reply's OpenCode changes: restored 1 file.")
            assert notice["text"].endswith("Done from the paired phone “Test phone”.")
            assert notice["remote"] is True and notice["code_undo"] == case.event

        async with client(case, "Viewer") as http:  # May send, may not approve.
            assert (await http.get(path)).status_code == 403
            refused = await http.post(
                path,
                content=json.dumps({"confirm": True, "version": "x"}),
                headers=await headers(http, "undo-0007-viewer"),
            )
            assert refused.status_code == 403

    asyncio.run(run())
    case.store.close()


def test_an_undo_that_deletes_what_the_turn_made_is_done_from_the_phone(tmp_path):
    """The owner, 2026-12-22 (few safeguards): it had to be done on the PC, which the person had left."""
    case = phone_for(tmp_path, files=[("a.txt", b"alpha", b"ALPHA"), ("new.txt", None, b"new")])
    path = f"/api/threads/{case.thread}/code-undo/{case.event}"

    async def run():
        async with client(case) as http:
            review = (await http.get(path)).json()
            assert review["pc_only"] is None
            assert [f["code"] for f in review["files"]] == ["restore", "created"]
            forged = await http.post(
                path,
                content=json.dumps({"confirm": True, "version": "anything"}),
                headers=await headers(http, "undo-0101-delete"),
            )
            assert forged.status_code == 409 and (case.root / "new.txt").read_bytes() == b"new"
            done = await http.post(
                path,
                content=json.dumps({"confirm": True, "version": review["version"]}),
                headers=await headers(http, "undo-0102-delete"),
            )
            assert done.status_code == 200 and done.json()["counts"] == {"restored": 1, "deleted": 1}

    asyncio.run(run())
    assert not (case.root / "new.txt").exists()
    assert (case.root / "a.txt").read_bytes() == b"alpha"
    case.store.close()


def test_hidden_characters_are_named_and_no_pc_path_reaches_the_phone(tmp_path, monkeypatch):
    case = phone_for(tmp_path, files=[(f"{RLO}txt.exe", b"old", b"new")])
    project = case.service.project(case.thread)
    case.service.undo.capture(case.thread, case.event, project, edit("C:/Users/someone/x.txt"))
    path = f"/api/threads/{case.thread}/code-undo/{case.event}"

    async def run():
        async with client(case) as http:
            review = (await http.get(path)).json()
            assert review["files"] == [
                {"path": "⟦U+202E⟧txt.exe", "action": "restore", "code": "restore"},
                {"path": None, "action": "skip", "code": "not_saved"},
            ]
            text = json.dumps(review, ensure_ascii=False)
            assert RLO not in text and "someone" not in text and str(case.root) not in text
            monkeypatch.setattr(code_undo_phone, "PHONE_TEXT", 5)
            monkeypatch.setattr(code_undo_phone, "REVIEW_SECONDS", 0)
            long = (await http.get(path)).json()
            assert long["pc_only"] == "long" and long["files"] == [] and "version" not in long
            refused = await http.post(
                path,
                content=json.dumps({"confirm": True, "version": review.get("version", "x")}),
                headers=await headers(http, "undo-0201-long-review"),
            )
            assert refused.status_code == 403 and refused.json()["code"] == "pc_only"

    asyncio.run(run())
    assert (case.root / f"{RLO}txt.exe").read_bytes() == b"new"
    case.store.close()


def test_a_programs_conversation_is_undone_from_the_phone_too(tmp_path):
    case = phone_for(tmp_path, files=[("a.txt", b"alpha", b"ALPHA")])
    with case.store.db() as db:
        db.execute("INSERT INTO shell_meta VALUES (?,?)", ("api-thread:" + case.thread, "{}"))

    async def run():
        async with client(case) as http:
            path = f"/api/threads/{case.thread}/code-undo/{case.event}"
            review = (await http.get(path)).json()
            assert review["pc_only"] is None and review["version"]  # The person's own phone (2026-12-22).

    asyncio.run(run())
    case.store.close()


def test_reviews_run_one_at_a_time_and_not_in_a_loop(tmp_path, monkeypatch):
    case = phone_for(tmp_path, files=[("a.txt", b"alpha", b"ALPHA")])
    path = f"/api/threads/{case.thread}/code-undo/{case.event}"
    review = case.ops.code_undo_review

    async def run():
        async with client(case) as http:
            assert (await http.get(path)).status_code == 200
            again = await http.get(path)  # Straight away: the PC just read these files.
            assert again.status_code == 409 and again.json()["code"] == "busy"
            monkeypatch.setattr(code_undo_phone, "REVIEW_SECONDS", 0)
            entered, release = asyncio.Event(), asyncio.Event()

            async def slow(*args, **kwargs):
                entered.set()
                await release.wait()
                return await review(*args, **kwargs)

            case.ops.code_undo_review = slow
            first = asyncio.create_task(http.get(path))
            await entered.wait()
            overlapping = await http.get(path)
            assert overlapping.status_code == 409 and overlapping.json()["code"] == "busy"
            confirm = await http.post(
                path,
                content=json.dumps({"confirm": True, "version": "x"}),
                headers=await headers(http, "undo-0301-overlap"),
            )
            assert confirm.status_code == 409 and confirm.json()["code"] == "busy"
            release.set()
            assert (await first).status_code == 200

    asyncio.run(run())
    assert (case.root / "a.txt").read_bytes() == b"ALPHA"
    case.store.close()
