"""FOLLOWUP (1.1.60, bot_shell/job_followup.py): a PC command that ends while its conversation is idle goes on by
itself in Approve for me and Full access (the owner, 2026-11-23), says so in Ask every time, and never anywhere else.
Synthetic store, fake model and fake job rows; no PowerShell, no model, no network."""

from __future__ import annotations

import asyncio
import json
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from bot_shell import approval_modes, desktop_service, job_followup
from bot_shell.command_jobs import CommandJob, CommandJobs
from bot_shell.web import ORIGIN
from tests.security.test_command_gates_psfixb import grant_commands, unlock
from tests.security.test_command_gates_psfixb import setup as host_setup

KEY = "a" * 32


def ended(thread, state="completed", **changes):
    now = time.monotonic()
    row = SimpleNamespace(
        owner=(thread, "bot"), state=state, finished=now, created=now - 182.4, noticed=False, revoked=False,
        key=KEY, exit_code=0,
    )
    return SimpleNamespace(**(vars(row) | changes))


@pytest.fixture
def chat(tmp_path):
    store, desktop, manager, app = host_setup(tmp_path)
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        bot, thread = grant_commands(client, headers, store)
        yield SimpleNamespace(store=store, desktop=desktop, manager=manager, client=client, headers=headers,
                              bot=bot, thread=thread)


def said(store, thread, kind):
    with store.db() as db:
        rows = db.execute("SELECT body FROM events WHERE thread_id=? AND kind=? ORDER BY id", (thread, kind)).fetchall()
    return [json.loads(row["body"]) for row in rows]


def wait_for(check, seconds=60.0):  # A busy PC needed more than 10 s for a turn (12-22).
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return True
        time.sleep(0.05)
    return False


# ---- The rules (job_followup.decide) -----------------------------------------------------------------------------
def test_approve_for_me_and_full_access_go_on_and_ask_every_time_only_says_so(chat):
    store, thread = chat.store, chat.thread
    store.append(thread, "user", {"text": "Set up the server and tell me when it's up"})
    for mode, expected in (("auto", "continue"), ("full", "continue"), ("ask", "notice")):
        assert job_followup.decide(store, thread, ended(thread), busy=False, mode=mode, blocked=False) == expected


@pytest.mark.parametrize(
    "changes",
    [
        {"state": "stopped"},
        {"state": "running", "finished": None},
        {"noticed": True},
        {"revoked": True},
    ],
)
def test_a_stopped_running_read_or_revoked_job_never_goes_on(chat, changes):
    store, thread = chat.store, chat.thread
    store.append(thread, "user", {"text": "Run it"})
    row = ended(thread, **changes)
    assert job_followup.decide(store, thread, row, busy=False, mode="full", blocked=False) is None


def test_failed_and_timed_out_jobs_go_on_too(chat):
    store, thread = chat.store, chat.thread
    store.append(thread, "user", {"text": "Run it"})
    for state in ("failed", "timed_out"):
        assert job_followup.decide(store, thread, ended(thread, state), busy=False, mode="full", blocked=False)


def test_busy_blocked_or_switched_off_never_goes_on(chat, monkeypatch):
    store, thread = chat.store, chat.thread
    store.append(thread, "user", {"text": "Run it"})
    assert job_followup.decide(store, thread, ended(thread), busy=True, mode="full", blocked=False) is None
    assert job_followup.decide(store, thread, ended(thread), busy=False, mode="full", blocked=True) is None
    monkeypatch.setenv("FOLDMATE_JOB_FOLLOWUP", "0")
    assert job_followup.decide(store, thread, ended(thread), busy=False, mode="full", blocked=False) is None


@pytest.mark.parametrize("flag", ["phone", "automation", "agent", "program", "camera"])
def test_never_when_the_persons_newest_message_did_not_come_from_this_pc(chat, flag):
    store, thread = chat.store, chat.thread
    store.append(thread, "user", {"text": "Run it", flag: "x"})
    assert job_followup.decide(store, thread, ended(thread), busy=False, mode="full", blocked=False) is None


def test_never_without_a_message_from_the_person(chat):
    assert job_followup.decide(chat.store, chat.thread, ended(chat.thread), busy=False, mode="full", blocked=False) is None


def test_at_most_three_in_a_row_until_the_person_writes_again(chat):
    store, thread = chat.store, chat.thread
    store.append(thread, "user", {"text": "Run it"})
    for _ in range(job_followup.FOLLOWUP_MAX):
        assert job_followup.decide(store, thread, ended(thread), busy=False, mode="full", blocked=False)
        store.append(thread, "user", job_followup.body(ended(thread)))
        store.append(thread, "assistant", {"text": "It's still going."})
    assert job_followup.decide(store, thread, ended(thread), busy=False, mode="full", blocked=False) is None
    store.append(thread, "user", {"text": "Keep going"})
    assert job_followup.decide(store, thread, ended(thread), busy=False, mode="full", blocked=False) == "continue"


def test_the_automatic_message_says_it_isnt_the_person_and_names_the_job():
    row = ended("t", exit_code=3)
    body = job_followup.body(row)
    assert body["auto"] == "job_done" and body["job"] == {"id": KEY, "state": "completed", "exit_code": 3,
                                                          "seconds": 182.4}
    text = body["text"]
    assert "not from the person" in text and KEY in text and "exit code 3" in text
    assert "desktop_command_poll" in text and "after 182.4 s" in text
    assert "exit code" not in job_followup.body(ended("t", exit_code=None))["text"]


def test_the_running_notices():
    assert job_followup.running_notice(0, True) is None
    assert job_followup.running_notice(1, True).key == "notice.job_running_go_on"
    many = job_followup.running_notice(3, False)
    assert many.key == "notice.jobs_running_ask" and "3 PC commands" in many.text


# ---- The job board's hook (command_jobs.py) ----------------------------------------------------------------------
def test_the_board_calls_the_host_once_a_job_ends_and_a_failing_host_never_touches_the_job(tmp_path):
    async def scenario():
        board = CommandJobs(lambda owner: True, dict, lambda thread: None, lambda thread: None, runner=object())
        seen = []
        board.on_finished = seen.append
        row = CommandJob(("t", "b"), str(tmp_path))
        board.records["k"] = row

        async def job():
            row.state, row.exit_code, row.finished = "completed", 0, time.monotonic()

        board.track(row, "k", asyncio.create_task(job()))
        await asyncio.sleep(0.05)
        assert seen == [row]

        def broken(_row):
            raise RuntimeError("host failed")

        board.on_finished = broken
        other = CommandJob(("t", "b"), str(tmp_path))
        board.records["k2"] = other

        async def job2():
            other.state, other.finished = "completed", time.monotonic()

        board.track(other, "k2", asyncio.create_task(job2()))
        await asyncio.sleep(0.05)
        assert other.state == "completed"  # The host's failure stayed with the host.
        board.closed = True
        board.on_finished = seen.append
        third = CommandJob(("t", "b"), str(tmp_path))

        async def job3():
            third.state, third.finished = "completed", time.monotonic()

        board.track(third, "k3", asyncio.create_task(job3()))
        await asyncio.sleep(0.05)
        assert seen == [row]  # Closed: no look at all.

    asyncio.run(scenario())


def test_reading_a_jobs_end_marks_it_read_and_reading_it_running_does_not(tmp_path):
    row = CommandJob(("t", "b"), str(tmp_path))
    CommandJobs.result(row, "k", 0, 4096)
    assert row.noticed is False
    row.state, row.finished = "completed", time.monotonic()
    CommandJobs.result(row, "k", 0, 4096)
    assert row.noticed is True


def test_the_job_notice_is_off_unless_switched_on(monkeypatch):
    # NOTICEOFF: the real Qwen 27B re-ran a finished script 4 and 7 times with it on (A/B, 2026-11-23).
    row = SimpleNamespace(owner=("t", "b"), finished=10.0, created=4.0, noticed=False, exit_code=0)
    fake = SimpleNamespace(command_jobs=SimpleNamespace(records={"k": row}))
    monkeypatch.delenv("FOLDMATE_JOB_NOTICE", raising=False)
    assert desktop_service.Desktop.job_notice(fake, "t") is None
    monkeypatch.setenv("FOLDMATE_JOB_NOTICE", "1")
    assert desktop_service.Desktop.job_notice(fake, "t") == {"id": "k", "exit_code": 0, "seconds": 6.0}
    assert desktop_service.Desktop.job_notice(fake, "t") is None  # Once.


# ---- The real host (web.py): an ended job, then the automatic message and the model's turn ----------------------
def test_full_access_goes_on_by_itself_with_foldmates_message_and_a_reply(chat):
    store, thread = chat.store, chat.thread
    store.append(thread, "user", {"text": "Set up the server and tell me when it's up"})
    approval_modes.set_mode(store, thread, "full")
    row = ended(thread)
    chat.client.portal.call(chat.desktop.command_jobs.on_finished, row)
    assert wait_for(lambda: said(store, thread, "assistant"))
    auto = [body for body in said(store, thread, "user") if body.get("auto")]
    assert [body["auto"] for body in auto] == ["job_done"] and auto[0]["job"]["id"] == KEY
    assert row.noticed is True and chat.manager.model.complete.await_count >= 1


def test_ask_every_time_says_so_and_starts_no_turn(chat):
    store, thread = chat.store, chat.thread
    store.append(thread, "user", {"text": "Set up the server"})
    approval_modes.set_mode(store, thread, "ask")
    chat.client.portal.call(chat.desktop.command_jobs.on_finished, ended(thread))
    notes = [body for body in said(store, thread, "notice") if body.get("marker") == "job_done"]
    assert [body["key"] for body in notes] == ["notice.job_done_ask"]
    assert not [body for body in said(store, thread, "user") if body.get("auto")]
    assert chat.manager.model.complete.await_count == 0


def test_a_stopped_job_or_a_phone_turn_starts_nothing(chat):
    store, thread = chat.store, chat.thread
    approval_modes.set_mode(store, thread, "full")
    store.append(thread, "user", {"text": "Run it"})
    chat.client.portal.call(chat.desktop.command_jobs.on_finished, ended(thread, "stopped"))
    store.append(thread, "user", {"text": "Run it", "phone": True})
    chat.client.portal.call(chat.desktop.command_jobs.on_finished, ended(thread))
    time.sleep(0.3)
    assert not [body for body in said(store, thread, "user") if body.get("auto")]
    assert chat.manager.model.complete.await_count == 0


def test_a_reply_says_when_a_pc_command_is_still_running(chat):
    store, thread = chat.store, chat.thread
    approval_modes.set_mode(store, thread, "full")
    running = SimpleNamespace(owner=(thread, chat.bot), finished=None, state="running")
    chat.desktop.command_jobs.records["running"] = running
    try:
        sent = chat.client.post(f"/api/threads/{thread}/messages", json={"text": "Start the install"},
                                headers=chat.headers)
        assert sent.status_code == 200, sent.text
        assert wait_for(lambda: any(n.get("key") == "notice.job_running_go_on" for n in said(store, thread, "notice")))
    finally:
        chat.desktop.command_jobs.records.pop("running", None)
