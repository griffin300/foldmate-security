"""B1160-16 (1.1.61): two PC commands that end during one reply each get their own follow-up. The host kept one waiting
row per conversation, so the second end replaced the first and the first job never got its notice or its automatic
message. Synthetic store, scripted reply and fake job rows; no PowerShell, no model, no network."""

from __future__ import annotations

import asyncio
import threading
import time

import pytest

from bot_shell import approval_modes
from tests.security.test_job_followup_1160 import chat, ended, said, wait_for  # noqa: F401  (the chat fixture)

FIRST, SECOND = "a" * 32, "b" * 32


def _notes(chat):
    return [note for note in said(chat.store, chat.thread, "notice") if note.get("marker") == "job_done"]


def _automatic(chat):
    return [body["job"]["id"] for body in said(chat.store, chat.thread, "user") if body.get("auto")]


@pytest.mark.parametrize("busy", [True, False], ids=["both-end-during-a-reply", "both-end-at-idle"])
def test_ask_every_time_gives_each_finished_job_its_own_notice(chat, monkeypatch, busy):
    approval_modes.set_mode(chat.store, chat.thread, "ask")
    first, second = ended(chat.thread, key=FIRST), ended(chat.thread, key=SECOND)
    entered, release = threading.Event(), threading.Event()

    async def scripted(*args, **kwargs):
        entered.set()
        assert await asyncio.to_thread(release.wait, 8)
        return {"role": "assistant", "content": "Finished checking the fixture."}

    monkeypatch.setattr(chat.manager.model.complete, "side_effect", scripted)
    try:
        if busy:
            response = chat.client.post(
                f"/api/threads/{chat.thread}/messages",
                headers=chat.headers,
                json={"text": "Check the notes and let me know when the two fixture jobs end."},
            )
            assert response.status_code == 200 and entered.wait(4)
        else:
            chat.store.append(chat.thread, "user", {"text": "Tell me when both fixture jobs end."})
        chat.client.portal.call(chat.desktop.command_jobs.on_finished, first)
        chat.client.portal.call(chat.desktop.command_jobs.on_finished, second)
        if busy:
            assert _notes(chat) == []
            release.set()
        assert wait_for(lambda: len(_notes(chat)) == 2)
        time.sleep(0.3)  # Once each: nothing more arrives.
        assert [note["key"] for note in _notes(chat)] == ["notice.job_done_ask", "notice.job_done_ask"]
        assert first.noticed is True and second.noticed is True
    finally:
        release.set()


def test_full_access_sends_an_automatic_message_for_each_finished_job(chat, monkeypatch):
    approval_modes.set_mode(chat.store, chat.thread, "full")
    first, second = ended(chat.thread, key=FIRST), ended(chat.thread, key=SECOND)
    entered, release, calls = threading.Event(), threading.Event(), []

    async def scripted(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:  # Only the first reply is held; the follow-up replies answer at once.
            entered.set()
            assert await asyncio.to_thread(release.wait, 8)
        return {"role": "assistant", "content": "Finished checking the fixture."}

    monkeypatch.setattr(chat.manager.model.complete, "side_effect", scripted)
    try:
        response = chat.client.post(
            f"/api/threads/{chat.thread}/messages",
            headers=chat.headers,
            json={"text": "Check the notes and tell me when the two fixture jobs end."},
        )
        assert response.status_code == 200 and entered.wait(4)
        chat.client.portal.call(chat.desktop.command_jobs.on_finished, first)
        chat.client.portal.call(chat.desktop.command_jobs.on_finished, second)
        assert _automatic(chat) == []
        release.set()
        assert wait_for(lambda: _automatic(chat) == [FIRST, SECOND])
        assert first.noticed is True and second.noticed is True
    finally:
        release.set()
