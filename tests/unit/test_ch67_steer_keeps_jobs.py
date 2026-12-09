"""CH67 review (1.1.67, chat): Steer stops the chat's running PC commands.

The queue's Steer says "Add it to the running reply at its next step, without stopping it". While the reply is writing
its words, steer_watch (web.py, 1.1.40) sends the steered message at once through send_queued_now_op, which calls
stop_thread: that is Stop's own path, so every PC command job this chat started and left running (command_jobs, a
build or a server the turn started; they outlive turns by design, FOLLOWUP) is stopped too
(desktop.command_jobs.stop_thread_now). A Steer, which promised not to stop anything, ends the person's command.
Synthetic store, fake model, a fake running job record; nothing is started on this PC.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell import history
from bot_shell.desktop_service import Desktop
from bot_shell.manager import Manager
from bot_shell.message_queue import MessageQueue
from bot_shell.router import InferenceQueue, Router
from bot_shell.secure_store import EncryptedStore
from bot_shell.web import ORIGIN, create_app


@asynccontextmanager
async def fixture(tmp_path):
    store = EncryptedStore(tmp_path / "steer.enc", AESGCM.generate_key(bit_length=256))
    bot = store.create_bot("Steer fixture", "", None, set(history.NAMES))
    thread = store.create_thread(bot, "Steer", "Synthetic steer test")
    manager = Manager(store, Router(store, history.tools(store), InferenceQueue()))
    manager.model.measure = AsyncMock(return_value={"tokens": 100, "capacity": 131072})
    manager.model.bounded_measure = manager.model.measure
    desktop = Desktop(store)
    app = create_app(store, "test-key", manager=manager, desktop=desktop)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url=ORIGIN) as client:
            response = await client.post("/api/unlock", json={"key": "test-key"}, headers={"Origin": ORIGIN})
            client.headers.update({"Origin": ORIGIN, "X-CSRF-Token": response.json()["csrf"]})
            yield client, store, manager, thread, bot, desktop, app
    store.close()


async def settle(app, store, thread):
    for _ in range(400):
        task = app.state.jobs.get(thread)
        if (task is None or task.done()) and not MessageQueue(store).view(thread)["items"]:
            return
        await asyncio.sleep(0.01)


async def test_a_steer_while_the_reply_writes_never_stops_the_chats_running_command(tmp_path):
    async with fixture(tmp_path) as (client, store, manager, thread, bot, desktop, app):
        stopped: list[str] = []
        job = SimpleNamespace(owner=(thread, bot), finished=None, id="job-1")  # A build this chat started, still running.
        desktop.command_jobs.records["job-1"] = job
        desktop.command_jobs.stop_row = lambda row: stopped.append(row.id)
        base = f"/api/threads/{thread}"
        writing, calls = asyncio.Event(), []

        async def complete(messages, _schemas):
            calls.append(list(messages))
            if len(calls) == 1:
                manager.live[thread] = "The build is running"
                manager.live_signal.bump()
                writing.set()
                for word in (" in", " the", " background", " now"):
                    await asyncio.sleep(0.25)
                    manager.live[thread] += word
                await asyncio.sleep(30)
            return {"role": "assistant", "content": "Noted."}

        manager.model.complete = complete
        await client.post(base + "/messages", json={"text": "Start the build, then explain it"})
        await asyncio.wait_for(writing.wait(), 3)
        queued = (await client.post(base + "/messages", json={"text": "Also mention the tests"})).json()
        assert (await client.post(base + "/queue/steer", json={"id": queued["id"]})).json() == {"steered": True}
        for _ in range(100):
            if len(calls) >= 2:
                break
            await asyncio.sleep(0.05)
        assert len(calls) == 2, "the steer didn't cut in"
        await settle(app, store, thread)
        desktop.command_jobs.records.pop("job-1", None)
        assert stopped == [], "the Steer stopped the chat's running PC command"


async def writing_reply(manager, thread, *, dispatched=False):
    """A fake model whose first reply is writing its words when the steer comes; later replies answer at once."""
    writing, calls = asyncio.Event(), []

    async def complete(messages, _schemas):
        calls.append(list(messages))
        if len(calls) == 1:
            if dispatched:
                manager.dispatched.add(thread)  # This turn had already sent an action (it started the build).
            manager.live[thread] = "The build is running"
            manager.live_signal.bump()
            writing.set()
            for word in (" in", " the", " background", " now"):
                await asyncio.sleep(0.25)
                manager.live[thread] += word
            await asyncio.sleep(30)
        return {"role": "assistant", "content": "Noted."}

    manager.model.complete = complete
    return writing, calls


async def test_a_steer_keeps_the_goal_and_says_no_stopped_notice(tmp_path):
    # 1.1.67 (CH67-02): a Steer isn't a Stop: the /goal stays on, and no "Stopped. An action had already been sent" notice.
    async with fixture(tmp_path) as (client, store, manager, thread, bot, desktop, app):
        base = f"/api/threads/{thread}"
        writing, calls = await writing_reply(manager, thread, dispatched=True)
        store.set_goal_state(thread, {"at": 1.0, "paused": False})
        await client.post(base + "/messages", json={"text": "Start the build, then explain it"})
        await asyncio.wait_for(writing.wait(), 3)
        queued = (await client.post(base + "/messages", json={"text": "Also mention the tests"})).json()
        assert (await client.post(base + "/queue/steer", json={"id": queued["id"]})).json() == {"steered": True}
        for _ in range(100):
            if len(calls) >= 2:
                break
            await asyncio.sleep(0.05)
        assert len(calls) == 2, "the steer didn't cut in"
        await settle(app, store, thread)
        assert store.goal_state(thread)["paused"] is False, "the Steer paused the goal"
        with store.db() as db:
            rows = db.execute("SELECT kind, json_extract(body,'$.key'), json_extract(body,'$.text') FROM events WHERE thread_id=?", (thread,)).fetchall()
        assert not [row[1] for row in rows if row[0] == "notice" and str(row[1]).startswith("notice.stopped")], rows
        assert [row[2] for row in rows if row[0] == "user"][-1] == "Also mention the tests"  # Sent at once, as before.


async def test_control_send_now_still_stops_the_chats_running_command(tmp_path):
    # "Stop and send" keeps Stop's whole path, as its label says.
    async with fixture(tmp_path) as (client, store, manager, thread, bot, desktop, app):
        stopped: list[str] = []
        desktop.command_jobs.records["job-1"] = SimpleNamespace(owner=(thread, bot), finished=None, id="job-1")
        desktop.command_jobs.stop_row = lambda row: stopped.append(row.id)
        base = f"/api/threads/{thread}"
        writing, calls = await writing_reply(manager, thread)
        await client.post(base + "/messages", json={"text": "Start the build, then explain it"})
        await asyncio.wait_for(writing.wait(), 3)
        queued = (await client.post(base + "/messages", json={"text": "Also mention the tests"})).json()
        assert (await client.post(base + "/queue/send-now", json={"id": queued["id"]})).json() == {"started": True}
        await settle(app, store, thread)
        desktop.command_jobs.records.pop("job-1", None)
        assert stopped == ["job-1"]


async def test_control_stop_itself_stops_the_chats_running_command(tmp_path):
    async with fixture(tmp_path) as (client, store, manager, thread, bot, desktop, app):
        stopped: list[str] = []
        desktop.command_jobs.records["job-1"] = SimpleNamespace(owner=(thread, bot), finished=None, id="job-1")
        desktop.command_jobs.stop_row = lambda row: stopped.append(row.id)
        assert (await client.post(f"/api/threads/{thread}/stop", json={})).status_code == 200
        desktop.command_jobs.records.pop("job-1", None)
        assert stopped == ["job-1"]


async def test_control_a_turn_that_ends_by_itself_leaves_the_running_command(tmp_path):
    async with fixture(tmp_path) as (client, store, manager, thread, bot, desktop, app):
        stopped: list[str] = []
        desktop.command_jobs.records["job-1"] = SimpleNamespace(owner=(thread, bot), finished=None, id="job-1")
        desktop.command_jobs.stop_row = lambda row: stopped.append(row.id)
        manager.model.complete = AsyncMock(return_value={"role": "assistant", "content": "The build runs on."})
        await client.post(f"/api/threads/{thread}/messages", json={"text": "Start the build"})
        await settle(app, store, thread)
        desktop.command_jobs.records.pop("job-1", None)
        assert stopped == []
