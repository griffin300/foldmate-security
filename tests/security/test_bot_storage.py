"""Synthetic storage failures/deletions only; never operate on the user's live store."""

import asyncio
import json
import os
import sqlite3
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell import secure_store
from bot_shell.isolated_coder import Checkpoint
from bot_shell.manager import Manager
from bot_shell.retention import Retention
from bot_shell.router import InferenceQueue, Router, Tool
from bot_shell.secure_store import EncryptedStore, StorageQuotaError, StorageWriteError
from bot_shell.store import StateError
from bot_shell.web import ORIGIN, create_app


def state(tmp_path):
    key = AESGCM.generate_key(bit_length=256)
    store = EncryptedStore(tmp_path / "app/state.enc", key)
    project_root = tmp_path / "project"
    project_root.mkdir()
    (project_root / "keep.txt").write_text("KEEP_PROJECT", encoding="utf-8")
    bot = store.create_bot(
        "Fixture bot", "Synthetic instructions", project_root, {"opencode_prompt"}
    )
    project = store.create_project(bot, project_root)
    store.claim_session_creation(bot, project)
    store.bind_session(bot, project, "fixture-opencode-session")
    thread = store.create_thread(bot, "Fixture conversation", "Keep synthetic evidence", project)
    store.append(thread, "user", {"text": "PRIVATE_FIXTURE_MESSAGE"})
    store.set_memory(bot, "PRIVATE_FIXTURE_MEMORY")
    path = store.path.parent / "coding" / (project + ".enc")
    sql = sqlite3.connect(":memory:")
    sql.execute("CREATE TABLE synthetic(value TEXT)")
    sql.execute("INSERT INTO synthetic VALUES ('PRIVATE_CODING_FIXTURE')")
    sql.commit()
    Checkpoint(path, key, project).save(sql.serialize())
    sql.close()
    return store, key, bot, project, thread


def app_for(store, extra_tools=None):
    manager = Manager(store, Router(store, extra_tools or [], InferenceQueue()))
    manager.schemas = AsyncMock(return_value=[])
    manager.model.measure = AsyncMock(return_value={"tokens": 1000, "capacity": 131072})
    manager.model.complete = AsyncMock(
        return_value={"role": "assistant", "content": "Fixture reply"}
    )
    return create_app(store, "fixture", manager=manager), manager


def unlock(client):
    result = client.post("/api/unlock", json={"key": "fixture"}, headers={"Origin": ORIGIN})
    return {"Origin": ORIGIN, "X-CSRF-Token": result.json()["csrf"]}


def test_quota_rolls_back_without_poisoning_export_delete_and_reclaim(tmp_path, monkeypatch):
    monkeypatch.setattr(secure_store, "MAX_STATE", 128 * 1024)
    store, key, bot, _, thread = state(tmp_path)
    before = b""
    count = 0
    for _ in range(30):
        before = store.path.read_bytes()
        count = len(store.events(thread))
        try:
            store.append(thread, "user", {"text": "PRIVATE_FILLER" * 1000})
        except StorageQuotaError:
            break
    else:
        pytest.fail("Fixture should reach the explicit quota")
    assert not store.poisoned
    assert store.path.read_bytes() == before and len(store.events(thread)) == count
    assert store.bot(bot)["name"] == "Fixture bot"
    status = store.storage_status()
    assert status["near_limit"]
    with pytest.raises(StorageQuotaError):
        store.require_turn_space()
    app, _ = app_for(store)
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        denied = client.post(
            f"/api/threads/{thread}/messages",
            json={"text": "This new work must wait"},
            headers=headers,
        )
        assert denied.status_code == 409 and len(store.events(thread)) == count
        exported = client.get(f"/api/threads/{thread}/export")
        assert exported.status_code == 200 and len(exported.json()["events"]) == count
        # Storage & cleanup deletes for good (skipping Trash), so the space is freed.
        client.post(
            f"/api/threads/{thread}/delete",
            json={"confirm": True, "forever": True},
            headers=headers,
        ).raise_for_status()
        result = client.post("/api/storage/reclaim", json={"confirm": True}, headers=headers)
        assert result.status_code == 200
        assert result.json()["chat"]["allocated_bytes"] < status["allocated_bytes"]
        assert not result.json()["chat"]["near_limit"]
    path = store.path
    store.close()
    reopened = EncryptedStore(path, key)
    assert reopened.bot(bot)["memory"] == "PRIVATE_FIXTURE_MEMORY"
    with pytest.raises(StateError):
        reopened.thread(thread)
    assert b"PRIVATE_FIXTURE" not in path.read_bytes()
    reopened.close()


def test_rejected_write_does_not_publish_a_new_memory_mirror(tmp_path, monkeypatch):
    store, _, bot, _, _ = state(tmp_path)
    mirror = store.memory_file(bot)
    original = mirror.read_bytes()
    monkeypatch.setattr(secure_store, "MAX_STATE", store.storage_status()["allocated_bytes"])
    with pytest.raises(StorageQuotaError):
        store.set_memory(bot, "b" * 16000)
    assert mirror.read_bytes() == original
    assert store.bot(bot)["memory"] == "PRIVATE_FIXTURE_MEMORY"
    store.close()


def test_failed_disk_write_rolls_back_and_stops_action_dispatch(tmp_path, monkeypatch):
    store, key, _, _, thread = state(tmp_path)
    path = store.path
    before = path.read_bytes()

    def failure(*args, **kwargs):
        raise PermissionError("synthetic disk failure")

    with monkeypatch.context() as patch:
        patch.setattr(secure_store, "atomic_write", failure)
        with pytest.raises(StorageWriteError, match="restart Foldmate"):
            store.append(thread, "user", {"text": "MUST_NOT_APPEAR"})
    assert store.poisoned and path.read_bytes() == before
    with pytest.raises(StateError):
        store.append(thread, "user", {"text": "NO_RETRY"})
    store.close()
    reopened = EncryptedStore(path, key)
    assert len(reopened.events(thread)) == 1
    reopened.close()


def test_commit_failure_before_publish_requires_reopen_and_inspection(tmp_path):
    store, key, _, _, thread = state(tmp_path)

    class FailingCommit(sqlite3.Connection):
        def __exit__(self, kind, value, traceback):
            if kind is None and self.in_transaction:
                self.rollback()
                raise sqlite3.OperationalError("synthetic commit uncertainty")
            return super().__exit__(kind, value, traceback)

    connection = sqlite3.connect(":memory:", factory=FailingCommit)
    connection.row_factory = sqlite3.Row
    connection.deserialize(store.connection.serialize())
    store.connection.close()
    store.connection = connection
    with pytest.raises(StorageWriteError, match="couldn't confirm that the last change was saved"):
        store.append(thread, "user", {"text": "PUBLISHED_BUT_UNCERTAIN"})
    assert store.poisoned
    path = store.path
    store.close()
    reopened = EncryptedStore(path, key)
    assert reopened.events(thread)[-1]["body"]["text"] == "PRIVATE_FIXTURE_MESSAGE"
    reopened.close()


def test_writes_after_encrypted_reopen_survive_another_reopen(tmp_path):
    store, key, bot, _, thread = state(tmp_path)
    path = store.path
    store.close()
    reopened = EncryptedStore(path, key)
    reopened.append(thread, "user", {"text": "SECOND_LIFETIME_WRITE"})
    reopened.set_memory(bot, "SECOND_LIFETIME_MEMORY")
    reopened.close()
    again = EncryptedStore(path, key)
    assert again.events(thread)[-1]["body"]["text"] == "SECOND_LIFETIME_WRITE"
    assert again.bot(bot)["memory"] == "SECOND_LIFETIME_MEMORY"
    again.close()


def test_emergency_recovery_reserve_can_reopen_and_delete_but_not_start_new_work(
    tmp_path, monkeypatch
):
    store, key, _, _, thread = state(tmp_path)
    monkeypatch.setattr(secure_store, "MAX_STATE", store.storage_status()["allocated_bytes"])
    with store.maintenance():
        store.append(thread, "notice", {"text": "recovery metadata " * 1000})
    assert store.storage_status()["used_bytes"] > secure_store.MAX_STATE
    path = store.path
    store.close()
    reopened = EncryptedStore(path, key)
    with pytest.raises(StorageQuotaError):
        reopened.require_turn_space()
    with reopened.db() as db:
        Retention.delete_thread_records(db, thread)
    assert reopened.reclaim()["used_bytes"] <= secure_store.MAX_STATE
    reopened.close()


def test_inventory_is_metadata_only_paged_and_requires_authentication(tmp_path):
    store, _, bot, project, thread = state(tmp_path)
    for i in range(105):
        store.create_thread(bot, f"Older fixture {i}", "PRIVATE_GOAL_NOT_IN_INVENTORY")
    app, _ = app_for(store)
    with TestClient(app, base_url=ORIGIN) as client:
        assert client.get("/api/storage").status_code == 401
        unlock(client)
        report = client.get("/api/storage").json()
        assert len(report["threads"]) == 100 and report["next_before"]
        second = client.get(f"/api/storage?before={report['next_before']}").json()
        assert len(second["threads"]) == 6 and second["next_before"] is None
        assert {t["id"] for t in report["threads"]}.isdisjoint({t["id"] for t in second["threads"]})
        assert "PRIVATE_FIXTURE" not in json.dumps(report) and "PRIVATE_GOAL" not in json.dumps(
            report
        )
        assert (
            report["projects"][0]["id"] == project
            and report["projects"][0]["checkpoint"]["bytes"] > 0
        )
        assert second["threads"][-1]["id"] == thread
    store.close()


def test_delete_bot_requires_exact_confirmation_and_preserves_project_cookies_other_bot(tmp_path):
    store, _, bot, project, thread = state(tmp_path)
    other = store.create_bot("Other bot", "", None, set())
    other_thread = store.create_thread(other, "Other conversation", "Keep")
    cookie = tmp_path / "cookie-vault.enc"
    cookie.write_bytes(b"UNCHANGED_COOKIE_FIXTURE")
    memory = store.memory_file(bot)
    checkpoint = store.path.parent / "coding" / (project + ".enc")
    app, _ = app_for(store)
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        assert (
            client.post(
                f"/api/bots/{bot}/delete",
                json={"confirm_name": "Fixture bot", "delete_saved_sessions": True},
                headers={"Origin": ORIGIN},
            ).status_code
            == 403
        )
        for value in (
            {"confirm_name": "Wrong", "delete_saved_sessions": True},
            {"confirm_name": "Fixture bot"},
        ):
            assert (
                client.post(f"/api/bots/{bot}/delete", json=value, headers=headers).status_code
                == 400
            )
        response = client.post(
            f"/api/bots/{bot}/delete",
            json={"confirm_name": "Fixture bot", "delete_saved_sessions": True},
            headers=headers,
        )
        assert response.status_code == 200 and response.json()["cleanup"]["remaining"] == 0
        assert client.get(f"/api/threads/{thread}").status_code == 409
        assert store.thread(other_thread)["bot_id"] == other
    assert not memory.exists() and not checkpoint.exists()
    assert (tmp_path / "project/keep.txt").read_text() == "KEEP_PROJECT"
    assert cookie.read_bytes() == b"UNCHANGED_COOKIE_FIXTURE"
    store.close()


def test_deletion_journal_survives_interruption_and_finishes_on_reopen(tmp_path):
    store, key, bot, project, _ = state(tmp_path)
    checkpoint = store.path.parent / "coding" / (project + ".enc")
    memory = store.memory_file(bot)
    Retention(store).delete_bot_records(bot)
    path = store.path
    store.close()
    assert checkpoint.exists() and memory.exists()
    reopened = EncryptedStore(path, key)
    app, _ = app_for(reopened)
    with TestClient(app, base_url=ORIGIN) as client:
        unlock(client)
        assert client.get("/api/storage").json()["pending_cleanup"] == 0
    assert not checkpoint.exists() and not memory.exists()
    assert (tmp_path / "project/keep.txt").exists()
    reopened.close()


def test_failed_cleanup_is_visible_retryable_and_never_deletes_live_identity(tmp_path, monkeypatch):
    store, _, bot, project, _ = state(tmp_path)
    retention = Retention(store)
    memory = store.memory_file(bot)
    checkpoint = store.path.parent / "coding" / (project + ".enc")
    with store.db() as db:
        db.execute(
            "INSERT INTO shell_meta VALUES ('cleanup:fixture',?)",
            (json.dumps({"bot": bot, "projects": [project]}),),
        )
    assert retention.cleanup()["remaining"] == 1
    assert memory.exists() and checkpoint.exists()
    with store.db() as db:
        db.execute("DELETE FROM shell_meta WHERE key='cleanup:fixture'")
    retention.delete_bot_records(bot)
    unlink = Path.unlink

    def fail_one(self, *args, **kwargs):
        if self == memory:
            raise PermissionError("fixture file in use")
        return unlink(self, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "unlink", fail_one)
        assert retention.cleanup() == {"completed": 0, "failed": 1, "remaining": 1}
    assert retention.cleanup() == {"completed": 1, "failed": 0, "remaining": 0}
    assert not memory.exists() and not checkpoint.exists()
    store.close()


@pytest.mark.parametrize(
    "data",
    [
        {"bot": "../outside", "projects": []},
        {"bot": [], "projects": []},
        [],
        {"bot": "a" * 32, "projects": [{}]},
    ],
)
def test_corrupt_cleanup_intents_fail_closed_without_stopping_reads(tmp_path, data):
    store, _, bot, _, _ = state(tmp_path)
    with store.db() as db:
        db.execute("INSERT INTO shell_meta VALUES ('cleanup:invalid',?)", (json.dumps(data),))
    assert Retention(store).cleanup()["failed"] == 1
    assert store.bot(bot)["name"] == "Fixture bot"
    store.close()


async def test_delete_bot_closing_sessions_locks_new_work_until_commit(tmp_path):
    store, _, bot, _, thread = state(tmp_path)
    store.bind_handle(thread, "browser_session", "fixture-handle")
    entered, release = asyncio.Event(), asyncio.Event()

    async def close(thread_id, args):
        entered.set()
        await release.wait()
        return {"status": "closed"}

    app, _ = app_for(store, [Tool("browser_close", "browser", close, approval=False)])
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as client,
    ):
        unlocked = await client.post(
            "/api/unlock", json={"key": "fixture"}, headers={"Origin": ORIGIN}
        )
        headers = {"Origin": ORIGIN, "X-CSRF-Token": unlocked.json()["csrf"]}
        deletion = asyncio.create_task(
            client.post(
                f"/api/bots/{bot}/delete",
                json={"confirm_name": "Fixture bot", "delete_saved_sessions": True},
                headers=headers,
            )
        )
        await asyncio.wait_for(entered.wait(), 2)
        assert (
            await client.post(
                "/api/threads", json={"bot_id": bot, "goal": "Should not race"}, headers=headers
            )
        ).status_code == 409
        assert (
            await client.post(
                f"/api/threads/{thread}/messages", json={"text": "Should not race"}, headers=headers
            )
        ).status_code == 409
        release.set()
        assert (await deletion).status_code == 200
    store.close()


async def test_busy_bot_and_reclaim_are_refused_without_canceling_work(tmp_path):
    store, _, bot, _, thread = state(tmp_path)
    app, _ = app_for(store)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as client,
    ):
        unlocked = await client.post(
            "/api/unlock", json={"key": "fixture"}, headers={"Origin": ORIGIN}
        )
        headers = {"Origin": ORIGIN, "X-CSRF-Token": unlocked.json()["csrf"]}
        task = asyncio.create_task(asyncio.Event().wait())
        app.state.jobs[thread] = task
        assert (
            await client.post(
                f"/api/bots/{bot}/delete",
                json={"confirm_name": "Fixture bot", "delete_saved_sessions": True},
                headers=headers,
            )
        ).status_code == 409
        assert (
            await client.post("/api/storage/reclaim", json={"confirm": True}, headers=headers)
        ).status_code == 409
        assert not task.done()
    store.close()


async def test_quota_rejection_never_dispatches_a_tool(tmp_path, monkeypatch):
    store, _, bot, _, thread = state(tmp_path)
    store.set_tools(bot, {"fixture_tool"})
    monkeypatch.setattr(secure_store, "MAX_STATE", store.storage_status()["allocated_bytes"])
    handler = AsyncMock(return_value={"executed": True})
    router = Router(store, [Tool("fixture_tool", "mcp", handler, approval=False)], InferenceQueue())
    with pytest.raises(StorageQuotaError):
        await router.dispatch(thread, "fixture_tool", {"text": "x" * 65000})
    handler.assert_not_awaited()
    assert not store.poisoned
    with store.db() as db:
        assert db.execute("SELECT COUNT(*) FROM calls").fetchone()[0] == 0
    store.close()


def test_explicit_export_includes_durable_result_even_if_event_display_was_interrupted(tmp_path):
    store, _, bot, _, thread = state(tmp_path)
    store.set_tools(bot, {"fixture_tool"})
    call = store.queue(thread, "fixture_tool", {"query": "fixture"}, approval=False)
    store.consume(thread, call)
    store.finish(thread, call, {"saved_before_display": True})
    app, _ = app_for(store)
    with TestClient(app, base_url=ORIGIN) as client:
        unlock(client)
        exported = client.get(f"/api/threads/{thread}/export").json()
        assert exported["calls"][0]["result"] == {"saved_before_display": True}
        assert exported["includes_coding_session_backup"] is False
    store.close()


def test_unsavable_quota_notice_remains_visible_and_keeps_recovery_marker(tmp_path, monkeypatch):
    store, _, _, _, thread = state(tmp_path)
    app, manager = app_for(store)
    manager.reply = AsyncMock(
        side_effect=StorageQuotaError("Chat storage is full; inspect saved results.")
    )
    original = store.append

    def append(thread_id, kind, body):
        if kind == "notice":
            raise StorageQuotaError("No notice space")
        return original(thread_id, kind, body)

    with TestClient(app, base_url=ORIGIN) as client, monkeypatch.context() as patch:
        patch.setattr(store, "append", append)
        headers = unlock(client)
        client.post(
            f"/api/threads/{thread}/messages", json={"text": "Synthetic request"}, headers=headers
        ).raise_for_status()
        for _ in range(20):
            view = client.get(f"/api/threads/{thread}").json()
            if not view["busy"]:
                break
        assert "storage is full" in view["runtime_notice"]
        with store.db() as db:
            assert db.execute(
                "SELECT 1 FROM shell_meta WHERE key=?", ("turn:" + thread,)
            ).fetchone()
    with store.maintenance():
        store.recover()
    assert "foldmate closed" in store.events(thread)[-1]["body"]["text"].lower()
    store.close()


def test_real_redirected_cleanup_directory_cannot_delete_an_outside_file(tmp_path):
    store, _, bot, project, _ = state(tmp_path)
    retention = Retention(store)
    coding = store.path.parent / "coding"
    saved = store.path.parent / "coding-held"
    outside = tmp_path / "not-app-state"
    outside.mkdir()
    target = outside / (project + ".enc")
    target.write_bytes(b"OUTSIDE_FIXTURE_MUST_SURVIVE")
    assert coding.resolve().is_relative_to(tmp_path.resolve())
    assert saved.absolute().is_relative_to(tmp_path.resolve())
    coding.rename(saved)
    try:
        os.symlink(outside, coding, target_is_directory=True)
    except OSError:
        saved.rename(coding)
        store.close()
        pytest.skip("This host cannot create the synthetic directory symlink")
    with pytest.raises(StateError, match="redirected"):
        retention.delete_bot_records(bot)
    assert store.bot(bot)["name"] == "Fixture bot"
    coding.unlink()
    saved.rename(coding)
    retention.delete_bot_records(bot)
    coding.rename(saved)
    os.symlink(outside, coding, target_is_directory=True)
    assert retention.cleanup()["failed"] == 1
    assert target.read_bytes() == b"OUTSIDE_FIXTURE_MUST_SURVIVE"
    coding.unlink()
    saved.rename(coding)
    assert retention.cleanup()["remaining"] == 0
    assert target.read_bytes() == b"OUTSIDE_FIXTURE_MUST_SURVIVE"
    store.close()
