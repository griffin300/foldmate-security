"""Fewer encrypted writes, same guarantees (the fork's performance audit, 2026-10-02, C and D).

Every changing transaction used to re-encrypt and replace the whole profile, and every
transaction read six PRAGMAs. A batch now commits each transaction as before (each passes the
quota check on its own) and writes the profile once, when it ends; the router's batch ends
before a tool runs, so an action never happens ahead of its saved record."""

from __future__ import annotations

import asyncio

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell import approval_modes, secure_store
from bot_shell.router import InferenceQueue, Router, Tool
from bot_shell.secure_store import EncryptedStore, StorageQuotaError
from bot_shell.store import StateError


@pytest.fixture
def saved(tmp_path, monkeypatch):
    key = AESGCM.generate_key(bit_length=256)
    store = EncryptedStore(tmp_path / "state.enc", key)
    writes: list[int] = []
    real = secure_store.atomic_write

    def counted(path, content):
        if path == store.path:
            writes.append(len(content))
        real(path, content)

    monkeypatch.setattr(secure_store, "atomic_write", counted)
    yield store, key, writes
    store.close()


def reopen(store, key, thread):
    """What a fresh start reads from disk."""
    again = EncryptedStore(store.path, key)
    try:
        return [e["body"].get("text") for e in again.events(thread)]
    finally:
        again.close()


def test_a_batch_writes_once_when_it_ends(saved, tmp_path):
    store, key, writes = saved
    bot = store.create_bot("Aster", "", None, set())
    thread = store.create_thread(bot, "Batch", "goal")
    writes.clear()
    with store.batch():
        for text in ("one", "two", "three"):
            store.append(thread, "user", {"text": text})
        with store.batch():  # Nested: only the outermost exit writes.
            store.append(thread, "user", {"text": "four"})
        assert writes == []
        assert [e["body"]["text"] for e in store.events(thread)] == ["one", "two", "three", "four"]
    assert len(writes) == 1
    assert reopen(store, key, thread) == ["one", "two", "three", "four"]
    store.append(thread, "user", {"text": "five"})  # Outside a batch: written at once.
    assert len(writes) == 2


def test_quota_inside_a_batch_undoes_only_that_write(saved, tmp_path, monkeypatch):
    store, key, writes = saved
    bot = store.create_bot("Aster", "", None, set())
    thread = store.create_thread(bot, "Quota", "goal")
    monkeypatch.setattr(secure_store, "MAX_STATE", store.allocated + 24 * 1024)
    monkeypatch.setattr(secure_store, "RECOVERY_RESERVE", 0)
    writes.clear()
    with store.batch():
        store.append(thread, "user", {"text": "kept before"})
        with pytest.raises(StorageQuotaError):
            store.append(thread, "user", {"text": "x" * 60_000})
        store.append(thread, "user", {"text": "kept after"})
    assert len(writes) == 1
    assert reopen(store, key, thread) == ["kept before", "kept after"]


def test_an_automatic_approval_is_saved_once_before_its_tool_runs(saved, tmp_path):
    store, key, writes = saved
    seen: dict[str, object] = {}

    async def handler(thread, args):
        seen["writes"] = len(writes)
        seen["waiting"] = store.pending  # Nothing accepted is still waiting for the disk.
        seen["state"] = store.call(thread, seen["call"])["state"] if "call" in seen else None
        return {"ok": True}

    tool = Tool("desktop_observe", "desktop", handler, approval=True)
    router = Router(store, [], InferenceQueue())
    router.register_desktop([tool])
    approval_modes.high_risk("desktop", lambda thread, name, args: None)
    bot = store.create_bot("Aster", "", None, {"desktop_observe"})
    thread = store.create_thread(bot, "Auto", "goal")
    store.append(thread, "user", {"text": "Look"})
    approval_modes.set_mode(store, thread, "full")
    writes.clear()
    result = asyncio.run(router.dispatch(thread, "desktop_observe", {}))
    assert result["status"] == "returned"
    # Queue, the "Auto-approved" record and consume: one write, before the tool ran.
    assert seen["writes"] == 1 and seen["waiting"] is False
    assert len(writes) == 2  # Then the result.
    decisions = [e for e in store.events(thread) if e["kind"] == "decision"]
    assert decisions and decisions[0]["body"]["call_id"] == result["call_id"]
    approval_modes.HIGH_RISK.pop("desktop", None)


def test_a_read_needs_one_pragma_not_six(saved):
    store, _key, _writes = saved
    bot = store.create_bot("Aster", "", None, set())
    statements: list[str] = []
    store.connection.set_trace_callback(statements.append)
    try:
        store.bot(bot)
    finally:
        store.connection.set_trace_callback(None)
    assert sum("PRAGMA" in s for s in statements) == 1, statements


def test_an_action_never_starts_inside_a_batch(saved):
    """Inspector's review: the guarantee that a call's record is on disk before it runs doesn't
    rest on convention. Inside an outer batch, the router refuses before the tool runs."""
    store, _key, _writes = saved
    ran: list[str] = []

    async def handler(thread, args):
        ran.append("ran")
        return {"ok": True}

    router = Router(store, [], InferenceQueue())
    router.register_desktop([Tool("desktop_observe", "desktop", handler, approval=True)])
    approval_modes.high_risk("desktop", lambda thread, name, args: None)
    bot = store.create_bot("Aster", "", None, {"desktop_observe"})
    thread = store.create_thread(bot, "Nested", "goal")
    store.append(thread, "user", {"text": "Look"})
    approval_modes.set_mode(store, thread, "full")
    try:
        with store.batch(), pytest.raises(StateError, match="still waiting"):
            asyncio.run(router.dispatch(thread, "desktop_observe", {}))
    finally:
        approval_modes.HIGH_RISK.pop("desktop", None)
    assert ran == []
    with store.db() as db:  # Refused before anything was queued: nothing saved as running.
        assert not db.execute("SELECT 1 FROM calls WHERE thread_id=?", (thread,)).fetchall()


def test_a_failure_inside_a_batch_keeps_what_was_accepted_and_runs_nothing(saved, tmp_path):
    """What committed before the failure is saved when the batch ends; a call queued there was
    never consumed, so it doesn't look running after a restart."""
    store, key, _writes = saved
    bot = store.create_bot("Aster", "", None, set())
    thread = store.create_thread(bot, "Fail", "goal")
    with pytest.raises(RuntimeError), store.batch():
        store.append(thread, "user", {"text": "kept"})
        call = store.queue(thread, "desktop_observe", {}, approval=False)
        raise RuntimeError("after queue")
    again = EncryptedStore(store.path, key)
    try:
        assert [e["body"]["text"] for e in again.events(thread)] == ["kept"]
        assert again.call(thread, call)["state"] != "running"
    finally:
        again.close()


def test_nothing_awaits_inside_a_batch():
    """Inspector's security pass (2026-10-02): a batch holds the store's lock and defers its
    disk write. An await inside one would let another task on the loop write into it, deferred
    with it, and an action could start before its record was saved. Every batch in bot_shell
    must be awaits-free."""
    import ast
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "bot_shell"
    found, batches = [], 0
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.With | ast.AsyncWith):
                continue
            calls = [item.context_expr for item in node.items]
            if not any(
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Attribute)
                and call.func.attr == "batch"
                for call in calls
            ):
                continue
            batches += 1
            for statement in node.body:
                for inner in ast.walk(statement):
                    if isinstance(inner, ast.Await | ast.AsyncWith | ast.AsyncFor):
                        found.append(f"{path.name}:{inner.lineno}")
    assert batches >= 8  # The router, coding, sending, sessions and settings batches.
    assert found == []


def test_a_branch_and_the_mode_it_keeps_are_saved_once(saved):
    """Inspector's note on branch-mode (2026-10-03): the copy and the approval mode it keeps
    are one encrypted write, as a new chat and its mode are."""
    from fastapi.testclient import TestClient

    from bot_shell.web import ORIGIN, create_app
    from tests.security.test_desktop_control import unlock

    store, _, writes = saved
    bot = store.create_bot("Aster", "", None, set())
    thread = store.create_thread(bot, "Source", "goal")
    approval_modes.set_mode(store, thread, "full")
    store.append(thread, "user", {"text": "Plan the week"})
    reply = store.append(thread, "assistant", {"text": "Monday first."})
    with TestClient(create_app(store, "key"), base_url=ORIGIN) as client:
        headers = unlock(client)
        writes.clear()
        made = client.post(f"/api/threads/{thread}/branch", json={"event": reply}, headers=headers)
        assert made.status_code == 200, made.text
        assert len(writes) == 1
    assert approval_modes.mode(store, made.json()["id"]) == "full"
