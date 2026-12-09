"""The paired phone's control of this PC's session (1.1.8, W540; the owner's OK, 2026-10-31):
the long poll, a chat's thinking level, its approval mode from the phone (and phone turns that
follow it), Steer, Compact now, and the phone's own chat on this PC's model (/api/infer) with the
tool-call passthrough. Synthetic profiles only; the model server is a fake (respx), no GPU, no
network, no Tailscale or Tor."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from functools import partial
from pathlib import Path

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from bot_shell import (
    approval_modes,
    chat_presets,
    chat_thinking,
    reasoning,
    remote_control,
)
from bot_shell import manager as manager_module
from bot_shell.web import ORIGIN
from tests.security.test_desktop_control import unlock
from tests.security.test_remote_access import ALL, Phone, build, enable, pair

# A template with a thinking switch and three effort levels (reasoning.controls reads them).
TEMPLATE = (
    "{% if enable_thinking %}<think>{% endif %}"
    "{% set effort = reasoning_effort | default('medium') %}"
    "{% if effort not in ('low', 'medium', 'high') %}{% endif %}"
    "{% for tool in tools %}{{ tool }}{% endfor %}"
    "{% for message in messages %}{{ message.content }}{% endfor %}"
)
CONTROLS = reasoning.controls(TEMPLATE)
CAPACITY = 32768


def event(body: dict) -> bytes:
    return f"data: {json.dumps(body)}\n\n".encode()


class Server:
    """A fake llama-server: /props, /apply-template, /tokenize, and a streamed reply that waits
    for the test's gate when one is set. It records every chat request it gets."""

    def __init__(self) -> None:
        self.bodies: list[dict] = []
        self.gate: asyncio.Event | None = None
        self.tokens = 50
        self.reply: list[dict] = [
            {"choices": [{"delta": {"role": "assistant", "reasoning_content": "Thinking."}}]},
            {"choices": [{"delta": {"content": "Hello"}}]},
            {"choices": [{"delta": {"content": " there."}}]},
            {"choices": [{"delta": {}, "finish_reason": "stop"}]},
        ]
        self.started = 0

    def props(self, _request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "default_generation_settings": {"n_ctx": CAPACITY},
                "model_alias": "fixture.gguf",
                "chat_template": TEMPLATE,
                "total_slots": 1,
            },
        )

    def template(self, request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={"prompt": json.loads(request.content)["messages"][-1]["content"]}
        )

    def tokenize(self, _request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"tokens": [1] * self.tokens})

    def chat(self, request: httpx.Request) -> httpx.Response:
        self.bodies.append(json.loads(request.content))
        return httpx.Response(
            200, headers={"content-type": "text/event-stream"}, stream=Stream(self)
        )


class Stream(httpx.AsyncByteStream):
    def __init__(self, server: Server) -> None:
        self.server = server

    async def __aiter__(self):
        server = self.server
        server.started += 1
        for index, part in enumerate(server.reply):
            if index == 2 and server.gate is not None:
                await asyncio.wait_for(server.gate.wait(), 20)
            yield event(part)
        yield b"data: [DONE]\n\n"


@pytest.fixture
def server(monkeypatch, tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (work / "api-key.txt").write_text("synthetic-key", encoding="utf-8")
    monkeypatch.setattr(manager_module, "WORK", work)
    monkeypatch.setattr(manager_module, "port_listening", lambda port: True)
    fake = Server()
    with respx.mock(assert_all_called=False) as mock:
        mock.get("http://127.0.0.1:8099/props").mock(side_effect=fake.props)
        mock.post("http://127.0.0.1:8099/apply-template").mock(side_effect=fake.template)
        mock.post("http://127.0.0.1:8099/tokenize").mock(side_effect=fake.tokenize)
        mock.post("http://127.0.0.1:8099/v1/chat/completions").mock(side_effect=fake.chat)
        fake.work = work
        yield fake


def phone_for(tmp_path, caps=(*ALL, "model_use"), *, model=True):
    h = build(tmp_path / "profile")
    client = TestClient(h.app, base_url=ORIGIN)
    client.__enter__()
    headers = unlock(client)
    enable(client, headers)
    phone = Phone(client, h.app)
    h.device = pair(client, headers, phone, [h.bot], caps=list(caps))
    if model:
        h.manager.model.model_name = "fixture.gguf"
        h.manager.model.template_controls = CONTROLS
    h.client, h.headers, h.phone = client, headers, phone
    h.jobs = h.app.state.operations.remote_jobs
    return h


def finish(h):
    h.client.__exit__(None, None, None)
    h.store.close()


def later(h, path):
    """A GET from the phone that runs while the test goes on (a long poll)."""
    return h.phone.portal.start_task_soon(partial(h.phone.http.get, path, headers=h.phone.extra))


def until(h, predicate, seconds=5.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        h.client.portal.call(asyncio.sleep, 0.02)
    return False


def infer(h, body, rid="infer-request-0001", **extra):
    return h.phone.post("/api/infer", body, rid=rid, **extra)


SAID = {"messages": [{"role": "user", "text": "Say hello"}]}


# ---- the long poll ---------------------------------------------------------------------------
def test_wait_answers_at_once_then_waits_for_a_change(tmp_path):
    h = phone_for(tmp_path)
    try:
        first = h.phone.get(f"/api/wait?thread={h.thread}&wait=0")
        assert first.status_code == 200, first.text
        data = first.json()
        # camera (1.1.21, W731): the PC's open photo request this phone may answer, here none.
        assert data["changed"] is True and set(data) == {"cursor", "changed", "thread", "camera"}
        assert data["camera"] is None
        assert data["thread"]["thread"]["id"] == h.thread  # GET /api/threads/{t}'s own body.
        assert int(first.headers["x-foldmate-server-ms"]) >= 0
        cursor = data["cursor"]
        began = time.monotonic()
        quiet = h.phone.get(f"/api/wait?thread={h.thread}&cursor={cursor}&wait=2")
        took = time.monotonic() - began
        assert quiet.json() == {"cursor": cursor, "changed": False} and 1.8 <= took < 4
        # The PC's own time, not the wait.
        assert int(quiet.headers["x-foldmate-server-ms"]) < 1000
        pending = later(h, f"/api/wait?thread={h.thread}&cursor={cursor}&wait=20")
        h.client.portal.call(asyncio.sleep, 0.3)
        began = time.monotonic()
        h.store.append(h.thread, "notice", {"text": "Something happened"})
        woke = pending.result(timeout=5)
        assert time.monotonic() - began < 2.0  # The 1 s tick, at most.
        assert woke.json()["changed"] is True
        assert woke.json()["thread"]["events"][-1]["body"]["text"] == "Something happened"
    finally:
        finish(h)


def test_revoke_signout_and_unpair_end_a_waiting_poll_within_a_second(tmp_path):
    for how in ("revoke", "logout", "forget"):
        h = phone_for(tmp_path / how)
        try:
            cursor = h.phone.get(f"/api/wait?thread={h.thread}&wait=0").json()["cursor"]
            pending = later(h, f"/api/wait?thread={h.thread}&cursor={cursor}&wait=25")
            h.client.portal.call(asyncio.sleep, 0.3)
            began = time.monotonic()
            if how == "revoke":
                ended = h.client.post(
                    f"/api/remote/devices/{h.device}/revoke", json={}, headers=h.headers
                )
            elif how == "logout":
                ended = h.phone.post("/api/logout", {})
            else:
                ended = h.phone.post("/api/pair/forget", {}, rid="forget-request-0001")
            assert ended.status_code == 200, ended.text
            answer = pending.result(timeout=5)
            assert time.monotonic() - began < 1.0, how
            assert answer.status_code == 401 and answer.json()["code"] == "unpaired", how
        finally:
            finish(h)


def test_one_wait_per_phone_a_newer_one_ends_the_older(tmp_path):
    h = phone_for(tmp_path)
    try:
        cursor = h.phone.get(f"/api/wait?thread={h.thread}&wait=0").json()["cursor"]
        older = later(h, f"/api/wait?thread={h.thread}&cursor={cursor}&wait=25")
        h.client.portal.call(asyncio.sleep, 0.3)
        began = time.monotonic()
        newer = later(h, f"/api/wait?thread={h.thread}&cursor={cursor}&wait=2")
        assert older.result(timeout=5).json() == {"changed": False, "superseded": True}
        assert time.monotonic() - began < 1.0
        assert newer.result(timeout=5).json()["changed"] is False
    finally:
        finish(h)


def test_a_lock_ends_a_wait_and_a_locked_chat_is_refused(tmp_path):
    from bot_shell import locks

    h = phone_for(tmp_path)
    try:
        cursor = h.phone.get(f"/api/wait?thread={h.thread}&wait=0").json()["cursor"]
        pending = later(h, f"/api/wait?thread={h.thread}&cursor={cursor}&wait=25")
        h.client.portal.call(asyncio.sleep, 0.3)
        locks.set_password(h.store, "correct horse 540")
        locks.lock_chat(h.store, h.thread)
        answer = pending.result(timeout=5)
        assert answer.status_code == 423 and answer.json()["code"] == "chat_locked", answer.text
        again = h.phone.get(f"/api/wait?thread={h.thread}&wait=0")
        assert again.status_code == 423 and again.json()["key"] == "phone.chat_locked"
        # Another bot's chat: not this phone's.
        hidden = h.phone.get(f"/api/wait?thread={h.hidden}&wait=0")
        assert hidden.status_code == 404
    finally:
        finish(h)


def test_live_text_comes_as_appends_but_never_across_a_reply(tmp_path):
    h = phone_for(tmp_path)
    try:
        manager = h.manager
        manager.live[h.thread] = "Hel"
        first = h.phone.get(f"/api/wait?thread={h.thread}&wait=0").json()
        assert first["thread"]["live_text"] == "Hel"
        manager.live[h.thread] = "Hello wor"
        manager.live_signal.bump()
        second = h.phone.get(f"/api/wait?thread={h.thread}&cursor={first['cursor']}&wait=5").json()
        assert (
            "live_text" not in second["thread"] and second["thread"]["live_text_append"] == "lo wor"
        )
        # The answer before was lost: the phone sends the older cursor and gets it all.
        manager.live[h.thread] = "Hello world"
        lost = h.phone.get(f"/api/wait?thread={h.thread}&cursor={first['cursor']}&wait=5").json()
        assert (
            lost["thread"]["live_text"] == "Hello world"
            and "live_text_append" not in lost["thread"]
        )
        # A reply saved into the conversation, and the next one starts: in full, even when "".
        h.store.append(h.thread, "assistant", {"text": "Hello world"})
        manager.live[h.thread] = ""
        nxt = h.phone.get(f"/api/wait?thread={h.thread}&cursor={lost['cursor']}&wait=5").json()
        assert nxt["thread"]["live_text"] == "" and "live_text_append" not in nxt["thread"]
        # The ticking elapsed time never wakes a wait by itself.
        assert remote_control.steady({"a": {"elapsed_seconds": 3, "b": 1}}) == {"a": {"b": 1}}
    finally:
        finish(h)


def test_status_wakes_the_home_list_too(tmp_path):
    h = phone_for(tmp_path)
    try:
        data = h.phone.get("/api/wait?status=1&wait=0").json()
        assert data["status"] == h.phone.get("/api/thread-status").json()
        assert "thread" not in data
    finally:
        finish(h)


# ---- a chat's thinking level ---------------------------------------------------------------
def test_a_chats_thinking_level_from_the_phone(tmp_path):
    h = phone_for(tmp_path)
    try:
        page = h.phone.get(f"/api/threads/{h.thread}").json()
        assert page["thinking"] is None and page["thinking_effective"] == "medium"
        assert [o["id"] for o in page["thinking_levels"]["options"]] == [
            "off",
            "low",
            "medium",
            "high",
        ]
        assert page["thinking_levels"]["options"][3]["label"] == "High"  # The desktop's labels.
        assert page["thinking_levels"]["default"] == "medium"
        chosen = h.phone.post(
            f"/api/threads/{h.thread}/thinking", {"level": "high"}, rid="think-request-001"
        )
        assert chosen.status_code == 200, chosen.text
        assert chosen.json()["thinking"] == "high" and chosen.json()["thinking_effective"] == "high"
        assert chat_thinking.get(h.store, h.thread) == "high"
        refused = h.phone.post(
            f"/api/threads/{h.thread}/thinking", {"level": "max"}, rid="think-request-002"
        )
        assert refused.status_code == 409 and refused.json()["code"] == "thinking_unavailable"
        assert refused.json()["detail"] and refused.json()["key"] == "phone.thinking_unavailable"
        cleared = h.phone.post(
            f"/api/threads/{h.thread}/thinking", {"level": None}, rid="think-request-003"
        )
        assert cleared.json()["thinking"] is None
        # The PC's composer reads the chat's level and clears it.
        chat_thinking.choose(h.store, h.thread, "low", CONTROLS)
        assert (
            h.client.get(f"/api/threads/{h.thread}", headers=h.headers).json()["chat_thinking"]
            == "low"
        )
        reset = h.client.post(
            f"/api/threads/{h.thread}/thinking", json={"level": None}, headers=h.headers
        )
        assert reset.status_code == 200 and chat_thinking.get(h.store, h.thread) is None
        # No model loaded: refused, keyed.
        h.manager.model.template_controls = None
        none = h.phone.post(
            f"/api/threads/{h.thread}/thinking", {"level": "high"}, rid="think-request-004"
        )
        assert none.status_code == 409 and none.json()["code"] == "no_model"
    finally:
        finish(h)


def test_view_only_phone_can_not_change_the_chat(tmp_path):
    h = phone_for(tmp_path, caps=("view",))
    try:
        for path, body in (
            ("thinking", {"level": "high"}),
            ("approval-mode", {"mode": "auto"}),
            ("queue/steer", {"id": "q1"}),
            ("compact", {}),
        ):
            answer = h.phone.post(
                f"/api/threads/{h.thread}/{path}", body, rid=f"refused-{path[:5]}-00001"
            )
            assert answer.status_code == 403 and answer.json()["code"] == "not_permitted", path
        assert (
            h.phone.post(
                "/api/model/load", {"model": "a" * 64}, rid="refused-load-00001"
            ).status_code
            == 403
        )
        assert h.phone.get("/api/models").status_code == 403
    finally:
        finish(h)


def test_new_chat_from_the_phone_with_its_thinking_level(tmp_path):
    h = phone_for(tmp_path)
    try:
        made = h.phone.post(
            "/api/threads",
            {"bot_id": h.bot, "text": "Hi", "thinking": "low"},
            rid="new-thinking-0001",
        )
        assert made.status_code == 200, made.text
        assert chat_thinking.get(h.store, made.json()["thread"]) == "low"
        refused = h.phone.post(
            "/api/threads",
            {"bot_id": h.bot, "text": "Hi", "thinking": "max"},
            rid="new-thinking-0002",
        )
        assert refused.status_code == 409 and refused.json()["code"] == "thinking_unavailable"
    finally:
        finish(h)


def payload_for(server, preference, thread):
    """What a PC reply sends to llama-server with this preference hook, in this chat."""
    model = manager_module.LocalModel()
    model.template_controls, model.model_name = CONTROLS, "fixture.gguf"
    model.generation_settings = {}
    model.preference = preference
    token = chat_presets.TURN_THREAD.set(thread)
    try:
        asyncio.run(model.complete([{"role": "user", "content": "Hi"}], []))
    finally:
        chat_presets.TURN_THREAD.reset(token)
    return json.dumps(server.bodies[-1], sort_keys=True).encode()


def test_without_a_chat_level_a_reply_sends_exactly_what_it_sent_before(tmp_path, server):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from bot_shell.secure_store import EncryptedStore

    store = EncryptedStore(tmp_path / "t.enc", AESGCM.generate_key(bit_length=256))
    bot = store.create_bot("Aster", "", None, set())
    thread = store.create_thread(bot, "Chat", "")
    with store.db() as db:
        db.execute("INSERT INTO shell_meta VALUES (?,?)", ("reasoning:fixture.gguf", "low"))
    before = payload_for(server, lambda model: reasoning.saved(store, model), thread)
    after = payload_for(
        server, lambda model: chat_thinking.preference(store, CONTROLS, model), thread
    )
    assert after == before  # Byte for byte: the per-model level, as before 1.1.8.
    assert json.loads(after)["chat_template_kwargs"] == {
        "enable_thinking": True,
        "reasoning_effort": "low",
    }
    chat_thinking.choose(store, thread, "high", CONTROLS)
    own = json.loads(
        payload_for(server, lambda model: chat_thinking.preference(store, CONTROLS, model), thread)
    )
    assert own["chat_template_kwargs"] == {"enable_thinking": True, "reasoning_effort": "high"}
    # Another chat (or no chat: a title, the API) keeps the model's level.
    other = store.create_thread(bot, "Other", "")
    assert (
        payload_for(server, lambda model: chat_thinking.preference(store, CONTROLS, model), other)
        == before
    )
    store.close()


# ---- the approval mode from the phone ------------------------------------------------------
def test_phone_raises_and_lowers_the_approval_mode_and_it_is_recorded(tmp_path):
    h = phone_for(tmp_path)
    try:
        before_default = approval_modes.bot_default(h.store, h.bot)
        no_confirm = h.phone.post(
            f"/api/threads/{h.thread}/approval-mode", {"mode": "full"}, rid="mode-request-0001"
        )
        assert no_confirm.status_code == 409 and approval_modes.mode(h.store, h.thread) == "ask"
        full = h.phone.post(
            f"/api/threads/{h.thread}/approval-mode",
            {"mode": "full", "confirm": True},
            rid="mode-request-0002",
        )
        assert full.status_code == 200, full.text
        assert full.json() == {"approval_mode": "full", "approval_mode_applies_to_phone": True}
        assert approval_modes.mode(h.store, h.thread) == "full"
        page = h.phone.get(f"/api/threads/{h.thread}").json()
        assert page["approval_mode"] == "full" and page["approval_mode_applies_to_phone"] is True
        notices = [e["body"] for e in page["events"] if e["kind"] == "notice"]
        assert notices[-1]["key"] == "notice.approval_mode_phone"
        assert (
            notices[-1]["text"]
            == "Approval mode set to Full access from the paired phone “Test phone”."
        )
        assert approval_modes.bot_default(h.store, h.bot) == before_default  # remember: the PC's.
        lower = h.phone.post(
            f"/api/threads/{h.thread}/approval-mode", {"mode": "ask"}, rid="mode-request-0003"
        )
        assert lower.status_code == 200 and approval_modes.mode(h.store, h.thread) == "ask"
    finally:
        finish(h)


def test_with_the_setting_off_a_phone_may_only_lower_and_its_turns_ask(tmp_path):
    h = phone_for(tmp_path)
    try:
        approval_modes.set_mode(h.store, h.thread, "auto")
        off = h.client.post(
            "/api/ui-preferences", json={"phones_follow_mode": False}, headers=h.headers
        )
        assert off.status_code == 200, off.text
        raised = h.phone.post(
            f"/api/threads/{h.thread}/approval-mode",
            {"mode": "full", "confirm": True},
            rid="mode-locked-0001",
        )
        assert raised.status_code == 409 and raised.json()["code"] == "phone_mode_locked"
        assert raised.json()["key"] == "phone.mode_locked" and raised.json()["detail"]
        assert approval_modes.mode(h.store, h.thread) == "auto"
        lowered = h.phone.post(
            f"/api/threads/{h.thread}/approval-mode", {"mode": "ask"}, rid="mode-locked-0002"
        )
        assert lowered.status_code == 200 and approval_modes.mode(h.store, h.thread) == "ask"
        assert (
            h.phone.get(f"/api/threads/{h.thread}").json()["approval_mode_applies_to_phone"]
            is False
        )
    finally:
        finish(h)


def phone_turn(h, text="From the phone"):
    h.store.append(h.thread, "user", {"text": text, "phone": True})


def pc_turn(h, text="From the PC"):
    h.store.append(h.thread, "user", {"text": text})


@pytest.mark.parametrize("mode", ["ask", "auto", "full"])
@pytest.mark.parametrize("follow", [True, False])
def test_each_site_follows_the_mode_for_a_phone_turn_only_while_the_setting_is_on(
    tmp_path, mode, follow
):
    h = build(tmp_path)
    try:
        approval_modes.set_mode(h.store, h.thread, mode)
        with h.store.db() as db:
            db.execute(
                "INSERT OR REPLACE INTO shell_meta VALUES ('ui-preferences',?)",
                (json.dumps({"phones_follow_mode": follow}),),
            )
        pc_turn(h)
        pc = (
            approval_modes.allows_tool(h.store, h.thread, "desktop_click", "desktop", {}),
            approval_modes.allows_coding(h.store, h.thread, "edit"),
            approval_modes.allows_browser(h.store, h.thread, "navigate"),
        )
        phone_turn(h)
        assert approval_modes.phone_turn(h.store, h.thread)
        assert approval_modes.phone_strict(h.store, h.thread) is (not follow)
        phone = (
            approval_modes.allows_tool(h.store, h.thread, "desktop_click", "desktop", {}),
            approval_modes.allows_coding(h.store, h.thread, "edit"),
            approval_modes.allows_browser(h.store, h.thread, "navigate"),
        )
        # On: a phone turn gets exactly what a PC turn gets in this mode. Off: every action asks.
        assert phone == (pc if follow else (None, None, None))
        if mode == "full":
            assert pc[0] == "Full access" and pc[1] == "Full access"
        # Unchanged for a phone turn in every mode: no screen-reading session made on the PC,
        # no review by this PC's model, and the Wallet stays the PC's.
        h.desktop.sessions[h.desktop.session_key(h.thread)] = time.time() + 600
        observes = approval_modes.allows_tool(h.store, h.thread, "desktop_observe", "desktop")
        assert h.desktop.reads_after(h.thread) is (follow and observes is not None)
        if mode == "ask":
            assert h.desktop.reads_after(h.thread) is False  # The PC's session never counts.
        assert (
            approval_modes.reviewable(h.store, h.thread, "desktop_click", "desktop", {}, True)
            is False
        )
        assert h.manager.router._wallet_refusal(h.thread) is not None
        # desktop_batch is offered in Full access, to a phone turn only while it follows the mode.
        with h.store.db() as db:
            db.execute(
                "INSERT OR REPLACE INTO shell_meta VALUES ('ui-preferences',?)",
                (json.dumps({"phones_follow_mode": follow, "desktop_batch": True}),),
            )
        assert h.desktop.batch_on(h.thread) is (mode == "full" and follow)
    finally:
        h.store.close()


def test_router_runs_a_phone_turns_action_without_a_card_only_in_full_with_the_setting_on(tmp_path):
    from tests.security.test_desktop_control import OBSERVED

    for follow in (True, False):
        h = build(tmp_path / str(follow))
        client = TestClient(h.app, base_url=ORIGIN)
        client.__enter__()
        try:
            approval_modes.set_mode(h.store, h.thread, "full")
            with h.store.db() as db:
                db.execute(
                    "INSERT OR REPLACE INTO shell_meta VALUES ('ui-preferences',?)",
                    (json.dumps({"phones_follow_mode": follow}),),
                )
            phone_turn(h)
            h.desktop.observed[h.thread] = OBSERVED | {"expires": 9e12}
            result = client.portal.call(
                h.manager.router.dispatch, h.thread, "desktop_click", {"element": 2}
            )
            if follow:
                assert result["status"] != "approval_required", result
            else:
                assert result["status"] == "approval_required", result
        finally:
            client.__exit__(None, None, None)
            h.store.close()


def test_no_model_tool_sets_an_approval_mode(tmp_path):
    h = build(tmp_path)
    try:
        names = set(h.manager.router.tools)
        assert not {name for name in names if "approval" in name or "mode" in name}
    finally:
        h.store.close()


# ---- Steer and Compact now -------------------------------------------------------------------
def test_steer_from_the_phone_is_the_pcs_own(tmp_path):
    h = phone_for(tmp_path)
    try:
        refused = h.phone.post(
            f"/api/threads/{h.thread}/queue/steer", {"id": "nope"}, rid="steer-request-001"
        )
        assert refused.status_code == 409 and refused.json()["code"] == "queue_gone"
        assert refused.json()["key"] == "steer.gone"
        from bot_shell.message_queue import MessageQueue

        queued = MessageQueue(h.store).add(h.thread, "Also this", phone=True)
        idle = h.phone.post(
            f"/api/threads/{h.thread}/queue/steer", {"id": queued}, rid="steer-request-002"
        )
        assert idle.status_code == 409 and idle.json()["code"] == "not_running"
    finally:
        finish(h)


def test_compaction_state_has_numbers_only_and_compact_now_is_keyed(tmp_path):
    h = phone_for(tmp_path)
    try:
        state = h.phone.get(f"/api/threads/{h.thread}/compaction")
        assert state.status_code == 200, state.text
        assert {"indexing", "can_compact", "reason", "measured"} <= set(state.json())
        compact = h.phone.post(f"/api/threads/{h.thread}/compact", {}, rid="compact-request-01")
        assert compact.status_code in (200, 409), compact.text
        if compact.status_code == 409:
            assert compact.json()["detail"]
        bad = h.phone.post(f"/api/threads/{h.thread}/compact", {"x": 1}, rid="compact-request-02")
        assert bad.status_code == 400
        # 1.1.72 (hunt k parity): the last compaction undone from the phone, the PC's own (compact_web.Panel.undo).
        assert h.phone.get("/api/session").json()["features"]["compact_undo"] is True
        undo = h.phone.post(f"/api/threads/{h.thread}/compaction/undo", {}, rid="compact-request-03")
        assert undo.status_code in (200, 409), undo.text  # Nothing compacted yet: the PC's own answer.
        if undo.status_code == 409:
            assert undo.json()["detail"]
        assert h.phone.post(f"/api/threads/{h.thread}/compaction/undo", {"x": 1}, rid="compact-request-04").status_code == 400
    finally:
        finish(h)


def test_a_phone_undo_runs_the_pcs_own_undo_once_per_request_id(tmp_path):
    h = phone_for(tmp_path)
    try:
        calls = []

        async def undo(thread):
            calls.append(thread)
            return {"undone": True}

        h.app.state.operations.compact_undo = undo
        first = h.phone.post(f"/api/threads/{h.thread}/compaction/undo", {}, rid="compact-undo-request-01")
        again = h.phone.post(f"/api/threads/{h.thread}/compaction/undo", {}, rid="compact-undo-request-01")
        assert first.status_code == again.status_code == 200 and first.json() == {"undone": True}
        assert calls == [h.thread]  # The same request ID undoes nothing more.
    finally:
        finish(h)


# ---- the phone's own chat on this PC's model -------------------------------------------------
def snapshot(h):
    with h.store.db() as db:
        rows = db.execute("SELECT key, value FROM shell_meta ORDER BY key").fetchall()
        events = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    return {
        "meta": [tuple(row) for row in rows],
        "events": events,
        "trust": hashlib.sha256(h.remote.path.read_bytes()).hexdigest(),
        "profile": hashlib.sha256(h.store.path.read_bytes()).hexdigest(),  # The encrypted file.
    }


def files(folder: Path):
    return sorted(
        (str(path.relative_to(folder)), path.stat().st_size)
        for path in folder.rglob("*")
        if path.is_file()
    )


def test_a_phone_without_model_use_is_never_served_a_job(tmp_path, server):
    h = phone_for(tmp_path, caps=ALL)
    try:
        answer = infer(h, SAID)
        assert answer.status_code == 403 and answer.json()["code"] == "not_permitted"
        assert server.bodies == [] and h.jobs.jobs == {}
        assert "model_use" not in h.phone.get("/api/session").json()["device"]["capabilities"]
    finally:
        finish(h)


def test_infer_streams_into_the_wait_and_stores_nothing(tmp_path, server):
    h = phone_for(tmp_path)
    try:
        before, work_before = snapshot(h), files(server.work)
        server.gate = asyncio.Event()
        started = infer(h, SAID | {"system": "Be brief."})
        assert started.status_code == 200, started.text
        assert int(started.headers["x-foldmate-server-ms"]) >= 0
        job = started.json()["job"]
        assert started.json()["state"] == "running"
        assert until(h, lambda: h.jobs.get(h.device) and h.jobs.get(h.device).text == "Hello")
        first = h.phone.get("/api/wait?wait=0").json()
        assert first["job"]["id"] == job and first["job"]["text"] == "Hello"
        assert first["job"]["reasoning"] == "Thinking."
        # The PC shows which phone uses its model, never what it asked.
        using = h.client.get("/api/model", headers=h.headers).json()["remote_use"]
        assert [item["device"] for item in using] == [
            "Test phone"
        ] and "Say hello" not in json.dumps(using)
        h.client.portal.call(server.gate.set)
        done = h.phone.get(f"/api/wait?cursor={first['cursor']}&wait=10").json()
        assert done["job"]["text_append"] == " there." and done["job"]["state"] == "done"
        assert done["job"]["finish"] == "stop"
        # What the model got: the phone's own messages, nothing of the PC's.
        sent = server.bodies[-1]
        assert sent["messages"] == [
            {"role": "system", "content": "Be brief."},
            {"role": "user", "content": "Say hello"},
        ]
        assert "tools" not in sent and sent["chat_template_kwargs"]["enable_thinking"] is True
        # The finished job goes once the phone shows it has it (its next wait's cursor).
        gone = h.phone.get(f"/api/wait?cursor={done['cursor']}&wait=0").json()
        assert "job" not in gone and h.jobs.get(h.device) is None
        # Nothing stored on the PC: the profile, the trust file and the work folder unchanged.
        after = snapshot(h)
        assert after == before and files(server.work) == work_before
        assert h.client.get("/api/model", headers=h.headers).json()["remote_use"] == []
    finally:
        finish(h)


def test_tool_calls_are_returned_and_never_run(tmp_path, server, monkeypatch):
    h = phone_for(tmp_path)
    try:
        ran: list = []
        monkeypatch.setattr(h.manager.router, "dispatch", lambda *a, **k: ran.append(a))
        server.reply = [
            {
                "choices": [
                    {
                        "delta": {
                            "tool_calls": [
                                {
                                    "index": 0,
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "phone",
                                        "arguments": '{"action":"open","app":"Notes"}',
                                    },
                                }
                            ]
                        }
                    }
                ]
            },
            {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]},
        ]
        tools = [
            {"name": "phone", "description": "Act on the phone", "parameters": {"type": "object"}}
        ]
        started = infer(h, SAID | {"tools": tools, "thinking": "off"})
        assert started.status_code == 200, started.text
        assert until(h, lambda: h.jobs.get(h.device).state == "done")
        job = h.phone.get(f"/api/infer/{started.json()['job']}").json()
        assert job["finish"] == "tool_calls"
        assert job["tool_calls"] == [
            {"id": "call_1", "name": "phone", "arguments": '{"action":"open","app":"Notes"}'}
        ]
        assert server.bodies[-1]["tools"][0]["function"]["name"] == "phone"
        assert server.bodies[-1]["chat_template_kwargs"] == {"enable_thinking": False}
        assert ran == []  # Never through the PC's router.
        # The next turn sends the call and its result back.
        server.reply = Server().reply
        follow = infer(
            h,
            {
                "messages": [
                    {"role": "user", "text": "Open Notes"},
                    {"role": "assistant", "text": "", "tool_calls": job["tool_calls"]},
                    {"role": "tool", "tool_call_id": "call_1", "text": "Opened."},
                ],
                "tools": tools,
            },
            rid="infer-request-0002",
        )
        assert follow.status_code == 200, follow.text
        assert until(h, lambda: len(server.bodies) == 2)
        assert server.bodies[-1]["messages"][2] == {
            "role": "tool",
            "tool_call_id": "call_1",
            "content": "Opened.",
        }
        # A tool result that answers no call is refused.
        stray = infer(
            h,
            {
                "messages": [
                    {"role": "user", "text": "x"},
                    {"role": "tool", "tool_call_id": "zz", "text": "y"},
                ]
            },
            rid="infer-request-0003",
        )
        assert stray.status_code in (400, 409)
    finally:
        finish(h)


def test_busy_model_answers_pc_busy_and_nothing_queues(tmp_path, server):
    h = phone_for(tmp_path)
    try:
        lock = h.manager.router.inference.lock
        h.client.portal.call(lock.acquire)
        try:
            busy = infer(h, SAID)
            assert busy.status_code == 409 and busy.json()["code"] == "pc_busy"
            assert busy.json()["key"] == "phone.pc_busy" and busy.json()["detail"]
            assert server.bodies == [] and h.jobs.get(h.device) is None
        finally:
            h.client.portal.call(lock.release)
    finally:
        finish(h)


def test_stop_preempt_abandon_and_revoke_never_leave_the_model_held(tmp_path, server):
    h = phone_for(tmp_path)
    try:
        lock = h.manager.router.inference.lock
        # The phone's Stop.
        server.gate = asyncio.Event()
        job = infer(h, SAID, rid="infer-stop-000001").json()["job"]
        assert until(h, lambda: h.jobs.get(h.device).text == "Hello")
        stop = h.phone.post(f"/api/infer/{job}/stop", {}, rid="infer-stop-000002")
        assert stop.status_code == 200
        assert until(h, lambda: h.jobs.get(h.device).state == "done")
        assert h.jobs.get(h.device).finish == "stopped" and h.jobs.get(h.device).code is None
        assert not lock.locked()
        # A PC request that needs the model comes first: the phone's job stops, "preempted".
        server.gate = asyncio.Event()
        infer(h, SAID, rid="infer-stop-000003")
        assert until(h, lambda: h.jobs.get(h.device).text == "Hello")

        async def pc_turn():
            async with lock:
                return "the PC's turn ran"

        assert h.client.portal.call(asyncio.wait_for, pc_turn(), 5) == "the PC's turn ran"
        job_view = h.jobs.view(h.jobs.get(h.device))
        assert job_view["finish"] == "stopped" and job_view["code"] == "preempted"
        # Unread for longer than JOB_ABANDON: stopped as abandoned.
        server.gate = asyncio.Event()
        infer(h, SAID, rid="infer-stop-000004")
        assert until(h, lambda: h.jobs.get(h.device).text == "Hello")
        h.jobs.get(h.device).read -= remote_control.JOB_ABANDON + 1
        assert until(h, lambda: h.jobs.get(h.device).state == "done", 4)
        assert h.jobs.get(h.device).code == "abandoned" and not lock.locked()
        # Revoked mid-reply: its job stops and goes at once.
        server.gate = asyncio.Event()
        infer(h, SAID, rid="infer-stop-000005")
        assert until(h, lambda: h.jobs.get(h.device).text == "Hello")
        running = h.jobs.get(h.device)
        h.client.post(f"/api/remote/devices/{h.device}/revoke", json={}, headers=h.headers)
        assert h.jobs.get(h.device) is None
        assert until(h, lambda: running.state == "done") and not lock.locked()
    finally:
        finish(h)


def test_the_pcs_stop_and_losing_model_use_end_the_job(tmp_path, server):
    h = phone_for(tmp_path)
    try:
        server.gate = asyncio.Event()
        job = infer(h, SAID, rid="infer-pcstop-0001").json()["job"]
        assert until(h, lambda: h.jobs.get(h.device).text == "Hello")
        stopped = h.client.post("/api/remote/model-use/stop", json={"job": job}, headers=h.headers)
        assert stopped.json()["stopped"] is True
        assert until(h, lambda: h.jobs.get(h.device).state == "done")
        assert h.jobs.get(h.device).code == "stopped_on_pc"
        server.gate = asyncio.Event()
        infer(h, SAID, rid="infer-pcstop-0002")
        assert until(h, lambda: h.jobs.get(h.device).text == "Hello")
        running = h.jobs.get(h.device)
        changed = h.client.post(
            f"/api/remote/devices/{h.device}",
            json={"bots": [h.bot], "capabilities": ALL},
            headers=h.headers,
        )
        assert changed.status_code == 200
        assert until(h, lambda: running.state == "done", 4)  # The 1 s sweep.
        assert infer(h, SAID, rid="infer-pcstop-0003").status_code == 403
    finally:
        finish(h)


def test_request_ids_one_job_per_phone_and_the_boundary(tmp_path, server):
    h = phone_for(tmp_path)
    try:
        server.gate = asyncio.Event()
        first = infer(h, SAID, rid="infer-ids-0000001")
        again = infer(h, SAID, rid="infer-ids-0000001")
        assert again.json() == first.json() | {"repeated": True}
        other = infer(h, {"messages": [{"role": "user", "text": "Other"}]}, rid="infer-ids-0000001")
        assert other.status_code == 409
        second = infer(h, SAID, rid="infer-ids-0000002")
        assert second.status_code == 409 and second.json()["code"] == "job_running"
        assert infer(h, SAID, rid=None).status_code == 400  # X-Request-ID required.
        no_csrf = h.phone.post("/api/infer", SAID, rid="infer-ids-0000003", csrf=False)
        assert no_csrf.status_code == 403
        wrong = h.phone.post(
            "/api/infer", SAID, rid="infer-ids-0000004", headers={"Origin": "https://evil.example"}
        )
        assert wrong.status_code == 403
        h.client.portal.call(server.gate.set)
        assert until(h, lambda: h.jobs.get(h.device).state == "done")
        assert h.phone.get("/api/infer/" + "f" * 32).status_code == 404
    finally:
        finish(h)


def test_a_chat_too_long_for_the_window_is_refused_before_any_reply(tmp_path, server):
    h = phone_for(tmp_path)
    try:
        server.tokens = CAPACITY - 100
        answer = infer(h, SAID)
        assert answer.status_code == 409 and answer.json()["code"] == "context_full"
        assert answer.json()["vars"] == {"tokens": str(CAPACITY - 100), "capacity": str(CAPACITY)}
        assert server.bodies == []
        h.manager.model.model_name = None
        assert infer(h, SAID, rid="infer-nomodel-001").json()["code"] == "no_model"
    finally:
        finish(h)


def test_bad_infer_requests_are_refused(tmp_path, server):
    h = phone_for(tmp_path)
    try:
        bad = [
            {"messages": []},
            {"messages": [{"role": "system", "text": "x"}]},
            {"messages": [{"role": "assistant", "text": "x"}]},
            {"messages": [{"role": "user", "text": "x", "extra": 1}]},
            SAID | {"max_tokens": 0},
            SAID | {"max_tokens": remote_control.INFER_MAX_TOKENS + 1},
            SAID | {"tools": [{"name": "bad name"}]},
            SAID | {"tools": [{"name": "a"}, {"name": "a"}]},
            SAID | {"unknown": True},
            SAID | {"thinking": "ultra"},
        ]
        for n, body in enumerate(bad):
            answer = infer(h, body, rid=f"infer-bad-{n:07d}")
            assert answer.status_code == 400, (body, answer.text)
        unavailable = infer(h, SAID | {"thinking": "max"}, rid="infer-bad-unavail")
        assert (
            unavailable.status_code == 409 and unavailable.json()["code"] == "thinking_unavailable"
        )
        assert server.bodies == []
    finally:
        finish(h)


def test_session_lists_the_new_features(tmp_path):
    h = phone_for(tmp_path)
    try:
        session = h.phone.get("/api/session").json()
        features = session["features"]
        for name in ("wait", "infer", "models", "thinking", "steer", "compact", "approval_mode"):
            assert features[name] is True, name
        assert "model_use" in session["device"]["capabilities"]
    finally:
        finish(h)


# ---- mutants, with a no-op control --------------------------------------------------------------
def test_mutants_are_caught_and_a_no_op_survives(tmp_path, monkeypatch):
    """Each mutant breaks one rule; the check that guards it must then fail. The control mutant
    changes nothing, and every check still passes."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from bot_shell.secure_store import EncryptedStore

    store = EncryptedStore(tmp_path / "m.enc", AESGCM.generate_key(bit_length=256))
    bot = store.create_bot("Aster", "", None, set())
    thread = store.create_thread(bot, "Chat", "")
    approval_modes.set_mode(store, thread, "full")
    store.append(thread, "user", {"text": "From the phone", "phone": True})

    def follows_mode(on: bool) -> bool:
        with store.db() as db:
            db.execute(
                "INSERT OR REPLACE INTO shell_meta VALUES ('ui-preferences',?)",
                (json.dumps({"phones_follow_mode": on}),),
            )
        found = approval_modes.allows_tool(store, thread, "desktop_click", "desktop", {})
        return found is not None

    def checks() -> dict[str, bool]:
        calls = remote_control.returned_calls(
            [{"id": "c", "function": {"name": "phone", "arguments": "{}"}}]
        )
        token = chat_presets.TURN_THREAD.set(thread)
        try:
            chat_thinking.choose(store, thread, "high", CONTROLS)
            level = chat_thinking.preference(store, CONTROLS, "m")
            chat_thinking.choose(store, thread, None, CONTROLS)
        finally:
            chat_presets.TURN_THREAD.reset(token)
        return {
            "setting on follows": follows_mode(True),
            "setting off asks": not follows_mode(False),
            "calls returned": calls == [{"id": "c", "name": "phone", "arguments": "{}"}],
            "chat level used": level == "high",
            "ticking time ignored": remote_control.steady({"elapsed_seconds": 1}) == {},
        }

    assert all(checks().values()), checks()
    mutants = {
        "control": ("bot_shell.approval_modes.phone_strict", approval_modes.phone_strict, None),
        "setting ignored": (
            "bot_shell.approval_modes.phones_follow",
            lambda store: True,
            "setting off asks",
        ),
        "mode never followed": (
            "bot_shell.approval_modes.phone_strict",
            approval_modes.phone_turn,
            "setting on follows",
        ),
        "calls dropped": (
            "bot_shell.remote_control.returned_calls",
            lambda calls: [],
            "calls returned",
        ),
        "chat level ignored": (
            "bot_shell.chat_thinking.preference",
            lambda store, ctl, model: reasoning.saved(store, model),
            "chat level used",
        ),
        "ticks wake": (
            "bot_shell.remote_control.steady",
            lambda value: value,
            "ticking time ignored",
        ),
    }
    for name, (target, replacement, guard) in mutants.items():
        with monkeypatch.context() as patch:
            patch.setattr(target, replacement)
            found = checks()
        if guard is None:
            assert all(found.values()), (name, found)  # The control survives.
        else:
            assert found[guard] is False, (name, found)  # The mutant is caught.
    store.close()
