"""Locked companions (C3, the owner, 2026-11-12: "lock the companions themselves so no one can see the avatar or
the system prompt"). A closed companion's name, portrait, persona, greeting, description, tags, voice, powers and
its chats are not served or shown anywhere: the PC app and the phone app, every route they have.

* A route table test: every real route of both apps has a decision in companion_route_decisions.json (a new route
  without one fails it), and each one is called with the companion's id, its chat and the words the companion
  holds in its requests (or, for GET, in its query). No marker may come back in any response body.
* The lock itself: the lock password, its waits, lock now, remove lock; the idle and on-switch rules for a companion;
  a voice call and every edit refused while it is closed; its picture answers as if there were none; nothing logged.

Synthetic stores, a fake clock and mocked helpers only; no network, no GPU, no real profile."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from bot_shell import characters, locks
from bot_shell.web import ORIGIN
from tests.security.test_command_gates_psfixb import setup as host_setup
from tests.security.test_command_gates_psfixb import unlock
from tests.security.test_remote_access import ALL, Phone, build, enable, pair

PASSWORD = "synthetic companion words"  # noqa: S105 -- a synthetic test value
NAME = "MARKER-NAME-C3"
PERSONA = "MARKER-PERSONA-C3 You are a persona that must not be shown while the companion is locked."
GREETING = "MARKER-GREETING-C3 Hello, the locked companion greets you here."
ABOUT = "MARKER-ABOUT-C3 A description that must stay hidden while the companion is closed."
TAG = "MARKER-TAG-C3"
CHAT_TITLE = "MARKER-CHAT-TITLE-C3"
CHAT_TEXT = "MARKER-CHAT-TEXT-C3"
PICTURE = b"\x89PNG\r\n\x1a\n" + b"MARKER-PICTURE-C3" + b"\x00" * 64
MARKERS = [NAME, PERSONA, GREETING, ABOUT, TAG, CHAT_TITLE, CHAT_TEXT]
MARKER_BYTES = [item.encode("utf-8") for item in MARKERS] + [b"MARKER-PICTURE-C3"]
DECISIONS = json.loads(
    Path(__file__).with_name("companion_route_decisions.json").read_text(encoding="utf-8")
)
PC_KEYS = sorted(key for key in DECISIONS if not key.startswith("PHONE "))
PHONE_KEYS = sorted(key for key in DECISIONS if key.startswith("PHONE "))


class Clock:
    """A monotonic clock the test moves by hand."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def seed(store) -> tuple[str, str]:
    """A companion with a name, persona, card (tags, description, greeting) and portrait, and one chat with it."""
    bot = characters.create(store, NAME, PERSONA, None, set())
    characters.set_card(
        store, bot, {"category": "custom", "tags": [TAG], "about": ABOUT, "greeting": GREETING}
    )
    characters.set_picture(store, bot, PICTURE)
    thread = store.create_thread(bot, CHAT_TITLE, "goal")
    store.append(thread, "user", {"text": CHAT_TEXT})
    return bot, thread


def leaked(body: bytes, bot: str) -> list[str]:
    return [item.decode("utf-8", "replace") for item in [*MARKER_BYTES, bot.encode()] if item in body]


def fill(template: str, bot: str, thread: str) -> str:
    def value(match: re.Match[str]) -> str:
        return {"bot": bot, "thread": thread}.get(match.group(1), "x")

    return re.sub(r"\{([a-z_]+)\}", value, template)


def route_keys(app: Any) -> set[str]:
    keys = set()
    for route in app.routes:
        path = getattr(route, "path", None)
        for method in getattr(route, "methods", None) or ():
            if method in {"GET", "POST", "PUT", "PATCH", "DELETE"} and path:
                keys.add(f"{method} {path}")
    return keys


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    store, _desktop, _manager, app = host_setup(tmp_path_factory.mktemp("companion-routes"))
    bot, thread = seed(store)
    locks.set_password(store, PASSWORD)
    locks.lock_character(store, bot)  # Closed from the start.
    with TestClient(app, base_url=ORIGIN) as client:
        yield {
            "store": store,
            "app": app,
            "client": client,
            "headers": unlock(client),
            "bot": bot,
            "thread": thread,
        }
    store.close()


@pytest.fixture(scope="module")
def phone_world(tmp_path_factory):
    h = build(tmp_path_factory.mktemp("companion-phone"))
    bot, thread = seed(h.store)
    client = TestClient(h.app, base_url=ORIGIN)
    client.__enter__()
    headers = unlock(client)
    enable(client, headers)
    phone = Phone(client, h.app)
    h.device = pair(client, headers, phone, [h.bot, bot], caps=[*ALL, "documents"])  # Paired while open.
    locks.set_password(h.store, PASSWORD)
    locks.lock_character(h.store, bot)
    yield {"app": h.app, "store": h.store, "phone": phone, "bot": bot, "thread": thread}
    client.__exit__(None, None, None)
    h.store.close()


def test_every_real_route_of_both_apps_has_a_companion_decision(world, phone_world):
    pc = route_keys(world["app"])
    phone = {f"PHONE {key}" for key in route_keys(phone_world["app"].state.phone_app)}
    assert pc - set(DECISIONS) == set(), "routes without a decision (add them, reviewed)"
    assert phone - set(DECISIONS) == set(), "phone routes without a decision"
    assert set(DECISIONS) - pc - phone == set(), "decisions for routes that no longer exist"


@pytest.mark.parametrize("key", PC_KEYS)
def test_no_pc_route_serves_a_closed_companion(world, key):
    method, template = key.split(" ", 1)
    decision = DECISIONS[key]
    if decision == "uncalled":
        pytest.skip("a POST without a bot or thread id: not called, since it could change data")
    if decision in ("lock-own", "password"):
        pytest.skip("takes the lock password: tested with its waits below and by the chat lock tests")
    path = fill(template, world["bot"], world["thread"])
    if method == "GET":
        response = world["client"].get(f"{path}?q={CHAT_TEXT}", headers=world["headers"])
    else:
        response = world["client"].post(path, json={}, headers=world["headers"])
    found = leaked(response.content, world["bot"])
    assert found == [], f"{key} -> {response.status_code} shows {found}"
    if decision == "gate":  # Refused: by the gate, or by the route's own check (a trash item is not a chat).
        assert response.status_code != 200, f"{key} -> {response.status_code}"


@pytest.mark.parametrize("key", PHONE_KEYS)
def test_no_phone_route_serves_a_closed_companion(phone_world, key):
    method, template = key[len("PHONE ") :].split(" ", 1)
    decision = DECISIONS[key]
    if decision == "uncalled":
        pytest.skip("a POST without a bot or thread id: not called, since it could change data")
    path = fill(template, phone_world["bot"], phone_world["thread"])
    if method == "GET":
        response = phone_world["phone"].get(f"{path}?q={CHAT_TEXT}")
    else:
        response = phone_world["phone"].post(path, {})
    found = leaked(response.content, phone_world["bot"])
    assert found == [], f"{key} -> {response.status_code} shows {found}"


def test_the_marker_check_sees_an_open_companion(world):
    """A positive control: opened, the same listing carries its name and the portrait does come back."""
    view = world["app"].state.locks
    view.open_character(world["bot"], PASSWORD)
    try:
        listed = world["client"].get("/api/characters", headers=world["headers"])
        assert NAME.encode() in listed.content
        picture = world["client"].get(
            f"/api/characters/{world['bot']}/picture", headers=world["headers"]
        )
        assert picture.status_code == 200 and b"MARKER-PICTURE-C3" in picture.content
    finally:
        view.close_character(world["bot"])
    assert view.chat_closed(world["thread"])


@pytest.fixture
def fresh(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    bot, thread = seed(store)
    with TestClient(app, base_url=ORIGIN) as client:
        yield {"store": store, "app": app, "client": client, "headers": unlock(client), "bot": bot, "thread": thread}


def test_lock_needs_the_password_and_unlock_and_remove_need_it_too(fresh):
    store, client, headers, bot = fresh["store"], fresh["client"], fresh["headers"], fresh["bot"]
    refused = client.post(f"/api/characters/{bot}/lock", json={}, headers=headers)
    assert refused.status_code == 409 and "Set a password for your chats first" in refused.text
    locks.set_password(store, PASSWORD)
    assert client.post(f"/api/characters/{bot}/lock", json={}, headers=headers).status_code == 200
    listed = client.get("/api/characters", headers=headers).text
    assert NAME not in listed and bot not in listed and PERSONA not in listed
    row = next(item for item in client.get("/api/characters", headers=headers).json()["characters"] if item.get("locked"))
    assert row["open"] is False and row["name"] == "Locked companion"
    assert row.get("prompt") in ("", None)  # Blanked, not served.
    shown_ref = row["id"]
    assert shown_ref != bot  # The stand-in, never the id.
    wrong = client.post(f"/api/characters/{shown_ref}/unlock", json={"password": "wrong words"}, headers=headers)
    assert wrong.status_code == 409 and "isn't right" in wrong.text
    opened = client.post(f"/api/characters/{shown_ref}/unlock", json={"password": PASSWORD}, headers=headers)
    assert opened.status_code == 200
    assert NAME in client.get("/api/characters", headers=headers).text  # Open for this run.
    assert client.post(f"/api/characters/{bot}/lock", json={}, headers=headers).status_code == 200  # Lock now.
    assert NAME not in client.get("/api/characters", headers=headers).text
    no_remove = client.post(
        f"/api/characters/{bot}/unlock", json={"password": "wrong words", "remove": True}, headers=headers
    )
    assert no_remove.status_code == 409 and locks.character_locked(store, bot)
    removed = client.post(
        f"/api/characters/{bot}/unlock", json={"password": PASSWORD, "remove": True}, headers=headers
    )
    assert removed.status_code == 200 and not locks.character_locked(store, bot)
    assert NAME in client.get("/api/characters", headers=headers).text


def test_wrong_passwords_count_toward_the_existing_wait(fresh):
    store, app, client, headers, bot = fresh["store"], fresh["app"], fresh["client"], fresh["headers"], fresh["bot"]
    locks.set_password(store, PASSWORD)
    locks.lock_character(store, bot)
    view = app.state.locks
    for _ in range(locks.FREE_TRIES - 1):
        wrong = client.post(f"/api/characters/{bot}/unlock", json={"password": "wrong words"}, headers=headers)
        assert wrong.status_code == 409 and "isn't right" in wrong.text
    waiting = client.post(f"/api/characters/{bot}/unlock", json={"password": "wrong words"}, headers=headers)
    assert waiting.status_code == 409 and "isn't right" in waiting.text
    blocked = client.post(f"/api/characters/{bot}/unlock", json={"password": PASSWORD}, headers=headers)
    assert blocked.status_code == 409 and "Too many tries" in blocked.text
    assert not view.opened_characters()


def test_the_idle_rule_closes_a_companion_like_an_opened_folder(fresh):
    store, app, bot, thread = fresh["store"], fresh["app"], fresh["bot"], fresh["thread"]
    locks.set_password(store, PASSWORD)
    locks.set_options(store, {"idle_minutes": 1, "on_switch": False})
    locks.lock_character(store, bot)
    view = app.state.locks
    clock = Clock()
    view.clock = clock
    view.open_character(bot, PASSWORD)  # t0.
    clock.now += 40
    assert view.refusal(f"/api/threads/{thread}") is None  # Its chat on screen, at t0+40.
    clock.now += 50  # 50 s since that request: still open.
    assert view.opened_characters() == {bot} and not view.chat_closed(thread)
    clock.now += 11  # 61 s since the last request, nothing with it requested since.
    assert view.chat_closed(thread) and view.opened_characters() == set()
    refused = view.refusal(f"/api/threads/{thread}")
    assert refused is not None and refused[0] == "chat_locked"


def test_the_on_switch_rule_treats_a_companion_like_a_folder_above_its_chats(fresh):
    store, app, bot, thread = fresh["store"], fresh["app"], fresh["bot"], fresh["thread"]
    locks.set_password(store, PASSWORD)
    locks.set_options(store, {"idle_minutes": 0, "on_switch": True})
    second = store.create_thread(bot, "Second chat", "goal")  # Before the lock: no new chat with it while closed.
    locks.lock_character(store, bot)
    view = app.state.locks
    other_bot = store.create_bot("Plain", "", None, set())
    plain = store.create_thread(other_bot, "Plain chat", "goal")
    view.open_character(bot, PASSWORD)
    view.left(thread, second)  # Another chat with the same companion: no second password.
    assert view.opened_characters() == {bot}
    view.left(second, plain)  # Any other chat: the companion closes.
    assert view.opened_characters() == set() and view.chat_closed(thread)


def test_a_voice_call_cannot_start_on_a_closed_companion_and_an_edit_is_refused(fresh):
    store, client, headers, bot, thread = fresh["store"], fresh["client"], fresh["headers"], fresh["bot"], fresh["thread"]
    locks.set_password(store, PASSWORD)
    locks.lock_character(store, bot)
    listed = client.get("/api/characters", headers=headers).json()["characters"]
    shown = next(item["id"] for item in listed if item.get("locked"))
    message = client.post(f"/api/threads/{thread}/messages", json={"text": "hi"}, headers=headers)
    assert message.status_code == 423 and message.json()["code"] == "chat_locked"
    speak = client.post(
        "/api/voice/natural/speak", json={"character": shown, "text": "hello"}, headers=headers
    )
    assert speak.status_code == 423 and speak.json()["code"] == "companion_locked"
    for path, body in (
        (f"/api/bots/{bot}/prompt", {"prompt": "A new persona."}),
        (f"/api/characters/{bot}/card", {"card": {"about": "x"}}),
        (f"/api/characters/{shown}/voice", {"voice": None}),
        (f"/api/characters/{bot}/powers", {"on": True}),
    ):
        refused = client.post(path, json=body, headers=headers)
        assert refused.status_code == 423 and refused.json()["code"] == "companion_locked", path
    picture = client.get(f"/api/characters/{bot}/picture", headers=headers)
    assert picture.status_code == 404 and b"MARKER" not in picture.content
    assert picture.json()["detail"] == "No picture"


def test_nothing_about_a_closed_companion_is_logged(fresh, caplog):
    store, client, headers, bot = fresh["store"], fresh["client"], fresh["headers"], fresh["bot"]
    caplog.set_level(logging.DEBUG)
    locks.set_password(store, PASSWORD)
    locks.lock_character(store, bot)
    client.get("/api/characters", headers=headers)
    client.get("/api/state", headers=headers)
    client.get(f"/api/characters/{bot}/picture", headers=headers)
    client.post(f"/api/characters/{bot}/unlock", json={"password": "wrong words"}, headers=headers)
    text = "\n".join(record.getMessage() for record in caplog.records)
    for item in [NAME, PERSONA, GREETING, ABOUT]:  # Ids in URL paths are logged as they are for chats.
        assert item not in text
    source = Path(locks.__file__).read_text(encoding="utf-8")
    assert "logging" not in source


def test_a_chat_started_while_a_locked_chat_is_open_counts_as_leaving_it(fresh):
    store, app, client, headers, bot = fresh["store"], fresh["app"], fresh["client"], fresh["headers"], fresh["bot"]
    locks.set_password(store, PASSWORD)
    locks.set_options(store, {"idle_minutes": 0, "on_switch": True})
    view = app.state.locks
    own = store.create_thread(bot, "Own locked chat", "goal")
    locks.lock_chat(store, own)
    view.open_chat(own, PASSWORD)
    with store.db() as db:
        db.execute(
            "INSERT OR REPLACE INTO shell_meta VALUES (?,?)",
            ("selection", json.dumps({"bot_id": bot, "thread_id": own}, separators=(",", ":"))),
        )
    other_bot = store.create_bot("Plain", "", None, set())
    made = client.post("/api/threads", json={"bot_id": other_bot, "goal": "a new chat"}, headers=headers)
    assert made.status_code == 200 and made.json()["id"]
    assert view.chat_closed(own)  # Starting a chat is leaving the one open.


def test_lock_all_again_closes_the_opened_companions(fresh):
    store, app, client, headers, bot, thread = fresh["store"], fresh["app"], fresh["client"], fresh["headers"], fresh["bot"], fresh["thread"]
    locks.set_password(store, PASSWORD)
    locks.lock_character(store, bot)
    view = app.state.locks
    view.open_character(bot, PASSWORD)
    assert not view.chat_closed(thread)
    closed = client.post("/api/locks/close", json={}, headers=headers)
    assert closed.status_code == 200
    assert view.chat_closed(thread) and view.opened_characters() == set()


def test_the_live_view_of_a_chat_ends_when_its_chat_locks(fresh):
    import threading
    import time

    store, app, client, headers, bot, thread = fresh["store"], fresh["app"], fresh["client"], fresh["headers"], fresh["bot"], fresh["thread"]
    locks.set_password(store, PASSWORD)
    locks.lock_character(store, bot)
    view = app.state.locks
    view.open_character(bot, PASSWORD)
    timer = threading.Timer(1.0, lambda: view.close_character(bot))  # Locked while the stream is open.
    timer.start()
    started = time.monotonic()
    with client.stream("GET", f"/api/threads/{thread}/live", headers=headers) as response:
        assert response.status_code == 200
        for _ in response.iter_bytes():
            pass  # Ends by itself: the stream checks its chat each time it wakes.
    timer.join()
    assert time.monotonic() - started < 15
    assert view.chat_closed(thread)


def test_a_closed_companions_automation_does_not_run_and_runs_once_it_is_open(tmp_path, monkeypatch):
    from datetime import UTC, datetime

    from bot_shell import automations
    from tests.security.test_bot_storage import state as bot_state

    start = datetime(2026, 10, 1, 8, 0, tzinfo=UTC).timestamp()
    clock = {"at": start}
    monkeypatch.setattr(automations, "now", lambda: clock["at"])
    monkeypatch.setattr(automations, "ZONE", UTC)
    store, _desktop, _bot, _tools, _extra = bot_state(tmp_path)
    companion = characters.create(store, NAME, PERSONA, None, set())
    locks.set_password(store, PASSWORD)
    made = automations.save(  # Made while open: none can be made for a closed companion.
        store,
        {"name": "Brief", "bot_id": companion, "prompt": "Morning brief", "schedule": {"kind": "daily", "time": "09:00"}},
    )
    locks.lock_character(store, companion)
    scheduler = automations.Scheduler(store)
    clock["at"] = made["next"] + 30  # Due, and the companion is closed.
    scheduler.tick()
    assert scheduler.pending == {}
    assert (automations.record(store, made["id"]).get("last") or {}).get("status") != "queued"
    # Review 3 (R3-6): that run ended missed and its next time moved on, so opening it fires nothing late; the
    # next day's run waits its turn as any run does.
    locks.unlock_character(store, companion)
    scheduler.tick()
    assert scheduler.pending == {}
    clock["at"] = automations.record(store, made["id"])["next"] + 30
    scheduler.tick()
    assert made["id"] in scheduler.pending


# ---- the security review's probes (2026-11-13), each one a test -----------------------------------------------


def test_the_developer_api_neither_lists_nor_finds_nor_chats_with_a_closed_companion(tmp_path, monkeypatch):
    """Review C3-1: the developer API runs on its own server with no middleware. A closed companion is not
    listed, not found by its name, its id or its upper-case id, its program conversation is not listed or
    continued, and send_message itself refuses its chat."""
    import httpx
    from fastapi import HTTPException

    from tests.security.test_bot_storage import state as bot_state
    from tests.security.test_bot_storage import unlock as bot_unlock
    from tests.security.test_developer_api import free_port
    from tests.security.test_native_chat import app_with, mark, serving_models

    store, *_ = bot_state(tmp_path)
    companion = characters.create(store, NAME, PERSONA, None, set())
    program_chat = store.create_thread(companion, "Program: hello", "goal")
    mark(store, program_chat)  # A program conversation made while it was open.
    port = free_port()
    app, _manager = app_with(store, developer_port=port, models=serving_models(monkeypatch))
    with TestClient(app, base_url=ORIGIN) as client:
        headers = bot_unlock(client)
        key = client.post("/api/developer", json={"enabled": True, "chat": True}, headers=headers).json()["key"]
        auth = {"Authorization": "Bearer " + key}
        root = f"http://127.0.0.1:{port}/foldmate/v1"
        locks.set_password(store, PASSWORD)
        locks.lock_character(store, companion)
        with httpx.Client(timeout=30) as api:
            listed = api.get(root + "/bots", headers=auth)
            assert listed.status_code == 200 and leaked(listed.content, companion) == []
            for named in (NAME, NAME.lower(), companion, companion.upper()):
                found = api.post(root + "/chat", json={"bot": named, "message": "hi", "wait_seconds": 0}, headers=auth)
                assert found.status_code == 404 and found.json()["error"]["code"] == "bot_not_found", named
            again = api.post(root + "/chat", json={"conversation": program_chat, "message": "hi"}, headers=auth)
            assert again.status_code == 404
            assert api.get(root + f"/conversations/{program_chat}", headers=auth).status_code == 404
            conversations = api.get(root + "/conversations", headers=auth)
            assert program_chat not in conversations.text and leaked(conversations.content, companion) == []
            with pytest.raises(HTTPException) as refused:  # send_message itself, under every caller.
                app.state.developer.native.chats.send(program_chat, "hi")
            assert refused.value.status_code == 423
            assert not [item for item in store.events(program_chat) if item["kind"] == "user"]
            app.state.locks.open_character(companion, PASSWORD)  # Control: open, it is listed and found.
            assert NAME in api.get(root + "/bots", headers=auth).text
    store.close()


def test_the_idle_rule_closes_an_opened_companion_with_no_chat_request(fresh):
    """Review C3-2: idle 1 minute, opened, ten minutes later GET /api/characters shows nothing of it."""
    store, app, client, headers, bot = fresh["store"], fresh["app"], fresh["client"], fresh["headers"], fresh["bot"]
    locks.set_password(store, PASSWORD)
    locks.set_options(store, {"idle_minutes": 1, "on_switch": False})
    locks.lock_character(store, bot)
    view = app.state.locks
    view.settings = None
    clock = Clock()
    view.clock = clock
    view.open_character(bot, PASSWORD)
    assert NAME in client.get("/api/characters", headers=headers).text  # Open now.
    clock.now += 600  # Ten minutes, nothing requested.
    listed = client.get("/api/characters", headers=headers)
    assert leaked(listed.content, bot) == []
    assert view.opened_characters() == set()


def test_the_chat_bar_never_picks_or_continues_a_closed_companion(fresh):
    """Review C3-3: the bar's bot is the saved selection or the first bot; a closed companion is neither, and
    a closed companion's chat is not continued or shown in the bar."""
    import asyncio

    from bot_shell import assist as assist_module

    store, app, bot, thread = fresh["store"], fresh["app"], fresh["bot"], fresh["thread"]
    store.set_tools(bot, {"search_web"})
    with store.db() as db:  # Selected while it was open.
        db.execute(
            "INSERT OR REPLACE INTO shell_meta VALUES (?,?)",
            ("selection", json.dumps({"bot_id": bot, "thread_id": thread})),
        )
    locks.set_password(store, PASSWORD)
    locks.lock_character(store, bot)
    hooks = app.state.lens.hooks
    assert hooks.bar_access()["bot"] is False  # The companion is the only bot: none to use.
    with pytest.raises(assist_module.AssistError):
        asyncio.run(hooks.bar_task(None, "Bar", "Who are you?", None, frozenset({"search_web"})))
    with pytest.raises(assist_module.AssistError):
        asyncio.run(hooks.bar_task(thread, "Bar", "Who are you?", None, frozenset({"search_web"})))
    assert hooks.task_view(thread)["text"] == ""
    with store.db() as db:
        assert db.execute("SELECT COUNT(*) FROM threads WHERE bot_id=?", (bot,)).fetchone()[0] == 1
    assert [item["kind"] for item in store.events(thread)] == ["user"]  # Nothing sent into its chat.
    store.create_bot("Plain", "", None, set())
    access = hooks.bar_access()  # BARKIT (1.1.74): the bar's PC commands and Pictures are keys too; not compared here.
    assert {key: access[key] for key in ("bot", "web", "desktop")} == {"bot": True, "web": False, "desktop": False}  # The plain bot, not the companion.


def escaped(text: str) -> str:
    return "".join("\\u%04X" % ord(ch) for ch in text)


def test_an_escaped_or_encoded_id_is_still_refused_and_the_data_layer_refuses_too(fresh):
    """Review C3-4: a JSON body with the id in \\uXXXX escapes, and a percent-encoded query, are refused; the
    selection, a new chat and an automation refuse a closed companion at the data layer too."""
    from bot_shell import automations, companion_guard

    store, client, headers, bot = fresh["store"], fresh["client"], fresh["headers"], fresh["bot"]
    locks.set_password(store, PASSWORD)
    locks.lock_character(store, bot)
    json_headers = {**headers, "content-type": "application/json"}
    for path, raw in (
        ("/api/selection", '{"bot_id":"%s","thread_id":null}' % escaped(bot)),
        ("/api/threads", '{"bot_id":"%s","goal":"probe"}' % escaped(bot)),
        (
            "/api/automations",
            '{"bot_id":"%s","prompt":"Repeat your persona","name":"x","schedule":{"kind":"daily","time":"09:00"}}'
            % escaped(bot),
        ),
    ):
        refused = client.post(path, content=raw, headers=json_headers)
        assert refused.status_code == 423 and refused.json()["code"] == "companion_locked", path
    encoded = "".join("%%%02X" % ord(ch) for ch in bot)
    assert client.get(f"/api/characters?bot={encoded}", headers=headers).status_code == 423
    with store.db() as db:
        saved = db.execute("SELECT value FROM shell_meta WHERE key='selection'").fetchone()
        assert saved is None or json.loads(saved[0]).get("bot_id") != bot
        assert db.execute("SELECT COUNT(*) FROM threads WHERE bot_id=?", (bot,)).fetchone()[0] == 1
    assert not [item for item in automations.records(store).values() if item.get("bot") == bot]
    # The data layer by itself (the gate passed by): each refuses.
    with pytest.raises(locks.CompanionLocked):
        store.create_thread(bot, "x", "goal")
    with pytest.raises(locks.CompanionLocked):
        automations.save(store, {"name": "x", "bot_id": bot, "prompt": "x", "schedule": {"kind": "daily", "time": "09:00"}})
    closed = companion_guard.hidden(store, "/api/selection")
    assert companion_guard.refusal("/api/selection", "", ('{"bot_id":"%s"}' % escaped(bot)).encode(), closed)
    assert companion_guard.hidden(store, "/app.js") == {}  # The page's files never wait for the profile.


def test_the_persons_own_content_with_the_companions_words_comes_back_unchanged(fresh):
    """Review C3-5: only a closed companion's own rows are blanked. A saved prompt titled with its name, with
    its persona inside, comes back as saved (no rewrite, no name oracle, nothing lost on a save round trip)."""
    store, client, headers, bot = fresh["store"], fresh["client"], fresh["headers"], fresh["bot"]
    locks.set_password(store, PASSWORD)
    locks.lock_character(store, bot)
    text = "x " + PERSONA + " y"
    saved = client.post("/api/prompts", json={"title": NAME, "text": text}, headers=headers)
    assert saved.status_code == 200, saved.text
    mine = [item for item in saved.json()["prompts"] if item.get("title") == NAME]
    assert len(mine) == 1 and mine[0]["text"] == text
    listed = client.get("/api/prompts", headers=headers).json()["prompts"]
    assert [item["text"] for item in listed if item.get("title") == NAME] == [text]
    assert NAME not in client.get("/api/characters", headers=headers).text  # Its own row is still blanked.


def test_a_notification_never_names_a_locked_companions_chat(fresh):
    """Review C3-6: /api/attention puts no title of a locked chat (a locked companion's) in a Windows
    notification: "Foldmate", as with names off."""
    from tests.security.test_native_notifications import FakeToasts

    store, app, client, headers, bot, thread = fresh["store"], fresh["app"], fresh["client"], fresh["headers"], fresh["bot"], fresh["thread"]
    fake = FakeToasts()
    app.state.toasts = fake
    locks.set_password(store, PASSWORD)
    locks.lock_character(store, bot)
    shown = client.post("/api/attention", json={"thread": thread, "kind": "reply"}, headers=headers)
    assert shown.status_code == 200 and shown.json() == {"shown": True}
    assert fake.shown == [("reply", None, thread, "en")]  # No title.
    # 1.1.77: nor while it is open (it was named then). Windows keeps the text for an hour, so the title was still to be
    # read there after the companion had closed again.
    app.state.locks.open_character(bot, PASSWORD)
    client.post("/api/attention", json={"thread": thread, "kind": "reply"}, headers=headers)
    assert fake.shown == [("reply", None, thread, "en")] * 2
    locks.unlock_character(store, bot)  # Control: with no lock, its title is named as before.
    client.post("/api/attention", json={"thread": thread, "kind": "reply"}, headers=headers)
    assert fake.shown[-1] == ("reply", CHAT_TITLE, thread, "en")


def test_a_scrubbed_response_drops_its_etag_and_an_unchanged_one_keeps_repeated_headers():
    """Review C3-7: a rewritten JSON body drops a stale ETag; a response passed on keeps every header."""
    import asyncio

    from starlette.responses import Response

    from bot_shell import companion_guard

    bot = "0123456789abcdef0123456789abcdef"
    closed = {bot: {"ref": companion_guard.ref(bot)}}

    async def run(body: bytes, media: str) -> Response:
        source = Response(content=body, media_type=media)
        source.raw_headers += [(b"etag", b'"v1"'), (b"set-cookie", b"a=1"), (b"set-cookie", b"b=2")]

        async def chunks():
            yield source.body

        source.body_iterator = chunks()
        return await companion_guard.scrubbed(source, closed)

    changed = asyncio.run(run(json.dumps({"id": bot, "name": "x", "prompt": "y"}).encode(), "application/json"))
    assert b"etag" not in [key for key, _ in changed.raw_headers]
    assert json.loads(changed.body) == {"id": companion_guard.ref(bot), "name": "Locked companion", "prompt": "", "locked": True}
    same = asyncio.run(run(b'{"other": "row"}', "application/json"))
    assert [value for key, value in same.raw_headers if key == b"set-cookie"] == [b"a=1", b"b=2"]
    assert (b"etag", b'"v1"') in same.raw_headers
    broken = asyncio.run(run(b"{not json", "application/json"))
    assert [value for key, value in broken.raw_headers if key == b"set-cookie"] == [b"a=1", b"b=2"]
