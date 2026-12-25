"""A locked companion opens on the phone with the PC's lock password, for that phone only (1.1.68, PHONECOMP; the owner,
2026-12-01: the phone "should be able to see and use locked companions").

* Before the password its row carries only what the PC's own list shows of it (the "Locked companion" tile: its ref,
  locked, not open), plus can_unlock; its name, picture and chats are nowhere on any phone route.
* POST /api/characters/{ref}/unlock {"password"} opens it for this phone only: its row, portrait and chats come back,
  and sending and a new chat work, while the PC and every other phone still see it closed. The PC's own opening never
  opens it on a phone. A chat under it opens with the chat's unlock too (one password, as on the PC); a chat with its
  own lock still needs its own.
* The same password, tries and waits as the chat unlock (shared with the PC), the app password too; Lock now, the PC's
  Lock, the idle option, a permissions change and the phone's revoke, sign-out or Unpair close it again.
* An unknown ref, or a companion this phone may not see, answers as "not available", with no try counted.

Synthetic profiles and mocked helpers only; no Tailscale, Tor, phone or network."""

from __future__ import annotations

import asyncio
import json
import logging

from fastapi.testclient import TestClient

from bot_shell import characters, companion_guard, locks
from bot_shell.web import ORIGIN
from tests.security.test_desktop_control import unlock
from tests.security.test_remote_access import ALL, Phone, build, enable, pair, wait_for

GROUP = [*ALL, "companions"]
PASSWORD = "synthetic unlock words 1168"  # noqa: S105 -- a synthetic test value
WRONG = "wrong guess QZX 1168"
NAME = "MARKER-NAME-PC1168"
PERSONA = "MARKER-PERSONA-PC1168 A calm helper."
CHAT_TITLE = "MARKER-CHAT-PC1168"
PICTURE = b"\x89PNG\r\n\x1a\n" + b"MARKER-PICTURE-PC1168" + b"\x00" * 32
MARKERS = [NAME.encode(), PERSONA.encode(), CHAT_TITLE.encode(), b"MARKER-PICTURE-PC1168"]
SAID = "This chat is locked. Type the password for your chats to open it on this phone."


class Clock:
    def __init__(self) -> None:
        self.now = 7000.0

    def __call__(self) -> float:
        return self.now


def world(tmp_path):
    h = build(tmp_path)
    client = TestClient(h.app, base_url=ORIGIN)
    client.__enter__()
    headers = unlock(client)
    enable(client, headers)
    h.companion = characters.create(h.store, NAME, PERSONA, None, {"search_web"})  # Its tools are a setting too.
    characters.set_picture(h.store, h.companion, PICTURE)
    h.chat = h.store.create_thread(h.companion, CHAT_TITLE, "goal")
    h.store.append(h.chat, "user", {"text": "MARKER words PC1168"})
    phone = Phone(client, h.app)
    h.device = pair(client, headers, phone, [h.bot], caps=GROUP)
    locks.set_password(h.store, PASSWORD)
    locks.lock_character(h.store, h.companion)
    h.view = locks.VIEWS[h.store]
    h.ref = companion_guard.ref(h.companion)
    return h, client, headers, phone


def finish(h, client):
    client.__exit__(None, None, None)
    h.store.close()


def open_companion(phone, ref, password=PASSWORD, **extra):
    return phone.post(f"/api/characters/{ref}/unlock", {"password": password} | extra)


def tile(phone):
    rows = [row for row in phone.get("/api/characters").json()["characters"] if row.get("locked") and not row["open"]]
    return rows[0] if len(rows) == 1 else None


def nothing_of_it(phone, h):
    for path in ("/api/characters", "/api/session", "/api/thread-status", f"/api/characters/{h.companion}/picture",
                 f"/api/characters/{h.ref}/picture", "/api/automations"):
        body = phone.get(path).content
        found = [item for item in [*MARKERS, h.companion.encode()] if item in body]
        assert found == [], (path, found)
    return True


def closed_chat(response):
    data = response.json()
    return (response.status_code == 423 and data.get("code") == "chat_locked" and data.get("can_unlock") is True
            and data.get("key") == "phone.chat_locked" and data.get("detail") == SAID)


def test_before_the_password_the_row_is_the_pcs_tile_and_says_it_opens_here(tmp_path):
    h, client, headers, phone = world(tmp_path)
    try:
        assert nothing_of_it(phone, h)
        row = tile(phone)
        assert row is not None and row["id"] == h.ref and row["ref"] == h.ref and row["name"] == "Locked companion"
        assert row["can_unlock"] is True and "editable" not in row
        pc = next(item for item in client.get("/api/characters", headers=headers).json()["characters"] if item.get("locked"))
        shown = {key for key, value in row.items() if value not in ("", None, [], {}, False)}
        assert shown - {"can_unlock", "thumb"} <= {key for key, value in pc.items() if value not in ("", None, [], {}, False)}
        assert closed_chat(phone.get(f"/api/threads/{h.chat}"))
        listed = next(item for item in phone.get("/api/session").json()["threads"] if item["id"] == h.chat)
        assert listed["title"] == "" and listed["open"] is False and listed["can_unlock"] is True
        named = phone.get(f"/api/characters/{h.companion}/timers")
        assert named.status_code == 423 and named.json()["can_unlock"] is True
        bot = next(item for item in phone.get("/api/session").json()["bots"] if item["id"] == h.ref)
        assert bot["name"] == "Locked companion" and bot["web"] is False and bot["coding"] is False
    finally:
        finish(h, client)


def test_the_password_opens_it_for_this_phone_only(tmp_path):
    h, client, headers, phone = world(tmp_path)
    try:
        other = Phone(client, h.app)
        pair(client, headers, other, [h.bot], caps=GROUP, name="Second phone")
        wrong = open_companion(phone, h.ref, WRONG)
        assert wrong.status_code == 403 and wrong.json() == {
            "detail": "That password isn't right", "code": "wrong_password", "key": "hosterr.lock_wrong_password"}
        opened = open_companion(phone, h.ref)
        assert opened.status_code == 200 and opened.json() == {"locked": True, "open": True, "ref": h.ref}, opened.text
        rows = {row["ref"]: row for row in phone.get("/api/characters").json()["characters"]}
        assert rows[h.ref]["name"] == NAME and rows[h.ref]["id"] == h.companion and rows[h.ref]["open"] is True
        assert rows[h.ref]["editable"] is False and "can_unlock" not in rows[h.ref]
        assert phone.get(f"/api/characters/{h.companion}/picture").content == PICTURE
        assert phone.get(f"/api/threads/{h.chat}").status_code == 200
        bot = next(item for item in phone.get("/api/session").json()["bots"] if item["id"] == h.companion)
        assert bot["name"] == NAME and bot["web"] is True  # The flag the row before the password never had.
        listed = next(item for item in phone.get("/api/session").json()["threads"] if item["id"] == h.chat)
        assert listed["title"] == CHAT_TITLE and "can_unlock" not in listed
        sent = phone.post(f"/api/threads/{h.chat}/messages", {"text": "hello PC1168"}, rid="phonecomp-unlock-send-0001")
        assert sent.status_code == 200, sent.text
        made = phone.post("/api/threads", {"bot_id": h.companion, "text": "a new chat PC1168"},
                          rid="phonecomp-unlock-new-0001")
        assert made.status_code == 200, made.text
        # The PC never sees it open because a phone opened it: its view, its list, its routes, its data layer.
        assert h.view.opened_characters() == set() and locks.companion_closed(h.store, h.companion)
        assert NAME not in client.get("/api/characters", headers=headers).text
        assert client.get(f"/api/threads/{h.chat}", headers=headers).status_code == 423
        refused = client.post(f"/api/threads/{h.chat}/messages", json={"text": "hi"}, headers=headers)
        assert refused.status_code == 423
        # Nor does another phone.
        assert nothing_of_it(other, h) and tile(other)["can_unlock"] is True
        assert closed_chat(other.get(f"/api/threads/{h.chat}"))
    finally:
        finish(h, client)


def test_the_pcs_opening_stays_on_the_pc(tmp_path):
    """Stricter than before 1.1.68 (a companion the PC opened was open on every phone), as for chats in 1.1.67."""
    h, client, headers, phone = world(tmp_path)
    try:
        h.view.open_character(h.companion, PASSWORD)
        assert NAME in client.get("/api/characters", headers=headers).text
        assert nothing_of_it(phone, h) and tile(phone)["can_unlock"] is True
        assert closed_chat(phone.get(f"/api/threads/{h.chat}"))
        sent = phone.post(f"/api/threads/{h.chat}/messages", {"text": "hi"}, rid="phonecomp-unlock-send-0002")
        assert closed_chat(sent), sent.text
        # The PC's Hidden tab neither.
        h.view.open_hidden(PASSWORD)
        assert nothing_of_it(phone, h)
    finally:
        finish(h, client)


def test_a_chat_under_it_opens_with_the_chats_unlock_and_its_own_lock_still_counts(tmp_path):
    h, client, headers, phone = world(tmp_path)
    try:
        locks.unlock_character(h.store, h.companion)  # A new chat with it is made only while it is open.
        own = h.store.create_thread(h.companion, "Own lock PC1168", "goal")
        locks.lock_chat(h.store, own)
        locks.lock_character(h.store, h.companion)
        opened = phone.post(f"/api/threads/{h.chat}/unlock", {"password": PASSWORD})  # The 1.1.67 app's own way.
        assert opened.status_code == 200 and opened.json() == {"locked": True, "open": True}, opened.text
        assert phone.get(f"/api/threads/{h.chat}").status_code == 200
        assert NAME in phone.get("/api/characters").text  # One password, as on the PC: its companion opened too.
        assert closed_chat(phone.get(f"/api/threads/{own}"))  # A chat with its own lock still asks.
        assert phone.post(f"/api/threads/{own}/unlock", {"password": PASSWORD}).status_code == 200
        assert phone.get(f"/api/threads/{own}").status_code == 200
        assert h.view.opened_characters() == set() and h.view.chat_closed(own)
    finally:
        finish(h, client)


def test_the_tries_and_waits_are_the_chat_unlocks(tmp_path):
    h, client, headers, phone = world(tmp_path)
    try:
        h.view.clock = clock = Clock()
        locks.lock_chat(h.store, h.thread)
        for _ in range(locks.FREE_TRIES - 2):
            assert open_companion(phone, h.ref, WRONG).status_code == 403
        assert phone.post(f"/api/threads/{h.thread}/unlock", {"password": WRONG}).status_code == 403
        assert h.view.failures == locks.FREE_TRIES - 1  # One count for both routes and the PC.
        on_pc = client.post(f"/api/characters/{h.companion}/unlock", json={"password": WRONG}, headers=headers)
        assert on_pc.status_code == 409  # The fifth, on the PC, starts the wait for every route.
        held = open_companion(phone, h.ref)
        assert held.status_code == 429, held.text
        body = held.json()
        assert body["code"] == "too_many_tries" and body["key"] == "locks.err_too_many_tries"
        assert body["retry_after"] == locks.WAIT_SECONDS + 1 and held.headers["Retry-After"] == str(body["retry_after"])
        assert phone.post(f"/api/threads/{h.thread}/unlock", {"password": PASSWORD}).status_code == 429
        assert nothing_of_it(phone, h)
        clock.now += locks.WAIT_SECONDS + 1
        assert open_companion(phone, h.ref).status_code == 200 and h.view.failures == 0
    finally:
        finish(h, client)


def test_lock_now_the_pcs_lock_idle_permissions_and_unpairing_close_it(tmp_path):
    h, client, headers, phone = world(tmp_path)
    try:
        def opened() -> bool:
            return phone.get(f"/api/threads/{h.chat}").status_code == 200

        assert open_companion(phone, h.ref).status_code == 200 and opened()
        assert client.post("/api/locks/close", json={}, headers=headers).status_code == 200  # Lock now.
        assert not opened() and nothing_of_it(phone, h)
        assert open_companion(phone, h.ref).status_code == 200 and opened()
        assert client.post(f"/api/characters/{h.ref}/lock", json={}, headers=headers).status_code == 200  # The PC's Lock.
        assert not opened()
        h.view.clock = clock = Clock()
        locks.set_options(h.store, {"idle_minutes": 1, "on_switch": False})
        assert open_companion(phone, h.ref).status_code == 200
        clock.now += 50
        assert opened()  # A look starts its clock again.
        clock.now += 50
        assert phone.get(f"/api/characters/{h.companion}/picture").status_code == 200  # Its own routes too.
        clock.now += 50
        assert opened()
        clock.now += 61
        assert not opened() and nothing_of_it(phone, h)
        locks.set_options(h.store, {"idle_minutes": 0, "on_switch": False})
        assert open_companion(phone, h.ref).status_code == 200 and opened()
        changed = client.post(f"/api/remote/devices/{h.device}", json={"bots": [h.bot], "capabilities": [*GROUP, "documents"]},
                              headers=headers)
        assert changed.status_code == 200 and not opened()  # A permissions change closes its openings (PL67-06).
        assert open_companion(phone, h.ref).status_code == 200 and h.device in h.view.devices
        assert phone.post("/api/logout", {}).status_code == 200
        assert h.device not in h.view.devices
        device = pair(client, headers, phone, [h.bot], caps=GROUP)
        assert open_companion(phone, h.ref).status_code == 200 and device in h.view.devices
        assert phone.post("/api/pair/forget", {}, rid="phonecomp-unpair-0001").status_code == 200
        assert device not in h.view.devices
    finally:
        finish(h, client)


def test_an_unknown_ref_or_one_this_phone_may_not_see_answers_alike_and_counts_no_try(tmp_path):
    h, client, headers, phone = world(tmp_path)
    try:
        bare = Phone(client, h.app)
        pair(client, headers, bare, [h.bot], caps=ALL, name="No companions phone")
        answers = [open_companion(phone, "0" * 24), open_companion(phone, h.thread), open_companion(bare, h.ref),
                   open_companion(bare, h.companion), open_companion(phone, h.ref, remove=True)]
        assert [answer.status_code for answer in answers[:4]] == [404] * 4
        assert {answer.text for answer in answers[:4]} == {answers[0].text} and NAME not in answers[0].text
        assert answers[4].status_code == 400  # Only the password: the PC's "remove" is not the phone's.
        assert h.view.failures == 0 and h.view.devices == {}
        plain = characters.create(h.store, "Open companion PC1168", "Not locked.", None, set())
        assert open_companion(phone, companion_guard.ref(plain), WRONG).status_code == 404  # A ref is a locked one's.
        assert open_companion(phone, plain, WRONG).json() == {"locked": False, "open": True,
                                                              "ref": companion_guard.ref(plain)}
        assert h.view.failures == 0
    finally:
        finish(h, client)


def test_the_app_password_stops_it_first(tmp_path):
    h, client, headers, phone = world(tmp_path)
    try:
        locks.set_startup(h.store, True)
        h.view.app_open = False
        answer = open_companion(phone, h.ref)
        assert answer.status_code == 423 and answer.json()["code"] == "app_password"
        assert h.view.failures == 0 and h.view.devices == {}
    finally:
        finish(h, client)


def test_the_data_layer_reads_the_phones_own_openings_only_inside_its_requests(tmp_path):
    h, client, headers, phone = world(tmp_path)
    try:
        assert open_companion(phone, h.ref).status_code == 200
        assert locks.companion_closed(h.store, h.companion)  # The PC's.
        with locks.phone_view(h.device):
            assert not locks.companion_closed(h.store, h.companion)
            assert locks.closed_companions(h.store) == set()
        with locks.phone_view("f" * 16):  # Another phone's.
            assert locks.companion_closed(h.store, h.companion)
        with locks.turn_phone(h.device):  # A reply this phone started.
            assert not locks.companion_closed(h.store, h.companion)
        with locks.turn_phone(""):  # A phone's turn this run doesn't know: no phone's openings.
            assert locks.companion_closed(h.store, h.companion)
        assert locks.companion_closed(h.store, h.companion)
    finally:
        finish(h, client)


def test_a_message_this_phone_queued_under_it_goes_on_while_the_pc_has_it_closed(tmp_path):
    """The queue's companion check (C3 review) reads the queuing phone's own openings: before 1.1.68's fix it paused
    with "Locked. Open it to resume." because the PC has the companion closed."""
    gate: dict[str, asyncio.Event] = {}

    async def complete(*_args, **_kwargs):
        gate.setdefault("open", asyncio.Event())
        await gate["open"].wait()
        return {"role": "assistant", "content": "ok"}

    h = build(tmp_path, complete=complete)
    client = TestClient(h.app, base_url=ORIGIN)
    client.__enter__()
    try:
        headers = unlock(client)
        enable(client, headers)
        companion = characters.create(h.store, NAME, PERSONA, None, set())
        chat = h.store.create_thread(companion, CHAT_TITLE, "goal")
        phone = Phone(client, h.app)
        pair(client, headers, phone, [h.bot], caps=GROUP)
        locks.set_password(h.store, PASSWORD)
        locks.lock_character(h.store, companion)
        assert open_companion(phone, companion_guard.ref(companion)).status_code == 200
        first = phone.post(f"/api/threads/{chat}/messages", {"text": "First PC1168"}, rid="phonecomp-queue-send-0001")
        assert first.status_code == 200 and first.json()["started"] is True, first.text
        wait_for(client, lambda: "open" in gate)
        queued = phone.post(f"/api/threads/{chat}/messages", {"text": "Queued PC1168"}, rid="phonecomp-queue-send-0002")
        assert queued.status_code == 200 and queued.json()["queued"] is True, queued.text
        client.portal.call(lambda: gate["open"].set())
        wait_for(client, lambda: not h.app.state.jobs.get(chat) or h.app.state.jobs[chat].done())
        with h.store.db() as db:
            users = [json.loads(row[0]).get("text") for row in db.execute(
                "SELECT body FROM events WHERE thread_id=? AND kind='user' ORDER BY id", (chat,)).fetchall()]
        assert users == ["First PC1168", "Queued PC1168"], users
        shown = phone.get(f"/api/threads/{chat}?after=0").json()["message_queue"]
        assert shown["items"] == [] and not shown.get("paused"), shown
    finally:
        client.__exit__(None, None, None)
        h.store.close()


def test_a_worker_a_phones_message_started_reads_the_pcs_next_turn_as_the_pc(tmp_path):
    """A reply's worker started by a phone's request never keeps that request's phone (locks.PHONE_VIEW): the PC's
    message it answers next reads companions as the PC (else a companion only that phone opened could speak there)."""
    seen: list = []
    gate: dict[str, asyncio.Event] = {}

    async def complete(*_args, **_kwargs):
        seen.append(locks.viewer())
        gate.setdefault("open", asyncio.Event())
        await gate["open"].wait()
        return {"role": "assistant", "content": "ok"}

    h = build(tmp_path, complete=complete)
    client = TestClient(h.app, base_url=ORIGIN)
    client.__enter__()
    try:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        device = pair(client, headers, phone, [h.bot], caps=GROUP)
        first = phone.post(f"/api/threads/{h.thread}/messages", {"text": "From the phone"}, rid="phonecomp-worker-send-01")
        assert first.status_code == 200 and first.json()["started"] is True, first.text
        wait_for(client, lambda: "open" in gate)
        queued = client.post(f"/api/threads/{h.thread}/messages", json={"text": "From the PC"}, headers=headers)
        assert queued.json()["queued"] is True, queued.text
        client.portal.call(lambda: gate["open"].set())
        wait_for(client, lambda: h.app.state.jobs[h.thread].done() and len(seen) >= 2)
        assert seen[0] == device and seen[-1] is None, seen  # The phone's turn as that phone; the PC's as the PC.
    finally:
        client.__exit__(None, None, None)
        h.store.close()


def test_the_password_is_never_logged_kept_or_answered(tmp_path, caplog, capfd):
    caplog.set_level(logging.DEBUG)
    h, client, headers, phone = world(tmp_path)
    try:
        answers = [open_companion(phone, h.ref, WRONG), open_companion(phone, h.ref), phone.get("/api/characters")]
        assert answers[1].status_code == 200
        assert h.remote.data["requests"] == {}
        out, err = capfd.readouterr()
        seen = [answer.text + json.dumps(dict(answer.headers)) for answer in answers]
        seen += [caplog.text, out, err, json.dumps(h.remote.data)]
        seen += [path.read_bytes().decode("latin-1") for path in tmp_path.rglob("*") if path.is_file()]
        for secret in (PASSWORD, WRONG):
            assert not [text for text in seen if secret in text], secret
        assert NAME not in caplog.text
    finally:
        finish(h, client)


def test_a_closed_companions_fallback_voice_is_blank_on_both_apps(tmp_path):
    """Its Kokoro voice (what speaks while a chosen Supertonic voice isn't installed) is one of its settings, as its
    voice is: blank on the PC's tile and the phone's before the password, back once opened."""
    h, client, headers, phone = world(tmp_path)
    try:
        talker = characters.create(h.store, "MARKER-VOICE-PC1168", "Persona.", "st-f1", set())
        locks.lock_character(h.store, talker)
        ref = companion_guard.ref(talker)

        def rows() -> list[dict]:
            pc = client.get("/api/characters", headers=headers).json()["characters"]
            here = phone.get("/api/characters").json()["characters"]
            return [next(row for row in listed if row["ref"] in (ref,)) for listed in (pc, here)]

        assert [row.get("voice_kokoro") for row in rows()] == ["", ""]
        h.view.open_character(talker, PASSWORD)
        assert open_companion(phone, ref).status_code == 200
        assert all(row.get("voice_kokoro") for row in rows())  # Open on both: its own fallback voice, as before.
    finally:
        finish(h, client)
