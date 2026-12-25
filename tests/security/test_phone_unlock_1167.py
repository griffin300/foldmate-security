"""A paired phone opens a locked chat with the lock password (1.1.67, PHONELOCK; the owner, 2026-11-29: "mobile should
be able to use locked chats by entering the password normally of course", and "on the app, it loses connection when
trying to talk to a chat").

* POST /api/threads/{t}/unlock {"password"} on the phone opens it for that phone only: the PC and every other phone
  still see it closed, and the PC's own opening never opens it on a phone.
* The password is the PC's, with the PC's tries and waits: a wrong one from the phone counts toward the same wait.
* Lock now, locking it again, the idle option, the switch option, quit, and the phone's revoke, sign-out or Unpair
  close it on the phone at once.
* The password is never logged, kept or answered. A phone that isn't paired learns nothing; another bot's chat
  answers 404, as today, with no try counted.
* While closed, its 423 and its list row say so plainly: code chat_locked and can_unlock.

Synthetic profiles and mocked helpers only; no Tailscale, Tor, phone or network."""

from __future__ import annotations

import json
import logging

from bot_shell import characters, folders, locks
from tests.security.test_remote_access import ALL, Phone, pair
from tests.security.test_remote_locks_532 import PASSWORD, ROUTES, call, finish, locked_phone

WRONG = "wrong guess ZQX 1167"  # A wrong lock password, as a phone would type it.
SAID = "This chat is locked. Type the password for your chats to open it on this phone."


class Clock:
    """A monotonic clock the test moves by hand."""

    def __init__(self) -> None:
        self.now = 5000.0

    def __call__(self) -> float:
        return self.now


def unlock(phone, thread, password=PASSWORD, **extra):
    return phone.post(f"/api/threads/{thread}/unlock", {"password": password} | extra)


def row_of(phone, thread):
    return next(row for row in phone.get("/api/session").json()["threads"] if row["id"] == thread)


def closed_here(response, *, can_unlock=True):
    data = response.json()
    return (
        response.status_code == 423
        and data.get("code") == "chat_locked"
        and data.get("can_unlock") is can_unlock
        and (not can_unlock or (data.get("key") == "phone.chat_locked" and data.get("detail") == SAID))
    )


def second_phone(h, client, headers, name="Second phone"):
    other = Phone(client, h.app)
    device = pair(client, headers, other, [h.bot], caps=[*ALL, "documents"], name=name)
    return other, device


def test_the_phones_password_opens_the_chat_for_that_phone_only(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        other, _ = second_phone(h, client, headers)
        # Closed: the 423 and the list row say it plainly, and that the password opens it here.
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))
        row = row_of(phone, h.thread)
        assert row["locked"] is True and row["open"] is False and row["can_unlock"] is True and row["title"] == ""
        opened = unlock(phone, h.thread)
        assert opened.status_code == 200 and opened.json() == {"locked": True, "open": True}, opened.text
        # This phone reads and uses it.
        read = phone.get(f"/api/threads/{h.thread}")
        assert read.status_code == 200 and read.json()["thread"]["title"] == "Phone chat", read.text
        row = row_of(phone, h.thread)
        assert row["title"] == "Phone chat" and row["locked"] is True and row["open"] is True
        assert "can_unlock" not in row
        for n, (method, path, data) in enumerate(ROUTES):
            answer = call(phone, method, path.format(t=h.thread), data, 300 + n)
            assert answer.status_code != 423, (method, path, answer.text)
        h.store.append(h.thread, "assistant", {"text": "A reply 1167"})
        status = phone.get("/api/thread-status").json()["threads"]
        assert status[h.thread]["reply"] > 0 and "locked" not in status[h.thread]
        # The PC never sees it open because a phone opened it: its routes, its list and its own view.
        assert locks.VIEWS[h.store].chat_closed(h.thread)
        assert client.get(f"/api/threads/{h.thread}", headers=headers).status_code == 423
        listed = next(r for r in h.app.state.operations.threads() if r["id"] == h.thread)
        assert listed["title"] == "" and listed["open"] is False
        # Another paired phone doesn't either.
        assert closed_here(other.get(f"/api/threads/{h.thread}"))
        assert other.get("/api/thread-status").json()["threads"][h.thread] == {"locked": True}
        row = row_of(other, h.thread)
        assert row["title"] == "" and row["open"] is False and row["can_unlock"] is True
        assert "Phone chat" not in other.get("/api/session").text
    finally:
        finish(h, client)


def test_the_pcs_opening_stays_on_the_pc(tmp_path):
    """The stricter rule (1.1.67): before, a chat opened on the PC was open on every paired phone too."""
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        h.store.append(h.thread, "assistant", {"text": "A reply 1167"})
        opened = client.post(f"/api/threads/{h.thread}/unlock", json={"password": PASSWORD}, headers=headers)
        assert opened.status_code == 200, opened.text
        assert client.get(f"/api/threads/{h.thread}", headers=headers).status_code == 200
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))
        assert row_of(phone, h.thread)["title"] == ""
        assert phone.get("/api/thread-status").json()["threads"][h.thread] == {"locked": True}
        assert "Phone chat" not in phone.get("/api/session").text
        # Opened on both, each keeps its own; Lock now on the PC closes both.
        assert unlock(phone, h.thread).status_code == 200
        assert phone.get(f"/api/threads/{h.thread}").status_code == 200
        assert client.post("/api/locks/close", json={}, headers=headers).status_code == 200
        assert client.get(f"/api/threads/{h.thread}", headers=headers).status_code == 423
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))
    finally:
        finish(h, client)


def test_wrong_passwords_count_toward_the_pcs_tries_and_waits(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        view = locks.VIEWS[h.store]
        view.clock = clock = Clock()
        for _ in range(locks.FREE_TRIES - 1):
            wrong = unlock(phone, h.thread, WRONG)
            assert wrong.status_code == 403, wrong.text
            assert wrong.json() == {
                "detail": "That password isn't right",
                "code": "wrong_password",
                "key": "hosterr.lock_wrong_password",
            }
        assert view.failures == locks.FREE_TRIES - 1  # The PC's own count.
        # The fifth, typed on the PC, starts the wait for both.
        on_pc = client.post(f"/api/threads/{h.thread}/unlock", json={"password": WRONG}, headers=headers)
        assert on_pc.status_code == 409, on_pc.text
        held = unlock(phone, h.thread)  # Even the right password waits now.
        assert held.status_code == 429, held.text
        body = held.json()
        assert body["code"] == "too_many_tries" and body["key"] == "locks.err_too_many_tries"
        assert body["retry_after"] == locks.WAIT_SECONDS + 1 and held.headers["Retry-After"] == str(body["retry_after"])
        assert body["vars"] == {"seconds": str(locks.WAIT_SECONDS + 1)}
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))
        assert client.post(
            f"/api/threads/{h.thread}/unlock", json={"password": PASSWORD}, headers=headers
        ).status_code == 409  # The PC waits too.
        clock.now += locks.WAIT_SECONDS + 1
        assert unlock(phone, h.thread).status_code == 200  # Right after the wait: the count clears.
        assert view.failures == 0
        # Five wrong ones from a phone alone hold the PC too, longer each time past the free tries.
        for _ in range(locks.FREE_TRIES):
            assert unlock(phone, h.thread, WRONG).status_code == 403
        assert client.post(
            f"/api/threads/{h.thread}/unlock", json={"password": PASSWORD}, headers=headers
        ).status_code == 409
        clock.now += locks.WAIT_SECONDS + 1
        assert unlock(phone, h.thread, WRONG).status_code == 403
        assert unlock(phone, h.thread).json()["retry_after"] == 2 * locks.WAIT_SECONDS + 1
    finally:
        finish(h, client)


def test_lock_now_locking_again_quit_revoke_sign_out_and_unpair_close_it_on_the_phone(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        view = locks.VIEWS[h.store]
        assert unlock(phone, h.thread).status_code == 200
        assert client.post("/api/locks/close", json={}, headers=headers).status_code == 200  # Lock now.
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))
        # Locked again on the PC (its Lock, which takes the chat open there): closed on the phone too.
        assert unlock(phone, h.thread).status_code == 200
        client.post(f"/api/threads/{h.thread}/unlock", json={"password": PASSWORD}, headers=headers)
        assert client.post(f"/api/threads/{h.thread}/lock", json={}, headers=headers).status_code == 200
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))
        # Revoke on the PC: closed at once, before the device could ask again.
        assert unlock(phone, h.thread).status_code == 200
        assert h.device in view.devices
        revoked = client.post(f"/api/remote/devices/{h.device}/revoke", json={}, headers=headers)
        assert revoked.status_code == 200, revoked.text
        assert h.device not in view.devices
        assert phone.get(f"/api/threads/{h.thread}").status_code == 401
        # Paired again (a new device): closed, as for any phone that hasn't opened it.
        device = pair(client, headers, phone, [h.bot], caps=[*ALL, "documents"])
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))
        # The phone's own Sign out.
        assert unlock(phone, h.thread).status_code == 200 and device in view.devices
        assert phone.post("/api/logout", {}).status_code == 200
        assert device not in view.devices
        # The phone's own Unpair, and Revoke all.
        device = pair(client, headers, phone, [h.bot], caps=[*ALL, "documents"])
        assert unlock(phone, h.thread).status_code == 200 and device in view.devices
        assert phone.post("/api/pair/forget", {}, rid="unpair-1167-0001").status_code == 200
        assert device not in view.devices
        device = pair(client, headers, phone, [h.bot], caps=[*ALL, "documents"])
        assert unlock(phone, h.thread).status_code == 200 and device in view.devices
        assert client.post("/api/remote/revoke-all", json={"confirm": True}, headers=headers).status_code == 200
        assert view.devices == {}
        # Taking the lock password away on the PC closes every opening with it (and every lock).
        device = pair(client, headers, phone, [h.bot], caps=[*ALL, "documents"])
        assert unlock(phone, h.thread).status_code == 200
        removed = client.post("/api/locks/password/remove", json={"current": PASSWORD}, headers=headers)
        assert removed.status_code == 200, removed.text
        assert view.devices == {}
        # Quit: the next run's view starts with it closed.
        locks.set_password(h.store, PASSWORD)
        locks.lock_chat(h.store, h.thread)
        assert unlock(phone, h.thread).status_code == 200
        assert phone.get(f"/api/threads/{h.thread}").status_code == 200
        locks.Locks(h.store)  # What a new run of the host makes (VIEWS holds the newest).
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))
    finally:
        finish(h, client)


def test_the_idle_and_switch_options_close_it_on_the_phone(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        view = locks.VIEWS[h.store]
        view.clock = clock = Clock()
        locks.set_options(h.store, {"idle_minutes": 1, "on_switch": False})
        assert unlock(phone, h.thread).status_code == 200
        clock.now += 50
        assert phone.get(f"/api/threads/{h.thread}").status_code == 200  # A look starts its clock again.
        clock.now += 50
        assert phone.get(f"/api/threads/{h.thread}?after=0").status_code == 200
        clock.now += 61  # Off this phone's screen for a minute.
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))
        assert row_of(phone, h.thread)["open"] is False
        # The switch option: showing another chat closes what this phone opened for this one.
        locks.set_options(h.store, {"idle_minutes": 0, "on_switch": True})
        plain = h.store.create_thread(h.bot, "Plain chat 1167", "goal")
        assert unlock(phone, h.thread).status_code == 200
        assert phone.get(f"/api/threads/{h.thread}").status_code == 200  # The same chat again: still open.
        assert phone.get(f"/api/wait?thread={h.thread}&wait=0").status_code == 200
        assert phone.get(f"/api/threads/{h.thread}").status_code == 200
        assert phone.get(f"/api/threads/{plain}").status_code == 200
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))
        # The PC's own options never touch what only this phone opened, and the other way round.
        locks.set_options(h.store, {"idle_minutes": 0, "on_switch": False})
        assert unlock(phone, h.thread).status_code == 200
        client.post("/api/locks/left", json={"thread": h.thread, "to": plain}, headers=headers)
        assert phone.get(f"/api/threads/{h.thread}").status_code == 200
    finally:
        finish(h, client)


def test_the_password_is_never_logged_kept_or_answered(tmp_path, caplog, capfd):
    caplog.set_level(logging.DEBUG)
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        answers = [
            unlock(phone, h.thread, WRONG),
            phone.post(f"/api/threads/{h.thread}/unlock", {"password": WRONG}, rid="unlock-1167-0001"),
            phone.post(f"/api/threads/{h.thread}/unlock", {"password": PASSWORD}, rid="unlock-1167-0002"),
            phone.get(f"/api/threads/{h.thread}"),
            phone.get("/api/session"),
            phone.get("/api/requests/unlock-1167-0002"),
        ]
        assert answers[2].status_code == 200 and answers[3].status_code == 200
        assert answers[5].json() == {"known": False}  # No request record: once() keeps a digest of what it's sent.
        assert h.remote.data["requests"] == {}
        out, err = capfd.readouterr()
        seen = [answer.text + json.dumps(dict(answer.headers)) for answer in answers]
        seen += [caplog.text, out, err, json.dumps(h.remote.data)]
        seen += [path.read_bytes().decode("latin-1") for path in tmp_path.rglob("*") if path.is_file()]
        with h.store.db() as db:
            for table in ("shell_meta", "events", "threads"):
                seen += [json.dumps([list(row) for row in db.execute(f"SELECT * FROM {table}").fetchall()])]  # noqa: S608
        for secret in (PASSWORD, WRONG):
            assert not [text for text in seen if secret in text], secret
        assert not [text for text in seen if json.dumps(PASSWORD)[1:-1] in text]
    finally:
        finish(h, client)


def test_an_unpaired_request_learns_nothing_and_counts_no_try(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        view = locks.VIEWS[h.store]
        plain = h.store.create_thread(h.bot, "Plain chat 1167", "goal")
        stranger = Phone(client, h.app)
        answers = [
            unlock(stranger, thread, password)
            for thread in (h.thread, plain, "f" * 32, h.hidden)
            for password in (PASSWORD, WRONG)
        ]
        assert {answer.status_code for answer in answers} == {401}
        assert {answer.text for answer in answers} == {answers[0].text}
        assert "lock" not in answers[0].text
        assert view.failures == 0 and view.devices == {}
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))  # And it opened nothing.
    finally:
        finish(h, client)


def test_another_bots_chat_answers_404_and_counts_no_try(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        view = locks.VIEWS[h.store]
        locks.lock_chat(h.store, h.hidden)
        for password in (PASSWORD, WRONG):
            answer = unlock(phone, h.hidden, password)
            assert answer.status_code == 404 and "lock" not in answer.text, answer.text
        gone = unlock(phone, "f" * 32)
        assert gone.status_code == 404
        assert answer.json() == gone.json()  # The same as a chat that doesn't exist.
        assert view.failures == 0 and view.devices == {}
        assert phone.get(f"/api/threads/{h.hidden}").status_code == 404
        # Not locked: open at once, nothing checked.
        plain = h.store.create_thread(h.bot, "Plain chat 1167", "goal")
        assert unlock(phone, plain, WRONG).json() == {"locked": False, "open": True}
        assert view.failures == 0
        # Only the password: anything else in the body is refused before any check.
        assert unlock(phone, h.thread, PASSWORD, remove=True).status_code == 400
        assert view.failures == 0 and closed_here(phone.get(f"/api/threads/{h.thread}"))
    finally:
        finish(h, client)


def test_a_locked_folder_opens_on_the_phone_only(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        shelf = folders.create(h.store, "chat", "Private 1167")["id"]
        inside = h.store.create_thread(h.bot, "Inside 1167", "goal")
        folders.assign(h.store, [inside], shelf)
        locks.lock_folder(h.store, shelf)
        assert closed_here(phone.get(f"/api/threads/{inside}"))
        assert unlock(phone, inside).status_code == 200  # Its folder opens for this phone.
        assert phone.get(f"/api/threads/{inside}").status_code == 200
        assert client.get(f"/api/threads/{inside}", headers=headers).status_code == 423
        second = h.store.create_thread(h.bot, "Second inside 1167", "goal")
        folders.assign(h.store, [second], shelf)
        assert phone.get(f"/api/threads/{second}").status_code == 200  # The folder covers it, as on the PC.
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))  # Its own lock: not opened by the folder.
        locked = client.post(f"/api/folders/{shelf}/lock", json={}, headers=headers)  # Lock folder on the PC.
        assert locked.status_code == 200, locked.text
        assert closed_here(phone.get(f"/api/threads/{inside}"))
        assert closed_here(phone.get(f"/api/threads/{second}"))
    finally:
        finish(h, client)


def test_a_locked_companion_opens_on_the_phone_and_the_pcs_opening_stays_on_the_pc(tmp_path):
    """1.1.68 (PHONECOMP; it was "a locked companion stays the PC's"): a companion's own lock opens on a phone too, for
    that phone only (with its chat's unlock, as on the PC; or POST /api/characters/{ref}/unlock,
    test_phonecomp_1168_unlock), and the PC's opening stays on the PC, as a chat's has since 1.1.67. Before, the phone
    could not open it, and the PC's opening opened it on every phone."""
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        view = locks.VIEWS[h.store]
        companion = characters.create(h.store, "Wren 1167", "A calm helper.", None, set())
        chat = h.store.create_thread(companion, "Companion chat 1167", "goal")
        other = Phone(client, h.app)
        pair(client, headers, other, [h.bot, companion], caps=[*ALL, "documents"], name="Companion phone")
        locks.lock_character(h.store, companion)
        refused = other.get(f"/api/threads/{chat}")
        assert closed_here(refused), refused.text
        assert "Companion chat 1167" not in other.get("/api/session").text
        row = row_of(other, chat)
        assert row["can_unlock"] is True and row["open"] is False
        view.open_character(companion, PASSWORD)  # On the PC: still closed on the phone.
        assert closed_here(other.get(f"/api/threads/{chat}"))
        assert view.failures == 0
        opened = unlock(other, chat)
        assert opened.status_code == 200 and opened.json() == {"locked": True, "open": True}, opened.text
        assert other.get(f"/api/threads/{chat}").status_code == 200
        assert "Wren 1167" in other.get("/api/characters").text
        view.close_character(companion)  # The PC's Lock on it closes it on the phone too.
        assert closed_here(other.get(f"/api/threads/{chat}"))
    finally:
        finish(h, client)


def test_a_phones_live_camera_follows_that_phones_own_opening(tmp_path, monkeypatch):
    """A phone's live camera in a chat it opened runs though the PC has it closed, and Lock now ends it at once."""
    from tests.security.test_phone_live_camera_c3 import close, host, start

    t = host(tmp_path, monkeypatch)
    try:
        locks.set_password(t.h.store, PASSWORD)
        locks.lock_chat(t.h.store, t.h.thread)
        assert unlock(t.phone, t.h.thread).status_code == 200
        start(t)
        assert t.cameras.live(t.h.thread) is not None  # Closed on the PC, open on this phone.
        assert t.client.post("/api/locks/close", json={}, headers=t.headers).status_code == 200
        assert t.cameras.live(t.h.thread) is None
    finally:
        close(t)
