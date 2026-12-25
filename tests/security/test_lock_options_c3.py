"""The two locked-chat options (C3, the owner, 2026-11-12: "opt in optional extras for the locked chat
feature where it locks after either a period of not being open or when another convo is selected").

* Both options are off by default and change nothing while off.
* Every change needs the lock password, and a wrong one counts toward the same waits as the others.
* idle_minutes: a chat on screen (a request from the PC window) stays open; one not requested for
  the limit closes, and its title is hidden again; a folder closes only when no chat inside it was
  requested within the limit and it was opened longer ago; opening counts as a request; a read made
  while the window is hidden doesn't count; a paired phone's reads don't count.
* on_switch: the chat left closes (its own lock), and an open locked folder above it closes unless
  the new chat is inside it too; off does nothing; unknown ids are never an error.
* A chat move that runs at the same time as the sweep does not deadlock; nothing is logged.

Synthetic store, fake clock and mocked helpers only; no network, no GPU, no real profile."""

from __future__ import annotations

import logging
import threading

import pytest
from fastapi.testclient import TestClient

from bot_shell import folders, locks
from bot_shell.store import StateError
from bot_shell.web import ORIGIN
from tests.security.test_command_gates_psfixb import setup as host_setup
from tests.security.test_command_gates_psfixb import unlock
from tests.security.test_remote_access import ALL, Phone, build, enable, pair

PASSWORD = "synthetic option words"  # noqa: S105 -- a synthetic test value
OFF = {"idle_minutes": 0, "on_switch": False}


class Clock:
    """A monotonic clock the test moves by hand."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def setup(tmp_path):
    store, _desktop, _manager, app = host_setup(tmp_path)
    view = app.state.locks
    clock = Clock()
    view.clock = clock
    bot = store.create_bot("Aster", "", None, set())
    locks.set_password(store, PASSWORD)
    return store, view, clock, bot, app


def chat(store, bot, title: str) -> str:
    thread = store.create_thread(bot, title, "goal")
    store.append(thread, "user", {"text": f"CANARY {title} words"})
    return thread


def idle(store, minutes: int, on_switch: bool = False) -> None:
    locks.set_options(store, {"idle_minutes": minutes, "on_switch": on_switch})


def test_both_options_are_off_by_default_and_change_nothing_while_off(tmp_path):
    store, view, clock, bot, _app = setup(tmp_path)
    assert locks.options(store) == OFF
    thread, other = chat(store, bot, "Trip"), chat(store, bot, "Groceries")
    locks.lock_chat(store, thread)
    view.open_chat(thread, PASSWORD)
    clock.now += 10 * 3600  # Hours off the screen: still open, as it always was.
    assert not view.chat_closed(thread)
    assert view.refusal(f"/api/threads/{thread}") is None
    view.left(thread, other)  # The switch is off: the chat left stays open.
    assert not view.chat_closed(thread)
    assert view.open_folder_ids() == set()


def test_the_options_are_strict_and_damaged_values_read_as_off(tmp_path):
    store, _view, _clock, _bot, _app = setup(tmp_path)
    for minutes in (0, 1, 5, 15, 30, 60):
        for switch in (True, False):
            value = {"idle_minutes": minutes, "on_switch": switch}
            assert locks.set_options(store, value) == value
            assert locks.options(store) == value
    good = {"idle_minutes": 15, "on_switch": True}
    locks.set_options(store, good)
    bad_values = [
        {"idle_minutes": 2, "on_switch": False},  # Not a listed time.
        {"idle_minutes": "15", "on_switch": True},
        {"idle_minutes": True, "on_switch": True},  # A bool is not a number of minutes.
        {"idle_minutes": 15.0, "on_switch": True},
        {"idle_minutes": 15, "on_switch": "yes"},
        {"idle_minutes": 15},  # A missing setting.
        {"idle_minutes": 15, "on_switch": True, "extra": 1},
        ["15", True],
        None,
    ]
    for value in bad_values:
        with pytest.raises(StateError, match="Choose a time"):
            locks.set_options(store, value)
    assert locks.options(store) == good  # Nothing was saved by the refused values.
    with store.db() as db:
        db.execute("UPDATE shell_meta SET value=? WHERE key=?", ("{not json", locks.OPTIONS))
    assert locks.options(store) == OFF
    with store.db() as db:
        db.execute(
            "UPDATE shell_meta SET value=? WHERE key=?",
            ('{"idle_minutes":7,"on_switch":true}', locks.OPTIONS),
        )
    assert locks.options(store) == OFF


def test_every_change_needs_the_password_and_a_wrong_one_counts(tmp_path):
    store, view, _clock, _bot, app = setup(tmp_path)
    body = {"password": PASSWORD, "idle_minutes": 5, "on_switch": True}
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        # Without a lock password the options can't be set at all.
        locks.remove_password(store, PASSWORD)
        refused = client.post("/api/locks/options", json=body, headers=headers)
        assert refused.status_code == 409 and "Set a password first" in refused.text
        locks.set_password(store, PASSWORD)
        # No password at all is refused the same way, but isn't a try (1.1.77).
        missing = client.post(
            "/api/locks/options", json={"idle_minutes": 5, "on_switch": True}, headers=headers
        )
        assert missing.status_code == 409 and "isn't right" in missing.text
        # The fifth wrong try starts the wait, which the lock's other routes share: then even the right one waits.
        for _ in range(locks.FREE_TRIES):
            wrong = client.post(
                "/api/locks/options", json=body | {"password": "wrong words"}, headers=headers
            )
            assert wrong.status_code == 409 and "isn't right" in wrong.text
        assert locks.options(store) == OFF
        blocked = client.post("/api/locks/options", json=body, headers=headers)
        assert blocked.status_code == 409 and "Too many tries" in blocked.text
        assert locks.options(store) == OFF
    # A fresh run, with the right password: saved, and the view carries both options.
    view.failures, view.waiting_until = 0, 0.0
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        saved = client.post("/api/locks/options", json=body, headers=headers)
        assert saved.status_code == 200
        assert saved.json()["options"] == {"idle_minutes": 5, "on_switch": True}
        assert locks.options(store) == {"idle_minutes": 5, "on_switch": True}
        bad = client.post("/api/locks/options", json=body | {"idle_minutes": 7}, headers=headers)
        assert bad.status_code == 409 and "Choose a time" in bad.text
        assert locks.options(store) == {"idle_minutes": 5, "on_switch": True}
        listed = client.get("/api/locks", headers=headers).json()
        assert listed["options"] == {"idle_minutes": 5, "on_switch": True}
        # The on-switch route needs no password (locking is always allowed) and never errors on junk.
        left = client.post(
            "/api/locks/left", json={"thread": "not-a-chat", "to": None}, headers=headers
        )
        assert left.status_code == 200 and left.json()["options"]["on_switch"] is True
        junk = client.post("/api/locks/left", json={"thread": 7, "to": ["x"]}, headers=headers)
        assert junk.status_code == 200


def test_removing_the_password_clears_the_options_with_it(tmp_path):
    store, view, _clock, _bot, _app = setup(tmp_path)
    idle(store, 15, True)
    view.settings = None  # As on a fresh start: read from the store again.
    assert view.loaded() == {"idle_minutes": 15, "on_switch": True}
    locks.remove_password(store, PASSWORD)
    assert locks.options(store) == OFF
    assert view.loaded() == OFF
    locks.set_password(store, PASSWORD)
    assert locks.options(store) == OFF


def test_a_chat_not_requested_for_the_limit_closes_and_its_title_comes_back_hidden(tmp_path):
    store, view, clock, bot, _app = setup(tmp_path)
    idle(store, 1)
    thread = chat(store, bot, "CANARY Trip")
    locks.lock_chat(store, thread)
    view.open_chat(thread, PASSWORD)  # Opening counts as the request at this moment.
    clock.now += 59
    assert not view.chat_closed(thread)
    clock.now += 2  # 61 seconds, nothing requested since the opening.
    assert view.chat_closed(thread)
    assert locks.hide_titles(store, [{"id": thread, "title": "CANARY Trip"}]) == [
        {"id": thread, "title": "", "locked": True}
    ]
    refused = view.refusal(f"/api/threads/{thread}")
    assert refused is not None and refused[0] == "chat_locked"
    # The page's own listing reads the same view.
    assert locks.locked_ids(store) == {thread} and view.chat_closed(thread)


def test_a_chat_on_screen_stays_open_and_a_hidden_window_read_does_not(tmp_path):
    store, view, clock, bot, _app = setup(tmp_path)
    idle(store, 1)
    thread = chat(store, bot, "Trip")
    locks.lock_chat(store, thread)
    view.open_chat(thread, PASSWORD)
    for _ in range(20):  # The PC's poll every 3 s for a minute: on screen all the while.
        clock.now += 3
        assert view.refusal(f"/api/threads/{thread}") is None  # The path only: no query, as the middleware sees it.
    assert not view.chat_closed(thread)
    clock.now += 40
    assert view.refusal(f"/api/threads/{thread}", background=True) is None  # Hidden.
    clock.now += 25  # 65 s since the last read on screen; the hidden read doesn't count.
    assert view.chat_closed(thread)


def test_a_folder_closes_only_when_no_chat_inside_was_requested(tmp_path):
    store, view, clock, bot, _app = setup(tmp_path)
    idle(store, 1)
    work = folders.create(store, "chat", "Work")["id"]
    inner = folders.create(store, "chat", "Inner", work)["id"]
    deep, top = chat(store, bot, "Deep"), chat(store, bot, "Top")
    folders.assign(store, [deep], inner)  # At depth: covered by Work too.
    folders.assign(store, [top], work)
    locks.lock_folder(store, work)
    view.open_folder(work, PASSWORD)  # t0: the folder's clock starts.
    clock.now += 40
    assert view.refusal(f"/api/threads/{deep}") is None  # A chat inside it, requested at t0+40.
    clock.now += 30  # 70 s after the opening, 30 s after the request.
    assert not view.chat_closed(deep) and not view.chat_closed(top)
    assert view.open_folder_ids() == {work}
    clock.now += 31  # 61 s after the request, and nothing inside requested since.
    assert view.chat_closed(deep) and view.chat_closed(top)
    assert view.open_folder_ids() == set()


def test_a_folder_opened_and_never_used_closes_after_the_limit(tmp_path):
    store, view, clock, bot, _app = setup(tmp_path)
    idle(store, 5)
    work = folders.create(store, "chat", "Work")["id"]
    top = chat(store, bot, "Top")
    folders.assign(store, [top], work)
    locks.lock_folder(store, work)
    view.open_folder(work, PASSWORD)
    clock.now += 299
    assert view.open_folder_ids() == {work}
    clock.now += 2
    assert view.open_folder_ids() == set()
    assert view.chat_closed(top)


def test_opening_a_chat_inside_a_folder_counts_as_a_request_for_the_folder(tmp_path):
    store, view, clock, bot, _app = setup(tmp_path)
    idle(store, 1)
    work = folders.create(store, "chat", "Work")["id"]
    top = chat(store, bot, "Top")
    folders.assign(store, [top], work)
    locks.lock_folder(store, work)
    view.open_folder(work, PASSWORD)  # t0
    clock.now += 59
    view.open_chat(top, PASSWORD)  # The chat's own open, at t0+59.
    clock.now += 59  # 59 s after that open.
    assert view.open_folder_ids() == {work} and not view.chat_closed(top)
    clock.now += 2
    assert view.open_folder_ids() == set() and view.chat_closed(top)


def test_a_locked_chat_inside_an_opened_folder_closes_with_its_own_clock_and_the_folder(tmp_path):
    store, view, clock, bot, _app = setup(tmp_path)
    idle(store, 1)
    work = folders.create(store, "chat", "Work")["id"]
    own = chat(store, bot, "Own lock")
    folders.assign(store, [own], work)
    locks.lock_folder(store, work)
    locks.lock_chat(store, own)
    view.open_folder(work, PASSWORD)
    assert view.chat_closed(own)  # Its own lock is still shut.
    view.open_chat(own, PASSWORD)
    assert not view.chat_closed(own)
    clock.now += 61
    assert view.chat_closed(own)  # Its own clock ran out, and so did the folder's.
    assert view.open_folder_ids() == set()


def test_the_on_switch_closes_the_chat_left_and_nothing_else_when_it_has_no_folder(tmp_path):
    store, view, _clock, bot, _app = setup(tmp_path)
    idle(store, 0, True)
    left, other = chat(store, bot, "CANARY Left"), chat(store, bot, "Other")
    locks.lock_chat(store, left)
    view.open_chat(left, PASSWORD)
    view.left(left, other)
    assert view.chat_closed(left)
    assert locks.hide_titles(store, [{"id": left, "title": "CANARY Left"}])[0]["title"] == ""
    locks.lock_chat(store, other)
    view.open_chat(other, PASSWORD)
    view.left(other, None)  # No chat selected: the same.
    assert view.chat_closed(other)


def test_the_on_switch_keeps_a_folder_for_moves_inside_it_and_closes_it_for_any_other_chat(tmp_path):
    store, view, _clock, bot, _app = setup(tmp_path)
    idle(store, 0, True)
    work = folders.create(store, "chat", "Work")["id"]
    inner = folders.create(store, "chat", "Inner", work)["id"]
    a, b = chat(store, bot, "A"), chat(store, bot, "B")
    outside = chat(store, bot, "Outside")
    folders.assign(store, [a], inner)  # Inside Work at depth.
    folders.assign(store, [b], work)
    locks.lock_folder(store, work)
    view.open_folder(work, PASSWORD)
    view.left(a, b)  # Between two chats of the opened folder: no second password.
    assert view.open_folder_ids() == {work} and not view.chat_closed(b)
    view.left(b, a)
    assert view.open_folder_ids() == {work}
    view.left(a, outside)  # Out of the folder: it closes, and the chats in it with it.
    assert view.open_folder_ids() == set()
    assert view.chat_closed(a) and view.chat_closed(b)


def test_the_on_switch_closes_an_open_folder_when_no_chat_is_selected(tmp_path):
    store, view, _clock, bot, _app = setup(tmp_path)
    idle(store, 0, True)
    work = folders.create(store, "chat", "Work")["id"]
    a = chat(store, bot, "A")
    folders.assign(store, [a], work)
    locks.lock_folder(store, work)
    view.open_folder(work, PASSWORD)
    view.left(a, None)
    assert view.open_folder_ids() == set() and view.chat_closed(a)


def test_unknown_ids_change_nothing_and_are_never_an_error(tmp_path):
    store, view, _clock, bot, _app = setup(tmp_path)
    idle(store, 0, True)
    work = folders.create(store, "chat", "Work")["id"]
    a = chat(store, bot, "A")
    folders.assign(store, [a], work)
    locks.lock_folder(store, work)
    view.open_folder(work, PASSWORD)
    view.left("0123456789abcdef", "fedcba9876543210")  # Neither chat exists.
    view.left("not-an-id!", a)  # A malformed id: the target counts as no chat.
    view.left(None, None)
    view.left(a, a)  # The same chat selected again: nothing closes.
    assert view.open_folder_ids() == {work} and not view.chat_closed(a)
    view.left(a, "0123456789abcdef")  # An unknown chat is no chat in the folder: it closes.
    assert view.open_folder_ids() == set()


def test_a_chat_move_and_the_sweep_do_not_deadlock(tmp_path):
    store, view, clock, bot, _app = setup(tmp_path)
    idle(store, 1, True)
    work = folders.create(store, "chat", "Work")["id"]
    threads = [chat(store, bot, f"Move {index}") for index in range(3)]
    locks.lock_folder(store, work)
    view.open_folder(work, PASSWORD)
    errors: list[BaseException] = []

    def mover() -> None:
        try:
            for index in range(120):
                folders.assign(store, [threads[index % 3]], work)  # Holds the profile, then reads the open folders.
        except BaseException as exc:  # Reported by the assertion below; never hidden.
            errors.append(exc)

    def reader() -> None:
        try:
            for index in range(120):
                clock.now += 1
                view.refusal(f"/api/threads/{threads[index % 3]}")
                view.left(threads[index % 3], threads[(index + 1) % 3])
                view.open_folder_ids()
        except BaseException as exc:  # Reported by the assertion below; never hidden.
            errors.append(exc)

    workers = [threading.Thread(target=mover, daemon=True), threading.Thread(target=reader, daemon=True)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(30)
    assert not any(worker.is_alive() for worker in workers), "a chat move and the sweep hung"
    assert errors == []


def test_a_paired_phone_does_not_keep_an_opened_chat_open_and_nothing_breaks(tmp_path):
    h = build(tmp_path)
    client = TestClient(h.app, base_url=ORIGIN)
    client.__enter__()
    try:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        h.device = pair(client, headers, phone, [h.bot], caps=[*ALL, "documents"])
        locks.set_password(h.store, PASSWORD)
        locks.lock_chat(h.store, h.thread)
        view = h.app.state.locks
        clock = Clock()
        view.clock = clock
        idle(h.store, 1)
        view.open_chat(h.thread, PASSWORD)  # The PC opened it at t0.
        # 1.1.67 (PHONELOCK): the PC's opening is not the phone's; the phone opens it with the password, for itself.
        assert phone.get(f"/api/threads/{h.thread}").status_code == 423
        opened = phone.post(f"/api/threads/{h.thread}/unlock", {"password": PASSWORD})
        assert opened.status_code == 200, opened.text
        clock.now += 40
        read = phone.get(f"/api/threads/{h.thread}")  # The phone reads it at t0+40: allowed.
        assert read.status_code == 200, read.text
        clock.now += 30  # 70 s after the PC opened it: the phone's read doesn't count for the PC.
        assert view.chat_closed(h.thread)
        assert phone.get(f"/api/threads/{h.thread}").status_code == 200  # Its own opening, read 30 s ago.
        clock.now += 61  # A minute off the phone's screen: its own opening closes by the same option.
        shut = phone.get(f"/api/threads/{h.thread}")
        assert shut.status_code == 423 and shut.json()["code"] == "chat_locked", shut.text
        assert phone.get("/api/thread-status").status_code == 200  # Its other routes still answer.
    finally:
        client.__exit__(None, None, None)
        h.store.close()


def test_a_pc_read_on_screen_keeps_it_open_where_a_phone_read_does_not(tmp_path):
    store, view, clock, bot, app = setup(tmp_path)
    idle(store, 1)
    thread = chat(store, bot, "Trip")
    locks.lock_chat(store, thread)
    view.open_chat(thread, PASSWORD)
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        clock.now += 40
        assert client.get(f"/api/threads/{thread}", headers=headers).status_code == 200
        clock.now += 30
        assert client.get(f"/api/threads/{thread}", headers=headers).status_code == 200
        clock.now += 40
        hidden = client.get(
            f"/api/threads/{thread}", headers=headers | {locks.HIDDEN: "1"}
        )  # The hidden window's read: it doesn't count.
        assert hidden.status_code == 200
        clock.now += 30  # 70 s after the last read on screen.
        shut = client.get(f"/api/threads/{thread}", headers=headers)
        assert shut.status_code == 423 and shut.json()["code"] == "chat_locked"


def test_nothing_about_the_options_is_logged(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    store, view, clock, bot, _app = setup(tmp_path)
    idle(store, 1, True)
    work = folders.create(store, "chat", "Work")["id"]
    thread = chat(store, bot, "CANARY Logged")
    folders.assign(store, [thread], work)
    locks.lock_folder(store, work)
    view.open_folder(work, PASSWORD)
    clock.now += 61
    view.left(thread, None)
    view.refusal(f"/api/threads/{thread}")
    locks.set_options(store, {"idle_minutes": 5, "on_switch": True})
    assert [record for record in caplog.records if record.name.startswith("bot_shell.locks")] == []
    assert all(thread not in record.getMessage() for record in caplog.records)
    source = open(locks.__file__, encoding="utf-8").read()
    assert "logging" not in source and "print(" not in source
