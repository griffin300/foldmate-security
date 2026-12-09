"""PHONELOCK follow-up (1.1.67, review PL67-04): the switch option ("lock a chat when another is selected") on a phone,
as on the PC.

* The phone showing another chat closes what it opened for this one, even when that other chat is closed for it (its
  view answers 423), and through the long poll that names it.
* POST /api/threads/{t}/left {"to": null}: the phone went back to its list (phone.js's Back), the mirror of the PC
  page's /api/locks/left with "to": null. With the option on, what this phone opened closes, its folders too, even
  when the chat it left was already closed for it; with the option off, nothing changes.
* Only this phone's openings: never the PC's or another phone's. Paired, with the phone's CSRF token; another bot's
  chat answers 404, as every route does.

Synthetic profiles and mocked helpers only; no Tailscale, Tor, phone or network."""

from __future__ import annotations

from bot_shell import folders, locks
from tests.security.test_phone_unlock_1167 import closed_here, second_phone, unlock
from tests.security.test_remote_access import Phone
from tests.security.test_remote_locks_532 import PASSWORD, finish, locked_phone

SWITCH = {"idle_minutes": 0, "on_switch": True}


def left(phone, thread, to=None, **extra):
    return phone.post(f"/api/threads/{thread}/left", {"to": to} | extra)


def test_showing_a_closed_chat_closes_what_the_phone_opened(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        locks.set_options(h.store, SWITCH)
        second = h.store.create_thread(h.bot, "Second locked PL2", "goal")
        locks.lock_chat(h.store, second)
        assert unlock(phone, h.thread).status_code == 200
        assert phone.get(f"/api/threads/{h.thread}").status_code == 200
        assert closed_here(phone.get(f"/api/threads/{second}"))  # The phone shows another chat, closed for it.
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))  # What it opened closed, as on the PC.
        # The long poll that names the closed chat counts as showing it too.
        assert unlock(phone, h.thread).status_code == 200
        assert closed_here(phone.get(f"/api/wait?thread={second}&wait=0"))
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))
        # A route that only names the closed chat (not its view) changes nothing.
        assert unlock(phone, h.thread).status_code == 200
        assert closed_here(phone.get(f"/api/threads/{second}/canvas"))
        assert phone.get(f"/api/threads/{h.thread}").status_code == 200
    finally:
        finish(h, client)


def test_back_to_the_list_closes_what_the_phone_opened(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        view = locks.VIEWS[h.store]
        # The option off: leaving changes nothing.
        assert unlock(phone, h.thread).status_code == 200
        gone = left(phone, h.thread)
        assert gone.status_code == 200 and gone.json() == {"left": True}, gone.text
        assert phone.get(f"/api/threads/{h.thread}").status_code == 200
        # The option on: what this phone opened closes; the PC's own opening and another phone's stay.
        locks.set_options(h.store, SWITCH)
        other, _ = second_phone(h, client, headers)
        assert unlock(other, h.thread).status_code == 200
        view.open_chat(h.thread, PASSWORD)  # On the PC.
        assert left(phone, h.thread).status_code == 200
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))
        assert other.get(f"/api/threads/{h.thread}").status_code == 200
        assert not view.chat_closed(h.thread)
    finally:
        finish(h, client)


def test_leaving_a_chat_already_closed_here_still_closes_its_folder(tmp_path):
    """The chat's own lock closed on the PC (its Lock) while the folder this phone opened with it stays open: Back closes
    the folder too, as the PC's Locks.left closes the folders above the chat it left."""
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        locks.set_options(h.store, SWITCH)
        shelf = folders.create(h.store, "chat", "Shelf PL2")["id"]
        inside = h.store.create_thread(h.bot, "Inside PL2", "goal")
        beside = h.store.create_thread(h.bot, "Beside PL2", "goal")
        folders.assign(h.store, [inside, beside], shelf)
        locks.lock_folder(h.store, shelf)
        locks.lock_chat(h.store, inside)
        assert unlock(phone, inside).status_code == 200  # Its own lock and its folder, for this phone.
        view = locks.VIEWS[h.store]
        view.close_chat(inside)  # The PC's Lock on it: its own lock closes on every phone.
        assert closed_here(phone.get(f"/api/threads/{inside}"))
        assert view.device_state(h.device, beside) == locks.OPENED  # The folder it opened is still open here.
        assert left(phone, inside).status_code == 200
        assert closed_here(phone.get(f"/api/threads/{beside}"))
    finally:
        finish(h, client)


def test_left_is_paired_per_device_and_checked(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        locks.set_options(h.store, SWITCH)
        assert unlock(phone, h.thread).status_code == 200
        stranger = Phone(client, h.app)
        assert left(stranger, h.thread).status_code == 401
        assert phone.post(f"/api/threads/{h.thread}/left", {"to": None}, csrf=False).status_code == 403
        assert left(phone, h.hidden).status_code == 404  # Another bot's chat, as every route answers it.
        assert left(phone, "f" * 32).status_code == 404
        assert left(phone, h.thread, other=1).status_code == 400
        assert left(phone, h.thread, to=7).status_code == 400
        assert phone.get(f"/api/threads/{h.thread}").status_code == 200  # None of those closed anything.
        plain = h.store.create_thread(h.bot, "Plain PL2", "goal")
        assert left(phone, h.thread, to=plain).status_code == 200  # Left for another chat: the same rule.
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))
    finally:
        finish(h, client)
