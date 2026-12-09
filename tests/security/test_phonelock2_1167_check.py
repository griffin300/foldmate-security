"""PHONELOCK follow-up (1.1.67, reviews PL67-03 and PL67-07): the lock password's check on the phone.

* PL67-03: a right password typed on a phone is refused only by a closing that covers this phone, this chat or a
  locked folder above it while the password was checked (Lock now, this phone's revoke or sign-out, every phone's,
  the PC's Lock on this chat or its folder). Another phone's sign-out or the PC locking another chat or folder at the
  same moment no longer refuses it.
* PL67-07: a password that can't be encoded (a lone surrogate: valid JSON) is a wrong password, on the phone and in
  the PC's own lock routes, with the try counted; never an unhandled error.

Synthetic profiles and mocked helpers only; no Tailscale, Tor, phone or network."""

from __future__ import annotations

import pytest

from bot_shell import folders, locks
from tests.security.test_phone_unlock_1167 import closed_here, second_phone, unlock
from tests.security.test_remote_locks_532 import PASSWORD, finish, locked_phone

BACKSLASH = chr(92)  # Kept out of the source text: the body carries the JSON escape itself, not the character.
LONE = "zq7" + chr(0xD800) + "secretPL2"  # A lone surrogate, as json.loads gives it from the escape below.


def lone_body(field: str = "password", **extra: str) -> bytes:
    """A JSON body whose ``field`` is a lone-surrogate string (the escape, so the bytes are valid UTF-8 and JSON)."""
    rest = "".join(f', "{key}": "{value}"' for key, value in extra.items())
    return ('{"' + field + '": "zq7' + BACKSLASH + 'ud800secretPL2"' + rest + "}").encode("ascii")


def during_check(monkeypatch, closing):
    """Runs ``closing`` while the scrypt check runs (inside locks.verify), then the real check."""
    real = locks.verify

    def checked(store, password):
        closing()
        return real(store, password)

    monkeypatch.setattr(locks, "verify", checked)
    return real


def test_an_unrelated_closing_during_the_check_no_longer_refuses_a_right_password(tmp_path, monkeypatch):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        view = locks.VIEWS[h.store]
        other, other_device = second_phone(h, client, headers)
        unrelated = h.store.create_thread(h.bot, "Unrelated PL2", "goal")
        elsewhere = folders.create(h.store, "chat", "Elsewhere PL2")["id"]
        closings = {
            "another phone's sign-out": lambda: view.close_device("0123456789abcdef"),
            "the PC locks another chat": lambda: view.close_chat(unrelated),
            "the PC locks another folder": lambda: view.close_folder(elsewhere),
            "another phone revoked": lambda: h.remote.revoke(other_device),
        }
        real = locks.verify
        for name, closing in closings.items():
            assert client.post("/api/locks/close", json={}, headers=headers).status_code == 200
            during_check(monkeypatch, closing)
            answer = unlock(phone, h.thread)
            monkeypatch.setattr(locks, "verify", real)
            assert answer.status_code == 200 and answer.json() == {"locked": True, "open": True}, (name, answer.text)
            assert phone.get(f"/api/threads/{h.thread}").status_code == 200, name
            assert view.failures == 0, name
    finally:
        finish(h, client)


@pytest.mark.parametrize("closing", ["lock now", "this chat", "this phone", "every phone", "its folder"])
def test_a_closing_that_covers_this_phone_or_chat_during_the_check_still_refuses(tmp_path, monkeypatch, closing):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        view = locks.VIEWS[h.store]
        thread = h.thread
        if closing == "its folder":
            shelf = folders.create(h.store, "chat", "Shelf PL2")["id"]
            thread = h.store.create_thread(h.bot, "Inside PL2", "goal")
            folders.assign(h.store, [thread], shelf)
            locks.lock_folder(h.store, shelf)
        close = {
            "lock now": view.close_all,
            "this chat": lambda: view.close_chat(thread),
            "this phone": lambda: view.close_device(h.device),
            "every phone": lambda: view.close_device(None),
            "its folder": lambda: view.close_folder(shelf),
        }[closing]
        during_check(monkeypatch, close)
        answer = unlock(phone, thread)
        assert closed_here(answer), answer.text  # Nothing opened: the closing won.
        monkeypatch.undo()
        assert closed_here(phone.get(f"/api/threads/{thread}"))
        assert h.device not in view.devices or thread not in view.devices[h.device].opened
        assert unlock(phone, thread).status_code == 200  # A retry opens it.
    finally:
        finish(h, client)


def test_this_phones_revoke_during_the_check_still_refuses(tmp_path, monkeypatch):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        view = locks.VIEWS[h.store]
        during_check(monkeypatch, lambda: h.remote.revoke(h.device))
        answer = unlock(phone, h.thread)
        assert answer.status_code == 401 and answer.json()["code"] == "unpaired", answer.text
        assert h.device not in view.devices
    finally:
        finish(h, client)


def test_a_lone_surrogate_is_a_wrong_password_on_the_phone(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        view = locks.VIEWS[h.store]
        answer = phone.post(f"/api/threads/{h.thread}/unlock", raw=lone_body())
        assert answer.status_code == 403, answer.text
        assert answer.json() == {
            "detail": "That password isn't right",
            "code": "wrong_password",
            "key": "hosterr.lock_wrong_password",
        }
        assert view.failures == 1  # The try counted.
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))
    finally:
        finish(h, client)


def test_a_lone_surrogate_is_a_wrong_password_in_the_pcs_own_lock_routes(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        view = locks.VIEWS[h.store]
        sent = headers | {"Content-Type": "application/json"}
        opened = client.post(f"/api/threads/{h.thread}/unlock", content=lone_body(), headers=sent)
        assert opened.status_code == 409 and opened.json()["detail"] == "That password isn't right", opened.text
        assert view.failures == 1 and view.chat_closed(h.thread)
        recovered = client.post("/api/app-lock/recover", content=lone_body("code", password="new pass PL2"), headers=sent)
        assert recovered.status_code == 409 and "recovery code" in recovered.json()["detail"], recovered.text
        assert view.failures == 2
        # A new password that can't be encoded is refused plainly; the old one still opens.
        changed = client.post("/api/locks/password", content=lone_body(current=PASSWORD), headers=sent)
        assert changed.status_code in (400, 409), changed.text
        assert locks.verify(h.store, PASSWORD)
        assert not locks.verify(h.store, LONE) and not locks._recovery_ok(h.store, LONE)
    finally:
        finish(h, client)
