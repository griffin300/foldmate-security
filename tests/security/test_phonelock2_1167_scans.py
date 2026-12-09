"""PHONELOCK follow-up (1.1.67, review PL67-05): the 3D scan routes' 423 says what every other phone route says.

A scan sent to, listed in or fetched from a chat closed for this phone answers 423 chat_locked with "can_unlock" and
the words for why: the lock password opens it on this phone (1.1.68, PHONECOMP: under a locked companion too, which
opens on the phone with it; before, only the computer could, in the companion's words with can_unlock false).

Synthetic ZIP bytes and synthetic profiles only; no phone, network, model or GPU."""

from __future__ import annotations

from types import SimpleNamespace

from bot_shell import characters, locks
from tests.security.test_phone_unlock_1167 import SAID
from tests.security.test_remote_access import Phone, pair
from tests.security.test_scan_files_1160 import make_result
from tests.security.test_scans_1160 import SCANS, object_zip, scan_id, start, stop, upload

PASSWORD = "correct horse scans PL2"  # noqa: S105 (a test profile's lock password)


def locked_as(response) -> bool:
    return response.status_code == 423 and response.json() == {
        "detail": SAID,
        "code": "chat_locked",
        "key": "phone.chat_locked",
        "can_unlock": True,
    }


def test_a_closed_chats_scan_routes_say_the_password_opens_it_here(tmp_path):
    t = start(tmp_path)
    try:
        scan = scan_id(t, name="Kitchen")
        fid, _ = make_result(t, scan, "ply")
        locks.set_password(t.store, PASSWORD)
        locks.lock_chat(t.store, t.thread)
        for answer in (
            upload(t, object_zip()),
            t.phone.get(f"/api/scans/{scan}/files"),
            t.phone.get(f"/api/scans/{scan}/files/{fid}"),
        ):
            assert locked_as(answer), (answer.status_code, answer.text)
    finally:
        stop(t)


def test_under_a_locked_companion_the_scan_routes_say_the_password_opens_it_here_too(tmp_path):
    t = start(tmp_path)
    try:
        companion = characters.create(t.store, "Wren scans PL2", "A calm helper.", None, set())
        chat = t.store.create_thread(companion, "Companion scans PL2", "goal")
        phone = Phone(t.client, t.h.app)
        pair(t.client, t.headers, phone, [t.bot, companion], caps=SCANS, name="Companion phone")
        other = SimpleNamespace(phone=phone, thread=chat, store=t.store)
        scan = scan_id(other, thread=chat, name="Shelf")
        fid, _ = make_result(other, scan, "ply")
        locks.set_password(t.store, PASSWORD)
        locks.lock_character(t.store, companion)
        for answer in (
            upload(other, object_zip(), thread=chat),
            phone.get(f"/api/scans/{scan}/files"),
            phone.get(f"/api/scans/{scan}/files/{fid}"),
        ):
            assert locked_as(answer), (answer.status_code, answer.text)
    finally:
        stop(t)
