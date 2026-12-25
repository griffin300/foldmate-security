"""Locks on the phone (the lead's review of W532, 2026-10-31): the paired phone obeys the PC's own
locks, through the host's Locks view (locks.VIEWS), never a copy of the logic.

* While Foldmate waits for its startup password, every phone /api/ route answers 423 app_password,
  pairing included; the pages still load.
* A closed locked chat: every phone route that names it answers 423 chat_locked (Stop excepted:
  it reveals nothing and halts work). The phone's list keeps its row, with nothing of its text.
* 1.1.67 (PHONELOCK): the phone opens it with the lock password, for itself only, until it's locked again or
  Foldmate quits; opened on the PC it stays closed on the phone (tests/security/test_phone_unlock_1167.py).

Synthetic profiles and mocked helpers only; no Tailscale, Tor, phone or network."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from bot_shell import locks
from bot_shell.web import ORIGIN
from tests.security.test_desktop_control import unlock
from tests.security.test_private_link_listener import (  # noqa: F401 (linked: a fixture)
    OnionPhone,
    linked,
    pair_onion,
    turn_on,
)
from tests.security.test_remote_access import ALL, Phone, build, enable, pair

PASSWORD = "correct horse 532"  # noqa: S105 (a test profile's lock password)


def locked_phone(tmp_path):
    """A paired phone (every permission) and the PC's chat, locked and closed."""
    h = build(tmp_path)
    client = TestClient(h.app, base_url=ORIGIN)
    client.__enter__()
    headers = unlock(client)
    enable(client, headers)
    phone = Phone(client, h.app)
    h.device = pair(client, headers, phone, [h.bot], caps=[*ALL, "documents"])
    locks.set_password(h.store, PASSWORD)
    locks.lock_chat(h.store, h.thread)
    assert locks.VIEWS[h.store].chat_closed(h.thread)  # The host's own view.
    return h, client, headers, phone


def finish(h, client):
    client.__exit__(None, None, None)
    h.store.close()


def test_proof_a_paired_phone_reads_and_sends_into_a_closed_locked_chat(tmp_path):
    """Before 1.1.7's fix the phone read and sent here while the PC refused both."""
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        assert client.get(f"/api/threads/{h.thread}", headers=headers).status_code == 423
        read = phone.get(f"/api/threads/{h.thread}")
        assert read.status_code == 423 and read.json()["code"] == "chat_locked", read.text
        sent = phone.post(
            f"/api/threads/{h.thread}/messages", {"text": "hi"}, rid="lock-proof-0001"
        )
        assert sent.status_code == 423 and sent.json()["code"] == "chat_locked", sent.text
        with h.store.db() as db:
            users = db.execute(
                "SELECT COUNT(*) FROM events WHERE thread_id=? AND kind='user'", (h.thread,)
            ).fetchone()[0]
        assert users == 0  # Nothing reached the locked chat.
        assert json.dumps(read.json()).count("goal") == 0
    finally:
        finish(h, client)


PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 64
# Every phone route that names a chat (remote_web.py and code_undo_phone.py), with a body that
# would otherwise reach the route. Stop is the one exception (below).
ROUTES = [
    ("GET", "/api/threads/{t}", None),
    ("GET", "/api/threads/{t}?after=0", None),
    ("POST", "/api/threads/{t}/messages", {"text": "hi"}),
    ("POST", "/api/threads/{t}/messages/edit", {"event": 1, "text": "x"}),
    ("POST", "/api/threads/{t}/messages/continue", {}),
    ("POST", "/api/threads/{t}/messages/generate", {"event": 1}),
    ("POST", "/api/threads/{t}/messages/delete", {"events": [1]}),
    ("IMAGE", "/api/threads/{t}/uploads", PNG),
    ("DOCUMENT", "/api/documents?thread={t}", b"Some text"),
    ("GET", "/api/threads/{t}/sources/1/0/0", None),
    ("GET", "/api/threads/{t}/approvals/desktop/call-1", None),
    ("GET", "/api/threads/{t}/approvals/desktop/call-1/outcome", None),
    ("POST", "/api/threads/{t}/approvals/desktop/call-1", {"approve": True, "version": "v"}),
    ("POST", "/api/threads/{t}/queue/remove", {"id": "q1"}),
    ("POST", "/api/threads/{t}/queue/send-now", {"id": "q1"}),
    ("POST", "/api/threads/{t}/queue/resume", {}),
    ("POST", "/api/threads/{t}/pin", {"pinned": True}),
    ("GET", "/api/threads/{t}/canvas", None),
    ("POST", "/api/threads/{t}/canvas/suggestions/p1", {"accept": True}),
    ("GET", "/api/threads/{t}/made/1/0", None),
    ("GET", "/api/threads/{t}/images/" + "a" * 32, None),
    ("GET", "/api/threads/{t}/code-undo/1", None),
    ("POST", "/api/threads/{t}/code-undo/1", {"plan": "x"}),
    ("POST", "/api/threads/{t}/model", {"model": "x"}),
    # 1.1.8 (remote_control.py): the chat's own controls, and the long poll that names it.
    ("POST", "/api/threads/{t}/thinking", {"level": "high"}),
    ("POST", "/api/threads/{t}/approval-mode", {"mode": "auto"}),
    ("POST", "/api/threads/{t}/queue/steer", {"id": "q1"}),
    ("GET", "/api/threads/{t}/compaction", None),
    ("POST", "/api/threads/{t}/compact", {}),
    ("GET", "/api/wait?thread={t}&wait=0", None),
    # A route added later gets the same answer: the path names a closed chat.
    ("GET", "/api/threads/{t}/a-future-route", None),
]


def call(phone, method, path, data, n):
    rid = f"lock-route-{n:04d}-{method.lower()}"
    if method == "GET":
        return phone.get(path)
    if method == "IMAGE":
        return phone.post(path, raw=data, rid=rid, headers={"Content-Type": "image/png"})
    if method == "DOCUMENT":
        headers = {"Content-Type": "application/octet-stream", "X-Document-Name": "notes.txt"}
        return phone.post(path, raw=data, rid=rid, headers=headers)
    return phone.post(path, data, rid=rid)


def refused_as_locked(response):
    data = response.json()
    return (
        response.status_code == 423
        and data.get("code") == "chat_locked"
        and data.get("key") == "phone.chat_locked"
        and data.get("detail") == "This chat is locked. Type the password for your chats to open it on this phone."
        and data.get("can_unlock") is True
    )


def test_every_route_that_names_a_closed_chat_is_refused_and_opens_with_the_phones_password(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        for n, (method, path, data) in enumerate(ROUTES):
            answer = call(phone, method, path.format(t=h.thread), data, n)
            assert refused_as_locked(answer), (method, path, answer.status_code, answer.text)
        with h.store.db() as db:
            count = db.execute("SELECT COUNT(*) FROM events WHERE thread_id=?", (h.thread,))
            assert count.fetchone()[0] == 0  # Nothing reached it.
        # A phone that isn't paired learns nothing of the lock.
        stranger = Phone(client, h.app)
        assert stranger.get(f"/api/threads/{h.thread}").status_code == 401
        assert stranger.get(f"/api/threads/{h.thread}/a-future-route").status_code == 401
        # 1.1.67: the PC opens it with the password: still closed on the phone, which opens it itself.
        opened = client.post(
            f"/api/threads/{h.thread}/unlock", json={"password": PASSWORD}, headers=headers
        )
        assert opened.status_code == 200, opened.text
        assert refused_as_locked(phone.get(f"/api/threads/{h.thread}"))
        mine = phone.post(f"/api/threads/{h.thread}/unlock", {"password": PASSWORD})
        assert mine.status_code == 200, mine.text
        for n, (method, path, data) in enumerate(ROUTES):
            answer = call(phone, method, path.format(t=h.thread), data, 100 + n)
            assert answer.status_code != 423, (method, path, answer.text)
        read = phone.get(f"/api/threads/{h.thread}")
        assert read.status_code == 200 and read.json()["thread"]["title"] == "Phone chat"
        # "Lock open chats again" on the PC closes it for the phone at once.
        assert client.post("/api/locks/close", json={}, headers=headers).status_code == 200
        assert refused_as_locked(phone.get(f"/api/threads/{h.thread}"))
        # Opened again, then Foldmate quits: the next run's view starts with it closed.
        phone.post(f"/api/threads/{h.thread}/unlock", {"password": PASSWORD})
        assert phone.get(f"/api/threads/{h.thread}").status_code == 200
        locks.Locks(h.store)  # What a new run of the host makes (VIEWS holds the newest).
        assert refused_as_locked(phone.get(f"/api/threads/{h.thread}"))
    finally:
        finish(h, client)


def test_stop_still_works_on_a_closed_chat(tmp_path):
    """The lead's call: Stop reveals nothing and halts work, so a closed chat still takes it."""
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        stopped = phone.post(f"/api/threads/{h.thread}/stop", {}, rid="lock-stop-000001")
        assert stopped.status_code == 200, stopped.text
        assert "Phone chat" not in stopped.text
    finally:
        finish(h, client)


def test_the_startup_lock_stops_every_phone_api_route_pairing_included(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        locks.set_startup(h.store, True)  # The next run asks first: as a host that just started.
        assert locks.VIEWS[h.store].app_locked()
        newcomer = Phone(client, h.app)
        checks = [
            (phone, "GET", "/api/session", None),
            (phone, "GET", "/api/thread-status", None),
            (phone, "GET", "/api/model", None),
            (phone, "GET", "/api/wait?wait=0", None),
            (phone, "GET", "/api/models", None),
            (phone, "POST", "/api/infer", {"messages": [{"role": "user", "text": "hi"}]}),
            (phone, "GET", "/api/skills", None),
            (phone, "GET", "/api/requests/" + "r" * 16, None),
            (phone, "POST", "/api/threads", {"bot": h.bot, "text": "hi"}),
            (phone, "POST", f"/api/threads/{h.thread}/stop", {}),
            (phone, "POST", "/api/logout", {}),
            (phone, "POST", "/api/pair/forget", {}),
            (newcomer, "POST", "/api/pair/claim", {"code": "ABCDE-12345"}),
            (newcomer, "GET", "/api/pair/status", None),
            (newcomer, "GET", "/api/an-unknown-route", None),
        ]
        for n, (who, method, path, data) in enumerate(checks):
            answer = call(who, method, path, data, 200 + n)
            body = answer.json()
            assert answer.status_code == 423, (path, answer.text)
            assert body["code"] == "app_password" and body["key"] == "phone.app_password", path
            assert body["detail"] == (
                "Foldmate on your computer is locked. Open it on the computer."
            )
        # The pages themselves still load (the phone says the computer is locked).
        for path in ("/", "/pair", "/phone.js"):
            assert phone.get(path).status_code == 200, path
        # No code can even be made on the PC while it waits for its password.
        assert client.post("/api/remote/pairing", json={}, headers=headers).status_code == 423
        # The password typed on the PC: the phone is back, as it was.
        typed = client.post("/api/app-lock/unlock", json={"password": PASSWORD}, headers=headers)
        assert typed.status_code == 200, typed.text
        assert phone.get("/api/session").status_code == 200
    finally:
        finish(h, client)


def test_the_startup_lock_holds_on_the_private_link_too(linked):  # noqa: F811
    h = linked
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        turn_on(client, headers)
        phone = OnionPhone(client, h.app)
        pair_onion(client, headers, phone, [h.bot])
        assert phone.get("/api/session").status_code == 200
        locks.set_password(h.store, PASSWORD)
        locks.set_startup(h.store, True)
        refused = phone.get("/api/session")
        assert refused.status_code == 423 and refused.json()["code"] == "app_password"
        claim = OnionPhone(client, h.app).post("/api/pair/claim", {"code": "x"}, csrf=False)
        assert claim.status_code == 423 and claim.json()["code"] == "app_password"
        assert phone.get("/").status_code == 200


def test_the_list_and_thread_status_keep_a_closed_chats_row_and_nothing_of_it(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        secret = h.store.create_thread(h.bot, "Secret plans 532", "Hidden goal 532")
        h.store.append(secret, "user", {"text": "Top secret question 532"})
        h.store.append(secret, "assistant", {"text": "Top secret answer 532"})
        locks.lock_chat(h.store, secret)
        session = phone.get("/api/session")
        assert session.status_code == 200
        text = session.text + phone.get("/api/thread-status").text
        for word in ("Secret plans", "Hidden goal", "Top secret"):
            assert word not in text, word
        rows = {row["id"]: row for row in session.json()["threads"]}
        assert rows[secret] | {"updated": None, "position": None} == {
            "id": secret,
            "bot_id": h.bot,
            "updated": None,
            "position": None,
            "workspace": "chat",
            "title": "",
            "goal": "",
            "locked": True,
            "open": False,
            "can_unlock": True,
        }
        assert set(rows[h.thread]) <= set(rows[secret]) | {"pinned"}  # The other locked one too.
        status = phone.get("/api/thread-status").json()["threads"]
        assert status[secret] == {"locked": True}  # No work, newest reply or approvals marker.
        # 1.1.67: opened on the PC, it stays closed here; opened on the phone, its row and markers are back.
        client.post(f"/api/threads/{secret}/unlock", json={"password": PASSWORD}, headers=headers)
        assert "Secret plans" not in phone.get("/api/session").text
        assert phone.get("/api/thread-status").json()["threads"][secret] == {"locked": True}
        phone.post(f"/api/threads/{secret}/unlock", {"password": PASSWORD})
        rows = {row["id"]: row for row in phone.get("/api/session").json()["threads"]}
        assert rows[secret]["title"] == "Secret plans 532" and rows[secret]["open"] is True
        status = phone.get("/api/thread-status").json()["threads"]
        assert status[secret]["reply"] > 0 and "locked" not in status[secret]
    finally:
        finish(h, client)


def test_a_chat_named_only_in_the_query_is_checked_by_thread_for(tmp_path):
    """POST /api/documents?thread=: no chat in the path, so the route's own gate refuses."""
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        answer = call(phone, "DOCUMENT", f"/api/documents?thread={h.thread}", b"Some text", 900)
        assert refused_as_locked(answer), answer.text
    finally:
        finish(h, client)


def test_the_phones_own_gate_keeps_the_text_out_even_if_the_list_had_it(tmp_path):
    """Two layers: the host's list blanks a closed chat's title (web.py list_threads), and the
    phone's own gate (remote_web.phone_row) keeps only the row's frame whatever it is given."""
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        operations = h.app.state.operations
        listed = operations.threads

        def unblanked(rows=None):
            return [
                row | {"title": "Leaked title 532", "goal": "Leaked goal 532", "folder_name": "F"}
                for row in listed(rows)
            ]

        operations.threads = unblanked
        session = phone.get("/api/session")
        assert "Leaked" not in session.text
        row = next(r for r in session.json()["threads"] if r["id"] == h.thread)
        assert row["title"] == "" and row["locked"] is True and "folder_name" not in row
    finally:
        finish(h, client)


def test_another_bots_locked_chat_answers_404_not_its_lock(tmp_path):
    """Review 534: a paired phone learns nothing of a chat it may not open, not even that it is
    locked; that chat's routes answer as for any chat the phone can't see."""
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        locks.lock_chat(h.store, h.hidden)
        assert locks.VIEWS[h.store].chat_closed(h.hidden)
        for path in (f"/api/threads/{h.hidden}", f"/api/threads/{h.hidden}/canvas"):
            answer = phone.get(path)
            assert answer.status_code != 423 and "chat_locked" not in answer.text, (path, answer.text)
        assert phone.get(f"/api/threads/{h.hidden}").status_code == 404
        # The phone's own locked chat still answers 423.
        assert refused_as_locked(phone.get(f"/api/threads/{h.thread}"))
    finally:
        finish(h, client)
