"""PHONELOCK follow-up (1.1.67, review PL67-02): the phone's automation and agent lists judge a locked chat by that
phone's own openings, never the PC's.

* GET /api/automations: a run's last result keeps only when and how it ended while the chat it ran in (its thread,
  the chat it answered in, or its Code run's thread) is closed for this phone, though the PC has it open; a phone
  that opened the chat itself sees it all, as the PC does once it has opened it.
* POST /api/automations/{id}/pause answers with the same per-phone view (it used to send the raw record).
* GET /api/agents: an agent's name is left out while its chat or its parent chat is closed for this phone.

Synthetic profiles and mocked helpers only; no Tailscale, Tor, phone or network."""

from __future__ import annotations

import time

from bot_shell import agents, automations, locks, pro
from tests.security.test_phone_unlock_1167 import closed_here, unlock
from tests.security.test_remote_locks_532 import PASSWORD, finish, locked_phone

DAILY = {"kind": "daily", "time": "09:00"}
DETAIL = "PRIVATE_DETAIL_PL2"
COMMAND = "PRIVATE_COMMAND_PL2"


def pc_open(client, headers, thread):
    answer = client.post(f"/api/threads/{thread}/unlock", json={"password": PASSWORD}, headers=headers)
    assert answer.status_code == 200, answer.text


def with_last(h, name, last):
    saved = automations.save(h.store, {"name": name, "bot_id": h.bot, "prompt": "x", "schedule": DAILY})
    h.app.state.automations.scheduler.update(saved["id"], {"last": last})
    return saved["id"]


def listed(phone):
    answer = phone.get("/api/automations")
    assert answer.status_code == 200, answer.text
    return {item["id"]: item for item in answer.json()["automations"]}


def runs(h, plain):
    """Three automations whose last run names the locked chat as its thread, its chat and its Code run's thread."""
    when = time.time() - 60
    base = {"at": when, "status": "failed", "detail": DETAIL, "finished": when}
    return {
        "thread": with_last(h, "Thread PL2", base | {"thread": h.thread}),
        "chat": with_last(h, "Chat PL2", base | {"thread": plain, "chat": h.thread}),
        "code": with_last(h, "Code PL2", base | {"code": {"thread": h.thread, "commands": [COMMAND]}}),
    }


def test_a_runs_last_result_follows_this_phones_opening_not_the_pcs(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        plain = h.store.create_thread(h.bot, "Plain PL2", "goal")
        made = runs(h, plain)
        pc_open(client, headers, h.thread)  # Open on the PC only.
        assert closed_here(phone.get(f"/api/threads/{h.thread}"))
        shown = listed(phone)
        for kind, identifier in made.items():
            last = shown[identifier]["last"]
            assert last["locked"] is True and last["status"] == "failed", (kind, last)
            assert set(last) <= {"at", "status", "finished", "locked"}, (kind, last)
        assert DETAIL not in phone.get("/api/automations").text and COMMAND not in phone.get("/api/automations").text
        # Opened on this phone (and closed on the PC): its words are this phone's to read, as on the PC once opened.
        assert client.post("/api/locks/close", json={}, headers=headers).status_code == 200
        assert unlock(phone, h.thread).status_code == 200
        shown = listed(phone)
        for kind, identifier in made.items():
            assert shown[identifier]["last"]["detail"] == DETAIL, kind
            assert "locked" not in shown[identifier]["last"], kind
    finally:
        finish(h, client)


def test_pause_answers_with_this_phones_view_of_the_last_run(tmp_path):
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        plain = h.store.create_thread(h.bot, "Plain PL2", "goal")
        made = runs(h, plain)
        for n, identifier in enumerate(made.values()):
            paused = phone.post(f"/api/automations/{identifier}/pause", {"paused": True}, rid=f"pl2-pause-req-000{n}")
            assert paused.status_code == 200, paused.text
            assert paused.json()["paused"] is True
            assert DETAIL not in paused.text and COMMAND not in paused.text, paused.text
            assert paused.json()["last"]["locked"] is True
        pc_open(client, headers, h.thread)  # The PC's opening changes nothing here.
        resumed = phone.post(f"/api/automations/{made['thread']}/pause", {"paused": False}, rid="pl2-pause-req-0009")
        assert resumed.status_code == 200 and DETAIL not in resumed.text, resumed.text
        # Opened on this phone: the answer has the run's words.
        assert unlock(phone, h.thread).status_code == 200
        again = phone.post(f"/api/automations/{made['thread']}/pause", {"paused": True}, rid="pl2-pause-req-0010")
        assert again.status_code == 200 and again.json()["last"]["detail"] == DETAIL, again.text
    finally:
        finish(h, client)


def hire(h, name, **extra):
    return agents.create(
        h.store,
        {"bot": h.bot, "name": name, "mission": "A synthetic mission"} | extra,
        lambda chat_bot, title, goal: h.store.create_thread(chat_bot, title, goal),
    )


def test_an_agents_name_follows_this_phones_opening_of_its_chat_and_parent(tmp_path, monkeypatch):
    monkeypatch.setattr(pro, "unlocked", lambda store: True)
    h, client, headers, phone = locked_phone(tmp_path)
    try:
        own = hire(h, "Scout PL2")
        locks.lock_chat(h.store, own["thread"])
        child = hire(h, "Helper PL2", parent=h.thread)  # Its parent is the locked chat.
        pc_open(client, headers, own["thread"])
        pc_open(client, headers, h.thread)
        members = {item["id"]: item for item in phone.get("/api/agents").json()["agents"]}
        for made in (own, child):
            assert members[made["id"]]["name"] == "" and members[made["id"]]["thread"] is None, members[made["id"]]
        assert "Scout PL2" not in phone.get("/api/agents").text and "Helper PL2" not in phone.get("/api/agents").text
        # Opened on this phone, closed on the PC: the names are back, as on the PC once opened.
        assert client.post("/api/locks/close", json={}, headers=headers).status_code == 200
        assert unlock(phone, own["thread"]).status_code == 200
        assert unlock(phone, h.thread).status_code == 200
        members = {item["id"]: item for item in phone.get("/api/agents").json()["agents"]}
        assert members[own["id"]]["name"] == "Scout PL2" and members[own["id"]]["thread"] == own["thread"]
        assert members[child["id"]]["name"] == "Helper PL2"
    finally:
        finish(h, client)
