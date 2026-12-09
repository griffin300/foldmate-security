"""PHONELOCK follow-up (1.1.67, review PL67-01): a phone's companion delete judges a locked chat by that phone's own
openings, never the PC's.

* A phone that never typed the lock password is refused while only the PC has the companion's locked chat open: the
  companion and its chat stay.
* A phone that opened the chat itself gets the answer the PC gets once it has opened it: the delete goes ahead.
* The PC's own delete still reads the PC's openings.

Synthetic profiles and mocked helpers only; no Tailscale, Tor, phone or network."""

from __future__ import annotations

from bot_shell import characters, locks
from tests.security.test_phone_unlock_1167 import closed_here, unlock
from tests.security.test_remote_access import ALL, Phone, pair
from tests.security.test_remote_locks_532 import PASSWORD, finish, locked_phone


def companion_with_locked_chat(h, client, headers, name):
    """A companion with one chat under that chat's own lock, and a phone paired with it (never typed the password)."""
    companion = characters.create(h.store, name, "A calm helper.", None, set())
    chat = h.store.create_thread(companion, f"Private chat of {name}", "goal")
    h.store.append(chat, "assistant", {"text": "Something private PL2"})
    locks.lock_chat(h.store, chat)
    phone = Phone(client, h.app)
    pair(client, headers, phone, [h.bot, companion], caps=[*ALL, "documents"], name="Companion phone")
    return companion, chat, phone


def exists(h, thread):
    with h.store.db() as db:
        return db.execute("SELECT COUNT(*) FROM threads WHERE id=?", (thread,)).fetchone()[0] == 1


def test_a_phone_cant_delete_a_companion_whose_locked_chat_only_the_pc_opened(tmp_path):
    h, client, headers, _ = locked_phone(tmp_path)
    try:
        companion, chat, phone = companion_with_locked_chat(h, client, headers, "Wren PL2")
        opened = client.post(f"/api/threads/{chat}/unlock", json={"password": PASSWORD}, headers=headers)
        assert opened.status_code == 200, opened.text  # Open on the PC only.
        assert closed_here(phone.get(f"/api/threads/{chat}"))
        refused = phone.post(f"/api/characters/{companion}/delete", {"confirm_name": "Wren PL2"}, rid="pl2-delete-req-0001")
        assert refused.status_code == 409, refused.text
        assert "locked chat" in refused.json()["detail"]
        assert exists(h, chat) and h.store.bot(companion)["name"] == "Wren PL2"
    finally:
        finish(h, client)


def test_a_phone_that_opened_the_chat_deletes_as_the_pc_would(tmp_path):
    h, client, headers, _ = locked_phone(tmp_path)
    try:
        companion, chat, phone = companion_with_locked_chat(h, client, headers, "Robin PL2")
        assert unlock(phone, chat).status_code == 200  # This phone's own opening; the PC has it closed.
        assert locks.VIEWS[h.store].chat_closed(chat)
        gone = phone.post(f"/api/characters/{companion}/delete", {"confirm_name": "Robin PL2"}, rid="pl2-delete-req-0002")
        assert gone.status_code == 200 and gone.json() == {"deleted": True}, gone.text
        assert not exists(h, chat)
    finally:
        finish(h, client)


def test_another_phones_opening_and_the_pcs_own_delete_keep_their_own_view(tmp_path):
    h, client, headers, _ = locked_phone(tmp_path)
    try:
        companion, chat, phone = companion_with_locked_chat(h, client, headers, "Ash PL2")
        other = Phone(client, h.app)
        pair(client, headers, other, [h.bot, companion], caps=[*ALL, "documents"], name="Other phone")
        assert unlock(other, chat).status_code == 200  # Opened on the other phone only.
        refused = phone.post(f"/api/characters/{companion}/delete", {"confirm_name": "Ash PL2"}, rid="pl2-delete-req-0003")
        assert refused.status_code == 409, refused.text
        # The PC's own delete reads the PC's openings: closed there, refused, though a phone opened it.
        pc = client.post(
            f"/api/bots/{companion}/delete",
            json={"confirm_name": "Ash PL2", "delete_saved_sessions": True},
            headers=headers,
        )
        assert pc.status_code == 409 and "locked chat" in pc.json()["detail"], pc.text
        assert exists(h, chat)
    finally:
        finish(h, client)
