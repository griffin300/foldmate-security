"""BKFIX (2026-10-26): "Delete chats automatically" comes back with a restored backup. Only its own
value is kept from the saved layout preferences; a damaged or unknown value comes back as Never,
the default. Synthetic encrypted profiles through write_backup, the restore and sanitize only."""

import json
import sqlite3
import time
from contextlib import closing

import pytest

from bot_shell import chat_expiry, chat_web, recovery_state
from bot_shell.backup_format import write_backup
from bot_shell.profiles import Candidate, Profiles
from bot_shell.secure_store import EncryptedStore, dpapi
from tests.security.test_bot_recovery import PHRASE, upload
from tests.security.test_bot_storage import state


def restored_copy(tmp_path, store, key):
    archive = tmp_path / "portable.prmbak"
    write_backup(store, key, archive, PHRASE)
    destination = tmp_path / "other-pc"
    destination.mkdir()
    candidate = Candidate(Profiles(destination), PHRASE)
    upload(candidate, archive.read_bytes())
    restored_key = dpapi((candidate.root / "state-key.dpapi").read_bytes(), decrypt=True)
    return EncryptedStore(candidate.root / "state.enc", restored_key)


def saved_preferences(store):
    with store.db() as db:
        row = db.execute("SELECT value FROM shell_meta WHERE key='ui-preferences'").fetchone()
    return json.loads(row[0]) if row else None


@pytest.mark.parametrize("days", [7, 30, 90, 365])
def test_the_setting_comes_back_with_a_restored_backup(tmp_path, days):
    store, key, _bot, _project, _thread = state(tmp_path)
    chat_web.save_ui_preferences(store, {"auto_delete_days": days})
    restored = restored_copy(tmp_path, store, key)
    assert chat_expiry.days(restored) == days
    assert chat_web.ui_preferences(restored)["auto_delete_days"] == days
    restored.close()
    store.close()


def test_only_the_setting_comes_back_and_the_other_layout_preferences_start_again(tmp_path):
    store, key, _bot, _project, _thread = state(tmp_path)
    chat_web.save_ui_preferences(
        store, {"auto_delete_days": 30, "theme": "light", "skip_trash": True}
    )
    restored = restored_copy(tmp_path, store, key)
    assert saved_preferences(restored) == {"auto_delete_days": 30}
    assert chat_web.ui_preferences(restored)["theme"] == chat_web.UI_DEFAULTS["theme"]
    assert chat_web.ui_preferences(restored)["skip_trash"] is chat_web.UI_DEFAULTS["skip_trash"]
    restored.close()
    store.close()


def test_never_is_the_default_and_writes_no_preferences(tmp_path):
    store, key, _bot, _project, _thread = state(tmp_path)
    chat_web.save_ui_preferences(store, {"auto_delete_days": 0})
    restored = restored_copy(tmp_path, store, key)
    assert saved_preferences(restored) is None
    assert chat_expiry.days(restored) == 0
    restored.close()
    store.close()


DAY = 86400


def test_restored_chats_are_not_moved_at_the_first_check_and_are_due_31_days_after_the_restore(
    tmp_path,
):
    store, key, bot, _project, thread = state(tmp_path)
    older = [store.create_thread(bot, "Old " + str(n), "Old") for n in range(3)]
    for chat in [thread, *older]:
        store.append(chat, "user", {"text": "PRIVATE_FIXTURE_OLD"})
    with store.db() as db:
        db.execute("UPDATE events SET created=?", (time.time() - 400 * DAY,))
    chat_web.save_ui_preferences(store, {"auto_delete_days": 30})
    restored = restored_copy(tmp_path, store, key)
    ids = [thread, *older]
    with restored.db() as db:
        marks = dict(
            db.execute("SELECT key, value FROM shell_meta WHERE key LIKE 'age-from:%'").fetchall()
        )
    assert set(marks) == {chat_expiry.AGE_FROM + chat for chat in ids}
    # One restore moment for every chat: its age counts from the restore, not the backup's times.
    restored_at = marks[chat_expiry.AGE_FROM + thread]
    assert set(marks.values()) == {restored_at}
    assert abs(time.time() - float(restored_at)) < 60
    # The first check (the real clock): nothing is due, nothing moves.
    assert chat_expiry.due(restored) == []
    assert chat_expiry.sweep(restored) == []
    # Still kept 29 days after the restore; due after 31 days (a fake clock).
    stamp = float(restored_at)
    assert chat_expiry.due(restored, now=stamp + 29 * DAY) == []
    assert sorted(chat_expiry.sweep(restored, now=stamp + 31 * DAY)) == sorted(ids)
    restored.close()
    store.close()


def test_without_the_setting_the_backups_own_times_are_kept(tmp_path):
    store, key, _bot, _project, thread = state(tmp_path)
    old = repr(time.time() - 400 * DAY)
    with store.db() as db:
        db.execute(
            "INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (chat_expiry.AGE_FROM + thread, old)
        )
    chat_web.save_ui_preferences(store, {"auto_delete_days": 0})
    restored = restored_copy(tmp_path, store, key)
    with restored.db() as db:
        found = db.execute(
            "SELECT value FROM shell_meta WHERE key=?", (chat_expiry.AGE_FROM + thread,)
        ).fetchone()
    assert found is not None and found[0] == old
    restored.close()
    store.close()


# A row written straight into the store (the page's own validation refuses these): each one
# restores as Never, and the restore still succeeds.
@pytest.mark.parametrize(
    "raw",
    [
        '{"auto_delete_days": 13}',
        '{"auto_delete_days": "30"}',
        '{"auto_delete_days": true}',
        '{"auto_delete_days": 30.0}',
        '{"auto_delete_days": null}',
        '{"auto_delete_days": 0}',
        "[30]",
        "not json",
    ],
)
def test_a_damaged_setting_restores_as_never(tmp_path, raw):
    store, key, _bot, project, _thread = state(tmp_path)
    with store.db() as db:
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES ('ui-preferences',?)", (raw,))
    with store.guard:
        snapshot = store.connection.serialize()
    restored, _counts, _bots, _images = recovery_state.sanitize(snapshot, {project}, set(), set())
    with closing(sqlite3.connect(":memory:")) as db:
        db.deserialize(restored)
        assert db.execute("SELECT 1 FROM shell_meta WHERE key='ui-preferences'").fetchone() is None
    store.close()
