"""Locks.app_locked reads the profile without holding Locks.lock (lead, NB1 merge, 2026-11-06).

A chat moved by the bar holds the profile (folders.assign) and then asks Locks for the open folders, which takes Locks.lock; a request checking
the app lock held Locks.lock and then read the profile. The two waited for each other (test_bar_effort_521 hung). This pins the order: while
app_locked reads the profile, another thread can take Locks.lock."""

from __future__ import annotations

import threading

from bot_shell import locks
from bot_shell.store import Store


def test_the_app_lock_check_reads_the_profile_outside_its_own_lock(tmp_path, monkeypatch):
    store = Store(tmp_path / "s.sqlite")
    keeper = locks.Locks(store)
    seen = []

    def reading(_store):
        other = threading.Thread(target=lambda: seen.append(keeper.lock.acquire(timeout=2) and (keeper.lock.release() or True)))
        other.start()
        other.join(5)
        return False

    monkeypatch.setattr(locks, "startup", reading)
    assert keeper.app_locked() is False
    assert seen == [True]  # Locks.lock was free while the profile was read.
