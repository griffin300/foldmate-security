"""The lock password's "Too many tries. Wait N seconds" is a keyed host error (H4, round 12, 2026-11-17): its number
travels as a value, so the page shows it in the person's language. Before, the whole sentence was English in every
language. Synthetic store; no network."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from bot_shell import i18n, locks
from bot_shell.store import StateError
from tests.security.test_command_gates_psfixb import setup as host_setup

PASSWORD = "synthetic lock words"  # noqa: S105 -- a synthetic test value
KEY = "locks.err_too_many_tries"


def test_too_many_tries_carries_its_number_as_a_value(tmp_path):
    store, _desktop, _manager, _app = host_setup(tmp_path)
    locks.set_password(store, PASSWORD)
    now = [0.0]
    view = locks.Locks(store, clock=lambda: now[0])
    for _ in range(locks.FREE_TRIES):
        with pytest.raises(StateError, match="isn't right"):
            view.check("wrong words")
    with pytest.raises(StateError, match="Too many tries") as caught:
        view.check(PASSWORD)  # Even the right one waits.
    assert str(caught.value) == "Too many tries. Wait 31 seconds"
    assert i18n.keyed(caught.value) == {"key": KEY, "vars": {"seconds": "31"}}


def test_every_language_has_the_sentence_with_its_number():
    locales = Path(__file__).resolve().parents[2] / "bot_shell" / "ui" / "locales"
    for code in i18n.LANGUAGES:
        if code == "en":
            continue
        source = (locales / f"{code}.js").read_text(encoding="utf-8")
        match = re.search(rf'"{re.escape(KEY)}": "([^"]*)"', source)
        assert match, f"{code} lacks {KEY}"
        assert match.group(1).count("{seconds}") == 1, f"{code} must keep {{seconds}} once"
        assert "{" not in match.group(1).replace("{seconds}", "")
