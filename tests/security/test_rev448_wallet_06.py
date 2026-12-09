"""Review 448 fixes on the Wallet side (2026-10-25): a full Wallet stays fast to mask (H1), common
values are masked by their field only (M1), a refused second copy keeps the first copy's clear
(M2), a failed copy keeps the person's clipboard (L6), a wrong passphrase in Copy says so (L7), an
import read while the Wallet locks keeps nothing (L1), and a long imported host gets a label (L8).

Synthetic values, a fake DPAPI and the fake clipboard of test_assist_289; nothing real is touched.
"""

from __future__ import annotations

import re
import threading
import time
from pathlib import Path

import pytest

from bot_shell import wallet, wallet_clipboard, wallet_import, wallet_redact, wallet_session
from bot_shell.store import StateError
from bot_shell.wallet import Wallet, WalletLocked
from bot_shell.wallet_redact import FIELD_MASK, MIN_TEXT, SECRET_MASK, Redactor
from tests.security.test_wallet_copy_06 import (  # noqa: F401 -- fixtures: a host and its clipboard
    board,
    copy,
    handle_of,
    host,
    text_on,
)
from tests.security.test_wallet_core import PHRASE, Clock, fake_protect
from tests.security.test_wallet_web import (  # noqa: F401 -- fixtures: the fake DPAPI and a host
    USER,
    WRONG,
    clean_state,
    client,
    setup_wallet,
)


def full_redactor(count=600):
    held = Redactor()
    for number in range(count // 2):
        held.add("username", f"person{number:03d}.name@mail.test")
        held.add("password", f"Pw-{number:03d}-x7Qz!kk")
    return held


def export(rows):
    lines = ["url,username,password"] + [",".join(row) for row in rows]
    return ("\n".join(lines) + "\n").encode()


# ---- H1: masking with a full Wallet ---------------------------------------------------------------
def test_a_full_redactor_masks_without_compiling_or_calling_re_again(monkeypatch):
    held = full_redactor()
    text = "Signed in as person123.name@mail.test with Pw-200-x7Qz!kk, or PERSON007.NAME@MAIL.TEST"
    first = held.mask(text)
    assert first == f"Signed in as {SECRET_MASK} with {SECRET_MASK}, or {SECRET_MASK}"

    def refused(*_args, **_kwargs):
        raise AssertionError("a pattern was compiled or run through the module-level re again")

    # Every pattern it needs was compiled once and is kept: Python's 512-pattern cache can't thrash.
    monkeypatch.setattr(wallet_redact.re, "compile", refused)
    monkeypatch.setattr(wallet_redact.re, "sub", refused)
    assert held.mask(text) == first
    assert held.mask("nothing held here") == "nothing held here"


def test_a_full_redactor_masks_in_well_under_a_millisecond():
    held = full_redactor()
    text = "Some element name with words and Login and value text " * 4
    held.mask(text)
    started = time.perf_counter()
    for _ in range(200):
        held.mask(text)
    # One re.sub per value took about 20 ms a call here with 600 values (review 448: 4 s for 200).
    assert time.perf_counter() - started < 0.5


def test_masking_is_the_same_as_one_substitution_per_value():
    held = Redactor()
    for value in ("Kelvin\u212aUser", "dotless\u0131name", "Longest-Value-1", "Value-1"):
        held.add("username", value)
    held.add("password", "Hunter2!x")
    held.add("password", "hunter2!X")
    cases = {
        "kelvinkuser and KELVINKUSER": f"{SECRET_MASK} and {SECRET_MASK}",
        "DOTLESSINAME": SECRET_MASK,
        "longest-value-1 value-1": f"{SECRET_MASK} {SECRET_MASK}",
        "Hunter2!x hunter2!X HUNTER2!X": f"{SECRET_MASK} {SECRET_MASK} HUNTER2!X",
        "caf\xe9 value-1 \xfc": f"caf\xe9 {SECRET_MASK} \xfc",
    }
    for text, masked in cases.items():
        assert held.mask(text) == masked, text


def test_a_300_login_wallet_lists_its_items_quickly(tmp_path):
    vault = Wallet(tmp_path, protect=fake_protect, clock=Clock())
    vault.setup(passphrase=PHRASE)
    rows = [
        (
            f"https://site{n}.example-{n}.com/login",
            f"user{n}.name@mail.test",
            f"Pw-{n}-x7Qz!kk{n:04d}",
        )
        for n in range(300)
    ]
    answer = wallet_import.review(vault, export(rows))
    assert wallet_import.apply(vault, answer["token"]) == 300
    started = time.perf_counter()
    listed = vault.list_items(all_items=True)
    assert len(listed) == 300
    assert time.perf_counter() - started < 1.0  # Was 7.2 s on this PC (review 448, H1).


# ---- M1: common and short values are masked by their field only ---------------------------------
def test_short_values_under_six_characters_are_field_only():
    held = Redactor()
    assert MIN_TEXT == 6
    assert held.add("password", "ab3d5") is False
    assert held.add("username", "Mike") is False
    assert held.add("password", "Zq9!xw") is True
    assert held.mask("ab3d5, mike, Mike and Zq9!xw") == f"ab3d5, mike, Mike and {SECRET_MASK}"
    held.add_field(("1", "2", "Edit", "Password", (0, 0, 9, 9)))
    assert held.field_text(("1", "2", "Edit", "Password", (0, 0, 9, 9)), "ab3d5") == FIELD_MASK


def test_common_login_values_are_field_only_and_real_secrets_stay_masked_in_text(tmp_path):
    vault = Wallet(tmp_path, protect=fake_protect, clock=Clock())
    vault.setup(passphrase=PHRASE)
    vault.add(
        "login",
        {
            "label": "Old forum",
            "sites": ["forum.example.com"],
            "username": "administrator",
            "password": "password",
        },
    )
    vault.add(
        "login",
        {
            "label": "Router",
            "sites": ["router.example.com"],
            "username": "michael",
            "password": "letmein1",
        },
    )
    vault.add(
        "login",
        {
            "label": "Bank",
            "sites": ["bank.example.com"],
            "username": "alex.s.7Qz",
            "password": "Canary-Passw0rd-7Qz",
        },
    )
    held = Redactor()
    vault.register_values(held)
    page = "Administrator: enter your password here. Michael said letmein1 is weak."
    assert held.mask(page) == page  # Ordinary words stay readable.
    typed = "user alex.s.7Qz typed Canary-Passw0rd-7Qz"
    assert held.mask(typed) == f"user {SECRET_MASK} typed {SECRET_MASK}"
    # The same through the session the model's views use.
    wallet_session.register(vault)
    try:
        assert wallet_session.mask(page) == page
        assert wallet_session.mask(typed) == f"user {SECRET_MASK} typed {SECRET_MASK}"
    finally:
        wallet_session.release()


# ---- M2 and L6: the clipboard -----------------------------------------------------------------
def test_a_refused_second_copy_keeps_the_first_copys_clear(host, board, monkeypatch):  # noqa: F811
    test_client, _app, headers, timers, _clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    assert copy(test_client, headers, handle, "username").status_code == 200
    assert text_on(board) == USER
    real_open = board.open_clipboard
    monkeypatch.setattr(board, "open_clipboard", lambda: False)  # Another app holds it.
    refused = copy(test_client, headers, handle, "username")
    assert refused.status_code == 409 and refused.json()["detail"] == wallet_clipboard.BUSY
    monkeypatch.setattr(board, "open_clipboard", real_open)
    timers.fire()  # The first copy's 30 seconds.
    assert text_on(board) is None


def test_a_refused_second_copy_still_goes_at_the_lock(host, board, monkeypatch):  # noqa: F811
    test_client, _app, headers, _timers, _clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    assert copy(test_client, headers, handle, "username").status_code == 200
    real_open = board.open_clipboard
    monkeypatch.setattr(board, "open_clipboard", lambda: False)
    assert copy(test_client, headers, handle, "username").status_code == 409
    monkeypatch.setattr(board, "open_clipboard", real_open)
    test_client.post("/api/wallet/lock", json={}, headers=headers)
    assert text_on(board) is None


class DeadSecret:
    """A Secret whose Wallet locked between secret_for and the copy."""

    def use(self):
        raise WalletLocked(wallet.LOCKED)


def test_a_copy_refused_by_a_lock_leaves_the_persons_clipboard_alone(board):  # noqa: F811
    keeper = wallet_clipboard.Keeper(schedule=lambda seconds, call: None)
    before = list(board.board)
    with pytest.raises(StateError) as refused:
        keeper.copy(DeadSecret())
    assert str(refused.value) == wallet.LOCKED
    assert board.board == before and keeper.pending is None


# ---- L7: a wrong passphrase in Copy --------------------------------------------------------------
def test_a_wrong_passphrase_in_copy_says_the_passphrase_is_wrong(host, board):  # noqa: F811
    test_client, _app, headers, _timers, clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    clock.now += 200
    wrong = copy(test_client, headers, handle, "password", passphrase=WRONG)
    assert wrong.status_code == 409
    assert wrong.json()["detail"] == "That isn't your master passphrase. Nothing was copied."
    assert "unlocked" not in wrong.json()["detail"]
    app_js = Path(__file__).resolve().parents[2] / "bot_shell" / "ui" / "app.js"
    assert (
        '"That isn\'t your master passphrase. Nothing was copied.":()=>T("hosterr.wallet_copy_wrong"'
        in (app_js.read_text(encoding="utf-8"))
    )


# ---- L1: an import read while the Wallet locks -----------------------------------------------------
def test_an_import_read_while_the_wallet_locks_keeps_nothing(tmp_path, monkeypatch):
    vault = Wallet(tmp_path, protect=fake_protect, clock=Clock())
    vault.setup(passphrase=PHRASE)
    vault._listener = lambda owner, event: wallet_import.forget() if event == "lock" else None
    reading, go = threading.Event(), threading.Event()
    real_room = vault.room

    def slow_room():
        value = real_room()
        reading.set()
        go.wait(5)
        return value

    monkeypatch.setattr(vault, "room", slow_room)
    result: dict = {}

    def run():
        try:
            result["answer"] = wallet_import.review(
                vault, export([("https://example.com/", "probe", "PROBE-PW-1234567")])
            )
        except WalletLocked as exc:
            result["refused"] = str(exc)

    worker = threading.Thread(target=run)
    worker.start()
    assert reading.wait(5)
    vault.lock()
    go.set()
    worker.join(5)
    assert wallet_import._HELD == {}
    assert result == {"refused": wallet.LOCKED}


# ---- L8: a host longer than a label ----------------------------------------------------------------
def test_a_host_longer_than_a_label_is_imported_with_a_shortened_label(tmp_path):
    vault = Wallet(tmp_path, protect=fake_protect, clock=Clock())
    vault.setup(passphrase=PHRASE)
    long_host = "a" * 60 + "." + "b" * 40 + ".example.com"
    answer = wallet_import.review(
        vault, export([(f"https://{long_host}/login", "someone", "Long-Host-Pw-9x")])
    )
    assert answer["logins"] == 1 and answer["skipped"]["too_long"] == 0
    assert wallet_import.apply(vault, answer["token"]) == 1
    [item] = vault.list_items(all_items=True)
    assert item["bound_sites"] == [long_host]
    assert len(item["label"]) == 80 and item["label"].endswith("\u2026")
    assert re.fullmatch(r"a+\.b+\u2026", item["label"])
