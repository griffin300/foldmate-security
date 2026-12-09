"""PWFILL part 2 (2026-10-25): Copy password and Copy username in the Wallet & passwords sheet.

The host puts the value on the Windows clipboard itself, with the formats that keep it out of
clipboard history, cloud sync and monitors, and empties it 30 seconds later only if it still holds
that copy; a Wallet lock and Quit empty it at once on the same terms. A password needs the master
passphrase typed within the last two minutes; an idle lock forgets it. No route answer and no error
ever carries a value.

Through the real routes on a synthetic encrypted store, with a fake DPAPI. The clipboard is
assist_shell's Windows layer stood in by test_assist_289's fake (conftest refuses the real one in
every test); the 30-second timer is a fake that the test fires. Nothing reaches the real clipboard.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from bot_shell import assist_shell, wallet, wallet_clipboard
from bot_shell.assist_shell import CF_UNICODETEXT, EXCLUDE, text_bytes
from bot_shell.web import ORIGIN
from tests.security.test_assist_289 import Windows
from tests.security.test_wallet_web import (  # noqa: F401 -- fixtures: the fake DPAPI and a host
    CANARIES,
    PHRASE,
    PW,
    USER,
    WRONG,
    add_card,
    add_login,
    clean_state,
    client,
    setup_wallet,
    sign_in,
)


class Timers:
    """The 30-second clear, held until the test fires it."""

    def __init__(self):
        self.pending = []

    def __call__(self, seconds, call):
        timer = Timer(seconds, call)
        self.pending.append(timer)
        return timer

    def fire(self):
        due, self.pending = self.pending, []
        for timer in due:
            if not timer.cancelled:
                timer.call()


class Timer:
    def __init__(self, seconds, call):
        self.seconds, self.call, self.cancelled = seconds, call, False

    def cancel(self):
        self.cancelled = True


class Clock:
    def __init__(self):
        self.now = 1_000.0

    def monotonic(self):
        return self.now

    def wall(self):
        return 1_781_000_000.0


@pytest.fixture
def board(monkeypatch):
    fake = Windows()
    monkeypatch.setattr(assist_shell, "api", fake)
    monkeypatch.setattr(assist_shell, "OPEN_TRIES", 2)
    return fake


@pytest.fixture
def host(client, board):  # noqa: F811
    test_client, app, _ = client
    timers = Timers()
    app.state.wallet_copies.schedule = timers
    clock = Clock()
    app.state.wallet._clock = clock
    headers = sign_in(test_client)
    return test_client, app, headers, timers, clock


def text_on(fake):
    data = dict(fake.board).get(CF_UNICODETEXT)
    return None if data is None else data.decode("utf-16-le").rstrip("\x00")


def excluded(fake):
    named = {fake.formats_named[name]: data for name, data in EXCLUDE}
    return all(dict(fake.board).get(fmt) == data for fmt, data in named.items())


def assert_clean(*texts):
    for text in texts:
        for canary in CANARIES:
            assert canary not in text, canary


def handle_of(test_client, headers):
    added = add_login(test_client, headers)
    assert added.status_code == 200
    return added.json()["handle"]


def copy(test_client, headers, handle, field, **extra):
    return test_client.post(
        f"/api/wallet/items/{handle}/copy", json={"field": field} | extra, headers=headers
    )


def person_copies(fake, text):
    """Another app's copy: the clipboard emptied and written, the marker gone."""
    fake.empty_clipboard()
    fake.write_format(CF_UNICODETEXT, text_bytes(text))


# ---- the copy itself -------------------------------------------------------------------------
def test_copy_password_puts_it_on_the_clipboard_marked_private_and_never_in_the_answer(host, board):
    test_client, _app, headers, timers, _clock = host
    assert setup_wallet(test_client, headers).status_code == 200
    handle = handle_of(test_client, headers)
    answer = copy(test_client, headers, handle, "password")
    assert answer.status_code == 200, answer.text
    assert answer.json() == {"copied": "password", "clear_seconds": 30}
    assert text_on(board) == PW
    assert excluded(board)  # No clipboard history, no cloud sync, no monitors.
    assert dict(board.board)[board.formats_named[wallet_clipboard.MARKER]]  # This copy's marker.
    assert [timer.seconds for timer in timers.pending] == [30]
    assert_clean(answer.text, json.dumps(dict(answer.headers)))


def test_the_value_is_written_after_the_exclusion_formats(host, board):
    """Windows reads the formats when the clipboard closes; a value is never there alone."""
    test_client, _app, headers, _timers, _clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    assert copy(test_client, headers, handle, "username").status_code == 200
    formats = [fmt for fmt, _ in board.board]
    excluded_at = [board.formats_named[name] for name, _ in EXCLUDE]
    assert formats.index(CF_UNICODETEXT) > max(formats.index(fmt) for fmt in excluded_at)
    assert text_on(board) == USER


def test_a_failed_write_leaves_no_value_puts_the_persons_clipboard_back_and_no_value_in_the_error(
    host, board, monkeypatch
):
    test_client, _app, headers, timers, _clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    real = board.write_format

    def text_refused(fmt, data):
        if fmt == CF_UNICODETEXT and data != text_bytes("Theirs"):
            return False  # The value's text is refused; putting the person's back works.
        return real(fmt, data)

    monkeypatch.setattr(board, "write_format", text_refused)
    answer = copy(test_client, headers, handle, "password")
    assert answer.status_code == 409
    assert answer.json()["detail"] == wallet_clipboard.FAILED
    # The person's clipboard as it was (review 448, L6), and no value, no timer.
    assert board.board == [(CF_UNICODETEXT, text_bytes("Theirs"))] and timers.pending == []
    assert_clean(answer.text)


def test_a_busy_clipboard_is_refused_with_a_fixed_text(host, board, monkeypatch):
    test_client, _app, headers, _timers, _clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    monkeypatch.setattr(board, "open_clipboard", lambda: False)
    monkeypatch.setattr(assist_shell.time, "sleep", lambda seconds: None)
    answer = copy(test_client, headers, handle, "password")
    assert answer.status_code == 409 and answer.json()["detail"] == wallet_clipboard.BUSY
    assert text_on(board) == "Theirs"  # The person's clipboard is untouched.
    assert_clean(answer.text)


@pytest.mark.parametrize("field", ["card_number", "card_holder", "address_line1", "label", ""])
def test_only_a_logins_username_and_password_can_be_copied(host, board, field):
    test_client, _app, headers, _timers, _clock = host
    setup_wallet(test_client, headers)
    card = add_card(test_client, headers).json()["handle"]
    answer = copy(test_client, headers, card, field)
    assert answer.status_code == 400
    assert text_on(board) == "Theirs"
    assert_clean(answer.text)


def test_a_card_is_never_copied_even_by_a_host_call(host, board):
    test_client, app, headers, _timers, _clock = host
    setup_wallet(test_client, headers)
    card = add_card(test_client, headers).json()["handle"]
    with pytest.raises(wallet.WalletError):
        app.state.wallet.secret_for(card, "card_number", purpose="copy")
    with pytest.raises(wallet.WalletError):
        app.state.wallet.secret_for(card, "password", purpose="copy")  # Not a login.


def test_the_copy_route_needs_the_signed_in_page(host, board):
    test_client, _app, headers, _timers, _clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    no_csrf = test_client.post(
        f"/api/wallet/items/{handle}/copy", json={"field": "password"}, headers={"Origin": ORIGIN}
    )
    assert no_csrf.status_code in (401, 403)
    test_client.cookies.clear()
    signed_out = copy(test_client, headers, handle, "password")
    assert signed_out.status_code == 401
    assert text_on(board) == "Theirs"


def test_a_locked_wallet_copies_nothing(host, board):
    test_client, _app, headers, _timers, _clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    test_client.post("/api/wallet/lock", json={}, headers=headers)
    for field in ("password", "username"):
        answer = copy(test_client, headers, handle, field)
        assert answer.status_code == 409 and answer.json().get("code") == "wallet_locked"
    assert text_on(board) == "Theirs"


# ---- the passphrase window -------------------------------------------------------------------
def test_a_fresh_passphrase_copies_at_once_and_a_stale_one_asks_again(host, board):
    test_client, _app, headers, _timers, clock = host
    setup_wallet(test_client, headers)  # The passphrase was just typed.
    handle = handle_of(test_client, headers)
    clock.now += 119
    assert copy(test_client, headers, handle, "password").status_code == 200
    person_copies(board, "Theirs again")
    clock.now += 2  # 121 seconds after it was typed.
    asked = copy(test_client, headers, handle, "password")
    assert asked.status_code == 409
    assert asked.json()["code"] == "wallet_passphrase"
    assert asked.json()["detail"] == wallet.PHRASE_AGAIN
    assert text_on(board) == "Theirs again"
    # The username never asks.
    assert copy(test_client, headers, handle, "username").status_code == 200
    assert text_on(board) == USER


def test_a_wrong_passphrase_copies_nothing_and_counts_toward_the_wait(host, board):
    test_client, app, headers, _timers, clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    clock.now += 200
    for _ in range(wallet.LOCK_AFTER_FAILURES):
        wrong = copy(test_client, headers, handle, "password", passphrase=WRONG)
        assert wrong.status_code == 409 and wrong.json()["detail"] == wallet.PHRASE_WRONG
        assert_clean(wrong.text)
    assert text_on(board) == "Theirs"
    waiting = copy(test_client, headers, handle, "password", passphrase=PHRASE)
    assert waiting.status_code == 409 and "Wait" in waiting.json()["detail"]
    assert text_on(board) == "Theirs"
    clock.now += 31
    right = copy(test_client, headers, handle, "password", passphrase=PHRASE)
    assert right.status_code == 200 and text_on(board) == PW
    # Typed now: the next two minutes need no passphrase.
    person_copies(board, "mine")
    clock.now += 100
    assert copy(test_client, headers, handle, "password").status_code == 200
    assert app.state.wallet._failures == 0


def test_an_idle_lock_forgets_the_passphrase_and_unlocking_types_it_again(host, board):
    test_client, app, headers, _timers, clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    test_client.post("/api/wallet/idle", json={"minutes": 1}, headers=headers)
    clock.now += 61  # Past the idle lock (and still inside two minutes of the setup's passphrase).
    locked = copy(test_client, headers, handle, "password")
    assert locked.status_code == 409 and locked.json()["code"] == "wallet_locked"
    assert app.state.wallet._phrase_at is None
    # A Windows-only unlock can't open a passphrase Wallet; the passphrase is typed to unlock.
    unlocked = test_client.post("/api/wallet/unlock", json={"passphrase": PHRASE}, headers=headers)
    assert unlocked.status_code == 200
    assert copy(test_client, headers, handle, "password").status_code == 200
    for _ in range(2):  # Used now and then, so the idle lock stays away; the passphrase ages.
        clock.now += 59
        assert test_client.get("/api/wallet").json()["unlocked"] is True
    clock.now += 5
    assert copy(test_client, headers, handle, "password").json()["code"] == "wallet_passphrase"


def test_a_windows_only_wallet_has_no_passphrase_to_ask_for(host, board):
    test_client, _app, headers, _timers, clock = host
    assert setup_wallet(test_client, headers, passphrase=None).status_code == 200
    handle = handle_of(test_client, headers)
    clock.now += 500
    assert copy(test_client, headers, handle, "password").status_code == 200
    assert text_on(board) == PW
    refused = copy(test_client, headers, handle, "password", passphrase=PHRASE)
    assert refused.status_code == 409 and refused.json()["detail"] == wallet.NO_PHRASE


# ---- clearing --------------------------------------------------------------------------------
def test_the_clipboard_is_emptied_after_30_seconds_while_it_still_holds_the_copy(host, board):
    test_client, _app, headers, timers, _clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    copy(test_client, headers, handle, "password")
    assert text_on(board) == PW
    timers.fire()
    assert board.board == []


def test_what_the_person_copied_since_is_left_alone(host, board):
    test_client, _app, headers, timers, _clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    copy(test_client, headers, handle, "password")
    person_copies(board, "their own text")
    timers.fire()
    assert text_on(board) == "their own text"


def test_a_clipboard_put_back_whole_is_still_cleared(host, board):
    """Assist's capture saves the clipboard and writes it back: a new sequence number, the same
    copy. Its marker is still there, so it still goes."""
    test_client, _app, headers, timers, _clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    copy(test_client, headers, handle, "password")
    saved = assist_shell.save_clipboard()
    person_copies(board, "a selection")
    assist_shell.restore_clipboard(saved, board.seq)
    assert text_on(board) == PW
    timers.fire()
    assert board.board == []


def test_a_newer_copy_replaces_the_older_ones_timer(host, board):
    test_client, _app, headers, timers, _clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    copy(test_client, headers, handle, "username")
    copy(test_client, headers, handle, "password")
    assert [timer.cancelled for timer in timers.pending] == [True, False]
    timers.fire()
    assert board.board == []


def test_a_lock_empties_the_clipboard_at_once(host, board):
    test_client, _app, headers, timers, _clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    copy(test_client, headers, handle, "password")
    test_client.post("/api/wallet/lock", json={}, headers=headers)
    assert board.board == []
    assert all(timer.cancelled for timer in timers.pending)


def test_an_idle_lock_empties_it_when_the_lock_is_noticed(host, board):
    test_client, _app, headers, _timers, clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    test_client.post("/api/wallet/idle", json={"minutes": 1}, headers=headers)
    copy(test_client, headers, handle, "username")
    clock.now += 61
    assert test_client.get("/api/wallet/state").json()["unlocked"] is False
    assert board.board == []


def test_a_lock_leaves_what_the_person_copied_since(host, board):
    test_client, _app, headers, _timers, _clock = host
    setup_wallet(test_client, headers)
    handle = handle_of(test_client, headers)
    copy(test_client, headers, handle, "password")
    person_copies(board, "kept")
    test_client.post("/api/wallet/lock", json={}, headers=headers)
    assert text_on(board) == "kept"


def test_quit_empties_the_clipboard(tmp_path, board):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from bot_shell.secure_store import EncryptedStore
    from bot_shell.web import create_app

    store = EncryptedStore(tmp_path / "quit.enc", AESGCM.generate_key(bit_length=256))
    app = create_app(store, "key")
    with TestClient(app, base_url=ORIGIN) as test_client:
        app.state.wallet_copies.schedule = Timers()
        headers = sign_in(test_client)
        setup_wallet(test_client, headers)
        handle = handle_of(test_client, headers)
        assert copy(test_client, headers, handle, "password").status_code == 200
        assert text_on(board) == PW
    # Leaving the client runs the host's shutdown steps: the Wallet locks, the copy goes.
    assert board.board == []
    store.close()


def test_the_keeper_holds_no_value():
    keeper = wallet_clipboard.Keeper(schedule=Timers())
    assert set(vars(keeper)) == {"schedule", "lock", "pending", "timer"}
