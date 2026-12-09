"""Wallet vault core (round 06, phase W1): storage, unlock, lock, items, secrets, audit, limits.

Synthetic canaries only, a fake DPAPI and a fake clock. A canary must never reach the file bytes,
an audit row, an error text, a log line, a Secret's text or a list entry. Nothing here reaches the
real DPAPI, the Recycle Bin or the network."""

from __future__ import annotations

import ast
import copy
import json
import logging
import pickle
import secrets
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell import profile_storage, wallet
from bot_shell.backup_format import MAGIC as BACKUP_MAGIC
from bot_shell.backup_format import allowed_name, derive, write_backup
from bot_shell.profile_storage import SavedData
from bot_shell.profiles import Profiles
from bot_shell.secure_store import EncryptedStore
from bot_shell.store import StateError
from bot_shell.wallet import FILE, Wallet, WalletError, WalletLocked
from bot_shell.wallet_redact import Redactor

PHRASE = "synthetic wallet phrase 2026"
OTHER = "replacement synthetic phrase 2026"
WRONG = "wrong synthetic phrase 2026"
PW = "Canary-Passw0rd-7Qz"
USER = "canary.user.7Qz"
CARD = "4242424242424242"
CARD_SPACED = "4242 4242 4242 4242"
HOLDER = "Canary Holder"
CANARIES = (PW, USER, CARD, HOLDER, PHRASE, OTHER)
DAY = 86400
BULLETS = "•" * 8
_CIPHER = AESGCM(AESGCM.generate_key(bit_length=256))


class Clock:
    """Fake clock: idle time (monotonic) and wall time move together when advanced."""

    def __init__(self) -> None:
        self.now = 1_000.0
        self.stamp = 1_781_000_000.0

    def monotonic(self) -> float:
        return self.now

    def wall(self) -> float:
        return self.stamp

    def advance(self, seconds: float) -> None:
        self.now += seconds
        self.stamp += seconds

    def jump_wall(self, seconds: float) -> None:
        """Wall time only, as when a day passes while the Wallet sits idle-locked: the idle timer
        uses the monotonic clock, so it is not moved."""
        self.stamp += seconds


def fake_protect(data: bytes, *, decrypt: bool = False) -> bytes:
    """Stands in for DPAPI: authenticated, never the plain bytes on disk."""
    if decrypt:
        return _CIPHER.decrypt(data[:12], data[12:], b"fixture-dpapi")
    nonce = secrets.token_bytes(12)
    return nonce + _CIPHER.encrypt(nonce, data, b"fixture-dpapi")


def broken_protect(data: bytes, *, decrypt: bool = False) -> bytes:
    raise StateError("Windows could not unlock Foldmate's storage")


def make(tmp_path: Path, *, passphrase: str | None = PHRASE, clock: Clock | None = None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    clock = clock or Clock()
    vault = Wallet(tmp_path, protect=fake_protect, clock=clock)
    vault.setup(passphrase=passphrase, currency="USD", per_purchase=10_000, monthly=50_000)
    return vault, clock


def login(vault: Wallet, **extra) -> str:
    fields = {
        "label": "Fixture site",
        "sites": ["github.com"],
        "username": USER,
        "password": PW,
    } | extra
    return vault.add("login", fields)


def card(vault: Wallet, **extra) -> str:
    fields = {
        "label": "Fixture card",
        "sites": ["shop.example"],
        "holder": HOLDER,
        "number": CARD_SPACED,
        "expiry": "12/30",
    } | extra
    return vault.add("card", fields)


def file_bytes(folder: Path) -> bytes:
    return (folder / FILE).read_bytes()


def body_start(data: bytes) -> int:
    """Header is 50 bytes plus the wrapped key whose length is stored at 46:50."""
    return 50 + int.from_bytes(data[46:50], "big")


def assert_no_canary(*texts: str | bytes) -> None:
    for text in texts:
        blob = text.encode("utf-8") if isinstance(text, str) else text
        for canary in CANARIES:
            assert canary.encode() not in blob


def secret_refused(secret) -> bool:
    try:
        secret.use()
    except WalletLocked:
        return True
    return False


# Round trip, passphrase policy, and the file itself.


@pytest.mark.parametrize("passphrase", [None, PHRASE], ids=["windows-only", "passphrase"])
def test_round_trip_keeps_values_out_of_the_file_bytes(tmp_path, passphrase):
    vault, _ = make(tmp_path, passphrase=passphrase)
    login_handle = login(vault)
    card_handle = card(vault) if passphrase is not None else None
    vault.lock()
    assert not vault.unlocked
    vault.unlock(passphrase)
    assert vault.unlocked
    assert vault.secret_for(login_handle, "password", purpose="fill").use() == PW
    assert vault.secret_for(login_handle, "username", purpose="fill").use() == USER
    if card_handle is not None:
        assert vault.secret_for(card_handle, "card_number", purpose="redact").use() == CARD
    assert_no_canary(file_bytes(tmp_path))


def test_wallet_file_has_a_fixed_magic_and_one_mode_byte(tmp_path):
    make(tmp_path, passphrase=PHRASE)
    data = file_bytes(tmp_path)
    assert data.startswith(wallet.MAGIC) and data[13] == 1
    plain_vault, _ = make(tmp_path / "plain", passphrase=None)
    assert file_bytes(tmp_path / "plain")[13] == 0
    assert plain_vault.status()["passphrase"] is False


def test_wrong_passphrase_is_refused_with_fixed_text_and_nothing_is_saved(tmp_path):
    vault, _ = make(tmp_path)
    before = file_bytes(tmp_path)
    vault.lock()
    with pytest.raises(WalletError, match="could not be unlocked") as caught:
        vault.unlock(WRONG)
    assert WRONG not in str(caught.value)
    assert file_bytes(tmp_path) == before
    vault.unlock(PHRASE)
    assert vault.unlocked


@pytest.mark.parametrize("passphrase", [PHRASE, None], ids=["passphrase", "windows-only"])
@pytest.mark.parametrize("where", ["mode", "file_id", "salt", "wrapped", "nonce", "tag"])
def test_tampered_file_is_refused_and_the_file_is_kept(tmp_path, passphrase, where):
    vault, _ = make(tmp_path, passphrase=passphrase)
    login(vault)
    vault.lock()
    data = bytearray(file_bytes(tmp_path))
    offset = {
        "mode": 13,
        "file_id": 14,
        "salt": 30,
        "wrapped": 50,
        "nonce": body_start(bytes(data)),
        "tag": len(data) - 1,
    }[where]
    data[offset] ^= 0x01
    (tmp_path / FILE).write_bytes(bytes(data))
    kept = bytes(data)
    with pytest.raises(WalletError):
        vault.unlock(passphrase)
    assert file_bytes(tmp_path) == kept


@pytest.mark.parametrize("length", [0, 5, 13, 49, 50, 60, 100, -1])
def test_truncated_file_is_refused(tmp_path, length):
    vault, _ = make(tmp_path)
    login(vault)
    vault.lock()
    data = file_bytes(tmp_path)
    cut = len(data) - 1 if length == -1 else length
    (tmp_path / FILE).write_bytes(data[:cut])
    with pytest.raises(WalletError):
        vault.unlock(PHRASE)
    assert (tmp_path / FILE).read_bytes() == data[:cut]


def test_wrong_passphrases_wait_30_seconds_then_double_up_to_15_minutes(tmp_path):
    vault, clock = make(tmp_path)
    vault.lock()
    for _ in range(4):
        with pytest.raises(WalletError, match="could not be unlocked"):
            vault.unlock(WRONG)
    vault.unlock(PHRASE)  # Four failures wait for nothing; a right one resets the count.
    vault.lock()
    for _ in range(5):
        with pytest.raises(WalletError, match="could not be unlocked"):
            vault.unlock(WRONG)
    with pytest.raises(WalletError, match="Wait 30 seconds"):
        vault.unlock(PHRASE)
    clock.advance(29)
    with pytest.raises(WalletError, match="Wait"):
        vault.unlock(PHRASE)
    clock.advance(1)
    with pytest.raises(WalletError, match="could not be unlocked"):
        vault.unlock(WRONG)  # The sixth attempt, after 30 seconds: the wait becomes 60.
    clock.advance(59)
    with pytest.raises(WalletError, match="Wait"):
        vault.unlock(PHRASE)
    clock.advance(1)
    for _ in range(8):
        with pytest.raises(WalletError, match="could not be unlocked"):
            vault.unlock(WRONG)
        assert vault._retry_at - clock.now <= 900
        clock.advance(900)
    vault.unlock(PHRASE)
    assert vault.unlocked


def test_dpapi_failure_writes_nothing_and_keeps_the_existing_file(tmp_path):
    tmp_path.mkdir(exist_ok=True)
    broken = Wallet(tmp_path, protect=broken_protect, clock=Clock())
    with pytest.raises(WalletError, match="Windows"):
        broken.setup(passphrase=PHRASE)
    assert not (tmp_path / FILE).exists()
    vault, _ = make(tmp_path)
    login(vault)
    vault.lock()
    before = file_bytes(tmp_path)
    reopened = Wallet(tmp_path, protect=broken_protect, clock=Clock())
    with pytest.raises(WalletError, match="Windows"):
        reopened.unlock(PHRASE)
    assert file_bytes(tmp_path) == before
    assert not reopened.unlocked


def test_a_card_is_refused_without_a_passphrase_and_policy_is_one_function(tmp_path):
    vault, _ = make(tmp_path, passphrase=None)
    login(vault)
    with pytest.raises(WalletError, match="passphrase"):
        card(vault)
    assert [item["kind"] for item in vault.list_items()] == ["login"]
    vault.change_passphrase(None, OTHER)
    assert card(vault)
    assert [wallet.requires_passphrase(kind) for kind in ("login", "address", "card")] == [
        False,
        False,
        True,
    ]


# Lock, idle, and the secrets that outlive them.


def test_lock_wipes_the_key_and_secret_for_refuses_while_locked(tmp_path):
    vault, _ = make(tmp_path)
    handle = login(vault)
    secret = vault.secret_for(handle, "password", purpose="fill")
    key = vault._key
    assert key is not None and any(key)
    vault.lock()
    assert vault._key is None
    assert key == bytearray(len(key)), "the key buffer must be zeroed on lock"
    with pytest.raises(WalletLocked):
        vault.secret_for(handle, "password", purpose="fill")
    assert secret_refused(secret)
    vault.unlock(PHRASE)
    assert secret_refused(secret), "a Secret from an earlier session stays dead"
    assert vault.secret_for(handle, "password", purpose="fill").use() == PW


def test_idle_auto_lock_uses_the_clock_and_the_setting(tmp_path):
    vault, clock = make(tmp_path)
    assert vault.settings()["idle_seconds"] == wallet.IDLE_DEFAULT == 900
    clock.advance(899)
    assert vault.list_items() == []
    clock.advance(901)
    key = vault._key
    with pytest.raises(WalletLocked):
        vault.list_items()
    assert vault.status()["unlocked"] is False
    assert key == bytearray(len(key))
    vault.unlock(PHRASE)
    vault.set_idle(60)
    clock.advance(61)
    with pytest.raises(WalletLocked):
        vault.list_items()


# Items: validation, masking of listings, and the audit log.


def test_listings_show_only_masked_labels_and_handles(tmp_path):
    vault, _ = make(tmp_path)
    login(vault)
    card(vault)
    vault.add("address", {"label": "Home", "sites": [], "line1": "1 Canary Road", "city": "Oslo"})
    entries = vault.list_items()
    assert len(entries) == 3
    dumped = json.dumps(entries)
    assert_no_canary(dumped)
    assert "1 Canary Road" not in dumped and "Oslo" not in dumped
    assert all(
        set(entry) == {"handle", "kind", "label", "shown", "bound_sites", "has_code"}
        for entry in entries
    )
    by_kind = {entry["kind"]: entry for entry in entries}
    assert by_kind["card"]["shown"] == "Visa •••• 4242"
    assert by_kind["login"]["bound_sites"] == ["github.com"]
    assert "4242" not in by_kind["login"]["label"] + by_kind["login"]["shown"]
    assert all(len(entry["handle"]) == 32 for entry in entries)


def test_audit_log_holds_no_values_and_no_log_line_does_either(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    vault, _ = make(tmp_path)
    handle = login(vault, label=f"{USER} shop")
    card_handle = card(vault)
    vault.record(handle, "password", "github.com", "filled")
    vault.record(card_handle, "card_number", "shop.example", "filled")
    vault.record(card_handle, "purchase", "shop.example", "purchase_approved")
    rows = vault.activity()
    assert [row["outcome"] for row in rows] == ["purchase_approved", "filled", "filled"]
    assert set(rows[0]) == {"at", "handle", "field", "site", "outcome"}
    assert_no_canary(json.dumps(rows), caplog.text, file_bytes(tmp_path))
    before = vault.activity()
    with pytest.raises(WalletError):
        vault.record(handle, "password", PW, "filled")
    with pytest.raises(WalletError):
        vault.record(handle, "password", "github.com", "some free text")
    with pytest.raises(WalletError):
        vault.record(handle, PW, "github.com", "filled")
    assert vault.activity() == before


def test_secret_text_is_masked_and_refused_wherever_it_could_leave(tmp_path):
    vault, _ = make(tmp_path)
    handle = login(vault)
    secret = vault.secret_for(handle, "password", purpose="fill")
    percent = "%s" % secret  # noqa: UP031 -- the %-format path must mask too
    assert repr(secret) == str(secret) == f"{secret}" == format(secret, "") == percent
    assert PW not in repr(secret) + str(secret) + f"{secret}" + percent
    assert json.dumps({"x": secret}, default=str) == json.dumps({"x": str(secret)})
    with pytest.raises(TypeError):
        json.dumps(secret)
    with pytest.raises(TypeError):
        pickle.dumps(secret)
    with pytest.raises(TypeError):
        copy.copy(secret)
    with pytest.raises(TypeError):
        copy.deepcopy(secret)
    assert secret == secret and secret != PW
    assert secret.use() == PW


def test_deleted_items_are_recoverable_for_30_days_then_purged(tmp_path):
    vault, clock = make(tmp_path)
    handle = login(vault)
    vault.delete(handle)
    assert vault.list_items() == []
    assert [item["handle"] for item in vault.deleted()] == [handle]
    clock.jump_wall(29 * DAY)
    vault.restore(handle)
    assert [item["handle"] for item in vault.list_items()] == [handle]
    vault.delete(handle)
    clock.jump_wall(30 * DAY + 1)
    assert vault.deleted() == []
    with pytest.raises(WalletError):
        vault.restore(handle)
    other = login(vault)
    vault.delete(other)
    vault.purge(other)
    assert vault.deleted() == []


def test_item_rules_are_checked_before_anything_is_saved(tmp_path):
    vault, _ = make(tmp_path)
    before = file_bytes(tmp_path)
    cases = [
        ("login", {"label": "x", "sites": ["github.com"], "password": "p" * 257}),
        ("login", {"label": "x" * 81, "sites": ["github.com"], "password": PW}),
        ("login", {"label": "x", "sites": ["github.com"], "password": "bad\x07"}),
        ("login", {"label": "x", "sites": ["github.com"], "password": PW, "text": "y"}),
        ("login", {"label": "x", "sites": ["github.com"], "password": PW, "cvc": "123"}),
        ("login", {"label": "x", "sites": [], "password": PW}),
        ("login", {"label": "4242 4242 4242 4242", "sites": ["github.com"], "password": PW}),
        (
            "card",
            {
                "label": "x",
                "sites": ["shop.example"],
                "holder": HOLDER,
                "number": "4242424242424241",
                "expiry": "12/30",
            },
        ),
        (
            "card",
            {
                "label": "x",
                "sites": ["shop.example"],
                "holder": HOLDER,
                "number": "424242424242",
                "expiry": "12/30",
            },
        ),
        (
            "card",
            {
                "label": "x",
                "sites": ["shop.example"],
                "holder": HOLDER,
                "number": "4242-4242-4242-424a",
                "expiry": "12/30",
            },
        ),
        (
            "card",
            {
                "label": "x",
                "sites": ["shop.example"],
                "holder": HOLDER,
                "number": CARD,
                "expiry": "13/30",
            },
        ),
        (
            "card",
            {
                "label": "x",
                "sites": ["shop.example"],
                "holder": HOLDER,
                "number": CARD,
                "expiry": "1/30",
            },
        ),
        (
            "card",
            {
                "label": "x",
                "sites": ["shop.example"],
                "holder": HOLDER,
                "number": CARD,
                "expiry": "12/30",
                "cvc": "123",
            },
        ),
        (
            "card",
            {
                "label": "x",
                "sites": ["shop.example"],
                "holder": HOLDER,
                "number": CARD,
                "expiry": "12/30",
                "card_cvc": "123",
            },
        ),
        ("address", {"label": "x", "sites": [], "line1": "", "city": "Oslo"}),
        ("address", {"label": "x", "sites": [], "line1": "1 Road", "email": "not-an-address"}),
        ("address", {"label": "x", "sites": [], "line1": "1 Road", "country": "Norway"}),
        ("bank", {"label": "x"}),
    ]
    for kind, fields in cases:
        with pytest.raises(WalletError):
            vault.add(kind, fields)
    assert vault.list_items() == []
    assert file_bytes(tmp_path) == before
    assert_no_canary(file_bytes(tmp_path))


def test_card_brand_is_read_from_the_number_and_expiry_is_normalised(tmp_path):
    vault, _ = make(tmp_path)
    expected = {
        "4111111111111111": "Visa",
        "5555555555554444": "Mastercard",
        "2221000000000009": "Mastercard",
        "378282246310005": "Amex",
        "6011111111111117": "Discover",  # BRANDMARKS (2026-11-12): the other large networks by name.
        "3530111333300000": "JCB",
        "9000000000000001": "Card",
    }
    for number, brand in expected.items():
        handle = card(vault, number=number)
        entry = next(item for item in vault.list_items() if item["handle"] == handle)
        assert entry["shown"].startswith(brand + " •••• ")
    handle = card(vault, number=CARD, expiry="12/2030")
    assert vault.secret_for(handle, "card_expiry", purpose="fill").use() == "12/30"


@pytest.mark.parametrize(
    ("host", "bound"),
    [
        ("GitHub.com.", "github.com"),
        ("www.github.com", "github.com"),
        ("bücher.de", "xn--bcher-kva.de"),
    ],
)
def test_sites_are_exact_public_hosts(tmp_path, host, bound):
    vault, _ = make(tmp_path)
    login(vault, sites=[host])
    assert vault.list_items()[0]["bound_sites"] == [bound]


@pytest.mark.parametrize(
    "host",
    [
        "https://github.com",
        "http://github.com",
        "github.com:444",
        "user@github.com",
        "github.com/login",
        "github.com?next=/",
        "127.0.0.1",
        "10.0.0.1",
        "localhost",
        "github",
        "github.c",
        "github .com",
        "[::1]",
        "*.github.com",
    ],
)
def test_lookalike_or_unsafe_host_text_is_refused(tmp_path, host):
    vault, _ = make(tmp_path)
    with pytest.raises(WalletError):
        login(vault, sites=[host])


def test_secret_for_checks_field_kind_purpose_and_card_limits(tmp_path):
    vault, _ = make(tmp_path)
    handle = login(vault)
    card_handle = card(vault)
    with pytest.raises(WalletError):
        vault.secret_for(handle, "password", purpose="show")
    with pytest.raises(WalletError, match="security code"):
        vault.secret_for(card_handle, "card_cvc", purpose="fill")
    with pytest.raises(WalletError):
        vault.secret_for(handle, "card_number", purpose="fill")
    with pytest.raises(WalletError):
        vault.secret_for(card_handle, "password", purpose="fill")
    with pytest.raises(WalletError):
        vault.secret_for(handle, "address_city", purpose="fill")
    with pytest.raises(WalletError):
        vault.secret_for("0" * 32, "password", purpose="fill")
    vault.set_limits(currency="USD", per_purchase=None, monthly=None)
    with pytest.raises(WalletError, match="limits"):
        vault.secret_for(card_handle, "card_number", purpose="fill")
    vault.set_limits(currency="USD", per_purchase=5_000, monthly=20_000)
    assert vault.secret_for(card_handle, "card_number", purpose="fill").use() == CARD
    vault.note_use(handle)
    assert vault.list_items()[0]["handle"] == handle
    assert vault.register_values(Redactor()) == 3


def test_handles_and_paths_are_checked(tmp_path):
    vault, _ = make(tmp_path)
    for bad in ("../../x", "A" * 32, "a" * 31, "a" * 33, ""):
        with pytest.raises(WalletError):
            vault.secret_for(bad, "password", purpose="fill")
        with pytest.raises(WalletError):
            vault.delete(bad)
    with pytest.raises(WalletError):
        vault.record("..", "password", "github.com", "filled")
    with pytest.raises(WalletError):
        Wallet(tmp_path / "a" / ".." / "b", protect=fake_protect, clock=Clock())
    with pytest.raises(WalletError):
        Wallet(Path("relative-folder"), protect=fake_protect, clock=Clock())


def test_a_redirected_profile_folder_is_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    try:
        link.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("this account cannot create symlinks")
    vault = Wallet(link, protect=fake_protect, clock=Clock())
    with pytest.raises(WalletError):
        vault.setup(passphrase=PHRASE)
    assert not (real / FILE).exists()


# Size caps, atomic writes and concurrency.


def test_size_caps_hold_for_items_fields_passphrases_and_the_file(tmp_path, monkeypatch):
    vault, _ = make(tmp_path)
    for index in range(wallet.MAX_ITEMS):
        vault.add("login", {"label": f"Item {index}", "sites": ["github.com"], "password": PW})
    with pytest.raises(WalletError, match="at most"):
        login(vault)
    assert len(vault.list_items()) == 50
    vault.lock()
    vault.unlock(PHRASE)
    assert len(vault.list_items()) == 50
    small, _ = make(tmp_path / "small")
    before = file_bytes(tmp_path / "small")
    monkeypatch.setattr(wallet, "MAX_FILE", len(before) - 1)
    with pytest.raises(WalletError, match="full"):
        small.add("login", {"label": "over", "sites": ["github.com"], "password": PW})
    monkeypatch.undo()
    assert file_bytes(tmp_path / "small") == before
    for passphrase in ("x" * 15, "x" * 257):
        with pytest.raises(WalletError):
            Wallet(tmp_path / "p", protect=fake_protect, clock=Clock()).setup(passphrase=passphrase)
    (tmp_path / "ok").mkdir()
    Wallet(tmp_path / "ok", protect=fake_protect, clock=Clock()).setup(passphrase="x" * 16)
    (tmp_path / "huge").mkdir()
    (tmp_path / "huge" / FILE).write_bytes(b"\0" * (wallet.MAX_FILE + 1))
    with pytest.raises(WalletError):
        Wallet(tmp_path / "huge", protect=fake_protect, clock=Clock()).unlock(None)


def test_audit_is_bounded_and_spend_entries_leave_after_their_window(tmp_path, monkeypatch):
    vault, clock = make(tmp_path)
    handle = login(vault)
    for _ in range(wallet.AUDIT_LIMIT + 20):
        vault.record(handle, "password", "github.com", "filled")
    assert len(vault.activity(limit=10_000)) == wallet.AUDIT_LIMIT
    monkeypatch.setattr(wallet, "SPEND_LIMIT", 3)
    for index in range(5):
        vault.spend_add("shop.example", 100 + index)
    assert vault.spent_between(0, 1e12) == 102 + 103 + 104
    clock.jump_wall(wallet.SPEND_DAYS * DAY + 1)
    vault.record(handle, "password", "github.com", "filled")
    assert vault.spent_between(0, 1e12) == 0


def test_concurrent_writes_are_atomic_and_a_failed_write_rolls_back(tmp_path, monkeypatch):
    vault, _ = make(tmp_path)
    errors: list[BaseException] = []

    def writer(thread: int) -> None:
        try:
            for index in range(8):
                vault.add(
                    "login",
                    {"label": f"T{thread}-{index}", "sites": ["github.com"], "password": PW},
                )
        except BaseException as exc:  # Reported below; a thread must not die silently.
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(number,)) for number in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    assert len(vault.list_items()) == 48
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []
    vault.lock()
    vault.unlock(PHRASE)
    assert len(vault.list_items()) == 48

    before = file_bytes(tmp_path)

    def failing(path, content):
        raise OSError("fixture disk failure")

    monkeypatch.setattr(wallet, "atomic_write", failing)
    with pytest.raises(WalletError):
        login(vault, label="never saved")
    monkeypatch.undo()
    assert file_bytes(tmp_path) == before
    assert len(vault.list_items()) == 48
    assert all(item["label"] != "never saved" for item in vault.list_items())


def test_passphrase_change_gives_a_new_key_and_seals_the_body_again(tmp_path):
    """1.2 chunk two, second review: a passphrase change changes K too (wallet._rotate), so the body is sealed again
    under the new K in the same one write; a wrong current passphrase changes nothing."""
    vault, _ = make(tmp_path)
    login(vault)
    before = file_bytes(tmp_path)
    before_body = before[body_start(before) :]
    old_key = bytes(vault._key)
    with pytest.raises(WalletError):
        vault.change_passphrase(WRONG, OTHER)
    assert file_bytes(tmp_path) == before
    vault.change_passphrase(PHRASE, OTHER)
    after = file_bytes(tmp_path)
    assert after != before
    assert after[body_start(after) :] != before_body and bytes(vault._key) != old_key
    vault.lock()
    with pytest.raises(WalletError):
        vault.unlock(PHRASE)
    vault.unlock(OTHER)
    assert len(vault.list_items()) == 1
    card(vault)
    with pytest.raises(WalletError, match="passphrase"):
        vault.change_passphrase(OTHER, None)
    handles = [item["handle"] for item in vault.list_items() if item["kind"] == "card"]
    vault.delete(handles[0])
    vault.purge(handles[0])
    vault.change_passphrase(OTHER, None)
    assert vault.status()["passphrase"] is False
    vault.lock()
    vault.unlock(None)
    assert len(vault.list_items()) == 1


def test_wallet_settings_and_limits_are_validated(tmp_path):
    vault, _ = make(tmp_path, passphrase=None)
    with pytest.raises(WalletError):
        vault.set_limits(currency="usd", per_purchase=1_000, monthly=9_000)
    with pytest.raises(WalletError):
        vault.set_limits(currency="USDX", per_purchase=1_000, monthly=9_000)
    with pytest.raises(WalletError):
        vault.set_limits(currency="USD", per_purchase=-1, monthly=9_000)
    with pytest.raises(WalletError):
        vault.set_limits(currency="USD", per_purchase=0, monthly=9_000)
    with pytest.raises(WalletError):
        vault.set_limits(currency="USD", per_purchase=9_000, monthly=1_000)
    vault.set_limits(currency="USD", per_purchase=1_000, monthly=9_000)
    assert vault.limits_ready()
    with pytest.raises(WalletError):
        vault.set_idle(59)
    with pytest.raises(WalletError):
        vault.set_idle(3601)
    vault.set_idle(60)
    assert vault.settings()["idle_seconds"] == 60
    with pytest.raises(WalletError):
        vault.set_purchase_check(False)
    assert vault.settings()["purchase_check"] is True
    vault.change_passphrase(None, OTHER)
    with pytest.raises(WalletError):
        vault.set_purchase_check(False, passphrase=OTHER, confirm="no purchase checks")
    with pytest.raises(WalletError):
        vault.set_purchase_check(False, passphrase=WRONG, confirm="NO PURCHASE CHECKS")
    vault.set_purchase_check(False, passphrase=OTHER, confirm="NO PURCHASE CHECKS")
    assert vault.settings()["purchase_check"] is False
    vault.set_purchase_check(True)
    assert vault.settings()["purchase_check"] is True
    vault.spend_add("shop.example", 100)
    with pytest.raises(WalletError):
        vault.set_limits(currency="EUR", per_purchase=1_000, monthly=9_000)


def test_spend_ledger_counts_only_approved_spends(tmp_path):
    vault, clock = make(tmp_path)
    first = vault.spend_add("shop.example", 1_000)
    vault.spend_add("shop.example", 2_500)
    assert vault.spent_between(0, 1e12) == 3_500
    vault.spend_release(first)
    assert vault.spent_between(0, 1e12) == 2_500
    with pytest.raises(WalletError):
        vault.spend_release(first)
    with pytest.raises(WalletError):
        vault.spend_add("github.com/x", 10)
    with pytest.raises(WalletError):
        vault.spend_add("shop.example", True)
    clock.jump_wall(wallet.SPEND_DAYS * DAY + 1)
    login(vault)
    assert vault.spent_between(0, 1e12) == 0


def test_redaction_registers_wallet_values_for_the_conversation(tmp_path):
    vault, _ = make(tmp_path)
    login(vault)
    card(vault)
    redactor = Redactor()
    assert vault.register_values(redactor) == 3
    assert redactor.mask(f"pw {PW} user {USER}") == f"pw {BULLETS} user {BULLETS}"
    assert "•••• 4242" in redactor.mask("card 4242-4242-4242-4242")
    assert redactor.mask("nothing here") == "nothing here"


# Backups and profile deletion: wallet.enc is never in a backup, and goes with its profile.


def test_wallet_file_is_never_in_a_backup(tmp_path):
    key = AESGCM.generate_key(bit_length=256)
    store = EncryptedStore(tmp_path / "state.enc", key)
    vault, _ = make(tmp_path, passphrase=PHRASE)
    login(vault)
    assert (tmp_path / FILE).exists()
    archive = tmp_path / "backup.prmbak"
    write_backup(store, key, archive, OTHER)
    raw = archive.read_bytes()
    assert raw.startswith(BACKUP_MAGIC)
    head = len(BACKUP_MAGIC)
    salt = raw[head : head + 16]
    nonce = raw[head + 16 : head + 28]
    size = int.from_bytes(raw[head + 28 : head + 32], "big")
    sealed = raw[head + 32 : head + 32 + size]
    manifest = json.loads(AESGCM(derive(OTHER, salt)).decrypt(nonce, sealed, BACKUP_MAGIC + salt))
    names = [item["name"] for item in manifest["files"]]
    assert "state.enc" in names
    assert all("wallet" not in name for name in names)
    assert allowed_name(FILE) is False
    assert_no_canary(raw)


def test_wallet_file_is_removed_with_its_profile(tmp_path):
    home = tmp_path / "home"
    profile = home / "profiles" / ("ab" * 16)
    profile.mkdir(parents=True)
    (profile / "state.enc").write_bytes(b"synthetic")
    (profile / "state-key.dpapi").write_bytes(b"synthetic")
    vault = Wallet(profile, protect=fake_protect, clock=Clock())
    vault.setup(passphrase=PHRASE)
    login(vault)
    vault.lock()
    assert FILE in profile_storage.TOP_FILES
    saved = SavedData(Profiles(home), tmp_path / "elsewhere", set())
    assert FILE in saved.scan("profile", "ab" * 16).files
    review = saved.review("profile", "ab" * 16)
    assert saved.delete(review["review_token"], review["confirmation"])["deleted"] is True
    assert not (profile / FILE).exists()
    assert not (profile / "state.enc").exists()


def test_error_texts_never_echo_what_was_typed(tmp_path):
    vault, _ = make(tmp_path)
    login(vault)
    with pytest.raises(WalletError) as caught:
        vault.add("login", {"label": "x", "sites": ["github.com"], "password": PW, "bogus": OTHER})
    assert PW not in str(caught.value) and OTHER not in str(caught.value)
    with pytest.raises(WalletError) as caught:
        vault.add(
            "card",
            {
                "label": "x",
                "sites": ["shop.example"],
                "holder": HOLDER,
                "number": PW,
                "expiry": "12/30",
            },
        )
    assert PW not in str(caught.value)
    assert issubclass(WalletError, StateError)


def test_wallet_module_imports_no_network_or_logging():
    tree = ast.parse(Path(wallet.__file__).read_text(encoding="utf-8"))
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module.split(".")[0])
    banned = {"httpx", "requests", "socket", "urllib", "http", "logging", "aiohttp", "subprocess"}
    assert modules & banned == set()


def test_full_access_no_ask_is_off_by_default_and_needs_the_passphrase_to_turn_on(tmp_path):
    """The user's opt-out (2026-10-22): "Allow purchases in Full access without asking"."""
    vault, _ = make(tmp_path)
    assert vault.settings()["full_access_no_ask"] is False
    with pytest.raises(WalletError):
        vault.set_full_access_no_ask(True)
    with pytest.raises(WalletError):
        vault.set_full_access_no_ask(True, passphrase=WRONG)
    assert vault.settings()["full_access_no_ask"] is False
    vault.set_full_access_no_ask(True, passphrase=PHRASE)
    assert vault.settings()["full_access_no_ask"] is True
    vault.set_full_access_no_ask(False)
    assert vault.settings()["full_access_no_ask"] is False


def test_full_access_no_ask_needs_a_passphrase_wallet(tmp_path):
    vault, _ = make(tmp_path, passphrase=None)
    with pytest.raises(WalletError):
        vault.set_full_access_no_ask(True, passphrase=PHRASE)
    assert vault.settings()["full_access_no_ask"] is False
