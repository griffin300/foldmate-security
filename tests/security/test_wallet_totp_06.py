"""Two-factor codes and the 1,000-item Wallet (round 06, WALLETTOTP).

The RFC 6238 Appendix B vectors, the key and link rules, the Wallet's rules for a key (never shown,
never in a list, never a model value, masked in text), the clipboard rule for a code, the cap of
1,000 items with a worst-case file, the timings, and the help and the strings in ten languages.
Synthetic profiles only: a fake protector stands in for Windows' DPAPI, and nothing is typed.
"""

from __future__ import annotations

import base64
import copy
import json
import re
import time
from pathlib import Path

import pytest

from bot_shell import (
    desktop_worker,
    wallet,
    wallet_clipboard,
    wallet_session,
    wallet_totp,
    wallet_words,
)
from bot_shell.store import StateError
from bot_shell.wallet import MAX_ITEMS, Wallet, WalletError
from bot_shell.wallet_redact import Redactor
from tests.security import test_wallet_tools_w4 as tools
from tests.security.test_wallet_tools_w4 import (
    FILL,
    LIST,
    PW,
    USER,
    observe,
    send,
    set_mode,
    stored,
)
from tests.security.test_wallet_web import PHRASE

# The model tools' host, reused as it is: its Wallet, its desktop and its helper.
tools_host = tools.host

TOTP_KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # ASCII "12345678901234567890", the RFC's SHA1 key.
TREE = Path(__file__).resolve().parents[2]
LANGS = ["ar", "de", "en", "es", "fr", "it", "ja", "ko", "pt", "ru", "zh"]
NEW_KEYS = {
    "wallet.show_code": "Show code",
    "wallet.hide_code": "Hide code",
    "wallet.copy_code": "Copy code",
    "wallet.copy_code_x": "Copy the code of “{label}”",
    "wallet.code_left": "Valid for {n} s",
    "wallet.copied_code": "Code copied. It's cleared from the clipboard in 30 seconds.",
    "wallet.totp_label": "Two-factor setup key (optional)",
    "wallet.totp_help": "The setup key or otpauth:// link from the site's two-factor page. Stored encrypted; the model never sees it.",
    "wallet.totp_remove": "Remove the two-factor code",
    "assist.wallet_fill_code": "Fill code for {host}",
    "assist.wq_fill_code": "Fill code",
    "assist.wq_fill_code_x": "Fill the code for “{label}” on {host}",
    "hosterr.wallet_totp_refused": "That isn't a two-factor setup key or an otpauth:// link.",
    "hosterr.wallet_copy_field": "Choose the username, the password or the code to copy.",
    "hosterr.wallet_copy_login_only": "Only a login's username, password or code can be copied.",
    "wallet.copy_code_phrase_needed": "Enter your master passphrase to copy this code.",
    "wallet.copy_code_phrase_help": "Enter it to copy this code. It isn't asked again for two minutes.",
}  # fmt: skip

RFC_SEEDS = {
    "SHA1": b"12345678901234567890",
    "SHA256": b"12345678901234567890123456789012",
    "SHA512": b"1234567890123456789012345678901234567890123456789012345678901234",
}
RFC_TIMES = [
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
]
RFC_CASES = [
    (algorithm, at, expected[index])
    for at, *expected in RFC_TIMES
    for index, algorithm in enumerate(("SHA1", "SHA256", "SHA512"))
]


def protect(data, *, decrypt=False):
    return bytes(data)


class Clock:
    def __init__(self, now=1_700_000_000.0):
        self.now = now

    def monotonic(self):
        return self.now

    def wall(self):
        return self.now


def vault_in(tmp_path, clock=None, **settings):
    folder = tmp_path / "wallet"
    folder.mkdir(exist_ok=True)
    vault = Wallet(folder, protect=protect, clock=clock or Clock())
    vault.setup(passphrase=PHRASE, currency="USD", **settings)
    return vault


def login(vault, **extra):
    fields = {
        "label": "GitHub",
        "sites": ["github.com"],
        "username": USER,
        "password": PW,
    } | extra
    return vault.add("login", fields)


@pytest.fixture(autouse=True)
def nothing_held():
    wallet_session.release()
    yield
    wallet_session.release()


# ---- RFC 6238 ----------------------------------------------------------------------------------
@pytest.mark.parametrize(("algorithm", "at", "expected"), RFC_CASES)
def test_the_rfc_6238_appendix_b_vectors(algorithm, at, expected):
    secret = base64.b32encode(RFC_SEEDS[algorithm]).decode().rstrip("=")
    stored_key = wallet_totp.parse(secret) | {"algorithm": algorithm, "digits": 8}
    assert wallet_totp.code_at(stored_key, at) == expected


def test_a_six_digit_code_is_the_low_digits_of_the_same_number():
    stored_key = wallet_totp.parse(TOTP_KEY)
    eight = wallet_totp.code_at(stored_key | {"digits": 8}, 59)
    assert wallet_totp.code_at(stored_key, 59) == eight[-6:]


@pytest.mark.parametrize(
    "text", ["JBSWY3DPEHPK3PXP", "jbsw y3dp ehpk 3pxp", "JBSWY3DPEHPK3PXP===="]
)
def test_base32_keys_are_read_with_spaces_case_and_padding(text):
    assert wallet_totp.parse(text) == {
        "secret": "JBSWY3DPEHPK3PXP",
        "algorithm": "SHA1",
        "digits": 6,
        "period": 30,
    }


@pytest.mark.parametrize(
    "text",
    [
        "JBSW",  # Too short: under 10 bytes.
        "JBSWY3DPEHPK3PX1",  # "1" is not base32.
        "JBSWY3DPEHPK3PXP" * 7,  # Over 64 bytes.
        "not a key!",
        "",
        "   ",
        "\x00JBSWY3DPEHPK3PXP",
        "A" * 2000,
        42,
        None,
    ],
)
def test_a_key_that_is_not_base32_or_not_the_right_length_is_refused(text):
    with pytest.raises(ValueError) as info:
        wallet_totp.parse(text)
    assert str(info.value) == wallet_totp.REFUSED
    if isinstance(text, str) and text.strip():
        assert text.strip() not in str(info.value)


def test_an_otpauth_link_takes_the_key_and_its_options_and_drops_the_names():
    link = (
        "otpauth://totp/Example:alex%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        "&issuer=Example&algorithm=sha256&digits=8&period=60"
    )
    assert wallet_totp.parse(link) == {
        "secret": TOTP_KEY,
        "algorithm": "SHA256",
        "digits": 8,
        "period": 60,
    }
    assert "alex" not in json.dumps(wallet_totp.parse(link))


def test_an_otpauth_link_with_no_options_uses_the_usual_ones():
    got = wallet_totp.parse(f"otpauth://totp/x?secret={TOTP_KEY}")
    assert (got["algorithm"], got["digits"], got["period"]) == ("SHA1", 6, 30)


@pytest.mark.parametrize(
    "link",
    [
        f"otpauth://hotp/x?secret={TOTP_KEY}&counter=1",  # Not a time code.
        "otpauth://totp/x?issuer=only",  # No key.
        f"otpauth://totp/x?secret={TOTP_KEY}&secret=JBSWY3DPEHPK3PXP",  # Ambiguous.
        f"otpauth://totp/x?secret={TOTP_KEY}&algorithm=MD5",
        f"otpauth://totp/x?secret={TOTP_KEY}&digits=7",
        f"otpauth://totp/x?secret={TOTP_KEY}&digits=08",
        f"otpauth://totp/x?secret={TOTP_KEY}&period=10",
        f"otpauth://totp/x?secret={TOTP_KEY}&period=121",
        f"https://totp/x?secret={TOTP_KEY}",
        f"otpauth://steam/x?secret={TOTP_KEY}",
        "otpauth://totp/x?secret=NOTBASE32!",
    ],
)
def test_a_link_that_is_not_a_plain_totp_key_is_refused_with_the_fixed_text(link):
    with pytest.raises(ValueError) as info:
        wallet_totp.parse(link)
    assert str(info.value) == wallet_totp.REFUSED
    assert TOTP_KEY not in str(info.value)


def test_a_stored_key_is_read_back_only_in_its_canonical_form():
    good = wallet_totp.parse(TOTP_KEY)
    assert wallet_totp.checked_stored(good) == good
    for bad in [
        good | {"digits": 7},
        good | {"period": 5},
        good | {"algorithm": "MD5"},
        good | {"secret": "jbswy3dpehpk3pxp"},
        good | {"extra": 1},
        {k: v for k, v in good.items() if k != "period"},
        good | {"period": "30"},
    ]:
        with pytest.raises(ValueError):
            wallet_totp.checked_stored(bad)


def test_the_seconds_left_run_from_the_period_to_one():
    stored_key = wallet_totp.parse(TOTP_KEY)
    assert wallet_totp.seconds_left(stored_key, 59) == 1
    assert wallet_totp.seconds_left(stored_key, 60) == 30
    assert wallet_totp.seconds_left(stored_key, 89.9) == 1


# ---- the Wallet's rules for a key -----------------------------------------------------------------
def test_a_login_takes_a_key_and_no_listing_shows_it(tmp_path):
    vault = vault_in(tmp_path)
    handle = login(vault, totp=TOTP_KEY)
    listings = {
        "list": vault.list_items(all_items=True),
        "quick": vault.quick_logins(),
        "for_site": vault.logins_for("github.com"),
        "health": vault.health(),
        "deleted": vault.deleted(),
    }
    [row] = listings["list"]
    assert row["has_code"] is True and row["handle"] == handle
    text = json.dumps(listings) + json.dumps(vault.activity())
    assert TOTP_KEY not in text and "GEZDG" not in text
    assert vault.target(handle)["kind"] == "login"


def test_only_a_login_takes_a_key(tmp_path):
    vault = vault_in(tmp_path, per_purchase=10_000, monthly=50_000)
    with pytest.raises(WalletError, match="not part of this kind of item"):
        vault.add(
            "card",
            {
                "label": "Visa",
                "sites": ["shop.example"],
                "holder": "Holder",
                "number": "4111 1111 1111 1111",
                "expiry": "12/30",
                "totp": TOTP_KEY,
            },
        )
    assert vault.list_items() == []


def test_a_blank_key_keeps_the_saved_one_a_null_removes_it_and_a_bad_one_changes_nothing(tmp_path):
    vault = vault_in(tmp_path)
    handle = login(vault, totp=TOTP_KEY)
    vault.update(handle, {"totp": ""})
    assert vault.list_items()[0]["has_code"] is True
    with pytest.raises(WalletError) as info:
        vault.update(handle, {"totp": "otpauth://totp/x?secret=NOTBASE32!"})
    assert str(info.value) == wallet_totp.REFUSED
    assert vault.list_items()[0]["has_code"] is True
    vault.update(handle, {"totp": None})
    assert vault.list_items()[0]["has_code"] is False
    with pytest.raises(WalletError, match="no value for that field"):
        vault.totp_view(handle)


def test_the_code_is_worked_out_at_use_and_follows_the_clock(tmp_path):
    clock = Clock(59.0)
    vault = vault_in(tmp_path, clock=clock)
    handle = login(vault, totp=TOTP_KEY)
    first = vault.totp_view(handle)
    assert first == {"code": "287082", "seconds": 1, "digits": 6, "period": 30}
    clock.now = 60.0
    second = vault.totp_view(handle)
    assert second["seconds"] == 30 and second["code"] != first["code"]
    fill = vault.secret_for(handle, "totp_code", purpose="fill")
    assert fill.use() == second["code"]
    assert "287082" not in repr(fill) and fill.use() not in repr(fill)


def test_a_code_is_for_fill_and_copy_only(tmp_path):
    clock = Clock(1_700_000_000.0)
    vault = vault_in(tmp_path, clock=clock, idle_seconds=3600)
    handle = login(vault, totp=TOTP_KEY)
    with pytest.raises(WalletError, match="not a use the Wallet allows"):
        vault.secret_for(handle, "totp_code", purpose="redact")


def test_a_code_copy_asks_the_passphrase_exactly_when_a_password_copy_does(tmp_path):
    clock = Clock(1_700_000_000.0)
    vault = vault_in(tmp_path, clock=clock, idle_seconds=3600)
    handle = login(vault, totp=TOTP_KEY)
    clock.now += 600  # The passphrase window (2 minutes) has gone for both.
    with pytest.raises(wallet.WalletPhraseNeeded) as password_asks:
        vault.secret_for(handle, "password", purpose="copy")
    with pytest.raises(wallet.WalletPhraseNeeded) as code_asks:
        vault.secret_for(handle, "totp_code", purpose="copy")
    assert str(password_asks.value) == wallet.PHRASE_AGAIN
    assert str(code_asks.value) == wallet.PHRASE_AGAIN_CODE
    vault.confirm_passphrase(PHRASE)
    assert vault.secret_for(handle, "totp_code", purpose="copy").use().isdigit()
    assert vault.secret_for(handle, "password", purpose="copy").use() == PW


def test_a_code_copy_needs_no_passphrase_on_a_windows_only_wallet_as_a_password_copy_does(tmp_path):
    clock = Clock(1_700_000_000.0)
    folder = tmp_path / "wallet"
    folder.mkdir()
    vault = Wallet(folder, protect=protect, clock=clock)
    vault.setup(currency="USD", idle_seconds=3600)
    handle = login(vault, totp=TOTP_KEY)
    clock.now += 600
    assert vault.secret_for(handle, "password", purpose="copy").use() == PW
    assert vault.secret_for(handle, "totp_code", purpose="copy").use().isdigit()


def test_a_code_fill_and_a_password_fill_need_the_same_things(tmp_path):
    clock = Clock(1_700_000_000.0)
    vault = vault_in(tmp_path, clock=clock, idle_seconds=3600)
    handle = login(vault, totp=TOTP_KEY)
    clock.now += 600  # No passphrase is asked for a fill, whichever it is.
    assert vault.secret_for(handle, "password", purpose="fill").use() == PW
    assert vault.secret_for(handle, "totp_code", purpose="fill").use().isdigit()
    vault.lock()  # A locked Wallet refuses both the same way.
    with pytest.raises(wallet.WalletLocked):
        vault.secret_for(handle, "password", purpose="fill")
    with pytest.raises(wallet.WalletLocked):
        vault.secret_for(handle, "totp_code", purpose="fill")


def test_a_key_is_masked_in_text_and_a_code_is_never_held_for_masking(tmp_path):
    vault = vault_in(tmp_path)
    login(vault, totp=TOTP_KEY)
    red = Redactor()
    assert vault.register_values(red) == 3  # The username, the password and the key.
    masked = red.mask(f"setup key {TOTP_KEY} and the password {PW}")
    assert TOTP_KEY not in masked and PW not in masked


def test_a_key_survives_a_reopen_and_a_damaged_key_is_refused_as_corrupt(tmp_path):
    vault = vault_in(tmp_path)
    login(vault, totp=TOTP_KEY)
    vault.lock()
    vault.unlock(PHRASE)
    assert vault.list_items()[0]["has_code"] is True
    doc = copy.deepcopy(vault._doc)
    doc["items"][0]["totp"]["digits"] = 7  # Not a key the rules allow.
    body = wallet._seal(
        bytes(vault._key), wallet._body_aad(vault._hdr.mode, vault._hdr.file_id), doc
    )
    vault._write(vault._hdr.prefix + body)
    vault.lock()
    with pytest.raises(WalletError, match="could not be verified"):
        vault.unlock(PHRASE)


def test_the_code_audit_row_holds_only_the_field_and_the_outcome(tmp_path):
    vault = vault_in(tmp_path)
    handle = login(vault, totp=TOTP_KEY)
    vault.record(handle, "totp_code", "github.com", "filled")
    [row] = vault.activity()
    assert set(row) == {"at", "handle", "field", "site", "outcome"}
    assert row["field"] == "totp_code" and row["outcome"] == "filled"
    assert TOTP_KEY not in json.dumps(vault.activity())


# ---- the model's fill ----------------------------------------------------------------------------
def add_code_box(h):
    """A look with one more box, "Verification code": element 9, a text field and no password."""
    observe(h)
    elements = h.desktop.observed[h.thread]["elements"]
    elements.append(
        {
            "role": "Edit",
            "name": "Verification code",
            "rect": [10, 330, 300, 350],
            "enabled": True,
            "focused": False,
            "offscreen": False,
            "password": False,
            "actions": ["set_text"],
        }
    )
    return len(elements)


def keyed_login(h):
    return h.wallet.add(
        "login",
        {
            "label": "Two-step",
            "sites": ["github.com"],
            "username": USER,
            "password": PW,
            "totp": TOTP_KEY,
        },
    )


def test_the_model_fills_a_code_and_the_model_sees_no_key_and_no_code(tools_host):
    h = tools_host
    totp = keyed_login(h)
    code_box = add_code_box(h)
    set_mode(h, "full")
    sent = send(h, FILL, {"element": code_box, "handle": totp, "field": "totp_code"})
    assert sent["status"] == "returned"
    assert sent["result"]["filled"] == "One-time code for github.com"
    [request] = h.helper.ops("wallet_fill")
    assert request["password_field"] is False
    value = request["value"]
    assert len(value) == 6 and value.isdigit()
    shown = json.dumps(sent["result"]) + json.dumps(stored(h), default=str)
    assert value not in shown and TOTP_KEY not in shown


def test_the_wallet_never_fills_a_code_on_a_banks_check_page(tools_host):
    """CULOGIN2 (1.1.60): a bank's 3-D Secure check is the person's, whatever key the Wallet holds."""
    from bot_shell.desktop_service import BANK_REFUSED

    h = tools_host
    totp = keyed_login(h)
    code_box = add_code_box(h)
    h.desktop.observed[h.thread]["elements"].insert(
        0, {"role": "Text", "name": "3-D Secure: authenticate your payment", "rect": [10, 10, 300, 30]}
    )
    set_mode(h, "full")
    with pytest.raises(StateError) as info:
        send(h, FILL, {"element": code_box + 1, "handle": totp, "field": "totp_code"})
    assert str(info.value) == BANK_REFUSED
    assert h.helper.ops("wallet_fill") == []


def test_the_model_cannot_fill_a_code_into_the_password_box_or_a_box_not_named_for_one(tools_host):
    h = tools_host
    totp = keyed_login(h)
    add_code_box(h)
    set_mode(h, "full")
    with pytest.raises(StateError):
        send(h, FILL, {"element": 2, "handle": totp, "field": "totp_code"})  # The Password box.
    with pytest.raises(StateError):
        send(h, FILL, {"element": 1, "handle": totp, "field": "totp_code"})  # "Email".
    assert h.helper.ops("wallet_fill") == []


def test_a_login_without_a_key_has_no_code_to_fill(tools_host):
    h = tools_host
    add_code_box(h)
    set_mode(h, "full")
    sent = send(h, FILL, {"element": 9, "handle": h.login, "field": "totp_code"})
    assert sent["status"] == "rejected" and sent["nothing_ran"] is True
    assert sent["error"] == "This item has no value for that field."
    assert h.helper.ops("wallet_fill") == []


def test_the_model_list_says_a_login_has_a_key_and_nothing_more(tools_host):
    h = tools_host
    keyed_login(h)
    set_mode(h, "full")
    sent = send(h, LIST, {})
    text = json.dumps(sent, default=str)
    assert TOTP_KEY not in text
    assert any(item.get("has_code") is True for item in sent["result"]["items"])


# ---- the clipboard rule for a code -------------------------------------------------------------
def test_a_code_copy_takes_the_clipboard_rules_and_is_cleared_after_thirty_seconds(
    tmp_path, monkeypatch
):
    vault = vault_in(tmp_path)
    handle = login(vault, totp=TOTP_KEY)
    written, scheduled, cleared = [], [], []

    def write(secret, token):
        written.append(secret.use())
        return 7

    def schedule(seconds, call):
        scheduled.append((seconds, call))

        class Timer:
            def cancel(self):
                pass

        return Timer()

    monkeypatch.setattr(wallet_clipboard.Keeper, "_write", staticmethod(write))
    monkeypatch.setattr(
        wallet_clipboard.Keeper,
        "_clear_if",
        staticmethod(lambda token, sequence: cleared.append((token, sequence)) or True),
    )
    monkeypatch.setattr(wallet_clipboard, "_windows_ready", lambda: True)
    keeper = wallet_clipboard.Keeper(schedule=schedule)
    keeper.copy(vault.secret_for(handle, "totp_code", purpose="copy"))
    assert len(written) == 1 and written[0].isdigit() and len(written[0]) == 6
    [(seconds, call)] = scheduled
    assert seconds == wallet_clipboard.CLEAR_SECONDS == 30
    call()  # The timer runs.
    assert cleared and cleared[0][1] == 7
    assert TOTP_KEY not in json.dumps([written, scheduled[0][0]])


# ---- the cap: 1,000 items -----------------------------------------------------------------------
def test_the_cap_is_a_thousand_items_and_the_thousand_and_first_is_refused(tmp_path):
    assert MAX_ITEMS == 1000
    vault = vault_in(tmp_path)
    rows = [
        {"label": f"Site {n}", "sites": [f"site{n}.example.com"], "username": "u", "password": f"pw{n:06d}!x"}
        for n in range(MAX_ITEMS)
    ]  # fmt: skip
    for start in range(0, MAX_ITEMS, 100):
        assert vault.add_many("login", rows[start : start + 100]) == 100
    assert vault.room() == 0
    with pytest.raises(WalletError, match="holds at most 1000 items"):
        vault.add(
            "login", {"label": "One more", "sites": ["more.example.com"], "password": "pw1234567"}
        )
    with pytest.raises(WalletError, match="The Wallet is full"):
        vault.add_many("login", rows[:1])
    assert len(vault.list_items(all_items=True)) == MAX_ITEMS
    vault.lock()
    vault.unlock(PHRASE)
    assert len(vault.list_items(all_items=True)) == MAX_ITEMS


def worst_login(n):
    """A login at every field's longest: 8 sites of 195 characters, a 256-character username, a
    256-character emoji password, an 80-character emoji label and a 64-byte key."""
    hosts = []
    for k in range(8):
        hosts.append(
            f"x{n:03d}{'a' * 59}"[:63]
            + "."
            + f"y{k:03d}{'b' * 59}"[:63]
            + "."
            + f"z{n + k:03d}{'c' * 59}"[:63]
            + ".com"
        )
    key = base64.b32encode(bytes([n % 251] * 64)).decode().rstrip("=")
    return {
        "handle": f"{n:032x}",
        "kind": "login",
        "label": (f"L{n:04d}" + "🔐" * 76)[:80],
        "sites": sorted(hosts),
        "created": 1,
        "updated": 1,
        "last_used": None,
        "fill_count": 0,
        "username": (f"u{n:04d}" + "n" * 250)[:256],
        "password": ("🔐" * 250 + f"{n:04d}")[:256],
        "totp": {"secret": key, "algorithm": "SHA1", "digits": 6, "period": 30},
    }


def test_a_full_worst_case_wallet_with_audit_and_spend_fits_the_cap_loads_and_is_fast(tmp_path):
    vault = vault_in(tmp_path)
    doc = copy.deepcopy(vault._doc)
    doc["items"] = [worst_login(n) for n in range(MAX_ITEMS)]
    doc["audit"] = [
        {"at": 1, "handle": f"{n:032x}", "field": "totp_code", "site": "x" * 195 + ".com",
         "outcome": "filled"}
        for n in range(wallet.AUDIT_LIMIT)
    ]  # fmt: skip
    doc["spend"] = [
        {"id": f"{n:032x}", "at": 1_700_000_000, "host": "shop.example.com", "minor": 100,
         "state": "approved"}
        for n in range(wallet.SPEND_LIMIT)
    ]  # fmt: skip
    body = wallet._seal(
        bytes(vault._key), wallet._body_aad(vault._hdr.mode, vault._hdr.file_id), doc
    )
    blob = vault._hdr.prefix + body
    assert len(blob) < wallet.MAX_FILE // 2, len(
        blob
    )  # At least twice the worst case under the cap.
    assert len(blob) > 3 * 1024 * 1024  # It is the worst case, not a small file.
    vault._write(blob)
    vault.lock()
    vault.unlock(PHRASE)
    started = time.perf_counter()
    listed = vault.list_items(all_items=True)
    listing_ms = (time.perf_counter() - started) * 1000
    started = time.perf_counter()
    report = vault.health()
    health_ms = (time.perf_counter() - started) * 1000
    assert len(listed) == MAX_ITEMS and report["logins"]
    assert listing_ms < 1000 and health_ms < 1000, (listing_ms, health_ms)
    print(f"worst-case file {len(blob)} bytes; list {listing_ms:.0f} ms; health {health_ms:.0f} ms")


def test_the_redactor_masks_a_full_wallet_quickly(tmp_path):
    vault = vault_in(tmp_path)
    doc = copy.deepcopy(vault._doc)
    doc["items"] = [worst_login(n) for n in range(MAX_ITEMS)]
    vault._doc = doc
    started = time.perf_counter()
    red = Redactor()
    vault.register_values(red)
    build_ms = (time.perf_counter() - started) * 1000
    text = "Some page text with a sign-in form. " * 150
    started = time.perf_counter()
    for _ in range(10):
        red.mask(text)
    mask_ms = (time.perf_counter() - started) * 100
    assert build_ms < 500 and mask_ms < 50, (build_ms, mask_ms)
    print(f"redactor build {build_ms:.1f} ms; mask {mask_ms:.2f} ms per 5 KB text")


def test_the_reuse_check_groups_a_full_wallet_in_one_pass(tmp_path):
    logins = [worst_login(n) | {"password": "same-password-here!" if n % 2 else f"p{n}-unique!!"}
              for n in range(60)]  # fmt: skip
    flagged = wallet._reused_handles(logins)
    assert flagged == {row["handle"] for row in logins if row["password"] == "same-password-here!"}  # noqa: S105
    assert wallet._reused_handles([worst_login(1)]) == set()


# ---- words and fields ---------------------------------------------------------------------------
CODE_YES = [
    "Verification code", "Enter code", "Code", "One-time code", "2FA code", "OTP",
    "Authentication code", "Código de verificación", "Bestätigungscode", "Code de vérification",
    "Verifizierungscode", "인증 코드", "验证码", "Введите код подтверждения", "رمز التحقق",
    "Enter the 6-digit code", "Two-factor code", "Authenticator app code",
]  # fmt: skip
CODE_NO = [
    "Postal code", "Promo code", "Security code", "Zip code", "Card number", "Search", "Password",
    "Username", "Country code", "Discount code", "Email", "Postleitzahl", "Code postal",
    "Gift card code", "", None, "Phone", "Serial code for product",
]  # fmt: skip


@pytest.mark.parametrize("name", CODE_YES)
def test_a_code_box_name_that_asks_for_a_one_time_code_is_one(name):
    assert wallet_words.is_code_field(name)


@pytest.mark.parametrize("name", CODE_NO)
def test_a_name_for_a_postal_promo_card_or_cvc_code_is_not_one(name):
    assert not wallet_words.is_code_field(name)


def box(**changes):
    item = {
        "role": "Edit",
        "name": "Verification code",
        "rect": [1, 2, 3, 4],
        "enabled": True,
        "focused": False,
        "offscreen": False,
        "password": False,
    }
    return item | changes


@pytest.mark.parametrize(
    ("changes", "wanted"),
    [
        ({}, True),
        ({"password": True}, False),
        ({"enabled": False}, False),
        ({"offscreen": True}, False),
        ({"role": "Button"}, False),
        ({"name": "Postal code"}, False),
    ],
)
def test_the_helper_asks_the_same_question_about_a_code_box(changes, wanted):
    assert desktop_worker.code_field(box(**changes)) is wanted


def test_the_strings_and_the_help_are_in_every_language():
    for lang in LANGS:
        if lang == "en":  # English is the source text where the code calls T(); it has no file.
            help_text = (TREE / "bot_shell" / "help" / lang / "passwords.md").read_text(
                encoding="utf-8"
            )
            assert "1,000" in help_text and "300" in help_text and "Ctrl+Alt+P" in help_text
            continue
        raw = (TREE / "bot_shell" / "ui" / "locales" / f"{lang}.js").read_bytes().decode("utf-8")
        body = json.loads(raw[raw.index("FOLDMATE_I18N.load(") + 19 : raw.rindex(");")])
        for key, english in NEW_KEYS.items():
            text = body["strings"].get(key)
            assert text, (lang, key)
            assert sorted(re.findall(r"\{[a-z]+\}", text)) == sorted(
                re.findall(r"\{[a-z]+\}", english)
            )
        help_text = (TREE / "bot_shell" / "help" / lang / "passwords.md").read_text(
            encoding="utf-8"
        )
        # Each language writes the thousands its own way (TRANSREV3, 2026-10-26).
        thousand = {"de": "1.000", "es": "1.000", "it": "1.000", "pt": "1.000", "fr": "1 000", "ru": "1 000"}
        assert thousand.get(lang, "1,000") in help_text and "300" in help_text, lang
        assert "Ctrl+Alt+P" in help_text and "otpauth://" in help_text, lang
