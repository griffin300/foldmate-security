"""Masking helpers and word lists of the Wallet (round 06, W1). Synthetic values only."""

from __future__ import annotations

import pytest

from bot_shell import wallet_words
from bot_shell.wallet_redact import (
    FIELD_MASK,
    MIN_TEXT,
    SECRET_MASK,
    Redactor,
    brand_of,
    card_shown,
    digits,
    luhn_valid,
)

BULLET = "•"


@pytest.mark.parametrize(
    ("number", "shown"),
    [
        ("4242424242424242", "Visa •••• 4242"),
        ("4242 4242 4242 4242", "Visa •••• 4242"),
        ("5555555555554444", "Mastercard •••• 4444"),
        ("2221000000000009", "Mastercard •••• 0009"),
        ("378282246310005", "Amex •••• 0005"),
        ("6011111111111117", "Discover •••• 1117"),
        ("1234567890123452", "Card •••• 3452"),
    ],
)
def test_card_shown_is_brand_and_last_four_only(number, shown):
    assert card_shown(number) == shown
    assert digits(number)[:-4] not in shown.replace(" ", "")


@pytest.mark.parametrize(
    ("number", "brand"),
    [
        ("4" + "0" * 15, "Visa"),
        ("51" + "0" * 14, "Mastercard"),
        ("55" + "0" * 14, "Mastercard"),
        ("2221" + "0" * 12, "Mastercard"),
        ("2720" + "0" * 12, "Mastercard"),
        ("2220" + "0" * 12, "Card"),
        ("34" + "0" * 13, "Amex"),
        ("37" + "0" * 13, "Amex"),
        ("50" + "0" * 14, "Card"),
        # BRANDMARKS (2026-11-12): the other large networks read by name too.
        ("6011" + "0" * 12, "Discover"),
        ("65" + "0" * 14, "Discover"),
        ("644" + "0" * 13, "Discover"),
        ("649" + "0" * 13, "Discover"),
        ("643" + "0" * 13, "Card"),
        ("622126" + "0" * 10, "Discover"),
        ("622925" + "0" * 10, "Discover"),
        ("622926" + "0" * 10, "UnionPay"),
        ("62" + "0" * 14, "UnionPay"),
        ("3528" + "0" * 12, "JCB"),
        ("3589" + "0" * 12, "JCB"),
        ("3527" + "0" * 12, "Card"),
        ("300" + "0" * 11, "Diners"),
        ("305" + "0" * 11, "Diners"),
        ("3095" + "0" * 10, "Diners"),
        ("36" + "0" * 12, "Diners"),
        ("38" + "0" * 12, "Diners"),
        ("306" + "0" * 11, "Card"),
        ("60" + "0" * 14, "Card"),
    ],
)
def test_brand_follows_the_number_prefix(number, brand):
    assert brand_of(number) == brand


@pytest.mark.parametrize(
    ("number", "valid"),
    [
        ("4242424242424242", True),
        ("4242424242424241", False),
        ("378282246310005", True),
        ("378282246310006", False),
    ],
)
def test_luhn_check(number, valid):
    assert luhn_valid(number) is valid


def test_digits_drop_every_separator_and_letter():
    assert digits("4242-4242 4242\t4242") == "4242424242424242"
    assert digits("card a1b2") == "12"


def test_password_matches_exactly_and_case_matters():
    redactor = Redactor()
    assert redactor.add("password", "Hunter2!x") is True
    assert redactor.mask("pw Hunter2!x here") == f"pw {SECRET_MASK} here"
    assert redactor.mask("pw hunter2!x here") == "pw hunter2!x here"


def test_username_matches_case_folded():
    redactor = Redactor()
    redactor.add("username", "Alex.Smith")
    assert redactor.mask("user alex.smith") == f"user {SECRET_MASK}"


@pytest.mark.parametrize(
    "text",
    [
        "4242424242424242",
        "4242 4242 4242 4242",
        "4242-4242-4242-4242",
        "4242 4242-4242 4242",
        "4242    4242 4242 4242",
    ],
)
def test_card_matches_by_digits_in_every_spacing(text):
    redactor = Redactor()
    redactor.add("card", "4242 4242 4242 4242")
    assert redactor.mask(f"card {text} end") == "card •••• 4242 end"


def test_short_values_are_masked_by_field_only():
    redactor = Redactor()
    assert redactor.add("password", "123") is False
    assert redactor.add("password", "ab") is False
    assert redactor.mask("code 123 and ab") == "code 123 and ab"
    assert MIN_TEXT == 6  # Raised from 4 in review 448 (M1): five-letter words are common.


def test_long_values_are_matched_whole_and_never_by_prefix():
    secret = "L" * 130 + "Tail-260-Canary" + "x" * 115
    assert len(secret) == 260
    redactor = Redactor()
    assert redactor.add("password", secret) is True
    assert redactor.mask(f"all {secret}") == f"all {SECRET_MASK}"
    assert redactor.mask(f"head {secret[:200]}") == f"head {secret[:200]}"
    redactor.add_field(("1", "2", "Edit", "Password", (0, 0, 9, 9)))
    assert (
        redactor.field_text(("1", "2", "Edit", "Password", (0, 0, 9, 9)), secret[:200])
        == FIELD_MASK
    )


def test_field_and_window_masks_are_exact_keys():
    redactor = Redactor()
    key = (7, 9, "Edit", "Password", (1, 2, 30, 40))
    assert not redactor.field_masked(key)
    redactor.add_field(key)
    assert redactor.field_masked(key)
    assert redactor.field_text(key, "shown") == FIELD_MASK
    assert redactor.field_text((7, 9, "Edit", "Password", (1, 2, 30, 41)), "shown") == "shown"
    assert not redactor.window_masked(7)
    redactor.add_window(7)
    assert redactor.window_masked(7) and not redactor.window_masked(8)


def test_mask_is_idempotent_and_hits_reports_matches():
    redactor = Redactor()
    redactor.add("password", "Hunter2!x")
    once = redactor.mask("a Hunter2!x b")
    assert redactor.mask(once) == once
    assert redactor.hits("a Hunter2!x b") is True
    assert redactor.hits("nothing") is False


def test_clear_forgets_every_value_and_mask():
    redactor = Redactor()
    redactor.add("password", "Hunter2!x")
    redactor.add_window(3)
    redactor.clear()
    assert redactor.mask("Hunter2!x") == "Hunter2!x"
    assert not redactor.window_masked(3)


def test_word_lists_are_normalised_unique_and_cover_ten_languages():
    for name in ("FIELD_WORDS", "PAY_WORDS", "SAVE_WORDS", "BUBBLE_DISMISS"):
        table = getattr(wallet_words, name)
        words = table.values() if isinstance(table, dict) else [table]
        for group in words:
            assert group, name
            assert all(word == wallet_words.normalized(word) for word in group)
            assert len(set(group)) == len(group)
    for field in ("password", "card_number", "card_expiry", "cvc"):
        assert len(wallet_words.FIELD_WORDS[field]) >= 10
    samples = {
        "password": [
            "passwort",
            "contraseña",
            "пароль",
            "パスワード",
            "비밀번호",
            "密码",
            "كلمة المرور",
        ],
        "card_number": ["kartennummer", "numéro de carte", "número do cartão", "カード番号"],
    }
    for field, words in samples.items():
        for word in words:
            assert word in wallet_words.FIELD_WORDS[field], (field, word)


def test_word_matching_respects_word_edges_for_latin_words_only():
    assert wallet_words.mentions(wallet_words.PAY_WORDS, "Place order now")
    assert wallet_words.mentions(wallet_words.PAY_WORDS, "  PAY  ")
    assert not wallet_words.mentions(wallet_words.PAY_WORDS, "payroll update")
    assert wallet_words.mentions(wallet_words.PAY_WORDS, "今すぐ支払う")
    assert wallet_words.mentions(wallet_words.SAVE_WORDS, "Keep me signed in")
    assert not wallet_words.mentions(wallet_words.SAVE_WORDS, "")
