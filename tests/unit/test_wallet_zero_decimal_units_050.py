"""Zero-decimal currencies (JPY, KRW, VND, IDR) use the same unit as every other currency: amounts
are hundredths of the currency's unit, as the Wallet stores limits (wallet_web.minor) and the spend
ledger. A page total, a typed amount and a typed limit then compare directly. Pure rules only: no
Wallet file, no browser, no OS call, no network."""

import pytest

from bot_shell import wallet_purchase
from bot_shell.store import StateError

ZERO = ["JPY", "KRW", "VND", "IDR"]


@pytest.mark.parametrize("currency", ZERO)
def test_a_zero_decimal_amount_is_read_in_hundredths(currency):
    assert wallet_purchase.typed_amount("101", currency) == 10100
    assert wallet_purchase.typed_amount("101.00", currency) == 10100
    assert wallet_purchase.amounts_in(f"Total: 1,234 {currency}") == [(123400, currency)]
    page = [{"name": f"Total: 101 {currency}"}]
    assert wallet_purchase.read_amount(page, None, currency) == (10100, currency)


@pytest.mark.parametrize("currency", ZERO)
def test_a_zero_decimal_amount_with_a_decimal_part_is_still_not_an_amount(currency):
    assert wallet_purchase.amounts_in(f"Total: 101.5 {currency}") == []
    with pytest.raises(StateError):
        wallet_purchase.typed_amount("101.5", currency)


def test_a_zero_decimal_amount_above_the_wallet_cap_is_refused_like_dollars():
    # The cap is MAX_MINOR hundredths (10,000,000 yen or dollars), the same for every currency.
    assert wallet_purchase.typed_amount("10000000", "JPY") == 10**9
    assert wallet_purchase.typed_amount("10000000", "USD") == 10**9
    with pytest.raises(StateError):
        wallet_purchase.typed_amount("10000001", "JPY")


@pytest.mark.parametrize(
    "minor, currency, text",
    [
        (10100, "JPY", "101 JPY"),
        (10000, "KRW", "100 KRW"),
        (1000000, "VND", "10000 VND"),
        (10050, "JPY", "100.50 JPY"),  # A limit typed with decimals keeps them.
        (4200, "USD", "42.00 USD"),
    ],
)
def test_amounts_are_shown_in_the_units_a_person_reads(minor, currency, text):
    assert wallet_purchase.format_minor(minor, currency) == text


class _FakeWallet:
    """Only the two calls the limit check makes: no Wallet file is opened."""

    def __init__(self, settings, spent=0):
        self._settings = settings
        self._spent = spent

    def settings(self):
        return dict(self._settings)

    def spent_between(self, start, end):
        return self._spent


def test_a_zero_decimal_limit_refusal_names_the_limit_in_the_units_typed():
    # A per-purchase limit of 100 yen is stored as 10000 hundredths (wallet_web.minor).
    wallet = _FakeWallet(
        {"currency": "JPY", "per_purchase": 10000, "daily": None, "monthly": 50000}
    )
    refusal = wallet_purchase.limit_refusal(wallet, 10100, 1_800_000_000)
    assert refusal == wallet_purchase.OVER_PER.format(limit="100 JPY")
    assert wallet_purchase.limit_refusal(wallet, 10000, 1_800_000_000) is None
