"""Issue-only: 0.5.0 zero-decimal spend records retain the old scale after reopening in 0.5.1.

The encrypted Wallet storage format/writer is unchanged between these versions. Seed the exact
old parser output (42, not 4200, for JPY/KRW/VND/IDR); real 0.5.1 reload and guard follow.
Temporary encrypted data, fake authenticated DPAPI, no real secret, purchase or OS/network.
"""
import secrets
import time

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell.wallet import Wallet
from bot_shell.wallet_purchase import format_minor, limit_refusal, typed_amount


@pytest.mark.parametrize("currency", ["JPY", "KRW", "VND", "IDR", "USD"])
def test_preupgrade_spend_retains_its_value_for_monthly_limit(tmp_path, currency):
    cipher = AESGCM(AESGCM.generate_key(bit_length=256))

    def protect(data, *, decrypt=False):
        if decrypt:
            return cipher.decrypt(data[:12], data[12:], b"synthetic-legacy-wallet")
        nonce = secrets.token_bytes(12)
        return nonce + cipher.encrypt(nonce, data, b"synthetic-legacy-wallet")

    vault = Wallet(tmp_path, protect=protect)
    vault.setup(currency=currency, per_purchase=10000, monthly=10000)
    old_amount = 4200 if currency == "USD" else 42  # Actual 0.5.0 _minor('42', currency).
    vault.spend_add("synthetic.example", old_amount)
    vault.lock()
    upgraded = Wallet(tmp_path, protect=protect)
    try:
        upgraded.unlock()
        now = time.time()
        carried = upgraded.spent_between(0, now + 1)
        next_amount = typed_amount("75", currency)
        refusal = limit_refusal(upgraded, next_amount, now)
        print({"currency": currency, "original_spend": "42", "stored_legacy": old_amount,
               "reopened_spend_as_shown": format_minor(carried, currency),
               "next_purchase": "75", "monthly_limit": "100", "refusal": refusal})
        assert refusal is not None and "month" in refusal  # 42 + 75 exceeds the unchanged 100 limit.
    finally:
        upgraded.lock()
