"""Wallet settings must manage every saved item; the model's 50-item cap stays intact."""

import json
import secrets

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell.wallet import MAX_ITEMS, Wallet, WalletLocked
from bot_shell.wallet_web import items_view

SYNTHETIC_PASSWORD = "Fixture-password-not-a-real-secret"  # noqa: S105 -- synthetic test-only canary
SYNTHETIC_USERNAME = "fixture-user-not-an-account"


def make_wallet(tmp_path):
    cipher = AESGCM(AESGCM.generate_key(bit_length=256))

    def protect(data, *, decrypt=False):
        if decrypt:
            return cipher.decrypt(data[:12], data[12:], b"test-only")
        nonce = secrets.token_bytes(12)
        return nonce + cipher.encrypt(nonce, data, b"test-only")

    vault = Wallet(tmp_path, protect=protect)
    vault.setup()
    return vault


@pytest.mark.parametrize("count", [51, 101, MAX_ITEMS])
def test_settings_list_reaches_every_item_without_expanding_model_list(tmp_path, count):
    vault = make_wallet(tmp_path)
    handles = [
        vault.add(
            "login",
            {
                "label": f"Fixture {i}",
                "sites": ["example.com"],
                "username": SYNTHETIC_USERNAME,
                "password": SYNTHETIC_PASSWORD,
            },
        )
        for i in range(count)
    ]
    result = items_view(vault)
    assert [row["handle"] for row in result["items"]] == handles
    assert len(vault.list_items()) == 50
    assert set(result["items"][-1]) == {
        "handle",
        "kind",
        "label",
        "shown",
        "bound_sites",
        "has_code",
    }
    assert SYNTHETIC_PASSWORD not in json.dumps(result)
    assert SYNTHETIC_USERNAME not in json.dumps(result)
    # The last item is manageable, including the existing delete/restore paths.
    vault.delete(handles[-1])
    assert [row["handle"] for row in items_view(vault)["deleted"]] == [handles[-1]]
    vault.restore(handles[-1])
    assert len(items_view(vault)["items"]) == count
    vault.lock()
    with pytest.raises(WalletLocked):
        items_view(vault)
