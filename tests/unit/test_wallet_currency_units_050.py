"""Issue-only review: typed limits and parsed totals must use the same units.

All routes run in ASGI memory. The Wallet uses temp data and authenticated fake DPAPI.
No card, browser, purchase, model, subprocess or socket is used.
"""

import secrets
from datetime import datetime

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI

from bot_shell import wallet_session, wallet_web
from bot_shell.wallet import Wallet
from bot_shell.wallet_purchase import limit_refusal, read_amount, typed_amount


def make_wallet(tmp_path):
    cipher = AESGCM(AESGCM.generate_key(bit_length=256))

    def protect(data, *, decrypt=False):
        if decrypt:
            return cipher.decrypt(data[:12], data[12:], b"synthetic-currency-review")
        nonce = secrets.token_bytes(12)
        return nonce + cipher.encrypt(nonce, data, b"synthetic-currency-review")

    return Wallet(tmp_path, protect=protect)


@pytest.mark.parametrize("currency", ["JPY", "KRW", "VND", "IDR", "USD"])
@pytest.mark.parametrize("limit_kind", ["per_purchase", "daily", "monthly"])
async def test_typed_limit_rejects_amount_over_persons_limit(tmp_path, currency, limit_kind):
    vault = make_wallet(tmp_path)
    app = FastAPI()

    async def body(request):
        return await request.json()

    wallet_web.install(app, vault, authorize=lambda request: None, body=body)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://synthetic.test"
        ) as client:
            response = await client.post(
                "/api/wallet/setup",
                json={
                    "windows_only": True,
                    "currency": currency,
                    "per_purchase": "100",
                    "monthly": "500",
                },
            )
            assert response.status_code == 200
            response = await client.post(
                "/api/wallet/limits",
                json={
                    "currency": currency,
                    "per_purchase": "100",
                    "daily": "200" if limit_kind == "daily" else "",
                    "monthly": "500",
                },
            )
            assert response.status_code == 200

        now = datetime.now().timestamp()
        prior = {"per_purchase": None, "daily": "150", "monthly": "450"}[limit_kind]
        if prior is not None:
            vault.spend_add("synthetic.example", typed_amount(prior, currency))
        total = "101" if limit_kind == "per_purchase" else "75"
        amount = read_amount([{"name": f"Total: {total} {currency}"}], None, currency)
        assert amount is not None
        refusal = limit_refusal(vault, amount[0], now)
        print(
            {
                "currency": currency,
                "limit_kind": limit_kind,
                "stored_limits": vault.settings(),
                "parsed_total": amount,
                "prior_spend": prior,
                "refusal": refusal,
            }
        )
        expected = {"per_purchase": "per-purchase", "daily": "day", "monthly": "month"}[limit_kind]
        assert refusal is not None and expected in refusal, (
            f"Typed {limit_kind} limit was not enforced in {currency}: {refusal!r}"
        )
    finally:
        wallet_session.release()
        vault.lock()
