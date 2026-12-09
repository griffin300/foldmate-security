"""Phone approvals (1.1.10b, W556): with Approve actions the phone may decide a PC command, a native OpenCode
card and the other PC-only kinds, showing the PC's own text. The reasons that stay PC-only are pinned here:
Wallet cards (the model never sees secrets), mail with an injection warning, connected services (no phone
decide route yet) and a card too long to show whole. Route level, synthetic profiles, as in test_remote_access."""

from __future__ import annotations

import asyncio
import json

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell.desktop_service import COMMAND
from bot_shell.remote_access import RemoteStore
from bot_shell.remote_web import PC_ONLY, create_remote_app, payload_visible
from bot_shell.secure_store import EncryptedStore
from bot_shell.web import ORIGIN
from tests.security.test_desktop_control import unlock
from tests.security.test_remote_access import ALL, PHONE, Phone, build, enable, fake_operations, pair


def test_the_pcs_text_rule_names_hidden_and_control_characters_and_keeps_a_tab_and_a_line_break():
    assert payload_visible("a\x07\u200bb\n\tc") == "a⟦U+0007⟧⟦U+200B⟧b\n\tc"
    assert payload_visible("x\r\u202ey") == "x⟦U+000D⟧⟦U+202E⟧y"


def test_a_pc_command_is_approvable_on_the_phone_with_the_pcs_text(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        enable(client, headers)
        phone = Phone(client, h.app)
        pair(client, headers, phone, [h.bot])
        command = client.portal.call(
            h.manager.router.dispatch, h.thread, COMMAND, {"command": "Get-Date a\u202eb\tc"}
        )["call_id"]
        saved = h.store.call(h.thread, command)
        assert saved["state"] == "pending", (saved["state"], saved.get("tool"), saved.get("args"))
        card = phone.get(f"/api/threads/{h.thread}/approvals/desktop/{command}").json()
        assert "text" in card, card
        assert card["text"] == "Get-Date a⟦U+202E⟧b\tc"  # The PC card's text, hidden character named.
        assert card["version"] and not card["pc_only"]
    h.store.close()


def test_a_wallet_card_stays_pc_only_and_the_phone_cannot_approve_it(tmp_path):
    from bot_shell.wallet_tools import NAMES as WALLET_NAMES

    store = EncryptedStore(tmp_path / "s.enc", AESGCM.generate_key(bit_length=256))
    with store.db() as db:
        db.execute("INSERT INTO bots(id,name,prompt,tools) VALUES ('bot','Bot','','[]')")
    thread = store.create_thread("bot", "t", "g")
    remote = RemoteStore(tmp_path / "r", protect=lambda d: d, unprotect=lambda d: d)
    remote.configure(enabled=True, origin=PHONE)
    offer = remote.create_offer()
    token, claim = remote.claim(offer["code"], "Phone", None)
    remote.decide_claim(
        claim["id"],
        approve=True,
        verification=claim["verification"],
        bots=["bot"],
        capabilities=ALL,
        known_bots={"bot"},
    )
    _state, _claim, session = remote.claim_status(token)
    decided: list = []
    ops, _browser_action, _coding_kind = fake_operations(store, decided)
    wallet_tool = sorted(WALLET_NAMES)[0]
    ops.desktop_review = lambda thread, identifier: {
        "summary": "Fill a saved card",
        "tool": wallet_tool,
        "arguments": {},
    }
    app = create_remote_app(remote, ops)
    url = f"/api/threads/{thread}/approvals/desktop/w1"

    async def run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=PHONE,
            cookies={"__Host-lb_remote": session},
        ) as http:
            csrf = (await http.get("/api/session")).json()["csrf"]
            post = {"Origin": PHONE, "Content-Type": "application/json", "X-CSRF-Token": csrf}
            card = (await http.get(url)).json()
            assert card["pc_only"].startswith(PC_ONLY["wallet"]) and "version" not in card
            refused = await http.post(
                url,
                content=json.dumps({"approve": True, "version": "0" * 64}),
                headers=post | {"X-Request-Id": "wallet-0001-aaaa"},
            )
            assert refused.status_code == 403 and refused.json()["code"] == "pc_only"

    asyncio.run(run())
    assert decided == []
    store.close()
