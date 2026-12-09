"""The phone's card for an OpenCode 2.x approval (helper OC2ACP, 2026-10-23): a file change shows
its diff, a patch shows its text as written, and neither shows as escaped JSON. The shapes are the
ones the lead captured from OpenCode 2.1.3 (D:\\local bot\\oc2\\lab\\capture-basic): a write's
rawInput {path, content} with a diff in toolCall.content. Fakes only; no OpenCode runs."""

from __future__ import annotations

import json

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell.remote_access import RemoteStore
from bot_shell.remote_web import create_remote_app
from bot_shell.secure_store import EncryptedStore
from tests.security.test_remote_access import ALL, PHONE, fake_operations


def phone_card(tmp_path, kind_state):
    """The phone's approval card for the coding request, built from kind_state (the fake's
    action): what the page reads from GET /api/threads/{thread}/approvals/coding/code1."""
    import asyncio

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
    ops, _review_action, coding_kind = fake_operations(store, [])
    coding_kind.update(kind_state)
    app = create_remote_app(remote, ops)

    async def run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=PHONE,
            cookies={"__Host-lb_remote": session},
        ) as http:
            return (await http.get(f"/api/threads/{thread}/approvals/coding/code1")).json()

    return asyncio.run(run())


def test_a_write_shows_its_file_as_a_diff_and_no_escaped_json_as_its_text(tmp_path):
    # Captured (capture-basic, the write's permission request): rawInput and its diff.
    card = phone_card(
        tmp_path,
        {
            "value": "edit",
            "raw": {"path": "hello.txt", "content": "hello from the lab\n"},
            "content": [
                {
                    "type": "diff",
                    "path": "C:\\oc2lab\\work-basic\\hello.txt",
                    "oldText": None,
                    "newText": "hello from the lab\n",
                }
            ],
        },
    )
    assert card["changes"] == [
        {
            "path": "C:\\oc2lab\\work-basic\\hello.txt",
            "oldText": None,
            "newText": "hello from the lab\n",
        }
    ]
    # The exact request folds away under Technical details; its text is not the card's line.
    assert card["technical"] is True
    assert json.loads(card["text"])["path"] == "hello.txt"


def test_a_patch_shows_its_text_as_written_not_as_escaped_json(tmp_path):
    # SYNTHETIC patch text (the 2.x patch edit's shape: patchText and the file it names).
    patch = "*** Begin Patch\n*** Update File: src/app.js\n@@\n-color: red\n+color: blue\n*** End Patch\n"
    card = phone_card(
        tmp_path,
        {"value": "edit", "raw": {"patchText": patch, "path": "src/app.js"}},
    )
    assert card["technical"] is False
    assert card["text"].startswith("src/app.js\n\n*** Begin Patch")
    assert "-color: red" in card["text"] and "\\n" not in card["text"]  # Lines, not escapes.
