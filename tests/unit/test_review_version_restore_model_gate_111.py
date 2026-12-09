"""Restoring saved reply text is local storage work; model readiness is exercised without a model."""

import asyncio
import json

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell import chat_web
from bot_shell.secure_store import EncryptedStore
from bot_shell.store import StateError
from tests.unit.review_chat_action_harness_111 import actions


@pytest.mark.parametrize(
    "case", ["restore_model_unloaded", "restore_loaded_control", "regenerate_unloaded_control"]
)
def test_saved_reply_can_be_restored_without_starting_a_model(tmp_path, case):
    store = EncryptedStore(
        tmp_path / "synthetic-version-gate.enc", AESGCM.generate_key(bit_length=256)
    )
    try:
        bot = store.create_bot("Version fixture", "", None, set())
        thread = store.create_thread(bot, "Synthetic versions", "Synthetic")
        user = store.append(thread, "user", {"text": "Original question"})
        store.append(thread, "assistant", {"text": "Earlier saved answer"})
        chat_web.keep_version(store, thread, user, store.last_turn(thread)[1])
        store.redo_turn(thread, user)
        store.append(thread, "assistant", {"text": "Current answer"})
        before = store.events(thread)
        saved = chat_web.saved_versions(store, thread)
        data = {"event": user, "index": 0, "created": saved["versions"][0]["created"]}
        local = actions(store, data, loaded=case == "restore_loaded_control")
        refusal = None
        returned = None
        try:
            returned = (
                local.generate(thread, user)
                if case == "regenerate_unloaded_control"
                else asyncio.run(local.use_version(thread, None))
            )
        except StateError as exc:
            refusal = str(exc)
        after = store.events(thread)
        print(
            json.dumps(
                {
                    "case": case,
                    "refusal": refusal,
                    "returned": returned,
                    "texts": [row["body"].get("text") for row in after],
                    "starts": local.starts,
                }
            )
        )
        assert local.starts == []
        if case == "regenerate_unloaded_control":
            assert refusal and "No model is loaded" in refusal
            assert after == before and chat_web.saved_versions(store, thread) == saved
        else:
            assert refusal is None, (
                "Restoring an existing saved reply is wrongly blocked by inference model readiness"
            )
            assert [row["body"]["text"] for row in after] == [
                "Original question",
                "Earlier saved answer",
            ]
            assert chat_web.saved_versions(store, thread)["versions"][0]["text"] == "Current answer"
    finally:
        store.close()
