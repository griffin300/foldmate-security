"""Batch 241: the page asks for Foldmate's update routes only where they exist. /api/state's
capabilities.updates is true on the installed host (it passes updates_home), which serves
/api/updates, and false in any other build, which doesn't. A recovery-only start of the
installed host serves no update routes either, so it says false too (batch 243, Inspector's
241 note). Synthetic profile, no channel."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell.recovery import Profiles, Recovery
from bot_shell.secure_store import EncryptedStore
from bot_shell.web import ORIGIN, create_app
from tests.security.test_desktop_control import unlock


@pytest.mark.parametrize(
    ("installed", "recovery_only", "offered"),
    [(False, False, False), (True, False, True), (True, True, False)],
    ids=["other-build", "installed-host", "installed-recovery-only"],
)
def test_the_updates_capability_matches_the_routes(
    tmp_path, monkeypatch, installed, recovery_only, offered
):
    from local_llama import runtime as local_runtime

    monkeypatch.setattr(local_runtime, "ROOT", tmp_path / "install")  # No update channel.
    key = AESGCM.generate_key(bit_length=256)
    store = EncryptedStore(tmp_path / "u.enc", key)
    try:
        recovery = (
            Recovery(Profiles(tmp_path / "home"), store, key, recovery_only=True)
            if recovery_only
            else None
        )
        app = create_app(
            store,
            "key",
            updates_home=tmp_path / "home" if installed else None,
            recovery=recovery,
        )
        with TestClient(app, base_url=ORIGIN) as client:
            headers = unlock(client)
            state = client.get("/api/state", headers=headers).json()
            assert state["capabilities"]["recovery_only"] is recovery_only
            assert state["capabilities"]["updates"] is offered
            served = client.get("/api/updates", headers=headers)
            assert served.status_code == (200 if offered else 404)
    finally:
        store.close()
