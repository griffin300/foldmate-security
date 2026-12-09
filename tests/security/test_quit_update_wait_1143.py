"""bugs-1143: "Restart when it finishes", then Quit. Quit stops the running work, so the update's wait saw the
work end within one poll and started the installer while the host was still stopping; the installer then
installed and opened Foldmate again, after the person had quit it. During a quit the wait now reads as busy
(nothing restarts), and the lifespan's close ends the wait as before (Checker.stop).

Synthetic profile, no update channel: the busy probe web.py hands the updater is read directly."""

from __future__ import annotations

import asyncio

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell import updates_web
from bot_shell.secure_store import EncryptedStore
from bot_shell.web import create_app


def test_the_update_wait_reads_a_quit_as_busy(tmp_path, monkeypatch):
    from local_llama import runtime as local_runtime

    monkeypatch.setattr(local_runtime, "ROOT", tmp_path / "install")  # No update channel.
    handed = {}
    real = updates_web.install

    def install(*args, **kwargs):
        handed["busy"] = kwargs["busy"]
        return real(*args, **kwargs)

    monkeypatch.setattr(updates_web, "install", install)
    store = EncryptedStore(tmp_path / "u.enc", AESGCM.generate_key(bit_length=256))
    try:
        app = create_app(store, "key", updates_home=tmp_path / "home")
        busy = handed["busy"]
        assert asyncio.run(busy()) is False  # Nothing runs: a restart may go ahead.
        app.state.lifecycle.closing = True  # Quit has begun (Lifecycle.begin_lock).
        assert asyncio.run(busy()) is True  # The wait holds; nothing restarts during the quit.
    finally:
        store.close()
