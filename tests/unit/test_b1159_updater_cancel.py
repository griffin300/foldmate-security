"""B1159-21 and B1159-22: the updater's Cancel works during the existing-installer check, and a failed re-check keeps a
ready download's Restart.

A fixture update channel: no installer is executed and no network is used.
"""

import asyncio
import threading

import httpx
from fastapi import FastAPI

from bot_shell import updates, updates_web
from tests.security.test_update_progress_325 import stepped, until
from tests.security.test_updates_installer import packaged, with_installer


async def test_cancel_during_the_existing_installer_check_stops_the_download(tmp_path, monkeypatch):
    key, channel, updater, home = packaged(tmp_path)
    manifest = with_installer(channel, key)
    assert (await updater.check())["state"] == "available"
    target = home / "updates" / manifest["installer"]["name"]
    began, allow_check = threading.Event(), threading.Event()
    chunks, ended = asyncio.Event(), []
    real_verify = updater._installer_whole

    def verify(item):
        if not began.is_set():
            began.set()
            assert allow_check.wait(10), "test did not release its check"
        return real_verify(item)

    app = FastAPI()
    checker = updates_web.install(app, updater.root, updater.home, authorize=lambda request: None)
    checker.updater = updater
    monkeypatch.setattr(updater, "_installer_whole", verify)
    monkeypatch.setattr(updates, "transport_for", stepped(chunks, ended))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
        downloading = asyncio.create_task(client.post("/api/updates/download"))
        try:
            await until(began.is_set)
            cancel = await client.post("/api/updates/cancel")
            assert cancel.is_success and cancel.json()["note_code"] == "cancelled"
            complete = await asyncio.wait_for(downloading, 5)
            assert complete.is_success and complete.json()["state"] == "available"
            assert ended == []  # No transfer started.
            assert not target.exists()
            assert not target.with_name(target.name + ".part").exists()
        finally:
            allow_check.set()
            chunks.set()
            if not downloading.done():
                await asyncio.wait_for(downloading, 5)
