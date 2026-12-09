"""B1159-22: a failed manual check keeps Restart for an installed update that is fully downloaded.

A fixture-only update channel: no installer is executed and no network is used.
"""

import pytest

from bot_shell import updates
from tests.security.test_updates_installer import SETUP, packaged, with_installer


async def test_a_failed_recheck_keeps_restart_for_a_fully_downloaded_update(tmp_path, monkeypatch):
    key, channel, updater, home = packaged(tmp_path)
    manifest = with_installer(channel, key)
    assert (await updater.check())["state"] == "available"
    assert (await updater.download())["restart"] is True
    target = home / "updates" / manifest["installer"]["name"]
    before = target.read_bytes()
    assert before == SETUP
    real_transport = updates.transport_for

    class Unreachable(updates.FolderTransport):
        async def fetch(self, name, limit):
            raise updates.UpdateUnreachable("Fixture update source is temporarily unreachable")

        async def stream(self, *args, **kwargs):
            pytest.fail("The already verified local installer needs no transfer")

    monkeypatch.setattr(updates, "transport_for", lambda channel: Unreachable(None))
    status = await updater.check()
    assert status["state"] == "ready" and status["restart"] is True
    assert status["update"]["version"] == manifest["version"] and updater._installer_whole(manifest["installer"])
    assert target.read_bytes() == before
    monkeypatch.setattr(updates, "transport_for", real_transport)
    again = await updater.check()
    assert again["state"] == "ready" and again["restart"] is True
    assert target.read_bytes() == before
