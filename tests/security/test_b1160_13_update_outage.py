"""B1160-13 (1.1.61): a 502, 503 or 504 from the primary download server is an outage, not a refusal, so the bridge asks
GitHub the way it does for an unreachable server or a 404. Any other refusal still ends there. Synthetic HTTP only
(httpx.MockTransport, the Hosts fixture of test_update_web_1160); nothing reaches the internet."""

from __future__ import annotations

import pytest

from bot_shell import lockdown, updates
from tests.security.test_update_web_1160 import HUB_BYTES, SETUP, Hosts, ok, run


@pytest.fixture(autouse=True)
def no_lockdown():
    lockdown._active = False
    yield
    lockdown._active = False  # Process-wide state: never leak into another test.


@pytest.mark.parametrize("status", (502, 503, 504))
def test_an_outage_on_the_download_server_falls_back_to_github(status):
    hosts = Hosts(web={"stable/manifest.json": (status, b"", {})}, hub={"manifest.json": ok(b"[]")})
    assert run(hosts.bridge().fetch("manifest.json", 64 * 1024)) == b"[]"
    assert hosts.asked("dl.foldmate.app") and hosts.asked("github.com")


@pytest.mark.parametrize("status", (502, 503, 504))
def test_an_outage_on_the_installer_falls_back_to_github(tmp_path, status):
    hosts = Hosts(web={f"releases/v1.1.60/{SETUP}": (status, b"", {})}, hub={f"v1.1.60/{SETUP}": ok(HUB_BYTES)})
    target = tmp_path / "setup.part"
    run(hosts.bridge().stream(SETUP, target, len(HUB_BYTES)))
    assert target.read_bytes() == HUB_BYTES and hosts.asked("github.com")


@pytest.mark.parametrize("status", (502, 503, 504))
def test_when_both_hosts_are_down_the_words_say_nothing_was_downloaded(status):
    hosts = Hosts(
        web={"stable/manifest.json": (status, b"", {})},
        hub={"manifest.json": (status, b"", {})},
    )
    with pytest.raises(updates.UpdateUnreachable) as error:
        run(hosts.bridge().fetch("manifest.json", 64 * 1024))
    assert "foldmate.app" in str(error.value) and "nothing was downloaded" in str(error.value)
    assert hosts.asked("github.com")


@pytest.mark.parametrize("status", (502, 503, 504))
def test_an_outage_on_github_alone_is_unreachable_not_a_refusal(status):
    hosts = Hosts(hub={"manifest.json": (status, b"", {})})
    with pytest.raises(updates.UpdateUnreachable, match="GitHub couldn't be reached"):
        run(updates.DirectTransport(client=hosts.client).fetch("manifest.json", 64 * 1024))


@pytest.mark.parametrize("status", (403, 500))
def test_any_other_refusal_still_ends_there_and_github_is_not_asked(status):
    hosts = Hosts(web={"stable/manifest.json": (status, b"", {})}, hub={"manifest.json": ok(b"[]")})
    with pytest.raises(updates.UpdateError) as error:
        run(hosts.bridge().fetch("manifest.json", 64 * 1024))
    assert not isinstance(error.value, (updates.UpdateUnreachable, updates.UpdateMissing))
    assert not hosts.asked("github.com")
