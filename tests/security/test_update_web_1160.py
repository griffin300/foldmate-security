"""WEBCHANNEL (1.1.60, the bridge; bot_shell/updates.py): the update channel kind "web" asks Foldmate's own download
server, dl.foldmate.app, first and GitHub second, and trusts neither (the signature, sizes and sha256 are checked as
before). Synthetic HTTP only (httpx.MockTransport); nothing reaches the internet."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from bot_shell import lockdown, updates

SETUP = "Foldmate-Setup-1.1.60.exe"
WEB_BYTES = b"W" * 200
HUB_BYTES = b"G" * 200


@pytest.fixture(autouse=True)
def no_lockdown():
    lockdown._active = False
    yield
    lockdown._active = False  # Process-wide state: never leak into another test.


class Hosts:
    """Both hosts in one handler: each answer chosen per host, every request recorded."""

    def __init__(self, web=None, hub=None):
        self.web, self.hub = web or {}, hub or {}
        self.seen: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.seen.append(url)
        answers = self.web if request.url.host == updates.WEB_HOST else self.hub
        for part, answer in answers.items():
            if url.endswith(part):
                if isinstance(answer, Exception):
                    raise answer
                status, body, headers = answer
                return httpx.Response(status, stream=httpx.ByteStream(body), headers=headers)
        if request.url.host == updates.WEB_HOST:
            return httpx.Response(404)
        return httpx.Response(404)

    def client(self):
        return httpx.AsyncClient(transport=httpx.MockTransport(self), follow_redirects=False)

    def bridge(self):
        return updates.FallbackTransport(
            (updates.WebTransport(client=self.client), updates.DirectTransport(client=self.client))
        )

    def asked(self, host):
        return [url for url in self.seen if f"//{host}/" in url]


def ok(body, **headers):
    return 200, body, {"content-length": str(len(body))} | headers


def run(coro):
    return asyncio.run(coro)


# ---- Where each file is on the download server ------------------------------------------------------------------
def test_each_file_has_one_fixed_place_on_the_download_server_with_githubs_caps():
    assert updates.web_file("manifest.json", None) == ("https://dl.foldmate.app/stable/manifest.json", 64 * 1024)
    assert updates.web_file("manifest.json.sig", None)[0] == "https://dl.foldmate.app/stable/manifest.json.sig"
    assert updates.web_file("beta-manifest.json", None)[0] == "https://dl.foldmate.app/beta/manifest.json"
    assert updates.web_file(SETUP, 950_000_000) == (f"https://dl.foldmate.app/releases/v1.1.60/{SETUP}", 950_000_000)
    delta = "foldmate-1.1.60-from-0123456789abcdef.delta"
    assert updates.web_file(delta, 1000)[0] == f"https://dl.foldmate.app/releases/v1.1.60/{delta}"
    for name, size in (("notes.txt", None), ("manifest.json", 10), (SETUP, None), (SETUP, 10), ("../x.exe", 100)):
        with pytest.raises(updates.UpdateError):
            updates.web_file(name, size)


@pytest.mark.parametrize(
    "url",
    [
        "http://dl.foldmate.app/stable/manifest.json",
        "https://foldmate.app/stable/manifest.json",
        "https://dl.foldmate.app.example.com/stable/manifest.json",
        "https://dl.foldmate.app:8443/stable/manifest.json",
        "https://user@dl.foldmate.app/stable/manifest.json",
        "https://dl.foldmate.app/stable/manifest.json?x=1",
        "https://dl.foldmate.app/stable/manifest.json#a",
        "https://dl.foldmate.app/releases/v1.1.60/%2e%2e/x.exe",
        "https://dl.foldmate.app/releases/v1.1.60/.hidden",
        "https://dl.foldmate.app/admin/manifest.json",
        "https://dl.foldmate.app/releases/latest/x.exe",
    ],
)
def test_only_the_download_servers_own_paths_are_accepted(url):
    with pytest.raises(updates.UpdateError):
        updates.web_safe_url(url)


def test_the_download_servers_own_paths_pass():
    for name, size in (("manifest.json", None), ("beta-manifest.json.sig", None), (SETUP, 100)):
        url, _ = updates.web_file(name, size)
        assert updates.web_safe_url(url) == url


# ---- The download server alone ------------------------------------------------------------------------------------
def test_the_server_is_read_and_its_redirects_404s_and_compression_are_not_trusted():
    hosts = Hosts(web={"stable/manifest.json": ok(b"{}")})
    web = updates.WebTransport(client=hosts.client)
    assert run(web.fetch("manifest.json", 64 * 1024)) == b"{}"
    hosts.web = {"stable/manifest.json": (302, b"", {"location": "https://dl.foldmate.app/beta/manifest.json"})}
    with pytest.raises(updates.UpdateError, match="redirect"):
        run(web.fetch("manifest.json", 64 * 1024))
    hosts.web = {}
    with pytest.raises(updates.UpdateMissing):
        run(web.fetch("manifest.json", 64 * 1024))
    hosts.web = {"stable/manifest.json": ok(b"{}", **{"content-encoding": "gzip"})}
    with pytest.raises(updates.UpdateError, match="Compressed"):
        run(web.fetch("manifest.json", 64 * 1024))
    hosts.web = {"stable/manifest.json": httpx.ConnectError("synthetic")}
    with pytest.raises(updates.UpdateUnreachable, match="download server"):
        run(web.fetch("manifest.json", 64 * 1024))


# ---- The bridge: the server first, GitHub second ------------------------------------------------------------------
def test_the_server_answers_and_github_is_never_asked():
    hosts = Hosts(web={"stable/manifest.json": ok(b"{}")}, hub={"manifest.json": ok(b"[]")})
    assert run(hosts.bridge().fetch("manifest.json", 64 * 1024)) == b"{}"
    assert not hosts.asked("github.com")


@pytest.mark.parametrize("web", [None, httpx.ConnectError("synthetic")])
def test_github_is_asked_when_the_server_lacks_the_file_or_cannot_be_reached(web):
    hosts = Hosts(web={} if web is None else {"stable/manifest.json": web}, hub={"manifest.json": ok(b"[]")})
    assert run(hosts.bridge().fetch("manifest.json", 64 * 1024)) == b"[]"
    assert hosts.asked("dl.foldmate.app") and hosts.asked("github.com")


def test_any_other_refusal_ends_there_and_github_is_not_asked():
    hosts = Hosts(
        web={"stable/manifest.json": (302, b"", {"location": "https://elsewhere.example/x"})},
        hub={"manifest.json": ok(b"[]")},
    )
    with pytest.raises(updates.UpdateError, match="redirect"):
        run(hosts.bridge().fetch("manifest.json", 64 * 1024))
    assert not hosts.asked("github.com")


def test_a_signature_comes_from_the_host_its_manifest_came_from():
    hosts = Hosts(
        web={"stable/manifest.json.sig": ok(b"S" * 64)},  # The server has a signature but not the manifest.
        hub={"latest/download/manifest.json": ok(b"[]"), "latest/download/manifest.json.sig": ok(b"T" * 64)},
    )
    bridge = hosts.bridge()
    assert run(bridge.fetch("manifest.json", 64 * 1024)) == b"[]"
    assert run(bridge.fetch("manifest.json.sig", 512)) == b"T" * 64  # GitHub's, never the server's.
    assert not [url for url in hosts.asked("dl.foldmate.app") if url.endswith(".sig")]
    # And the other way: the server's manifest, then the server unreachable for its signature: GitHub isn't asked.
    hosts = Hosts(
        web={"stable/manifest.json": ok(b"{}"), "stable/manifest.json.sig": httpx.ConnectError("synthetic")},
        hub={"latest/download/manifest.json.sig": ok(b"T" * 64)},
    )
    bridge = hosts.bridge()
    run(bridge.fetch("manifest.json", 64 * 1024))
    with pytest.raises(updates.UpdateUnreachable):
        run(bridge.fetch("manifest.json.sig", 512))
    assert not hosts.asked("github.com")


def test_when_every_host_fails_the_words_name_foldmate_app():
    hosts = Hosts(web={"stable/manifest.json": httpx.ConnectError("x")}, hub={"manifest.json": httpx.ConnectError("y")})
    with pytest.raises(updates.UpdateUnreachable) as unreachable:
        run(hosts.bridge().fetch("manifest.json", 64 * 1024))
    assert "foldmate.app" in str(unreachable.value)
    with pytest.raises(updates.UpdateMissing) as missing:
        run(Hosts().bridge().fetch("manifest.json", 64 * 1024))
    assert "foldmate.app" in str(missing.value)


def test_an_installer_streams_from_github_when_the_server_lacks_it(tmp_path):
    hosts = Hosts(web={}, hub={f"v1.1.60/{SETUP}": ok(HUB_BYTES)})
    target = tmp_path / "setup.part"
    seen = []
    run(hosts.bridge().stream(SETUP, target, len(HUB_BYTES), seen.append))
    assert target.read_bytes() == HUB_BYTES and seen[-1] == len(HUB_BYTES)
    hosts = Hosts(web={f"releases/v1.1.60/{SETUP}": ok(WEB_BYTES)}, hub={f"v1.1.60/{SETUP}": ok(HUB_BYTES)})
    run(hosts.bridge().stream(SETUP, target, len(WEB_BYTES)))
    assert target.read_bytes() == WEB_BYTES and not hosts.asked("github.com")


def test_lockdown_stops_the_bridge_before_any_request():
    hosts = Hosts(web={"stable/manifest.json": ok(b"{}")})
    lockdown._active = True
    with pytest.raises(lockdown.LockdownError):
        run(hosts.bridge().fetch("manifest.json", 64 * 1024))
    with pytest.raises(lockdown.LockdownError):
        updates.transport_for({"kind": "web"})
    assert hosts.seen == []


# ---- The channel file ---------------------------------------------------------------------------------------------
def test_a_web_channel_is_the_server_then_github(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "update-channel.json").write_text('{"kind": "web", "public_keys": []}', encoding="utf-8")
    channel = updates.load_channel(tmp_path)
    assert channel["kind"] == "web"
    transport = updates.transport_for(channel)
    assert isinstance(transport, updates.FallbackTransport)
    assert [type(source) for source in transport.sources] == [updates.WebTransport, updates.DirectTransport]
    assert updates.transport_for({"kind": "direct"}).__class__ is updates.DirectTransport  # Unchanged.
