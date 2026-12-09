"""Foldmate's hosted update channel (batch 322): an installed Foldmate finds a signed release in
the pinned GitHub repository and downloads it only through the Tor relay. The relay
(app/model_hub/foldmate_releases.py, the update-file route) asks for four file shapes with their
caps, follows only GitHub's reviewed hosts, and is trusted for nothing: the host
(bot_shell/updates.py's RelayTransport) still checks the signature, sizes and sha256.
Synthetic HTTP only (httpx.MockTransport for GitHub, respx for the loopback relay, a TestClient
for the real route); synthetic keys and files. Nothing reaches the network or runs."""

from __future__ import annotations

import asyncio
import base64
import gzip
import hashlib
import json

import httpx
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.config import Settings
from app.dashboard.routes import _require_same_origin_loopback_request
from app.model_hub import foldmate_releases as hosted
from app.model_hub import gateway
from app.model_hub.protocol import HubError
from bot_shell import lockdown, model_hub_client, updates
from tests.fixtures.llama_release_fixture import respond
from tests.security.test_updates import raw_public

# What ships, read before any test pins its own (the fixture below).
SHIPPED = hosted.REPOSITORY
REPO = "foldmate-friend/foldmate-releases"
RELAY = "http://127.0.0.1:8088"
ROUTE = RELAY + "/admin/model-hub/update-file"
VERSION = "2026.10.15"
SETUP_NAME = "Foldmate-Setup-2026.10.15.exe"
SETUP = b"MZ synthetic Foldmate setup; never run " * 512
CAPABILITY = {
    "capability": "synthetic-capability-12345678901234567890",
    "transport": "tor-only",
    "direct_fallback": False,
    "account_used": False,
}


@pytest.fixture(autouse=True)
def pinned(monkeypatch):
    monkeypatch.setattr(hosted, "REPOSITORY", REPO)
    lockdown._active = False
    yield
    lockdown._active = False  # Process-wide state: never leak into another test.
    lockdown._listeners.clear()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def release_files(key: Ed25519PrivateKey, setup: bytes = SETUP, **installer) -> dict[str, bytes]:
    """A signed release for installed copies: the manifest, its signature and the installer."""
    entry = {"name": SETUP_NAME, "size": len(setup), "sha256": sha(setup)} | installer
    manifest = {
        "format": 1,
        "product": "foldmate",
        "version": VERSION,
        "released": "2026-10-15",
        "summary": "Updates through the hosted channel.",
        "notes": ["Downloaded through Tor only."],
        "package": {"name": "foldmate-2026.10.15.zip", "size": 4096, "sha256": "0" * 64},
        "installer": entry,
    }
    raw = json.dumps(manifest).encode()
    return {
        "manifest.json": raw,
        "manifest.json.sig": base64.b64encode(key.sign(raw)),
        SETUP_NAME: setup,
    }


class GitHub:
    """The pinned repository: latest/download/<file> goes to the latest tag, a tagged file to
    GitHub's asset host, as github.com does. Records every URL asked for."""

    def __init__(self, files: dict[str, bytes], tag: str = "v2026.10.15") -> None:
        self.files, self.tag, self.seen = files, tag, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(str(request.url))
        assert "cookie" not in request.headers and "authorization" not in request.headers
        url = request.url
        latest, tagged = f"/{REPO}/releases/latest/download/", f"/{REPO}/releases/download/"
        if url.host == "github.com" and url.path.startswith(latest):
            name = url.path[len(latest) :]
            return httpx.Response(302, headers={"location": f"{tagged}{self.tag}/{name}"})
        if url.host == "github.com" and url.path.startswith(tagged):
            tag, _, name = url.path[len(tagged) :].partition("/")
            if tag == self.tag and name in self.files:
                location = f"https://release-assets.githubusercontent.com/{name}?sp=r&sig=synthetic"
                return httpx.Response(302, headers={"location": location})
            return httpx.Response(404)
        if url.host == "release-assets.githubusercontent.com" and url.path[1:] in self.files:
            data = self.files[url.path[1:]]
            return httpx.Response(
                200, stream=httpx.ByteStream(data), headers={"content-length": str(len(data))}
            )
        return httpx.Response(404)

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self), follow_redirects=False)


async def fetch(handler, data) -> bytes:
    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False) as http,
        hosted.download(http, data) as response,
    ):
        return b"".join([chunk async for chunk in hosted.bounded(response, data)])


def relay_app() -> FastAPI:
    app = FastAPI()
    app.include_router(
        gateway.create_model_hub_router(Settings(), _require_same_origin_loopback_request)
    )
    return app


# ---- The relay: what it may ask for, and where it may go ----
def test_only_four_file_shapes_with_their_caps_are_asked_for():
    base = "https://github.com/foldmate-friend/foldmate-releases/releases/"
    assert hosted.file_request({"name": "manifest.json"}) == {
        "name": "manifest.json",
        "url": base + "latest/download/manifest.json",
        "size": None,
        "limit": 65536,
    }
    assert hosted.file_request({"name": "manifest.json.sig"})["limit"] == 512
    package = hosted.file_request({"name": "foldmate-2026.10.15.zip", "size": 536870912})
    assert package["url"] == base + "download/v2026.10.15/foldmate-2026.10.15.zip"
    # The 1.34 GB installer of 2026-10-11 fits; GitHub's 2 GiB asset limit doesn't.
    setup = hosted.file_request({"name": "Foldmate-Setup-2026.10.15.1.exe", "size": 1_340_000_000})
    assert setup["url"] == base + "download/v2026.10.15.1/Foldmate-Setup-2026.10.15.1.exe"
    assert setup["size"] == setup["limit"] == 1_340_000_000
    assert hosted.file_request({"name": SETUP_NAME, "size": 2147483647})["size"] == 2147483647
    for bad in (
        {"name": SETUP_NAME, "size": 2147483648},
        {"name": "foldmate-2026.10.15.zip", "size": 536870913},
        {"name": SETUP_NAME, "size": 63},
        {"name": SETUP_NAME, "size": "1000"},
        {"name": SETUP_NAME, "size": True},
        {"name": SETUP_NAME},
        {"name": "manifest.json", "size": 100},
        {"name": "manifest.json", "tag": "v2026.10.15"},
        {"name": "../manifest.json"},
        {"name": "manifest.json.bak"},
        {"name": "Foldmate-Setup-2026.10.15.msi", "size": 1000},
        {"name": "foldmate-latest.zip", "size": 1000},
        {"name": "Foldmate-Setup-26.10.15.exe", "size": 1000},
        {"name": "foldmate-2026.10.15.zip?x=1", "size": 1000},
        {"name": 7},
        ["manifest.json"],
        "manifest.json",
    ):
        with pytest.raises(HubError):
            hosted.file_request(bad)


@pytest.mark.parametrize(
    "repository",
    [
        "",
        "-friend/foldmate-releases",
        "friend-/foldmate-releases",
        "fold--friend/foldmate-releases",
        "friend/other-repo",
        "friend/foldmate-releases/extra",
        "a" * 40 + "/foldmate-releases",
    ],
)
def test_nothing_is_asked_for_until_the_repository_is_set(monkeypatch, repository):
    monkeypatch.setattr(hosted, "REPOSITORY", repository)
    for data in ({"name": "manifest.json"}, {"name": SETUP_NAME, "size": 1000}):
        with pytest.raises(HubError, match="no release repository yet"):
            hosted.file_request(data)


async def test_redirects_stay_on_this_repository_and_githubs_asset_hosts():
    files = {"manifest.json": b'{"synthetic": 1}'}
    github = GitHub(files)
    assert await fetch(github, {"name": "manifest.json"}) == files["manifest.json"]
    assert github.seen == [
        "https://github.com/foldmate-friend/foldmate-releases/releases/latest/download/manifest.json",
        "https://github.com/foldmate-friend/foldmate-releases/releases/download/v2026.10.15/manifest.json",
        "https://release-assets.githubusercontent.com/manifest.json?sp=r&sig=synthetic",
    ]
    for location in (
        "https://github.com/someone-else/foldmate-releases/releases/download/v1/manifest.json",
        "https://github.com/foldmate-friend/foldmate-releases/archive/refs/tags/v1.zip",
        "https://github.com/foldmate-friend/foldmate-releases/releases/download/v1/manifest.json?x=1",
        "https://github.com/foldmate-friend/foldmate-releases/releases/download/%2e%2e/x",
        "https://github.com/foldmate-friend/foldmate-releases/releases/download/./manifest.json",
        "https://evil.example/manifest.json",
        "http://release-assets.githubusercontent.com/manifest.json",
        "https://release-assets.githubusercontent.com:8443/manifest.json",
        "https://user:pw@release-assets.githubusercontent.com/manifest.json",
        "https://objects.githubusercontent.com.evil.example/manifest.json",
    ):

        def bounce(request, location=location):
            return httpx.Response(302, headers={"location": location})

        with pytest.raises(HubError, match="redirected outside the reviewed GitHub hosts"):
            await fetch(bounce, {"name": "manifest.json"})
    # GitHub treats an owner's name without case: its own redirect may change the case.
    seen = []

    def canonical(request):
        seen.append(request.url.path)
        if len(seen) == 1:
            path = "/Foldmate-Friend/foldmate-releases/releases/download/v1/manifest.json"
            return httpx.Response(302, headers={"location": path})
        return httpx.Response(200, stream=httpx.ByteStream(b"{}"))

    assert await fetch(canonical, {"name": "manifest.json"}) == b"{}"

    def loop(request):
        return httpx.Response(302, headers={"location": str(request.url)})

    with pytest.raises(HubError, match="too many times"):
        await fetch(loop, {"name": "manifest.json"})


async def test_sizes_are_exact_for_release_files_and_capped_for_the_manifest():
    def serving(body: bytes, status: int = 200, **headers):
        def handler(request):
            return httpx.Response(status, stream=httpx.ByteStream(body), headers=headers)

        return handler

    sized = {"name": SETUP_NAME, "size": 100}
    assert await fetch(serving(b"x" * 100), sized) == b"x" * 100
    with pytest.raises(HubError, match="ended early"):
        await fetch(serving(b"x" * 99), sized)
    with pytest.raises(HubError, match="larger than its release says"):
        await fetch(serving(b"x" * 101), sized)
    for length in ("99", "101", "1e2", "-1"):
        with pytest.raises(HubError, match="size doesn't match"):
            await fetch(serving(b"x" * 100, **{"content-length": length}), sized)
    with pytest.raises(HubError, match="Compressed"):
        await fetch(serving(b"x" * 100, **{"content-encoding": "gzip"}), sized)
    manifest = {"name": "manifest.json"}
    assert await fetch(serving(b"m" * 65536), manifest) == b"m" * 65536
    with pytest.raises(HubError, match="larger than its release says"):
        await fetch(serving(b"m" * 65537), manifest)
    with pytest.raises(HubError, match="size doesn't match"):
        await fetch(serving(b"m", **{"content-length": "65537"}), manifest)
    with pytest.raises(HubError, match="no published release yet"):
        await fetch(serving(b"", 404), manifest)
    with pytest.raises(HubError, match="no such release file yet"):
        await fetch(serving(b"", 404), sized)
    with pytest.raises(HubError, match="not accepted"):
        await fetch(serving(b"", 500), manifest)


# ---- The route ----
def test_the_route_serves_release_files_through_tor_only_with_its_capability(monkeypatch):
    key = Ed25519PrivateKey.generate()
    files = release_files(key)
    github = GitHub(files)
    monkeypatch.setattr(gateway, "remote_client", github.client)
    with TestClient(relay_app(), base_url=RELAY) as client:
        offered = client.get("/admin/model-hub/capability", headers={"Origin": RELAY}).json()
        assert "updates" in offered["features"]
        anonymous = client.post(
            "/admin/model-hub/update-file",
            headers={"Origin": RELAY},
            json={"name": "manifest.json"},
        )
        assert anonymous.status_code == 403 and github.seen == []
        headers = {"Origin": RELAY, "X-Model-Hub-Capability": offered["capability"]}
        manifest = client.post(
            "/admin/model-hub/update-file", headers=headers, json={"name": "manifest.json"}
        )
        assert manifest.status_code == 200 and manifest.content == files["manifest.json"]
        assert manifest.headers["x-model-transport"] == "tor-only"
        assert "x-model-expected-bytes" not in manifest.headers
        setup = client.post(
            "/admin/model-hub/update-file",
            headers=headers,
            json={"name": SETUP_NAME, "size": len(SETUP)},
        )
        assert setup.status_code == 200 and setup.content == SETUP
        assert setup.headers["x-model-expected-bytes"] == str(len(SETUP))
        assert setup.headers["cache-control"] == "no-store"
        refused = client.post(
            "/admin/model-hub/update-file", headers=headers, json={"name": "evil.exe", "size": 100}
        )
        assert (
            refused.status_code == 409 and refused.json()["detail"] == "Invalid update file request"
        )
        missing = client.post(
            "/admin/model-hub/update-file",
            headers=headers,
            json={"name": "Foldmate-Setup-2026.11.01.exe", "size": 1000},
        )
        assert missing.status_code == 409 and "no such release file yet" in missing.json()["detail"]
        monkeypatch.setattr(hosted, "REPOSITORY", "")
        unset = client.post(
            "/admin/model-hub/update-file", headers=headers, json={"name": "manifest.json"}
        )
        assert unset.status_code == 409 and "no release repository yet" in unset.json()["detail"]
    assert all(
        url.startswith(
            (
                "https://github.com/foldmate-friend/foldmate-releases/releases/",
                "https://release-assets.githubusercontent.com/",
            )
        )
        for url in github.seen
    )


def test_the_route_says_tor_failed_shares_the_download_slot_and_ends_short(monkeypatch):
    def broken(request):
        raise httpx.ConnectError("synthetic Tor failure")

    monkeypatch.setattr(
        gateway, "remote_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(broken))
    )
    with TestClient(relay_app(), base_url=RELAY) as client:
        offered = client.get("/admin/model-hub/capability", headers={"Origin": RELAY}).json()
        headers = {"Origin": RELAY, "X-Model-Hub-Capability": offered["capability"]}
        failed = client.post(
            "/admin/model-hub/update-file", headers=headers, json={"name": "manifest.json"}
        )
        assert failed.status_code == 502
        assert failed.json()["detail"] == (
            "The update file couldn't be fetched through Tor; no direct fallback or retry"
        )

    class Busy:  # Another model, engine or update file is downloading.
        def locked(self) -> bool:
            return True

    with monkeypatch.context() as busy:
        busy.setattr(gateway.asyncio, "Lock", Busy)
        app = relay_app()
    with TestClient(app, base_url=RELAY) as client:
        offered = client.get("/admin/model-hub/capability", headers={"Origin": RELAY}).json()
        headers = {"Origin": RELAY, "X-Model-Hub-Capability": offered["capability"]}
        held = client.post(
            "/admin/model-hub/update-file", headers=headers, json={"name": "manifest.json"}
        )
        assert held.status_code == 409
        assert held.json()["detail"] == "Another download is running; check for updates again soon"

    def short(request):  # Says nothing of its size, then sends one byte too few.
        return httpx.Response(200, stream=httpx.ByteStream(SETUP[:-1]))

    monkeypatch.setattr(
        gateway, "remote_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(short))
    )
    with TestClient(relay_app(), base_url=RELAY) as client:
        offered = client.get("/admin/model-hub/capability", headers={"Origin": RELAY}).json()
        headers = {"Origin": RELAY, "X-Model-Hub-Capability": offered["capability"]}
        cut = client.post(
            "/admin/model-hub/update-file",
            headers=headers,
            json={"name": SETUP_NAME, "size": len(SETUP)},
        )
        # Short on purpose (the exact size is promised in its header): the host refuses it.
        assert cut.headers["x-model-expected-bytes"] == str(len(SETUP))
        assert len(cut.content) < len(SETUP)


def test_the_shipped_repository_is_the_users_own():
    # Pinned by its SHA-256, so the owner's handle isn't written in the tests (1.1.64).
    assert hashlib.sha256(SHIPPED.encode()).hexdigest() == "e75d14bdf68b51dd6f89ce488d2da976a0c1c1c5dc48871fc4744343bba88d3b"
    assert hosted.OWNER_AND_NAME.fullmatch(SHIPPED)


def test_an_update_file_holds_the_shared_download_slot_while_it_streams(monkeypatch):
    """The slot keeps a 1.34 GB update and a model, engine or dictation download from sharing
    Tor at once: held for the whole stream, let go after (Inspector's 322 S1)."""
    made: list[asyncio.Lock] = []
    real = asyncio.Lock

    def recorded() -> asyncio.Lock:
        lock = real()
        made.append(lock)
        return lock

    held: list[tuple[bool, bool]] = []

    class Watched(httpx.AsyncByteStream):
        async def __aiter__(self):
            for start in range(0, len(SETUP), 4096):
                held.append((made[0].locked(), made[1].locked()))
                yield SETUP[start : start + 4096]

    def github(request):
        return httpx.Response(200, stream=Watched(), headers={"content-length": str(len(SETUP))})

    with monkeypatch.context() as patched:
        patched.setattr(gateway.asyncio, "Lock", recorded)
        app = relay_app()
    assert len(made) == 2  # download_lock, metadata_lock, in that order.
    monkeypatch.setattr(
        gateway, "remote_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(github))
    )
    with TestClient(app, base_url=RELAY) as client:
        offered = client.get("/admin/model-hub/capability", headers={"Origin": RELAY}).json()
        headers = {"Origin": RELAY, "X-Model-Hub-Capability": offered["capability"]}
        got = client.post(
            "/admin/model-hub/update-file",
            headers=headers,
            json={"name": SETUP_NAME, "size": len(SETUP)},
        )
        assert got.status_code == 200
        assert got.content == SETUP
    assert len(held) == -(-len(SETUP) // 4096)
    assert held == [(True, False)] * len(held)  # The download slot, every chunk; not lookups'.
    assert not made[0].locked() and not made[1].locked()


# ---- The host's transport ----
def relay_answers(files: dict[str, bytes], *, features=("updates",), headers=None):
    """A stub relay: the capability, and the update route serving ``files`` by name."""
    respx.get(RELAY + "/admin/model-hub/capability").mock(
        return_value=respond(CAPABILITY | {"features": list(features)})
    )

    def serve(request):
        asked = json.loads(request.content)
        data = files[asked["name"]]
        sent = {"X-Model-Transport": "tor-only"}
        if "size" in asked:
            sent["X-Model-Expected-Bytes"] = str(asked["size"])
        return respond(data, headers=sent | (headers or {}))

    return respx.post(ROUTE).mock(side_effect=serve)


@respx.mock
async def test_an_older_relay_or_a_mac_says_so_and_asks_for_nothing(monkeypatch):
    route = relay_answers({}, features=("runtimes", "prism"))
    transport = updates.RelayTransport()
    with pytest.raises(updates.UpdateError, match="older than its update channel"):
        await transport.fetch("manifest.json", 65536)
    assert not route.called
    monkeypatch.setattr(model_hub_client, "PLATFORM", "darwin")
    calls = len(respx.calls)
    with pytest.raises(updates.UpdateError, match="On a Mac"):
        await transport.fetch("manifest.json", 65536)
    assert len(respx.calls) == calls


@respx.mock
async def test_the_host_believes_the_relay_only_as_far_as_its_checks(tmp_path):
    transport = updates.RelayTransport()
    route = relay_answers({"manifest.json": b"{}", SETUP_NAME: SETUP})
    assert await transport.fetch("manifest.json", 65536) == b"{}"
    target = tmp_path / (SETUP_NAME + ".part")
    await transport.stream(SETUP_NAME, target, len(SETUP))
    assert target.read_bytes() == SETUP
    assert json.loads(route.calls[-1].request.content) == {"name": SETUP_NAME, "size": len(SETUP)}
    unconfirmed = [
        ({"X-Model-Transport": "direct"}, b"{}"),
        ({"X-Model-Expected-Bytes": "2"}, b"{}"),  # A manifest has no promised size.
        # Really gzip: the stub's body is read as it's sent, so it must decode.
        ({"content-encoding": "gzip"}, gzip.compress(b"{}")),
    ]
    for wrong, body in unconfirmed:
        route.mock(return_value=respond(body, headers={"X-Model-Transport": "tor-only"} | wrong))
        with pytest.raises(updates.UpdateError, match="didn't confirm the update transfer"):
            await transport.fetch("manifest.json", 65536)
    route.mock(return_value=respond(b"s" * 513, headers={"X-Model-Transport": "tor-only"}))
    with pytest.raises(updates.UpdateError, match="larger than expected"):
        await transport.fetch("manifest.json.sig", 512)
    sized = {"X-Model-Transport": "tor-only", "X-Model-Expected-Bytes": str(len(SETUP))}
    for body, said in ((SETUP[:-1], "ended early"), (SETUP + b"x", "larger than its release")):
        route.mock(return_value=respond(body, headers=sized))
        with pytest.raises(updates.UpdateError, match=said):
            await transport.stream(SETUP_NAME, target, len(SETUP))
    route.mock(return_value=respond(SETUP, headers=sized | {"X-Model-Expected-Bytes": "1"}))
    with pytest.raises(updates.UpdateError, match="didn't confirm"):
        await transport.stream(SETUP_NAME, target, len(SETUP))
    # The relay's own words for a refusal or a Tor failure; never an upstream body.
    for status, detail in (
        (409, "Another download is running; check for updates again soon"),
        (502, "The update file couldn't be fetched through Tor; no direct fallback or retry"),
    ):
        route.mock(return_value=respond({"detail": detail}, status))
        with pytest.raises(updates.UpdateError) as said:
            await transport.fetch("manifest.json", 65536)
        assert str(said.value) == detail
    route.mock(return_value=respond(b"<html>upstream page</html>", 409))
    with pytest.raises(updates.UpdateError) as said:
        await transport.fetch("manifest.json", 65536)
    assert str(said.value) == "The Tor relay refused the update request; nothing was retried."
    assert all(call.request.url.host == "127.0.0.1" for call in respx.calls)


async def test_an_unreachable_relay_is_an_update_error_with_no_direct_try():
    with respx.mock(assert_all_called=False) as mocked:
        mocked.get(RELAY + "/admin/model-hub/capability").mock(
            side_effect=httpx.ConnectError("off")
        )
        with pytest.raises(updates.UpdateError, match="No direct connection was attempted"):
            await updates.RelayTransport().fetch("manifest.json", 65536)
        assert all(call.request.url.host == "127.0.0.1" for call in mocked.calls)


# ---- Lockdown ----
async def test_lockdown_refuses_the_relay_channel_before_anything_is_asked(tmp_path):
    assert isinstance(updates.transport_for({"kind": "relay"}), updates.RelayTransport)
    lockdown._active = True
    with pytest.raises(lockdown.LockdownError) as refused:
        updates.transport_for({"kind": "relay"})
    assert refused.value.key == "lockdown.updates"
    with respx.mock(assert_all_called=False) as mocked:
        mocked.get(RELAY + "/admin/model-hub/capability").mock(return_value=respond(CAPABILITY))
        # Lockdown came on after the check: still refused, as an update error, nothing asked,
        # in the updates feature's own words.
        with pytest.raises(updates.UpdateError) as said:
            await updates.RelayTransport().stream(SETUP_NAME, tmp_path / "x.part", len(SETUP))
        assert str(said.value) == "Local-only lockdown is on, so update checks are off."
        assert not mocked.calls


# ---- End to end: an installed Foldmate through the real route ----
def installed(tmp_path, key):
    root = tmp_path / "install"
    (root / "config").mkdir(parents=True)
    (root / "config" / "update-channel.json").write_text(
        json.dumps({"kind": "relay", "public_keys": [raw_public(key)]}), encoding="utf-8"
    )
    return updates.Updater(root, tmp_path / "home", current="2026.09.30", packaged=True)


def bridged(client: TestClient):
    """respx hands the host's loopback relay requests to the real route (TestClient)."""

    def forward(request: httpx.Request) -> httpx.Response:
        answer = client.request(
            request.method, request.url.path, headers=dict(request.headers), content=request.content
        )
        return httpx.Response(answer.status_code, headers=answer.headers, content=answer.content)

    respx.get(RELAY + "/admin/model-hub/capability").mock(side_effect=forward)
    return respx.post(ROUTE).mock(side_effect=forward)


@respx.mock
async def test_an_installed_foldmate_checks_and_downloads_through_the_relay(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    github = GitHub(release_files(key))
    monkeypatch.setattr(gateway, "remote_client", github.client)
    updater = installed(tmp_path, key)
    with TestClient(relay_app(), base_url=RELAY) as client:
        route = bridged(client)
        view = await updater.check()
        assert view["state"] == "available"
        assert view["update"]["version"] == VERSION and view["update"]["size"] == len(SETUP)
        ready = await updater.download()
    assert ready["state"] == "ready" and ready["restart"] is True
    assert (tmp_path / "home" / "updates" / SETUP_NAME).read_bytes() == SETUP
    assert not (tmp_path / "home" / "updates" / (SETUP_NAME + ".part")).exists()
    assert [json.loads(call.request.content) for call in route.calls] == [
        {"name": "manifest.json"},
        {"name": "manifest.json.sig"},
        {"name": SETUP_NAME, "size": len(SETUP)},
    ]
    assert all(call.request.url.host == "127.0.0.1" for call in respx.calls)
    assert all(
        url.startswith(
            (
                "https://github.com/foldmate-friend/foldmate-releases/releases/",
                "https://release-assets.githubusercontent.com/",
            )
        )
        for url in github.seen
    )


@respx.mock
async def test_the_relay_cant_forge_or_swap_an_update(tmp_path, monkeypatch):
    key, stranger = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    # Signed by a key this build doesn't ship: ignored.
    monkeypatch.setattr(gateway, "remote_client", GitHub(release_files(stranger)).client)
    updater = installed(tmp_path, key)
    with TestClient(relay_app(), base_url=RELAY) as client:
        bridged(client)
        view = await updater.check()
    assert view["state"] == "error" and "isn't signed by Foldmate's release key" in view["error"]
    # A swapped installer of the same size: removed, never kept.
    files = release_files(key)
    files[SETUP_NAME] = SETUP[::-1]
    monkeypatch.setattr(gateway, "remote_client", GitHub(files).client)
    updater = installed(tmp_path / "second", key)
    with TestClient(relay_app(), base_url=RELAY) as client:
        bridged(client)
        assert (await updater.check())["state"] == "available"
        failed = await updater.download()
    assert failed["state"] == "error" and "doesn't match its signature" in failed["error"]
    assert not list((tmp_path / "second" / "home" / "updates").glob("Foldmate-Setup-*"))


@respx.mock
async def test_lockdown_mid_download_stops_it_and_removes_the_partial_file(tmp_path):
    key = Ed25519PrivateKey.generate()
    files = release_files(key)

    class Turning(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield SETUP[:1024]
            lockdown._active = True  # Lockdown comes on part way.
            yield SETUP[1024:]

    route = relay_answers(files)
    updater = installed(tmp_path, key)
    assert (await updater.check())["state"] == "available"
    sized = {"X-Model-Transport": "tor-only", "X-Model-Expected-Bytes": str(len(SETUP))}
    route.mock(return_value=httpx.Response(200, headers=sized, stream=Turning()))
    stopped = await updater.download()
    assert stopped["state"] == "error" and "Local-only lockdown is on" in stopped["error"]
    assert not list((tmp_path / "home" / "updates").glob("Foldmate-Setup-*"))


# ---- The installer's size: the bug this batch fixes ----
def test_the_installer_size_fits_githubs_limit_not_the_packages():
    manifest = json.loads(release_files(Ed25519PrivateKey.generate())["manifest.json"])
    for size in (536870913, 1_340_000_000, 2147483647):  # Over the package cap, up to 2 GiB - 1.
        manifest["installer"]["size"] = size
        assert updates.check_manifest(manifest)["installer"]["size"] == size
    manifest["installer"]["size"] = 2147483648
    with pytest.raises(updates.UpdateError, match="installer size is out of bounds"):
        updates.check_manifest(manifest)
    manifest["installer"]["size"] = 1_340_000_000
    manifest["package"]["size"] = 536870913  # The package keeps its own cap.
    with pytest.raises(updates.UpdateError, match="package size is out of bounds"):
        updates.check_manifest(manifest)


# ---- batch 333: updates straight from GitHub, and number versions (the user, 2026-10-11) -------
# "Tor should not be used for update downloads"; "switch to a version number system instead of
# date system for updates". The last date release reads number versions, which come after it.
@pytest.mark.parametrize(
    "candidate, current, newer",
    [
        ("2026.10.13", "2026.10.12", True),
        ("2026.10.11.1", "2026.10.11", True),
        ("2026.10.11", "2026.10.11.1", False),
        ("0.4.0", "2026.10.13", True),
        ("0.1.0", "2026.12.31", True),
        ("2026.12.31", "0.1.0", False),
        ("0.4.1", "0.4.0", True),
        ("0.10.0", "0.9.9", True),
        ("1.0.0", "0.99.99", True),
        ("0.4.0", "0.4.0", False),
    ],
)
def test_number_versions_come_after_every_date_version(candidate, current, newer):
    assert updates.newer(candidate, current) is newer


@pytest.mark.parametrize(
    "value", ["2026.10", "1.0", "1.0.0.0", "1234.1.1", "v1.0.0", "1.0.0-beta", "2026.1.12", ""]
)
def test_other_version_shapes_are_unreadable(value):
    with pytest.raises(updates.UpdateError, match="Unreadable version"):
        updates.version_key(value)


def number_release(key: Ed25519PrivateKey, version: str = "0.4.0", setup: bytes = SETUP):
    name = f"Foldmate-Setup-{version}.exe"
    manifest = {
        "format": 1,
        "product": "foldmate",
        "version": version,
        "released": "2026-10-20",
        "summary": "The first number release.",
        "notes": ["Downloaded straight from GitHub."],
        "package": {"name": f"foldmate-{version}.zip", "size": 4096, "sha256": "0" * 64},
        "installer": {"name": name, "size": len(setup), "sha256": sha(setup)},
    }
    raw = json.dumps(manifest).encode()
    return {"manifest.json": raw, "manifest.json.sig": base64.b64encode(key.sign(raw)), name: setup}


def test_a_releases_file_names_follow_its_version():
    manifest = json.loads(number_release(Ed25519PrivateKey.generate())["manifest.json"])
    checked = updates.check_manifest(manifest)
    assert checked["version"] == "0.4.0"
    assert checked["package"]["name"] == "foldmate-0.4.0.zip"
    assert checked["installer"]["name"] == "Foldmate-Setup-0.4.0.exe"
    for package in ("foldmate-0.4.1.zip", "foldmate-2026.10.13.zip", "foldmate-.zip"):
        with pytest.raises(updates.UpdateError, match="package name is unexpected"):
            updates.check_manifest(manifest | {"package": manifest["package"] | {"name": package}})
    wrong = manifest["installer"] | {"name": "Foldmate-Setup-0.4.1.exe"}
    with pytest.raises(updates.UpdateError, match="installer name is unexpected"):
        updates.check_manifest(manifest | {"installer": wrong})


def test_the_direct_channel_asks_only_for_the_four_file_shapes():
    base = "https://github.com/foldmate-friend/foldmate-releases/releases/"
    assert updates.direct_file("manifest.json", None) == (
        base + "latest/download/manifest.json",
        65536,
    )
    assert updates.direct_file("manifest.json.sig", None) == (
        base + "latest/download/manifest.json.sig",
        512,
    )
    assert updates.direct_file("Foldmate-Setup-0.4.0.exe", 1_392_313_309) == (
        base + "download/v0.4.0/Foldmate-Setup-0.4.0.exe",
        1_392_313_309,
    )
    assert updates.direct_file("foldmate-2026.10.13.zip", 5_142_333) == (
        base + "download/v2026.10.13/foldmate-2026.10.13.zip",
        5_142_333,
    )
    unexpected, bounds = "Unexpected release file name", "size is out of bounds"
    for name, size, said in (
        ("manifest.json", 100, unexpected),
        ("Foldmate-Setup-0.4.0.exe", None, unexpected),
        ("foldmate-0.4.0.zip", None, unexpected),
        ("Foldmate-Setup-../0.4.0.exe", 4096, unexpected),
        ("foldmate-0.4.0.exe", 4096, unexpected),
        ("LocalBot.exe", 4096, unexpected),
        ("Foldmate-Setup-0.4.0.exe", 2147483648, bounds),
        ("foldmate-0.4.0.zip", 536870913, bounds),
        ("foldmate-0.4.0.zip", 63, bounds),
    ):
        with pytest.raises(updates.UpdateError, match=said):
            updates.direct_file(name, size)


REAL_CLIENT = httpx.AsyncClient  # Before any test replaces it.


def direct(monkeypatch, handler, *, root=None, key=None, tmp_path=None, current="2026.10.13"):
    """GitHub as ``handler``, reached only through DirectTransport's own client (checked to
    ignore the environment's proxies and to follow no redirect by itself); the Tor relay fails
    the test if anything asks for it."""
    made = []

    def client(**kwargs):
        made.append(kwargs)
        return REAL_CLIENT(transport=httpx.MockTransport(handler), follow_redirects=False)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    monkeypatch.setattr(model_hub_client, "relay", lambda *a, **k: pytest.fail("asked the relay"))
    if tmp_path is None:
        return made, None
    install = tmp_path / "install"
    (install / "config").mkdir(parents=True)
    (install / "config" / "update-channel.json").write_text(
        json.dumps({"kind": "direct", "public_keys": [raw_public(key)]}), encoding="utf-8"
    )
    return made, updates.Updater(install, tmp_path / "home", current=current, packaged=True)


async def test_an_installed_foldmate_checks_and_downloads_straight_from_github(
    tmp_path, monkeypatch
):
    key = Ed25519PrivateKey.generate()
    github = GitHub(number_release(key), tag="v0.4.0")
    made, updater = direct(monkeypatch, github, key=key, tmp_path=tmp_path)
    view = await updater.check()
    assert view["state"] == "available"
    assert view["update"]["version"] == "0.4.0" and view["update"]["size"] == len(SETUP)
    ready = await updater.download()
    assert ready["state"] == "ready" and ready["restart"] is True
    updates_folder = tmp_path / "home" / "updates"
    assert (updates_folder / "Foldmate-Setup-0.4.0.exe").read_bytes() == SETUP
    assert not (updates_folder / "Foldmate-Setup-0.4.0.exe.part").exists()
    assert made and all(
        kwargs["trust_env"] is False and kwargs["follow_redirects"] is False for kwargs in made
    )
    base = "https://github.com/foldmate-friend/foldmate-releases/releases/"
    assert github.seen == [
        base + "latest/download/manifest.json",
        base + "download/v0.4.0/manifest.json",
        "https://release-assets.githubusercontent.com/manifest.json?sp=r&sig=synthetic",
        base + "latest/download/manifest.json.sig",
        base + "download/v0.4.0/manifest.json.sig",
        "https://release-assets.githubusercontent.com/manifest.json.sig?sp=r&sig=synthetic",
        base + "download/v0.4.0/Foldmate-Setup-0.4.0.exe",
        "https://release-assets.githubusercontent.com/Foldmate-Setup-0.4.0.exe?sp=r&sig=synthetic",
    ]


async def test_the_direct_channel_cant_forge_or_swap_an_update(tmp_path, monkeypatch):
    key, stranger = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    _, updater = direct(
        monkeypatch,
        GitHub(number_release(stranger), tag="v0.4.0"),
        key=key,
        tmp_path=tmp_path / "first",
    )
    view = await updater.check()
    assert view["state"] == "error" and "isn't signed by Foldmate's release key" in view["error"]
    files = number_release(key)
    files["Foldmate-Setup-0.4.0.exe"] = SETUP[::-1]  # Same size, other bytes.
    _, updater = direct(
        monkeypatch, GitHub(files, tag="v0.4.0"), key=key, tmp_path=tmp_path / "second"
    )
    assert (await updater.check())["state"] == "available"
    failed = await updater.download()
    assert failed["state"] == "error" and "doesn't match its signature" in failed["error"]
    assert not list((tmp_path / "second" / "home" / "updates").glob("Foldmate-Setup-*"))


async def test_the_direct_channel_stays_on_this_repository_and_githubs_hosts(monkeypatch):
    def bounce(request):
        return httpx.Response(302, headers={"location": "https://evil.example/manifest.json"})

    direct(monkeypatch, bounce)
    with pytest.raises(updates.UpdateError, match="redirected outside the reviewed GitHub hosts"):
        await updates.DirectTransport().fetch("manifest.json", 65536)

    def compressed(request):
        return httpx.Response(
            200, headers={"content-encoding": "gzip"}, stream=httpx.ByteStream(b"x" * 64)
        )

    direct(monkeypatch, compressed)
    with pytest.raises(updates.UpdateError, match="Compressed update downloads"):
        await updates.DirectTransport().fetch("manifest.json", 65536)

    def missing(request):
        return httpx.Response(404)

    direct(monkeypatch, missing)
    with pytest.raises(updates.UpdateError, match="no published release yet"):
        await updates.DirectTransport().fetch("manifest.json", 65536)

    def endless(request):  # No content-length, more than the manifest's 64 KiB cap.
        return httpx.Response(200, stream=httpx.ByteStream(b"{" * 65537))

    direct(monkeypatch, endless)
    with pytest.raises(updates.UpdateError, match="larger than its release"):
        await updates.DirectTransport().fetch("manifest.json", 65536)


async def test_an_unreachable_github_is_an_update_error_with_no_relay_try(monkeypatch):
    def down(request):
        raise httpx.ConnectError("synthetic: no route", request=request)

    direct(monkeypatch, down)
    with pytest.raises(updates.UpdateError, match="GitHub couldn't be reached"):
        await updates.DirectTransport().fetch("manifest.json", 65536)


async def test_lockdown_mid_direct_download_stops_it_and_removes_the_partial_file(
    tmp_path, monkeypatch
):
    key = Ed25519PrivateKey.generate()
    files = number_release(key)

    class Turning(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield SETUP[:1024]
            lockdown._active = True  # Lockdown comes on part way.
            yield SETUP[1024:]

    github = GitHub(files, tag="v0.4.0")

    def handler(request):
        if (
            request.url.path.endswith("Foldmate-Setup-0.4.0.exe")
            and request.url.host != "github.com"
        ):
            return httpx.Response(200, stream=Turning())
        return github(request)

    _, updater = direct(monkeypatch, handler, key=key, tmp_path=tmp_path)
    assert (await updater.check())["state"] == "available"
    stopped = await updater.download()
    assert stopped["state"] == "error" and "Local-only lockdown is on" in stopped["error"]
    assert not list((tmp_path / "home" / "updates").glob("Foldmate-Setup-*"))
