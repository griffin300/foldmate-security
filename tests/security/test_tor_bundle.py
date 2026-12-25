"""The private link's Tor download (2026-10-02): fetched once on the first "on", over HTTPS with no
redirect followed, and installed only if the archive matches its pinned size and SHA-256 and its
tor.exe its file pin; nothing else from the bundle is kept, and the download never stays behind.
The network is faked; the real pins are checked as constants."""

from __future__ import annotations

import asyncio
import hashlib
import io
import tarfile
import threading
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from bot_shell import lockdown, private_link, tor_bundle
from bot_shell.web import ORIGIN
from tests.security.test_desktop_control import unlock
from tests.security.test_private_link_listener import linked  # noqa: F401 -- the fixture

TOR_EXE = b"MZ synthetic tor.exe " * 64


@pytest.fixture(autouse=True)
def lockdown_off():
    lockdown._active = False  # Process-wide state: never leak into another test.
    yield
    lockdown._active = False


def bundle(tor_exe: bytes = TOR_EXE) -> bytes:
    """A small Tor Expert Bundle shaped like the real one."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, data in (
            ("tor/tor.exe", tor_exe),
            ("tor/tor-gencert.exe", b"MZ other"),
            ("tor/pluggable_transports/lyrebird.exe", b"MZ transport"),
            ("data/geoip", b"geoip"),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def pin(monkeypatch, archive: bytes) -> None:
    monkeypatch.setattr(tor_bundle, "SIZE", len(archive))
    monkeypatch.setattr(tor_bundle, "SHA256", hashlib.sha256(archive).hexdigest())
    monkeypatch.setattr(tor_bundle, "FILES", {"tor.exe": hashlib.sha256(TOR_EXE).hexdigest()})


def serve(body: bytes, status: int = 200, headers: dict | None = None, seen: list | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(str(request.url))
        return httpx.Response(status, content=body, headers=headers)

    return lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler))


def by_url(answers: dict[str, tuple[int, bytes]], seen: list):
    """Each URL its own (status, body); anything else is a failure."""

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        status, body = answers[str(request.url)]
        return httpx.Response(status, content=body)

    return lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_the_pinned_archive_installs_only_tor_exe(tmp_path, monkeypatch):
    archive = bundle()
    pin(monkeypatch, archive)
    tor, seen = tmp_path / "private-link" / "tor", []
    await tor_bundle.fetch(tor, client=serve(archive, seen=seen))
    assert seen == [tor_bundle.URL]
    assert sorted(p.name for p in tor.iterdir()) == ["tor.exe"]
    assert (tor / "tor.exe").read_bytes() == TOR_EXE
    assert tor_bundle.installed(tor)
    assert not list(tor.parent.glob("*.download"))  # The archive never stays behind.


async def test_a_changed_archive_installs_nothing(tmp_path, monkeypatch):
    pin(monkeypatch, bundle())
    tor = tmp_path / "private-link" / "tor"
    with pytest.raises(private_link.LinkError, match="pinned size"):  # Larger or a different hash.
        await tor_bundle.fetch(tor, client=serve(bundle(TOR_EXE + b"!")))
    assert not tor.exists() and not tor_bundle.installed(tor)
    assert not list(tor.parent.glob("*.download"))


async def test_a_larger_download_stops_at_its_pinned_size(tmp_path, monkeypatch):
    archive = bundle()
    pin(monkeypatch, archive)
    tor = tmp_path / "private-link" / "tor"
    with pytest.raises(private_link.LinkError, match="larger than its pinned size"):
        await tor_bundle.fetch(tor, client=serve(archive + b"x" * 4096))
    assert not tor.exists()


async def test_a_redirect_is_never_followed(tmp_path, monkeypatch):
    pin(monkeypatch, bundle())
    tor, seen = tmp_path / "private-link" / "tor", []
    moved = serve(b"", 302, {"location": "https://example.invalid/tor.tar.gz"}, seen)
    with pytest.raises(private_link.LinkError, match="HTTP 302"):
        await tor_bundle.fetch(tor, client=moved)
    assert seen == list(tor_bundle.URLS) and not tor.exists()  # Never the Location.


async def test_a_pruned_release_comes_from_the_permanent_archive(tmp_path, monkeypatch):
    archive = bundle()
    pin(monkeypatch, archive)
    tor, seen = tmp_path / "private-link" / "tor", []
    answers = {tor_bundle.URL: (404, b"gone"), tor_bundle.ARCHIVE_URL: (200, archive)}
    await tor_bundle.fetch(tor, client=by_url(answers, seen))
    assert seen == [tor_bundle.URL, tor_bundle.ARCHIVE_URL]
    assert tor_bundle.installed(tor) and sorted(p.name for p in tor.iterdir()) == ["tor.exe"]
    assert not list(tor.parent.glob("*.download"))


async def test_any_failure_on_the_first_server_tries_the_archive_once(tmp_path, monkeypatch):
    archive = bundle()
    pin(monkeypatch, archive)
    tor = tmp_path / "private-link" / "tor"
    for status in (500, 403, 301, 302):
        seen: list = []
        answers = {tor_bundle.URL: (status, b""), tor_bundle.ARCHIVE_URL: (200, archive)}
        await tor_bundle.fetch(tor, client=by_url(answers, seen))
        assert seen == list(tor_bundle.URLS) and tor_bundle.installed(tor)
    seen = []
    answers = {tor_bundle.URL: (410, b""), tor_bundle.ARCHIVE_URL: (404, b"")}
    with pytest.raises(private_link.LinkError, match="HTTP 404"):  # Gone from both.
        await tor_bundle.fetch(tor / "again", client=by_url(answers, seen))
    assert seen == list(tor_bundle.URLS) and not (tor / "again").exists()
    assert not list(tor.parent.glob("*.download"))


async def test_the_same_size_with_a_changed_hash_installs_nothing(tmp_path, monkeypatch):
    archive = bundle()
    pin(monkeypatch, archive)
    flipped = bytearray(archive)
    flipped[len(flipped) // 2] ^= 1  # One bit, same size.
    tor = tmp_path / "private-link" / "tor"
    with pytest.raises(private_link.LinkError, match="pinned size and SHA-256"):
        await tor_bundle.fetch(tor, client=serve(bytes(flipped)))
    assert not tor.exists() and not list(tor.parent.glob("*.download"))


async def test_the_default_client_ignores_proxy_settings_and_follows_no_redirect(
    tmp_path, monkeypatch
):
    archive = bundle()
    pin(monkeypatch, archive)
    made, seen = [], []
    real = httpx.AsyncClient

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://example.invalid/elsewhere"})

    def recording(**options):
        made.append(options)
        return real(transport=httpx.MockTransport(handler), **options)

    monkeypatch.setattr(tor_bundle.httpx, "AsyncClient", recording)
    tor = tmp_path / "private-link" / "tor"
    with pytest.raises(private_link.LinkError, match="HTTP 302"):
        await tor_bundle.fetch(tor)
    assert made == [{"trust_env": False, "timeout": tor_bundle.TIMEOUT}]
    assert seen == list(tor_bundle.URLS)  # Each tried once; no Location ever followed.


async def test_lockdown_stops_a_download_in_progress(tmp_path, monkeypatch):
    archive = bundle()
    pin(monkeypatch, archive)
    half = len(archive) // 2

    async def chunks():
        yield archive[:half]
        yield archive[half:]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=chunks())

    def turn_on_lockdown(percent: int) -> None:
        lockdown._active = True  # As if the person turned it on mid-download.

    tor = tmp_path / "private-link" / "tor"
    with pytest.raises(lockdown.LockdownError):
        await tor_bundle.fetch(
            tor,
            client=lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
            progress=turn_on_lockdown,
        )
    assert not tor.exists() and not list(tor.parent.glob("*.download"))


async def test_leftovers_of_an_interrupted_attempt_are_swept(tmp_path, monkeypatch):
    archive = bundle()
    pin(monkeypatch, archive)
    folder = tmp_path / "private-link"
    tor = folder / "tor"
    folder.mkdir()
    (folder / "tor-bundle.0badc0de.download").write_bytes(b"partial")
    for name in ("tor.0123abcd.new", "tor.89abcdef.old"):
        (folder / name).mkdir()
        (folder / name / "tor.exe").write_bytes(b"stale")
    kept = ("notes.txt", "tor-bundle.download", "tor.0123abcd.newer", "tor.ZZZZZZZZ.old")
    for name in kept:
        (folder / name).write_bytes(b"not ours")
    await tor_bundle.fetch(tor, client=serve(archive))
    assert sorted(p.name for p in folder.iterdir()) == sorted(("tor", *kept))


@pytest.mark.skipif("macos" in tor_bundle.NAME, reason="A Mac pins its own bundle (test_mac_remote)")
def test_the_real_pins_are_the_verified_release():
    """Tor Expert Bundle 16.0.4 for Windows x86-64, from the Tor Project's GPG-signed checksum
    list (Tor Browser Developers, EF6E 286D DA85 EA2A 4BA7 DE68 4E2C 6E87 9329 8290)."""
    assert tor_bundle.URLS == (
        "https://dist.torproject.org/torbrowser/16.0.4/"
        "tor-expert-bundle-windows-x86_64-16.0.4.tar.gz",
        "https://archive.torproject.org/tor-package-archive/torbrowser/16.0.4/"
        "tor-expert-bundle-windows-x86_64-16.0.4.tar.gz",
    )
    assert tor_bundle.SIZE == 23_887_396
    assert tor_bundle.SHA256 == "a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9"
    assert tor_bundle.FILES is private_link.TOR_FILES
    assert private_link.TOR_FILES == {
        "tor.exe": "67a4e82af0ff88e04d0cda06d185ce9f140001f182d485295f6e0442925abf43"
    }


async def test_the_link_takes_foldmates_own_tor_without_a_download(tmp_path, monkeypatch):
    """1.1.77: Foldmate ships the same tor.exe for its searches; a changed one is never copied."""
    own = tmp_path / "tor-native" / "tor.exe"
    own.parent.mkdir()
    own.write_bytes(TOR_EXE)
    monkeypatch.setattr(tor_bundle, "FILES", {"tor.exe": hashlib.sha256(TOR_EXE).hexdigest()})
    monkeypatch.setattr(tor_bundle.native_web, "checked_tor", lambda root: own)
    tor = tmp_path / "private-link" / "tor"
    tor.mkdir(parents=True)
    (tor / "tor.exe").write_bytes(b"an older one")
    monkeypatch.setattr(tor_bundle.httpx, "AsyncClient", lambda **_: pytest.fail("downloaded"))
    await tor_bundle.fetch(tor)
    assert tor_bundle.installed(tor) and [p.name for p in tor.parent.iterdir()] == ["tor"]
    own.write_bytes(TOR_EXE + b"!")
    assert tor_bundle.shipped() is None


def test_both_tor_pins_are_one_release():
    """The private link's download and the folder Foldmate ships (scripts/build_tor_native.py)."""
    build = (Path(__file__).resolve().parents[2] / "scripts" / "build_tor_native.py").read_text(encoding="utf-8")
    assert f'TOR_VERSION = "{tor_bundle.VERSION}"' in build and tor_bundle.SHA256 in build
    assert f"TOR_SIZE = {tor_bundle.SIZE}" in build


def test_turning_the_link_on_fetches_tor_only_when_it_is_missing(linked, tmp_path, monkeypatch):  # noqa: F811
    h = linked
    h.link.tor = tmp_path / "private-link" / "tor"
    fetched = []

    async def fake_fetch(tor, **kwargs):
        fetched.append(tor)

    monkeypatch.setattr(tor_bundle, "fetch", fake_fetch)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        view = client.post("/api/remote/private-link", json={"action": "on"}, headers=headers)
        assert view.status_code == 200, view.text
        assert fetched == [h.link.tor] and h.link.began  # Fetched first, then started.
        client.post("/api/remote/private-link", json={"action": "off"}, headers=headers)
        monkeypatch.setattr(tor_bundle, "installed", lambda tor: True)
        client.post("/api/remote/private-link", json={"action": "on"}, headers=headers)
        assert len(fetched) == 1  # Already in place: not fetched again.
        client.post("/api/remote/private-link", json={"action": "off"}, headers=headers)


def test_a_failed_fetch_leaves_the_link_off(linked, tmp_path, monkeypatch):  # noqa: F811
    h = linked
    h.link.tor = tmp_path / "private-link" / "tor"

    async def failing(tor, **kwargs):
        raise private_link.LinkError("Tor couldn't be downloaded.")

    monkeypatch.setattr(tor_bundle, "fetch", failing)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        view = client.post("/api/remote/private-link", json={"action": "on"}, headers=headers)
        assert view.status_code >= 400 and "downloaded" in view.text
        assert not h.link.began and not h.listener.running


def test_the_panel_shows_the_download_and_its_percent(linked, tmp_path, monkeypatch):  # noqa: F811
    h = linked
    h.link.tor = tmp_path / "private-link" / "tor"
    release = threading.Event()

    async def slow_fetch(tor, *, progress=None, **kwargs):
        progress(42)
        await asyncio.to_thread(release.wait, 10)

    monkeypatch.setattr(tor_bundle, "fetch", slow_fetch)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        before = client.get("/api/remote/private-link", headers=headers).json()
        assert before["state"] == "off" and before["download_percent"] is None
        answer: dict = {}

        def turn_on() -> None:
            answer["view"] = client.post(
                "/api/remote/private-link", json={"action": "on"}, headers=headers
            )

        turning_on = threading.Thread(target=turn_on)
        turning_on.start()
        deadline, seen = time.monotonic() + 10, None
        while time.monotonic() < deadline:
            seen = client.get("/api/remote/private-link", headers=headers).json()
            if seen["state"] == "downloading":
                break
            time.sleep(0.02)
        release.set()
        turning_on.join(timeout=10)
        assert seen and seen["state"] == "downloading" and seen["download_percent"] == 42
        after = answer["view"].json()
        assert after["state"] == "on" and after["download_percent"] is None
        client.post("/api/remote/private-link", json={"action": "off"}, headers=headers)


def test_turning_off_stops_a_download_in_progress(linked, tmp_path, monkeypatch):  # noqa: F811
    h = linked
    h.link.tor = tmp_path / "private-link" / "tor"
    started, stopped = threading.Event(), threading.Event()

    async def endless_fetch(tor, *, progress=None, **kwargs):
        progress(7)
        started.set()
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            stopped.set()
            raise

    monkeypatch.setattr(tor_bundle, "fetch", endless_fetch)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        answer: dict = {}

        def turn_on() -> None:
            answer["view"] = client.post(
                "/api/remote/private-link", json={"action": "on"}, headers=headers
            )

        turning_on = threading.Thread(target=turn_on)
        turning_on.start()
        assert started.wait(10)
        began = time.monotonic()
        off = client.post("/api/remote/private-link", json={"action": "off"}, headers=headers)
        turning_on.join(timeout=10)
        assert time.monotonic() - began < 10 and stopped.is_set()
        assert off.status_code == 200 and off.json()["state"] == "off"
        assert off.json()["download_percent"] is None
        refused = answer["view"]
        assert refused.status_code >= 400 and "stopped" in refused.text
        assert not h.link.began and not h.listener.running
