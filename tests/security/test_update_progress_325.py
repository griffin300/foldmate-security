"""Batch 325, the update's download progress (the lead's release walk, 2026-10-11: the sheet said
only "Downloading…" for a 1.28 GB installer through Tor, about 8 minutes). The transports report
the bytes they have written; the status (GET /api/updates) carries them with the signed size;
Cancel download stops the transfer at once, even on a stalled Tor stream, closes the relay's
stream so its download slot is free, and removes the .part; the update stays available. Synthetic
channels, keys and files; respx for the loopback relay. Nothing reaches the network."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import httpx
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI

from bot_shell import updates, updates_web
from tests.fixtures.llama_release_fixture import respond
from tests.security.test_update_channel_322 import (  # noqa: F401 (pinned: an autouse fixture)
    CAPABILITY,
    RELAY,
    ROUTE,
    pinned,
    relay_answers,
)
from tests.security.test_updates import install_root, release

VERSION = "99.0.0"  # Newer than any release, date or number (0.4.0 on: batch 337).
MB = 1024 * 1024
ORIGINAL = updates.transport_for  # Put back after a test's own transport.


async def until(condition, seconds: float = 5.0) -> None:
    deadline = asyncio.get_running_loop().time() + seconds
    while not condition():
        assert asyncio.get_running_loop().time() < deadline, "timed out"
        await asyncio.sleep(0.01)


async def checked(tmp_path: Path) -> tuple[updates.Updater, dict]:
    """A checkout Foldmate with a signed update available in a folder channel."""
    key = Ed25519PrivateKey.generate()
    channel = tmp_path / "channel"
    root = install_root(tmp_path, key, channel)
    manifest = release(
        channel,
        key,
        VERSION,
        {"bot_shell/a.py": b"new a\n", "bot_shell/big.bin": os.urandom(300_000)},
    )
    updater = updates.Updater(root, tmp_path / "home", current="2026.09.30")
    assert (await updater.check())["state"] == "available"
    return updater, manifest["package"]


def stepped(gate: asyncio.Event, ends: list[str], *, stall: bool = False):
    """A folder transport that writes half the package, then waits for ``gate`` (or forever)."""

    class Stepped(updates.FolderTransport):
        async def stream(self, name, target, limit, progress=None):
            data = (self.folder / name).read_bytes()
            try:
                with target.open("wb") as out:
                    out.write(data[: len(data) // 2])
                    progress(len(data) // 2)
                    await (asyncio.Event() if stall else gate).wait()  # A stalled Tor circuit.
                    out.write(data[len(data) // 2 :])
                    progress(len(data))
            finally:
                ends.append("closed")

    return lambda channel: Stepped(Path(channel["folder"]))


async def test_the_folder_transport_reports_its_progress(tmp_path):
    folder = tmp_path / "channel"
    folder.mkdir()
    data = os.urandom(5 * updates.COPY_CHUNK + 7)
    (folder / "big.bin").write_bytes(data)
    seen: list[int] = []
    target = tmp_path / "big.bin.part"
    await updates.FolderTransport(folder).stream("big.bin", target, len(data), seen.append)
    assert target.read_bytes() == data
    assert seen == sorted(seen) and len(seen) == 6 and seen[-1] == len(data)


@respx.mock
async def test_the_relay_transport_reports_its_progress(tmp_path):
    data = os.urandom(2 * 1024 * 1024 + 5)  # Three of the relay stream's 1 MB chunks.
    relay_answers({"Foldmate-Setup-2099.01.01.exe": data})
    seen: list[int] = []
    target = tmp_path / "setup.part"
    await updates.RelayTransport().stream(
        "Foldmate-Setup-2099.01.01.exe", target, len(data), seen.append
    )
    assert target.read_bytes() == data
    assert seen == sorted(seen) and len(seen) == 3 and seen[-1] == len(data)


async def test_a_cancelled_relay_stream_closes_at_once(tmp_path):
    """A stalled Tor circuit: one chunk, then nothing. Cancelling closes the relay's stream (its
    download slot is free again) without waiting for another chunk."""

    class Stalled(httpx.AsyncByteStream):
        closed = False

        async def __aiter__(self):
            yield b"x" * MB  # The relay stream reads in 1 MB chunks.
            await asyncio.Event().wait()

        async def aclose(self):
            Stalled.closed = True

    size = 3 * MB
    with respx.mock:
        respx.get(RELAY + "/admin/model-hub/capability").mock(
            return_value=respond(CAPABILITY | {"features": ["updates"]})
        )
        respx.post(ROUTE).mock(
            return_value=httpx.Response(
                200,
                headers={"X-Model-Transport": "tor-only", "X-Model-Expected-Bytes": str(size)},
                stream=Stalled(),
            )
        )
        seen: list[int] = []
        task = asyncio.ensure_future(
            updates.RelayTransport().stream("setup.exe", tmp_path / "s.part", size, seen.append)
        )
        await until(lambda: seen)
        assert seen == [MB]
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 5)
        assert Stalled.closed


async def test_the_status_counts_the_bytes_as_they_arrive(tmp_path, monkeypatch):
    updater, package = await checked(tmp_path)
    gate, ends = asyncio.Event(), []
    monkeypatch.setattr(updates, "transport_for", stepped(gate, ends))
    task = asyncio.ensure_future(updater.download())
    await until(lambda: updater.view().get("received"))
    view = updater.view()
    assert view["state"] == "downloading"
    assert (view["received"], view["total"]) == (package["size"] // 2, package["size"])
    gate.set()
    done = await asyncio.wait_for(task, 5)
    assert done["state"] == "ready" and "received" not in done and ends == ["closed"]


async def test_cancel_stops_a_stalled_download_at_once_and_removes_its_part(tmp_path, monkeypatch):
    updater, package = await checked(tmp_path)
    ends: list[str] = []
    monkeypatch.setattr(updates, "transport_for", stepped(asyncio.Event(), ends, stall=True))
    task = asyncio.ensure_future(updater.download())
    await until(lambda: updater.view().get("received"))
    target = tmp_path / "home" / "updates" / package["name"]
    part = target.with_name(target.name + ".part")
    assert part.is_file()
    view = await asyncio.wait_for(updater.cancel(), 5)
    assert view["state"] == "available" and view["note_code"] == "cancelled"
    assert view["update"]["version"] == VERSION  # Still offered.
    assert ends == ["closed"]  # The transport's stream ended before the file went.
    assert not part.exists() and not target.exists()
    assert (await asyncio.wait_for(task, 5))["state"] == "available"
    # Downloadable again, to the end.
    monkeypatch.setattr(updates, "transport_for", ORIGINAL)
    assert (await updater.download())["state"] == "ready"


async def test_cancel_with_nothing_downloading_changes_nothing(tmp_path):
    updater, _package = await checked(tmp_path)
    view = await updater.cancel()
    assert view["state"] == "available" and "note_code" not in view
    idle = updates.Updater(tmp_path / "other", tmp_path / "home2")
    assert (await idle.cancel())["state"] == "idle"


def test_the_status_says_which_promise_the_sheet_makes(tmp_path):
    assert (
        updates.Updater(tmp_path / "root", tmp_path / "home", packaged=True).view()["packaged"]
        is True
    )
    assert (
        updates.Updater(tmp_path / "root", tmp_path / "home", packaged=False).view()["packaged"]
        is False
    )


async def test_the_cancel_route_answers_while_the_download_holds_the_lock(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    channel = tmp_path / "channel"
    root = install_root(tmp_path, key, channel)
    release(channel, key, VERSION, {"bot_shell/a.py": b"new a\n"})
    app, asked = FastAPI(), []
    checker = updates_web.install(app, root, tmp_path / "home", authorize=asked.append)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1"
    ) as client:
        assert (await client.post("/api/updates/check")).json()["state"] == "available"
        monkeypatch.setattr(updates, "transport_for", stepped(asyncio.Event(), [], stall=True))
        download = asyncio.ensure_future(client.post("/api/updates/download"))
        await until(lambda: checker.updater.state.get("received"))
        before = len(asked)
        cancelled = await asyncio.wait_for(client.post("/api/updates/cancel"), 5)
        assert len(asked) == before + 1  # Authorized like every route.
        assert cancelled.status_code == 200
        assert cancelled.json()["state"] == "available"
        assert cancelled.json()["note_code"] == "cancelled"
        assert (await asyncio.wait_for(download, 5)).json()["state"] == "available"
