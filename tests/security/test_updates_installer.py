"""An installed Foldmate's updates come through its installer (2026-10-02, bot_shell/updates.py):
the signed manifest names Foldmate-Setup-<version>.exe with its size and sha256, the download must
match, and "Restart to update" checks it again and starts it detached and silent. A source
checkout keeps using the package. Synthetic keys and files; nothing is executed or fetched."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import subprocess
import sys
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from bot_shell import updates, updates_web
from tests.security.test_updates import ROOT, install_root, raw_public, release

SETUP = b"MZ synthetic Foldmate setup " * 64


def with_installer(channel, key, version="2026.10.15", data=SETUP, **changes):
    """A release whose signed manifest also names an installer."""
    name = f"Foldmate-Setup-{version}.exe"
    (channel / name).parent.mkdir(parents=True, exist_ok=True)
    (channel / name).write_bytes(data)
    entry = {"name": name, "size": len(data), "sha256": updates.sha256_of(channel / name)}
    entry |= changes
    return release(channel, key, version, {"bot_shell/a.py": b"new"}, installer=entry)


def packaged(tmp_path, current="2026.09.30"):
    key = Ed25519PrivateKey.generate()
    channel = tmp_path / "channel"
    root = install_root(tmp_path, key, channel)
    home = tmp_path / "home"
    return key, channel, updates.Updater(root, home, current=current, packaged=True), home


@pytest.mark.parametrize(
    "change",
    [
        {"name": "Foldmate-Setup-2026.10.15.msi"},
        {"name": "..\\Foldmate-Setup-2026.10.15.exe"},
        {"name": "Other-Setup-2026.10.15.exe"},
        {"size": 10},
        {"size": 2 * 1024**3},  # GitHub's limit for one release asset (batch 322).
        {"size": "123"},
        {"sha256": "A" * 64},
        {"sha256": None},
    ],
)
async def test_the_installer_entry_is_strict(tmp_path, change):
    key, channel, updater, _ = packaged(tmp_path)
    with_installer(channel, key, **change)
    view = await updater.check()
    assert view["state"] == "error" and "installer" in view["error"]


async def test_an_installed_foldmate_downloads_and_verifies_the_installer(tmp_path):
    key, channel, updater, home = packaged(tmp_path)
    with_installer(channel, key)
    view = await updater.check()
    assert view["state"] == "available" and view["update"]["size"] == len(SETUP)
    ready = await updater.download()
    assert ready["state"] == "ready" and ready["restart"] is True
    assert (home / "updates" / "Foldmate-Setup-2026.10.15.exe").read_bytes() == SETUP
    assert not (home / "updates" / "pending.json").exists()  # Never the source package path.
    assert not list((home / "updates").glob("foldmate-*.zip"))


async def test_a_release_without_an_installer_is_not_offered_to_an_installed_foldmate(tmp_path):
    key, channel, updater, _ = packaged(tmp_path)
    release(channel, key, "2026.10.15", {"bot_shell/a.py": b"new"})
    view = await updater.check()
    assert view["state"] == "error" and "no installer" in view["error"]


async def test_a_changed_installer_is_removed_not_kept(tmp_path):
    key, channel, updater, home = packaged(tmp_path)
    with_installer(channel, key)
    await updater.check()
    (channel / "Foldmate-Setup-2026.10.15.exe").write_bytes(SETUP[:-1] + b"!")  # Same size.
    failed = await updater.download()
    assert failed["state"] == "error" and "signature" in failed["error"]
    assert not list((home / "updates").glob("Foldmate-Setup-*"))
    assert failed["restart"] is False


async def test_restart_starts_the_verified_installer_detached_and_silent(tmp_path):
    key, channel, updater, home = packaged(tmp_path)
    with_installer(channel, key)
    await updater.check()
    await updater.download()
    started = []

    def spawn(args, **options):
        started.append((args, options))

    view = updater.restart(spawn=spawn)
    assert view["state"] == "restarting"
    ((args, options),) = started
    assert args == [
        str(home / "updates" / "Foldmate-Setup-2026.10.15.exe"),
        "/VERYSILENT",  # W554: no installer window; the update card shows instead.
        "/SUPPRESSMSGBOXES",
        "/NORESTART",
    ]
    flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    assert options["creationflags"] == flags and options["close_fds"] is True
    with pytest.raises(updates.UpdateError):
        updater.restart(spawn=spawn)  # Once: it's restarting now.


async def test_restart_refuses_an_installer_changed_or_gone_after_download(tmp_path):
    key, channel, updater, home = packaged(tmp_path)
    with_installer(channel, key)
    await updater.check()
    await updater.download()
    downloaded = home / "updates" / "Foldmate-Setup-2026.10.15.exe"
    downloaded.write_bytes(b"MZ something else")
    with pytest.raises(updates.UpdateError, match="changed"):
        updater.restart(spawn=lambda *a, **k: pytest.fail("never started"))
    assert (await updater.download())["state"] == "ready"  # 1.1.77: it can be downloaded again.
    downloaded.unlink()
    with pytest.raises(updates.UpdateError, match="missing"):
        updater.restart(spawn=lambda *a, **k: pytest.fail("never started"))


async def test_a_source_checkout_keeps_its_package_and_never_restarts(tmp_path):
    key = Ed25519PrivateKey.generate()
    channel = tmp_path / "channel"
    root = install_root(tmp_path, key, channel)
    home = tmp_path / "home"
    updater = updates.Updater(root, home, current="2026.09.30", packaged=False)
    with_installer(channel, key)
    await updater.check()
    ready = await updater.download()
    assert ready["state"] == "ready" and ready["restart"] is False
    assert (home / "updates" / "pending.json").is_file()
    assert not list((home / "updates").glob("Foldmate-Setup-*"))
    with pytest.raises(updates.UpdateError):
        updater.restart(spawn=lambda *a, **k: pytest.fail("never started"))


def test_installers_that_have_done_their_job_are_tidied(tmp_path):
    folder = tmp_path / "home" / "updates"
    folder.mkdir(parents=True)
    for name in (
        "Foldmate-Setup-2026.10.01.exe",  # Older than this version.
        "Foldmate-Setup-2026.10.15.exe",  # This version: installed.
        "Foldmate-Setup-2026.11.01.exe.part",  # An interrupted download.
        "Foldmate-Setup-2026.11.01.exe",  # Newer: kept for "Restart to update".
        "Origami-Setup-2026.10.01.exe",  # Named before the rename (2026-10-05), and older.
        "Origami-Setup-2026.10.10.exe.part",
        "notes.txt",
    ):
        (folder / name).write_bytes(b"x")
    updates.Updater(tmp_path / "root", tmp_path / "home", current="2026.10.15", packaged=True)
    assert sorted(p.name for p in folder.iterdir()) == [
        "Foldmate-Setup-2026.11.01.exe",
        "notes.txt",
    ]


def test_the_restart_route_refuses_when_nothing_is_ready(tmp_path):
    app = FastAPI()
    updates_web.install(app, tmp_path, tmp_path / "home", authorize=lambda request: None)
    with TestClient(app) as client:
        refused = client.post("/api/updates/restart")
        assert refused.status_code == 409 and "No update is ready" in refused.text


def test_the_signed_manifest_covers_the_installer(tmp_path):
    key = Ed25519PrivateKey.generate()
    manifest = with_installer(tmp_path / "channel", key)
    raw = (tmp_path / "channel" / "manifest.json").read_bytes()
    assert json.loads(raw)["installer"] == manifest["installer"]
    signature = base64.b64decode((tmp_path / "channel" / "manifest.json.sig").read_bytes())
    key.public_key().verify(signature, raw)  # The installer entry is part of what's signed.


def test_the_release_tool_names_the_installer_an_installed_foldmate_accepts(tmp_path):
    key = Ed25519PrivateKey.generate()
    from cryptography.hazmat.primitives import serialization

    key_file = tmp_path / "keys" / "release.pem"
    key_file.parent.mkdir()
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    built = tmp_path / "built"
    built.mkdir()
    setup = built / "Foldmate-Setup-99.0.0.exe"
    setup.write_bytes(SETUP)
    out = tmp_path / "release"

    def make(*extra, contact="source@example.invalid"):
        env = {k: v for k, v in os.environ.items() if k != "FOLDMATE_RELEASE_CONTACT"}
        if contact:  # The written offer's address (docs/LICENSING_2026-10-03.md).
            env["FOLDMATE_RELEASE_CONTACT"] = contact
        return subprocess.run(  # noqa: S603 -- the project's own release tool, synthetic paths
            [
                sys.executable,
                str(ROOT / "scripts" / "make_release.py"),
                "build",
                "--version",
                "99.0.0",
                "--key",
                str(key_file),
                "--summary",
                "A test release.",
                "--out",
                str(out),
                *extra,
            ],
            capture_output=True,
            text=True,
            env=env,
        )

    # An installer carries LGPL and MPL code: no release without somewhere for source requests
    # (unless config/release-contact.json is set in this checkout).
    if not (ROOT / "config" / "release-contact.json").is_file():
        refused = make("--installer", str(setup), contact="")
        assert refused.returncode != 0 and "release-contact.json" in refused.stderr
    wrong = built / "Foldmate-Setup-2098.01.01.exe"
    wrong.write_bytes(SETUP)
    assert make("--installer", str(wrong)).returncode != 0  # Another version's installer.
    made = make("--installer", str(setup))
    assert made.returncode == 0, made.stderr
    # One release, tag v<version>, holds every file (the hosted channel, batch 322).
    out = out / "v99.0.0"
    assert {path.name for path in out.iterdir()} == {
        "manifest.json",
        "manifest.json.sig",
        "foldmate-99.0.0.zip",
        "Foldmate-Setup-99.0.0.exe",
        "release-notes.md",
    }
    # The publish command is printed, never run: those four files, in that one release.
    command = next(line for line in made.stdout.splitlines() if line.startswith("gh release"))
    assert command.startswith("gh release create v99.0.0 ")
    for name in ("manifest.json", "manifest.json.sig", "foldmate-99.0.0.zip"):
        assert f'"{out / name}"' in command
    assert f'"{out / "Foldmate-Setup-99.0.0.exe"}"' in command
    assert "/foldmate-releases " in command and command.endswith(" --latest")
    manifest = json.loads((out / "manifest.json").read_bytes())
    assert manifest["installer"] == {
        "name": "Foldmate-Setup-99.0.0.exe",
        "size": len(SETUP),
        "sha256": updates.sha256_of(setup),
    }
    install = tmp_path / "install"
    (install / "config").mkdir(parents=True)
    (install / "config" / "update-channel.json").write_text(
        json.dumps({"kind": "folder", "folder": str(out), "public_keys": [raw_public(key)]}),
        encoding="utf-8",
    )
    updater = updates.Updater(install, tmp_path / "home", packaged=True)
    assert asyncio.run(updater.check())["update"]["size"] == len(SETUP)
    assert asyncio.run(updater.download())["restart"] is True


def test_an_installer_that_ends_without_closing_foldmate_makes_restart_work_again(tmp_path):
    key, channel, updater, _ = packaged(tmp_path)
    with_installer(channel, key)
    asyncio.run(updater.check())
    asyncio.run(updater.download())

    class Stopped:
        """The installer gave up: the person kept working, or it failed."""

        def wait(self):
            return 1

    assert updater.restart(spawn=lambda *a, **k: Stopped())["state"] == "restarting"
    deadline = time.monotonic() + 5
    while updater.state["state"] == "restarting" and time.monotonic() < deadline:
        time.sleep(0.01)
    view = updater.view()
    assert view["state"] == "ready" and view["restart"] is True
    assert "wasn't installed" in view["note"] and view["note_code"] == "not_installed"
    started = []
    updater.restart(spawn=lambda *a, **k: started.append(a))  # The button works again.
    assert started


async def test_the_installer_must_carry_its_releases_version(tmp_path):
    key, channel, updater, _ = packaged(tmp_path)
    name = "Foldmate-Setup-2026.10.14.exe"  # Another version's installer under this manifest.
    (channel / name).parent.mkdir(parents=True, exist_ok=True)
    (channel / name).write_bytes(SETUP)
    release(
        channel,
        key,
        "2026.10.15",
        {"bot_shell/a.py": b"new"},
        installer={"name": name, "size": len(SETUP), "sha256": updates.sha256_of(channel / name)},
    )
    view = await updater.check()
    assert view["state"] == "error" and "installer name" in view["error"]
