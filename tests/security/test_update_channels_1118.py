"""Foldmate's update channels (1.1.18): Stable (the default) or Beta, which also gets prereleases.

Each manifest names its channel in the signed bytes. Stable reads only the latest release's manifest
and refuses a beta there; Beta also reads the beta channel's manifest (beta-manifest.json on the
rolling channel-beta prerelease). A change of channel never downgrades, and each channel keeps its
own rollback mark. Synthetic keys, releases and folders only; nothing contacts the network."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.model_hub import foldmate_releases as hosted
from app.model_hub.protocol import HubError
from bot_shell import chat_web, updates
from bot_shell.secure_store import EncryptedStore
from bot_shell.store import StateError
from tests.security.test_updates import install_root, package

ROOT = Path(__file__).resolve().parents[2]
REPO_URL = f"https://github.com/{hosted.REPOSITORY}/releases"


def sign(folder: Path, key: Ed25519PrivateKey, name: str, version: str, channel=None) -> bytes:
    """Writes the manifest ``name`` and its signature for a synthetic release of ``version``. The
    package is written once per version, so both channels can name the same build."""
    zipped = folder / f"foldmate-{version}.zip"
    if not zipped.exists():
        package(zipped, {"bot_shell/a.py": f"synthetic {version}\n".encode()})
    manifest = {
        "format": 1,
        "product": "foldmate",
        "version": version,
        "released": "2026-11-03",
        "summary": "A synthetic release.",
        "notes": ["A synthetic note."],
        "package": {
            "name": zipped.name,
            "size": zipped.stat().st_size,
            "sha256": updates.sha256_of(zipped),
        },
    }
    if channel is not None:
        manifest["channel"] = channel
    raw = json.dumps(manifest).encode()
    (folder / name).write_bytes(raw)
    (folder / f"{name}.sig").write_bytes(base64.b64encode(key.sign(raw)))
    return raw


@pytest.fixture
def channel(tmp_path):
    key = Ed25519PrivateKey.generate()
    folder = tmp_path / "releases"
    folder.mkdir()
    root = install_root(tmp_path, key, folder)
    return key, folder, root, tmp_path / "home"


def updater(root: Path, home: Path, track: str, current: str = "1.1.16") -> updates.Updater:
    return updates.Updater(root, home, current, packaged=False, track=lambda: track)


def check(root: Path, home: Path, track: str, current: str = "1.1.16") -> dict:
    return asyncio.run(updater(root, home, track, current).check())


def test_stable_is_the_default_choice():
    assert chat_web.UI_DEFAULTS["update_channel"] == "stable"
    assert updates.Updater(Path("."), Path("."), packaged=False).track() == "stable"


@pytest.mark.parametrize(
    ("saved", "track"),
    [
        ({"update_channel": "beta"}, "beta"),
        ({"update_channel": "stable"}, "stable"),
        ({"update_channel": "nightly"}, "stable"),
        ({}, "stable"),
    ],
)
def test_beta_is_used_only_when_chosen(monkeypatch, saved, track):
    monkeypatch.setattr(
        chat_web, "stored_ui_preferences", lambda store: chat_web.UI_DEFAULTS | saved
    )
    assert chat_web.update_track(None) == track


def test_an_unreadable_profile_gets_stable(monkeypatch):
    def locked(store):
        raise StateError("The profile is locked")

    monkeypatch.setattr(chat_web, "stored_ui_preferences", locked)
    assert chat_web.update_track(None) == "stable"


def test_the_choice_is_saved_with_the_other_preferences(tmp_path):
    store = EncryptedStore(tmp_path / "prefs.enc", AESGCM.generate_key(bit_length=256))
    assert chat_web.stored_ui_preferences(store)["update_channel"] == "stable"
    saved = chat_web.save_ui_preferences(store, {"update_channel": "beta"})
    assert saved["update_channel"] == "beta"
    assert chat_web.update_track(store) == "beta"
    with pytest.raises(StateError, match="stable or beta"):
        chat_web.save_ui_preferences(store, {"update_channel": "nightly"})
    assert chat_web.update_track(store) == "beta"  # A refused value changes nothing.


def test_the_relay_fetches_only_the_two_fixed_manifests():
    stable = hosted.file_request({"name": "manifest.json"})
    assert stable["url"] == f"{REPO_URL}/latest/download/manifest.json"
    beta = hosted.file_request({"name": "beta-manifest.json"})
    assert beta["url"] == f"{REPO_URL}/download/{hosted.BETA_TAG}/beta-manifest.json"
    assert beta["size"] is None and beta["limit"] == hosted.MAX_MANIFEST
    assert hosted.safe_url(beta["url"]) == beta["url"]
    for refused in (
        {"name": "beta-manifest.json", "size": 100},
        {"name": "beta-manifest.json.sig", "size": 100},
        {"name": "other.json"},
    ):
        with pytest.raises(HubError):
            hosted.file_request(refused)


def test_the_direct_channel_names_the_same_urls():
    assert updates.direct_file("beta-manifest.json", None) == (
        f"{REPO_URL}/download/{hosted.BETA_TAG}/beta-manifest.json",
        hosted.MAX_MANIFEST,
    )
    assert updates.direct_file("manifest.json.sig", None) == (
        f"{REPO_URL}/latest/download/manifest.json.sig",
        hosted.MAX_SIGNATURE,
    )


def test_stable_offers_the_latest_stable_and_never_reads_beta(channel):
    key, folder, root, home = channel
    sign(folder, key, "manifest.json", "1.1.17", "stable")
    (folder / "beta-manifest.json").write_bytes(b"not read by stable")
    result = check(root, home, "stable")
    assert result["state"] == "available"
    assert result["update"]["version"] == "1.1.17"
    assert result["update"]["channel"] == "stable"


def test_beta_offers_the_newer_beta(channel):
    key, folder, root, home = channel
    sign(folder, key, "manifest.json", "1.1.17", "stable")
    sign(folder, key, "beta-manifest.json", "1.1.18", "beta")
    result = check(root, home, "beta")
    assert result["state"] == "available"
    assert result["update"]["version"] == "1.1.18"
    assert result["update"]["channel"] == "beta"


def test_on_a_tie_beta_gets_the_stable_build(channel):
    key, folder, root, home = channel
    sign(folder, key, "manifest.json", "1.1.18", "stable")
    sign(folder, key, "beta-manifest.json", "1.1.18", "beta")
    result = check(root, home, "beta")
    assert result["update"]["version"] == "1.1.18"
    assert result["update"]["channel"] == "stable"


def test_beta_without_a_beta_release_still_gets_stable(channel):
    key, folder, root, home = channel
    sign(folder, key, "manifest.json", "1.1.17", "stable")
    result = check(root, home, "beta")
    assert result["state"] == "available"
    assert result["update"]["version"] == "1.1.17"


def test_stable_refuses_a_beta_in_the_latest_slot(channel):
    key, folder, root, home = channel
    sign(folder, key, "manifest.json", "1.1.18", "beta")
    result = check(root, home, "stable")
    assert result["state"] == "error"
    assert "Stable doesn't offer" in result["error"]
    assert "update" not in result


def test_an_unknown_channel_is_refused(channel):
    key, folder, root, home = channel
    sign(folder, key, "manifest.json", "1.1.17", "nightly")
    result = check(root, home, "stable")
    assert result["state"] == "error"
    assert "channel is unknown" in result["error"]


def test_a_manifest_without_a_channel_is_stable(channel):
    key, folder, root, home = channel
    sign(folder, key, "manifest.json", "1.1.17")
    keys = updates.public_keys(json.loads((root / updates.CHANNEL_FILE).read_text("utf-8")))
    raw = (folder / "manifest.json").read_bytes()
    checked = updates.verify_manifest(raw, (folder / "manifest.json.sig").read_bytes(), keys)
    assert checked["channel"] == "stable"


def test_the_channel_is_signed_so_a_relay_cannot_move_a_beta(channel):
    key, folder, root, home = channel
    raw = sign(folder, key, "beta-manifest.json", "1.1.18", "beta")
    signature = (folder / "beta-manifest.json.sig").read_bytes()
    moved = raw.replace(b'"channel": "beta"', b'"channel": "stable"')
    assert moved != raw
    keys = updates.public_keys(json.loads((root / updates.CHANNEL_FILE).read_text("utf-8")))
    with pytest.raises(updates.UpdateError, match="isn't signed"):
        updates.verify_manifest(moved, signature, keys)
    sign(folder, key, "manifest.json", "1.1.17", "stable")
    (folder / "beta-manifest.json").write_bytes(moved)
    result = check(root, home, "beta")
    assert result["update"]["version"] == "1.1.17"  # The moved beta is ignored, not offered.


def test_beta_then_stable_never_downgrades(channel):
    key, folder, root, home = channel
    sign(folder, key, "manifest.json", "1.1.17", "stable")
    sign(folder, key, "beta-manifest.json", "1.1.18", "beta")
    assert check(root, home, "beta", current="1.1.18")["state"] == "current"
    stable = check(root, home, "stable", current="1.1.18")
    assert stable["state"] == "current"
    assert stable["ahead"] is True  # Newer than the latest stable: waits for the next one.
    assert "update" not in stable
    seen = json.loads((home / "updates" / "seen.json").read_text("utf-8"))
    assert seen == {"stable": "1.1.17", "beta": "1.1.18"}


def test_each_channel_keeps_its_own_rollback_mark(channel):
    key, folder, root, home = channel
    sign(folder, key, "manifest.json", "1.1.17", "stable")
    sign(folder, key, "beta-manifest.json", "1.1.18", "beta")
    assert check(root, home, "beta")["update"]["version"] == "1.1.18"
    # A replayed older beta is refused on its own lane; the stable offer still stands.
    sign(folder, key, "beta-manifest.json", "1.1.17", "beta")
    result = check(root, home, "beta")
    assert result["update"]["version"] == "1.1.17"
    assert result["update"]["channel"] == "stable"
    seen = json.loads((home / "updates" / "seen.json").read_text("utf-8"))
    assert seen["beta"] == "1.1.18"


def test_a_beta_replay_below_its_own_mark_is_refused_even_above_stable(channel):
    """Beta's mark (1.1.18) refuses a replayed beta 1.1.17, though stable's mark (1.1.16) would allow it."""
    key, folder, root, home = channel
    sign(folder, key, "manifest.json", "1.1.16", "stable")
    sign(folder, key, "beta-manifest.json", "1.1.18", "beta")
    assert check(root, home, "beta")["update"]["version"] == "1.1.18"
    sign(folder, key, "beta-manifest.json", "1.1.17", "beta")
    result = check(root, home, "beta")
    assert (
        result["state"] == "current"
    )  # Stable 1.1.16 is not newer than 1.1.16; the replay is refused.
    assert "update" not in result


def test_a_stale_stable_is_still_refused(channel):
    key, folder, root, home = channel
    sign(folder, key, "manifest.json", "1.1.17", "stable")
    assert check(root, home, "stable")["state"] == "available"
    sign(folder, key, "manifest.json", "1.1.16", "stable")
    result = check(root, home, "stable")
    assert result["state"] == "error"
    assert "offered 1.1.16 after offering 1.1.17" in result["error"]


def test_promoting_the_beta_drops_the_beta_offer_and_its_staged_download(channel):
    """The same version later offered as stable (a promotion): the staged beta download is dropped."""
    key, folder, root, home = channel
    sign(folder, key, "manifest.json", "1.1.17", "stable")
    sign(folder, key, "beta-manifest.json", "1.1.18", "beta")
    running = updater(root, home, "beta")  # One running Updater: the person switches its channel.
    assert asyncio.run(running.check())["update"]["channel"] == "beta"
    staged = home / "updates" / updates.READY
    staged.write_text("{}", encoding="utf-8")
    sign(folder, key, "manifest.json", "1.1.18", "stable")
    running.track = lambda: "stable"
    result = asyncio.run(running.check())
    assert result["update"]["version"] == "1.1.18"
    assert result["update"]["channel"] == "stable"
    assert not staged.exists()


def test_a_staged_beta_is_not_restored_once_stable_is_chosen(channel):
    key, folder, root, home = channel
    sign(folder, key, "manifest.json", "1.1.17", "stable")
    # The beta build's delta from the running version, so a staged record would restore it.
    checked = json.loads(sign(folder, key, "beta-manifest.json", "1.1.18", "beta"))
    checked["deltas"] = [
        {
            "format": 1,
            "from": "a" * 64,
            "to": "b" * 64,
            "name": "foldmate-1.1.18-from-aaaaaaaaaaaaaaaa.delta",
            "size": 100,
            "sha256": "c" * 64,
            "images": [],
        }
    ]
    raw = json.dumps(checked).encode()
    (folder / "beta-manifest.json").write_bytes(raw)
    signature = base64.b64encode(key.sign(raw))
    (folder / "beta-manifest.json.sig").write_bytes(signature)
    record = {
        "format": 1,
        "from": "a" * 64,
        "to": "b" * 64,
        "manifest": base64.b64encode(raw).decode("ascii"),
        "signature": signature.decode("ascii"),
    }
    (home / "updates").mkdir(parents=True, exist_ok=True)
    (home / "updates" / updates.READY).write_text(json.dumps(record), encoding="utf-8")

    def make(track):
        return updates.Updater(
            root,
            home,
            "1.1.16",
            packaged=False,
            release_id=lambda: "a" * 64,
            staged_ok=lambda release: True,
            track=lambda: track,
        )

    assert make("beta")._ready_record() is not None
    assert make("stable")._ready_record() is None


def load_make_release():
    spec = importlib.util.spec_from_file_location(
        "make_release_1118", ROOT / "scripts" / "make_release.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_beta_publish_commands_use_a_prerelease_never_latest(tmp_path, capsys):
    """print_publish: a beta prints a prerelease create and the rolling channel-beta upload; stable keeps --latest."""
    manifest = {
        "channel": "beta",
        "summary": "s",
        "notes": [],
        "package": {"name": "a.zip"},
        "installer": {"name": "Setup.exe"},
        "deltas": [],
        "images": [],
    }
    load_make_release().print_publish("99.1.0", tmp_path, manifest)
    beta = capsys.readouterr().out
    assert "--prerelease" in beta and "--latest" not in beta
    assert "gh release upload channel-beta" in beta and "beta-manifest.json" in beta
    load_make_release().print_publish("99.1.0", tmp_path, manifest | {"channel": "stable"})
    stable = capsys.readouterr().out
    assert "--latest" in stable and "--prerelease" not in stable


def test_the_release_tool_builds_a_beta_the_beta_channel_reads(tmp_path):
    """make_release.py build --channel beta: beta-manifest.json only, which the beta channel reads
    and Stable does not; the publish hint names a prerelease, never latest."""
    key_file = tmp_path / "keys" / "release.pem"
    key_file.parent.mkdir()
    made = subprocess.run(  # noqa: S603 -- the project's own release tool, synthetic paths
        [
            sys.executable,
            str(ROOT / "scripts" / "make_release.py"),
            "keygen",
            "--out",
            str(key_file),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    public = made.stdout.strip().split()[-1]
    out = tmp_path / "release"
    subprocess.run(  # noqa: S603
        [
            sys.executable,
            str(ROOT / "scripts" / "make_release.py"),
            "build",
            "--version",
            "99.1.0",
            "--key",
            str(key_file),
            "--summary",
            "A synthetic beta.",
            "--note",
            "Synthetic.",
            "--channel",
            "beta",
            "--out",
            str(out),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert (out / "beta-manifest.json").is_file() and (out / "beta-manifest.json.sig").is_file()
    assert not (out / "manifest.json").exists()
    install = tmp_path / "install"
    (install / "config").mkdir(parents=True)
    (install / "config" / "update-channel.json").write_text(
        json.dumps({"kind": "folder", "folder": str(out), "public_keys": [public]}),
        encoding="utf-8",
    )
    beta = asyncio.run(
        updates.Updater(
            install, tmp_path / "home", "99.0.0", packaged=False, track=lambda: "beta"
        ).check()
    )
    assert beta["update"]["version"] == "99.1.0" and beta["update"]["channel"] == "beta"
    stable = asyncio.run(
        updates.Updater(
            install, tmp_path / "home2", "99.0.0", packaged=False, track=lambda: "stable"
        ).check()
    )
    assert stable["state"] == "error"  # No stable manifest in this folder: Stable has nothing.
