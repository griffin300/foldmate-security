"""Foldmate's own updates (bot_shell/updates.py): signed, verified, applied with rollback.

Synthetic keys, releases and install folders only; nothing contacts the network.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bot_shell import updates

ROOT = Path(__file__).resolve().parents[2]


def raw_public(key: Ed25519PrivateKey) -> str:
    return base64.b64encode(
        key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode()


def package(
    path: Path,
    files: dict[str, bytes],
    *,
    listed: dict[str, str] | None = None,
    deflate: bool = False,
) -> Path:
    method = zipfile.ZIP_DEFLATED if deflate else zipfile.ZIP_STORED
    with zipfile.ZipFile(path, "w", method) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
        names = listed or {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
        archive.writestr(updates.RELEASE_LIST, json.dumps({"files": names}))
    return path


def release(
    folder: Path,
    key: Ed25519PrivateKey,
    version: str,
    files: dict[str, bytes],
    *,
    damage: bool = False,
    **extra,
) -> dict:
    folder.mkdir(parents=True, exist_ok=True)
    name = f"foldmate-{version}.zip"
    zipped = package(folder / name, files, deflate=damage)
    if damage:  # Signed as damaged: the first entry's compressed data is overwritten.
        data = bytearray(zipped.read_bytes())
        with zipfile.ZipFile(zipped) as archive:
            offset = archive.infolist()[0].header_offset
        start = offset + 30 + int.from_bytes(data[offset + 26 : offset + 28], "little")
        start += int.from_bytes(data[offset + 28 : offset + 30], "little")
        data[start + 4 : start + 36] = b"\xff" * 32
        zipped.write_bytes(bytes(data))
    manifest = {
        "format": 1,
        "product": "foldmate",
        "version": version,
        "released": "2026-10-15",
        "summary": "Faster search and a compact loader.",
        "notes": ["Search routes fresh questions faster.", "A compact Load model panel."],
        "package": {
            "name": name,
            "size": zipped.stat().st_size,
            "sha256": updates.sha256_of(zipped),
        },
    } | extra
    raw = json.dumps(manifest).encode()
    (folder / "manifest.json").write_bytes(raw)
    (folder / "manifest.json.sig").write_bytes(base64.b64encode(key.sign(raw)))
    return manifest


def install_root(tmp_path: Path, key: Ed25519PrivateKey, channel: Path) -> Path:
    root = tmp_path / "install"
    (root / "config").mkdir(parents=True)
    (root / "bot_shell").mkdir()
    (root / "bot_shell" / "a.py").write_text("old a\n", encoding="utf-8")
    (root / "config" / "update-channel.json").write_text(
        json.dumps({"kind": "folder", "folder": str(channel), "public_keys": [raw_public(key)]}),
        encoding="utf-8",
    )
    return root


def test_versions_compare_by_date_and_build():
    assert updates.newer("2026.10.01", "2026.09.30")
    assert updates.newer("2026.09.30.2", "2026.09.30")
    assert not updates.newer("2026.09.30", "2026.09.30")
    assert not updates.newer("2026.09.29.9", "2026.09.30")
    for bad in ("1.0", "2026-10-01", "2026.10.01.1234", "", "v2026.10.01"):
        with pytest.raises(updates.UpdateError):
            updates.version_key(bad)


def test_only_a_manifest_signed_by_a_shipped_key_is_believed(tmp_path):
    key, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    manifest = release(tmp_path / "r", key, "2026.10.15", {"bot_shell/a.py": b"new"})
    raw = (tmp_path / "r" / "manifest.json").read_bytes()
    signature = (tmp_path / "r" / "manifest.json.sig").read_bytes()
    keys = updates.public_keys({"public_keys": [raw_public(key)]})
    assert updates.verify_manifest(raw, signature, keys)["version"] == manifest["version"]
    tampered = raw.replace(b"Faster", b"Slower")
    with pytest.raises(updates.UpdateError, match="isn't signed"):
        updates.verify_manifest(tampered, signature, keys)
    wrong = updates.public_keys({"public_keys": [raw_public(other)]})
    with pytest.raises(updates.UpdateError, match="isn't signed"):
        updates.verify_manifest(raw, signature, wrong)
    with pytest.raises(updates.UpdateError):
        updates.verify_manifest(raw, b"not base64!!", keys)
    with pytest.raises(updates.UpdateError, match="set up for this build"):
        updates.public_keys({})


@pytest.mark.parametrize(
    "change",
    [
        {"product": "other"},
        {"format": 2},
        {"version": "1.2"},
        {"released": "soon"},
        {"summary": ""},
        {"summary": "x" * 401},
        {"summary": "bad\x07bell"},
        {"notes": ["n"] * 13},
        {"package": {"name": "../evil.zip", "size": 4096, "sha256": "a" * 64}},
        {"package": {"name": "foldmate-2026.10.15.zip", "size": 10, "sha256": "a" * 64}},
        {"package": {"name": "foldmate-2026.10.15.zip", "size": 4096, "sha256": "nothex"}},
    ],
)
def test_the_manifest_schema_is_strict(change):
    good = {
        "format": 1,
        "product": "foldmate",
        "version": "2026.10.15",
        "released": "2026-10-15",
        "summary": "s",
        "notes": [],
        "package": {"name": "foldmate-2026.10.15.zip", "size": 4096, "sha256": "a" * 64},
    }
    assert updates.check_manifest(good)["version"] == "2026.10.15"
    with pytest.raises(updates.UpdateError):
        updates.check_manifest(good | change)


@pytest.mark.parametrize(
    "name",
    [
        "../outside.py",
        "/abs/path.py",
        "C:/windows/x.dll",
        "bot_shell/../../x.py",
        ".venv/Lib/site.py",
        "work/local-llama/api-key.txt",
        ".env",
        "bot_shell/.hidden",
        "random-root/file.txt",
        "bot_shell\\x.py",
    ],
)
def test_a_package_may_write_only_inside_foldmates_own_folders(tmp_path, name):
    assert not updates.allowed(name)
    with pytest.raises(updates.UpdateError):
        updates.check_package(package(tmp_path / "p.zip", {name: b"x"}))


def test_links_unlisted_files_and_list_mismatches_are_refused(tmp_path):
    good = package(tmp_path / "good.zip", {"bot_shell/a.py": b"a", "pyproject.toml": b"t"})
    assert set(updates.check_package(good)) == {"bot_shell/a.py", "pyproject.toml"}
    link = tmp_path / "link.zip"
    with zipfile.ZipFile(link, "w") as archive:
        info = zipfile.ZipInfo("bot_shell/link.py")
        info.external_attr = (0o120777) << 16  # A symlink entry.
        archive.writestr(info, "/etc/passwd")
        archive.writestr(
            updates.RELEASE_LIST, json.dumps({"files": {"bot_shell/link.py": "a" * 64}})
        )
    with pytest.raises(updates.UpdateError, match="link"):
        updates.check_package(link)
    extra = package(
        tmp_path / "extra.zip",
        {"bot_shell/a.py": b"a", "bot_shell/b.py": b"b"},
        listed={"bot_shell/a.py": hashlib.sha256(b"a").hexdigest()},
    )
    with pytest.raises(updates.UpdateError, match="doesn't name"):
        updates.check_package(extra)
    missing = package(
        tmp_path / "missing.zip",
        {"bot_shell/a.py": b"a"},
        listed={"bot_shell/a.py": "0" * 64, "bot_shell/gone.py": "1" * 64},
    )
    with pytest.raises(updates.UpdateError):
        updates.check_package(missing)


async def test_check_download_and_install_with_backup(tmp_path):
    key = Ed25519PrivateKey.generate()
    channel = tmp_path / "channel"
    root = install_root(tmp_path, key, channel)
    home = tmp_path / "home"
    updater = updates.Updater(root, home, current="2026.09.30")
    release(
        channel,
        key,
        "99.0.0",
        {"bot_shell/a.py": b"new a\n", "bot_shell/added.py": b"added\n"},
    )
    view = await updater.check()
    assert view["state"] == "available" and view["update"]["version"] == "99.0.0"
    assert view["update"]["notes"][0].startswith("Search routes")
    ready = await updater.download()
    assert ready["state"] == "ready" and (home / "updates" / "pending.json").is_file()
    assert (root / "bot_shell" / "a.py").read_text(encoding="utf-8") == "old a\n"  # Not yet.
    result = updates.apply_pending(root, home)
    assert result is not None and result["ok"] and result["replaced"] == 1 and result["added"] == 1
    assert (root / "bot_shell" / "a.py").read_text(encoding="utf-8") == "new a\n"
    assert (root / "bot_shell" / "added.py").is_file()
    assert (Path(result["backup"]) / "bot_shell" / "a.py").read_text(encoding="utf-8") == "old a\n"
    assert not (home / "updates" / "pending.json").exists()
    assert updates.apply_pending(root, home) is None  # Nothing scheduled: nothing happens.
    assert updater.view()["last_install"]["ok"] is True


async def test_no_channel_the_same_version_and_a_tampered_package(tmp_path):
    key = Ed25519PrivateKey.generate()
    channel = tmp_path / "channel"
    root = install_root(tmp_path, key, channel)
    home = tmp_path / "home"
    bare = tmp_path / "bare"
    bare.mkdir()
    assert (await updates.Updater(bare, home).check())["state"] == "not_set_up"
    release(channel, key, "2026.09.30", {"bot_shell/a.py": b"same"})
    assert (await updates.Updater(root, home, current="2026.09.30").check())["state"] == "current"
    release(channel, key, "2026.10.15", {"bot_shell/a.py": b"new"})
    updater = updates.Updater(root, home, current="2026.09.30")
    assert (await updater.check())["state"] == "available"
    with zipfile.ZipFile(channel / "foldmate-2026.10.15.zip", "a") as archive:
        archive.writestr("bot_shell/sneaky.py", b"x")  # Changes the bytes the signature covers.
    failed = await updater.download()
    assert failed["state"] == "error" and not (home / "updates" / "pending.json").exists()
    assert not list((home / "updates").glob("foldmate-*.zip"))


CURRENT = "2026.09.30"


def scheduled(tmp_path: Path, files: dict[str, bytes], **extra) -> tuple[Path, Path]:
    """A signed release, checked and downloaded the app's own way, waiting for the next start.
    The install folder has bot_shell/a.py ("old a") and bot_shell/b.py ("old b")."""
    key = Ed25519PrivateKey.generate()
    channel = tmp_path / "channel"
    root = install_root(tmp_path, key, channel)
    (root / "bot_shell" / "b.py").write_text("old b\n", encoding="utf-8")
    home = tmp_path / "home"
    release(channel, key, "2026.10.15", files, **extra)
    updater = updates.Updater(root, home, current=CURRENT)
    assert asyncio.run(updater.check())["state"] == "available"
    assert asyncio.run(updater.download())["state"] == "ready"
    return root, home


THREE = {"bot_shell/a.py": b"new a\n", "bot_shell/b.py": b"new b\n", "bot_shell/c.py": b"c\n"}


def unchanged(root: Path) -> bool:
    return (
        (root / "bot_shell" / "a.py").read_text(encoding="utf-8") == "old a\n"
        and (root / "bot_shell" / "b.py").read_text(encoding="utf-8") == "old b\n"
        and not (root / "bot_shell" / "c.py").exists()
        and not list((root / "bot_shell").glob("*.foldmate-update"))
    )


def test_a_rollback_clears_half_written_copies_under_either_suffix(tmp_path):
    """A copy half-written by an update from before the rename (2026-10-05) ends in .origami-update:
    the rollback removes it as it removes .foldmate-update."""
    root, backup = tmp_path / "root", tmp_path / "backup"
    (root / "bot_shell").mkdir(parents=True)
    (backup / "bot_shell").mkdir(parents=True)
    (root / "bot_shell" / "a.py").write_text("new a\n", encoding="utf-8")
    (backup / "bot_shell" / "a.py").write_text("old a\n", encoding="utf-8")
    for suffix in (".foldmate-update", ".origami-update"):
        (root / "bot_shell" / ("a.py" + suffix)).write_text("half", encoding="utf-8")
    record = {"backup": str(backup), "replaced": ["bot_shell/a.py"], "added": []}
    assert updates._roll_back(root, record) == []
    assert sorted(p.name for p in (root / "bot_shell").iterdir()) == ["a.py"]
    assert (root / "bot_shell" / "a.py").read_text(encoding="utf-8") == "old a\n"


def writes_into(root: Path, monkeypatch, fail_on: int, error: BaseException) -> None:
    """os.replace fails on the nth write into the install folder (not the app's own records)."""
    real_replace = updates.os.replace
    calls = []

    def flaky(source, target):
        if Path(target).is_relative_to(root):
            calls.append(target)
            if len(calls) == fail_on:
                raise error
        return real_replace(source, target)

    monkeypatch.setattr(updates.os, "replace", flaky)


def test_a_failure_part_way_restores_every_file(tmp_path, monkeypatch):
    root, home = scheduled(tmp_path, THREE)
    writes_into(root, monkeypatch, 2, OSError("disk full"))
    result = updates.apply_pending(root, home, current=CURRENT)
    assert result is not None and result["ok"] is False and "Nothing was changed" in result["error"]
    assert unchanged(root)
    assert not (home / "updates" / "pending.json").exists()  # One attempt; never a loop at start.
    assert not (home / "updates" / "applying.json").exists()


def test_an_interrupt_part_way_restores_every_file_then_stops(tmp_path, monkeypatch):
    """Review 2026-09-30: only some errors used to roll back; an interrupt left mixed files."""
    root, home = scheduled(tmp_path, THREE)
    writes_into(root, monkeypatch, 2, KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        updates.apply_pending(root, home, current=CURRENT)
    assert unchanged(root)
    last = json.loads((home / "updates" / "last-result.json").read_text(encoding="utf-8"))
    assert last["ok"] is False and "Nothing was changed" in last["error"]


def test_a_crash_part_way_is_undone_at_the_next_start(tmp_path):
    """Review 2026-09-30: a killed launcher left new and old files mixed with no record. Now the
    journal saved before the first write is found at the next start and undone first."""
    root, home = scheduled(tmp_path, THREE)
    crash = (
        "import os, sys\n"
        "from pathlib import Path\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        "from bot_shell import updates\n"
        f"root = Path({str(root)!r})\n"
        "real = os.replace\n"
        "seen = []\n"
        "def dying(source, target):\n"
        "    if Path(target).is_relative_to(root):\n"
        "        seen.append(target)\n"
        "        if len(seen) == 2:\n"
        "            os._exit(9)  # Power loss: no except, no finally.\n"
        "    return real(source, target)\n"
        "updates.os.replace = dying\n"
        f"updates.apply_pending(root, Path({str(home)!r}), current={CURRENT!r})\n"
    )
    died = subprocess.run([sys.executable, "-c", crash], capture_output=True, check=False)  # noqa: S603
    assert died.returncode == 9
    assert (root / "bot_shell" / "a.py").read_text(encoding="utf-8") == "new a\n"  # Mixed now.
    assert (home / "updates" / "applying.json").is_file()
    result = updates.apply_pending(root, home, current=CURRENT)
    assert result is not None and result["ok"] is False and "undone" in result["error"]
    assert unchanged(root)
    assert not (home / "updates" / "applying.json").exists()


def test_the_install_trusts_the_signature_not_the_marker(tmp_path):
    """Review 2026-09-30: the marker named any package and carried its own sha256, so another
    process of the same user could have an unsigned zip installed. Now only a manifest signed by
    a shipped key, for a newer version, installs, from the package that manifest names."""
    root, home = scheduled(tmp_path, THREE)
    folder = home / "updates"
    marker = json.loads((folder / "pending.json").read_text(encoding="utf-8"))
    evil = package(tmp_path / "evil.zip", {"bot_shell/a.py": b"attacker\n"})
    cases = [
        {"version": "2026.10.15", "package": str(evil), "sha256": updates.sha256_of(evil)},
        marker | {"signature": base64.b64encode(b"x" * 64).decode()},
        marker
        | {
            "manifest": base64.b64encode(
                base64.b64decode(marker["manifest"]).replace(b"2026.10.15", b"2026.10.16")
            ).decode()
        },
    ]
    for case in cases:
        (folder / "pending.json").write_text(json.dumps(case), encoding="utf-8")
        result = updates.apply_pending(root, home, current=CURRENT)
        assert result is not None and result["ok"] is False, case
        assert unchanged(root)
    # The genuine marker is refused for a version that isn't newer than the installed one.
    (folder / "pending.json").write_text(json.dumps(marker), encoding="utf-8")
    result = updates.apply_pending(root, home, current="2026.10.15")
    assert result is not None and "isn't newer" in result["error"] and unchanged(root)
    # And installs when it is.
    (folder / "pending.json").write_text(json.dumps(marker), encoding="utf-8")
    assert updates.apply_pending(root, home, current=CURRENT)["ok"] is True


def test_a_package_changed_after_download_is_not_installed(tmp_path):
    root, home = scheduled(tmp_path, THREE)
    with zipfile.ZipFile(home / "updates" / "foldmate-2026.10.15.zip", "a") as archive:
        archive.writestr("bot_shell/sneaky.py", b"x")
    result = updates.apply_pending(root, home, current=CURRENT)
    assert result is not None and not result["ok"] and "signature" in result["error"]
    assert unchanged(root) and not (root / "bot_shell" / "sneaky.py").exists()


def test_a_signed_but_damaged_package_is_reported_not_raised(tmp_path):
    """Review 2026-09-30: zlib and other zip errors escaped apply_pending. A release signed with
    a damaged entry is refused with a message, and nothing changes."""
    payload = bytes(range(256)) * 64
    root, home = scheduled(
        tmp_path, {"bot_shell/a.py": payload, "bot_shell/c.py": b"c\n"}, damage=True
    )
    result = updates.apply_pending(root, home, current=CURRENT)
    assert result is not None and result["ok"] is False and "Nothing was changed" in result["error"]
    assert unchanged(root)


def test_only_one_launcher_installs(tmp_path):
    """Review 2026-09-30: two launchers at once (tray autostart and a click) could both
    install. The second finds the install lock held and leaves the update alone."""
    root, home = scheduled(tmp_path, THREE)
    with updates._install_lock(home / "updates") as mine:
        assert mine
        holder = (
            "import sys\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from bot_shell import updates\n"
            f"print(updates.apply_pending(Path({str(root)!r}), Path({str(home)!r}), current={CURRENT!r}))\n"
        )
        other = subprocess.run(  # noqa: S603
            [sys.executable, "-c", holder], capture_output=True, text=True, check=True
        )
        assert other.stdout.strip() == "None"
        assert unchanged(root) and (home / "updates" / "pending.json").is_file()
    assert updates.apply_pending(root, home, current=CURRENT)["ok"] is True


def test_the_previous_version_comes_back_when_the_update_does_not_start(tmp_path):
    root, home = scheduled(tmp_path, THREE)
    assert updates.apply_pending(root, home, current=CURRENT)["ok"] is True
    assert (root / "bot_shell" / "c.py").is_file()
    undone = updates.undo_install(root, home)
    assert undone is not None and "2026.09.30 was put back" in undone["error"]
    assert unchanged(root)
    assert updates.undo_install(root, home) is None  # Once only.


def test_the_launcher_restores_the_previous_version_once(tmp_path, monkeypatch):
    from bot_shell import launch

    starts = []
    (tmp_path / "updates").mkdir()
    (tmp_path / "updates" / "pending.json").write_text("{}")
    monkeypatch.setattr(launch, "HOME", tmp_path)
    monkeypatch.setattr(launch, "restrict_directory", lambda _path: None)
    monkeypatch.setattr(launch, "ready", lambda: bool(starts) and starts[-1] == "ready")
    monkeypatch.setattr(launch, "owned_alive", lambda: False)
    outcomes = iter([False, True])

    def start():
        ok = next(outcomes)
        starts.append("ready" if ok else "exited")
        return ok

    monkeypatch.setattr(launch, "start_backend", start)
    undone = []
    monkeypatch.setattr(updates, "apply_pending", lambda *_a: {"ok": True})
    monkeypatch.setattr(updates, "undo_install", lambda *_a: undone.append(1) or {"ok": False})
    launch.launch(open_ui=False)
    assert starts == ["exited", "ready"] and undone == [1]
    # Without a fresh install, a backend that stops is reported, never "rolled back".
    starts.clear()
    undone.clear()
    outcomes = iter([False])
    monkeypatch.setattr(updates, "apply_pending", lambda *_a: None)
    with pytest.raises(RuntimeError, match="did not start"):
        launch.launch(open_ui=False)
    assert undone == []


@pytest.mark.skipif(sys.platform != "win32", reason="Windows junctions")
def test_a_junction_out_of_the_install_folder_is_not_followed(tmp_path):
    import _winapi

    root, home = scheduled(tmp_path, {"bot_shell/sub/x.py": b"x\n"})
    outside = tmp_path / "outside"
    outside.mkdir()
    _winapi.CreateJunction(str(outside), str(root / "bot_shell" / "sub"))
    result = updates.apply_pending(root, home, current=CURRENT)
    assert result is not None and result["ok"] is False and "outside Foldmate" in result["error"]
    assert not (outside / "x.py").exists()


def test_windows_name_tricks_are_refused(tmp_path):
    for name in ("bot_shell/CON", "bot_shell/nul.txt", "bot_shell/com1.py", "bot_shell/web.py."):
        assert not updates.allowed(name), name
    assert not updates.allowed("bot_shell/a ") and updates.allowed("bot_shell/console.py")
    twice = tmp_path / "twice.zip"
    with zipfile.ZipFile(twice, "w") as archive:
        archive.writestr("bot_shell/A.py", b"1")
        archive.writestr("bot_shell/a.py", b"2")
        archive.writestr(
            updates.RELEASE_LIST,
            json.dumps(
                {
                    "files": {
                        "bot_shell/A.py": hashlib.sha256(b"1").hexdigest(),
                        "bot_shell/a.py": hashlib.sha256(b"2").hexdigest(),
                    }
                }
            ),
        )
    with pytest.raises(updates.UpdateError, match="twice"):
        updates.check_package(twice)
    assert not updates.VERSION.fullmatch("\u0662026.09.30")  # Arabic-Indic digit.


async def test_stale_and_replayed_manifests_are_refused(tmp_path):
    key = Ed25519PrivateKey.generate()
    channel = tmp_path / "channel"
    root = install_root(tmp_path, key, channel)
    home = tmp_path / "home"
    release(channel, key, "2026.10.15", {"bot_shell/a.py": b"new"}, expires="2026.01.01")
    view = await updates.Updater(root, home, current=CURRENT).check()
    assert view["state"] == "error" and "unreadable" in view["error"]  # Wrong date format.
    release(channel, key, "2026.10.15", {"bot_shell/a.py": b"new"}, expires="2020-01-01")
    view = await updates.Updater(root, home, current=CURRENT).check()
    assert view["state"] == "error" and "out of date" in view["error"]
    release(channel, key, "2026.10.20", {"bot_shell/a.py": b"newer"}, expires="2999-01-01")
    assert (await updates.Updater(root, home, current=CURRENT).check())["state"] == "available"
    # A channel that later offers an older (still signed) release is ignored.
    release(channel, key, "2026.10.15", {"bot_shell/a.py": b"new"})
    view = await updates.Updater(root, home, current=CURRENT).check()
    assert view["state"] == "error" and "after offering 2026.10.20" in view["error"]


def test_the_release_tool_refuses_to_ship_a_private_key(tmp_path):
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "make_release", ROOT / "scripts" / "make_release.py"
    )
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    fake = tmp_path / "tree"
    (fake / "scripts").mkdir(parents=True)
    (fake / "scripts" / "run.py").write_text("print(1)\n", encoding="utf-8")
    assert tool.release_files(fake) == ["scripts/run.py"]
    (fake / "config").mkdir()
    (fake / "config" / "signing.pem").write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit, match="private key"):
        tool.release_files(fake)
    (fake / "config" / "signing.pem").unlink()
    (fake / "config" / "notes.txt").write_bytes(b"-----BEGIN " + b"PRIVATE KEY" + b"-----\n")
    with pytest.raises(SystemExit, match="private key"):
        tool.release_files(fake)


def test_the_release_tool_builds_what_the_app_accepts(tmp_path):
    """keygen + build from this project, then the app's own check and download."""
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
            "99.0.0",
            "--key",
            str(key_file),
            "--summary",
            "A test release.",
            "--note",
            "Synthetic.",
            "--out",
            str(out),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    install = tmp_path / "install"
    (install / "config").mkdir(parents=True)
    (install / "config" / "update-channel.json").write_text(
        json.dumps({"kind": "folder", "folder": str(out), "public_keys": [public]}),
        encoding="utf-8",
    )
    updater = updates.Updater(install, tmp_path / "home")
    assert asyncio.run(updater.check())["update"]["version"] == "99.0.0"
    assert asyncio.run(updater.download())["state"] == "ready"
    with zipfile.ZipFile(out / "foldmate-99.0.0.zip") as archive:
        names = set(archive.namelist())
        version = archive.read("bot_shell/version.py").decode()
    assert 'RELEASE = "99.0.0"' in version
    assert not any(name.startswith(("tests/", ".venv", ".git", "work/")) for name in names)
    assert ".env" not in names
    assert "bot_shell/updates.py" in names
    # Foldmate's own clients ship with it (the Developer panel names their folder).
    assert {"sdk/python/foldmate_sdk/__init__.py", "sdk/js/index.js"} <= names
    # The private key never ships, and keygen refuses a path inside the project.
    refused = subprocess.run(  # noqa: S603
        [
            sys.executable,
            str(ROOT / "scripts" / "make_release.py"),
            "keygen",
            "--out",
            str(ROOT / "scratch-key.pem"),
        ],
        capture_output=True,
        text=True,
    )
    assert refused.returncode != 0 and not (ROOT / "scratch-key.pem").exists()


def test_the_view_reports_a_failed_bundle_recheck(tmp_path, monkeypatch):
    """Launch speed part 2: the Updates panel tells the person when the background re-hash of
    this installed bundle found it changed (bot_shell/launch_check.py)."""
    from bot_shell import launch_check

    monkeypatch.setattr(launch_check, "damaged", launch_check.threading.Event())
    updater = updates.Updater(tmp_path / "root", tmp_path / "home", current="2026.09.30")
    assert "integrity" not in updater.view()
    launch_check.damaged.set()
    assert updater.view()["integrity"] == "damaged"
