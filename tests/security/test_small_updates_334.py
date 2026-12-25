"""Small updates for installed Foldmate (batch 334; handoff/spec-334-small-updates.md). The user:
"LM studio updates download in seconds and restart installed almost instantly." A signed delta
carries only the changed bundle files; the new version is assembled from the running one, staged
and verified in full before the restart, and applied by LocalBotSetup.exe --apply-update.
Synthetic version folders, keys and files; nothing reaches the network, nothing real is
installed, closed or started."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import shutil
import socket
import sys
import tarfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bot_shell import desktop_delta, desktop_install, quit_signal, updates
from bot_shell.release_manifest import REQUIRED, create, verify
from tests.security.test_updates import raw_public

BASE_VERSION, NEXT = "2026.10.13", "0.4.0"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def bundle(path: Path, label: str, extra: dict[str, bytes] | None = None) -> dict:
    for name in REQUIRED:
        file = path / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(b"PROGRAM_SAME_" + name.encode())
    for name, data in (extra or {}).items():
        file = path / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
    return create(path, label)


def versions(tmp_path: Path):
    """Two synthetic bundles: the next changes one file, adds one and removes one."""
    base = bundle(
        tmp_path / "base",
        "base",
        {"_internal/bot_shell/version.py": b"RELEASE = '2026.10.13'", "_internal/old.txt": b"OLD"},
    )
    target = bundle(
        tmp_path / "next",
        "next",
        {"_internal/bot_shell/version.py": b"RELEASE = '0.4.0'", "_internal/new.txt": b"NEW"},
    )
    return base, target


def add(archive: tarfile.TarFile, name: str, data: bytes, kind: bytes = tarfile.REGTYPE) -> None:
    info = tarfile.TarInfo(name)
    info.size, info.type = len(data), kind
    archive.addfile(info, io.BytesIO(data) if kind == tarfile.REGTYPE else None)


def make_delta(
    path: Path,
    base: dict,
    target: dict,
    folder: Path,
    *,
    plan: dict | None = None,
    files: dict[str, bytes] | None = None,
    release: bytes | None = None,
    extra: list[tuple[str, bytes, bytes]] = (),
) -> Path:
    changed = sorted(
        name
        for name, entry in target["files"].items()
        if base["files"].get(name, {}).get("sha256") != entry["sha256"]
    )
    plan = plan or {
        "format": 1,
        "from": base["release_id"],
        "to": target["release_id"],
        "files": changed,
        "removed": sorted(set(base["files"]) - set(target["files"])),
    }
    contents = (
        files if files is not None else {name: (folder / name).read_bytes() for name in changed}
    )
    with tarfile.open(path, "w:xz") as archive:
        add(archive, "delta.json", json.dumps(plan).encode())
        add(archive, "release.json", release or (folder / "release.json").read_bytes())
        for name, data in contents.items():
            add(archive, "files/" + name, data)
        for name, data, kind in extra:
            add(archive, name, data, kind)
    return path


@pytest.fixture
def installed(tmp_path, monkeypatch):
    """An installation running the base version (selected), with the startup check stubbed."""
    base, target = versions(tmp_path)
    manager = desktop_install.Installation(tmp_path / "local-appdata")
    home = tmp_path / "private-data"
    home.mkdir()
    (home / "state.enc").write_bytes(b"PRIVATE_SYNTHETIC_CIPHERTEXT")
    runtime = tmp_path / "inference"
    runtime.mkdir()
    with socket.socket() as port:
        port.bind(("127.0.0.1", 0))
        number = port.getsockname()[1]
    settings = {
        "version": 1,
        "data_home": str(home),
        "inference_home": str(runtime),
        "port": number,
    }
    monkeypatch.setattr(manager, "check", lambda target, settings: None)
    manager.install(tmp_path / "base", settings)
    assert manager.selection()["current"] == base["release_id"]
    return manager, base, target, settings


# ---- the manifest's deltas and images ----------------------------------------------------------
def signed_entry(base: str, to: str, *, version: str = NEXT, images=()) -> dict:
    return {
        "format": 1,
        "from": base,
        "to": to,
        "name": f"foldmate-{version}-from-{base[:16]}.delta",
        "size": 14_100_000,
        "sha256": "c" * 64,
        "images": list(images),
    }


def image_entry(role: str = "app", version: str = NEXT) -> dict:
    return {
        "role": role,
        "id": "sha256:" + "d" * 64,
        "name": f"foldmate-{version}-image-{role}.tar",
        "size": 500_000_000,
        "sha256": "e" * 64,
    }


def test_a_manifest_names_deltas_and_images_and_older_ones_name_none():
    a, b, to = "a" * 64, "b" * 64, "f" * 64
    deltas, images = updates.small_updates(
        {
            "deltas": [signed_entry(a, to, images=["app"]), signed_entry(b, to)],
            "images": [image_entry()],
        },
        NEXT,
    )
    assert [entry["from"] for entry in deltas] == [a, b]
    assert deltas[0]["images"] == ["app"] and set(images) == {"app"}
    assert updates.small_updates({}, NEXT) == ([], {})  # 2026.10.13 and earlier name none.
    later = signed_entry(b, to) | {"format": 2, "patches": True}
    assert updates.small_updates({"deltas": [later, signed_entry(a, to)]}, NEXT)[0][0]["from"] == a


@pytest.mark.parametrize(
    "deltas, images",
    [
        ("not a list", []),
        ([signed_entry("a" * 64, "f" * 64) | {"extra": 1}], []),
        ([signed_entry("a" * 64, "f" * 64), signed_entry("b" * 64, "e" * 64)], []),
        ([signed_entry("a" * 64, "f" * 64), signed_entry("a" * 64, "f" * 64)], []),
        ([signed_entry("a" * 64, "a" * 64)], []),
        (
            [
                signed_entry("a" * 64, "f" * 64)
                | {"name": "foldmate-0.4.0-from-bbbbbbbbbbbbbbbb.delta"}
            ],
            [],
        ),
        ([signed_entry("a" * 64, "f" * 64, version="0.4.1")], []),
        ([signed_entry("a" * 64, "f" * 64) | {"size": 300 * 1024 * 1024 + 1}], []),
        ([signed_entry("a" * 64, "f" * 64, images=["app"])], []),
        ([signed_entry(str(n) * 64, "f" * 64) for n in range(1, 6)], []),
        ([], [image_entry() | {"id": "sha256:xyz"}]),
        ([], [image_entry() | {"size": 2 * 1024**3}]),
        ([], [image_entry(), image_entry()]),
        ([], [image_entry(version="0.4.1")]),
    ],
)
def test_anything_malformed_drops_every_delta_so_the_installer_still_works(deltas, images):
    assert updates.small_updates({"deltas": deltas, "images": images}, NEXT) == ([], {})


def test_check_manifest_keeps_them_and_its_old_checks_hold():
    manifest = {
        "format": 1,
        "product": "foldmate",
        "version": NEXT,
        "released": "2026-10-20",
        "summary": "Small.",
        "package": {"name": f"foldmate-{NEXT}.zip", "size": 4096, "sha256": "0" * 64},
        "installer": {"name": f"Foldmate-Setup-{NEXT}.exe", "size": 4096, "sha256": "1" * 64},
        "deltas": [signed_entry("a" * 64, "f" * 64)],
    }
    checked = updates.check_manifest(manifest)
    assert checked["deltas"][0]["to"] == "f" * 64 and checked["images"] == {}
    assert updates.check_manifest(manifest | {"deltas": "broken"})["deltas"] == []


def test_the_direct_channel_asks_for_deltas_and_images_by_their_tag():
    from app.model_hub import foldmate_releases as hosted

    # The shipped repository, read from the code (its name is pinned by hash in test_update_channel_322).
    base = f"https://github.com/{hosted.REPOSITORY}/releases/download/"
    name = f"foldmate-{NEXT}-from-{'a' * 16}.delta"
    assert updates.direct_file(name, 14_100_000) == (f"{base}v{NEXT}/{name}", 14_100_000)
    image = "foldmate-2026.10.14-image-browser-service.tar"
    assert updates.direct_file(image, 1_500_000_000)[0] == f"{base}v2026.10.14/{image}"
    for bad, size in (
        (name, 300 * 1024 * 1024 + 1),
        (name, None),
        ("foldmate-0.4.0-from-A.delta", 99),
    ):
        with pytest.raises(updates.UpdateError):
            updates.direct_file(bad, size)


# ---- assembling and staging the new version ----------------------------------------------------
def test_a_delta_assembles_the_next_version_beside_the_running_one(installed, tmp_path):
    manager, base, target, _ = installed
    delta = make_delta(tmp_path / "x.delta", base, target, tmp_path / "next")
    staged = desktop_delta.prepare(delta, base["release_id"], target["release_id"], manager)
    assert staged == manager.releases / target["release_id"][:16]
    assert verify(staged) == target  # Every file, the new and the copied, against release.json.
    assert not (staged / "_internal" / "old.txt").exists()  # Removed by the new version.
    assert manager.selection()["current"] == base["release_id"]  # Nothing selected yet.
    assert not list(manager.programs.glob("staging-*"))  # The assembly folder is gone.


@pytest.mark.parametrize(
    "tamper",
    [
        "changed-bytes",
        "unlisted-member",
        "link-member",
        "dot-dot-name",
        "wrong-from",
        "wrong-to",
        "release-of-another-version",
        "missing-listed-file",
        "listed-file-not-in-release",
        "bad-order",
        "link-instead-of-file",
        "plan-from-another-base",
        "plan-and-base-of-another-version",
        "release-of-another-label",
    ],
)
def test_a_damaged_or_foreign_delta_is_refused_and_leaves_nothing(
    installed, tmp_path, monkeypatch, tamper
):
    """Each is refused while the delta is read, before anything is staged (stage() verifies the
    whole folder again, but never has to catch these)."""
    manager, base, target, _ = installed
    monkeypatch.setattr(manager, "stage", lambda folder: pytest.fail("staged"))
    folder = tmp_path / "next"
    path = tmp_path / "x.delta"
    a, b = base["release_id"], target["release_id"]
    if tamper == "changed-bytes":
        make_delta(
            path,
            base,
            target,
            folder,
            files={
                "_internal/bot_shell/version.py": b"RELEASE = '9.9.9'",
                "_internal/new.txt": b"NEW",
            },
        )
    elif tamper == "unlisted-member":
        make_delta(
            path, base, target, folder, extra=[("files/_internal/evil.py", b"x", tarfile.REGTYPE)]
        )
    elif tamper == "link-member":
        make_delta(
            path, base, target, folder, extra=[("files/_internal/new.txt", b"", tarfile.SYMTYPE)]
        )
    elif tamper == "dot-dot-name":
        make_delta(
            path, base, target, folder, extra=[("files/../../outside.txt", b"x", tarfile.REGTYPE)]
        )
    elif tamper == "wrong-from":
        a = "0" * 64
        make_delta(path, base, target, folder)
    elif tamper == "wrong-to":
        b = "1" * 64
        make_delta(path, base, target, folder)
    elif tamper == "release-of-another-version":
        make_delta(
            path, base, target, folder, release=(tmp_path / "base" / "release.json").read_bytes()
        )
    elif tamper == "missing-listed-file":
        make_delta(path, base, target, folder, files={"_internal/new.txt": b"NEW"})
    elif tamper == "listed-file-not-in-release":
        plan = {"format": 1, "from": a, "to": b, "files": ["_internal/evil.py"], "removed": []}
        make_delta(path, base, target, folder, plan=plan, files={"_internal/evil.py": b"x"})
    elif tamper == "bad-order":
        with tarfile.open(path, "w:xz") as archive:
            add(archive, "release.json", (folder / "release.json").read_bytes())
            add(archive, "delta.json", b"{}")
    elif tamper == "link-instead-of-file":
        version = (folder / "_internal" / "bot_shell" / "version.py").read_bytes()
        make_delta(
            path,
            base,
            target,
            folder,
            files={"_internal/bot_shell/version.py": version},
            extra=[("files/_internal/new.txt", b"", tarfile.SYMTYPE)],
        )
    elif tamper == "plan-from-another-base":
        plan = json.loads(json.dumps({"format": 1, "from": "0" * 64, "to": b, "removed": []}))
        plan["files"] = ["_internal/bot_shell/version.py", "_internal/new.txt"]
        make_delta(path, base, target, folder, plan=plan)
    elif tamper == "plan-and-base-of-another-version":
        a = "0" * 64  # Consistent with itself, but this PC runs another version.
        plan = {"format": 1, "from": a, "to": b, "removed": []}
        plan["files"] = ["_internal/bot_shell/version.py", "_internal/new.txt"]
        make_delta(path, base, target, folder, plan=plan)
    else:
        other = bundle(
            tmp_path / "other",
            "other",
            {"_internal/bot_shell/version.py": b"RELEASE = '0.4.0'", "_internal/new.txt": b"NEW"},
        )
        assert other["files"] == target["files"] and other["release_id"] != b
        make_delta(
            path, base, target, folder, release=(tmp_path / "other" / "release.json").read_bytes()
        )
    before = sorted(p.name for p in manager.releases.iterdir())
    with pytest.raises(desktop_delta.DeltaError):
        desktop_delta.prepare(path, a, b, manager)
    assert sorted(p.name for p in manager.releases.iterdir()) == before
    assert not list(manager.programs.glob("staging-*"))
    assert not (tmp_path / "outside.txt").exists()
    assert manager.selection()["current"] == base["release_id"]


def test_a_delta_from_another_version_than_the_running_one_is_refused(installed, tmp_path):
    manager, base, target, _ = installed
    delta = make_delta(tmp_path / "x.delta", base, target, tmp_path / "next")
    other = "2" * 64  # A rollback, or a skipped release: the PC doesn't run the delta's base.
    with pytest.raises(desktop_delta.DeltaError):
        desktop_delta.prepare(delta, other, target["release_id"], manager)


# ---- the Updater: check, download, restart -----------------------------------------------------
def release_folder(tmp_path: Path, key, base: dict, target: dict, *, delta_bytes: bytes) -> Path:
    published = tmp_path / "published"
    published.mkdir()
    setup = b"MZ synthetic full installer; never run " * 64
    name = f"foldmate-{NEXT}-from-{base['release_id'][:16]}.delta"
    (published / name).write_bytes(delta_bytes)
    (published / f"Foldmate-Setup-{NEXT}.exe").write_bytes(setup)
    manifest = {
        "format": 1,
        "product": "foldmate",
        "version": NEXT,
        "released": "2026-10-20",
        "summary": "The first number release.",
        "package": {"name": f"foldmate-{NEXT}.zip", "size": 4096, "sha256": "0" * 64},
        "installer": {
            "name": f"Foldmate-Setup-{NEXT}.exe",
            "size": len(setup),
            "sha256": sha(setup),
        },
        "deltas": [
            {
                "format": 1,
                "from": base["release_id"],
                "to": target["release_id"],
                "name": name,
                "size": (published / name).stat().st_size,
                "sha256": sha((published / name).read_bytes()),
                "images": [],
            }
        ],
    }
    raw = json.dumps(manifest).encode()
    (published / "manifest.json").write_bytes(raw)
    (published / "manifest.json.sig").write_bytes(base64.b64encode(key.sign(raw)))
    return published


def updater_for(
    tmp_path, key, published, running, kind="folder", engine=(False, True), blocked=False
):
    root = tmp_path / "root"
    (root / "config").mkdir(parents=True)
    channel = {"kind": kind, "folder": str(published), "public_keys": [raw_public(key)]}
    (root / "config" / "update-channel.json").write_text(json.dumps(channel), encoding="utf-8")
    return updates.Updater(
        root,
        tmp_path / "home",
        current=BASE_VERSION,
        packaged=True,
        release_id=lambda: running,
        setup=tmp_path / "running" / "LocalBotSetup.exe",
        engine=lambda release: engine,  # (payload pending, Foldmate engine installed)
        blocked=lambda: blocked,  # The installer said this PC can't have the engine (391).
    )


async def test_an_installed_foldmate_downloads_only_the_delta_and_restarts_through_it(
    installed, tmp_path, monkeypatch
):
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    delta = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)
    monkeypatch.setattr(desktop_delta, "Installation", lambda: manager)
    updater = updater_for(tmp_path, key, published, base["release_id"])
    view = await updater.check()
    assert view["state"] == "available" and view["update"]["small"] is True
    assert view["update"]["size"] == len(delta)  # Not the full installer's.
    ready = await updater.download()
    assert ready["state"] == "ready" and ready["restart"] is True
    assert (manager.releases / target["release_id"][:16]).is_dir()
    assert not list((tmp_path / "home" / "updates").glob("*.delta*"))  # Used up.
    assert manager.selection()["current"] == base["release_id"]
    spawned = []
    view = updater.restart(spawn=lambda args, **kwargs: spawned.append((args, kwargs)))
    assert view["state"] == "restarting"
    ((args, kwargs),) = spawned
    assert args == [
        str(tmp_path / "running" / "LocalBotSetup.exe"),
        "--apply-update",
        target["release_id"],
        NEXT,
    ]
    assert kwargs["cwd"] == tmp_path / "running"


async def test_a_bad_delta_falls_back_to_the_full_installer(installed, tmp_path, monkeypatch):
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    delta = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)
    name = f"foldmate-{NEXT}-from-{base['release_id'][:16]}.delta"
    (published / name).write_bytes(delta[::-1])  # Same size, other bytes: not the signed file.
    monkeypatch.setattr(desktop_delta, "Installation", lambda: manager)
    updater = updater_for(tmp_path, key, published, base["release_id"])
    assert (await updater.check())["update"]["small"] is True
    failed = await updater.download()
    assert failed["state"] == "error"
    assert failed["error"] == (
        "The small update doesn't match its signature; it was removed. "
        "Download gets the full update instead."
    )
    assert failed["update"]["small"] is False and updater.delta is None
    assert not list((tmp_path / "home" / "updates").glob("*.delta*"))
    ready = await updater.download()
    assert ready["state"] == "ready" and updater.ready_installer is not None
    assert updater.ready_delta is None


async def test_no_delta_for_another_running_version_or_through_the_tor_relay(installed, tmp_path):
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    delta = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)
    updater = updater_for(tmp_path, key, published, "3" * 64)
    view = await updater.check()
    assert view["update"]["small"] is False
    # W554: the sheet says why, before anything downloads.
    assert view["update"]["path"] == "full" and view["update"]["reason"] == "no_delta"
    manifest = updater.manifest
    relay = updater_for(tmp_path / "relay", key, published, base["release_id"], kind="relay")
    assert relay._choose({"kind": "relay"}, manifest) == (None, "relay")
    assert relay._choose({"kind": "direct"}, manifest)[0]["to"] == target["release_id"]
    checkout = updates.Updater(
        tmp_path, tmp_path / "home2", packaged=False, release_id=lambda: base["release_id"]
    )
    assert checkout._choose({"kind": "direct"}, manifest) == (None, None)


def test_old_deltas_and_number_installers_are_tidied(tmp_path):
    folder = tmp_path / "home" / "updates"
    folder.mkdir(parents=True)
    names = [
        "foldmate-0.4.0-from-aaaaaaaaaaaaaaaa.delta",
        "foldmate-0.5.0-from-aaaaaaaaaaaaaaaa.delta",
        "foldmate-0.5.0-from-bbbbbbbbbbbbbbbb.delta.part",
        "Foldmate-Setup-0.4.0.exe",
        "Foldmate-Setup-0.5.0.exe",
        "Foldmate-Setup-2026.10.13.exe",
        "notes.txt",
    ]
    for name in names:
        (folder / name).write_bytes(b"x")
    updates.Updater(tmp_path, tmp_path / "home", current="0.4.0", packaged=True)
    assert sorted(p.name for p in folder.iterdir()) == [
        "Foldmate-Setup-0.5.0.exe",
        "foldmate-0.5.0-from-aaaaaaaaaaaaaaaa.delta",
        "notes.txt",
    ]


# ---- LocalBotSetup.exe --apply-update -----------------------------------------------------------
@pytest.fixture
def staged(installed, tmp_path, monkeypatch):
    manager, base, target, settings = installed
    delta = make_delta(tmp_path / "x.delta", base, target, tmp_path / "next")
    desktop_delta.prepare(delta, base["release_id"], target["release_id"], manager)
    closed = []
    monkeypatch.setattr(quit_signal, "close", lambda home, **kw: closed.append(home) or True)
    monkeypatch.setattr(quit_signal, "settle", lambda folder, **kw: True)
    return manager, base, target, settings, closed


def test_apply_selects_the_staged_version_keeps_the_old_and_opens_the_new(staged):
    manager, base, target, settings, closed = staged
    opened = []
    code = desktop_delta.apply(
        [target["release_id"], NEXT], installation=manager, launch=opened.append
    )
    assert code == 0 and closed == [Path(settings["data_home"])]
    selection = manager.selection()
    assert selection["current"] == target["release_id"]
    assert selection["previous"] == base["release_id"]  # "Use previous version" still works.
    assert opened == [manager.releases / target["release_id"][:16]]
    result = json.loads((Path(settings["data_home"]) / "updates" / "last-result.json").read_text())
    assert result["ok"] is True and result["version"] == NEXT


def test_apply_that_fails_keeps_and_reopens_the_old_version(staged):
    manager, base, target, settings, _ = staged
    shutil.rmtree(manager.releases / target["release_id"][:16])
    opened = []
    code = desktop_delta.apply(
        [target["release_id"], NEXT], installation=manager, launch=opened.append
    )
    assert code == 11
    assert manager.selection()["current"] == base["release_id"]
    assert opened == [manager.releases / base["release_id"][:16]]
    result = json.loads((Path(settings["data_home"]) / "updates" / "last-result.json").read_text())
    assert result["ok"] is False and result["error"]


def test_apply_waits_for_the_person_and_changes_nothing_when_they_keep_working(staged, monkeypatch):
    manager, base, target, _, _ = staged
    monkeypatch.setattr(quit_signal, "close", lambda home, **kw: False)
    opened = []
    code = desktop_delta.apply(
        [target["release_id"], NEXT], installation=manager, launch=opened.append
    )
    assert code == 10 and opened == []
    assert manager.selection()["current"] == base["release_id"]


@pytest.mark.parametrize(
    "args",
    [[], ["f" * 64], ["f" * 64, "0.4"], ["F" * 64, NEXT], ["f" * 63, NEXT], ["f" * 64, NEXT, "x"]],
)
def test_apply_refuses_anything_but_a_release_id_and_a_version(args):
    assert desktop_delta.apply(args, launch=lambda folder: pytest.fail("opened")) == 2


def test_the_entry_point_runs_apply_update_with_exactly_two_arguments():
    from bot_shell import desktop_entry

    source = Path(desktop_entry.__file__).read_text(encoding="utf-8")
    assert 'apply_mode = len(mode) == 3 and mode[0] == "--apply-update"' in source
    assert "return desktop_delta.apply(mode[1:])" in source


async def test_a_changed_web_image_downloads_into_the_new_releases_payload(
    installed, tmp_path, monkeypatch
):
    """An image whose ID changed ships as its own signed file and lands where engine_offline
    imports the payload at the new version's first launch; a failure removes it again."""
    from bot_shell import engine_offline

    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    delta = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)
    image = b"synthetic image tar " * 64
    (published / f"foldmate-{NEXT}-image-app.tar").write_bytes(image)
    raw = json.loads((published / "manifest.json").read_bytes())
    raw["images"] = [
        {
            "role": "app",
            "id": "sha256:" + "d" * 64,
            "name": f"foldmate-{NEXT}-image-app.tar",
            "size": len(image),
            "sha256": sha(image),
        }
    ]
    raw["deltas"][0]["images"] = ["app"]
    signed = json.dumps(raw).encode()
    (published / "manifest.json").write_bytes(signed)
    (published / "manifest.json.sig").write_bytes(base64.b64encode(key.sign(signed)))
    payloads = tmp_path / "engine" / "payload"
    monkeypatch.setattr(
        engine_offline, "payload_folder", lambda folder=None, release=None: payloads / str(release)
    )
    monkeypatch.setattr(desktop_delta, "Installation", lambda: manager)
    updater = updater_for(tmp_path, key, published, base["release_id"])
    view = await updater.check()
    assert view["update"]["size"] == len(delta) + len(image)
    assert (await updater.download())["state"] == "ready"
    assert (payloads / NEXT / "images" / "app.tar").read_bytes() == image
    # A second PC whose assembly fails keeps no image behind.
    shutil.rmtree(payloads)
    monkeypatch.setattr(
        desktop_delta,
        "prepare",
        lambda *a, **k: (_ for _ in ()).throw(desktop_delta.DeltaError("synthetic")),
    )
    again = updater_for(tmp_path / "second", key, published, base["release_id"])
    await again.check()
    failed = await again.download()
    assert failed["state"] == "error" and not (payloads / NEXT / "images" / "app.tar").exists()


# ---- 334 v2: the independent review's should-fixes (2026-10-14) ---------------------------------
def signed_image_release(tmp_path, key, base, target, *, image: bytes, signed_image: bytes):
    """A release whose delta needs one web image: ``signed_image`` is what the manifest pins,
    ``image`` what the channel actually serves."""
    delta = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)
    (published / f"foldmate-{NEXT}-image-app.tar").write_bytes(image)
    raw = json.loads((published / "manifest.json").read_bytes())
    raw["images"] = [
        {
            "role": "app",
            "id": "sha256:" + "d" * 64,
            "name": f"foldmate-{NEXT}-image-app.tar",
            "size": len(signed_image),
            "sha256": sha(signed_image),
        }
    ]
    raw["deltas"][0]["images"] = ["app"]
    signed = json.dumps(raw).encode()
    (published / "manifest.json").write_bytes(signed)
    (published / "manifest.json.sig").write_bytes(base64.b64encode(key.sign(signed)))
    return published


def payloads_in(tmp_path, monkeypatch):
    from bot_shell import engine_offline

    payloads = tmp_path / "engine" / "payload"
    monkeypatch.setattr(
        engine_offline, "payload_folder", lambda folder=None, release=None: payloads / str(release)
    )
    return payloads


async def test_an_image_that_isnt_the_signed_one_is_refused_and_leaves_nothing(
    installed, tmp_path, monkeypatch
):
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    good = b"synthetic image tar " * 64
    published = signed_image_release(
        tmp_path, key, base, target, image=good[::-1], signed_image=good
    )
    payloads = payloads_in(tmp_path, monkeypatch)
    monkeypatch.setattr(desktop_delta, "Installation", lambda: manager)
    updater = updater_for(tmp_path, key, published, base["release_id"])
    await updater.check()
    failed = await updater.download()
    assert failed["state"] == "error"
    assert failed["error"] == (
        "The small update doesn't match its signature; it was removed. "
        "Download gets the full update instead."
    )
    assert updater.delta is None and updater.ready_delta is None
    assert not (payloads / NEXT).exists()  # No empty payload folder left to read as a payload.
    assert not list((tmp_path / "home" / "updates").glob("*.delta*"))
    assert not (manager.releases / target["release_id"][:16]).exists()


async def test_cancel_during_an_image_removes_everything_this_download_fetched(
    installed, tmp_path, monkeypatch
):
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    image = b"synthetic image tar " * 64
    published = signed_image_release(tmp_path, key, base, target, image=image, signed_image=image)
    payloads = payloads_in(tmp_path, monkeypatch)
    updater = updater_for(tmp_path, key, published, base["release_id"])
    await updater.check()
    real = updates.FolderTransport.stream
    started = asyncio.Event()

    async def slow(self, name, target, limit, progress=None):
        if name.endswith(".tar"):
            target.write_bytes(b"partial")
            started.set()
            await asyncio.sleep(30)
        return await real(self, name, target, limit, progress)

    monkeypatch.setattr(updates.FolderTransport, "stream", slow)
    downloading = asyncio.ensure_future(updater.download())
    await asyncio.wait_for(started.wait(), 5)
    await updater.cancel()
    view = await downloading
    assert view["state"] == "available" and view.get("note_code") == "cancelled"
    assert not list((tmp_path / "home" / "updates").glob("*.delta*"))
    assert not list(payloads.rglob("*.tar*"))
    assert not payloads.exists() or not list(payloads.iterdir())  # No empty payload folders.
    assert updater.delta is not None  # A cancel isn't a bad delta: the small update stays.


async def test_a_signed_but_malformed_delta_never_leaves_the_download_stuck(
    installed, tmp_path, monkeypatch
):
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "built.delta"
    plan = b'{"format": 1, "format": 1}'  # A duplicate key: release_manifest's reader raises.
    with tarfile.open(path, "w:xz") as archive:
        add(archive, "delta.json", plan)
        add(archive, "release.json", (tmp_path / "next" / "release.json").read_bytes())
    published = release_folder(tmp_path, key, base, target, delta_bytes=path.read_bytes())
    monkeypatch.setattr(desktop_delta, "Installation", lambda: manager)
    updater = updater_for(tmp_path, key, published, base["release_id"])
    await updater.check()
    failed = await updater.download()
    assert failed["state"] == "error" and updater.delta is None
    assert failed["error"].endswith("Download gets the full update instead.")
    assert not list((tmp_path / "home" / "updates").glob("*.delta*"))
    with pytest.raises(desktop_delta.DeltaError):
        desktop_delta.prepare(path, base["release_id"], target["release_id"], manager)
    broken = tmp_path / "broken.delta"
    broken.write_bytes(path.read_bytes()[:40] + b"\x00" * 64 + path.read_bytes()[104:])
    with pytest.raises(desktop_delta.DeltaError):  # A damaged xz stream, not an LZMAError.
        desktop_delta.prepare(broken, base["release_id"], target["release_id"], manager)
    assert not list(manager.programs.glob("staging-*"))


async def test_a_network_stop_keeps_the_small_update_for_the_next_try(
    installed, tmp_path, monkeypatch
):
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    delta = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)
    updater = updater_for(tmp_path, key, published, base["release_id"])
    await updater.check()

    async def unreachable(self, name, target, limit, progress=None):
        raise updates.UpdateUnreachable("GitHub couldn't be reached, so nothing was downloaded.")

    monkeypatch.setattr(updates.FolderTransport, "stream", unreachable)
    failed = await updater.download()
    assert failed["state"] == "error" and failed["update"]["small"] is True
    assert failed["error"] == "GitHub couldn't be reached, so nothing was downloaded."
    assert updater.delta is not None


async def test_a_newer_offer_never_restarts_into_an_older_staged_delta(
    installed, tmp_path, monkeypatch
):
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    delta = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)
    monkeypatch.setattr(desktop_delta, "Installation", lambda: manager)
    updater = updater_for(tmp_path, key, published, base["release_id"])
    await updater.check()
    assert (await updater.download())["state"] == "ready" and updater.ready_delta is not None
    # A newer release arrives before the restart: its installer only (no delta for this PC).
    raw = json.loads((published / "manifest.json").read_bytes())
    setup = b"MZ synthetic newer installer; never run " * 64
    (published / "Foldmate-Setup-0.5.0.exe").write_bytes(setup)
    raw |= {
        "version": "0.5.0",
        "package": raw["package"] | {"name": "foldmate-0.5.0.zip"},
        "installer": {"name": "Foldmate-Setup-0.5.0.exe", "size": len(setup), "sha256": sha(setup)},
        "deltas": [],
    }
    signed = json.dumps(raw).encode()
    (published / "manifest.json").write_bytes(signed)
    (published / "manifest.json.sig").write_bytes(base64.b64encode(key.sign(signed)))
    assert (await updater.check())["update"]["version"] == "0.5.0"
    assert (await updater.download())["state"] == "ready"
    assert (
        updater.ready_delta is None
        and updater.ready_installer["name"] == "Foldmate-Setup-0.5.0.exe"
    )
    spawned = []
    updater.restart(spawn=lambda args, **kwargs: spawned.append(args))
    assert spawned[0][0].endswith("Foldmate-Setup-0.5.0.exe")


@pytest.mark.parametrize("limit", ["MAX_MEMBERS", "MAX_UNPACKED", "MAX_JSON"])
def test_the_readers_limits_hold(installed, tmp_path, monkeypatch, limit):
    manager, base, target, _ = installed
    delta = make_delta(tmp_path / "x.delta", base, target, tmp_path / "next")
    monkeypatch.setattr(desktop_delta, limit, 2 if limit == "MAX_MEMBERS" else 8)
    with pytest.raises(desktop_delta.DeltaError):
        desktop_delta.prepare(delta, base["release_id"], target["release_id"], manager)


def test_a_running_file_of_another_size_is_never_copied_in(installed, tmp_path, monkeypatch):
    manager, base, target, _ = installed
    monkeypatch.setattr(manager, "stage", lambda folder: pytest.fail("staged"))  # Refused first.
    delta = make_delta(tmp_path / "x.delta", base, target, tmp_path / "next")
    current = manager.selected_directory()
    unchanged = next(
        name for name in target["files"] if name in base["files"] and name.endswith(".exe")
    )
    with (current / unchanged).open("ab") as handle:
        handle.write(b"!")  # The running version changed under us.
    with pytest.raises(desktop_delta.DeltaError):
        desktop_delta.prepare(delta, base["release_id"], target["release_id"], manager)


def test_an_image_role_of_another_shape_drops_the_deltas():
    entry = image_entry() | {"role": "App", "name": f"foldmate-{NEXT}-image-App.tar"}
    assert updates.small_updates({"images": [entry]}, NEXT) == ([], {})


def test_apply_reopens_foldmate_whatever_fails_after_closing_it(staged, monkeypatch):
    manager, base, target, settings, _ = staged

    def broken(folder, **kwargs):
        raise OSError("synthetic: process list unavailable")

    monkeypatch.setattr(quit_signal, "settle", broken)
    opened = []
    code = desktop_delta.apply(
        [target["release_id"], NEXT], installation=manager, launch=opened.append
    )
    assert code == 11 and opened == [manager.releases / base["release_id"][:16]]
    monkeypatch.setattr(quit_signal, "settle", lambda folder, **kw: True)
    monkeypatch.setattr(manager, "install", lambda *a, **k: (_ for _ in ()).throw(OSError("x")))
    monkeypatch.setattr(
        manager, "selected_directory", lambda *a, **k: (_ for _ in ()).throw(OSError("y"))
    )
    opened.clear()
    assert (
        desktop_delta.apply(
            [target["release_id"], NEXT], installation=manager, launch=opened.append
        )
        == 11
    )
    assert opened == [Path(sys.executable).parent]  # Still opens something: the running bundle.


def test_the_entry_point_hands_exactly_the_two_arguments_to_apply(monkeypatch):
    from bot_shell import desktop_entry

    seen = []
    monkeypatch.setattr(desktop_delta, "apply", lambda args: seen.append(args) or 0)
    monkeypatch.setattr(desktop_entry, "external_runtime", lambda: None)
    monkeypatch.setattr(sys, "argv", ["LocalBotSetup.exe", "--apply-update", "f" * 64, NEXT])
    assert desktop_entry.main() == 0 and seen == [["f" * 64, NEXT]]
    monkeypatch.setattr(sys, "argv", ["LocalBotSetup.exe", "--apply-update", "f" * 64])
    assert desktop_entry.main() == 2 and len(seen) == 1


async def test_any_failure_while_assembling_ends_in_the_installer_offer(
    installed, tmp_path, monkeypatch
):
    """Whatever assembly raises (not only DeltaError), the download ends: no stuck state."""
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    delta = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)

    def surprise(*args, **kwargs):
        raise RuntimeError("synthetic: something unexpected")

    monkeypatch.setattr(desktop_delta, "prepare", surprise)
    updater = updater_for(tmp_path, key, published, base["release_id"])
    await updater.check()
    failed = await updater.download()
    assert failed["state"] == "error" and updater.delta is None
    assert (
        failed["error"]
        == "The small update couldn't be used. Download gets the full update instead."
    )
    assert not list((tmp_path / "home" / "updates").glob("*.delta*"))


# ---- 334 v3: the second review's should-fixes (2026-10-14) --------------------------------------
async def test_a_missing_or_reuploaded_asset_offers_the_installer_next(
    installed, tmp_path, monkeypatch
):
    """Only an unreachable host (or lockdown) keeps the small update: a 404 or a size mismatch is
    the release's own fault, and retrying it forever would trap every eligible PC."""
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    delta = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)
    (published / f"foldmate-{NEXT}-from-{base['release_id'][:16]}.delta").unlink()  # Gone.
    updater = updater_for(tmp_path, key, published, base["release_id"])
    await updater.check()
    failed = await updater.download()
    assert failed["state"] == "error" and updater.delta is None
    assert failed["error"].endswith("Download gets the full update instead.")
    assert (await updater.download())["state"] == "ready" and updater.ready_installer


@pytest.mark.parametrize("pending, installed_engine, small, images, blocked", [
    (True, True, False, None, False),  # This release's payload still waits: the installer.
    # No Foldmate engine here (Docker Desktop, or none): since 0.5 the installer, whose engine
    # step sets it up ("Everyone, Docker optional"); a delta would never bring it.
    (False, False, False, None, False),
    # Review 391: unless the installer said this PC can never have it (ARM64): the
    # delta without its images, not the full installer at every update.
    (False, False, True, 0, True),
    (False, True, True, 1, False),
])  # fmt: skip
async def test_the_delta_follows_this_pcs_engine(
    installed, tmp_path, monkeypatch, pending, installed_engine, small, images, blocked
):
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    image = b"synthetic image tar " * 64
    published = signed_image_release(tmp_path, key, base, target, image=image, signed_image=image)
    payloads_in(tmp_path, monkeypatch)
    updater = updater_for(
        tmp_path, key, published, base["release_id"], engine=(pending, installed_engine),
        blocked=blocked,
    )  # fmt: skip
    view = await updater.check()
    assert view["update"]["small"] is small
    if small:
        assert len(updater.delta["images"]) == images
        delta_size = (published / updater.delta["name"]).stat().st_size
        assert view["update"]["size"] == delta_size + images * len(image)
    else:
        assert updater.delta is None


# ---- The joint review of 334 (2026-10-14): the client's findings --------------------------------
async def test_a_failed_recheck_keeps_the_small_update_for_download(
    installed, tmp_path, monkeypatch
):
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    delta = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)
    monkeypatch.setattr(desktop_delta, "Installation", lambda: manager)
    updater = updater_for(tmp_path, key, published, base["release_id"])
    assert (await updater.check())["update"]["small"] is True
    real = updates.FolderTransport.fetch

    async def offline(self, name, limit):
        raise updates.UpdateUnreachable("GitHub couldn't be reached, so nothing was checked.")

    monkeypatch.setattr(updates.FolderTransport, "fetch", offline)
    failed = await updater.check()  # The 12-hour check while offline, say.
    assert failed["state"] == "error" and failed["update"]["small"] is True
    monkeypatch.setattr(updates.FolderTransport, "fetch", real)
    ready = await updater.download()
    assert ready["state"] == "ready" and updater.ready_delta is not None
    assert updater.ready_installer is None  # The delta, never the full installer.
    assert (manager.releases / target["release_id"][:16]).is_dir()


def test_engine_state_needs_every_pinned_image_in_this_pcs_engine(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from bot_shell import engine_offline

    folder = tmp_path / "engine"
    monkeypatch.setattr(engine_offline, "home", lambda: folder)
    images = (
        SimpleNamespace(role="app", id="sha256:" + "a" * 64),
        SimpleNamespace(role="search", id="sha256:" + "b" * 64),
    )
    monkeypatch.setattr(engine_offline.pins, "IMAGES", images)
    assert updates.engine_state("9.9.9") == (False, False)  # No Foldmate engine here.
    folder.mkdir()
    record = {"engine": "foldmate", "images": {"app": images[0].id, "search": images[1].id}}
    (folder / engine_offline.INSTALL).write_text(json.dumps(record), encoding="utf-8")
    assert updates.engine_state("9.9.9") == (False, True)  # Every image here: a delta is fine.
    record["images"].pop("search")  # One image went missing from the engine.
    (folder / engine_offline.INSTALL).write_text(json.dumps(record), encoding="utf-8")
    assert updates.engine_state("9.9.9") == (True, True)  # The installer brings it back.
    record["images"]["search"] = "sha256:" + "c" * 64  # Another release's image.
    (folder / engine_offline.INSTALL).write_text(json.dumps(record), encoding="utf-8")
    assert updates.engine_state("9.9.9") == (True, True)
    record["images"]["search"] = images[1].id
    (folder / engine_offline.INSTALL).write_text(json.dumps(record), encoding="utf-8")
    engine_offline.payload_folder(release="9.9.9").mkdir(parents=True)
    assert updates.engine_state("9.9.9") == (True, True)  # Its own payload still waits.
    monkeypatch.setattr(engine_offline, "installed_record", lambda: 1 / 0)
    assert updates.engine_state("9.9.9") == (True, False)  # Unknown: the installer decides.


def test_too_little_room_is_said_before_anything_is_written(installed, tmp_path, monkeypatch):
    manager, base, target, _ = installed
    path = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next")
    needed = desktop_delta.room_needed(manager.selected_directory())
    usage = shutil.disk_usage(tmp_path)
    monkeypatch.setattr(
        desktop_delta.shutil, "disk_usage", lambda _path: usage._replace(free=needed - 1)
    )
    with pytest.raises(updates.DeltaNoRoom, match="Not enough free space for the update"):
        desktop_delta.prepare(path, base["release_id"], target["release_id"], manager)
    assert not list(manager.programs.glob("staging-*"))
    assert not (manager.releases / target["release_id"][:16]).exists()


@pytest.mark.parametrize("errno", [28, None])
def test_a_drive_that_fills_up_while_staging_leaves_no_half_copy(
    installed, tmp_path, monkeypatch, errno
):
    manager, base, target, _ = installed
    path = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next")
    leftover = manager.programs / "staging-preexisting"
    leftover.mkdir()  # Not this call's: kept.

    def full(source, manifest):
        half = manager.programs / "staging-halfwritten"
        half.mkdir()
        (half / "piece").write_bytes(b"x")
        raise OSError(errno or 5, "No space left on device" if errno else "Access is denied")

    monkeypatch.setattr(manager, "promote", full)  # W554: placed, not copied again.
    message = desktop_delta.UNBUILT + ": the drive is full" if errno else desktop_delta.DAMAGED
    with pytest.raises(desktop_delta.DeltaError) as raised:
        desktop_delta.prepare(path, base["release_id"], target["release_id"], manager)
    assert str(raised.value) == message
    assert isinstance(raised.value, updates.DeltaNoRoom) is bool(errno)  # Room keeps the delta.
    assert sorted(p.name for p in manager.programs.glob("staging-*")) == ["staging-preexisting"]


def test_the_room_a_small_update_needs_is_the_running_version_once_plus_a_spare(tmp_path):
    folder = tmp_path / "running"
    (folder / "sub").mkdir(parents=True)
    (folder / "a.bin").write_bytes(b"x" * 100)
    (folder / "sub" / "b.bin").write_bytes(b"y" * 50)
    # W554: assembled straight into its own folder, so written once (it was twice).
    assert desktop_delta.room_needed(folder) == 150 + 268_435_456


def test_a_drive_that_fills_up_while_assembling_says_so_and_leaves_nothing(
    installed, tmp_path, monkeypatch
):
    manager, base, target, _ = installed
    path = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next")

    def full(*_args):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(desktop_delta, "assemble", full)
    with pytest.raises(updates.DeltaNoRoom) as raised:
        desktop_delta.prepare(path, base["release_id"], target["release_id"], manager)
    assert str(raised.value) == desktop_delta.UNBUILT + ": the drive is full"
    assert not list(manager.programs.glob("staging-*"))


async def test_no_room_keeps_the_small_update_for_after_space_is_freed(
    installed, tmp_path, monkeypatch
):
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    delta = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)
    monkeypatch.setattr(desktop_delta, "Installation", lambda: manager)
    updater = updater_for(tmp_path, key, published, base["release_id"])
    await updater.check()
    usage = shutil.disk_usage(tmp_path)
    monkeypatch.setattr(desktop_delta.shutil, "disk_usage", lambda _path: usage._replace(free=1))
    failed = await updater.download()
    assert failed["state"] == "error" and failed["update"]["small"] is True
    assert failed["error"].startswith("Not enough free space for the update: free about ")
    assert "full update instead" not in failed["error"]
    assert updater.delta is not None
    monkeypatch.setattr(desktop_delta.shutil, "disk_usage", lambda _path: usage)
    ready = await updater.download()  # Space freed: still the small update.
    assert ready["state"] == "ready" and updater.ready_delta is not None


async def test_the_direct_channel_reads_a_network_failure_as_unreachable(tmp_path):
    import httpx

    def refuse(request):
        raise httpx.ConnectError("no route", request=request)

    transport = updates.DirectTransport(
        client=lambda: httpx.AsyncClient(transport=httpx.MockTransport(refuse))
    )
    name = f"foldmate-{NEXT}-from-{'a' * 16}.delta"
    with pytest.raises(updates.UpdateUnreachable, match="GitHub couldn't be reached"):
        await transport.stream(name, tmp_path / "x.delta.part", 14_100_000)
    # The Updater removes the .part and keeps the small update for the next try (tested above).


async def test_an_engine_that_sets_itself_up_never_makes_the_update_a_full_one(installed, tmp_path, monkeypatch):
    """1.1.77: Foldmate's engine fetches what it lacks by itself. The folder it keeps those files in looked like the
    installer's waiting payload, so wherever its setup was cut off, or can't work, every update was the full installer."""
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    delta = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)
    monkeypatch.setattr(desktop_delta, "Installation", lambda: manager)
    updater = updater_for(tmp_path, key, published, base["release_id"], engine=(True, False))
    view = await updater.check()
    assert view["update"]["path"] == "full" and view["update"]["reason"] == "engine_pending"  # The installer's to finish.
    updater.itself = lambda: True
    view = await updater.check()
    assert view["update"]["path"] == "small" and updater.delta["images"] == []
    updater.engine = lambda release: (True, True)  # An engine is here, and lacks what this version pins.
    view = await updater.check()
    assert view["update"]["path"] == "full" and view["update"]["reason"] == "engine_pending"


def test_only_foldmates_own_engine_with_published_parts_goes_on_by_itself(monkeypatch):
    from bot_shell import container_engine, engine_payload_pins

    monkeypatch.setattr(engine_payload_pins, "PIECES", (object(),))
    monkeypatch.setattr(container_engine, "_chosen", "foldmate")
    assert updates._engine_itself() is True
    monkeypatch.setattr(container_engine, "_chosen", "docker")
    assert updates._engine_itself() is False  # Only the installer's step replaces Docker Desktop.
    monkeypatch.setattr(container_engine, "_chosen", "foldmate")
    monkeypatch.setattr(engine_payload_pins, "PIECES", ())
    assert updates._engine_itself() is False  # Nothing to fetch: the installer brings it.


def test_r391_f3_the_installed_updater_asks_the_engines_own_record_and_a_fake_doesnt(
    tmp_path, monkeypatch
):
    from bot_shell import engine_offline

    real = updates.Updater(tmp_path / "root", tmp_path / "home", packaged=False)
    assert real.blocked is updates._engine_blocked
    monkeypatch.setattr(engine_offline, "engine_blocked", lambda folder=None: True)
    assert real.blocked() is True
    monkeypatch.setattr(engine_offline, "engine_blocked", lambda folder=None: 1 / 0)
    assert real.blocked() is False  # Unreadable: the installer decides, as before.
    faked = updates.Updater(
        tmp_path / "root", tmp_path / "home", packaged=False, engine=lambda release: (False, False)
    )
    assert faked.blocked() is False  # A test's engine answer never reads this PC's own record.
