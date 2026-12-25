"""Small updates, the release side (batch 334r; handoff/spec-334-small-updates.md): an update
whose web research images are already in Foldmate's engine brings and checks none of their 4 GB.

engine_offline: install.json's image IDs decide (never the archives' bytes). The first launch
after such an update refreshes: each image found by its pinned ID and named, the records written,
nothing hashed or loaded and no room needed. A small update's payload holds only the images whose
ID changed. An image that's gone is said, and the next installer brings the payload again.

Synthetic payloads and a fake engine (tests/security/test_engine_offline_287.py): no WSL, podman
or download is used."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from bot_shell import container_engine as ce
from bot_shell import engine_fetch, release_manifest
from bot_shell import engine_offline as eo
from bot_shell import engine_payload_pins as pins
from tests.security import old_updates_client
from tests.security import test_engine_offline_287 as engine_287
from tests.security.test_number_versions_337 import build_args, tree
from tests.security.test_release_tooling_324 import script

archive, hexid, run = engine_287.archive, engine_287.hexid, engine_287.run
# 287's fixtures, by the names pytest looks them up by.
never_elevate, payload, world = engine_287.never_elevate, engine_287.payload, engine_287.world
jobs, finished = engine_287.jobs, engine_287.finished

NEXT = "2026.10.03"  # The update: the same images, a new release.

@pytest.fixture(autouse=True)
def windows_expectations(monkeypatch):
    """Round 2: on a Mac the engine is the Podman machine. These tests keep the Windows engine's
    expectations (and the fixtures they import from test_engine_offline_287), so they run on the Windows platform."""
    if hasattr(ce, "PLATFORM"):  # Only the Mac's container_engine has one; Windows' needs nothing.
        monkeypatch.setattr(ce, "PLATFORM", "win32")



def imported(world, payload):
    """A first install, done: the distro made, every image loaded, install.json written."""
    assert run(world.offline.at_launch()) == eo.Outcome("ok")
    recorded = eo.installed_record(payload.folder)
    assert recorded["images"] == {image.role: image.id for image in payload.images}
    world.engine.present = {image.id.removeprefix("sha256:") for image in payload.images}
    world.engine.calls.clear()
    world.engine.loads = 0
    return recorded


def update(monkeypatch, payload, *, keep_payload: bool):
    """This app becomes the next release with the same images; the installer's whole payload (or
    none) under the next release's folder."""
    monkeypatch.setattr(pins, "RELEASE", NEXT)
    target = payload.folder / "payload" / NEXT
    if keep_payload:
        shutil.copytree(payload.folder.parent / "kept", target)
    return target


def next_app(monkeypatch, payload, target):
    """The next release's own app image (a new ID, its export's tag, its pins), and a small
    update's payload holding only its archive: no packages, no other image."""
    ident = hexid("app-next")
    data = archive(ident, [f"localhost/foldmate-payload/app:{NEXT}"])
    (target / "images").mkdir(parents=True)
    (target / pins.file(payload.images[0])).write_bytes(data)
    old = payload.images[0]
    new = pins.Image(
        old.role, hashlib.sha256(data).hexdigest(), len(data), "sha256:" + ident, old.names
    )
    monkeypatch.setattr(pins, "IMAGES", (new, *payload.images[1:]))
    return new, data


@pytest.fixture
def kept(payload):
    """A copy of the payload, kept aside: the first install's import drops its own."""
    shutil.copytree(payload.root, payload.folder.parent / "kept")
    return payload.folder.parent / "kept"


def tiny_disk(monkeypatch):
    """Too little room for any import: a refresh must not ask for any."""

    class Usage:
        free = 1

    monkeypatch.setattr(eo.shutil, "disk_usage", lambda path: Usage)


# ---- current(): the image IDs decide ------------------------------------------------------------
@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_current_is_install_jsons_ids_for_every_role(world, payload, monkeypatch):
    assert not world.offline.current()  # Nothing installed yet.
    recorded = imported(world, payload)
    assert world.offline.current()
    eo.write_record(
        payload.folder / eo.INSTALL, {**recorded, "images": {"app": payload.images[0].id}}
    )
    assert not world.offline.current()  # A role missing.
    changed = dict(recorded["images"], app="sha256:" + "0" * 64)
    eo.write_record(payload.folder / eo.INSTALL, {**recorded, "images": changed})
    assert not world.offline.current()  # Another ID.
    eo.write_record(payload.folder / eo.INSTALL, recorded)
    monkeypatch.setattr(pins, "IMAGES", ())
    assert not world.offline.current()  # A source checkout carries no pins.


# ---- an update whose images are here ------------------------------------------------------------
@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_an_installers_whole_payload_is_imported_as_before_even_with_the_images_here(
    world, payload, kept, monkeypatch
):
    """The installer extracts it only when an image isn't recorded, or for its own release again
    (a repair): then every file is hashed, as before 334r, whatever install.json says."""
    imported(world, payload)
    target = update(monkeypatch, payload, keep_payload=False)
    # The next release's whole payload: the same images (IDs), archived under its own tags.
    shutil.copytree(kept / "debs", target / "debs")
    (target / "images").mkdir(parents=True)
    images = []
    for image in payload.images:
        data = archive(image.id.removeprefix("sha256:"), [pins.transport(image)])
        (target / pins.file(image)).write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        images.append(pins.Image(image.role, digest, len(data), image.id, image.names))
    monkeypatch.setattr(pins, "IMAGES", tuple(images))
    assert world.offline.current() and world.offline.pending() == "import"
    good = (target / pins.file(payload.images[0])).read_bytes()
    (target / pins.file(payload.images[0])).write_bytes(good[:100] + b"!" + good[101:])
    # Hashed: the damage is found and the file goes. Its image is in the engine already, so it isn't wanted again (1.1.77).
    assert run(world.offline.at_launch()) == eo.Outcome("ok") and world.asked == []
    assert world.engine.loads == 0 and world.installed == [world.installed[0]]  # All here.
    assert not (payload.folder / "payload").exists()  # The installer's 4 GB go.
    recorded = eo.installed_record(payload.folder)
    assert recorded["release"] == NEXT and recorded["imported"] is True
    assert world.offline.pending() is None


@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_the_same_installer_again_restores_an_image_thats_gone(world, payload, kept):
    """The 334r review: a re-run of this release's installer extracts the payload (install.json
    says this release), and the first launch loads only the image that went."""
    imported(world, payload)
    gone = payload.images[1]
    world.engine.present.discard(gone.id.removeprefix("sha256:"))
    shutil.copytree(kept, payload.folder / "payload" / pins.RELEASE)
    assert world.offline.pending() == "import"
    assert run(world.offline.at_launch()) == eo.Outcome("ok")
    assert world.engine.loads == 1  # Only the one that went.
    assert world.engine.received() == [(kept / pins.file(gone)).read_bytes()]
    assert world.offline.current() and not (payload.folder / "payload").exists()
    assert world.offline.pending() is None


@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_an_update_without_a_payload_refreshes_the_records(world, payload, monkeypatch):
    imported(world, payload)
    update(monkeypatch, payload, keep_payload=False)
    tiny_disk(monkeypatch)  # No room asked for.
    assert world.offline.pending() == "refresh"
    assert run(world.offline.at_launch()) == eo.Outcome("ok")
    assert world.engine.loads == 0 and world.installed == [world.installed[0]]
    tags = [c for c in world.engine.calls if c[:3] == ["podman", "image", "tag"]]
    assert {c[4] for c in tags} == {name for image in payload.images for name in image.names}
    recorded = eo.installed_record(payload.folder)
    assert recorded["release"] == NEXT and recorded["imported"] is True
    assert world.offline.pending() is None


@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_a_role_an_older_release_had_doesnt_stop_a_refresh(world, payload, monkeypatch):
    """The 334r review: current() reads as the installer's Check: does, every pinned pair present;
    a role this release dropped is left out of the records it writes."""
    recorded = imported(world, payload)
    extra = dict(recorded["images"], retired="sha256:" + "7" * 64)
    eo.write_record(payload.folder / eo.INSTALL, {**recorded, "images": extra})
    assert eo.recorded_images(payload.folder) == extra
    update(monkeypatch, payload, keep_payload=False)
    assert world.offline.current() and world.offline.pending() == "refresh"
    assert run(world.offline.at_launch()) == eo.Outcome("ok")
    assert eo.recorded_images(payload.folder) == recorded["images"]


@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_recorded_images_reads_only_foldmates_install_json(world, payload):
    assert eo.recorded_images(payload.folder) == {}  # No engine here yet.
    recorded = imported(world, payload)
    assert eo.recorded_images(payload.folder) == recorded["images"]
    first, second = payload.images[0], payload.images[1]
    cases = [
        ({**recorded, "engine": "other"}, {}),
        ({**recorded, "images": [first.role]}, {}),
        ({**recorded, "images": {first.role: 1, second.role: second.id}}, {second.role: second.id}),
    ]
    for odd, expected in cases:
        eo.write_record(payload.folder / eo.INSTALL, odd)
        assert eo.recorded_images(payload.folder) == expected


@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_the_same_release_without_a_payload_has_nothing_to_do(world, payload):
    imported(world, payload)
    assert world.offline.pending() is None
    assert run(world.offline.at_launch()) == eo.Outcome("ok") and world.engine.calls == []


@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_an_update_whose_images_arent_here_and_brought_none_downloads_them(world, payload, monkeypatch):
    recorded = imported(world, payload)
    changed = dict(recorded["images"], app="sha256:" + "0" * 64)
    eo.write_record(payload.folder / eo.INSTALL, {**recorded, "images": changed})
    update(monkeypatch, payload, keep_payload=False)
    assert world.offline.pending() == "download"
    world.engine.present.discard(payload.images[0].id.removeprefix("sha256:"))
    assert run(world.offline.at_launch()) == eo.Outcome("error", "offline", engine_fetch.OFFLINE)
    assert world.asked == ["app"] and len(world.installed) == 1  # That one alone, and no second distro.


@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_an_image_gone_from_the_engine_is_forgotten_and_the_next_installer_brings_it(
    world, payload, monkeypatch
):
    imported(world, payload)
    gone = payload.images[1]
    world.engine.present.discard(gone.id.removeprefix("sha256:"))
    update(monkeypatch, payload, keep_payload=False)
    outcome = run(world.offline.at_launch())
    assert outcome.code == "offline" and world.asked == [gone.role]
    assert not any(
        c[:3] == ["podman", "image", "tag"] for c in world.engine.calls
    )  # Nothing named.
    recorded = json.loads((payload.folder / eo.INSTALL).read_bytes())
    assert recorded["images"] == {} and recorded["release"] is None  # The installer's Check: fails.
    assert not world.offline.current() and world.offline.pending() == "download"


async def test_install_refreshes_offline_even_under_lockdown(jobs, monkeypatch):
    """App settings → Engine's Set up, for an update whose images are here (the 334r review):
    the offline step, never the online setup through Tor."""
    from bot_shell import lockdown

    jobs.setup.pending_state = "refresh"
    monkeypatch.setattr(lockdown, "_active", True)
    jobs.jobs.install()
    job = await finished(jobs.jobs)
    assert job["state"] == "done" and jobs.setup.launched == 1


async def test_install_downloads_missing_images_but_never_under_lockdown(jobs, monkeypatch):
    from bot_shell import lockdown

    jobs.setup.pending_state = "download"
    monkeypatch.setattr(lockdown, "_active", True)
    with pytest.raises(lockdown.LockdownError):
        jobs.jobs.install()
    assert jobs.setup.launched == 0 and jobs.jobs.task is None  # Nothing started or downloaded.
    monkeypatch.setattr(lockdown, "_active", False)
    jobs.jobs.install()
    await jobs.jobs.task
    assert jobs.setup.launched == 1 and jobs.jobs.job["state"] == "done"


@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_a_refresh_still_needs_this_releases_stack_files(world, payload, monkeypatch):
    imported(world, payload)
    update(monkeypatch, payload, keep_payload=False)
    (payload.stack / "docker-compose.yml").write_text("services: {x: {}}\n", encoding="utf-8")
    assert run(world.offline.at_launch()).code == "stack"
    assert eo.installed_record(payload.folder)["release"] != NEXT


@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_a_refresh_waits_its_turn_and_needs_wsl(world, payload, monkeypatch):
    imported(world, payload)
    update(monkeypatch, payload, keep_payload=False)
    world.there = False
    assert run(world.offline.at_launch()).code == "wsl_missing"
    world.there = True
    # A process that runs: since 1.1.77 the lock of one that ended holds nobody up (test_engine_offline_287.py).
    (payload.folder / eo.LOCK).write_text(str(os.getpid()), encoding="utf-8")
    assert run(world.offline.at_launch()).code == "busy"


# ---- a small update's payload: only the images whose ID changed ---------------------------------
@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_a_small_updates_payload_loads_only_its_images(world, payload, monkeypatch):
    imported(world, payload)
    target = update(monkeypatch, payload, keep_payload=False)
    new, data = next_app(monkeypatch, payload, target)

    class Usage:
        free = 2 * new.size + eo.engine_setup.ROOM + eo.MARGIN  # Room for this image only.

    monkeypatch.setattr(eo.shutil, "disk_usage", lambda path: Usage)
    assert not eo.complete(target) and world.offline.pending() == "import"
    assert run(world.offline.at_launch()) == eo.Outcome("ok")
    assert world.engine.loads == 1 and world.engine.received() == [data]
    assert len(world.installed) == 1  # The first install's distro: no new one.
    recorded = eo.installed_record(payload.folder)
    assert recorded["release"] == NEXT and recorded["images"]["app"] == new.id
    assert world.offline.current() and not (payload.folder / "payload").exists()


@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_a_small_updates_payload_whose_images_are_here_refreshes(world, payload, monkeypatch):
    """Not an installer's whole payload, and every image already here by its ID: nothing in it is
    hashed or loaded, and it goes."""
    imported(world, payload)
    target = update(monkeypatch, payload, keep_payload=False)
    (target / "images").mkdir(parents=True)
    (target / pins.file(payload.images[0])).write_bytes(b"damaged: never read")
    tiny_disk(monkeypatch)
    assert not eo.complete(target) and world.offline.pending() == "refresh"
    assert run(world.offline.at_launch()) == eo.Outcome("ok")
    assert world.engine.loads == 0 and not (payload.folder / "payload").exists()
    assert eo.installed_record(payload.folder)["release"] == NEXT


@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_a_small_updates_payload_missing_an_image_the_engine_lacks_loads_nothing(
    world, payload, monkeypatch
):
    imported(world, payload)
    lacking = payload.images[1]
    world.engine.present.discard(lacking.id.removeprefix("sha256:"))
    target = update(monkeypatch, payload, keep_payload=False)
    next_app(monkeypatch, payload, target)
    outcome = run(world.offline.at_launch())
    assert outcome.code == "offline" and world.asked == [lacking.role]  # Wanted, and this PC is offline.
    assert world.engine.loads == 0  # Known before anything was loaded.


@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_a_small_updates_damaged_archive_is_refused_before_anything(world, payload, monkeypatch):
    imported(world, payload)
    target = update(monkeypatch, payload, keep_payload=False)
    new, data = next_app(monkeypatch, payload, target)
    # One flipped byte inside (a tar ends in zero padding, so its last byte proves nothing).
    (target / pins.file(new)).write_bytes(data[:100] + bytes([data[100] ^ 1]) + data[101:])
    assert run(world.offline.at_launch()).code == "offline" and world.asked == [new.role]
    assert world.engine.loads == 0 and not (target / pins.file(new)).exists()  # The damaged file is gone.


def test_a_payload_is_whole_only_with_its_packages_and_every_image(world, payload):
    assert eo.complete(payload.root)
    (payload.root / pins.file(payload.images[1])).unlink()  # Packages there, one image not.
    assert not eo.complete(payload.root)
    shutil.rmtree(payload.root / "debs")
    assert not eo.complete(payload.root)


def test_a_small_updates_payload_never_makes_a_new_distro(world, payload, monkeypatch):
    """A PC without Foldmate's engine (a fresh one) needs all of it: the rest is downloaded first (1.1.77)."""
    target = update(monkeypatch, payload, keep_payload=False)
    next_app(monkeypatch, payload, target)
    assert run(world.offline.at_launch()).code == "offline" and world.asked == ["packages"]
    assert world.installed == [] and world.engine.loads == 0
    assert ce.ENGINE_DISTRO not in world.distros


# ---- make_delta: the .delta file ------------------------------------------------------------------
LOCK = "_internal/config/engine/debian-trixie.lock"


def bundle(root, extra: dict[str, bytes], label: str = "b"):
    """A bundle in small: the files release_manifest requires, these, and its release.json."""
    for name in sorted(release_manifest.REQUIRED):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(b"required " + name.encode())
    (root / LOCK).parent.mkdir(parents=True, exist_ok=True)
    (root / LOCK).write_bytes(b"lock 1")
    for name, data in extra.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(data)
    release_manifest.create(root, label)
    return root


def pair(tmp_path):
    base = bundle(
        tmp_path / "base" / "LocalBot",
        {"LocalBotHost.exe": b"MZ old", "_internal/same.txt": b"same", "_internal/gone.txt": b"x"},
    )
    target = bundle(
        tmp_path / "target" / "LocalBot",
        {"LocalBotHost.exe": b"MZ new", "_internal/same.txt": b"same", "_internal/new.txt": b"n"},
    )
    return base, target


def test_a_delta_carries_only_what_changed_and_reassembles_into_the_target(tmp_path):
    md = script("make_delta")
    base, target = pair(tmp_path)
    base_id = release_manifest.verify(base)["release_id"]
    target_id = release_manifest.verify(target)["release_id"]
    entry = md.build(base, target, "0.4.2", tmp_path / "out")
    path = tmp_path / "out" / entry["name"]
    assert entry == {
        "format": 1, "from": base_id, "to": target_id,
        "name": f"foldmate-0.4.2-from-{base_id[:16]}.delta",
        "size": path.stat().st_size, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }  # fmt: skip
    meta, manifest, found = md.read(path)
    assert meta["files"] == ["LocalBotHost.exe", "_internal/new.txt"]
    assert meta["removed"] == ["_internal/gone.txt"] and list(found) == meta["files"]
    assert manifest == (target / "release.json").read_bytes()
    assembled = md.assemble(base, path, tmp_path / "assembled")
    assert release_manifest.verify(assembled)["release_id"] == target_id
    assert not (assembled / "_internal" / "gone.txt").exists()


def test_no_delta_from_the_release_itself_or_above_its_bound(tmp_path, monkeypatch):
    md = script("make_delta")
    base, target = pair(tmp_path)
    with pytest.raises(md.Omitted, match="this release itself"):
        md.build(target, target, "0.4.2", tmp_path / "out")
    monkeypatch.setattr(md, "MAX_DELTA", 64)
    with pytest.raises(md.Omitted, match="over 64"):
        md.build(base, target, "0.4.2", tmp_path / "out")
    assert not list((tmp_path / "out").glob("*.delta"))


def tampered(path, members):
    """A .delta with these (name, bytes or "link") members, in this order."""
    with tarfile.open(path, "w:xz", format=tarfile.PAX_FORMAT) as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            if data == "link":
                info.type, info.linkname = tarfile.SYMTYPE, "../../outside"
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return path


def good_parts(tmp_path):
    md = script("make_delta")
    base, target = pair(tmp_path)
    entry = md.build(base, target, "0.4.2", tmp_path / "out")
    meta, manifest, found = md.read(tmp_path / "out" / entry["name"])
    return md, base, meta, manifest, found


def delta_json(meta, **change):
    return json.dumps({**meta, **change}).encode()


@pytest.mark.parametrize(
    ("case", "said"),
    [
        ("release_first", "delta.json must come first"),
        ("not_listed", "aren't the ones delta.json lists"),
        ("unsafe", "unexpected member"),
        ("link", "unexpected member"),
        ("no_prefix", "unexpected member"),
        ("twice", "unexpected member"),
        ("extra_key", "out of shape"),
        ("unsorted", "sorted and unique"),
        ("other_release", "isn't the release delta.json names"),
        ("edited_release", "isn't the release delta.json names"),
        # The client's JSON rules (desktop_delta): at most 4 MiB, JSON, no repeated key.
        ("not_json", "delta.json isn't JSON the client reads"),
        ("repeated_key", "delta.json isn't JSON the client reads"),
        ("huge_json", "delta.json is over 4194304 bytes"),
        ("release_not_json", "release.json isn't JSON the client reads"),
    ],
)
def test_a_delta_out_of_shape_is_refused(tmp_path, case, said):
    md, _, meta, manifest, found = good_parts(tmp_path)
    files = [("files/" + name, data) for name, data in found.items()]
    head = [("delta.json", delta_json(meta)), ("release.json", manifest)]
    # Its file list edited, still claiming the same release_id: only its self-hash tells.
    value = json.loads(manifest)
    value["files"]["_internal/same.txt"]["sha256"] = "0" * 64
    edited = json.dumps(value).encode()
    members = {
        "release_first": head[::-1] + files,
        "not_listed": [*head, *files, ("files/_internal/extra.txt", b"e")],
        "unsafe": [*head, *files, ("files/_internal/../escape.txt", b"e")],
        "link": [*head, *files, ("files/_internal/link.txt", "link")],
        "no_prefix": [*head, ("_internal/new.txt", b"n")],
        "twice": [*head, *files, files[-1]],
        "extra_key": [("delta.json", delta_json(meta, more=1)), head[1], *files],
        "unsorted": [("delta.json", delta_json(meta, files=meta["files"][::-1])), head[1], *files],
        "other_release": [("delta.json", delta_json(meta, to="f" * 64)), head[1], *files],
        "edited_release": [head[0], ("release.json", edited), *files],
        "not_json": [("delta.json", b"{not json"), head[1], *files],
        "repeated_key": [
            ("delta.json", delta_json(meta)[:-1] + b', "format": 1}'),
            head[1],
            *files,
        ],
        "huge_json": [("delta.json", delta_json(meta) + b" " * (4 * 1024**2)), head[1], *files],
        "release_not_json": [head[0], ("release.json", b"[not json"), *files],
    }[case]
    with pytest.raises(SystemExit, match=said):
        md.read(tampered(tmp_path / "bad.delta", members))


def test_a_delta_that_doesnt_reassemble_is_refused_and_removed(tmp_path, monkeypatch):
    """build() re-assembles every delta into the target before make_release signs anything."""
    md = script("make_delta")
    base, target = pair(tmp_path)
    real = md.changes
    # The changed LocalBotHost.exe left out: the base's old copy can't become the target's.
    monkeypatch.setattr(md, "changes", lambda old, new: (real(old, new)[0][1:], real(old, new)[1]))
    with pytest.raises(SystemExit, match="isn't the target's"):
        md.build(base, target, "0.4.2", tmp_path / "out")
    assert not list((tmp_path / "out").glob("*.delta"))  # Never left in the release folder.


def test_assembly_needs_its_own_base_and_the_targets_bytes(tmp_path):
    md, base, meta, manifest, found = good_parts(tmp_path)
    head = [("delta.json", delta_json(meta)), ("release.json", manifest)]
    other = bundle(tmp_path / "other" / "LocalBot", {"_internal/other.txt": b"o"})
    good = tampered(
        tmp_path / "good.delta", [*head, *(("files/" + n, d) for n, d in found.items())]
    )
    with pytest.raises(SystemExit, match="isn't from this base"):
        md.assemble(other, good, tmp_path / "a1")
    wrong = [("files/" + n, d + b"!" if n.endswith(".txt") else d) for n, d in found.items()]
    with pytest.raises(SystemExit, match="isn't the target's"):
        md.assemble(base, tampered(tmp_path / "wrong.delta", [*head, *wrong]), tmp_path / "a2")


# ---- make_release: deltas, images and the archive ------------------------------------------------
IDS = {"app": "sha256:" + "a" * 64, "coder": "sha256:" + "c" * 64}
ENGINES = ["llama-b11146-bin-win-cpu-x64.zip", "e" * 64]


APP_TAR = b"app tar " * 16  # A small update's app archive (above the 64-byte minimum).


def frozen(version, ids=None, engines=None, app_size=None):
    """A bundle's frozen pins, as scripts/frozen_pins.py prints them."""
    images = []
    for role, ident in sorted((ids or IDS).items()):
        if role == "app":
            size, sha = app_size or len(APP_TAR), hashlib.sha256(APP_TAR).hexdigest()
        else:
            size, sha = 50, "0" * 64
        images.append({"role": role, "id": ident, "names": [], "size": size, "sha256": sha})
    return {
        "version": version,
        "release": version,
        "images": images,
        "engine_files": engines or ENGINES,
    }


INPUTS = {"packaging/foldmate.iss": "1" * 64, "messages.iss": "2" * 64, "ISCC.exe": "3" * 64}


def installer_built(setup, target, **change):
    """make_installer's record beside the installer: the bundle it packed and its inputs."""
    record = {
        "format": 1,
        "version": "0.4.2",
        "release_id": release_manifest.verify(target)["release_id"],
        "installer_sha256": hashlib.sha256(setup.read_bytes()).hexdigest(),
        "inputs": dict(INPUTS),
        **change,
    }
    setup.with_name(setup.stem + ".build.json").write_bytes(json.dumps(record).encode())
    return record


def archived_record(archive, version, inputs=None):
    """An archived release's installer record, beside its bundle (make_release writes it)."""
    record = {"format": 1, "version": version, "inputs": dict(inputs or INPUTS)}
    (archive / version / "installer.json").write_bytes(json.dumps(record).encode())


@pytest.fixture
def release_world(tmp_path, monkeypatch):
    """A 0.4.2 release tree and bundle, an archive of 5 older bundles, their frozen pins (no build
    Python: scripts.make_installer.frozen_pins answers from this table) and a payload."""
    import scripts.make_installer as installer

    release = script("make_release")
    monkeypatch.setattr(release, "ROOT", tree(tmp_path, "0.4.2", "2026-11-02"))
    monkeypatch.setattr(release, "RELEASE", "0.4.2")
    monkeypatch.setenv("FOLDMATE_RELEASE_CONTACT", "source@example.invalid")
    archive = tmp_path / "archive"
    table = {}
    for index, (version, frozen_pins) in enumerate(
        [
            ("2026.10.12", frozen("2026.10.12")),
            # 1.1.77 looks at 4 bases, not 3: this one takes the 4th place, so 2026.10.12 stays the one past them.
            ("2026.10.12.1", frozen("2026.10.12.1", engines=["llama-b10000-bin-win-cpu-x64.zip"])),
            ("2026.10.13", frozen("2026.10.13", engines=["llama-b10000-bin-win-cpu-x64.zip"])),
            ("0.4.0", frozen("0.4.0", ids={**IDS, "app": "sha256:" + "0" * 64})),
            ("0.4.1", frozen("0.4.1")),
        ]
    ):
        base = bundle(archive / version / "LocalBot", {"_internal/v.txt": str(index).encode()})
        table[base.resolve()] = frozen_pins
        archived_record(archive, version)
    target = bundle(tmp_path / "bundle" / "LocalBot", {"_internal/v.txt": b"target"})
    table[target.resolve()] = frozen("0.4.2")
    monkeypatch.setattr(installer, "frozen_pins", lambda path, python: table[Path(path).resolve()])
    (tmp_path / "payload" / "images").mkdir(parents=True)
    (tmp_path / "payload" / "images" / "app.tar").write_bytes(APP_TAR)
    setup = tmp_path / "built" / "Foldmate-Setup-0.4.2.exe"
    setup.parent.mkdir()
    setup.write_bytes(b"MZ" + b"\0" * 400_000)
    installer_built(setup, target)
    args = build_args(tmp_path, "0.4.2", setup)
    args.archive, args.bundle = str(archive), str(target)
    args.payload, args.build_python = str(tmp_path / "payload"), None
    return SimpleNamespace(release=release, args=args, archive=archive, table=table,
                           target=target, out=tmp_path / "out" / "v0.4.2", setup=setup)  # fmt: skip


def manifest_of(world):
    return json.loads((world.out / "manifest.json").read_bytes())


def test_a_release_offers_small_updates_from_its_latest_bases(release_world, capsys):
    world = release_world
    world.release.build(world.args)
    manifest = manifest_of(world)
    froms = {delta["from"][:16]: delta for delta in manifest["deltas"]}
    ids = {
        version: release_manifest.verify(world.archive / version / "LocalBot")["release_id"][:16]
        for version in ("0.4.0", "0.4.1", "2026.10.13", "2026.10.12")
    }
    # The 4 latest bases: 0.4.1 (same images), 0.4.0 (its app image differs); 2026.10.13's
    # and 2026.10.12.1's engine pins differ, so none; 2026.10.12 is a 5th base, past BASES (4 since 1.1.77).
    assert set(froms) == {ids["0.4.1"], ids["0.4.0"]}
    assert froms[ids["0.4.1"]]["images"] == [] and froms[ids["0.4.0"]]["images"] == ["app"]
    assert manifest["images"] == [
        {
            "role": "app",
            "id": IDS["app"],
            "name": "foldmate-0.4.2-image-app.tar",
            "size": len(APP_TAR),
            "sha256": hashlib.sha256(APP_TAR).hexdigest(),
        }
    ]
    assert (world.out / "foldmate-0.4.2-image-app.tar").read_bytes() == APP_TAR
    for delta in manifest["deltas"]:
        assert (world.out / delta["name"]).stat().st_size == delta["size"]
    said = capsys.readouterr().out
    assert "No small update from 2026.10.13: the AI engines'" in said
    assert "foldmate-0.4.2-image-app.tar" in said and "--latest" in said  # In the gh command.
    # The client installed copies run today (frozen in old_updates_client) reads it as before,
    # ignoring both keys, whatever the tree's own updates.py learns (334b).
    old = old_updates_client.check_manifest(manifest)
    assert "deltas" not in old and "images" not in old
    assert old["installer"]["name"] == "Foldmate-Setup-0.4.2.exe"
    archived = world.archive / "0.4.2" / "LocalBot"
    assert (
        release_manifest.verify(archived)["release_id"]
        == (release_manifest.verify(world.target)["release_id"])
    )
    # Its installer's record beside it, for the next releases' comparison.
    record = json.loads((world.archive / "0.4.2" / "installer.json").read_bytes())
    assert (
        record["inputs"] == INPUTS
        and record["release_id"] == release_manifest.verify(world.target)["release_id"]
    )


def test_a_base_whose_installer_was_made_of_other_files_gets_no_delta(release_world, capsys):
    """The 334r review: a delta can't replace the uninstaller or what the installer writes."""
    world = release_world
    archived_record(world.archive, "0.4.1", {**INPUTS, "packaging/foldmate.iss": "9" * 64})
    (world.archive / "0.4.0" / "installer.json").unlink()  # Archived before 334r.
    world.release.build(world.args)
    assert "deltas" not in manifest_of(world) and not list(world.out.glob("*.delta"))
    said = capsys.readouterr().out
    assert (
        "No small update from 0.4.1: the installer itself changed (packaging/foldmate.iss)." in said
    )
    assert "No small update from 0.4.0: its installer's record wasn't archived with it" in said


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"release_id": "f" * 64}, "isn't the bundle this installer packed"),
        ({"installer_sha256": "0" * 64}, "another build's record than this installer"),
        ({"version": "0.4.1"}, "isn't 0.4.2's"),
        ({"inputs": {}}, "isn't 0.4.2's"),
        ({"inputs": {"ISCC.exe": "x"}}, "isn't 0.4.2's"),
        (None, "is missing"),
    ],
)
def test_the_bundle_must_be_the_one_this_installer_packed(release_world, change, said):
    """The 334r review: --bundle is tied to the installer by make_installer's record; checked
    before anything is signed."""
    world = release_world
    if change is None:
        world.setup.with_name("Foldmate-Setup-0.4.2.build.json").unlink()
    else:
        installer_built(world.setup, world.target, **change)
    with pytest.raises(SystemExit, match=said):
        world.release.build(world.args)
    assert not (world.out / "manifest.json").exists() and not list(world.out.glob("*.delta"))
    assert not (world.archive / "0.4.2").exists()


def test_a_bases_unreadable_pins_cost_only_that_base(release_world, monkeypatch, capsys):
    import scripts.make_installer as installer

    world = release_world
    broken = (world.archive / "0.4.1" / "LocalBot").resolve()

    def pins_of(path, python):
        if Path(path).resolve() == broken:
            raise SystemExit("The bundle's frozen engine pins couldn't be read; nothing was built")
        return world.table[Path(path).resolve()]

    monkeypatch.setattr(installer, "frozen_pins", pins_of)
    world.release.build(world.args)
    assert [delta["images"] for delta in manifest_of(world)["deltas"]] == [["app"]]  # 0.4.0's.
    assert "No small update from 0.4.1: its archived bundle's pins can't be read." in (
        capsys.readouterr().out
    )


def test_a_base_with_another_engine_lock_gets_no_delta(release_world, capsys):
    world = release_world
    base = world.archive / "0.4.1" / "LocalBot"
    (base / LOCK).write_bytes(b"lock 2")
    (base / "release.json").unlink()
    release_manifest.create(base, "b")
    world.release.build(world.args)
    assert len(manifest_of(world)["deltas"]) == 1  # Only 0.4.0's.
    assert "No small update from 0.4.1: the engine's packages changed" in capsys.readouterr().out


def test_an_image_over_githubs_limit_costs_only_the_bases_that_would_ship_it(release_world, capsys):
    """The joint review: only an image whose ID changed against a base ships, so one over the
    asset limit costs that base its delta, never the others (browser-service is ~180 MB under)."""
    world = release_world
    world.table[world.target.resolve()] = frozen("0.4.2", app_size=2 * 1024**3)
    world.release.build(world.args)
    manifest = manifest_of(world)
    assert [delta["images"] for delta in manifest["deltas"]] == [[]]  # 0.4.1's: the same app.
    assert manifest["images"] == []
    said = capsys.readouterr().out
    assert (
        "No small update from 0.4.0: its app image would be over GitHub's 2 GiB asset limit."
        in said
    )


def test_images_ship_only_with_this_releases_engine_pins(release_world):
    """The joint review: a bundle whose engine pins are another release's export can't name
    this release's images."""
    world = release_world
    stale = frozen("0.4.2")
    stale["release"] = "0.4.1"
    world.table[world.target.resolve()] = stale
    with pytest.raises(SystemExit, match="engine pins are release 0.4.1, not 0.4.2"):
        world.release.build(world.args)
    assert not (world.out / "manifest.json").exists()
    shutil.rmtree(world.archive / "0.4.0")  # Now no delta needs an image: nothing to compare.
    world.release.build(world.args)
    deltas = manifest_of(world)["deltas"]
    assert deltas and all(delta["images"] == [] for delta in deltas)


def test_the_bundle_must_be_this_release(release_world):
    world = release_world
    world.table[world.target.resolve()] = frozen("0.4.1")
    with pytest.raises(SystemExit, match="--bundle is release 0.4.1, not 0.4.2"):
        world.release.build(world.args)


def test_an_image_of_the_same_size_but_other_bytes_is_refused(release_world):
    world = release_world
    (Path(world.args.payload) / "images" / "app.tar").write_bytes(b"x" * len(APP_TAR))
    with pytest.raises(SystemExit, match=r"app image isn't the bundle's \(its SHA-256\)"):
        world.release.build(world.args)
    assert not (world.out / "manifest.json").exists()


def test_small_updates_out_of_the_contract_are_never_signed(release_world, monkeypatch):
    """The contract check runs on what small_updates returned, before the key signs anything."""
    world = release_world
    delta = {**good_manifest()["deltas"][0], "images": ["app"]}  # Names an image not listed.
    monkeypatch.setattr(world.release, "small_updates", lambda *args: ([delta], []))
    with pytest.raises(SystemExit, match="out of shape"):
        world.release.build(world.args)
    assert not (world.out / "manifest.json").exists()
    assert not (world.out / "manifest.json.sig").exists()


def test_a_damaged_archive_copy_is_never_kept(release_world, monkeypatch):
    world = release_world
    real = shutil.copytree

    def damaged(source, dest, *args, **kwargs):
        made = real(source, dest, *args, **kwargs)
        if Path(source).resolve() == world.target.resolve():  # The whole bundle's copy only.
            (Path(dest) / "_internal" / "v.txt").write_bytes(b"damaged in the copy")
        return made

    monkeypatch.setattr(world.release.shutil, "copytree", damaged)
    with pytest.raises((SystemExit, RuntimeError)):
        world.release.archive_bundle(world.archive, "0.4.2", world.target, {"inputs": INPUTS})
    assert not (world.archive / "0.4.2" / "LocalBot").exists()
    assert not (world.archive / "0.4.2" / "LocalBot.part").exists()  # Nothing half-made either.


def test_a_delta_over_30_percent_of_the_installer_isnt_offered(release_world, capsys):
    world = release_world
    world.setup.write_bytes(b"MZ" + b"\0" * 100)  # A tiny installer: any delta is too big.
    installer_built(world.setup, world.target)
    world.release.build(world.args)
    assert "deltas" not in manifest_of(world)
    assert "over 30% of the installer" in capsys.readouterr().out
    assert not list(world.out.glob("*.delta"))


def test_a_delta_whose_images_bring_it_over_30_percent_isnt_offered(release_world, capsys):
    """The 334r review: what a PC on that base downloads counts, the delta and its images."""
    world = release_world
    world.table[world.target.resolve()] = frozen("0.4.2", app_size=120_000)  # 30% of 400,002 bytes
    world.release.build(world.args)
    manifest = manifest_of(world)
    assert [delta["images"] for delta in manifest["deltas"]] == [[]]  # Only 0.4.1's.
    assert manifest["images"] == [] and not list(world.out.glob("*.tar"))
    assert "No small update from 0.4.0: it and its images would be" in capsys.readouterr().out


def test_an_image_a_delta_needs_must_be_the_bundles_own(release_world):
    world = release_world
    (Path(world.args.payload) / "images" / "app.tar").write_bytes(b"another app tar")
    with pytest.raises(SystemExit, match="app image isn't the bundle's"):
        world.release.build(world.args)
    world.args.payload = None
    with pytest.raises(SystemExit, match=r"need images \['app'\]"):
        world.release.build(world.args)


def test_small_updates_need_the_installer_and_its_bundle(release_world):
    world = release_world
    world.args.bundle = None
    with pytest.raises(SystemExit, match="needs --installer and --bundle"):
        world.release.build(world.args)


def test_an_archive_slot_holding_another_bundle_is_never_replaced(release_world, tmp_path):
    world = release_world
    other = bundle(world.archive / "0.4.2" / "LocalBot", {"_internal/v.txt": b"another"})
    before = release_manifest.verify(other)["release_id"]
    with pytest.raises(SystemExit, match="holds another bundle"):
        world.release.build(world.args)
    assert release_manifest.verify(other)["release_id"] == before
    # Found before anything was signed or a delta built (the 334r review).
    assert not (world.out / "manifest.json").exists() and not list(world.out.glob("*.delta"))


def test_archiving_never_replaces_another_bundle_even_after_the_slot_check(release_world):
    """The slot filled after archive_slot looked (another run of the same version): still never
    replaced, and no record is written for it."""
    world = release_world
    other = bundle(world.archive / "0.4.2" / "LocalBot", {"_internal/v.txt": b"another"})
    before = release_manifest.verify(other)["release_id"]
    with pytest.raises(SystemExit, match="nothing was replaced"):
        world.release.archive_bundle(world.archive, "0.4.2", world.target, {"inputs": INPUTS})
    assert release_manifest.verify(other)["release_id"] == before
    assert not (world.archive / "0.4.2" / "installer.json").exists()


def good_manifest():
    delta = {"format": 1, "from": "1" * 64, "to": "2" * 64, "name": "foldmate-0.4.2-from-" + "1" * 16 + ".delta",
             "size": 1000, "sha256": "3" * 64, "images": ["app"]}  # fmt: skip
    image = {"role": "app", "id": "sha256:" + "a" * 64, "name": "foldmate-0.4.2-image-app.tar",
             "size": 1000, "sha256": "4" * 64}  # fmt: skip
    return {"version": "0.4.2", "deltas": [delta], "images": [image]}


def renamed(manifest, role):
    """The image and the delta naming it under another role (only the role's rule tells)."""
    manifest["images"][0].update(role=role, name=f"foldmate-0.4.2-image-{role}.tar")
    manifest["deltas"][0].update(images=[role])
    return manifest


def test_roles_as_the_client_reads_them_are_signed():
    release = script("make_release")
    for role in ("a" * 31, "web-2", "x"):
        release.check_small_updates(renamed(good_manifest(), role))


@pytest.mark.parametrize(
    "spoil",
    [
        lambda m: m.update(deltas=[]),
        lambda m: m.update(deltas=[m["deltas"][0]] * 5),
        lambda m: m["deltas"][0].update(format=2),
        lambda m: m["deltas"][0].update(extra=1),
        lambda m: m["deltas"][0].update(name="foldmate-0.4.2-from-" + "9" * 16 + ".delta"),
        lambda m: m["deltas"][0].update(name="foldmate-0.4.3-from-" + "1" * 16 + ".delta"),
        lambda m: m["deltas"][0].update(to=m["deltas"][0]["from"]),
        lambda m: m["deltas"][0].update(size=301 * 1024**2),
        lambda m: m["deltas"][0].update(images=["coder"]),
        lambda m: m["deltas"][0].update(sha256="x"),
        lambda m: m["images"][0].update(name="app.tar"),
        lambda m: m["images"][0].update(id="a" * 64),
        lambda m: m.update(images=[m["images"][0]] * 2),
        lambda m: renamed(m, "0app"),  # The client's rule: a letter first,
        lambda m: renamed(m, "a" * 32),  # and 31 at most.
        lambda m: m.update(deltas=[m["deltas"][0], {**m["deltas"][0], "to": "5" * 64}]),
    ],
)
def test_small_update_entries_out_of_shape_are_never_signed(spoil):
    release = script("make_release")
    manifest = good_manifest()
    release.check_small_updates(json.loads(json.dumps(manifest)))  # The good one passes.
    spoil(manifest)
    with pytest.raises(SystemExit):
        release.check_small_updates(manifest)


# ---- the installer's payload skip (foldmate.iss PayloadNeeded) -------------------------------------
def test_the_installer_lists_this_bundles_image_ids():
    installer = script("make_installer")
    found = installer.payload_images(
        {"images": [{"role": "coder", "id": IDS["coder"]}, {"role": "app", "id": IDS["app"]}]}
    )
    assert found == f"app={IDS['app']};coder={IDS['coder']}"


@pytest.mark.parametrize(
    "images",
    [
        [],
        [{"role": "App", "id": IDS["app"]}],
        [{"role": "app", "id": "a" * 64}],
        [{"role": "app", "id": IDS["app"]}, {"role": "app", "id": IDS["coder"]}],
        [{"role": "app;x", "id": IDS["app"]}],
        [{"role": "0app", "id": IDS["app"]}],  # The client's rule: a letter first,
        [{"role": "a" * 32, "id": IDS["app"]}],  # and 31 at most.
    ],
)
def test_the_installer_refuses_odd_frozen_pins(images):
    with pytest.raises(SystemExit):
        script("make_installer").payload_images({"images": images})


def test_a_release_installer_gets_its_build_record(monkeypatch, tmp_path):
    """make_installer's record beside a release's installer (the 334r review): the bundle it
    packed, the installer's SHA-256, and what else it's made of; none for a test installer."""
    from tests.security import test_vc_runtime_installer_308 as installer_308

    module, _ = installer_308.make_installer(monkeypatch, tmp_path)
    installer_308.build(module, monkeypatch, tmp_path)
    built = tmp_path / "out" / f"Foldmate-Setup-{module.RELEASE}.exe"
    record = json.loads(module.build_record(built).read_bytes())
    assert record["version"] == module.RELEASE and record["release_id"] == "0" * 16
    assert record["installer_sha256"] == hashlib.sha256(b"built").hexdigest()
    inputs, root = record["inputs"], Path(__file__).resolve().parents[2]
    assert (
        inputs["packaging/foldmate.iss"]
        == hashlib.sha256((root / "packaging" / "foldmate.iss").read_bytes()).hexdigest()
    )
    assert any(name.startswith("packaging/wizard-") for name in inputs)
    assert (
        inputs["bot_shell/ui/foldmate.ico"]
        == hashlib.sha256((root / "bot_shell" / "ui" / "foldmate.ico").read_bytes()).hexdigest()
    )
    messages = (tmp_path / "out" / "messages.iss").read_bytes()
    assert inputs["messages.iss"] == hashlib.sha256(messages).hexdigest()
    assert inputs["ISCC.exe"] == hashlib.sha256(b"not run").hexdigest()
    minimum = repr(module.vc_runtime.MIN_VERSION).encode()  # Not among the frozen engine pins.
    assert inputs["vc_runtime.MIN_VERSION"] == hashlib.sha256(minimum).hexdigest()
    installer_308.build(module, monkeypatch, tmp_path, "--sandbox", str(tmp_path / "box"))
    assert not module.build_record(tmp_path / "out" / "Foldmate-Setup-test.exe").exists()


ISS = (Path(__file__).resolve().parents[2] / "packaging" / "foldmate.iss").read_text(
    encoding="utf-8"
)


def test_every_payload_entry_is_skipped_by_the_same_check():
    entries = [line for line in ISS.splitlines() if line.startswith('Source: "{#Payload}')]
    assert len(entries) == 3 and all(line.endswith("; Check: PayloadNeeded") for line in entries)
    assert "#error PayloadImages is required with Payload" in ISS
    assert '\'"engine": "foldmate"\'' in ISS.replace("Pos(", "")  # What it looks for.
    assert '(Pos(\'"release": "{#AppVersion}"\', Text) = 0)' in ISS  # Not this release again.


def pascal_payload_needed(text: str | None, pairs: str, version: str) -> bool:
    """foldmate.iss's PayloadNeeded, step for step: extract unless install.json says engine
    foldmate and another release than this installer's (a re-run repairs), and holds every
    '"role": "id"'."""
    if text is None or '"engine": "foldmate"' not in text or not pairs:
        return True
    if f'"release": "{version}"' in text:
        return True
    for pair in pairs.split(";"):
        role, _, ident = pair.partition("=")
        if not ident or f'"{role}": "{ident}"' not in text:
            return True
    return False


@pytest.mark.windows_only  # Windows-only: 527's engine reads its payload through a drvfs mount of a Windows folder (not on macOS)
def test_the_installers_check_reads_install_json_as_engine_offline_writes_it(world, payload):
    imported(world, payload)
    pairs = script("make_installer").payload_images(
        {"images": [{"role": image.role, "id": image.id} for image in payload.images]}
    )
    path = payload.folder / eo.INSTALL
    text = path.read_text(encoding="utf-8")
    assert not pascal_payload_needed(text, pairs, NEXT)  # An update: skipped.
    assert pascal_payload_needed(text, pairs, pins.RELEASE)  # The same installer again: a repair.
    assert not pascal_payload_needed(text, pairs, pins.RELEASE + ".1")  # Only its exact words.
    changed = pairs.replace(payload.images[0].id, "sha256:" + "0" * 64)
    assert pascal_payload_needed(text, changed, NEXT)  # Another ID.
    world.offline.forget_images()
    assert pascal_payload_needed(path.read_text(encoding="utf-8"), pairs, NEXT)  # An image went.
    assert pascal_payload_needed(None, pairs, NEXT)  # No engine here yet.


# ---- scripts/frozen_pins.py: the engines' and runtime's pins, read, never run ----------------------
RUNTIMES = (
    """
MAC = False
BUNDLED_ARCHIVES = {} if MAC else {
    "vulkan": ("llama-b11146-bin-win-vulkan-x64.zip", """
    + repr("5" * 64)
    + """),
    "cpu": ("llama-b11146-bin-win-cpu-x64.zip", """
    + repr("1" * 64)
    + """),
}
def nested():
    return {"rocm": ("llama-b11146-bin-win-rocm-10.0-x64.zip", """
    + repr("2" * 64)
    + """)}
"""
)
VC = (
    """
REDIST_FILE = 'vc_redist.x64.exe'
REDIST_SHA256 = """
    + repr("3" * 64)
    + """
NOTE = 'other words'
"""
)


def test_frozen_pins_read_the_engine_and_runtime_pins_from_their_constants():
    found = script("frozen_pins").engine_files_of(
        {
            "local_llama.runtimes": compile(RUNTIMES, "runtimes", "exec"),
            "local_llama.vc_runtime": compile(VC, "vc_runtime", "exec"),
        }.__getitem__
    )
    assert found == sorted(
        [
            "llama-b11146-bin-win-vulkan-x64.zip",
            "llama-b11146-bin-win-cpu-x64.zip",
            "llama-b11146-bin-win-rocm-10.0-x64.zip",
            "vc_redist.x64.exe",
            *(digit * 64 for digit in "5123"),
        ]
    )


@pytest.mark.parametrize("reader", ["raises", "none"])
def test_frozen_pins_read_the_pins_own_module_where_a_bundle_has_it(reader):
    pins = script("frozen_pins")
    code = {
        "local_llama.runtimes": compile("PINNED = 1", "runtimes", "exec"),
        "local_llama.vc_runtime": compile(VC, "vc_runtime", "exec"),
        "local_llama.llama_pins": compile(f"A = ('llama-b13489-bin-win-cpu-x64.zip', 5, {'6' * 64!r})", "llama_pins", "exec"),
    }
    extract = code.__getitem__ if reader == "raises" else code.get
    assert pins.engine_files_of(extract) == sorted(["llama-b13489-bin-win-cpu-x64.zip", "vc_redist.x64.exe", "3" * 64, "6" * 64])
    assert pins.engine_files_of(extract, (pins.RUNTIME_PINS,)) == sorted(["vc_redist.x64.exe", "3" * 64])
    assert not pins.engines_come(extract)
    code["bot_shell.engine_current"] = compile("", "engine_current", "exec")
    assert pins.engines_come(extract)


@pytest.mark.parametrize(
    ("come", "runtime", "crosses"),
    [(True, "3", True), (True, "4", False), (False, "3", False)],
    ids=["the app fetches them", "another Visual C++ runtime", "an app that doesn't"],
)
def test_a_small_update_crosses_an_engine_pin_the_app_fetches_itself(come, runtime, crosses):
    """1.1.76 to 1.1.77: a small update carries no engine; b11583 runs until bot_shell/engine_current.py brought b13489."""
    release = {"data_compatibility": 1, "files": {}}
    base = {"engine_files": ["llama-b11583-bin-win-cpu-x64.zip"], "runtime_files": ["3" * 64], "engines_come": False}
    target = {"engine_files": ["llama-b13489-bin-win-cpu-x64.zip"], "runtime_files": [runtime * 64], "engines_come": come}
    reason = script("make_release").omit_reason(release, release, base, target, INPUTS, INPUTS)
    assert reason is None if crosses else "Visual C++ runtime" in reason
