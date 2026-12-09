"""Small updates that fail part way (H8, 2026-11-16). Each failure leaves the running version
selected and whole, and a half-made folder is never the one that starts. Synthetic bundles in
tmp_path, with Foldmate's quit and the startup check stubbed: nothing real is installed, closed,
downloaded or started, and no network is used."""

# ruff: noqa: F811 -- the imported "installed" fixture, used by its name
from __future__ import annotations

import errno
import json
import os
import stat
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bot_shell import desktop_delta, desktop_install, launch_check, quit_signal, update_card, updates
from bot_shell.release_manifest import verify
from tests.security.test_small_updates_334 import (  # noqa: F401 -- the fixture, by its name
    NEXT,
    installed,
    make_delta,
    release_folder,
    updater_for,
)


def prepared(manager, base, target, tmp_path):
    delta = make_delta(tmp_path / "x.delta", base, target, tmp_path / "next")
    return desktop_delta.prepare(delta, base["release_id"], target["release_id"], manager)


def running(manager, base) -> Path:
    return manager.releases / base["release_id"][:16]


def shared_exe(base, target) -> str:
    """A file both versions carry unchanged: copied from the running version, never in the delta."""
    return next(name for name in target["files"] if name in base["files"] and name.endswith(".exe"))


def apply_now(manager, target, opened) -> int:
    return desktop_delta.apply(
        [target["release_id"], NEXT],
        installation=manager,
        launch=opened.append,
        card=update_card.NullCard(),
    )


@pytest.fixture
def quiet_switch(monkeypatch):
    """Foldmate's quit and settle are stubbed: nothing real is asked to close, nothing is waited for."""
    monkeypatch.setattr(quit_signal, "close", lambda folder, **kw: True)
    monkeypatch.setattr(quit_signal, "settle", lambda folder, **kw: True)


def still_running_version(manager, base, target) -> None:
    """The running version is still selected and whole; the new one is not selectable."""
    assert manager.selection()["current"] == base["release_id"]
    assert verify(running(manager, base)) == base
    assert not (manager.releases / target["release_id"][:16]).exists()
    assert not list(manager.programs.glob("staging-*"))


# ---- assembly: a write that fails part way ----------------------------------------------------
@pytest.mark.parametrize("where", ["delta-file", "copied-file", "release-json"])
@pytest.mark.parametrize("code", [errno.ENOSPC, errno.EIO])
def test_a_write_that_fails_while_assembling_leaves_the_running_version_as_it_was(
    installed, tmp_path, monkeypatch, where, code
):
    manager, base, target, _ = installed
    delta = make_delta(tmp_path / "x.delta", base, target, tmp_path / "next")
    real_write = desktop_delta._write
    victim = {"delta-file": "new.txt", "copied-file": "LocalBot.exe"}.get(where)

    def failing(source, destination, expected):
        if destination.name == victim:
            raise OSError(code, "synthetic write failure")
        return real_write(source, destination, expected)

    monkeypatch.setattr(desktop_delta, "_write", failing)
    if where == "release-json":
        real_write_bytes = Path.write_bytes

        def failing_bytes(self, data):
            if self.name == "release.json" and self.parent.name.startswith("staging-"):
                raise OSError(code, "synthetic write failure")
            return real_write_bytes(self, data)

        monkeypatch.setattr(Path, "write_bytes", failing_bytes)
    with pytest.raises(desktop_delta.DeltaError) as raised:
        desktop_delta.prepare(delta, base["release_id"], target["release_id"], manager)
    if code == errno.ENOSPC:
        assert isinstance(raised.value, updates.DeltaNoRoom)  # Room, not a damaged delta.
        assert str(raised.value) == desktop_delta.UNBUILT + ": the drive is full"
    else:
        assert not isinstance(raised.value, updates.DeltaNoRoom)
    still_running_version(manager, base, target)


def test_a_running_file_another_program_holds_locked_is_refused_and_nothing_is_left(
    installed, tmp_path, monkeypatch, quiet_switch
):
    if sys.platform != "win32":
        pytest.skip("byte-range locks are Windows' mandatory locks")
    import msvcrt

    manager, base, target, _ = installed
    monkeypatch.setattr(manager, "stage", lambda folder: pytest.fail("staged"))
    delta = make_delta(tmp_path / "x.delta", base, target, tmp_path / "next")
    with (running(manager, base) / shared_exe(base, target)).open("r+b") as held:
        held.seek(0)
        msvcrt.locking(held.fileno(), msvcrt.LK_NBLCK, 16)
        try:
            with pytest.raises(desktop_delta.DeltaError) as raised:
                desktop_delta.prepare(delta, base["release_id"], target["release_id"], manager)
        finally:
            held.seek(0)
            msvcrt.locking(held.fileno(), msvcrt.LK_UNLCK, 16)
    assert str(raised.value) == desktop_delta.UNBUILT
    still_running_version(manager, base, target)


def test_a_read_only_running_file_is_copied_like_any_other(installed, tmp_path):
    manager, base, target, _ = installed
    path = running(manager, base) / shared_exe(base, target)
    os.chmod(path, stat.S_IREAD)
    try:
        staged = prepared(manager, base, target, tmp_path)
    finally:
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
    assert verify(staged) == target
    assert not list(manager.programs.glob("staging-*"))


@pytest.mark.parametrize("damage", ["empty", "half", "flipped"])
def test_a_truncated_or_corrupted_delta_is_refused_when_it_is_read(installed, tmp_path, damage):
    manager, base, target, _ = installed
    path = make_delta(tmp_path / "x.delta", base, target, tmp_path / "next")
    data = bytearray(path.read_bytes())
    if damage == "flipped":
        data[len(data) // 2] ^= 0xFF  # Inside the compressed stream: its check fails.
    else:
        del data[len(data) // 2 if damage == "half" else 0 :]
    path.write_bytes(bytes(data))
    with pytest.raises(desktop_delta.DeltaError):
        desktop_delta.prepare(path, base["release_id"], target["release_id"], manager)
    still_running_version(manager, base, target)


# ---- the switch: a staged file changed after it was checked -----------------------------------
@pytest.mark.parametrize("action", ["removed", "emptied", "grown"])
@pytest.mark.parametrize("belt", ["in-time", "late"])
def test_an_antivirus_that_changes_a_staged_file_keeps_the_running_version(
    installed, tmp_path, monkeypatch, quiet_switch, action, belt
):
    manager, base, target, settings = installed
    staged = prepared(manager, base, target, tmp_path)
    victim = staged / "_internal" / "new.txt"
    if action == "removed":
        victim.unlink()
    elif action == "emptied":
        victim.write_bytes(b"")
    else:
        victim.write_bytes(b"NEW" + b"!" * 8)
    if belt == "late":

        class LateBelt:  # The full verify is still reading when the switch comes.
            finished = None

            def __init__(self, folder):
                pass

            def start(self):
                return self

            def result(self, wait):
                return None

        monkeypatch.setattr(desktop_delta, "Belt", LateBelt)
    opened = []
    assert apply_now(manager, target, opened) == 11
    assert opened == [running(manager, base)]
    assert manager.selection()["current"] == base["release_id"]
    result = json.loads((Path(settings["data_home"]) / "updates" / "last-result.json").read_text())
    assert result["ok"] is False
    assert result["error"] == (
        desktop_delta.CHANGED if belt == "in-time" else desktop_delta.NOT_INSTALLED
    )


# ---- a crash part way: nothing half-made can be selected ------------------------------------
def test_a_kill_part_way_through_assembly_leaves_a_folder_nothing_selects(
    installed, tmp_path, monkeypatch, quiet_switch
):
    manager, base, target, _ = installed
    delta = make_delta(tmp_path / "x.delta", base, target, tmp_path / "next")
    real_write, real_rmtree = desktop_delta._write, desktop_delta.shutil.rmtree
    written = []

    def killed_after_one(source, destination, expected):
        if written:
            raise SystemExit("synthetic: killed mid-assembly")
        written.append(destination.name)
        return real_write(source, destination, expected)

    monkeypatch.setattr(desktop_delta, "_write", killed_after_one)
    monkeypatch.setattr(desktop_delta.shutil, "rmtree", lambda *a, **k: None)  # A kill cleans nothing.
    with pytest.raises(SystemExit):
        desktop_delta.prepare(delta, base["release_id"], target["release_id"], manager)
    monkeypatch.setattr(desktop_delta.shutil, "rmtree", real_rmtree)
    half = list(manager.programs.glob("staging-*"))
    assert len(half) == 1 and any(half[0].rglob("*"))  # Part of its files, as after a kill.
    assert manager.selection()["current"] == base["release_id"]
    assert not (manager.releases / target["release_id"][:16]).exists()
    opened = []
    assert apply_now(manager, target, opened) == 11  # Nothing staged to switch to.
    assert opened == [running(manager, base)]
    monkeypatch.setattr(desktop_delta, "_write", real_write)  # The next try works beside it.
    assert verify(prepared(manager, base, target, tmp_path)) == target


def test_a_kill_before_the_staged_folder_is_promoted_keeps_the_running_version(
    installed, tmp_path, monkeypatch, quiet_switch
):
    manager, base, target, _ = installed
    delta = make_delta(tmp_path / "x.delta", base, target, tmp_path / "next")
    real_rmtree = desktop_delta.shutil.rmtree

    def killed(*_args):
        raise SystemExit("synthetic: killed before the staged version was promoted")

    monkeypatch.setattr(manager, "promote", killed)
    monkeypatch.setattr(desktop_delta.shutil, "rmtree", lambda *a, **k: None)
    with pytest.raises(SystemExit):
        desktop_delta.prepare(delta, base["release_id"], target["release_id"], manager)
    monkeypatch.setattr(desktop_delta.shutil, "rmtree", real_rmtree)
    assert list(manager.programs.glob("staging-*"))
    assert manager.selection()["current"] == base["release_id"]
    opened = []
    assert apply_now(manager, target, opened) == 11
    assert opened == [running(manager, base)]


@pytest.mark.parametrize("damage", ["none", "missing-file"])
def test_a_folder_promoted_but_not_stamped_is_verified_in_full_before_the_switch(
    installed, tmp_path, monkeypatch, quiet_switch, damage
):
    """A kill between the promotion and the stamp: the switch then checks every file itself."""
    manager, base, target, _ = installed
    staged = prepared(manager, base, target, tmp_path)
    launch_check.clear(manager.home)
    if damage == "missing-file":
        (staged / "_internal" / "new.txt").unlink()
    opened = []
    code = apply_now(manager, target, opened)
    if damage == "none":
        assert code == 0 and opened == [staged]
        assert manager.selection()["current"] == target["release_id"]
    else:
        assert code == 11 and opened == [running(manager, base)]
        assert manager.selection()["current"] == base["release_id"]


@pytest.mark.parametrize("where", ["write", "replace"])
def test_a_switch_that_cannot_record_its_selection_keeps_the_running_version(
    installed, tmp_path, monkeypatch, quiet_switch, where
):
    manager, base, target, _ = installed
    prepared(manager, base, target, tmp_path)
    real_encode, real_replace = desktop_install.encode, os.replace

    def no_room_for_selection(value):
        if isinstance(value, dict) and "current" in value:
            raise OSError(errno.ENOSPC, "synthetic: no room for the selection")
        return real_encode(value)

    def replace_refused(source, destination, *args, **kwargs):
        if Path(destination).name == "release-selection.json":
            raise OSError(errno.EIO, "synthetic: the selection couldn't be replaced")
        return real_replace(source, destination, *args, **kwargs)

    if where == "write":
        monkeypatch.setattr(desktop_install, "encode", no_room_for_selection)
    else:
        monkeypatch.setattr(os, "replace", replace_refused)
    opened = []
    assert apply_now(manager, target, opened) == 11
    assert opened == [running(manager, base)]
    assert manager.selection()["current"] == base["release_id"]
    monkeypatch.setattr(desktop_install, "encode", real_encode)
    monkeypatch.setattr(os, "replace", real_replace)
    opened.clear()
    assert apply_now(manager, target, opened) == 0  # Tried again, the staged version switches.
    assert manager.selection()["current"] == target["release_id"]
    assert opened == [running(manager, base).parent / target["release_id"][:16]]


def test_a_half_made_version_beside_the_selected_one_is_never_what_starts(installed, tmp_path):
    """The app restarts while a new folder is half written: the selected version still opens."""
    manager, base, target, _ = installed
    half = manager.releases / target["release_id"][:16]
    (half / "_internal").mkdir(parents=True)
    (half / "_internal" / "new.txt").write_bytes(b"NEW")  # The rest of the files never came.
    assert manager.selected_directory() == running(manager, base)
    assert launch_check.matches(half, manager.home) is None
    assert manager.prepared_match(half) is None
    assert manager.selection()["current"] == base["release_id"]


def test_a_new_version_that_fails_its_startup_check_is_never_selected(
    installed, tmp_path, monkeypatch, quiet_switch
):
    manager, base, target, _ = installed

    def refused(folder, chosen):
        raise desktop_install.InstallError("Candidate startup check failed")

    monkeypatch.setattr(manager, "check", refused)
    prepared(manager, base, target, tmp_path)  # Its check is left for the restart (W554).
    opened = []
    assert apply_now(manager, target, opened) == 11
    assert opened == [running(manager, base)]
    assert manager.selection()["current"] == base["release_id"]


def test_a_second_prepare_of_a_staged_version_reuses_it(installed, tmp_path):
    manager, base, target, _ = installed
    first = prepared(manager, base, target, tmp_path)
    second = prepared(manager, base, target, tmp_path)
    assert second == first and verify(second) == target
    assert not list(manager.programs.glob("staging-*"))
    assert manager.selection()["current"] == base["release_id"]


# ---- the download: a full disk keeps the small update, and a re-check keeps it ready --------
class FullDisk:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def write(self, data):
        raise OSError(errno.ENOSPC, "synthetic: no space left on device")


async def test_a_disk_that_fills_while_the_small_update_downloads_keeps_it_offered(
    installed, tmp_path, monkeypatch
):
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    delta = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)
    monkeypatch.setattr(desktop_delta, "Installation", lambda: manager)
    updater = updater_for(tmp_path, key, published, base["release_id"])
    await updater.check()
    real_open = Path.open

    def full_disk(self, mode="r", *args, **kwargs):
        if self.name.endswith(".part") and "w" in mode:
            return FullDisk()
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", full_disk)
    failed = await updater.download()
    assert failed["state"] == "error" and failed["error"] == updates.NO_ROOM
    assert updater.delta is not None and updater.small_failed is False  # Not the 0.9 GB installer.
    assert not list((tmp_path / "home" / "updates").glob("*.part"))
    monkeypatch.setattr(Path, "open", real_open)  # Room again: the small update, as before.
    ready = await updater.download()
    assert ready["state"] == "ready" and updater.ready_delta is not None


async def test_a_full_disk_in_the_transfers_reads_as_no_room(tmp_path, monkeypatch):
    async def chunks(self, request, size):
        yield b"x" * 64

    monkeypatch.setattr(updates.RelayTransport, "_chunks", chunks)
    real_open = Path.open

    def full_disk(self, mode="r", *args, **kwargs):
        if self.name.endswith(".part") and "w" in mode:
            return FullDisk()
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", full_disk)
    with pytest.raises(updates.DeltaNoRoom) as raised:
        await updates.RelayTransport().stream("x.delta", tmp_path / "x.delta.part", 64)
    assert str(raised.value) == updates.NO_ROOM


async def test_a_re_check_keeps_a_staged_small_update_ready(installed, tmp_path, monkeypatch):
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    delta = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)
    monkeypatch.setattr(desktop_delta, "Installation", lambda: manager)
    updater = updater_for(tmp_path, key, published, base["release_id"])
    await updater.check()
    assert (await updater.download())["state"] == "ready"
    again = await updater.check()  # The 12-hour check, or one queued behind the download.
    assert again["state"] == "ready" and updater.ready_delta is not None


async def test_a_download_started_during_a_re_check_is_not_marked_ready(installed, tmp_path, monkeypatch):
    """H9's review (1.1.46): check() set "available", then awaited the staged files' read; Download takes
    "available", so a download started in that await was overwritten as "ready" while it still wrote."""
    manager, base, target, _ = installed
    key = Ed25519PrivateKey.generate()
    delta = make_delta(tmp_path / "built.delta", base, target, tmp_path / "next").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)
    monkeypatch.setattr(desktop_delta, "Installation", lambda: manager)
    updater = updater_for(tmp_path, key, published, base["release_id"])
    await updater.check()
    assert (await updater.download())["state"] == "ready"
    whole = updater.staged_ok

    def read_while_a_download_starts(folder):
        assert updater.state["state"] == "available"  # What Download accepts, mid-check.
        updater.state = {"state": "downloading", "progress": 0}
        return whole(folder)

    monkeypatch.setattr(updater, "staged_ok", read_while_a_download_starts)
    again = await updater.check()
    assert again["state"] == "downloading" and updater.state["state"] == "downloading"
