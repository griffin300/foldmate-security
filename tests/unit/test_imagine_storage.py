"""Where Imagine's models are saved (imagine_storage.py): the folder chosen is kept in the profile and read when Imagine
starts; a move is refused while Imagine works, for a folder that isn't allowed, and for a drive without room; a short
drive is offered the roomiest other fixed drive as one click; and a move carries the pinned models as well as the store.

Synthetic files under pytest's folders only. The drives, the folder rules and the store's disk are stand-ins; no
download, no network, no GPU. Imagine's move runs on a thread, so the tests wait for it to finish."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell import imagine, imagine_storage, models_folder
from bot_shell.imagine_store import GIB
from bot_shell.secure_store import EncryptedStore
from bot_shell.store import StateError
from tests.unit import test_imagine_store as fake_store

world = fake_store.world  # The fake-download store fixture (test_imagine_store's own).
run_install = fake_store.run_install


def plain(path: Path) -> Path:
    path.mkdir(parents=True)
    return path


def profile_of(tmp_path: Path) -> EncryptedStore:
    return EncryptedStore(tmp_path / "profile.enc", AESGCM.generate_key(bit_length=256))


def service_of(tmp_path: Path) -> imagine.Imagine:
    return imagine.Imagine(lambda: tmp_path / "home", transfer=lambda *args, **kwargs: None)


@pytest.fixture
def plain_system(tmp_path, monkeypatch):
    """Stand-ins for Windows, AppData and LM Studio's folder, which a models folder may never be."""
    fake = [tmp_path / "Windows", tmp_path / "AppData", tmp_path / "home" / ".lmstudio"]
    monkeypatch.setattr(models_folder, "system_folders", lambda: fake)
    return fake


def wait_done(service: imagine.Imagine) -> dict:
    deadline = time.monotonic() + 20
    while service.moving and time.monotonic() < deadline:
        time.sleep(0.02)
    assert not service.moving, "the move didn't finish"
    return service.move_state


def store_for(world_fixture, service: imagine.Imagine):
    """The fake-download store at Imagine's own models folder, with the one-click offer wired as the app wires it."""
    store = world_fixture["make"](root=service.models_root(), offer=imagine_storage.drive_offer)
    service._store = store
    return store


def fixed(monkeypatch, room: dict[str, int]) -> None:
    """Two or more fixed drives with the room given (bytes); the drive letters are the ones in ``room``."""
    monkeypatch.setattr(imagine_storage, "fixed_drives", lambda: list(room))
    # drive_offer asks for a drive's root ("Z:\\", as shutil.disk_usage needs); the table is keyed by letter.
    monkeypatch.setattr(imagine_storage, "room", lambda path: room.get(path.rstrip("\\")))


def test_a_folder_that_is_windows_an_app_or_a_link_is_refused(
    tmp_path, monkeypatch, plain_system
):
    assert imagine_storage.refusal(plain(tmp_path / "Windows" / "Imagine")) is not None
    own = tmp_path / "own"
    monkeypatch.setattr(models_folder, "own_folders", lambda: [own])
    assert "Foldmate's own data" in imagine_storage.refusal(plain(own / "models"))
    real, link = plain(tmp_path / "Real Models"), tmp_path / "Link Models"
    try:
        os.symlink(real, link, target_is_directory=True)
    except OSError:
        pytest.skip("this account can't make a folder link")
    assert imagine_storage.refusal(link) is not None
    assert imagine_storage.refusal(plain(tmp_path / "Documents" / "Models")) is None


def test_the_chosen_folder_is_kept_and_read_back_and_a_damaged_record_reads_as_none(tmp_path):
    profile = profile_of(tmp_path)
    assert imagine_storage.chosen(profile) is None
    imagine_storage.remember(profile, str(tmp_path / "D" / "Imagine"))
    assert imagine_storage.chosen(profile) == tmp_path / "D" / "Imagine"
    imagine_storage.remember(profile, None)
    assert imagine_storage.chosen(profile) is None
    with profile.db() as db:
        db.execute(
            "INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (imagine_storage.KEY, "[not json")
        )
    assert imagine_storage.saved(profile) is None
    with profile.db() as db:
        db.execute(
            "INSERT OR REPLACE INTO shell_meta VALUES (?,?)",
            (imagine_storage.KEY, '{"path": "\\\\\\\\server\\\\share"}'),
        )
    assert imagine_storage.saved(profile) is None  # a network spelling is never read


def test_pinned_models_and_their_downloads_follow_the_chosen_folder(tmp_path):
    service = service_of(tmp_path)
    assert service.models_root() == service.root / "models"
    assert service.staging_dir() == service.root / "staging"  # Foldmate's own: as before
    chosen = plain(tmp_path / "D" / "Imagine")
    service.models_dir = chosen
    model = next(iter(imagine.MODELS))
    assert service.model_dir(model) == chosen / model
    assert service.staging_dir() == chosen / "staging"


def test_a_move_is_refused_while_imagine_works_and_the_default_folder_is_already_there(
    tmp_path, monkeypatch, world, plain_system
):
    service = service_of(tmp_path)
    store_for(world, service)
    profile = profile_of(tmp_path)
    with pytest.raises(StateError, match="Those are already the Imagine files"):
        imagine_storage.start_move(service, profile, {"default": True})
    monkeypatch.setattr(service, "busy", lambda: True)
    target = plain(tmp_path / "D" / "Imagine")
    with pytest.raises(StateError, match="Finish or cancel Imagine downloads"):
        imagine_storage.start_move(service, profile, {"path": str(target)})
    monkeypatch.setattr(service, "busy", lambda: False)
    service.moving = True
    with pytest.raises(StateError, match="being moved"):
        imagine_storage.start_move(service, profile, {"path": str(target)})
    service.moving = False
    assert not any(target.iterdir()) and service.models_dir is None


def test_a_move_copies_the_store_and_the_pinned_models_saves_the_choice_and_deletes_the_old(
    tmp_path, world, plain_system
):
    service = service_of(tmp_path)
    store = store_for(world, service)
    run_install(store, "zimage")
    old = store.root
    pinned = old / "qwen-q4" / "q4.bin"  # Where Imagine installs a pinned model: <catalog id>/<pinned name>.
    pinned.parent.mkdir(parents=True)
    pinned_bytes = world["hub"].data[world["files"]["q4"]["sha256"]]  # The pinned bytes: a copy is checked against them.
    pinned.write_bytes(pinned_bytes)
    target = plain(tmp_path / "D" / "Imagine")
    profile = profile_of(tmp_path)
    imagine_storage.start_move(service, profile, {"path": str(target)})
    state = wait_done(service)
    assert state["state"] == "done" and state["leftover"] == []
    assert service.models_dir == target and store.root == target
    assert imagine_storage.saved(profile) == str(target)
    assert (target / "qwen-q4" / "q4.bin").read_bytes() == pinned_bytes
    assert store.blob(world["files"]["zi"]).is_file() and (target / "store.json").is_file()
    assert not (old / "store.json").exists() and not (old / "_files").exists()
    assert not (old / "qwen-q4").exists()  # the empty folder is pruned; the models root stays
    assert "zimage" in world["make"](root=target).installed


def test_a_whole_drive_gets_a_folder_of_its_own_on_it(tmp_path, world, plain_system, monkeypatch):
    """1.1.77 (few safeguards): a drive kept for models was refused."""
    service = service_of(tmp_path)
    run_install(store_for(world, service), "zimage")
    drive = plain(tmp_path / "M")
    monkeypatch.setattr(models_folder, "whole_drive", lambda path: path == drive)
    imagine_storage.start_move(service, profile_of(tmp_path), {"path": str(drive)})
    assert wait_done(service)["state"] == "done"
    assert service.models_dir == drive / imagine_storage.FOLDER_NAME
    assert [entry.name for entry in drive.iterdir()] == [imagine_storage.FOLDER_NAME]


def test_a_failed_save_keeps_the_old_copies_and_the_old_choice(
    tmp_path, world, plain_system, monkeypatch
):
    service = service_of(tmp_path)
    store = store_for(world, service)
    run_install(store, "zimage")
    old = store.root
    target = plain(tmp_path / "D" / "Imagine")

    def refuse(profile, path):
        raise OSError("settings could not be saved")

    monkeypatch.setattr(imagine_storage, "remember", refuse)
    imagine_storage.start_move(service, profile_of(tmp_path), {"path": str(target)})
    state = wait_done(service)
    assert state["state"] == "failed" and "settings could not be saved" in state["detail"]
    assert service.models_dir is None and store.root == old
    assert store.blob(world["files"]["zi"]).is_file() and not (target / "store.json").exists()


def test_a_drive_without_room_is_refused_with_the_roomiest_other_fixed_drive(
    tmp_path, world, plain_system, monkeypatch
):
    here = imagine_storage.drive_of(tmp_path)
    other = "Z:" if here != "Z:" else "Y:"
    fixed(monkeypatch, {here: 1 * GIB, other: 38 * GIB})
    service = service_of(tmp_path)
    store = store_for(world, service)
    world["disk"].free = 1  # the store's drive is nearly full
    target = plain(tmp_path / "Imagine")
    with pytest.raises(StateError) as caught:
        imagine_storage.start_move(service, profile_of(tmp_path), {"path": str(target)})
    assert caught.value.key == "imagine.store_space"
    assert "has" in str(caught.value) and "free" in str(caught.value)
    offer = caught.value.offer  # type: ignore[attr-defined]
    assert offer == {
        "path": f"{other}\\{imagine_storage.FOLDER_NAME}",
        "drive": other,
        "free": 38 * GIB,
    }
    assert service.moving is False and store.root == service.models_root()


def test_a_download_refusal_says_the_room_in_plain_words_with_the_floor_and_the_offer(
    tmp_path, monkeypatch
):
    here = imagine_storage.drive_of(tmp_path)
    other = "Z:" if here != "Z:" else "Y:"
    fixed(monkeypatch, {here: int(2.5 * GIB), other: 38 * GIB})
    error = imagine_storage.space_refusal(int(5.2 * GIB), int(2.5 * GIB), tmp_path / "staging")
    assert error.key == "storage.need_download"  # type: ignore[attr-defined]
    text = str(error)
    assert text.startswith(
        f"Needs 5.2 GB free on {here} (the rest of this download, plus 1.0 GB kept free"
    )
    assert text.endswith(f"{here} has 2.5 GB free.")
    assert error.offer == {  # type: ignore[attr-defined]
        "path": f"{other}\\{imagine_storage.FOLDER_NAME}",
        "drive": other,
        "free": 38 * GIB,
    }


def test_the_offer_is_never_the_drive_the_folder_is_on_and_needs_room(monkeypatch, tmp_path):
    here = imagine_storage.drive_of(tmp_path)
    other = "Z:" if here != "Z:" else "Y:"
    fixed(monkeypatch, {here: 40 * GIB, other: 2 * GIB})
    # The folder's own drive is never offered, however much room it has; the other drive has 2 GB.
    assert imagine_storage.drive_offer(GIB, tmp_path)["drive"] == other
    assert (
        imagine_storage.drive_offer(3 * GIB, tmp_path) is None
    )  # 3 GB needed: no other drive has it
    fixed(monkeypatch, {here: 2 * GIB, other: 38 * GIB, "W:": 60 * GIB})
    offer = imagine_storage.drive_offer(GIB, tmp_path)
    assert (
        offer["drive"] == "W:" and offer["free"] == 60 * GIB
    )  # the most free, not the first found


def test_the_offered_folder_is_made_on_the_click_and_nothing_else_is_created(
    tmp_path, plain_system, monkeypatch
):
    # A name of this test's own: the drive's root may really hold "Foldmate models" on the PC it runs on (the owner's D:
    # does, 2026-11-17), and an existing folder is accepted as it is.
    monkeypatch.setattr(imagine_storage, "FOLDER_NAME", f"Foldmate models test {tmp_path.name}")
    # Not tmp_path itself: it holds plain_system's stand-in Windows and AppData, which a parent may never hold.
    mine = plain(tmp_path / "mine")
    made = mine / imagine_storage.FOLDER_NAME
    assert imagine_storage.ensure_folder(made) is True and made.is_dir()
    assert imagine_storage.ensure_folder(made) is False  # already there
    with pytest.raises(StateError, match="Choose a folder that exists"):
        imagine_storage.ensure_folder(mine / "Somewhere else")
    with pytest.raises(StateError, match="Choose a folder that exists"):
        imagine_storage.ensure_folder(tmp_path / imagine_storage.FOLDER_NAME)  # Its parent holds Windows.
    monkeypatch.setattr(imagine_storage, "fixed_drives", lambda: [])
    with pytest.raises(StateError):
        imagine_storage.ensure_folder(Path(tmp_path.anchor) / imagine_storage.FOLDER_NAME)


def test_the_status_view_says_where_the_models_are_and_what_is_there(tmp_path, world, plain_system):
    service = service_of(tmp_path)
    store = store_for(world, service)
    run_install(store, "zimage")
    view = imagine_storage.view(service)
    assert view["path"] == str(store.root) and view["chosen"] is False and view["available"] is True
    assert view["size"] >= world["files"]["zi"]["size"] and view["busy"] is False
    assert view["move"] is None and isinstance(view["free"], int)


def test_a_drive_that_can_be_pulled_out_is_never_offered(monkeypatch):
    """Windows calls a USB hard disk a fixed drive; the models would be gone with it."""
    room = {"C:": 10, "D:": 500, "F:": 900}
    monkeypatch.setattr(imagine_storage, "fixed_drives", lambda: list(room))
    monkeypatch.setattr(imagine_storage, "room", lambda path: room[path[:2]])
    monkeypatch.setattr(imagine_storage.sensors, "plugged_in", lambda letter: letter == "F")
    assert imagine_storage.drive_offer(100, Path("C:/models"))["drive"] == "D:"
    room["D:"] = 50
    assert imagine_storage.drive_offer(100, Path("C:/models")) is None
