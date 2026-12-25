"""2026-11-12 (the owner: "Why have limits at all?"): attached pictures and documents have no total quota; the
drive's free-space floor (bot_shell/disk_floor.py) is the one total guard, and nothing is deleted to make room.
Computer-use screenshots keep their own quota, and each file its own limits. Synthetic store and drive only."""

from __future__ import annotations

import pytest

from bot_shell import backup_format, disk_floor, documents, image_artifacts, profiles, secure_store
from bot_shell.backup_format import write_backup
from tests.security.disk_floor_fixture import GIB, drive, nearly_full, roomy
from tests.security.test_bot_storage import state


def test_the_floor_is_two_gib_or_five_percent_up_to_ten_gib():
    assert disk_floor.floor_for(20 * GIB) == 2 * GIB
    assert disk_floor.floor_for(100 * GIB) == 5 * GIB
    assert disk_floor.floor_for(1000 * GIB) == 10 * GIB  # Not 50 GiB: see FLOOR_CEILING.


def test_a_write_that_would_cross_the_floor_is_refused(tmp_path, monkeypatch):
    drive(monkeypatch, free=6 * GIB)  # 100 GiB drive: 5 GiB stays free.
    disk_floor.require_room(tmp_path / "not" / "made" / "yet", GIB - 1)
    with pytest.raises(disk_floor.DiskFloorError) as refused:
        disk_floor.require_room(tmp_path, GIB + 1)
    assert refused.value.key == "storage.disk_floor"
    assert refused.value.vars == {"floor": "5.0 GiB", "free": "6.0 GiB"}


def test_screenshots_keep_their_quota_and_each_file_its_own_limits():
    assert image_artifacts.MAX_SCREENSHOTS == 128
    assert image_artifacts.SCREENSHOT_BYTES == 32 * 1024 * 1024
    assert image_artifacts.UPLOAD_IMAGE_BYTES == 32 * 1024 * 1024
    assert image_artifacts.UPLOAD_SIDE == 4096
    assert image_artifacts.MAX_MESSAGE_IMAGES == 16
    # The owner, 2026-12-22 (few safeguards): sized for ordinary files, bounded only against a file built to run away.
    assert documents.MAX_UPLOAD == 200 * 1024 * 1024 and documents.MAX_TEXT_UPLOAD == 64 * 1024 * 1024
    assert (documents.MAX_XML, documents.MAX_PAGES) == (256 * 1024 * 1024, 9999)
    assert documents.PDF_MEMORY == 1024 * 1024 * 1024 and documents.PARSE_SECONDS == 120.0
    assert documents.MAX_PENDING_PER_DEVICE == 40  # A paired phone's unsent documents.
    for gone in ("MAX_UPLOADS", "UPLOAD_BYTES", "MAX_TOTAL"):
        assert not hasattr(image_artifacts, gone)
    assert not hasattr(documents, "MAX_TOTAL")


def test_chat_store_room_is_256_mib_with_the_same_reserves():
    assert secure_store.MAX_STATE == 256 * 1024 * 1024
    assert (secure_store.TURN_RESERVE, secure_store.RECOVERY_RESERVE) == (4 * 1024 * 1024, 2 * 1024 * 1024)
    # A backup and a staged profile read the larger chat state back.
    assert backup_format.LARGEST_FILE >= secure_store.MAX_STATE + secure_store.RECOVERY_RESERVE
    assert backup_format.file_limit("state.enc") <= backup_format.LARGEST_FILE
    assert profiles.MAX_READY_FILES > backup_format.MAX_FILES


def test_a_backup_on_a_nearly_full_drive_is_refused_and_leaves_nothing(tmp_path, monkeypatch):
    store, key, _bot, _project, _thread = state(tmp_path)
    output = tmp_path / "backup.prmbak"
    nearly_full(monkeypatch)
    with pytest.raises(disk_floor.DiskFloorError):
        write_backup(store, key, output, "correct horse battery staple")
    assert not output.exists()
    roomy(monkeypatch)
    write_backup(store, key, output, "correct horse battery staple")
    assert output.stat().st_size > 0
    store.close()
