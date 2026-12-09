"""B1160-28 (1.1.61): a portable backup brings back a chat's message with its 3D scan chip, but a backup never carries the
scan's records or files. The restored message must tell the model the scan is not kept in that conversation, must not
give the model the scan's id, and must leave scan_3d not offered. Synthetic ZIP scan and a test-owned profile only; the
profile's key wrap is stood in for, as the backup tests do. No network, model or GPU."""

from contextlib import closing
import json

from bot_shell import history, phone_scans, profiles, scan_chat
from bot_shell.backup_format import write_backup
from bot_shell.secure_store import EncryptedStore
from tests.security.test_bot_recovery import PHRASE, upload as restore_fixture
from tests.security.test_bot_storage import state
from tests.unit.test_scan_tools_1160 import box, scan_zip


def test_a_restored_message_keeps_its_scan_chip_but_the_model_is_told_the_scan_is_not_kept(tmp_path, monkeypatch):
    store, key, _, _, thread = state(tmp_path)
    monkeypatch.setattr(profiles, "dpapi", lambda value, decrypt=False: value[8:] if decrypt else b"fixture:" + value)
    with closing(store):
        scans = phone_scans.Scans(store)
        scan = scans.save(thread, scan_zip(box()), name="Fixture scan", kind="object", mime="application/zip")["id"]
        attached = scans.for_message(thread, [scan])
        store.append(thread, "user", {"text": "Measure before arranging the room.", "scans": attached})
        result = scan_chat.run(store, thread, {"scan": scan, "action": "info"})
        assert result["ok"] is True
        archive = tmp_path / "portable.prmbak"
        assert write_backup(store, key, archive, PHRASE)["threads"] == 1
        destination = tmp_path / "restore-target"
        destination.mkdir()
        selection = profiles.Profiles(destination)
        candidate = profiles.Candidate(selection, PHRASE)
        try:
            counts = restore_fixture(candidate, archive.read_bytes())
            assert counts["threads"] == 1 and selection.active_directory() == destination
            restored_key = profiles.dpapi((candidate.root / "state-key.dpapi").read_bytes(), decrypt=True)
            with closing(EncryptedStore(candidate.root / "state.enc", restored_key)) as restored:
                user = next(event["body"] for event in restored.events(thread) if event["body"].get("scans"))
                assert [item["id"] for item in user["scans"]] == [scan]  # The chip comes back with its message.
                restored_scans = phone_scans.Scans(restored)
                assert restored_scans.record(scan) is None and not restored_scans.root.exists()
                assert not scan_chat.offered(restored, thread)
                words = history.event_text("user", json.dumps(user), files=True)
                assert f"id {scan}" not in words  # The model is not given an id it cannot use here.
                assert "not kept in this conversation" in words
                refused = scan_chat.run(restored, thread, {"scan": scan, "action": "info"})
                assert refused == {"ok": False, "note": scan_chat.NOT_HERE}
            assert scans.read(scan) and scans.record(scan) is not None  # The original is untouched.
        finally:
            candidate.discard()
