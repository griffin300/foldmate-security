"""B1161-40 (1.1.62): a valid backup whose saved scan message is close to the record limit must restore.

A restore marks each of a message's scans as not kept in the restored conversation (phone_scans.omitted), which adds
',"omitted":true' (15 bytes) per scan. The restored record may take those marks beyond the 65536-byte bound its
backup met; new writes keep the store's bound (store.encode's default), and the restored profile can be backed up
again. The control case (a shorter message) restores as before. Synthetic profile, fixture scan and passphrase only.
"""

from __future__ import annotations

from contextlib import closing

import pytest

from bot_shell import phone_scans, profiles, recovery_state
from bot_shell.backup_format import write_backup
from bot_shell.secure_store import EncryptedStore
from bot_shell.store import StateError, encode
from bot_shell.web import attachment_list
from tests.security.test_bot_recovery import PHRASE, upload
from tests.security.test_bot_storage import state
from tests.unit.test_scan_tools_1160 import box, scan_zip


@pytest.mark.parametrize("spare", [6, 60], ids=["near-event-limit", "shorter-control"])
def test_a_valid_backup_with_a_near_limit_scan_message_restores_and_can_be_backed_up_again(
    tmp_path, monkeypatch, spare
):
    store, key, _, _, thread = state(tmp_path)
    monkeypatch.setattr(
        profiles, "dpapi", lambda value, decrypt=False: value[8:] if decrypt else b"fixture:" + value
    )
    with closing(store):
        scans = phone_scans.Scans(store)
        scan = scans.save(
            thread, scan_zip(box()), name="Synthetic object", kind="object", mime="application/zip"
        )["id"]
        text = "🟪" * 7800
        fixture = {
            "text": text,
            "phone": True,
            "scans": scans.for_message(thread, [scan]),
            "attachments": [{"name": "fixture.txt", "text": ""}],
        }
        content_bytes = 65536 - spare - len(encode(fixture).encode("utf-8"))
        assert 0 < content_bytes < 40960
        fixture["attachments"] = attachment_list(
            [{"name": "fixture.txt", "text": "a" * content_bytes}]
        )
        message = store.append(thread, "user", fixture)
        event = next(each for each in store.events(thread) if each["id"] == message)
        assert 65536 - len(encode(event["body"]).encode("utf-8")) == spare  # A valid, app-made backup.
        archive = tmp_path / "product-backup.prmbak"
        assert write_backup(store, key, archive, PHRASE)["threads"] == 1

        destination = tmp_path / "recovery"
        destination.mkdir()
        candidate = profiles.Candidate(profiles.Profiles(destination), PHRASE)
        rewritten = []

        def record(value, *args, **kwargs):
            if isinstance(value, dict) and any(
                isinstance(each, dict) and each.get("omitted") is True
                for each in value.get("scans", [])
            ):
                rewritten.append(len(encode(value, 1 << 20).encode("utf-8")))
            return encode(value, *args, **kwargs)

        monkeypatch.setattr(recovery_state, "encode", record)
        try:
            assert upload(candidate, archive.read_bytes())["threads"] == 1
            assert rewritten and max(rewritten) <= 65536 + 4 * 15  # The marks: 15 bytes per scan, 4 scans at most.
            new_key = profiles.dpapi((candidate.root / "state-key.dpapi").read_bytes(), decrypt=True)
            with closing(EncryptedStore(candidate.root / "state.enc", new_key)) as recovered:
                restored = next(
                    each["body"] for each in recovered.events(thread) if each["id"] == message
                )
                assert restored["scans"][0]["omitted"] is True
                assert restored["text"] == text
                assert restored["attachments"] == fixture["attachments"]
                # The restored profile backs up again: the marked record passes the same check.
                again = tmp_path / "again.prmbak"
                assert write_backup(recovered, new_key, again, PHRASE)["threads"] == 1
        finally:
            candidate.discard()


def test_new_writes_keep_the_store_record_limit():
    with pytest.raises(StateError):
        encode({"text": "a" * 65600})
    assert len(encode({"text": "a" * 65000}).encode("utf-8")) > 65000


def test_branching_a_near_limit_scan_message_keeps_it(tmp_path):
    """The same marks in Branch and Duplicate (the lead, after helper 2's note): a valid message with a scan, just under
    the record bound, is copied with its scan marked not kept here, instead of failing the copy."""
    from bot_shell import chat_web

    store, _key, _, _, thread = state(tmp_path)
    with closing(store):
        scans = phone_scans.Scans(store)
        scan = scans.save(thread, scan_zip(box()), name="Synthetic object", kind="object", mime="application/zip")["id"]
        fixture = {"text": "🟪" * 7800, "phone": True, "scans": scans.for_message(thread, [scan]),
                   "attachments": [{"name": "fixture.txt", "text": ""}]}
        content_bytes = 65536 - 6 - len(encode(fixture).encode("utf-8"))
        fixture["attachments"] = attachment_list([{"name": "fixture.txt", "text": "a" * content_bytes}])
        store.append(thread, "user", fixture)
        copy = chat_web.duplicate(store, thread)
        body = [each["body"] for each in store.events(copy) if each["kind"] == "user"][-1]
        assert body["scans"] and all(item.get("omitted") is True for item in body["scans"])
