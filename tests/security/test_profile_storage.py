"""Retained-copy controls operate only on synthetic, disposable private stores."""

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from bot_shell.backup_format import write_backup
from bot_shell.image_artifacts import ImageArtifacts
from bot_shell.profile_storage import SavedData
from bot_shell.profiles import Candidate, Profiles
from bot_shell.recovery import Recovery
from bot_shell.run import open_profile
from bot_shell.secure_store import EncryptedStore, atomic_write, dpapi
from bot_shell.store import StateError
from bot_shell.web import ORIGIN
from tests.security.test_bot_recovery import PHRASE, upload
from tests.security.test_bot_recovery_web import host
from tests.security.test_bot_storage import state, unlock
from tests.security.test_screenshot_artifacts import png, save

pytestmark = pytest.mark.windows_only


def fixture(tmp_path):
    store, key, bot, project, thread = state(tmp_path)
    home = store.path.parent
    atomic_write(home / "state-key.dpapi", dpapi(key))
    profiles = Profiles(home)
    archive = tmp_path / "synthetic.prmbak"
    write_backup(store, key, archive, PHRASE)
    candidate = Candidate(profiles, PHRASE)
    upload(candidate, archive.read_bytes())
    profiles.activate(candidate.identifier)
    active, active_key, only = open_profile(home)
    assert not only
    return store, key, active, active_key, profiles, candidate, bot, project, thread


def test_metadata_listing_never_opens_chat_or_key_and_protects_active(tmp_path, monkeypatch):
    store, _, active, _, profiles, candidate, *_ = fixture(tmp_path)
    saved = SavedData(profiles, active.path.parent, set())
    (profiles.home / "ui-profile").mkdir()
    (profiles.home / "ui-profile/private-browser-file").write_text("DO_NOT_INSPECT")

    def forbidden(*args, **kwargs):
        raise AssertionError("Listing must not open a saved conversation or protected key")

    monkeypatch.setattr(EncryptedStore, "__init__", forbidden)
    original = Path.read_bytes

    def read(path):
        assert path.name == "active-profile.json"
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", read)
    report = saved.report()
    assert report["contents_read"] is False
    assert len(report["items"]) == 2
    current = next(item for item in report["items"] if item["id"] == candidate.identifier)
    assert current["active"] and not current["deletable"] and not current["recoverable"]
    old = next(item for item in report["items"] if item["id"] == "original")
    assert old["deletable"] and old["recoverable"]
    assert "PRIVATE_FIXTURE" not in str(report)
    with pytest.raises(StateError, match="active"):
        saved.review("profile", candidate.identifier)
    store.close()
    active.close()


async def test_local_rollback_rekeys_current_saved_contents_and_revokes_authority(tmp_path):
    store, key, active, active_key, profiles, candidate, bot, project, thread = fixture(tmp_path)
    # The source's staging checksum is deliberately stale after normal later work.
    active.append(thread, "user", {"text": "LATER_LOCAL_FIXTURE"})
    active.close()
    atomic_write(
        profiles.home / "active-profile.json", b'{"id":"' + candidate.identifier.encode() + b'"}'
    )
    # Recover the original while the independently restored profile is current.
    recovery = Recovery(profiles, store, key)
    recovery.saved.active_root = candidate.root
    pending = store.queue(thread, "opencode_prompt", {"task": "OLD_SYNTHETIC_WRITE"}, approval=True)
    before = store.path.read_bytes()
    result = await recovery.saved_prepare("original", lambda: None)
    new_root = recovery.candidate.root
    assert recovery.busy and result["tools_require_review"]
    assert profiles.selected() == candidate.identifier
    assert store.path.read_bytes() == before
    recovered = EncryptedStore(
        new_root / "state.enc", dpapi((new_root / "state-key.dpapi").read_bytes(), decrypt=True)
    )
    assert recovered.bot(bot)["tools"] == [] and recovered.bot(bot)["folder"] is None
    assert recovered.project(bot, project)["session_id"] == "fixture-opencode-session"
    assert recovered.call(thread, pending)["state"] == "expired"
    assert "PRIVATE_FIXTURE_MESSAGE" in str(recovered.events(thread))
    recovered.close()
    await recovery.cancel(result["restore_id"])
    assert not new_root.exists() and not recovery.busy
    # Now use the normally changed restored profile as the inactive source.
    (profiles.home / "active-profile.json").unlink()
    recovery.saved.active_root = store.path.parent
    result = await recovery.saved_prepare(candidate.identifier, lambda: None)
    recovery.activation(result["restore_id"])()
    reopened, new_key, only = open_profile(profiles.home)
    assert not only and new_key not in (key, active_key)
    assert "LATER_LOCAL_FIXTURE" in str(reopened.events(thread))
    assert reopened.project(bot, project)["session_id"] == "fixture-opencode-session"
    assert reopened.bot(bot)["tools"] == []
    assert candidate.root.exists() and store.path.read_bytes() == before
    reopened.close()
    await recovery.close()
    store.close()


@pytest.mark.parametrize("damage", ["missing_key", "wrong_key", "state", "checkpoint", "schema"])
async def test_unverifiable_local_source_preserved_without_activation(tmp_path, damage):
    store, _, active, active_key, profiles, previous, *_ = fixture(tmp_path)
    home = profiles.home
    if damage == "missing_key":
        (home / "state-key.dpapi").unlink()
    elif damage == "wrong_key":
        (home / "state-key.dpapi").write_bytes(b"SYNTHETIC_INVALID_DPAPI")
    elif damage == "state":
        (home / "state.enc").write_bytes(b"SYNTHETIC_CORRUPTION")
    elif damage == "checkpoint":
        next((home / "coding").glob("*.enc")).unlink()
    else:
        with store.db() as db:
            db.execute(
                "CREATE TRIGGER malicious AFTER UPDATE ON bots BEGIN DELETE FROM threads; END"
            )
    before = (home / "state.enc").read_bytes()
    recovery = Recovery(profiles, active, active_key)
    with pytest.raises(StateError):
        await recovery.saved_prepare("original", lambda: None)
    assert recovery.candidate is None and not recovery.busy
    assert profiles.selected() == previous.identifier
    assert (home / "state.enc").read_bytes() == before
    assert list((home / "profiles").iterdir()) == [previous.root]
    await recovery.close()
    store.close()
    active.close()


async def test_local_recovery_preserves_owned_screenshots_but_not_connector_credentials(tmp_path):
    store, key, active, active_key, profiles, _, _, _, thread = fixture(tmp_path)
    identifier = save(store, key, thread)
    (profiles.home / "connections.dpapi").write_bytes(b"SYNTHETIC_SECRET_CONNECTOR")
    recovery = Recovery(profiles, active, active_key)
    result = await recovery.saved_prepare("original", lambda: None)
    assert result["screenshots"] == 1
    root = recovery.candidate.root
    restored_key = dpapi((root / "state-key.dpapi").read_bytes(), decrypt=True)
    restored = EncryptedStore(root / "state.enc", restored_key)
    assert ImageArtifacts(restored, restored_key).read(thread, identifier) == png()
    assert not (root / "connections.dpapi").exists()
    restored.close()
    await recovery.cancel(result["restore_id"])
    store.close()
    active.close()


def test_directory_symlink_and_recovery_runtime_in_use_are_protected(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "state.enc").write_bytes(b"KEEP_OUTSIDE")
    (home / "profiles").mkdir()
    link = home / "profiles" / ("a" * 32)
    try:
        os.symlink(outside, link, target_is_directory=True)
    except OSError:
        pytest.skip("Synthetic directory symlinks are unavailable on this host")
    saved = SavedData(Profiles(home), home, set())
    with pytest.raises(StateError):
        saved.review("profile", "a" * 32)
    assert (outside / "state.enc").read_bytes() == b"KEEP_OUTSIDE"
    runtime = home / "recovery-runtime" / ("b" * 32)
    runtime.mkdir(parents=True)
    (runtime / "state.enc").write_bytes(b"CURRENT_RECOVERY_STATE")
    saved.active_root = runtime
    with pytest.raises(StateError, match="active"):
        saved.review("runtime", "b" * 32)


def test_explicit_delete_original_keeps_current_project_browser_and_downloads(tmp_path):
    store, _, active, _, profiles, candidate, *_ = fixture(tmp_path)
    store.close()
    home = profiles.home
    (home / "connections.dpapi").write_bytes(b"SYNTHETIC_PROTECTED_CREDENTIALS")
    (home / "ui-profile").mkdir()
    (home / "ui-profile/keep").write_bytes(b"PRIVATE_BROWSER")
    (home / "process.json").write_bytes(b"runtime must stay")
    saved = SavedData(profiles, active.path.parent, set())
    review = saved.review("profile", "original")
    assert review["connections_saved"] is True  # Its sign-ins stay valid at their services.
    result = saved.delete(review["review_token"], review["confirmation"])
    assert result["deleted"] and not (home / "state-key.dpapi").exists()
    assert not (home / "connections.dpapi").exists()
    assert (home / "process.json").read_bytes() == b"runtime must stay"
    assert (home / "ui-profile/keep").read_bytes() == b"PRIVATE_BROWSER"
    assert (tmp_path / "project/keep.txt").read_text() == "KEEP_PROJECT"
    assert (tmp_path / "synthetic.prmbak").exists()
    assert candidate.root.exists() and profiles.selected() == candidate.identifier
    with pytest.raises(StateError, match="expired"):
        saved.delete(review["review_token"], review["confirmation"])
    active.close()


@pytest.mark.parametrize("change", ["file", "added", "selected", "expired", "wrong_confirmation"])
def test_changed_expired_or_unconfirmed_deletion_never_starts(tmp_path, change):
    store, _, active, _, profiles, _, *_ = fixture(tmp_path)
    saved = SavedData(profiles, active.path.parent, set())
    review = saved.review("profile", "original")
    assert review["connections_saved"] is False  # No connections file in this profile.
    if change == "file":
        (profiles.home / "state.enc").write_bytes(b"changed fixture")
    elif change == "added":
        (profiles.home / "coding/new-unknown-file").write_text("KEEP")
    elif change == "selected":
        (profiles.home / "active-profile.json").unlink()
    elif change == "expired":
        token = review["review_token"]
        saved.reviews[token] = (0, saved.reviews[token][1])
    with pytest.raises(StateError):
        saved.delete(
            review["review_token"],
            "DELETE" if change == "wrong_confirmation" else review["confirmation"],
        )
    assert (profiles.home / "state-key.dpapi").exists()
    assert (profiles.home / "state.enc").exists()
    store.close()
    active.close()


@pytest.mark.parametrize(
    "kind,identifier",
    [("profile", "../outside"), ("transfer", "/absolute"), ("unknown", "a" * 32), ("profile", 42)],
)
def test_client_cannot_choose_a_path(tmp_path, kind, identifier):
    saved = SavedData(Profiles(tmp_path), tmp_path, set())
    with pytest.raises(StateError):
        saved.review(kind, identifier)


def test_corrupt_selector_and_unknown_files_fail_closed(tmp_path):
    store, _, active, _, profiles, candidate, *_ = fixture(tmp_path)
    saved = SavedData(profiles, active.path.parent, set())
    (profiles.home / "coding/unknown.txt").write_text("NEVER_DELETE")
    assert not next(item for item in saved.report()["items"] if item["id"] == "original")[
        "deletable"
    ]
    (profiles.home / "active-profile.json").write_bytes(b"broken selector")
    assert not any(item["deletable"] for item in saved.report()["items"])
    with pytest.raises(StateError):
        saved.review("profile", candidate.identifier)
    store.close()
    active.close()


def test_transfer_and_recovery_runtime_cleanup_protects_inflight_files(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    transfer = home / "transfers" / ("a" * 32 + ".prmbak")
    transfer.parent.mkdir()
    transfer.write_bytes(b"encrypted leftover fixture")
    runtime = home / "recovery-runtime" / ("b" * 32)
    runtime.mkdir(parents=True)
    (runtime / "state.enc").write_bytes(b"temporary encrypted fixture")
    saved = SavedData(Profiles(home), home, {transfer})
    with pytest.raises(StateError, match="in-use"):
        saved.review("transfer", "a" * 32)
    saved.exports.clear()
    for kind, identifier in (("transfer", "a" * 32), ("runtime", "b" * 32)):
        review = saved.review(kind, identifier)
        assert saved.delete(review["review_token"], review["confirmation"])["deleted"]
    assert not transfer.exists() and not runtime.exists()


def test_hardlinked_or_redirected_saved_files_are_refused(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    outside = tmp_path / "outside"
    outside.write_bytes(b"KEEP_OUTSIDE")
    transfers = home / "transfers"
    transfers.mkdir()
    target = transfers / ("a" * 32 + ".prmbak")
    os.link(outside, target)
    saved = SavedData(Profiles(home), home, set())
    with pytest.raises(StateError, match="ordinary"):
        saved.review("transfer", "a" * 32)
    assert outside.read_bytes() == b"KEEP_OUTSIDE"


def test_partial_cleanup_does_not_retry_and_keeps_data_key_until_last(tmp_path, monkeypatch):
    store, _, active, _, profiles, _, *_ = fixture(tmp_path)
    saved = SavedData(profiles, active.path.parent, set())
    review = saved.review("profile", "original")
    original = Path.unlink

    def fail(path, *args, **kwargs):
        if path.name == "state.enc":
            raise PermissionError("SYNTHETIC_PRIVATE_ERROR")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail)
    result = saved.delete(review["review_token"], review["confirmation"])
    assert not result["deleted"] and result["partial"]
    assert "SYNTHETIC_PRIVATE_ERROR" not in str(result)
    assert (profiles.home / "state-key.dpapi").exists()
    store.close()
    active.close()


def test_web_auth_csrf_idle_and_one_use_confirmation(tmp_path):
    store, _, active, active_key, profiles, _, *_ = fixture(tmp_path)
    app, recovery, manager = host(active, active_key, profiles.home)
    with TestClient(app, base_url=ORIGIN) as client:
        assert client.get("/api/recovery/saved").status_code == 401
        headers = unlock(client)
        assert client.get("/api/recovery/saved").status_code == 200
        payload = {"kind": "profile", "id": "original"}
        assert (
            client.post(
                "/api/recovery/saved/review", json=payload, headers={"Origin": ORIGIN}
            ).status_code
            == 403
        )
        recovery.busy = True
        assert (
            client.post("/api/recovery/saved/review", json=payload, headers=headers).status_code
            == 409
        )
        recovery.busy = False
        review = client.post("/api/recovery/saved/review", json=payload, headers=headers).json()
        result = client.post(
            "/api/recovery/saved/delete",
            json={"review_token": review["review_token"], "confirm": "DELETE original"},
            headers=headers,
        )
        assert result.status_code == 200 and result.json()["deleted"]
        assert (
            client.post(
                "/api/recovery/saved/delete",
                json={"review_token": review["review_token"], "confirm": "DELETE original"},
                headers=headers,
            ).status_code
            == 409
        )
        assert (
            client.post(
                "/api/recovery/saved/prepare", json={"id": "original"}, headers=headers
            ).status_code
            == 409
        )
        manager.reply.assert_not_awaited()
    store.close()
    active.close()


def test_a_profile_that_used_undo_can_still_be_reviewed_and_deleted(tmp_path):
    """Security review L20: code-undo/ copies used to make the saved-data screen refuse the
    whole profile as "unrecognized", and deleting it left the copies behind."""
    store, _, active, _, profiles, candidate, *_ = fixture(tmp_path)
    original = store.path.parent
    undo = original / "code-undo"
    undo.mkdir()
    (undo / ("a" * 32 + ".enc")).write_bytes(b"sealed-copy")
    saved = SavedData(profiles, active.path.parent, set())
    report = saved.report()
    old = next(item for item in report["items"] if item["id"] == "original")
    assert old["deletable"]
    saved.review("profile", "original")  # Once refused as "unrecognized saved files".
    (undo / "notes.txt").write_text("not ours")
    with pytest.raises(StateError, match="Unrecognized"):
        saved.review("profile", "original")
    store.close()
    active.close()
