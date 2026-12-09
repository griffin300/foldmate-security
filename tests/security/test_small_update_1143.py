"""1.1.43 path B: small-update tests beyond test_small_updates_334.py (which is not edited; its fixtures are imported).
(a) a synthetic 1.1.42 -> 1.1.43 update whose delta carries images: [] is offered as small, and applies through the staged
    fixture, replacing only the program files of the bundle (the data home and the engine are not touched);
(b) when the delta lists an image role this PC does not have, the Updater falls back to the installer, never to the delta;
(c) bot_shell.web_stack.inputs_digest changes with ANY file under app/ (changed, added, removed or renamed), so a changed app/
    can never be mistaken for the stack the 1.1.42 images were built from.
Synthetic temporary files only: nothing real is read, installed, closed or started."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bot_shell import desktop_delta, updates, web_stack
from bot_shell.release_manifest import REQUIRED, verify
from tests.security.test_small_updates_334 import (  # The fixtures are used by name (pytest collects them from this module).
    BASE_VERSION,
    NEXT,
    image_entry,
    installed,  # noqa: F401
    release_folder,
    signed_entry,
    staged,  # noqa: F401
    updater_for,
)


async def test_a_small_update_with_no_images_is_offered_small_and_applies_through_the_staged_fixture(
    staged, tmp_path, monkeypatch
):
    manager, base, target, settings, closed = staged  # the fixture stages the 1.1.42 -> 1.1.43 delta (images: none)
    key = Ed25519PrivateKey.generate()
    delta = (tmp_path / "x.delta").read_bytes()
    published = release_folder(tmp_path, key, base, target, delta_bytes=delta)
    monkeypatch.setattr(desktop_delta, "Installation", lambda: manager)
    updater = updater_for(tmp_path, key, published, base["release_id"])
    view = await updater.check()
    # Offered as small: the signed delta from the running release, with no image, is the whole download.
    assert view["state"] == "available" and view["update"]["small"] is True
    assert view["update"]["size"] == len(delta)
    assert updater.manifest["deltas"][0]["images"] == []
    # Applies: the selection moves, the previous version is kept, only the program files change.
    data_home = Path(settings["data_home"])
    state_before = (data_home / "state.enc").read_bytes()
    base_dir = manager.releases / base["release_id"][:16]
    opened = []
    code = desktop_delta.apply([target["release_id"], NEXT], installation=manager, launch=opened.append)
    assert code == 0 and closed == [data_home]
    selection = manager.selection()
    assert selection["current"] == target["release_id"] and selection["previous"] == base["release_id"]
    applied = manager.releases / target["release_id"][:16]
    assert opened == [applied]
    assert verify(applied) == target
    for name in REQUIRED:  # The unchanged program files are the 1.1.42 bytes.
        assert (applied / name).read_bytes() == (base_dir / name).read_bytes()
    assert (applied / "_internal" / "new.txt").read_bytes() == b"NEW"  # Added by the delta.
    assert not (applied / "_internal" / "old.txt").exists()  # Removed by the delta.
    assert (base_dir / "_internal" / "old.txt").read_bytes() == b"OLD"  # The previous version is kept.
    assert (data_home / "state.enc").read_bytes() == state_before  # The data home is not touched.
    result = json.loads((data_home / "updates" / "last-result.json").read_text(encoding="utf-8"))
    assert result["ok"] is True and result["version"] == NEXT


def test_a_delta_listing_an_image_this_pc_lacks_falls_back_to_the_installer(tmp_path, monkeypatch):
    """bot_shell/updates.py Updater._choose: a delta that lists image roles is offered only when engine_state says this PC's
    engine holds every image the release pins. When a pinned image is missing, or recorded with another ID, _choose returns
    (None, "engine_pending"): the Download gets the FULL installer, which brings the image back. (The "no Foldmate engine"
    path, which gets a delta with no images, is a different case and is not tested here.)"""
    from bot_shell import engine_offline

    running, to = "a" * 64, "f" * 64
    folder = tmp_path / "engine"
    folder.mkdir()
    monkeypatch.setattr(engine_offline, "home", lambda: folder)
    app = SimpleNamespace(role="app", id="sha256:" + "d" * 64)  # the ID image_entry() carries
    monkeypatch.setattr(engine_offline.pins, "IMAGES", (app,))
    deltas, images = updates.small_updates(
        {"deltas": [signed_entry(running, to, images=["app"])], "images": [image_entry("app")]}, NEXT
    )
    assert deltas[0]["images"] == ["app"] and set(images) == {"app"}
    root = tmp_path / "root"
    (root / "config").mkdir(parents=True)
    updater = updates.Updater(
        root,
        tmp_path / "home",
        current=BASE_VERSION,
        packaged=True,
        release_id=lambda: running,
        setup=tmp_path / "running" / "LocalBotSetup.exe",
        engine=updates.engine_state,  # The real check, reading this test's engine folder.
        blocked=lambda: False,
    )
    channel, manifest, install = {"kind": "folder"}, {"deltas": deltas}, folder / engine_offline.INSTALL
    install.write_text(json.dumps({"engine": "foldmate", "images": {}}), encoding="utf-8")  # The PC has no "app".
    assert updater._choose(channel, manifest) == (None, "engine_pending")
    install.write_text(json.dumps({"engine": "foldmate", "images": {"app": "sha256:" + "c" * 64}}), encoding="utf-8")
    assert updater._choose(channel, manifest) == (None, "engine_pending")  # Another release's "app".
    install.write_text(json.dumps({"engine": "foldmate", "images": {"app": app.id}}), encoding="utf-8")
    entry, reason = updater._choose(channel, manifest)  # This release's "app" is here: the delta, with its role.
    assert reason is None and entry["from"] == running and entry["images"] == ["app"]


def test_the_web_stack_digest_changes_with_any_file_under_app(tmp_path):
    """bot_shell/web_stack.py inputs_digest: over the names and bytes of the stack's files, and app/ is one of its trees (TREES).
    Synthetic files in a temporary folder; the real tree is not read."""
    root = tmp_path / "stack"
    contents = {
        "docker-compose.yml": b"services: {}\n",
        "Dockerfile": b"FROM scratch\nCOPY app ./app\n",
        "app/app/model_hub/gateway.py": b"GATEWAY = 1\n",
        "app/app/model_hub/protocol.py": b"PROTOCOL = 1\n",
        "app/app/domains/graph.py": b"GRAPH = 1\n",
    }
    for name, data in contents.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(data)
    base = web_stack.inputs_digest(root)
    assert base == web_stack.inputs_digest(root)  # Stable for unchanged files.
    for name in ("app/app/model_hub/gateway.py", "app/app/model_hub/protocol.py", "app/app/domains/graph.py"):
        path = root / name
        original = path.read_bytes()
        path.write_bytes(original + b"# changed\n")
        assert web_stack.inputs_digest(root) != base, f"a changed {name} left the digest unchanged"
        path.write_bytes(original)
        assert web_stack.inputs_digest(root) == base
    added = root / "app/app/model_hub/new_helper.py"
    added.write_bytes(b"X = 1\n")
    assert web_stack.inputs_digest(root) != base, "an added file under app/ left the digest unchanged"
    added.unlink()
    assert web_stack.inputs_digest(root) == base
    gateway = root / "app/app/model_hub/gateway.py"
    gateway.rename(root / "app/app/model_hub/gateway_moved.py")  # The same bytes under another name.
    assert web_stack.inputs_digest(root) != base, "a renamed file under app/ left the digest unchanged"
