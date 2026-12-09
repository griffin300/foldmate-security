"""W580: what a full update's restart shows (the owner, 2026-11-01, 1.1.9 -> 1.1.10: "Still taking ages
since i pressed restart"). In the VM the installer unpacked for 61 s behind the old window's
indeterminate shimmer, the card then said only "Updating Foldmate to 1.1.10" for 50 s, and said
"Foldmate 1.1.9 is opening again" while 1.1.10 opened. Now the window shows the unpacking share, and
the card says which step runs (closing, installing with its share, opening the new version).
Synthetic folders and fake processes only: nothing real is read, installed, closed or started."""

from __future__ import annotations

import json
from pathlib import Path

from bot_shell import engine_offline, update_card, updates

OLD = "a" * 64
NEW = "b" * 64


def payload(tmp_path: Path, sizes: list[int], written: list[int] | None) -> Path:
    folder = tmp_path / "engine" / "payload" / "1.1.11"
    folder.mkdir(parents=True)
    images = [{"role": f"r{index}", "size": size} for index, size in enumerate(sizes)]
    (folder / "manifest.json").write_text(json.dumps({"images": images}), encoding="utf-8")
    if written is not None:
        (folder / "images").mkdir()
        for index, size in enumerate(written):
            (folder / "images" / f"r{index}.tar").write_bytes(b"x" * size)
    return folder


# ---- the unpacking share (the old window, through /api/updates) ---------------------------------
def test_the_payload_share_counts_written_image_bytes_against_the_manifest(tmp_path):
    assert update_card.payload_percent(payload(tmp_path / "a", [600, 400], [600, 100])) == 70
    assert update_card.payload_percent(payload(tmp_path / "b", [600, 400], [600, 400])) == 100
    assert (
        update_card.payload_percent(payload(tmp_path / "c", [600, 400], None)) == 0
    )  # Debs first.


def test_no_payload_or_an_odd_manifest_gives_no_share(tmp_path):
    assert update_card.payload_percent(tmp_path / "missing") is None
    for name, text in {
        "a": "not json",
        "b": json.dumps({"images": []}),
        "c": json.dumps({"images": [{"size": True}]}),
        "d": json.dumps({"images": [{"size": -5}]}),
        "e": json.dumps({"files": {}}),
    }.items():
        folder = tmp_path / name
        folder.mkdir()
        (folder / "manifest.json").write_text(text, encoding="utf-8")
        assert update_card.payload_percent(folder) is None, name
    big = tmp_path / "big"
    big.mkdir()
    (big / "manifest.json").write_bytes(b" " * (update_card.MAX_PAYLOAD_LIST + 1))
    assert update_card.payload_percent(big) is None


def restarting_updater(tmp_path: Path) -> updates.Updater:
    updater = updates.Updater(tmp_path / "root", tmp_path / "home", packaged=True)
    file = {"name": "Foldmate-Setup-1.1.11.exe", "size": 10, "sha256": "0" * 64}
    updater.manifest = {
        "version": "1.1.11",
        "released": "2026-11-02",
        "summary": "s",
        "notes": [],
        "installer": file,
        "package": {"name": "foldmate-1.1.11.zip", "size": 5, "sha256": "1" * 64},
        "app_image": False,
        "images": {},
    }
    updater.state = {"state": "restarting"}
    return updater


def test_a_full_restart_reports_the_unpacking_share_and_a_small_one_does_not(tmp_path, monkeypatch):
    folder = payload(tmp_path, [1000], [250])
    asked = []

    def payload_folder(folder_=None, release=None):
        asked.append(release)
        return folder

    monkeypatch.setattr(engine_offline, "payload_folder", payload_folder)
    updater = restarting_updater(tmp_path)
    assert updater.view()["unpacked"] == 25 and asked == ["1.1.11"]
    updater.ready_delta = {"to": NEW, "version": "1.1.11"}  # A small update: no installer runs.
    assert "unpacked" not in updater.view()
    updater.ready_delta, updater.state = None, {"state": "ready"}
    assert "unpacked" not in updater.view()


def test_an_update_without_a_payload_keeps_the_shimmer(tmp_path, monkeypatch):
    monkeypatch.setattr(
        engine_offline, "payload_folder", lambda folder=None, release=None: tmp_path / "none"
    )
    assert restarting_updater(tmp_path).view()["unpacked"] is None


def test_the_window_paints_the_share_and_keeps_the_shimmer_without_one():
    script = (Path(update_card.__file__).parent / "ui" / "updates.js").read_text(encoding="utf-8")
    # Repainted at every 1.5 s refresh (1.1.23: placed first, docked while a full update unpacks).
    assert "if(veil){placeRestartOverlay(veil);paintUnpacked(veil);return;}" in script
    assert 'T("updates.unpacking_percent","Unpacking the update… {percent}%",{percent})' in script
    for code in ("ar", "de", "es", "fr", "it", "ja", "ko", "pt", "ru", "zh"):
        text = (Path(update_card.__file__).parent / "ui" / "locales" / f"{code}.js").read_text(
            encoding="utf-8"
        )
        assert '"updates.unpacking_percent": ' in text and '"updates.install_closing": ' in text


# ---- the card's steps ---------------------------------------------------------------------------
class FakeInstallation:
    def __init__(self, base: Path) -> None:
        self.home = base / "PrivateLocalBot"
        self.programs = base / "Programs" / "PrivateLocalBot"
        self.releases = self.programs / "releases"
        self.releases.mkdir(parents=True)
        self.current = OLD

    def selection(self):
        return {"version": 1, "current": self.current, "previous": None, "data_compatibility": "x"}


def test_the_bundle_size_and_the_staged_copy_are_read_from_sizes_only(tmp_path):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    listed = {
        "files": {"a.exe": {"bytes": 300, "sha256": "0"}, "b/c.pyd": {"bytes": 100, "sha256": "1"}}
    }
    (bundle / "release.json").write_text(json.dumps(listed), encoding="utf-8")
    assert update_card.list_bytes(bundle / "release.json") == 400
    (bundle / "bad.json").write_text(json.dumps({"files": {"a": {"bytes": "x"}}}), encoding="utf-8")
    assert update_card.list_bytes(bundle / "bad.json") is None
    programs = tmp_path / "programs"
    (programs / "releases").mkdir(parents=True)
    assert update_card.staging_bytes(programs) is None
    (programs / "staging-1" / "b").mkdir(parents=True)
    (programs / "staging-1" / "a.exe").write_bytes(b"x" * 30)
    (programs / "staging-1" / "b" / "c.pyd").write_bytes(b"x" * 20)
    assert update_card.staging_bytes(programs) == 50


def test_the_card_says_closing_then_installing_with_its_share_then_opening(tmp_path):
    installation = FakeInstallation(tmp_path)
    old_running = {"now": True}
    asked = []

    def running(folder):
        asked.append(folder)
        return {7} if old_running["now"] else set()

    steps = update_card.FullSteps(
        installation, "1.1.11", "1.1.10", running=running, total=lambda: 200
    )
    assert steps.text() == "Closing Foldmate 1.1.10…"
    assert asked == [installation.releases / OLD[:16]]
    old_running["now"] = False
    assert steps.text() == "Installing Foldmate 1.1.11…"  # Its checks, before the copy.
    (installation.programs / "staging-x").mkdir()
    (installation.programs / "staging-x" / "f").write_bytes(b"x" * 100)
    assert steps.text() == "Installing Foldmate 1.1.11… 50%"
    (installation.programs / "staging-x" / "g").write_bytes(b"x" * 500)
    assert steps.text() == "Installing Foldmate 1.1.11… 99%"  # Never 100 before it's selected.
    installation.current = NEW
    assert steps.switched() and steps.text() == "Opening Foldmate 1.1.11…"


def test_an_unknown_bundle_size_says_the_step_without_a_share(tmp_path):
    installation = FakeInstallation(tmp_path)
    (installation.programs / "staging-x").mkdir()
    steps = update_card.FullSteps(
        installation, "1.1.11", "1.1.10", running=lambda f: set(), total=lambda: None
    )
    assert steps.text() == "Installing Foldmate 1.1.11…"


def beside(monkeypatch, answers, running, steps):
    monkeypatch.setattr(update_card, "windows_of", lambda folder: [])
    monkeypatch.setattr(update_card, "AFTER_INSTALLER", 0.05)  # Real seconds: the loop's own clock.
    feed = iter(answers)
    monkeypatch.setattr(update_card, "host_health", lambda port: next(feed, None))
    said = []

    class Card(update_card.NullCard):
        def say(self, text):
            said.append(text)

    states = iter(running)
    code = update_card._beside_installer(
        Card(),
        8107,
        1,
        "1.1.10",
        lambda s: None,
        lambda pid: next(states, False),
        version="1.1.11",
        steps=steps,
    )
    return code, said


def test_an_installer_that_ended_after_selecting_the_new_version_says_it_opens(
    tmp_path, monkeypatch
):
    installation = FakeInstallation(tmp_path)
    steps = update_card.FullSteps(
        installation, "1.1.11", "1.1.10", running=lambda f: set(), total=lambda: None
    )
    installation.current = (
        NEW  # The installer's one-click step selected 1.1.11, then [Run] ended it.
    )
    code, said = beside(monkeypatch, [{"status": "ready", "instance_id": "old"}], [], steps)
    assert code == 0 and said == ["Opening Foldmate 1.1.11…"]
    assert not any("opening again" in text for text in said)


def test_an_installer_that_ended_with_the_old_version_still_selected_says_so(tmp_path, monkeypatch):
    installation = FakeInstallation(tmp_path)
    steps = update_card.FullSteps(
        installation, "1.1.11", "1.1.10", running=lambda f: set(), total=lambda: None
    )
    code, said = beside(monkeypatch, [{"status": "ready", "instance_id": "old"}], [], steps)
    assert code == 0 and said == ["Foldmate 1.1.10 is opening again"]


def test_the_card_follows_the_steps_without_repeating_itself(tmp_path, monkeypatch):
    installation = FakeInstallation(tmp_path)
    old = {"now": True}
    steps = update_card.FullSteps(
        installation,
        "1.1.11",
        "1.1.10",
        running=lambda f: {7} if old["now"] else set(),
        total=lambda: 100,
    )
    ticks = {"n": 0}
    real_text = steps.text

    def text():
        ticks["n"] += 1
        if ticks["n"] == 3:
            old["now"] = False
        if ticks["n"] == 4:
            (installation.programs / "staging-x").mkdir()
            (installation.programs / "staging-x" / "f").write_bytes(b"x" * 40)
        if ticks["n"] == 6:
            installation.current = NEW
        return real_text()

    steps.text = text
    answers = (
        [{"status": "ready", "instance_id": "old"}]
        + [None] * 7
        + [{"status": "ready", "instance_id": "new"}]
    )
    code, said = beside(monkeypatch, answers, [True] * 20, steps)
    assert code == 0
    assert said == [
        "Closing Foldmate 1.1.10…",
        "Installing Foldmate 1.1.11…",
        "Installing Foldmate 1.1.11… 40%",
        "Opening Foldmate 1.1.11…",
    ]


# ---- the one-click step hashes its own bundle once, not twice ------------------------------------
def test_a_bundle_the_step_verified_is_staged_without_hashing_it_again(tmp_path, monkeypatch):
    from bot_shell import desktop_install
    from bot_shell.release_manifest import verify
    from tests.security.test_desktop_install import candidate, fixture

    manager, home, settings = fixture(tmp_path, monkeypatch)
    bundle = candidate(tmp_path / "bundle", "next")
    own = verify(bundle)  # desktop_entry's own check as the one-click step starts.
    verified = []
    real = desktop_install.verify
    monkeypatch.setattr(desktop_install, "verify", lambda root: verified.append(root) or real(root))
    target = manager.install(bundle, settings, verified=(bundle, own))
    assert bundle not in verified and target in verified  # The copy is still verified in full.
    assert manager.selected_directory() == target and verify(target) == own
    other = candidate(tmp_path / "other", "other")
    verified.clear()
    manager.install(other, settings, verified=(bundle, own))  # Another folder's: hashed as before.
    assert other in verified


def test_bytes_changed_after_the_steps_check_are_still_refused(tmp_path, monkeypatch):
    from bot_shell import desktop_install
    from bot_shell.release_manifest import REQUIRED, verify
    from tests.security.test_desktop_install import candidate, fixture

    manager, home, settings = fixture(tmp_path, monkeypatch)
    bundle = candidate(tmp_path / "bundle", "next")
    own = verify(bundle)
    changed = bundle / sorted(REQUIRED)[0]
    changed.write_bytes(bytes(reversed(changed.read_bytes())))  # Same size, other bytes.
    try:
        manager.install(bundle, settings, verified=(bundle, own))
    except desktop_install.InstallError as error:
        assert "Candidate changed" in str(error)
    else:
        raise AssertionError("a changed bundle was installed")
    assert manager.selection() is None and not list(manager.programs.glob("staging-*"))


def test_the_one_click_step_passes_its_own_check_to_the_install(tmp_path, monkeypatch):
    from bot_shell import desktop_oneclick
    from bot_shell.desktop_install import Installation

    seen = []
    monkeypatch.setattr(desktop_oneclick.quit_signal, "close", lambda home, **_k: True)
    monkeypatch.setattr(desktop_oneclick.quit_signal, "settle", lambda *a, **k: True)
    monkeypatch.setattr(
        Installation, "install", lambda self, source, settings, **k: seen.append(k) or tmp_path
    )
    result = tmp_path / "result.txt"
    own = {"release_id": "f" * 64, "files": {}}
    code = desktop_oneclick.main(
        ["--base", str(tmp_path / "base"), "--result", str(result)], source=tmp_path, verified=own
    )
    assert code == 0 and seen[0]["verified"] == (tmp_path, own)
