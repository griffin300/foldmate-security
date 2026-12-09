"""1.1.76 bug sweep (host3): the update card's install progress. Synthetic folders only: nothing is installed.

722: the engine payload's share counts only the images its manifest lists, each up to its own size.
723: an install's progress counts only its own staging folder, not one left by an earlier install."""

from __future__ import annotations

import json
from pathlib import Path

from bot_shell import update_card

OLD = "a" * 64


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


class FakeInstallation:
    def __init__(self, base: Path) -> None:
        self.home = base / "PrivateLocalBot"
        self.programs = base / "Programs" / "PrivateLocalBot"
        self.releases = self.programs / "releases"
        self.releases.mkdir(parents=True)
        self.current = OLD

    def selection(self):
        return {"version": 1, "current": self.current, "previous": None, "data_compatibility": "x"}


def test_722_only_the_listed_images_count_each_up_to_its_size(tmp_path):
    stray = payload(tmp_path / "a", [600, 400], [600, 100])
    (stray / "images" / "stray.tar").write_bytes(b"x" * 900)  # Not in the manifest: no progress.
    assert update_card.payload_percent(stray) == 70
    missing = payload(tmp_path / "b", [600, 400], [600])  # r1 hasn't arrived yet.
    (missing / "images" / "other.tar").write_bytes(b"x" * 400)
    assert update_card.payload_percent(missing) == 60
    oversize = payload(tmp_path / "c", [600, 400], [900, 100])  # r0 counts up to its 600 bytes.
    assert update_card.payload_percent(oversize) == 70


def test_722_a_role_that_is_a_path_gives_no_share(tmp_path):
    folder = tmp_path / "p"
    folder.mkdir()
    manifest = {"images": [{"role": "../escape", "size": 10}]}
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert update_card.payload_percent(folder) is None


def test_723_only_this_installers_staging_folder_counts(tmp_path):
    installation = FakeInstallation(tmp_path)
    leftover = installation.programs / "staging-earlier"  # From an earlier install, before this card began.
    leftover.mkdir()
    (leftover / "f").write_bytes(b"x" * 60)
    steps = update_card.FullSteps(
        installation, "1.1.11", "1.1.10", running=lambda folder: set(), total=lambda: 100
    )
    assert steps.text() == "Installing Foldmate 1.1.11…"  # Its own copy hasn't started: no share.
    own = installation.programs / "staging-now"
    own.mkdir()
    (own / "g").write_bytes(b"x" * 15)
    assert steps.text() == "Installing Foldmate 1.1.11… 15%"


def test_723_the_staging_count_takes_only_the_names_it_was_given(tmp_path):
    installation = FakeInstallation(tmp_path)
    (installation.programs / "staging-old").mkdir()
    (installation.programs / "staging-old" / "f").write_bytes(b"x" * 60)
    known = update_card.staging_names(installation.programs)
    assert known == frozenset({"staging-old"})
    assert update_card.staging_bytes(installation.programs, known) is None
    assert update_card.staging_bytes(installation.programs) == 60  # The unchanged default: every folder.
