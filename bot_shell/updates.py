"""Foldmate's own updates: a signed manifest, a verified package, applied on the next start.

Nothing here contacts the internet by itself. A channel (``config/update-channel.json``,
shipped with the build) names where releases come from and the Ed25519 public keys that sign
them; without one, updates are simply "not set up" and the update button never appears.

- Check: read the channel's ``manifest.json`` and ``manifest.json.sig``. The signature must
  verify against a shipped public key over the exact bytes, and the manifest must pass a strict
  schema, before anything is believed. Only a newer version is offered.
- Download: the package streams into the app's own folder with its size bounded, then must match
  the signed sha256 and pass a zip check (allowed folders only, no links, no "..", bounded
  expansion). Only then can it be scheduled.
- Install: scheduling writes a marker holding the signed manifest. On the next start, before the
  backend runs, the launcher checks that signature again, re-verifies a private copy of the
  package, backs up every file it replaces, saves a journal, copies, verifies each written file,
  and rolls everything back on any failure; a journal found at start (a crash part way) is
  undone first. If the updated app then fails to start, the launcher puts the old one back.
  User data, the virtual environment, ``work/`` and ``.env`` are never touched, because only
  files under the allowed roots are written.
- An installed Foldmate (the packaged app, docs/INSTALLER.md) updates through its installer
  instead (2026-10-02): the signed manifest may also name ``installer`` (Foldmate-Setup-<version>.exe
  with its size and sha256). That file downloads into the updates folder and must match. "Restart
  to update" checks its sha256 again and starts it detached and very silent (no window; the
  "Updating Foldmate" card, update_card.py, is on screen instead: W554);
  the installer closes Foldmate through its quit signal (bot_shell/quit_signal.py), installs the
  new version beside the old one and opens Foldmate again. A source checkout keeps the package.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
import zlib
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, date, datetime
from pathlib import Path, PurePosixPath
from typing import Any, Protocol
from urllib.parse import urljoin

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from bot_shell import lockdown
from bot_shell.version import RELEASE
from mcp_bridge import web_address

PRODUCT = "foldmate"
FORMAT = 1
CHANNEL_FILE = "config/update-channel.json"
RELEASE_LIST = "foldmate-release.json"  # Inside the package: every file with its sha256.
MAX_MANIFEST = 64 * 1024
MAX_SIGNATURE = 512
MAX_PACKAGE = 512 * 1024 * 1024
# An installed Foldmate's installer carries the app, its Python and the browser (1.34 GB on
# 2026-10-11): under GitHub's 2 GiB limit for one release asset (batch 322).
MAX_INSTALLER = 2 * 1024**3 - 1
MAX_EXPANDED = 2 * 1024 * 1024 * 1024
MAX_FILES = 20000
CANCEL_WAIT = 15  # Seconds "Cancel download" waits for the download to stop and tidy up.
# Release names: the first releases were dates (2026.10.12, 2026.10.11.1); later ones are numbers
# (the user, 2026-10-11: "switch to a version number system instead of date system for updates"),
# MAJOR.MINOR.PATCH with at most 3 digits each, so a date's 4-digit year is never read as one.
# Every number version is newer than every date version (version_key).
DATED = r"\d{4}\.\d{2}\.\d{2}(?:\.\d{1,3})?"
NUMBERED = r"\d{1,3}\.\d{1,3}\.\d{1,3}"
VERSION = re.compile(rf"(?:{DATED}|{NUMBERED})", re.ASCII)
DATE = re.compile(r"\d{4}-\d{2}-\d{2}", re.ASCII)
HEX64 = re.compile(r"[0-9a-f]{64}")
INSTALLER = re.compile(rf"Foldmate-Setup-{VERSION.pattern}\.exe", re.ASCII)
PACKAGE = re.compile(rf"foldmate-{VERSION.pattern}\.zip", re.ASCII)
# Small updates (batch 334, handoff/spec-334-small-updates.md): a signed delta from the version a
# PC runs, and any web-engine image whose ID changed, as their own release files.
DELTA = re.compile(rf"foldmate-{VERSION.pattern}-from-[0-9a-f]{{16}}\.delta", re.ASCII)
IMAGE = re.compile(rf"foldmate-{VERSION.pattern}-image-[a-z][a-z0-9-]{{0,30}}\.tar", re.ASCII)
# One part of the engine's images (1.1.77, bot_shell/engine_update.py): a layer or an image's config, named by the start of
# its own SHA-256. The app's engine pins hold each one's exact size and SHA-256; the manifest never names them.
LAYER = re.compile(rf"foldmate-{VERSION.pattern}-layer-[0-9a-f]{{32}}\.xz", re.ASCII)
ROLE = re.compile(r"[a-z][a-z0-9-]{0,30}", re.ASCII)
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
MAX_DELTA = 300 * 1024 * 1024
MAX_IMAGE = 2 * 1024**3 - 1  # GitHub's limit for one release asset.
MAX_DELTAS = 4
# Update channels (1.1.18, the owner's stable/beta choice): each manifest names its channel in the
# signed bytes ("stable" when absent, as before). Stable reads only the latest release's manifest;
# Beta also reads the beta channel's manifest, which lives on the rolling prerelease channel-beta.
CHANNELS = ("stable", "beta")
MANIFEST_FILES = {
    "stable": ("manifest.json", "manifest.json.sig"),
    "beta": ("beta-manifest.json", "beta-manifest.json.sig"),
}
# No installer window at all (W554: the owner, "pulls up the full installer thing"): the app
# window says it is restarting, then the "Updating Foldmate" card (update_card.py) stays on screen
# until Foldmate opens again. It still reopens Foldmate; message boxes take their defaults.
INSTALLER_ARGS = (
    "/VERYSILENT",
    "/SUPPRESSMSGBOXES",
    "/NORESTART",
)
PACKAGED = bool(getattr(sys, "frozen", False))
# 1.1.34 (the owner, 2026-11-13: "The update couldn't be saved" after a whole download): why a file couldn't be
# written, said plainly. IN_USE: an installer from an earlier try still runs from that file.
IN_USE = (
    "The update file is in use: an earlier install is still running. "
    "Wait a minute, then choose Download again."
)
NO_ROOM = "There isn't enough free space on this drive for the update"
NOT_SAVED = "The update couldn't be saved"
ROOM_MARGIN = 64 * 1024 * 1024  # Beyond the download itself.


def detached() -> dict[str, Any]:
    """The installer, apart from Foldmate: Windows' detached process group, or its own
    session elsewhere (Windows' flags don't exist there; batch 295)."""
    if os.name != "nt":
        return {"start_new_session": True}
    return {"creationflags": subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP}


# Names Windows treats as devices whatever their extension (CON, NUL.txt, COM1 ...).
RESERVED = re.compile(
    r"(?:con|prn|aux|nul|conin\$|conout\$|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3])(?:\..*)?",
    re.IGNORECASE,
)
# Anything a damaged or hostile zip can raise while it's read.
UNREADABLE = (zipfile.BadZipFile, OSError, ValueError, KeyError, zlib.error, RuntimeError, EOFError)
# The only places an update may write, relative to the install folder. Never .venv, work/,
# .env, profiles or anything the person made.
ALLOWED_ROOTS = (
    "bot_shell/",
    "local_llama/",
    "app/",
    "config/",
    "docs/",
    "scripts/",
    "mcp_bridge/",
    "browser_service/",
    "foldmate_pro/",  # Pro's source (rooms), under its own license.
    "sdk/",  # Foldmate's Python and JavaScript clients for its own API (sdk/python, sdk/js).
    "tests/",
)
ALLOWED_FILES = {
    "pyproject.toml",
    "README.md",
    ".env.example",
    "docker-compose.yml",
    RELEASE_LIST,
}


class UpdateError(Exception):
    """Why an update can't be checked, downloaded or installed; shown to the person."""


class DeltaError(UpdateError):
    """Why a small update can't be used (batch 334): its bytes or its assembly failed. The
    Updater then offers the full installer. Raised by bot_shell/desktop_delta.py too."""


class DeltaNoRoom(DeltaError):
    """This PC has no room to put the small update together: nothing is wrong with it, so it
    stays offered. Once space is freed the retry is still small; the installer would need more
    (the joint re-review of 334)."""


def save_failure(error: OSError) -> str:
    """Why a download couldn't be written: no room, the file held open, or just not saved."""
    code = getattr(error, "winerror", None)
    if error.errno == errno.ENOSPC or code in (39, 112):  # ERROR_HANDLE_DISK_FULL, ERROR_DISK_FULL
        return NO_ROOM
    if isinstance(error, PermissionError) or code in (5, 32, 33):  # denied, sharing, lock violation
        return IN_USE
    return NOT_SAVED


def write_failure(error: OSError, plain: str) -> UpdateError:
    """A download's own write failed. No room keeps a small update offered (DeltaNoRoom: nothing
    is wrong with it, and freed space is all it needs), as the assembly's own no-room does; any
    other failure says ``plain``. The full installer's no-room is said the same way."""
    if save_failure(error) == NO_ROOM:
        return DeltaNoRoom(NO_ROOM)
    return UpdateError(plain)


class UpdateUnreachable(UpdateError):
    """The release host couldn't be reached, or lockdown stopped the transfer: nothing is wrong
    with the release itself, so a small update stays offered for the next try (batch 334)."""


class UpdateOutage(UpdateUnreachable):
    """The release host answered 502, 503 or 504: its outage, not a connection error. A signature that
    gets one is passed to the backup host as a 404 is (B1161-22); a connection error still ends there."""


class RangeIgnored(UpdateError):
    """The release host answered a download's second half with something else: it starts again (``resume``)."""


class UpdateMissing(UpdateError):
    """The release host answered that it has no such file (404). The bridge channel ("web") asks
    its next host for it; for every other channel it is the same error as before."""


def version_key(value: str) -> tuple[int, ...]:
    """Comparable: a date version (0, year, month, day[, n]), a number version (1, major, minor,
    patch), so numbers come after every date."""
    if not isinstance(value, str) or not VERSION.fullmatch(value):
        raise UpdateError("Unreadable version")
    numbered = re.fullmatch(NUMBERED, value, re.ASCII) is not None
    return (1 if numbered else 0, *(int(part) for part in value.split(".")))


def newer(candidate: str, current: str = RELEASE) -> bool:
    return version_key(candidate) > version_key(current)


def _text(value: Any, limit: int, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise UpdateError(f"The update's {label} is missing or too long")
    if any(ord(char) < 32 and char not in "\n\t" for char in value):
        raise UpdateError(f"The update's {label} has control characters")
    return value.strip()


def public_keys(channel: dict[str, Any]) -> list[Ed25519PublicKey]:
    keys = channel.get("public_keys")
    if not isinstance(keys, list) or not 1 <= len(keys) <= 4:
        raise UpdateError("Updates aren't set up for this build (no signing key)")
    found = []
    for key in keys:
        try:
            raw = base64.b64decode(str(key), validate=True)
            if len(raw) != 32:
                raise ValueError
            found.append(Ed25519PublicKey.from_public_bytes(raw))
        except ValueError:
            raise UpdateError("The update channel has an unreadable signing key") from None
    return found


def verify_manifest(raw: bytes, signature: bytes, keys: list[Ed25519PublicKey]) -> dict[str, Any]:
    """The manifest, only when a shipped key signed these exact bytes and the schema holds."""
    if not 0 < len(raw) <= MAX_MANIFEST or not 0 < len(signature) <= MAX_SIGNATURE:
        raise UpdateError("The update manifest or its signature has an unexpected size")
    try:
        decoded = base64.b64decode(signature.strip(), validate=True)
    except ValueError:
        raise UpdateError("The update signature is unreadable") from None
    for key in keys:
        try:
            key.verify(decoded, raw)
            break
        except InvalidSignature:
            continue
    else:
        raise UpdateError("The update isn't signed by Foldmate's release key; it was ignored")
    try:
        data = json.loads(raw)
    except ValueError:
        raise UpdateError("The update manifest is unreadable") from None
    return check_manifest(data)


def check_manifest(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict) or data.get("format") != FORMAT or data.get("product") != PRODUCT:
        raise UpdateError("This update is for a different product or format")
    version = data.get("version")
    if not isinstance(version, str):
        raise UpdateError("The update has no version")
    version_key(version)
    released = data.get("released")
    if not isinstance(released, str) or not DATE.fullmatch(released):
        raise UpdateError("The update has no release date")
    notes = data.get("notes", [])
    if not isinstance(notes, list) or len(notes) > 12:
        raise UpdateError("The update's notes are unreadable")
    package = data.get("package")
    if not isinstance(package, dict):
        raise UpdateError("The update names no package")
    name, size, digest = package.get("name"), package.get("size"), package.get("sha256")
    if not isinstance(name, str) or name != f"foldmate-{version}.zip":
        raise UpdateError("The update's package name is unexpected")
    if type(size) is not int or not 64 <= size <= MAX_PACKAGE:
        raise UpdateError("The update's package size is out of bounds")
    if not isinstance(digest, str) or not HEX64.fullmatch(digest):
        raise UpdateError("The update's package has no sha256")
    installer = data.get("installer")
    if installer is not None:
        if not isinstance(installer, dict):
            raise UpdateError("The update's installer is unreadable")
        setup, setup_size, setup_digest = (
            installer.get("name"),
            installer.get("size"),
            installer.get("sha256"),
        )
        if not isinstance(setup, str) or setup != f"Foldmate-Setup-{version}.exe":
            raise UpdateError("The update's installer name is unexpected")
        if type(setup_size) is not int or not 64 <= setup_size <= MAX_INSTALLER:
            raise UpdateError("The update's installer size is out of bounds")
        if not isinstance(setup_digest, str) or not HEX64.fullmatch(setup_digest):
            raise UpdateError("The update's installer has no sha256")
        installer = {"name": setup, "size": setup_size, "sha256": setup_digest}
    minimum = data.get("minimum_version")
    if minimum is not None:
        version_key(minimum)
    # A signed end date: a channel (or a relay in between) can't keep offering an old manifest.
    expires = data.get("expires")
    if expires is not None:
        if not isinstance(expires, str) or not DATE.fullmatch(expires):
            raise UpdateError("The update's expiry date is unreadable")
        try:
            ends = date.fromisoformat(expires)
        except ValueError:
            raise UpdateError("The update's expiry date is unreadable") from None
        if datetime.now(UTC).date() > ends:
            raise UpdateError("The update channel's information is out of date; try again later")
    channel = data.get("channel", "stable")
    if channel not in CHANNELS:
        raise UpdateError("The update's channel is unknown")
    deltas, images = small_updates(data, version)
    engine = engine_parts(data)
    return {
        "version": version,
        "released": released,
        "summary": _text(data.get("summary"), 400, "summary"),
        "notes": [_text(note, 240, "notes") for note in notes],
        "package": {"name": name, "size": size, "sha256": digest},
        "installer": installer,
        "minimum_version": minimum,
        "expires": expires,
        "app_image": bool(data.get("app_image", False)),
        "channel": channel,
        "deltas": deltas,
        "images": images,
        "engine": engine,
    }


ENGINE_PART = re.compile(r"[0-9a-f]{32}", re.ASCII)
MAX_PARTS = 400


def engine_parts(data: dict[str, Any]) -> dict[str, Any] | None:
    """The manifest's optional ``engine`` (1.1.77; older Foldmates don't read it): which release exported this release's
    engine images, and the size of each part an installed engine may still need, so the offer can say how much follows the
    app in the background. Sizes to show, nothing more: what is downloaded is pinned in the new version itself. Anything
    malformed is no statement at all, and never blocks an update."""
    entry = data.get("engine")
    if not isinstance(entry, dict):
        return None
    release, parts = entry.get("release"), entry.get("parts")
    if not isinstance(release, str) or not VERSION.fullmatch(release):
        return None
    if not isinstance(parts, dict) or len(parts) > MAX_PARTS:
        return None
    if not all(
        ENGINE_PART.fullmatch(blob) and type(size) is int and 64 <= size <= MAX_IMAGE for blob, size in parts.items()
    ):
        return None
    return {"release": release, "parts": dict(parts)}


def small_updates(
    data: dict[str, Any], version: str
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The manifest's optional ``deltas`` and ``images`` (batch 334; older Foldmates ignore both).
    A delta of a format this build doesn't know is skipped; anything else malformed drops them
    all, so a bad entry never blocks an update: the installer still works."""
    raw_deltas, raw_images = data.get("deltas", []), data.get("images", [])
    if not isinstance(raw_deltas, list) or not isinstance(raw_images, list):
        return [], {}
    images: dict[str, dict[str, Any]] = {}
    deltas: list[dict[str, Any]] = []
    try:
        for entry in raw_images:
            if not isinstance(entry, dict) or set(entry) != {
                "role",
                "id",
                "name",
                "size",
                "sha256",
            }:
                raise ValueError
            role = entry["role"]
            if (
                not isinstance(role, str)
                or not ROLE.fullmatch(role)
                or role in images
                or not isinstance(entry["id"], str)
                or not IMAGE_ID.fullmatch(entry["id"])
                or entry["name"] != f"foldmate-{version}-image-{role}.tar"
                or type(entry["size"]) is not int
                or not 64 <= entry["size"] <= MAX_IMAGE
                or not isinstance(entry["sha256"], str)
                or not HEX64.fullmatch(entry["sha256"])
            ):
                raise ValueError
            images[role] = {key: entry[key] for key in ("role", "id", "name", "size", "sha256")}
        if len(raw_deltas) > MAX_DELTAS:
            raise ValueError
        target = None
        for entry in raw_deltas:
            if not isinstance(entry, dict):
                raise ValueError
            if entry.get("format") != 1:
                continue  # A later kind (binary patches): skipped, not an error.
            keys = {"format", "from", "to", "name", "size", "sha256", "images"}
            if set(entry) != keys:
                raise ValueError
            base, to, roles = entry["from"], entry["to"], entry["images"]
            if (
                not isinstance(base, str)
                or not isinstance(to, str)
                or not HEX64.fullmatch(base)
                or not HEX64.fullmatch(to)
                or base == to
                or (target is not None and to != target)
                or any(base == other["from"] for other in deltas)
                or entry["name"] != f"foldmate-{version}-from-{base[:16]}.delta"
                or type(entry["size"]) is not int
                or not 64 <= entry["size"] <= MAX_DELTA
                or not isinstance(entry["sha256"], str)
                or not HEX64.fullmatch(entry["sha256"])
                or not isinstance(roles, list)
                or len(set(roles)) != len(roles)
                or any(not isinstance(role, str) or role not in images for role in roles)
            ):
                raise ValueError
            target = to
            deltas.append({key: entry[key] for key in keys} | {"images": list(roles)})
    except (ValueError, TypeError, KeyError):
        return [], {}
    return deltas, images


# Told the bytes written so far as a download streams (the update sheet's progress, 325).
Progress = Callable[[int], None]
COPY_CHUNK = 1024 * 1024


class Transport(Protocol):
    async def fetch(self, name: str, limit: int) -> bytes: ...

    async def stream(
        self, name: str, target: Path, limit: int, progress: Progress | None = None
    ) -> None: ...

    async def resume(
        self, name: str, target: Path, size: int, progress: Progress | None = None
    ) -> None: ...


def held(target: Path, size: int) -> int:
    """How much of a ``size`` byte download ``target`` already holds, to go on from there; 0 for anything unexpected."""
    try:
        there = target.stat().st_size if target.is_file() and not target.is_symlink() else 0
    except OSError:
        return 0
    return there if there <= size else 0


class FolderTransport:
    """A release folder on this PC (a test channel, or an update copied over by hand)."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder

    def _path(self, name: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", name):
            raise UpdateError("Unexpected release file name")
        return self.folder / name

    async def fetch(self, name: str, limit: int) -> bytes:
        path = self._path(name)
        try:
            if not path.is_file() or path.stat().st_size > limit:
                raise UpdateError("The release file is missing or too large")
            return path.read_bytes()
        except OSError:
            raise UpdateError("The release folder couldn't be read") from None

    async def stream(
        self, name: str, target: Path, limit: int, progress: Progress | None = None
    ) -> None:
        source = self._path(name)
        try:
            if not source.is_file() or source.stat().st_size > limit:
                raise UpdateError("The release package is missing or too large")
            # In chunks, so it reports progress and a cancel can stop it between them.
            with source.open("rb") as reader, target.open("wb") as writer:
                written = 0
                while chunk := reader.read(COPY_CHUNK):
                    writer.write(chunk)
                    written += len(chunk)
                    if progress is not None:
                        progress(written)
                    await asyncio.sleep(0)
        except OSError as error:
            raise write_failure(error, "The release package couldn't be copied") from None

    async def resume(
        self, name: str, target: Path, size: int, progress: Progress | None = None
    ) -> None:
        """``stream``, going on after what ``target`` holds from an earlier try."""
        source, start = self._path(name), held(target, size)
        try:
            if not source.is_file() or source.stat().st_size != size:
                raise UpdateError("The release file is missing or has another size")
            with source.open("rb") as reader, target.open("ab" if start else "wb") as writer:
                reader.seek(start)
                written = start
                while chunk := reader.read(COPY_CHUNK):
                    writer.write(chunk)
                    written += len(chunk)
                    if progress is not None:
                        progress(written)
                    await asyncio.sleep(0)
        except OSError as error:
            raise write_failure(error, "The release file couldn't be copied") from None


class RelayTransport:
    """The hosted channel: release files from Foldmate's GitHub repository, only through the app
    container's Tor relay (app/model_hub/foldmate_releases.py), like models and engines. Never a
    direct connection. The relay is trusted for nothing: the manifest's signature, and each file's
    signed size and sha256, are checked here as for a folder."""

    async def fetch(self, name: str, limit: int) -> bytes:
        raw = bytearray()
        # Closed at once, even when it stops early: the relay holds its download lock till then.
        async with contextlib.aclosing(self._chunks({"name": name}, None)) as chunks:
            async for chunk in chunks:
                if len(raw) + len(chunk) > limit:
                    raise UpdateError("The release file is larger than expected; it was ignored")
                raw.extend(chunk)
        return bytes(raw)

    async def stream(
        self, name: str, target: Path, limit: int, progress: Progress | None = None
    ) -> None:
        """``limit`` is the file's exact signed size; ``target`` is the Updater's .part file.
        ``progress`` is told the bytes written so far. A cancel (the task is cancelled) closes
        the relay's stream at once, so its download slot is free again."""
        try:
            with target.open("wb") as handle:
                async with contextlib.aclosing(
                    self._chunks({"name": name, "size": limit}, limit)
                ) as chunks:
                    written = 0
                    async for chunk in chunks:
                        handle.write(chunk)
                        written += len(chunk)
                        if progress is not None:
                            progress(written)
        except OSError as error:
            raise write_failure(error, save_failure(error)) from None

    async def _chunks(self, request: dict[str, Any], size: int | None) -> Any:
        from app.model_hub.protocol import HubError  # Here: the launcher imports this module.
        from bot_shell import model_hub_client as hub

        if hub.PLATFORM == "darwin":
            raise UpdateError(
                "On a Mac, Foldmate can't check for updates through Tor (there's no private "
                "relay there). Nothing was checked."
            )
        stale = False
        try:
            # Again here: lockdown may have come on since the check (an update error, so the
            # Updater removes the partial file instead of staying "downloading").
            lockdown.refuse("updates")
            async with hub.relay() as (client, headers, features):
                if "updates" not in features:
                    stale = True
                else:
                    async with client.stream(
                        "POST", web_address.at(hub.RELAY) + UPDATE_ROUTE, headers=headers, json=request
                    ) as response:
                        if response.status_code in (409, 502):  # The relay's own fixed words.
                            raise UpdateError(await hub.relay_detail(response, RELAY_REFUSED))
                        if (
                            response.status_code != 200
                            or response.headers.get("X-Model-Transport") != "tor-only"
                            or response.headers.get("X-Model-Expected-Bytes")
                            != (None if size is None else str(size))
                            or response.headers.get("content-encoding", "identity").lower()
                            != "identity"
                        ):
                            raise UpdateError(
                                "The Tor relay didn't confirm the update transfer; nothing was used"
                            )
                        received = 0
                        async for chunk in response.aiter_raw(chunk_size=1024 * 1024):
                            received += len(chunk)
                            if size is not None and received > size:
                                raise UpdateError(
                                    "The update download was larger than its release; it was removed"
                                )
                            yield chunk
                        if size is not None and received != size:
                            raise UpdateError("The update download ended early; it was removed")
        except (HubError, lockdown.LockdownError) as error:
            # The relay's fixed words (or lockdown's, mid-transfer): an update error, so the
            # Updater removes the partial file and shows why.
            raise UpdateError(str(error)) from None
        if stale:
            raise UpdateError(
                "This Foldmate's private web service is older than its update channel, so nothing "
                "was checked. Install the newest Foldmate from its installer once."
            )


class DirectTransport(RelayTransport):
    """The hosted channel straight from Foldmate's GitHub repository over HTTPS, not through Tor
    (the user, 2026-10-11: "Tor should not be used for update downloads"; batch 333). The same
    pinned repository, paths and redirect allowlist as the relay (app/model_hub/foldmate_releases.py),
    the same caps, and nothing else: no cookies, account, token, query or proxy. Trusted for
    nothing either: the manifest's signature, and each file's signed size and sha256, are checked
    as for the relay. Refused in lockdown, before it connects and at every chunk; never a fallback
    to or from the relay."""

    # The host's own parts (WEBCHANNEL, 1.1.60): "web" reuses this routine whole with its own.
    follows_redirects = True
    unreachable = "GitHub couldn't be reached, so nothing was downloaded. Try again later."

    def __init__(self, client: Callable[[], Any] | None = None) -> None:
        self.make = client

    async def resume(
        self, name: str, target: Path, size: int, progress: Progress | None = None
    ) -> None:
        """``stream`` for a file of exactly ``size`` bytes, going on after what ``target`` holds from a try that was cut
        off (1.1.77, the engine's parts). A host that doesn't do that sends it whole again. What arrives is still
        checked in full by the caller."""
        start = held(target, size)
        if start == size:
            return
        try:
            await self._append(name, target, size, start, progress)
        except RangeIgnored:
            await self._append(name, target, size, 0, progress)

    async def _append(
        self, name: str, target: Path, size: int, start: int, progress: Progress | None
    ) -> None:
        try:
            with target.open("ab" if start else "wb") as handle:
                async with contextlib.aclosing(
                    self._chunks({"name": name, "size": size, "start": start}, size)
                ) as chunks:
                    written = start
                    async for chunk in chunks:
                        handle.write(chunk)
                        written += len(chunk)
                        if progress is not None:
                            progress(written)
        except OSError as error:
            raise write_failure(error, save_failure(error)) from None

    def locate(self, name: str, size: int | None) -> tuple[str, int]:
        return direct_file(name, size)

    def checked(self, url: str) -> str:
        from app.model_hub import foldmate_releases as hosted

        return hosted.safe_url(url)

    def client(self) -> Any:
        import httpx

        lockdown.refuse("updates")
        if self.make is not None:
            return self.make()
        from bot_shell import loopback_http, steady

        def allowed() -> bool:
            lockdown.refuse("updates")
            return True

        return httpx.AsyncClient(  # A connection that turns slow or drops is replaced; never several at once (steady.py).
            transport=steady.Transport(allowed=allowed, several=False, verify=loopback_http.tls(), trust_env=False),
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(60, connect=20),
        )

    async def _chunks(self, request: dict[str, Any], size: int | None) -> Any:
        import httpx

        from app.model_hub import foldmate_releases as hosted
        from app.model_hub.protocol import HubError

        url, limit = self.locate(request["name"], size)
        start = request.get("start", 0)  # A cut-off download goes on from here (``resume``).
        headers = {
            "User-Agent": hosted.USER_AGENT,
            "Accept": "application/octet-stream",
            "Accept-Encoding": "identity",
        }
        if start:
            headers["Range"] = f"bytes={start}-"
        try:
            async with self.client() as client:
                url = self.checked(url)
                response = None
                try:
                    for _ in range(6):
                        response = await client.send(
                            httpx.Request("GET", url, headers=headers),
                            stream=True,
                            follow_redirects=False,
                        )
                        if response.status_code not in hosted.REDIRECTS:
                            break
                        if not self.follows_redirects:
                            raise UpdateError(
                                "Foldmate's download server answered with a redirect, so nothing was used"
                            )
                        location = response.headers.get("location")
                        await response.aclose()
                        response = None
                        if not location:
                            raise UpdateError("The update download's redirect is incomplete")
                        url = self.checked(urljoin(url, location))
                    else:
                        raise UpdateError("The update download redirected too many times")
                    if response is None or response.status_code == 404:
                        raise UpdateMissing(
                            "The update channel has no such release file yet"
                            if size is not None
                            else "The update channel has no published release yet"
                        )
                    if response.status_code in (502, 503, 504):  # The host's outage, not the release's (B1160-13).
                        raise UpdateOutage(self.unreachable)
                    if start:
                        rest = f"bytes {start}-{limit - 1}/{limit}"
                        if response.status_code != 206 or response.headers.get("content-range") != rest:
                            raise RangeIgnored("The release host sends this file only as a whole")
                    elif response.status_code != 200:
                        raise UpdateError(
                            "The update file was not accepted"
                        )
                    if response.headers.get("content-encoding", "identity").lower() != "identity":
                        raise UpdateError("Compressed update downloads are not accepted")
                    length = response.headers.get("content-length")
                    if length is not None and (
                        not length.isdigit()
                        or int(length) > limit
                        or (size is not None and int(length) != size - start)
                    ):
                        raise UpdateError("The update file's size doesn't match its release")
                    received = start
                    async for chunk in response.aiter_raw(chunk_size=COPY_CHUNK):
                        lockdown.refuse("updates")  # Lockdown may come on mid-transfer.
                        received += len(chunk)
                        if received > limit:
                            raise UpdateError(
                                "The update download was larger than its release; it was removed"
                            )
                        yield chunk
                    if size is not None and received != size:
                        raise UpdateError("The update download ended early; it was removed")
                finally:
                    if response is not None:
                        await response.aclose()
        except lockdown.LockdownError as error:
            # Lockdown's words, mid-transfer: the Updater removes the partial file and says why.
            raise UpdateUnreachable(str(error)) from None
        except HubError as error:
            # The allowlist's words (a redirect outside GitHub's reviewed hosts).
            raise UpdateError(str(error)) from None
        except httpx.HTTPError:
            raise UpdateUnreachable(self.unreachable) from None


# WEBCHANNEL (1.1.60, the bridge; the owner, 2026-11-23: "Find a way to wean users like myself and the nvidia user
# over onto a new version with new update path"): Foldmate's own download server, a Cloudflare R2 bucket. Its layout:
# stable/ and beta/ hold a manifest and its signature; releases/v<version>/ holds that release's files.
WEB_HOST = "dl.foldmate.app"
WEB_ORIGIN = "https://" + WEB_HOST
WEB_UNSIZED = {
    "manifest.json": "stable/manifest.json",
    "manifest.json.sig": "stable/manifest.json.sig",
    "beta-manifest.json": "beta/manifest.json",
    "beta-manifest.json.sig": "beta/manifest.json.sig",
    "models.json": "stable/models.json",  # The signed model list's head (1.1.77); the list it names stands beside it.
}
WEB_PATH = re.compile(
    rf"/(?:(?:stable|beta)/manifest\.json(?:\.sig)?|stable/models(?:-\d{{10}})?\.json|releases/v{VERSION.pattern}/[A-Za-z0-9._-]{{1,120}})", re.ASCII
)


def web_file(name: str, size: int | None) -> tuple[str, int]:
    """The release file's fixed URL on the download server and its cap, as direct_file's for GitHub: the same
    names, sizes and caps, so the server is trusted no more than GitHub is."""
    from app.model_hub import foldmate_releases as hosted

    if size is None and name in WEB_UNSIZED:
        return f"{WEB_ORIGIN}/{WEB_UNSIZED[name]}", hosted.UNSIZED[name]
    if size is None and hosted.MODEL_LIST.fullmatch(name):
        return f"{WEB_ORIGIN}/stable/{name}", hosted.MAX_MODEL_LIST
    version, limit = sized_file(name, size)
    return f"{WEB_ORIGIN}/releases/v{version}/{name}", limit


def web_safe_url(value: str) -> str:
    """dl.foldmate.app over HTTPS on its default port, one of WEB_PATH's paths, nothing else."""
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        parts, port = None, -1
    if (
        parts is None
        or parts.scheme != "https"
        or parts.hostname != WEB_HOST
        or port not in (None, 443)
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or "%" in parts.path
        or "/." in parts.path
        or not WEB_PATH.fullmatch(parts.path)
    ):
        raise UpdateError("The update download left Foldmate's download server, so nothing was used")
    return value


class WebTransport(DirectTransport):
    """The download server (WEBCHANNEL): DirectTransport's routine with this host's paths. It follows no redirect,
    and is trusted for nothing: the manifest's signature, and each file's signed size and sha256, are checked here
    as for GitHub. Refused in lockdown, before it connects and at every chunk."""

    follows_redirects = False
    unreachable = "Foldmate's download server couldn't be reached, so nothing was downloaded. Try again later."

    def locate(self, name: str, size: int | None) -> tuple[str, int]:
        return web_file(name, size)

    def checked(self, url: str) -> str:
        return web_safe_url(url)


class FallbackTransport:
    """The bridge channel, "web" (WEBCHANNEL): the download server first, then GitHub while it still answers.
    The next host is asked only when one couldn't be reached or doesn't have the file (UpdateMissing); any
    other refusal (a redirect, a wrong size, compression) ends there, as for one host. A signature always
    comes from the host its manifest came from. Lockdown stops it at once."""

    ALL_FAILED = (
        "Foldmate couldn't reach its download server or GitHub, so nothing was downloaded. Try again later, "
        "or download the newest Foldmate from foldmate.app."
    )
    NONE_FOUND = (
        "Neither Foldmate's download server nor GitHub has this release file. Download the newest Foldmate "
        "from foldmate.app."
    )

    def __init__(self, sources: list[Any] | tuple[Any, ...]) -> None:
        self.sources = list(sources)
        self.paired: dict[str, Any] = {}  # A manifest's name: the host it came from.

    def order(self, name: str) -> list[Any]:
        if name.endswith(".sig") and name[:-4] in self.paired:
            return [self.paired[name[:-4]]]
        return self.sources

    async def attempt(self, name: str, run: Callable[[Any], Any]) -> Any:
        missing = unreachable = False
        for source in self.order(name):
            try:
                found = await run(source)
            except UpdateMissing:
                missing = True
                continue
            except UpdateUnreachable:
                if lockdown.active():
                    raise
                unreachable = True
                continue
            if name in WEB_UNSIZED and not name.endswith(".sig"):
                self.paired[name] = source
            return found
        if missing and not unreachable:
            raise UpdateMissing(self.NONE_FOUND)
        raise UpdateUnreachable(self.ALL_FAILED)

    async def pair(self, name: str, signature: str, limit: int, sig_limit: int) -> tuple[bytes, bytes]:
        """A manifest and its signature, both from ONE host (B1160-14): the first host that has both. A host that has
        the manifest but not its signature is passed over, and the next host is asked for the pair as a whole, so a
        signature is never read with another host's manifest. An unreachable signature ends there, as fetch does."""
        lockdown.refuse("updates")
        missing = unreachable = False
        for source in self.sources:
            try:
                raw = await source.fetch(name, limit)
            except UpdateMissing:
                missing = True
                continue
            except UpdateUnreachable:
                if lockdown.active():
                    raise
                unreachable = True
                continue
            try:
                found = await source.fetch(signature, sig_limit)
            except UpdateMissing:
                missing = True
                continue
            except UpdateOutage:
                # A 503 is the host's outage: the backup is asked for the pair, as for a 404 (B1161-22).
                if lockdown.active():
                    raise
                unreachable = True
                continue
            except UpdateUnreachable:  # A connection error ends here, as before (B1160-14).
                if lockdown.active():
                    raise
                raise UpdateUnreachable(self.ALL_FAILED) from None
            if name in WEB_UNSIZED:
                self.paired[name] = source
            return raw, found
        if missing and not unreachable:
            raise UpdateMissing(self.NONE_FOUND)
        raise UpdateUnreachable(self.ALL_FAILED)

    async def fetch(self, name: str, limit: int) -> bytes:
        lockdown.refuse("updates")
        return await self.attempt(name, lambda source: source.fetch(name, limit))

    async def stream(self, name: str, target: Path, limit: int, progress: Progress | None = None) -> None:
        lockdown.refuse("updates")
        await self.attempt(name, lambda source: source.stream(name, target, limit, progress))

    async def resume(self, name: str, target: Path, size: int, progress: Progress | None = None) -> None:
        lockdown.refuse("updates")
        await self.attempt(name, lambda source: source.resume(name, target, size, progress))


def sized_file(name: str, size: int | None) -> tuple[str, int]:
    """A tagged release file's version and exact size: a package, installer, delta or image (batch 334), its size
    within its cap, the version taken from the file's own name (dates or numbers)."""
    sized = (
        (PACKAGE, MAX_PACKAGE),
        (INSTALLER, MAX_INSTALLER),
        (DELTA, MAX_DELTA),
        (IMAGE, MAX_IMAGE),
        (LAYER, MAX_IMAGE),
    )
    for pattern, cap in sized:
        if size is not None and pattern.fullmatch(name):
            if type(size) is not int or not 64 <= size <= cap:
                raise UpdateError("The update file's size is out of bounds")
            version = re.match(rf"(?:foldmate-|Foldmate-Setup-)({VERSION.pattern})", name)
            if version is None:  # Every pattern above starts so.
                break
            return version[1], size
    raise UpdateError("Unexpected release file name")


def direct_file(name: str, size: int | None) -> tuple[str, int]:
    """The release file's fixed GitHub URL and its cap: the latest release's manifest and
    signature (capped), or a tagged release's package, installer, delta or image (batch 334) at
    exactly its signed size, the tag taken from the file's own name (dates or numbers)."""
    from app.model_hub import foldmate_releases as hosted
    from app.model_hub.protocol import HubError

    try:
        latest, tagged = hosted.paths()
    except HubError as error:
        raise UpdateError(str(error)) from None
    if size is None and (limit := hosted.unsized_limit(name)) is not None:
        return hosted.unsized_url(name), limit
    sized = (
        (PACKAGE, MAX_PACKAGE),
        (INSTALLER, MAX_INSTALLER),
        (DELTA, MAX_DELTA),
        (IMAGE, MAX_IMAGE),
        (LAYER, MAX_IMAGE),
    )
    for pattern, cap in sized:
        if size is not None and pattern.fullmatch(name):
            if type(size) is not int or not 64 <= size <= cap:
                raise UpdateError("The update file's size is out of bounds")
            version = re.match(rf"(?:foldmate-|Foldmate-Setup-)({VERSION.pattern})", name)
            if version is None:  # Every pattern above starts so.
                break
            return f"https://github.com{tagged}v{version[1]}/{name}", size
    raise UpdateError("Unexpected release file name")


UPDATE_ROUTE = "/admin/model-hub/update-file"
RELAY_REFUSED = "The Tor relay refused the update request."


CHANNEL_KINDS = ("folder", "relay", "direct", "web")  # The support bundle names them too (support_bundle.FACTS).


def load_channel(root: Path) -> dict[str, Any] | None:
    """The shipped channel, or None when this build has no update channel."""
    path = root / CHANNEL_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        raise UpdateError("The update channel file is unreadable") from None
    if not isinstance(data, dict) or data.get("kind") not in CHANNEL_KINDS:
        raise UpdateError("The update channel file is unreadable")
    return data


def load_channel_quietly(root: Path) -> dict[str, Any] | None:
    try:
        return load_channel(root)
    except UpdateError:
        return None


def transport_for(channel: dict[str, Any]) -> Transport:
    if channel["kind"] == "folder" and isinstance(channel.get("folder"), str):
        return FolderTransport(Path(channel["folder"]))
    # A hosted channel: the pinned GitHub repository (batch 322, app/model_hub/foldmate_releases.py)
    # straight over HTTPS ("direct", batch 333: the user's choice for updates), or through the Tor
    # relay ("relay", the builds before it). Whichever the build ships; never one for the other.
    # Never during lockdown.
    lockdown.refuse("updates")
    if channel["kind"] == "direct":
        return DirectTransport()
    if channel["kind"] == "web":  # WEBCHANNEL (1.1.60, the bridge): the download server, then GitHub.
        return FallbackTransport((WebTransport(), DirectTransport()))
    if channel["kind"] == "relay":
        return RelayTransport()
    raise UpdateError("This build's update host isn't connected yet")


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def allowed(name: str) -> bool:
    """A package path the update may write: relative, plain parts, inside an allowed root."""
    if not name or len(name) > 260 or "\\" in name or ":" in name or name.startswith("/"):
        return False
    parts = PurePosixPath(name).parts
    if any(part in {"", ".", ".."} for part in parts):
        return False
    if any(part.startswith(".") and part not in {".env.example"} for part in parts):
        return False  # .venv, .git, .env and the like.
    # Windows drops a trailing dot or space ("web.py." writes web.py) and opens device names.
    if any(part.endswith((".", " ")) or RESERVED.fullmatch(part) for part in parts):
        return False
    return name in ALLOWED_FILES or name.startswith(ALLOWED_ROOTS)


def check_package(path: Path) -> dict[str, str]:
    """The release's file list ({path: sha256}) after checking the zip itself."""
    try:
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            if not 1 <= len(entries) <= MAX_FILES:
                raise UpdateError("The update package has an unexpected number of files")
            expanded = 0
            names: set[str] = set()
            folded: set[str] = set()
            for entry in entries:
                if entry.is_dir():
                    continue
                kind = (entry.external_attr >> 16) & 0o170000
                if kind and kind != stat.S_IFREG:
                    raise UpdateError("The update package contains a link or special file")
                if not allowed(entry.filename):
                    raise UpdateError(
                        f"The update package writes outside Foldmate: {entry.filename[:80]}"
                    )
                expanded += entry.file_size
                # Twice, or twice on a Windows disk (A.py and a.py): which copy wins is unclear.
                if entry.filename.casefold() in folded:
                    raise UpdateError("The update package names a file twice")
                names.add(entry.filename)
                folded.add(entry.filename.casefold())
            if expanded > MAX_EXPANDED:
                raise UpdateError("The update package expands beyond its bound")
            if RELEASE_LIST not in names:
                raise UpdateError("The update package has no file list")
            listing = json.loads(archive.read(RELEASE_LIST))
    except UNREADABLE:
        raise UpdateError("The update package is unreadable") from None
    files = listing.get("files") if isinstance(listing, dict) else None
    if not isinstance(files, dict) or not files:
        raise UpdateError("The update package's file list is unreadable")
    for name, digest in files.items():
        if not allowed(name) or name == RELEASE_LIST:
            raise UpdateError("The update package's file list names an unexpected path")
        if not isinstance(digest, str) or not HEX64.fullmatch(digest) or name not in names:
            raise UpdateError("The update package's file list doesn't match the package")
    if names - set(files) - {RELEASE_LIST}:
        raise UpdateError("The update package has files its list doesn't name")
    return dict(files)


def updates_folder(home: Path) -> Path:
    folder = home / "updates"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def _write_atomic(path: Path, text: str) -> None:
    """Written whole or not at all, and on disk before the next step (survives power loss)."""
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def _discard(paths: list[Path]) -> None:
    """Downloaded files of an update that failed or was cancelled."""
    for path in paths:
        with contextlib.suppress(OSError):
            path.unlink(missing_ok=True)


def _tidy_payloads(pieces: list[tuple[Any, Path]], delta: Any) -> None:
    """Only folders a small update's image downloads made and left empty: an empty
    payload\\<version> would read as a payload to import (batch 334's reviews)."""
    for _, image in pieces[1:] if delta is not None else ():
        for folder in (image.parent, image.parent.parent):
            with contextlib.suppress(OSError):
                folder.rmdir()  # Fails, and is kept, unless it is empty.


def schedule(
    home: Path, manifest: dict[str, Any], package: Path, raw: bytes, signature: bytes
) -> dict[str, Any]:
    """Mark a verified package to be installed when Foldmate next starts. The marker carries the
    signed manifest itself, so the install trusts the signature again, not this file."""
    if sha256_of(package) != manifest["package"]["sha256"]:
        raise UpdateError("The downloaded update doesn't match its signature; it was removed")
    check_package(package)
    pending = {
        "version": manifest["version"],
        "manifest": base64.b64encode(raw).decode("ascii"),
        "signature": signature.decode("ascii").strip(),
        "scheduled": time.time(),
    }
    _write_atomic(updates_folder(home) / "pending.json", json.dumps(pending))
    return pending


def _result(home: Path, record: dict[str, Any]) -> dict[str, Any]:
    _write_atomic(updates_folder(home) / "last-result.json", json.dumps(record))
    return record


# ---- "Restart to update", W554: the engine's handoff, and the restart's own timeline ------------
# E2: on a small update's restart, the old host leaves Foldmate's engine and its web stack running
# for the new version to adopt (startup.Startup.close; engine_service.EngineService.hand_off),
# when the two versions' web stacks are the same. Its default; a test PC can override it with
# updates\engine-handoff.txt ("on" or "off") in the data folder. On (the VM, 2026-11-01): 3 of 3
# handoffs adopted cleanly (window 7.3-8.1 s, web 11.9-14.0 s after the click, against 26.7-28.7
# and 62.9-72.6 s with it off); the distro stopped mid-gap fell back to a full start (web 46.7 s)
# with the same WSL and engine processes as before.
ENGINE_HANDOFF = True
RESTART_INTENT = "restart.json"
INTENT_FRESH = 180.0  # Seconds an intent counts: the old host reads it at its close.
UPDATE_STOP_GRACE = 3  # E1: seconds each web container gets to stop on an update's restart.


def engine_handoff_on(home: Path) -> bool:
    try:
        said = (home / "updates" / "engine-handoff.txt").read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return ENGINE_HANDOFF
    return {"on": True, "off": False}.get(said.lower(), ENGINE_HANDOFF)


def write_restart_intent(home: Path, version: str, *, handoff: bool) -> None:
    """LocalBotSetup --apply-update, right before it asks the old host to quit: this close is an
    update's restart, and how it leaves the engine. No paths or private data."""
    _write_atomic(
        updates_folder(home) / RESTART_INTENT,
        json.dumps(
            {
                "format": 1,
                "version": version,
                "engine": "handoff" if handoff else "stop",
                "at": time.time(),
            }
        ),
    )


def clear_restart_intent(home: Path) -> None:
    (home / "updates" / RESTART_INTENT).unlink(missing_ok=True)


def read_restart_intent(
    home: Path | None, now: Callable[[], float] = time.time
) -> dict[str, Any] | None:
    """The host's close (web.py): this exit's intent, read once (it is removed), only when fresh
    and well formed; None otherwise (an ordinary quit)."""
    if home is None:
        return None
    path = home / "updates" / RESTART_INTENT
    try:
        if path.is_symlink() or path.stat().st_size > 4096:
            return None
        value = json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None
    finally:
        with contextlib.suppress(OSError):
            path.unlink(missing_ok=True)
    if (
        not isinstance(value, dict)
        or value.get("format") != 1
        or value.get("engine") not in {"handoff", "stop"}
        or not isinstance(value.get("at"), int | float)
        or not 0 <= now() - value["at"] <= INTENT_FRESH
    ):
        return None
    return {"engine": value["engine"]}


def process_started() -> float:
    """This process's start (wall clock): a restart's timeline counts from it, a moment after the
    click. The time of the first call where Windows can't say."""
    with contextlib.suppress(Exception):
        from ctypes import byref, windll, wintypes

        times = [wintypes.FILETIME() for _ in range(4)]
        handle = windll.kernel32.GetCurrentProcess()
        if windll.kernel32.GetProcessTimes(handle, *(byref(each) for each in times)):
            ticks = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
            return ticks / 10_000_000 - 11_644_473_600
    return time.time()


class RestartTimeline:
    """Seconds from LocalBotSetup's start to each step of a restart, and the old host's own close
    (``host-exit.json``, web.py), in ``updates\\restart-timeline.json``. Steps and seconds only."""

    def __init__(self, home: Path) -> None:
        self.home, self.started, self.marks = home, process_started(), {}

    def mark(self, step: str) -> None:
        self.marks[step] = round(time.time() - self.started, 2)

    def save(self, **outcome: Any) -> None:
        host = None
        with contextlib.suppress(OSError, ValueError):
            found = json.loads((self.home / "updates" / HOST_EXIT).read_bytes())
            if isinstance(found, dict):
                host = {
                    key: round(value - self.started, 2) if isinstance(value, int | float) else value
                    for key, value in found.items()
                    if key in HOST_EXIT_KEYS
                }
        record = {"format": 1, "started": self.started, "steps": self.marks, "host": host}
        record |= {key: outcome[key] for key in ("code", "handoff", "belt") if key in outcome}
        _write_atomic(updates_folder(self.home) / "restart-timeline.json", json.dumps(record))


HOST_EXIT = "host-exit.json"
HOST_EXIT_KEYS = {"close_started", "engine_started", "engine_done", "engine", "close_done"}


def host_exit_mark(home: Path | None, **marks: Any) -> None:
    """The old host's close, step by step (wall clock), for the restart's timeline. Never fatal."""
    if home is None:
        return
    path = home / "updates" / HOST_EXIT
    try:
        found = json.loads(path.read_bytes()) if marks.get("close_started") is None else {}
        if not isinstance(found, dict):
            found = {}
    except (OSError, ValueError):
        found = {}
    found |= {key: value for key, value in marks.items() if key in HOST_EXIT_KEYS}
    with contextlib.suppress(OSError):
        _write_atomic(updates_folder(home) / HOST_EXIT, json.dumps(found))


@contextmanager
def _install_lock(folder: Path) -> Iterator[bool]:
    """One installer at a time (two launchers can start together: tray autostart and a click).
    The operating system drops the lock if its holder dies, so a crash never leaves it held."""
    with (folder / "install.lock").open("a+b") as lease:
        if lease.tell() == 0:
            lease.write(b"0")
            lease.flush()
        lease.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(lease.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lease.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        try:
            yield True
        finally:
            if os.name == "nt":
                lease.seek(0)
                msvcrt.locking(lease.fileno(), msvcrt.LK_UNLCK, 1)


def _inside(root: Path, target: Path) -> bool:
    """The target's folder, through any link or junction on the way, is still inside root."""
    folder = target.parent
    while not folder.exists():
        folder = folder.parent
    return Path(os.path.realpath(folder)).is_relative_to(Path(os.path.realpath(root)))


def _roll_back(root: Path, record: dict[str, Any]) -> list[str]:
    """Put back every replaced file, remove every added one and any half-written copy; one
    failure never stops the rest. Returns the names that couldn't be restored."""
    backup = Path(str(record.get("backup", "")))
    replaced = [str(name) for name in record.get("replaced", [])]
    failed = []
    for name in [*replaced, *(str(name) for name in record.get("added", []))]:
        if not allowed(name):
            continue  # A journal never names anything else; a damaged one isn't followed.
        target = root / name
        try:
            # A half-written copy, under the suffix from before the rename (2026-10-05) too.
            for suffix in (".foldmate-update", ".origami-update"):
                target.with_name(target.name + suffix).unlink(missing_ok=True)
            if name in replaced:
                shutil.copy2(backup / name, target)
            else:
                target.unlink(missing_ok=True)
        except OSError:
            failed.append(name)
    return failed


RECOVERY_UNREADABLE = (
    "An update stopped part way and its record is unreadable, so Foldmate's files may be mixed. "
    "Reinstall Foldmate to be sure."
)


def partial_message(failed: list[str]) -> str:
    return (
        f"An update couldn't be fully undone: {len(failed)} file(s) couldn't be restored "
        f"(first: {failed[0][:80]}). Foldmate will try again at its next start."
    )


def _recover(root: Path, home: Path, folder: Path) -> dict[str, Any] | None:
    """An install that stopped part way (power loss, a killed launcher) is undone first."""
    journal = folder / "applying.json"
    if not journal.is_file():
        return None
    try:
        record = json.loads(journal.read_text(encoding="utf-8"))
        if not isinstance(record, dict):
            raise ValueError
    except (OSError, ValueError):
        return _result(home, {"ok": False, "error": RECOVERY_UNREADABLE})
    failed = _roll_back(root, record)
    if failed:  # The journal stays, so the next start tries the rest again.
        return _result(
            home,
            {"ok": False, "version": record.get("version"), "error": partial_message(failed)},
        )
    journal.unlink(missing_ok=True)
    return _result(
        home,
        {
            "ok": False,
            "version": record.get("version"),
            "error": "An update stopped before it finished, so it was undone. Nothing was changed.",
        },
    )


def apply_pending(root: Path, home: Path, current: str = RELEASE) -> dict[str, Any] | None:
    """Install a scheduled update before the backend starts. The signed manifest is checked
    again and the package re-verified from a private copy. Every replaced file is backed up and
    a journal saved before the first write; any failure, or a crash found at the next start,
    restores them all, and the old version starts as before."""
    folder = home / "updates"
    if not folder.is_dir():
        return None
    with _install_lock(folder) as mine:
        if not mine:
            return None  # Another launcher is installing it.
        recovered = _recover(root, home, folder)
        marker, claimed = folder / "pending.json", folder / "pending.claimed.json"
        try:
            os.replace(marker, claimed)  # Claimed whole; one attempt, never a loop at start.
        except FileNotFoundError:
            return recovered
        try:
            pending = json.loads(claimed.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pending = None
        claimed.unlink(missing_ok=True)
        if (folder / "applying.json").exists():  # Still mixed after a failed recovery.
            return _result(
                home, {"ok": False, "error": "The update waits until an earlier one is undone."}
            )
        return _install(root, home, folder, pending, current)


def _unpack(copy: Path, unpacked: Path) -> dict[str, str]:
    files = check_package(copy)
    with zipfile.ZipFile(copy) as archive:
        for name, digest in files.items():
            data = archive.read(name)
            if hashlib.sha256(data).hexdigest() != digest:
                raise UpdateError(f"A file in the update doesn't match its list: {name[:80]}")
            (unpacked / name).parent.mkdir(parents=True, exist_ok=True)
            (unpacked / name).write_bytes(data)
    return files


def _install(root: Path, home: Path, folder: Path, pending: Any, current: str) -> dict[str, Any]:
    version = "unknown"
    record: dict[str, Any] = {"version": version, "backup": "", "replaced": [], "added": []}
    journal = folder / "applying.json"
    try:
        if not isinstance(pending, dict):
            raise UpdateError("The scheduled update was unreadable")
        channel = load_channel(root)
        if channel is None:
            raise UpdateError("This build has no update channel")
        try:
            raw = base64.b64decode(str(pending.get("manifest", "")), validate=True)
        except ValueError:
            raise UpdateError("The scheduled update was unreadable") from None
        signature = str(pending.get("signature", "")).encode()
        manifest = verify_manifest(raw, signature, public_keys(channel))
        version = record["version"] = manifest["version"]
        if not newer(version, current):
            raise UpdateError("The scheduled update isn't newer than this version")
        stamp = time.strftime("%Y%m%d-%H%M%S")
        backup = folder / "backups" / f"{stamp}-{os.getpid()}-before-{version}"
        record["backup"] = str(backup)
        with tempfile.TemporaryDirectory(dir=folder) as scratch:
            # One private copy is hashed, checked and unpacked: it can't change in between.
            copy = Path(scratch) / "package.zip"
            shutil.copyfile(folder / manifest["package"]["name"], copy)
            if sha256_of(copy) != manifest["package"]["sha256"]:
                raise UpdateError("The scheduled update no longer matches its signature")
            unpacked = Path(scratch) / "files"
            files = _unpack(copy, unpacked)
            for name in sorted(files):
                target = root / name
                if target.is_symlink() or (target.exists() and not target.is_file()):
                    raise UpdateError(f"A file the update replaces isn't a plain file: {name[:80]}")
                if not _inside(root, target):
                    raise UpdateError(f"An update folder leads outside Foldmate: {name[:80]}")
                if target.exists():
                    (backup / name).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(target, backup / name)
                    record["replaced"].append(name)
                else:
                    record["added"].append(name)
            _write_atomic(journal, json.dumps(record))  # From here, a crash is undone at start.
            for name in sorted(files):
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                temporary = target.with_name(target.name + ".foldmate-update")
                shutil.copyfile(unpacked / name, temporary)
                os.replace(temporary, target)
                if sha256_of(target) != files[name]:
                    raise UpdateError(f"A written file didn't verify: {name[:80]}")
    except BaseException as error:  # Even an interrupt: put everything back first.
        failed = _roll_back(root, record) if journal.exists() else []
        if not failed:
            journal.unlink(missing_ok=True)
        if isinstance(error, UpdateError):
            reason = str(error)
        elif isinstance(error, OSError):
            reason = "A file couldn't be read or written"
        else:
            reason = "The update couldn't be installed"
        message = partial_message(failed) if failed else reason + ". Nothing was changed."
        outcome = _result(home, {"ok": False, "version": version, "error": message})
        if not isinstance(error, Exception):
            raise
        return outcome
    installed = {
        "version": version,
        "previous": current,
        "backup": record["backup"],
        "replaced": record["replaced"],
        "added": record["added"],
    }
    _write_atomic(folder / "installed.json", json.dumps(installed))
    journal.unlink(missing_ok=True)
    return _result(
        home,
        {
            "ok": True,
            "version": version,
            "replaced": len(record["replaced"]),
            "added": len(record["added"]),
            "backup": record["backup"],
            "applied": time.time(),
        },
    )


def undo_install(root: Path, home: Path) -> dict[str, Any] | None:
    """Put the previous version back after the updated one failed to start (bot_shell/launch.py).
    Only the latest install, once; its backup holds what it replaced."""
    folder = home / "updates"
    record_file = folder / "installed.json"
    if not record_file.is_file():
        return None
    with _install_lock(folder) as mine:
        if not mine:
            return None
        try:
            record = json.loads(record_file.read_text(encoding="utf-8"))
            if not isinstance(record, dict):
                raise ValueError
        except (OSError, ValueError):
            record_file.unlink(missing_ok=True)
            return None
        _write_atomic(folder / "applying.json", json.dumps(record))
        failed = _roll_back(root, record)
        if not failed:
            (folder / "applying.json").unlink(missing_ok=True)
        record_file.unlink(missing_ok=True)
        message = (
            partial_message(failed)
            if failed
            else f"Foldmate didn't start after updating to {record.get('version')}, "
            f"so {record.get('previous')} was put back."
        )
        return _result(home, {"ok": False, "version": record.get("version"), "error": message})


def engine_state(release: str) -> tuple[bool, bool]:
    """(the installer must handle the engine: a payload for ``release`` still waits to be
    imported, or the engine holds neither every image this version pins nor an earlier engine's
    this version runs until its own are in (1.1.77, engine_update.py); Foldmate's own engine
    is installed here), read from the installer's engine folder (bot_shell/engine_offline.py)."""
    try:
        from bot_shell import engine_offline, engine_payload_pins

        pending = engine_offline.payload_folder(release=release).exists()
        record = engine_offline.installed_record()
        if record is not None and not pending:
            images = record.get("images")
            here = images if isinstance(images, dict) else {}
            pinned = engine_payload_pins.IMAGES
            # Every role's pinned ID recorded, as engine_offline.Offline.current() (334r) and
            # the installer's Check: read it (the joint review of 334, client finding 2).
            pending = not (pinned and all(here.get(i.role) == i.id for i in pinned))
            if pending:  # Its new images are still on their way: the next update's can come the same way.
                pending = engine_offline.earlier() is None
        return pending, record is not None
    except Exception:
        return True, False  # Unknown: no small update, the installer decides.


def _engine_blocked() -> bool:
    """engine_offline.engine_blocked, read from this PC's engine folder; unknown is "no"."""
    try:
        from bot_shell import engine_offline

        return engine_offline.engine_blocked()
    except Exception:
        return False


def _engine_itself() -> bool:
    """Foldmate's own engine is the one in use here, and what its setup still lacks comes by itself (engine_fetch, 1.1.77):
    no update has to be the full installer for it. Not with Docker Desktop, which only the installer's step replaces."""
    try:
        from bot_shell import container_engine, engine_payload_pins

        return container_engine.chosen() == "foldmate" and bool(engine_payload_pins.PIECES)
    except Exception:
        return False


def selected_release() -> str | None:
    """The release_id this installed Foldmate runs (its version selection), or None."""
    try:
        from bot_shell.desktop_install import Installation

        selection = Installation().selection()
    except Exception:
        return None
    return None if selection is None else str(selection["current"])


def _staged_ok(release_id: str) -> bool:
    """The staged version (releases\\<id16>) still matches the stamp its prepare wrote (W554)."""
    try:
        from bot_shell import desktop_delta  # The installation small updates are prepared in.

        installation = desktop_delta.Installation()
        found = installation.prepared_match(installation.releases / release_id[:16])
    except Exception:
        return False
    return found is not None and found.get("release_id") == release_id


READY = "ready.json"  # A prepared small update, kept across a host restart (W554).
# Why an update takes the full installer (W554; the sheet says it before the download, and
# last-result.json records it): the codes updates.js knows.
REASONS = (
    "relay",  # The Tor relay channel serves only the installer.
    "no_delta",  # No small update from the version this PC runs.
    "engine_pending",  # The engine's own files still wait for the installer (the page says only "the full update").
    "no_engine",  # No Foldmate engine here (Docker Desktop, or none).
    "small_failed",  # The small update couldn't be used.
)


class Updater:
    """The update state the UI shows: nothing, available, downloading, ready, or an error."""

    def __init__(
        self,
        root: Path,
        home: Path,
        current: str = RELEASE,
        *,
        packaged: bool = PACKAGED,
        release_id: Callable[[], str | None] | None = None,
        setup: Path | None = None,
        engine: Callable[[str], tuple[bool, bool]] | None = None,
        blocked: Callable[[], bool] | None = None,
        itself: Callable[[], bool] | None = None,
        staged_ok: Callable[[str], bool] | None = None,
        track: Callable[[], str] | None = None,
    ) -> None:
        self.root, self.home, self.current, self.packaged = root, home, current, packaged
        self.state: dict[str, Any] = {"state": "idle"}
        self.manifest: dict[str, Any] | None = None
        self.signed: tuple[bytes, bytes] | None = None  # The manifest's exact bytes and signature.
        self.ready_installer: dict[str, Any] | None = None  # Downloaded and verified.
        # Small updates (batch 334): the delta chosen for the version this PC runs, and once it's
        # assembled and staged, what "Restart to update" applies.
        self.release_id = release_id or selected_release
        self.engine = engine or engine_state
        # The installer said this PC can never have Foldmate's engine (review 391): this PC's own
        # record, unless a caller answers for the engine itself (a test's), then theirs.
        self.blocked = blocked or (_engine_blocked if engine is None else (lambda: False))
        self.itself = itself or (_engine_itself if engine is None else (lambda: False))
        self.setup = setup or Path(sys.executable).with_name("LocalBotSetup.exe")
        self.delta: dict[str, Any] | None = None
        self.ready_delta: dict[str, Any] | None = None
        # Why the full installer when it is (W554: said before the download), and whether a
        # small update already failed for this offer (then only the full one, asked first).
        self.reason: str | None = None
        self.small_failed = False
        # A staged small update still matches the stamp its prepare wrote (W554's ready.json);
        # None: this PC's own installation (launch_check.matches).
        self.staged_ok = staged_ok or _staged_ok
        # The channel the person chose: "stable" or "beta" (web.py reads the setting). A PC
        # without a setting gets Stable.
        self.track = track or (lambda: "stable")
        # A download in progress: set to stop it; set by it once it has stopped (325).
        self._cancel: asyncio.Event | None = None
        self._stopped: asyncio.Event | None = None
        # 1.1.34: the installer this host started and hasn't seen end (never a second one beside it), and
        # "Restart when the work finishes" (updates_web's wait).
        self.installing: Any = None
        self.waiting = False
        # 1.1.77: the last "Restart to update" that left this version running, read once at the start.
        self.failed_install: dict[str, Any] | None = None
        self.small_failed_for: str | None = None  # The version whose small update already failed at a restart.
        if packaged:
            self._read_failed_install()
            self._tidy_installers()
            with contextlib.suppress(Exception):
                self._restore_ready()

    def _tidy_installers(self) -> None:
        """An installer that has done its job (its version is this one, or older) is removed,
        including one named Origami-Setup (before the rename, 2026-10-05)."""
        folder = self.home / "updates"
        if not folder.is_dir():
            return
        for path in folder.iterdir():
            # Installers, and small updates' deltas (batch 334), of date or number versions.
            match = re.fullmatch(
                rf"(?:(?:Foldmate|Origami)-Setup-({VERSION.pattern})\.exe"
                rf"|foldmate-({VERSION.pattern})-from-[0-9a-f]{{16}}\.delta)(?:\.part)?",
                path.name,
            )
            if not match or path.is_symlink() or not path.is_file():
                continue
            try:
                done = version_key(match[1] or match[2]) <= version_key(self.current)
            except UpdateError:
                continue
            if done or path.name.endswith(".part"):
                path.unlink(missing_ok=True)

    def _last_result(self) -> Any:
        try:
            return json.loads((self.home / "updates" / "last-result.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _read_failed_install(self) -> None:
        """1.1.77: whether the last "Restart to update" failed, so this older version opened again. The page says it
        once, and an offer whose small update failed takes the full installer (before, the same restart was offered
        again without a word, every time). A person who kept working leaves no such record."""
        result = self._last_result()
        if not isinstance(result, dict):
            return
        version, how = result.get("version"), result.get("how")
        try:
            if version_key(version) <= version_key(self.current):
                if version == self.current and result.get("ok") is not True:
                    # The installer's record, closed by the version it installed: going back to an older one
                    # later is then no failed update.
                    with contextlib.suppress(OSError):
                        _result(self.home, result | {"ok": True})
                return
        except UpdateError:
            return
        # The installer closes this host before it can say how it ended: its record stays open (ok None).
        failed = (how == "delta" and result.get("ok") is False) or (how == "installer" and result.get("ok") is None)
        if not failed:
            return
        from bot_shell.desktop_install import PASSING

        # Something else was still running: the downloaded small update is as good as before, and the full installer
        # (0.85 GB or more) would stop at the same thing.
        if (how == "delta" and result.get("error") not in PASSING) or result.get("reason") == "small_failed":
            self.small_failed_for = version
        if result.get("ended") is None:
            at = 0
            with contextlib.suppress(OSError):
                at = int((self.home / "updates" / "last-result.json").stat().st_mtime)
            error = result.get("error")
            self.failed_install = {
                "version": version,
                "how": how,
                "error": error if isinstance(error, str) else None,
                "at": at,
            }

    def view(self) -> dict[str, Any]:
        result = self._last_result()
        shown = {"current": self.current} | self.state
        if self.failed_install is not None:
            shown["failed_install"] = self.failed_install
        if isinstance(result, dict):
            shown["last_install"] = {
                key: result.get(key) for key in ("ok", "version", "error", "applied")
            }
        if self.manifest is not None:
            artifact = self.manifest["installer"] if self.packaged else self.manifest["package"]
            size = (artifact or self.manifest["package"])["size"]
            if self.delta is not None:  # Only the changed files (batch 334).
                size = self.delta["size"] + sum(
                    self.manifest["images"][role]["size"] for role in self.delta["images"]
                )
            shown["update"] = {
                key: self.manifest[key] for key in ("version", "released", "summary", "notes")
            } | {
                "channel": self.manifest.get("channel", "stable"),
                "size": size,
                "app_image": self.manifest["app_image"],
                "small": self.delta is not None,
                # W554: the path and, for the full one, why: said before the download.
                "path": "small" if self.delta is not None else "full" if self.packaged else "package",
                "reason": None if self.delta is not None else self.reason,
                "full_size": (artifact or self.manifest["package"])["size"],
            }
        # An installed Foldmate installs by restarting through its installer; a checkout applies
        # the package the next time it starts (the person quits and opens it).
        shown["restart"] = self.packaged and self.state.get("state") == "ready"
        if self.waiting and self.state.get("state") == "ready":
            shown["waiting"] = True  # It restarts by itself once the running work ends.
        if (
            self.packaged
            and self.state.get("state") == "restarting"
            and self.ready_delta is None
            and self.manifest is not None
        ):
            # W580: while the full update's installer unpacks (61 s in the VM, this window still
            # up), how much of the web engine's payload it has written: 0-100, or None when this
            # update brings none (then the window's shimmer stays). Sizes only.
            with contextlib.suppress(Exception):
                from bot_shell import engine_offline, update_card

                shown["unpacked"] = update_card.payload_percent(
                    engine_offline.payload_folder(release=self.manifest["version"])
                )
        # Which promise the sheet makes: an installed copy keeps the version it had (beside
        # the new one); a checkout backs up each file it replaces (325).
        shown["packaged"] = self.packaged
        from bot_shell import launch_check

        if launch_check.damaged.is_set():  # The background re-hash of this bundle failed.
            shown["integrity"] = "damaged"
        return shown

    def unwanted(self) -> bool:
        """The offer is a beta and the person no longer receives beta updates."""
        return (
            self.manifest is not None
            and self.manifest.get("channel") == "beta"
            and self.track() != "beta"
        )

    async def check(self, *, background: bool = False) -> dict[str, Any]:
        """background: the 12-hour check, which nobody asked for: when it can't reach the channel, an update already
        on offer stays as it was (1.1.77)."""
        if self.unwanted():
            # 1.1.77: dropped before anything is read, so a check that then fails offers no beta either.
            self._forget_offer()
            self.state = {"state": "idle"}
        # The chosen delta changes only with the manifest: a failed re-check (offline at the
        # 12-hour check, lockdown) keeps both, so Download still gets the small update.
        try:
            channel = load_channel(self.root)
            if channel is None:
                self.state, self.manifest, self.delta = {"state": "not_set_up"}, None, None
                return self.view()
            keys = public_keys(channel)
            transport = transport_for(channel)
            track = self.track()
            manifest, raw, signature = await self._newest(transport, keys, track)
        except UpdateError as error:
            # B1159-22: a failed re-check keeps Restart while the update already downloaded is still whole (its offer is unchanged).
            kept = self.state.get("state") == "ready" and (
                (self.ready_installer is not None and await asyncio.to_thread(self._installer_whole, self.ready_installer))
                or (self.ready_delta is not None and await asyncio.to_thread(self.staged_ok, self.ready_delta["to"]))
            )
            if kept or (background and self.state.get("state") == "available"):
                return self.view()
            self.state = {"state": "error", "error": str(error)}
            return self.view()
        if self.manifest is not None and self.manifest["channel"] != manifest["channel"]:
            self._forget_offer()  # Beta's offer, now Stable's: its staged download isn't this one.
        minimum = manifest["minimum_version"]
        if not newer(manifest["version"], self.current):
            # A beta newer than the latest stable: Stable waits for the next stable, never goes back.
            ahead = track == "stable" and version_key(self.current) > version_key(manifest["version"])
            self.state = {"state": "current", "checked": time.time()} | (
                {"ahead": True} if ahead else {}
            )
            self.manifest = None
        elif minimum is not None and version_key(self.current) < version_key(minimum):
            self.state, self.manifest = (
                {"state": "error", "error": "This update needs a newer Foldmate first"},
                None,
            )
        elif self.packaged and manifest["installer"] is None:
            self.state, self.manifest = (
                {
                    "state": "error",
                    "error": "This update has no installer for installed Foldmate yet",
                },
                None,
            )
        else:
            if self.manifest is None or self.manifest["version"] != manifest["version"]:
                self.small_failed = False  # A new offer: its small update gets its own try.
                self._forget_ready()
            self.manifest, self.signed = manifest, (raw, signature)
            self.delta, self.reason = self._choose(channel, manifest)
            checked = {"state": "available", "checked": time.time()}
            self.state = checked
            staged = self.ready_delta
            # H9's review (1.1.46): each read below awaits, and Download takes "available"; a download started meanwhile
            # keeps its own state ("downloading"), never "ready" while it still writes. Only this check's own state moves on.
            if (
                staged is not None
                and self.delta is not None
                and staged["version"] == manifest["version"]
                and staged["to"] == self.delta["to"]
                and await asyncio.to_thread(self.staged_ok, staged["to"])
                and self.state is checked
            ):
                # The same offer's staged small update is still whole: a re-check doesn't un-ready it.
                self.state = {"state": "ready"}
            package = manifest["installer"]
            if self.packaged and self.delta is None and package is not None:
                # 1.1.34: downloaded before (this run or an earlier one) and still whole: ready, nothing fetched.
                if await asyncio.to_thread(self._installer_whole, package) and self.state is checked:
                    self.ready_installer = dict(package)
                    self.state = {"state": "ready"}
        if self.manifest is None:
            self.delta = None
        return self.view()

    async def _newest(
        self, transport: Transport, keys: list[Ed25519PublicKey], track: str
    ) -> tuple[dict[str, Any], bytes, bytes]:
        """The newest signed manifest the track may offer. Stable reads the latest release, which
        must say stable in its signed channel; Beta reads that too, and the beta channel's manifest.
        A lane that can't be read or verified is left out; when no lane holds, its error is raised.
        On a tie the stable manifest wins (it is read first)."""
        found: list[tuple[dict[str, Any], bytes, bytes]] = []
        failure: UpdateError | None = None
        for lane in ("stable", "beta") if track == "beta" else ("stable",):
            name, signature_name = MANIFEST_FILES[lane]
            try:
                if isinstance(transport, FallbackTransport):  # One host for the pair (B1160-14).
                    raw, signature = await transport.pair(name, signature_name, MAX_MANIFEST, MAX_SIGNATURE)
                else:
                    raw = await transport.fetch(name, MAX_MANIFEST)
                    signature = await transport.fetch(signature_name, MAX_SIGNATURE)
                manifest = verify_manifest(raw, signature, keys)
                if lane == "stable" and manifest["channel"] != "stable":
                    raise UpdateError("This update is a beta, which Stable doesn't offer")
                self._seen(manifest["version"], manifest["channel"])
            except UpdateError as error:
                failure = failure or error
                continue
            found.append((manifest, raw, signature))
        if not found:
            raise failure or UpdateError("The update channel has no published release yet")
        return max(found, key=lambda item: version_key(item[0]["version"]))

    def _choose(
        self, channel: dict[str, Any], manifest: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, str | None]:
        """The signed delta from the version this installed Foldmate runs (batch 334), when the
        channel can fetch one (straight from GitHub, or a release folder; never through the Tor
        relay, which serves only the installer's four file shapes). Else None: the installer,
        with why (REASONS)."""
        if self.small_failed or (self.small_failed_for is not None and manifest["version"] == self.small_failed_for):
            return None, "small_failed"
        if not self.packaged:
            return None, None
        if channel["kind"] not in {"direct", "folder", "web"}:
            return None, "relay"
        running = self.release_id()
        entry: dict[str, Any] | None = next(
            (entry for entry in manifest["deltas"] if entry["from"] == running), None
        )
        if entry is None:
            return None, "no_delta"
        pending, installed = self.engine(self.current)
        if not installed and self.itself():
            # Its engine isn't finished, was cut off, or can't be on this PC: it goes on by itself in the new version too.
            # The folder its setup keeps its files in looked like the installer's waiting payload, and every update would
            # have been the full one here (found walking 1.1.76 to 1.1.78, 2026-12-24).
            return entry | {"images": []}, None
        if pending:
            # This release's own web payload still waits: the installer handles both.
            return None, "engine_pending"
        if not installed:
            # No Foldmate engine here (Docker Desktop, or none). Since 0.5 every PC gets it
            # ("Everyone, Docker optional"), and only the installer brings its payload and runs
            # its engine step: a delta would leave a Docker Desktop setup there for good. Not a
            # PC the installer said can never have it (ARM64; review 391): the delta, whose
            # images it couldn't use, rather than the full installer at every update.
            return (entry | {"images": []}, None) if self.blocked() else (None, "no_engine")
        return entry, None

    def _installer_whole(self, package: dict[str, Any]) -> bool:
        """The signed installer is in the updates folder at its signed size and sha256 (read only; a running
        installer's own file reads fine)."""
        path = self.home / "updates" / package["name"]
        try:
            return (
                not path.is_symlink()
                and path.is_file()
                and path.stat().st_size == package["size"]
                and sha256_of(path) == package["sha256"]
            )
        except OSError:
            return False

    def _seen(self, version: str, channel: str = "stable") -> None:
        """The newest signed version this PC has been offered, per channel. An older one offered
        later (a stale mirror, or a relay replaying an old release with a known bug) is refused.
        Each channel keeps its own mark, so Stable never refuses a build because Beta went ahead."""
        path = self.home / "updates" / "seen.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = None
        marks: dict[str, str] = {}
        if isinstance(data, dict):
            for lane in CHANNELS:
                # Before channels (1.1.17 and older) the one mark, "version", was Stable's.
                value = data.get(lane, data.get("version") if lane == "stable" else None)
                try:
                    version_key(value)
                except UpdateError:
                    continue
                marks[lane] = value
        seen = marks.get(channel)
        if seen is not None and version_key(version) < version_key(seen):
            raise UpdateError(
                f"The update channel offered {version} after offering {seen}; it was ignored"
            )
        if seen != version:
            _write_atomic(
                updates_folder(self.home) / "seen.json",
                json.dumps(marks | {channel: version}),
            )

    async def download(self) -> dict[str, Any]:
        manifest, signed = self.manifest, self.signed
        if (
            manifest is None
            or signed is None
            or self.state.get("state") not in {"available", "error"}
        ):
            raise UpdateError("No update is available to download")
        if self.unwanted():  # Beta updates were turned off since it was offered (1.1.77).
            self._forget_offer()
            self.state = {"state": "idle"}
            raise UpdateError("No update is available to download")
        channel = load_channel(self.root)
        if channel is None:
            raise UpdateError("Updates aren't set up for this build")
        transport = transport_for(channel)  # A lockdown refusal leaves the state as it was.
        package = manifest["installer"] if self.packaged else manifest["package"]
        if package is None:
            raise UpdateError("This update has no installer for installed Foldmate yet")
        if self.delta is None and not self.small_failed:
            # Chosen again now (W554): a check that ran while the engine was still importing
            # (90 s after a full install's first start) no longer keeps the installer for 12 h.
            with contextlib.suppress(Exception):
                self.delta, self.reason = self._choose(channel, manifest)
        delta = self.delta
        # Whatever an earlier download readied is for an older offer: only this one may restart
        # (a staged delta must never win over a newer release's installer, batch 334's review).
        self.ready_installer = self.ready_delta = None
        # What to fetch: the installer (a checkout's package), or a small update's delta and any
        # web-engine image it needs (batch 334), each at its signed size and sha256.
        pieces: list[tuple[dict[str, Any], Path]] = [
            (package, updates_folder(self.home) / package["name"])
        ]
        if delta is not None:
            from bot_shell import engine_offline

            payload = engine_offline.payload_folder(release=manifest["version"])
            pieces = [(delta, updates_folder(self.home) / delta["name"])] + [
                (manifest["images"][role], payload / "images" / f"{role}.tar")
                for role in delta["images"]
            ]
        total = sum(item["size"] for item, _ in pieces)
        # The cancel events exist before the existing-installer check too (B1159-21): Cancel stops that check.
        cancel, stopped = self._cancel, self._stopped = asyncio.Event(), asyncio.Event()
        fetched: list[Path] = []  # Complete files, removed again if anything fails.
        partial = pieces[0][1].with_name(pieces[0][1].name + ".part")
        streaming: asyncio.Future[None] | None = None
        # The sheet's progress: the bytes the transport has written, of the signed size (325). Said from the
        # start (1.1.77), so a read or a check during the installer's own check below finds a download.
        state = self.state = {"state": "downloading", "received": 0, "total": total}
        try:
            if self.packaged and delta is None:
                # 1.1.34 (the owner "downloaded the update a few times"): the installer already here and whole is the
                # download; its size and sha256 are checked again, off the event loop (it only reads the file).
                checked = asyncio.ensure_future(asyncio.to_thread(self._installer_whole, package))
                asked = asyncio.ensure_future(cancel.wait())
                try:
                    await asyncio.wait({checked, asked}, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    asked.cancel()
                if not checked.done():  # Cancel Download during the check: nothing is fetched or kept.
                    checked.add_done_callback(lambda task: task.cancelled() or task.exception())
                    self.state = {"state": "available", "checked": time.time(), "note_code": "cancelled"}
                    return self.view()
                if checked.result():
                    self.ready_installer = dict(package)
                    self.state = {"state": "ready"}
                    return self.view()
                with contextlib.suppress(OSError):
                    folder = updates_folder(self.home)
                    folder.mkdir(parents=True, exist_ok=True)
                    if shutil.disk_usage(folder).free < total + ROOM_MARGIN:
                        # Said before 0.85 GB is fetched, not after (a small update says its own, DeltaNoRoom).
                        self.state = {"state": "error", "error": NO_ROOM}
                        return self.view()
            offset = 0
            for item, target in pieces:
                target.parent.mkdir(parents=True, exist_ok=True)
                partial = target.with_name(target.name + ".part")

                def progress(written: int, offset: int = offset, size: int = item["size"]) -> None:
                    state["received"] = offset + min(written, size)

                streaming = asyncio.ensure_future(
                    transport.stream(item["name"], partial, item["size"], progress)
                )
                asked = asyncio.ensure_future(cancel.wait())
                try:
                    await asyncio.wait({streaming, asked}, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    asked.cancel()
                if not streaming.done():
                    # "Cancel download": stopped now, even mid-chunk on a stalled stream. The
                    # transport's stream closes first (the relay's slot is freed), then the file goes.
                    streaming.cancel()
                    # Whatever the dying stream says on its way out (an httpx close error too).
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await streaming
                    partial.unlink(missing_ok=True)
                    _discard(fetched)
                    _tidy_payloads(pieces, delta)
                    self.state = {
                        "state": "available",
                        "checked": time.time(),
                        "note_code": "cancelled",
                    }
                    return self.view()
                streaming.result()
                if partial.stat().st_size != item["size"]:
                    raise (DeltaError if delta is not None else UpdateError)(
                        "The update downloaded with an unexpected size; it was removed"
                    )
                try:
                    os.replace(partial, target)
                except PermissionError:
                    # The file is held open: an installer from an earlier try still runs from it. If it is this
                    # same signed installer, it is the download; else say so (never "couldn't be saved").
                    if not (
                        self.packaged
                        and delta is None
                        and await asyncio.to_thread(self._installer_whole, item)
                    ):
                        raise UpdateError(IN_USE) from None
                    partial.unlink(missing_ok=True)
                fetched.append(target)
                if delta is not None and sha256_of(target) != item["sha256"]:
                    raise DeltaError("The small update doesn't match its signature; it was removed")
                offset += item["size"]
            target = pieces[0][1]
            if delta is not None:
                # Assembled beside the running version, verified, stamped and startup-checked,
                # off the event loop (about 30 s); nothing is selected until "Restart to update".
                # The sheet shows each phase's count (W554: before, a still "100%").
                from bot_shell import desktop_delta

                def preparing(phase: str, done: int, of: int) -> None:
                    self.state = {"state": "preparing", "phase": phase, "done": done, "total": of}

                preparing("assemble", 0, 0)
                await asyncio.to_thread(
                    desktop_delta.prepare, target, delta["from"], delta["to"], None, preparing
                )
                target.unlink(missing_ok=True)  # Used up: the new version is staged.
                self.ready_delta = {"to": delta["to"], "version": manifest["version"]}
                with contextlib.suppress(OSError):
                    self._keep_ready(delta, *signed)
            elif self.packaged:
                if sha256_of(target) != package["sha256"]:
                    raise UpdateError(
                        "The downloaded installer doesn't match its signature; it was removed"
                    )
                self.ready_installer = dict(package)
            else:
                schedule(self.home, manifest, target, *signed)
        except Exception as error:
            # A small update's own steps fail in any way (a malformed but signed delta raises
            # whatever its reader raises); the installer path only knows these two.
            if delta is None and not isinstance(error, UpdateError | OSError):
                raise
            with contextlib.suppress(OSError):
                partial.unlink(missing_ok=True)
            _discard(fetched)
            _tidy_payloads(pieces, delta)
            if isinstance(error, UpdateError):
                message = str(error)
            elif isinstance(error, OSError):
                message = save_failure(error)
            else:
                message = "The small update couldn't be used"
            if delta is not None and not isinstance(error, UpdateUnreachable | DeltaNoRoom):
                # Its bytes, its asset or its assembly failed (a missing or re-uploaded file
                # included): the next Download gets the full installer (batch 334). Only an
                # unreachable host or lockdown keeps the small update for a retry. The sheet
                # asks first, with the full update's size (W554).
                self.delta, self.small_failed, self.reason = None, True, "small_failed"
                message = f"{message.rstrip('.')}. Download gets the full update instead."
            self.state = {"state": "error", "error": message}
            return self.view()
        except asyncio.CancelledError:
            # This request itself was cancelled (Foldmate is stopping). The stream may still hold
            # the .part open (Windows refuses to remove it then); a packaged start tidies it.
            if streaming is not None:
                streaming.cancel()
            with contextlib.suppress(OSError):
                partial.unlink(missing_ok=True)
            self.state = {"state": "available", "checked": time.time()}
            raise
        finally:
            self._cancel = self._stopped = None
            stopped.set()
        self.state = {"state": "ready"}
        return self.view()

    async def cancel(self) -> dict[str, Any]:
        """The sheet's Cancel download: the transfer stops at once and its partial file is
        removed; the update stays available to download again. With nothing downloading,
        nothing changes."""
        cancel, stopped = self._cancel, self._stopped
        if cancel is not None and stopped is not None:
            cancel.set()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stopped.wait(), CANCEL_WAIT)
        return self.view()

    # ---- a prepared small update across a host restart (W554) -----------------------------------
    def _keep_ready(self, delta: dict[str, Any], raw: bytes, signature: bytes) -> None:
        _write_atomic(
            updates_folder(self.home) / READY,
            json.dumps(
                {
                    "format": 1,
                    "from": delta["from"],
                    "to": delta["to"],
                    "manifest": base64.b64encode(raw).decode("ascii"),
                    "signature": signature.decode("ascii").strip(),
                }
            ),
        )

    def _forget_ready(self) -> None:
        with contextlib.suppress(OSError):
            (self.home / "updates" / READY).unlink(missing_ok=True)

    def _forget_offer(self) -> None:
        """Drops the offer and its staged download: on a change of channel, so the other
        channel's package is never applied."""
        self._forget_ready()
        self.manifest = self.signed = self.delta = None
        self.ready_installer = self.ready_delta = None
        self.reason, self.small_failed = None, False

    def _ready_record(self) -> tuple[dict[str, Any], bytes, bytes, dict[str, Any]] | None:
        """ready.json, trusted for nothing on its own: the shipped key must sign its manifest,
        which must still be newer and name exactly this delta from the version running now, and
        the staged folder must still match the stamp its prepare wrote."""
        path = self.home / "updates" / READY
        try:
            if path.is_symlink() or path.stat().st_size > MAX_MANIFEST * 2:
                return None
            record = json.loads(path.read_bytes())
            channel = load_channel(self.root)
            if not isinstance(record, dict) or record.get("format") != 1 or channel is None:
                return None
            raw = base64.b64decode(str(record.get("manifest", "")), validate=True)
            signature = str(record.get("signature", "")).encode()
            manifest = verify_manifest(raw, signature, public_keys(channel))
        except (OSError, ValueError, UpdateError):
            return None
        entry = next(
            (
                entry
                for entry in manifest["deltas"]
                if entry["from"] == record.get("from") and entry["to"] == record.get("to")
            ),
            None,
        )
        if (
            entry is None
            or not newer(manifest["version"], self.current)
            or (manifest["channel"] == "beta" and self.track() != "beta")
            or entry["from"] != self.release_id()
            or not self.staged_ok(entry["to"])
        ):
            return None
        return manifest, raw, signature, entry

    def _restore_ready(self) -> None:
        found = self._ready_record()
        if found is None:
            self._forget_ready()
            return
        manifest, raw, signature, entry = found
        if manifest["version"] == self.small_failed_for:
            # 1.1.77: the restart into it failed: the full installer is offered instead, not the same restart again.
            self._forget_ready()
            if manifest["installer"] is not None:
                self.manifest, self.signed = manifest, (raw, signature)
                self.reason, self.small_failed = "small_failed", True
                self.state = {"state": "available"}
            return
        self.manifest, self.signed, self.delta = manifest, (raw, signature), entry
        self.reason = None
        self.ready_delta = {"to": entry["to"], "version": manifest["version"]}
        self.state = {"state": "ready"}

    def restart(self, spawn: Callable[..., Any] = subprocess.Popen) -> dict[str, Any]:
        """ "Restart to update" in an installed Foldmate: the verified installer, checked again,
        starts detached and silent. It closes Foldmate through the quit signal (asking first only
        if work is running), installs the new version and opens Foldmate again."""
        if self.packaged and self.state.get("state") == "ready" and self.ready_delta is not None:
            if (self.home / "updates" / READY).exists() and self._ready_record() is None:
                # Its signed record or its staged files changed since the download (W554).
                self._forget_ready()
                self.state, self.ready_delta = {"state": "available", "checked": time.time()}, None
                raise UpdateError("The downloaded update changed; download the update again")
            return self._apply_delta(spawn)
        self.waiting = False
        running = self.installing
        if running is not None and getattr(running, "poll", lambda: 0)() is None:
            # 1.1.34: the installer from the last click still runs; a second one beside it would hold the same
            # file and fight over the same install.
            self.state = {"state": "restarting"}
            return self.view()
        installer = self.ready_installer
        if not self.packaged or self.state.get("state") != "ready" or installer is None:
            raise UpdateError("No update is ready to install")
        path = self.home / "updates" / installer["name"]
        try:
            whole = not path.is_symlink() and sha256_of(path) == installer["sha256"]
            gone = None if whole else "The downloaded installer changed; download the update again"
        except OSError:
            gone = "The downloaded installer is missing; download the update again"
        if gone is not None:
            # 1.1.77: no longer ready, so the sheet offers Download again (as for a small update above).
            self.state, self.ready_installer = {"state": "available", "checked": time.time()}, None
            raise UpdateError(gone)
        try:
            process = spawn(
                [str(path), *INSTALLER_ARGS],
                cwd=path.parent,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                **detached(),
            )
        except OSError:
            raise UpdateError("The installer couldn't be started; nothing was changed") from None
        with contextlib.suppress(Exception):
            # The path and why, before the installer closes this host (W554; no private data).
            _result(
                self.home,
                {
                    "ok": None,
                    "version": self.manifest["version"] if self.manifest else None,
                    "how": "installer",
                    "reason": self.reason,
                    "started": time.time(),
                },
            )
        if process is not None and getattr(process, "pid", None) and self.setup.is_file():
            # The "Updating Foldmate" card beside it (update_card.installer_main): the installer
            # itself shows no window.
            with contextlib.suppress(OSError):
                spawn(
                    [
                        str(self.setup),
                        "--update-card",
                        self.manifest["version"] if self.manifest else "",
                        str(process.pid),
                    ],
                    cwd=self.setup.parent,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    close_fds=True,
                    **detached(),
                )
        self.state = {"state": "restarting"}
        self.installing = process
        view = self.view()  # Before the watcher can change it.
        if process is not None:
            # A successful update closes this host before the installer ends, so this watcher
            # only ever answers an installer that stopped without closing Foldmate: the person
            # chose to keep working, or the install failed. "Restart to update" works again.
            threading.Thread(
                target=self._installer_ended, args=(process,), name="foldmate-update", daemon=True
            ).start()
        return view

    def _apply_delta(self, spawn: Callable[..., Any]) -> dict[str, Any]:
        """A staged small update (batch 334): the running version's own LocalBotSetup.exe
        --apply-update closes Foldmate through the quit signal (asking first if work runs),
        selects the staged version and opens it; on failure the old one opens again."""
        ready = self.ready_delta
        if ready is None:
            raise UpdateError("No update is ready to install")
        try:
            process = spawn(
                [str(self.setup), "--apply-update", ready["to"], ready["version"]],
                cwd=self.setup.parent,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                **detached(),
            )
        except OSError:
            raise UpdateError("The update couldn't be started; nothing was changed") from None
        self.state = {"state": "restarting"}
        view = self.view()  # Before the watcher can change it.
        if process is not None:
            threading.Thread(
                target=self._installer_ended, args=(process,), name="foldmate-update", daemon=True
            ).start()
        return view

    def _installer_ended(self, process: Any) -> None:
        with contextlib.suppress(Exception):  # Whatever happened to it, Foldmate still runs.
            process.wait()
        if self.installing is process:
            # 1.1.77: this host outlived its installer and the page says so (the note below): the next start doesn't
            # say it again. Written first: "ready" follows the end of the installing at once.
            with contextlib.suppress(Exception):
                result = self._last_result()
                if isinstance(result, dict) and result.get("how") == "installer" and result.get("ok") is None:
                    _result(self.home, result | {"ended": time.time()})
            self.installing = None
        if self.state.get("state") == "restarting":
            self.state = {
                "state": "ready",
                "note_code": "not_installed",  # The page shows its own translation (updates.js).
                "note": "The update wasn't installed and Foldmate kept running. "
                "Choose Restart to update again when you're ready.",
            }
