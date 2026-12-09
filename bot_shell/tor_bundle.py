"""The Tor Expert Bundle for the phone's private link (2026-10-02).

Fetched once, on the person's first "turn on" in Phone access, directly over HTTPS from the Tor
Project's servers (the user's choice), and installed only if it matches the pins below. The
pins were taken from the Tor Project's GPG-signed checksum list (sha256sums-signed-build.txt),
whose signature the lead verified with the Tor Browser Developers key (primary fingerprint
EF6E 286D DA85 EA2A 4BA7 DE68 4E2C 6E87 9329 8290) before downloading the archive and hashing
its files. Only tor.exe is kept (private_link.install); the archive is deleted afterwards. No
redirect is followed and nothing else is ever fetched.

The distribution server prunes superseded releases (a 404, or perhaps a redirect), so any
answer but 200 there tries the Tor Project's permanent archive of the same file once (same pins,
and its Location is never followed either). Local-only lockdown refuses the
download before it starts and stops one in progress at its next chunk.

Moving to a newer Tor: fetch the new release's sha256sums-signed-build.txt and its .asc, verify
the signature with the key above, download the Windows x86-64 Expert Bundle, check it against
the signed list, hash its tor/tor.exe, then change VERSION, SIZE and SHA256 here and TOR_FILES
in private_link.py together. After that Foldmate update, installed() is False for the old
tor.exe, so the next "turn on" fetches the new one.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import re
import secrets
import shutil
from collections.abc import Callable
from pathlib import Path

import httpx

from bot_shell import lockdown, private_link

VERSION = "16.0.1"
NAME = f"tor-expert-bundle-windows-x86_64-{VERSION}.tar.gz"
URL = f"https://dist.torproject.org/torbrowser/{VERSION}/{NAME}"
ARCHIVE_URL = f"https://archive.torproject.org/tor-package-archive/torbrowser/{VERSION}/{NAME}"
URLS = (URL, ARCHIVE_URL)  # The second only when the first doesn't answer 200.
SIZE = 23_767_908
SHA256 = "9eed3c3ff1fe43df034ce360196c9ec95472560d77ff55614d0cd5120edea27b"
FILES = private_link.TOR_FILES  # One pin, in private_link.
TIMEOUT = httpx.Timeout(120, connect=20)
DOWNLOAD = re.compile(r"tor-bundle\.[0-9a-f]{8}\.download")


def installed(tor: Path) -> bool:
    """The pinned tor.exe is in place (checked in full before every launch anyway)."""
    try:
        private_link.verified_tor(tor, FILES)
    except OSError:
        return False
    return True


def sweep(tor: Path) -> None:
    """Leftovers of an interrupted download or install beside ``tor`` (a partial archive, or
    private_link.install's staged or retired folder). Run under the caller's switching lock."""
    if not tor.parent.is_dir():
        return
    staged = re.compile(re.escape(tor.name) + r"\.[0-9a-f]{8}\.(?:new|old)")
    for child in tor.parent.iterdir():
        if child.is_symlink():
            continue
        if DOWNLOAD.fullmatch(child.name) and child.is_file():
            with contextlib.suppress(OSError):
                child.unlink()
        elif staged.fullmatch(child.name) and child.is_dir():
            shutil.rmtree(child, ignore_errors=True)


async def fetch(
    tor: Path,
    *,
    client: Callable[[], httpx.AsyncClient] | None = None,
    progress: Callable[[int], None] | None = None,
) -> Path:
    """Download the pinned archive beside ``tor`` and install its pinned tor.exe into ``tor``.
    Raises private_link.LinkError (an OSError) on any mismatch; nothing is installed then."""
    lockdown.refuse("downloads")  # Local-only lockdown: nothing is fetched.
    tor.parent.mkdir(parents=True, exist_ok=True)
    sweep(tor)
    archive = tor.parent / f"tor-bundle.{secrets.token_hex(4)}.download"
    make = client or (lambda: httpx.AsyncClient(trust_env=False, timeout=TIMEOUT))
    try:
        async with make() as http:
            for url in URLS:
                digest, size = hashlib.sha256(), 0
                async with http.stream("GET", url, follow_redirects=False) as response:
                    if response.status_code != 200 and url != URLS[-1]:
                        continue  # Pruned or unavailable there: the permanent archive.
                    if response.status_code != 200:
                        raise private_link.LinkError(
                            f"The Tor download wasn't available (HTTP {response.status_code}); "
                            "nothing was installed."
                        )
                    with archive.open("xb") as out:
                        async for chunk in response.aiter_bytes():
                            lockdown.refuse("downloads")  # Lockdown came on: stop here.
                            size += len(chunk)
                            if size > SIZE:
                                raise private_link.LinkError(
                                    "The Tor download is larger than its pinned size; "
                                    "nothing was installed."
                                )
                            digest.update(chunk)
                            out.write(chunk)
                            if progress is not None:
                                progress(size * 100 // SIZE)
                break
        if size != SIZE or digest.hexdigest() != SHA256:
            raise private_link.LinkError(
                "The Tor download doesn't match its pinned size and SHA-256; nothing was installed."
            )
        # Unpacking and hashing take about half a second: off the event loop.
        return await asyncio.to_thread(private_link.install, archive, SIZE, SHA256, FILES, tor)
    except httpx.HTTPError:
        raise private_link.LinkError(
            "Tor couldn't be downloaded. Check the connection and try again; nothing was installed."
        ) from None
    finally:
        with contextlib.suppress(OSError):
            archive.unlink()
