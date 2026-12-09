"""B1161-22 (1.1.62): a 503 for the download server's signature is checked like a 404: the backup host is asked for the
pair. A connection error on the signature still ends there (test_b1160_14_manifest_pair.py keeps that control).
Synthetic HTTP only (the Hosts fixture of test_update_web_1160): no fetch, no install, no real release server."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bot_shell import lockdown, updates
from tests.security.test_b1160_14_manifest_pair import newest, signed
from tests.security.test_update_web_1160 import Hosts, ok


@pytest.fixture(autouse=True)
def no_lockdown():
    lockdown._active = False
    yield
    lockdown._active = False  # Process-wide state: never leak into another test.


def test_a_503_for_the_primary_signature_asks_the_backup_for_the_pair():
    key = Ed25519PrivateKey.generate()
    primary_raw, _ = signed(key)
    backup_raw, backup_sig = signed(key, released="2026-11-23")
    hosts = Hosts(
        web={"stable/manifest.json": ok(primary_raw), "stable/manifest.json.sig": (503, b"", {})},
        hub={"latest/download/manifest.json": ok(backup_raw), "latest/download/manifest.json.sig": ok(backup_sig)},
    )
    manifest, raw, signature = newest(hosts, key)
    assert (raw, signature) == (backup_raw, backup_sig)
    assert manifest["released"] == "2026-11-23"
    assert len(hosts.asked("github.com")) == 2


def test_a_503_for_the_primary_signature_with_no_backup_release_still_says_the_host_was_unreachable():
    key = Ed25519PrivateKey.generate()
    primary_raw, _ = signed(key)
    hosts = Hosts(
        web={"stable/manifest.json": ok(primary_raw), "stable/manifest.json.sig": (503, b"", {})},
        hub={},  # The backup answers 404 for its manifest.
    )
    with pytest.raises(updates.UpdateUnreachable, match="couldn't reach its download server or GitHub"):
        newest(hosts, key)
    assert hosts.asked("github.com")


def test_a_connection_error_for_the_primary_signature_still_skips_the_backup():
    import httpx

    key = Ed25519PrivateKey.generate()
    primary_raw, _ = signed(key)
    backup_raw, backup_sig = signed(key, released="2026-11-23")
    hosts = Hosts(
        web={"stable/manifest.json": ok(primary_raw), "stable/manifest.json.sig": httpx.ConnectError("synthetic")},
        hub={"latest/download/manifest.json": ok(backup_raw), "latest/download/manifest.json.sig": ok(backup_sig)},
    )
    with pytest.raises(updates.UpdateUnreachable):
        newest(hosts, key)
    assert not hosts.asked("github.com")
