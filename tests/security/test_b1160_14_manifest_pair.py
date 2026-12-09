"""B1160-14 (1.1.61): a manifest and its signature are read from ONE host. When the download server has the manifest but
not its signature, GitHub is asked for the pair (never the server's manifest with GitHub's signature), and the message
says what was asked. Refusals stay as they were. Synthetic HTTP only (the Hosts fixture of test_update_web_1160)."""

from __future__ import annotations

import base64
import json
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bot_shell import lockdown, updates
from tests.security.test_update_web_1160 import Hosts, ok, run


@pytest.fixture(autouse=True)
def no_lockdown():
    lockdown._active = False
    yield
    lockdown._active = False  # Process-wide state: never leak into another test.


def signed(key, released="2026-11-24"):
    """A manifest the release key signed, and its signature as the release folder writes it."""
    manifest = {
        "format": updates.FORMAT,
        "product": updates.PRODUCT,
        "version": "1.1.61",
        "released": released,
        "summary": "Fixture release.",
        "package": {"name": "foldmate-1.1.61.zip", "size": 100, "sha256": "a" * 64},
    }
    raw = json.dumps(manifest, sort_keys=True).encode()
    return raw, base64.b64encode(key.sign(raw))


def newest(hosts, key):
    """The Updater's own read of the stable lane (its signature check included), over the Hosts fixture's bridge."""
    updater = SimpleNamespace(_seen=lambda *args: None)
    return run(updates.Updater._newest(updater, hosts.bridge(), [key.public_key()], "stable"))


def test_a_server_manifest_without_its_signature_is_replaced_by_githubs_whole_pair():
    key = Ed25519PrivateKey.generate()
    hub_raw, hub_sig = signed(key, released="2026-11-23")
    server_raw, _ = signed(key)
    hosts = Hosts(
        web={"stable/manifest.json": ok(server_raw)},  # The server has the manifest, not its signature.
        hub={"latest/download/manifest.json": ok(hub_raw), "latest/download/manifest.json.sig": ok(hub_sig)},
    )
    manifest, raw, signature = newest(hosts, key)
    assert (raw, signature) == (hub_raw, hub_sig) and manifest["released"] == "2026-11-23"
    assert hosts.asked("github.com")


def test_a_complete_server_pair_is_used_and_github_is_not_asked():
    key = Ed25519PrivateKey.generate()
    server_raw, server_sig = signed(key)
    hub_raw, hub_sig = signed(key, released="2026-11-23")
    hosts = Hosts(
        web={"stable/manifest.json": ok(server_raw), "stable/manifest.json.sig": ok(server_sig)},
        hub={"latest/download/manifest.json": ok(hub_raw), "latest/download/manifest.json.sig": ok(hub_sig)},
    )
    assert newest(hosts, key)[1] == server_raw
    assert not hosts.asked("github.com")


def test_when_neither_host_has_the_pair_the_words_are_true_because_github_was_asked():
    key = Ed25519PrivateKey.generate()
    server_raw, _ = signed(key)
    hosts = Hosts(web={"stable/manifest.json": ok(server_raw)}, hub={})
    with pytest.raises(updates.UpdateMissing, match="Neither Foldmate.*nor GitHub"):
        newest(hosts, key)
    assert hosts.asked("github.com")


def test_a_github_signature_is_never_read_with_the_servers_manifest():
    key = Ed25519PrivateKey.generate()
    server_raw, _ = signed(key)  # The server's manifest is valid, but its signature is missing.
    _, hub_sig = signed(key, released="2026-11-23")  # GitHub offers only a signature, and no manifest.
    hosts = Hosts(web={"stable/manifest.json": ok(server_raw)}, hub={"latest/download/manifest.json.sig": ok(hub_sig)})
    # A mixed pair would fail verification (a different error). The honest outcome is that no host has the pair.
    with pytest.raises(updates.UpdateMissing, match="Neither Foldmate.*nor GitHub"):
        newest(hosts, key)
    assert hosts.asked("github.com")
    assert not [url for url in hosts.asked("github.com") if url.endswith(".sig")]  # Its manifest was missing first.


def test_an_unreachable_server_signature_still_ends_there_and_github_is_not_asked():
    key = Ed25519PrivateKey.generate()
    server_raw, _ = signed(key)
    hub_raw, hub_sig = signed(key, released="2026-11-23")
    hosts = Hosts(
        web={"stable/manifest.json": ok(server_raw), "stable/manifest.json.sig": httpx.ConnectError("synthetic")},
        hub={"latest/download/manifest.json": ok(hub_raw), "latest/download/manifest.json.sig": ok(hub_sig)},
    )
    with pytest.raises(updates.UpdateUnreachable):
        newest(hosts, key)
    assert not hosts.asked("github.com")


def test_a_signature_that_does_not_verify_is_refused_without_asking_github():
    key, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    server_raw, _ = signed(key)
    _, forged_sig = signed(other)
    hosts = Hosts(
        web={"stable/manifest.json": ok(server_raw), "stable/manifest.json.sig": ok(forged_sig)},
        hub={"latest/download/manifest.json": ok(server_raw), "latest/download/manifest.json.sig": ok(forged_sig)},
    )
    with pytest.raises(updates.UpdateError, match="isn't signed by Foldmate's release key"):
        newest(hosts, key)
    assert not hosts.asked("github.com")
