"""More ways to open the Wallet, wired in (1.2 chunk two; the owner, 2026-11-12: "Yes to recovery key ... and yes
windows hello"), as reworked after the independent security review of 1821631:

- The recovery key: a slot in wallet.slots (wallet_slots.py), made with the passphrase typed in that request; a
  recovery unlock leads only to a new passphrase, and that reset rotates the Wallet's key K and its file id in one
  write, so the used key, an old wallet.slots and an old header open nothing.
- Windows Hello: a quick unlock while Foldmate is running. wallet.slots holds only its public key and credential
  name; after the passphrase was typed, an idle lock keeps K in memory protected for this process only, and a Hello
  signature over a fresh challenge, verified against the public key, releases it. Lock now, lockdown, a passphrase
  change, Hello off, three failures, HELLO_HOLD and a restart all end it.

Synthetic passphrases, a fake DPAPI, a fake process-memory protection, a fake clock and a scripted Hello provider
with a real RSA key (so every verification is real) only: no test here runs Windows Hello, PowerShell, the real
DPAPI, the real profile or the network."""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
import shutil
import sys

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell import (
    backup_format,
    lockdown,
    profile_storage,
    release_manifest,
    wallet,
    wallet_hello,
    wallet_memory,
    wallet_session,
    wallet_slots,
    wallet_web,
)
from bot_shell.secure_store import EncryptedStore
from bot_shell.store import StateError
from bot_shell.wallet import Wallet, WalletError, WalletLocked, WalletPhraseNeeded, WalletRecovering
from bot_shell.web import ORIGIN, create_app
from tests.security import test_wallet_tools_w4 as w4
from tests.security.test_wallet_tools_w4 import (
    host,  # noqa: F401 -- the tools' host, as a fixture here
)

PHRASE = "synthetic wallet phrase 2026"
NEW = "brand new synthetic phrase 2026"
WRONG = "wrong synthetic phrase 2026"
PW = "Canary-Passw0rd-7Qz"
USER = "canary.user.7Qz"
_CIPHER = AESGCM(AESGCM.generate_key(bit_length=256))
_PAD = secrets.token_bytes(32)


def fake_protect(data: bytes, *, decrypt: bool = False) -> bytes:
    """Stands in for DPAPI: authenticated, never the plain bytes on disk."""
    if decrypt:
        return _CIPHER.decrypt(data[:12], data[12:], b"signin-c2")
    nonce = secrets.token_bytes(12)
    return nonce + _CIPHER.encrypt(nonce, data, b"signin-c2")


class FakeMemory:
    """Stands in for CryptProtectMemory (SAME_PROCESS): never the plain key, and it counts its calls."""

    def __init__(self) -> None:
        self.protected = 0
        self.unprotected = 0

    def protect(self, data: bytes) -> bytes:
        self.protected += 1
        return b"MEM" + bytes(a ^ b for a, b in zip(data, _PAD, strict=True))

    def unprotect(self, data: bytes) -> bytes:
        self.unprotected += 1
        assert data.startswith(b"MEM")
        return bytes(a ^ b for a, b in zip(data[3:], _PAD, strict=True))

    def pair(self):
        return (self.protect, self.unprotect)


class Clock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def monotonic(self) -> float:
        return self.now

    def wall(self) -> float:
        return 1_781_000_000.0 + self.now


def der(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


class FakeHello:
    """A scripted Windows Hello with real keys, one per credential name, as Windows keeps them. It can be cancelled,
    made to fail, made to make a key of another kind, made to answer with any signature, and told to fail to forget."""

    def __init__(self) -> None:
        self.keys: dict[str, object] = {}
        self.cancel = False
        self.cancel_sign = False
        self.fail_sign = False
        self.forget_fails = False
        self.kind = "rsa2048"
        self.answer = None  # A callable (name, challenge) -> signature, instead of the real key's.
        self.calls: list[tuple[str, str]] = []
        self.signed: list[tuple[bytes, bytes]] = []

    def available(self) -> bool:
        return True

    def enroll(self, name: str) -> bytes:
        self.calls.append(("enroll", name))
        if self.cancel:
            raise wallet_hello.HelloError(wallet_hello.CANCELLED, cancelled=True)
        if self.kind == "ec":
            key = ec.generate_private_key(ec.SECP256R1())
        else:
            key = rsa.generate_private_key(public_exponent=65537, key_size=1024 if self.kind == "rsa1024" else 2048)
        self.keys[name] = key
        return der(key)

    def sign(self, name: str, challenge: bytes) -> bytes:
        self.calls.append(("sign", name))
        if self.cancel or self.cancel_sign:
            raise wallet_hello.HelloError(wallet_hello.CANCELLED, cancelled=True)
        if self.fail_sign:
            raise wallet_hello.HelloError(wallet_hello.NO_ANSWER)
        if self.answer is not None:
            return self.answer(name, challenge)
        key = self.keys.get(name)
        if key is None:
            raise wallet_hello.HelloError(wallet_hello.NOT_TURNED_ON)
        if isinstance(key, ec.EllipticCurvePrivateKey):
            signature = key.sign(challenge, ec.ECDSA(hashes.SHA256()))
        else:
            signature = key.sign(challenge, padding.PKCS1v15(), hashes.SHA256())
        self.signed.append((challenge, signature))
        return signature

    def forget(self, name: str) -> None:
        self.calls.append(("forget", name))
        self.keys.pop(name, None)
        if self.forget_fails:
            raise wallet_hello.HelloError(wallet_hello.NO_ANSWER)

    def ops(self, op: str) -> list[str]:
        return [name for kind, name in self.calls if kind == op]


@pytest.fixture(autouse=True)
def quick_and_clean(monkeypatch):
    monkeypatch.setattr(wallet, "SCRYPT_N", 2**10)
    monkeypatch.setattr(wallet_slots, "SCRYPT_N", 2**10)
    wallet_session.release()
    lockdown._active = False
    yield
    lockdown._active = False
    lockdown._listeners.clear()
    wallet_session.release()


def make(tmp_path, *, passphrase=PHRASE, folder="wallet", memory=None):
    clock = Clock()
    root = tmp_path / folder
    root.mkdir(exist_ok=True)
    memory = memory or FakeMemory()
    vault = Wallet(root, protect=fake_protect, clock=clock, listener=wallet_session.follow, memory=memory.pair())
    vault.setup(passphrase=passphrase, currency="USD", per_purchase=10_000, monthly=50_000)
    vault.memory = memory  # For the tests' own reading.
    return vault, clock


def login(vault) -> str:
    return vault.add(
        "login", {"label": "Git host", "sites": ["github.com"], "username": USER, "password": PW}
    )


def idle_lock(vault, clock) -> None:
    """The idle timer runs out (the only lock that may keep a held copy)."""
    clock.now += vault.settings()["idle_seconds"] + 1
    assert vault.unlocked is False


def with_hello(tmp_path, mode="always", **options):
    vault, clock = make(tmp_path, **options)
    hello = FakeHello()
    vault.enable_hello(hello, PHRASE, mode)
    return vault, clock, hello


def stale(vault, clock) -> None:
    """The passphrase's check is older than PHRASE_WINDOW (the idle lock is not reached)."""
    clock.now += wallet.PHRASE_WINDOW + 1
    vault.settings()


# ---- The recovery key ----------------------------------------------------------------------------


def test_a_recovery_key_needs_the_passphrase_typed_in_that_request(tmp_path):
    vault, clock = make(tmp_path)  # setup() just checked the passphrase: still not enough.
    for typed in (None, ""):
        with pytest.raises(WalletPhraseNeeded) as needed:
            vault.make_recovery_key(typed)
        assert str(needed.value) == wallet.PHRASE_SIGN_IN and needed.value.code == wallet.PHRASE_CODE
    with pytest.raises(WalletError) as wrong:
        vault.make_recovery_key(WRONG)
    assert str(wrong.value) == wallet.PHRASE_WRONG_SIGN_IN
    assert vault.status()["recovery"] is False
    text = vault.make_recovery_key(PHRASE)
    assert wallet_slots.recovery_bytes(text) is not None
    status = vault.status()
    assert status["recovery"] is True and status["hello"] is False and status["recovering"] is False
    assert vault.sign_in()["recovery_made"] == int(clock.wall())


def test_a_windows_only_wallet_has_no_recovery_key_and_no_hello(tmp_path):
    vault, _ = make(tmp_path, passphrase=None)
    for call in (lambda: vault.make_recovery_key(PHRASE), lambda: vault.enable_hello(FakeHello(), PHRASE)):
        with pytest.raises(WalletError) as refused:
            call()
        assert str(refused.value) == wallet.SIGN_IN_NEEDS_PHRASE
    vault.lock()
    with pytest.raises(WalletError) as refused:
        vault.unlock_with_recovery("AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA")
    assert str(refused.value) == wallet.SIGN_IN_NEEDS_PHRASE


def test_a_new_recovery_key_replaces_the_old_one(tmp_path):
    vault, _ = make(tmp_path)
    first = vault.make_recovery_key(PHRASE)
    second = vault.make_recovery_key(PHRASE)
    vault.lock()
    with pytest.raises(WalletError) as wrong:
        vault.unlock_with_recovery(first)
    assert str(wrong.value) == wallet.RECOVERY_WRONG
    vault.unlock_with_recovery(second.lower().replace("-", " "))  # Spaces, case: forgiven.
    assert vault.status()["recovering"] is True


def test_a_wrong_or_malformed_key_says_one_sentence_and_shares_the_passphrases_wait(tmp_path):
    vault, clock = make(tmp_path)
    vault.make_recovery_key(PHRASE)
    vault.lock()
    texts = set()
    for typed in ["AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA", "short", "", 7, "!" * 32]:
        with pytest.raises(WalletError) as wrong:
            vault.unlock_with_recovery(typed)
        texts.add(str(wrong.value))
    assert texts == {wallet.RECOVERY_WRONG}
    with pytest.raises(WalletError) as wait:
        vault.unlock(PHRASE)
    assert str(wait.value).startswith("Wait 30 seconds")
    with pytest.raises(WalletError) as wait:
        vault.unlock_with_recovery("BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBB")
    assert str(wait.value).startswith("Wait ")
    clock.now += 31
    with pytest.raises(WalletError):
        vault.unlock(WRONG)
    with pytest.raises(WalletError) as wait:
        vault.unlock_with_recovery("BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBB")
    assert str(wait.value).startswith("Wait 60 seconds")
    clock.now += 61
    vault.unlock(PHRASE)
    assert vault.unlocked


def test_recovering_refuses_everything_but_a_new_passphrase_and_lock(tmp_path):
    vault, _ = make(tmp_path)
    handle = login(vault)
    text = vault.make_recovery_key(PHRASE)
    vault.lock()
    vault.unlock_with_recovery(text)
    assert vault.unlocked and vault.status()["recovering"] is True
    assert wallet_session.current() is None  # No value is held while recovering.
    calls = [
        lambda: vault.list_items(),
        lambda: vault.list_items(all_items=True),
        vault.deleted,
        vault.health,
        vault.settings,
        vault.activity,
        vault.quick_logins,
        vault.room,
        vault.login_keys,
        vault.sign_in,
        lambda: vault.make_recovery_key(PHRASE),
        lambda: vault.logins_for("github.com"),
        lambda: vault.target(handle),
        lambda: vault.shown_of(handle),
        lambda: vault.secret_for(handle, "password", purpose="fill"),
        lambda: vault.secret_for(handle, "password", purpose="copy"),
        lambda: vault.secret_for(handle, "username", purpose="redact"),
        lambda: vault.totp_view(handle),
        lambda: vault.add("login", {"label": "x", "sites": ["a.example"], "password": "p" * 12}),
        lambda: vault.update(handle, {"label": "Renamed"}),
        lambda: vault.delete(handle),
        lambda: vault.note_use(handle),
        lambda: vault.record(handle, "password", "github.com", "filled"),
        lambda: vault.set_idle(600),
        lambda: vault.set_limits(currency="USD", per_purchase=1, monthly=2),
        lambda: vault.set_full_access_no_ask(False),
        lambda: vault.spend_add("shop.example", 100),
        lambda: vault.spent_between(0, 1),
        lambda: vault.confirm_passphrase(PHRASE),
        lambda: vault.change_passphrase(PHRASE, NEW),
        lambda: vault.register_values(wallet.Redactor()),
        lambda: vault.unlock(PHRASE),
        lambda: vault.enable_hello(FakeHello(), PHRASE),
        lambda: vault.disable_hello(FakeHello()),
        lambda: vault.confirm_with_hello(FakeHello()),
    ]
    for call in calls:
        with pytest.raises(WalletRecovering) as refused:
            call()
        assert str(refused.value) == wallet.RECOVERING and refused.value.code == "wallet_recovering"
    vault.lock()
    assert vault.status()["recovering"] is False
    with pytest.raises(WalletLocked):
        vault.reset_passphrase(NEW)
    vault.unlock(PHRASE)  # The old passphrase still works: nothing was reset.
    assert vault.list_items()[0]["handle"] == handle


def test_the_models_tools_refuse_while_recovering(host):  # noqa: F811 -- the imported fixture, by name
    """wallet_list and wallet_fill reach the Wallet through the calls above: refused, nothing typed."""
    text = host.wallet.make_recovery_key(w4.PHRASE)
    host.wallet.lock()
    host.wallet.unlock_with_recovery(text)
    w4.observe(host)
    with pytest.raises(StateError) as refused:
        asyncio.run(host.tools.run_list(host.thread, {}))
    assert str(refused.value) == wallet.RECOVERING
    with pytest.raises(StateError) as refused:
        w4.send(host, w4.FILL, w4.fill_args(host))
    assert str(refused.value) == wallet.RECOVERING
    with pytest.raises(StateError) as refused:
        asyncio.run(host.tools.run_fill(host.thread, w4.fill_args(host)))
    assert str(refused.value) == wallet.RECOVERING
    assert host.helper.ops("wallet_fill") == []
    assert w4.calls(host) == []


def test_a_reset_after_recovery_rotates_the_key_and_the_file_id_in_one_write(tmp_path):
    vault, clock, hello = with_hello(tmp_path)
    handle = login(vault)
    text = vault.make_recovery_key(PHRASE, hello)
    old_key, old_id = bytes(vault._key), vault._hdr.file_id
    old_file = (vault.root / wallet.FILE).read_bytes()
    old_slots = (vault.root / wallet_slots.FILE).read_bytes()
    old_name = wallet_slots.hello_name(old_id)
    vault.lock()
    vault.unlock_with_recovery(text)
    with pytest.raises(WalletError) as short:
        vault.reset_passphrase("too short", hello)
    assert str(short.value) == "Use a master passphrase of 16 to 256 characters."
    assert (vault.root / wallet.FILE).read_bytes() == old_file  # Nothing written yet.
    vault.reset_passphrase(NEW, hello)
    assert bytes(vault._key) != old_key and vault._hdr.file_id != old_id
    assert not (vault.root / wallet_slots.FILE).exists()  # Dead: bound to the old file id.
    assert hello.ops("forget") == [old_name] and old_name not in hello.keys
    status = vault.status()
    assert status["recovering"] is False and status["recovery"] is False and status["hello"] is False
    assert vault.list_items()[0]["handle"] == handle  # The items come along.
    assert wallet_session.mask(PW) != PW  # Values are held again.
    vault.secret_for(handle, "password", purpose="copy")  # The new passphrase counts as just typed.
    with pytest.raises(WalletError) as again:
        vault.reset_passphrase(NEW, hello)
    assert str(again.value) == wallet.NOT_RECOVERING
    assert [row["outcome"] for row in vault.activity() if row["field"] == "recovery_key"] == ["used", "created"]
    vault.lock()
    with pytest.raises(WalletError) as none:
        vault.unlock_with_recovery(text)  # The used key: its slot is gone.
    assert str(none.value) == wallet.RECOVERY_NONE
    (vault.root / wallet_slots.FILE).write_bytes(old_slots)  # An old copy of wallet.slots put back.
    assert vault.status()["recovery"] is False and vault.status()["hello"] is False
    with pytest.raises(WalletError) as none:
        vault.unlock_with_recovery(text)
    assert str(none.value) == wallet.RECOVERY_NONE
    # The old header (with the old passphrase) put back on the new body opens nothing.
    new_file = (vault.root / wallet.FILE).read_bytes()
    old_header = wallet._parse(old_file).prefix
    new_body = wallet._parse(new_file).body
    (vault.root / wallet.FILE).write_bytes(old_header + new_body)
    with pytest.raises(WalletError) as refused:
        vault.unlock(PHRASE)
    assert str(refused.value) == wallet.CORRUPT
    (vault.root / wallet.FILE).write_bytes(new_file)
    with pytest.raises(WalletError):
        vault.unlock(PHRASE)  # The old passphrase is gone.
    vault.unlock(NEW)
    assert vault.unlocked


def test_the_slots_go_with_the_passphrase_and_never_open_another_wallet(tmp_path):
    vault, clock, hello = with_hello(tmp_path)
    text = vault.make_recovery_key(PHRASE, hello)
    slots_file = vault.root / wallet_slots.FILE
    other, _ = make(tmp_path, folder="other")
    shutil.copyfile(slots_file, other.root / wallet_slots.FILE)
    assert other.status()["recovery"] is False and other.status()["hello"] is False
    other.lock()
    with pytest.raises(WalletError) as none:
        other.unlock_with_recovery(text)
    assert str(none.value) == wallet.RECOVERY_NONE
    vault.change_passphrase(PHRASE, None)
    assert not slots_file.exists()
    status = vault.status()
    assert status["passphrase"] is False and status["recovery"] is False and status["hello"] is False
    vault.change_passphrase(None, NEW)
    vault.lock()
    with pytest.raises(WalletError) as none:
        vault.unlock_with_recovery(text)
    assert str(none.value) == wallet.RECOVERY_NONE


def test_a_new_wallet_in_the_folder_drops_an_earlier_wallets_slots(tmp_path):
    vault, _ = make(tmp_path)
    vault.make_recovery_key(PHRASE)
    vault.lock()
    (vault.root / wallet.FILE).unlink()
    assert (vault.root / wallet_slots.FILE).exists()
    again = Wallet(vault.root, protect=fake_protect, clock=Clock(), memory=FakeMemory().pair())
    again.setup(passphrase=PHRASE)
    assert not (vault.root / wallet_slots.FILE).exists()


@pytest.mark.parametrize("content", [None, "", "not json", "{}", json.dumps({"v": 1, "file_id": "00", "slots": {}})])
def test_a_missing_or_damaged_slots_file_means_no_slots(tmp_path, content):
    vault, _ = make(tmp_path)
    text = vault.make_recovery_key(PHRASE)
    path = vault.root / wallet_slots.FILE
    if content is None:
        path.unlink()
    else:
        path.write_text(content, encoding="utf-8")
    assert vault.status()["recovery"] is False
    vault.lock()
    with pytest.raises(WalletError) as none:
        vault.unlock_with_recovery(text)
    assert str(none.value) == wallet.RECOVERY_NONE
    vault.unlock(PHRASE)


def test_no_file_or_activity_row_ever_holds_the_recovery_key(tmp_path):
    vault, _ = make(tmp_path)
    login(vault)
    text = vault.make_recovery_key(PHRASE)
    forms = (text, text.replace("-", ""), text.replace("-", " "))
    for name in (wallet.FILE, wallet_slots.FILE):
        raw = (vault.root / name).read_bytes()
        assert not any(form.encode() in raw for form in forms), name
    rows = vault.activity()
    assert rows[0] == {"at": rows[0]["at"], "handle": "", "field": "recovery_key", "site": "", "outcome": "created"}
    assert not any(form in json.dumps(rows) for form in forms)
    vault.lock()
    vault.unlock(PHRASE)  # A Wallet holding sign-in rows reads back (it is not "damaged").


def test_a_made_key_is_masked_like_a_password_until_the_lock(tmp_path):
    vault, _ = make(tmp_path)
    text = vault.make_recovery_key(PHRASE)
    plain = text.replace("-", "")
    for form in (text, plain, plain.lower(), text.replace("-", " "), text.lower()):
        masked = wallet_session.mask(f"the key is {form} ok")
        assert form not in masked and masked.startswith("the key is ") and masked.endswith(" ok"), form
    assert text not in json.dumps(wallet_session.mask_tree({"result": {"text": f"read: {text}"}}))
    vault.lock()
    assert wallet_session.mask(f"the key is {text}") == f"the key is {text}"
    vault.unlock(PHRASE)
    assert wallet_session.mask(text) == text


# ---- Windows Hello: what is on disk ---------------------------------------------------------------


def test_turning_hello_on_needs_the_passphrase_typed_in_that_request(tmp_path):
    vault, _ = make(tmp_path)  # Just set up: the passphrase was checked a moment ago. Not enough.
    hello = FakeHello()
    for typed in (None, ""):
        with pytest.raises(WalletPhraseNeeded):
            vault.enable_hello(hello, typed)
    with pytest.raises(WalletError) as wrong:
        vault.enable_hello(hello, WRONG)
    assert str(wrong.value) == wallet.PHRASE_WRONG_SIGN_IN
    assert hello.calls == []  # Windows is not asked before the passphrase is right.
    vault.enable_hello(hello, PHRASE)
    name = wallet_slots.hello_name(vault._hdr.file_id)
    assert hello.calls == [("enroll", name), ("sign", name)]
    assert vault.status()["hello"] is True and vault.hello_credential() == name


def test_in_session_mode_nothing_on_disk_opens_the_wallet_with_hello_alone(tmp_path):
    """Review finding 1, mode "session": the hello entry is a record (a public key and a name), never a wrapped key.
    A fresh Wallet object (another process: the model's PC commands, a restart) with every file and any signature it
    likes can't open the Wallet without the passphrase or the recovery key."""
    vault, clock, hello = with_hello(tmp_path, mode="session")
    key = bytes(vault._key)
    raw = json.loads((vault.root / wallet_slots.FILE).read_text(encoding="utf-8"))
    record = raw["slots"]["hello"]
    assert set(record) == {"public", "name", "mode", "made"} and record["mode"] == "session"
    assert base64.b64decode(record["public"]) == der(hello.keys[record["name"]])
    for blob in [(vault.root / name).read_bytes() for name in (wallet.FILE, wallet_slots.FILE)]:
        assert key not in blob and key.hex().encode() not in blob and base64.b64encode(key) not in blob
    # Signatures over anything, and the record's own bytes, derive nothing the Wallet would take.
    other = Wallet(vault.root, protect=fake_protect, clock=clock, memory=FakeMemory().pair())
    assert other.status()["hello"] is True and other.status()["hello_ready"] is False
    with pytest.raises(WalletError) as refused:
        other.unlock_with_hello(hello)
    assert str(refused.value) == wallet.HELLO_NOT_READY and not other.unlocked
    assert hello.ops("sign") == [record["name"]]  # Only enable's own proof: nobody was asked to sign.
    for material in (base64.b64decode(record["public"]), hello.signed[0][1]):
        with pytest.raises((wallet_slots.Unusable, ValueError)):
            wallet_slots.unwrap("hello", record, material, vault._hdr.file_id, fake_protect)
    with pytest.raises(ValueError):
        wallet_slots.wrap("hello", hello.signed[0][1], vault._hdr.file_id, key, fake_protect)


@pytest.mark.parametrize("kind", ["ec", "rsa1024"])
def test_a_key_that_isnt_rsa_2048_or_more_is_refused_when_turning_hello_on(tmp_path, kind):
    vault, _ = make(tmp_path)
    hello = FakeHello()
    hello.kind = kind
    with pytest.raises(WalletError) as refused:
        vault.enable_hello(hello, PHRASE)
    assert str(refused.value) == wallet.HELLO_KEY_KIND
    name = wallet_slots.hello_name(vault._hdr.file_id)
    assert vault.status()["hello"] is False and hello.ops("forget") == [name]


def test_a_cancel_when_turning_hello_on_leaves_the_earlier_state(tmp_path):
    vault, clock, hello = with_hello(tmp_path)
    before = (vault.root / wallet_slots.FILE).read_bytes()
    hello.cancel = True
    with pytest.raises(WalletError) as cancelled:
        vault.enable_hello(hello, PHRASE)
    assert str(cancelled.value) == wallet_hello.CANCELLED
    assert (vault.root / wallet_slots.FILE).read_bytes() == before
    hello.cancel = False
    idle_lock(vault, clock)
    vault.unlock_with_hello(hello)  # The earlier setup still works.
    assert vault.unlocked


def test_a_failure_after_windows_replaced_the_key_turns_hello_off_and_says_so(tmp_path):
    vault, clock, hello = with_hello(tmp_path)
    hello.fail_sign = True
    with pytest.raises(WalletError) as again:
        vault.enable_hello(hello, PHRASE)
    assert str(again.value) == wallet.HELLO_AGAIN
    assert vault.status()["hello"] is False
    hello.fail_sign = False
    idle_lock(vault, clock)
    assert vault.status()["hello_ready"] is False


def test_two_wallets_use_their_own_credentials_and_leave_each_other_alone(tmp_path):
    first, first_clock = make(tmp_path, folder="one")
    second, _ = make(tmp_path, folder="two")
    hello = FakeHello()
    first.enable_hello(hello, PHRASE)
    second.enable_hello(hello, PHRASE)
    one, two = first.hello_credential(), second.hello_credential()
    assert one != two and set(hello.keys) == {one, two}
    second.disable_hello(hello, PHRASE)
    assert hello.ops("forget") == [two] and one in hello.keys
    idle_lock(first, first_clock)
    first.unlock_with_hello(hello)
    assert first.unlocked


# ---- Windows Hello, mode "always" (the default): Hello opens it at any time ------------------------


def put_record(vault, **changes) -> None:
    """wallet.slots edited by hand (a planted or swapped file), the rest of it as it was."""
    path = vault.root / wallet_slots.FILE
    data = json.loads(path.read_text(encoding="utf-8"))
    data["slots"]["hello"] |= changes
    path.write_text(json.dumps(data), encoding="utf-8")


def test_always_is_the_default_and_opens_the_wallet_even_after_a_restart_or_lock_now(tmp_path):
    vault, clock, hello = with_hello(tmp_path)
    key = bytes(vault._key)
    record = json.loads((vault.root / wallet_slots.FILE).read_text(encoding="utf-8"))["slots"]["hello"]
    assert record["mode"] == "always" and vault.status()["hello_mode"] == "always"
    assert set(record) == {"public", "name", "mode", "made", "challenge", "salt", "wrapped"}
    assert record["name"] == wallet_slots.hello_name(vault._hdr.file_id)
    for blob in [(vault.root / name).read_bytes() for name in (wallet.FILE, wallet_slots.FILE)]:
        assert key not in blob and key.hex().encode() not in blob and base64.b64encode(key) not in blob
        assert hello.signed[0][1] not in blob and base64.b64encode(hello.signed[0][1]) not in blob  # Never stored.
    vault.lock()  # Lock now: Hello still opens it (this mode keeps no held copy).
    assert vault.status()["hello_ready"] is True and vault._held is None
    vault.unlock_with_hello(hello)
    assert vault.unlocked and bytes(vault._key) == key
    restarted = Wallet(vault.root, protect=fake_protect, clock=clock, memory=FakeMemory().pair())
    assert restarted.status()["hello_ready"] is True
    restarted.unlock_with_hello(hello)  # Right after Foldmate starts: no passphrase typed in this process.
    assert restarted.unlocked and bytes(restarted._key) == key
    with pytest.raises(WalletPhraseNeeded):  # Not the passphrase: Copy password asks.
        restarted.secret_for(login(restarted), "password", purpose="copy")


def test_always_checks_the_scheme_once_when_turned_on_and_leaves_nothing_when_it_fails(tmp_path):
    vault, _ = make(tmp_path)
    hello = FakeHello()
    name = wallet_slots.hello_name(vault._hdr.file_id)

    def pss(name_, challenge):  # A signature of another scheme, by the right key: not one that repeats.
        return hello.keys[name_].sign(
            challenge, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256()
        )

    hello.answer = pss
    with pytest.raises(WalletError) as refused:
        vault.enable_hello(hello, PHRASE)
    assert str(refused.value) == wallet.HELLO_SCHEME
    assert vault.status()["hello"] is False and not (vault.root / wallet_slots.FILE).exists()
    assert hello.ops("forget") == [name] and [op for op, _ in hello.calls].count("sign") == 1  # One prompt.


def test_always_refuses_a_slots_file_copied_to_another_wallet_or_with_swapped_parts(tmp_path):
    vault, clock, hello = with_hello(tmp_path)
    original = (vault.root / wallet_slots.FILE).read_bytes()
    # Copied beside another Wallet (another file id): not there for it.
    other, _ = make(tmp_path, folder="other")
    other.lock()
    shutil.copyfile(vault.root / wallet_slots.FILE, other.root / wallet_slots.FILE)
    assert other.status()["hello"] is False
    with pytest.raises(WalletError) as none:
        other.unlock_with_hello(hello)
    assert str(none.value) == wallet.HELLO_NONE
    vault.lock()
    stranger = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    swaps = {
        "public key": {"public": base64.b64encode(der(stranger)).decode()},  # The signature doesn't verify.
        "challenge": {"challenge": base64.b64encode(secrets.token_bytes(32)).decode()},  # Verifies; opens nothing.
    }
    for what, change in swaps.items():
        (vault.root / wallet_slots.FILE).write_bytes(original)
        put_record(vault, **change)
        with pytest.raises(WalletError) as wrong:
            vault.unlock_with_hello(hello)
        assert str(wrong.value) == wallet.HELLO_WRONG and not vault.unlocked, what
        assert vault.status()["hello"] is True  # Never deleted on a bad signature.
    (vault.root / wallet_slots.FILE).write_bytes(original)
    put_record(vault, name=wallet_slots.hello_name(other._hdr.file_id))  # Another Wallet's name: not this one's.
    assert vault.status()["hello"] is False
    (vault.root / wallet_slots.FILE).write_bytes(original)
    vault.unlock(PHRASE)  # Two failures so far; the passphrase clears them.
    vault.lock()
    vault.unlock_with_hello(hello)
    assert vault.unlocked


def test_always_three_strikes_pause_hello_until_the_passphrase_and_a_planted_file_cant_burn_it(tmp_path):
    vault, clock, hello = with_hello(tmp_path)
    original = (vault.root / wallet_slots.FILE).read_bytes()
    vault.lock()
    hello.cancel_sign = True
    for _ in range(5):
        with pytest.raises(WalletError) as cancelled:
            vault.unlock_with_hello(hello)
        assert str(cancelled.value) == wallet_hello.CANCELLED
    hello.cancel_sign = False
    assert vault.status()["hello_ready"] is True  # Cancels count for nothing.
    put_record(vault, challenge=base64.b64encode(secrets.token_bytes(32)).decode())  # Planted.
    for _ in range(wallet.HELLO_FAILURES):
        with pytest.raises(WalletError) as wrong:
            vault.unlock_with_hello(hello)
        assert str(wrong.value) == wallet.HELLO_WRONG
    (vault.root / wallet_slots.FILE).write_bytes(original)  # The real entry, back: still paused.
    status = vault.status()
    assert status["hello"] is True and status["hello_blocked"] is True and status["hello_ready"] is False
    with pytest.raises(WalletError) as paused:
        vault.unlock_with_hello(hello)
    assert str(paused.value) == wallet.HELLO_BLOCKED
    assert hello.ops("sign").count(vault.hello_credential()) == 1 + 5 + wallet.HELLO_FAILURES  # Not asked again.
    vault.unlock(PHRASE)
    vault.lock()
    vault.unlock_with_hello(hello)  # The entry was never burned.
    assert vault.unlocked


def test_switching_modes_needs_the_passphrase_and_rewrites_the_entry(tmp_path):
    vault, clock, hello = with_hello(tmp_path)
    for typed in (None, WRONG):
        with pytest.raises(WalletError):
            vault.set_hello_mode(hello, typed, "session")
    assert vault.status()["hello_mode"] == "always"
    vault.set_hello_mode(hello, PHRASE, "session")
    record = json.loads((vault.root / wallet_slots.FILE).read_text(encoding="utf-8"))["slots"]["hello"]
    assert set(record) == {"public", "name", "mode", "made"} and record["mode"] == "session"
    vault.lock()
    assert vault.status()["hello_ready"] is False  # Lock now in "session": the passphrase first.
    restarted = Wallet(vault.root, protect=fake_protect, clock=clock, memory=FakeMemory().pair())
    with pytest.raises(WalletError) as refused:
        restarted.unlock_with_hello(hello)
    assert str(refused.value) == wallet.HELLO_NOT_READY
    restarted.unlock(PHRASE)
    signs = len(hello.ops("sign"))
    restarted.set_hello_mode(hello, PHRASE, "always")  # One Hello prompt, then K wrapped again.
    assert len(hello.ops("sign")) == signs + 1
    record = json.loads((vault.root / wallet_slots.FILE).read_text(encoding="utf-8"))["slots"]["hello"]
    assert record["mode"] == "always" and "wrapped" in record
    again = Wallet(vault.root, protect=fake_protect, clock=clock, memory=FakeMemory().pair())
    again.unlock_with_hello(hello)
    assert again.unlocked


# ---- Second review: K changes with Hello off, a mode change, a passphrase change or removal --------


def captured(vault, hello):
    """What an attacker might keep from before: wallet.slots as it was, the stored challenge's signature (by the real
    Windows key), and the K it opened then."""
    record = json.loads((vault.root / wallet_slots.FILE).read_text(encoding="utf-8"))["slots"]["hello"]
    challenge = base64.b64decode(record["challenge"])
    key = hello.keys[record["name"]]
    signature = key.sign(challenge, padding.PKCS1v15(), hashes.SHA256())
    return (vault.root / wallet_slots.FILE).read_bytes(), signature, bytes(vault._key)


@pytest.mark.parametrize(
    "event",
    [
        "hello off",
        "mode to session",
        "mode to always",
        "passphrase change",
        "passphrase removal",
        "hello on again",
        "new recovery key",
    ],
)
def test_an_old_slots_file_and_an_old_signature_open_nothing_after_k_changes(tmp_path, event):
    vault, clock, hello = with_hello(tmp_path)
    handle = login(vault)
    text = vault.make_recovery_key(PHRASE, hello)
    if event == "mode to always":
        vault.set_hello_mode(hello, PHRASE, "session")
        vault.set_hello_mode(hello, PHRASE, "always")
        assert vault.status()["hello_mode"] == "always"
    old_slots, old_signature, old_key = captured(vault, hello)
    old_record = json.loads(old_slots)["slots"]["hello"]
    phrase = PHRASE
    if event == "hello off":
        with pytest.raises(WalletPhraseNeeded):
            vault.disable_hello(hello)  # Off changes K: the passphrase typed.
        vault.disable_hello(hello, PHRASE)
    elif event == "hello on again":  # Third review: turning it on over an entry changes K too.
        vault.enable_hello(hello, PHRASE, "always")
    elif event == "new recovery key":  # Third review: replacing the key revokes the old one.
        assert vault.make_recovery_key(PHRASE, hello) != text
    elif event == "mode to session":
        vault.set_hello_mode(hello, PHRASE, "session")
    elif event == "mode to always":
        vault.set_hello_mode(hello, PHRASE, "session")
        vault.set_hello_mode(hello, PHRASE, "always")
        new_record = json.loads((vault.root / wallet_slots.FILE).read_text(encoding="utf-8"))["slots"]["hello"]
        assert new_record["challenge"] != old_record["challenge"]  # A new random challenge, signed again.
    elif event == "passphrase change":
        vault.change_passphrase(PHRASE, NEW)
        phrase = NEW
    else:
        vault.change_passphrase(PHRASE, None)
        phrase = None
    new_key = bytes(vault._key)
    assert new_key != old_key
    assert [row["handle"] for row in vault.list_items()] == [handle]  # The items came along.
    header = wallet._parse((vault.root / wallet.FILE).read_bytes())
    with pytest.raises(WalletError):
        vault._open_body(old_key, header)  # What the old slot and signature give opens nothing now.
    # Put the old wallet.slots back and answer Hello with the old, valid signature: nothing opens.
    vault.lock()
    (vault.root / wallet_slots.FILE).write_bytes(old_slots)
    hello.answer = lambda name, challenge: old_signature
    with pytest.raises(WalletError):
        vault.unlock_with_hello(hello)
    assert not vault.unlocked
    hello.answer = None
    if phrase is not None:
        with pytest.raises(WalletError):
            vault.unlock_with_recovery(text)  # The old file's recovery slot holds the old K: stale.
        assert not vault.unlocked
    (vault.root / wallet_slots.FILE).unlink()
    vault.unlock(phrase)
    assert [row["handle"] for row in vault.list_items()] == [handle]


def test_the_recovery_key_keeps_working_across_k_changes(tmp_path):
    vault, clock, hello = with_hello(tmp_path)
    handle = login(vault)
    text = vault.make_recovery_key(PHRASE, hello)
    vault.set_hello_mode(hello, PHRASE, "session")
    vault.change_passphrase(PHRASE, NEW)
    vault.lock()
    vault.unlock_with_recovery(text)  # Sealed again to each new K, without the recovery key.
    vault.reset_passphrase(PHRASE, hello)
    assert [row["handle"] for row in vault.list_items()] == [handle]


@pytest.mark.parametrize("change", ["passphrase change", "mode to session", "hello off"])
def test_a_planted_recovery_public_key_with_a_valid_k1_check_never_receives_k2(tmp_path, change):
    """Third review: a program holding K1 plants its own public key and makes the K-made check for it. Only the
    passphrase vouches for a public key, so K2 is never sealed to the planted one: the slot is dropped, and the page
    says the recovery key no longer works."""
    vault, clock, hello = with_hello(tmp_path)
    text = vault.make_recovery_key(PHRASE, hello)
    path = vault.root / wallet_slots.FILE
    k1, planted = plant_recovery_key(vault)
    assert vault.status()["recovery"] is True and vault.status()["recovery_lost"] is False
    if change == "passphrase change":
        vault.change_passphrase(PHRASE, NEW)
    elif change == "mode to session":
        vault.set_hello_mode(hello, PHRASE, "session")
    else:
        vault.disable_hello(hello, PHRASE)
    assert bytes(vault._key) != k1
    if path.exists():  # Nothing sealed to the planted key: K2 never left the Wallet.
        assert "recovery" not in json.loads(path.read_text(encoding="utf-8"))["slots"]
        assert base64.b64encode(planted).decode() not in path.read_text(encoding="utf-8")
    status = vault.status()
    assert status["recovery"] is False and status["recovery_lost"] is True
    vault.lock()
    assert vault.status()["recovery_lost"] is False  # Only said while open.
    with pytest.raises(WalletError):
        vault.unlock_with_recovery(text)


def plant_recovery_key(vault):
    """A program holding K1 swaps in its own public key, K1 sealed to it, and a check made with K1."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    path = vault.root / wallet_slots.FILE
    data = json.loads(path.read_text(encoding="utf-8"))
    planted = X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    k1, file_id = bytes(vault._key), vault._hdr.file_id
    slot = data["slots"]["recovery"]
    slot["public"] = base64.b64encode(planted).decode()
    slot["sealed"] = wallet_slots._sealed(planted, k1, file_id, vault._protect_bytes)
    slot["check"] = wallet_slots._check(k1, file_id, slot["sealed"])  # Valid for K1.
    path.write_text(json.dumps(data), encoding="utf-8")
    assert wallet_slots.sealed_for(slot, k1, file_id)
    return k1, planted


def test_a_planted_key_is_dropped_at_the_next_passphrase_unlock(tmp_path):
    """Third review: the vouch is checked after each passphrase unlock as well."""
    vault, clock, hello = with_hello(tmp_path)
    vault.make_recovery_key(PHRASE, hello)
    plant_recovery_key(vault)
    vault.lock()
    vault.unlock(PHRASE)
    assert vault.status()["recovery"] is False and vault.status()["recovery_lost"] is True
    path = vault.root / wallet_slots.FILE
    assert "recovery" not in json.loads(path.read_text(encoding="utf-8"))["slots"]
    assert vault.status()["hello"] is True  # Hello's entry is left as it was.


@pytest.mark.parametrize("planted_mode", ["session", "session, slot fields left"])
def test_off_asks_for_the_passphrase_and_changes_k_whatever_mode_the_file_records(tmp_path, planted_mode):
    """Third review: a program holding K rewrites the entry's mode to "session" (where Off once needed no
    passphrase). Off still asks for the passphrase typed and changes K, so an old wallet.slots with an old signature
    opens nothing. An entry that no longer reads as one made here reads as Hello off; turning it on changes K."""
    vault, clock, hello = with_hello(tmp_path)
    handle = login(vault)
    old_slots, old_signature, old_key = captured(vault, hello)
    path = vault.root / wallet_slots.FILE
    data = json.loads(path.read_text(encoding="utf-8"))
    record = data["slots"]["hello"]
    record["mode"] = "session"
    if planted_mode == "session":
        for field in ("challenge", "salt", "wrapped"):
            record.pop(field)
    path.write_text(json.dumps(data), encoding="utf-8")
    if planted_mode == "session":
        assert vault.status()["hello_mode"] == "session"
        with pytest.raises(WalletPhraseNeeded):
            vault.disable_hello(hello)
        with pytest.raises(WalletError):
            vault.disable_hello(hello, WRONG)
        assert bytes(vault._key) == old_key  # Nothing changed without it.
        vault.disable_hello(hello, PHRASE)
        assert bytes(vault._key) != old_key and vault.status()["hello"] is False
        assert hello.ops("forget") == [record["name"]]
    else:
        assert vault.status()["hello"] is False  # Not an entry made here: Hello reads as off.
        vault.enable_hello(hello, PHRASE, "always")  # Turned on again: K changes.
        assert bytes(vault._key) != old_key
    vault.lock()
    path.write_bytes(old_slots)
    hello.answer = lambda name, challenge: old_signature
    with pytest.raises(WalletError):
        vault.unlock_with_hello(hello)
    assert not vault.unlocked
    hello.answer = None
    path.unlink()
    vault.unlock(PHRASE)
    assert [row["handle"] for row in vault.list_items()] == [handle]


def test_an_always_hello_makes_a_recovery_key_only_with_a_signature_and_a_cancel_changes_nothing(tmp_path):
    vault, clock, hello = with_hello(tmp_path)
    key, before = bytes(vault._key), (vault.root / wallet_slots.FILE).read_bytes()
    with pytest.raises(WalletError) as no_provider:
        vault.make_recovery_key(PHRASE)
    assert str(no_provider.value) == wallet.HELLO_FAILED
    hello.cancel_sign = True
    with pytest.raises(WalletError):
        vault.make_recovery_key(PHRASE, hello)
    hello.cancel_sign = False
    assert bytes(vault._key) == key and (vault.root / wallet_slots.FILE).read_bytes() == before
    text = vault.make_recovery_key(PHRASE, hello)
    assert bytes(vault._key) != key and vault.status()["hello_mode"] == "always"
    vault.lock()
    vault.unlock_with_hello(hello)  # Hello still opens it: its slot follows the new K.
    vault.lock()
    vault.unlock_with_recovery(text)
    assert vault.unlocked


# ---- Fourth review: the vouch under DPAPI and bound to today's K; a damaged Hello entry ------------------


def test_the_vouch_on_disk_is_protected_and_a_copy_elsewhere_gives_no_recovery(tmp_path):
    vault, clock, hello = with_hello(tmp_path)
    text = vault.make_recovery_key(PHRASE, hello)
    path = vault.root / wallet_slots.FILE
    slot = json.loads(path.read_text(encoding="utf-8"))["slots"]["recovery"]
    public, salt = base64.b64decode(slot["public"]), bytes.fromhex(slot["vouch_salt"])
    bare = wallet_slots.vouch(vault._vouch_key(PHRASE, salt), vault._hdr.file_id, public, bytes(vault._key))
    stored = base64.b64decode(slot["vouch"])
    assert bare not in stored and bare.hex() not in path.read_text(encoding="utf-8")
    assert fake_protect(stored, decrypt=True) == bare  # Only DPAPI gives the HMAC to test a guess against.
    # The folder copied to another Windows account: DPAPI refuses, and the recovery key opens nothing there.
    elsewhere = tmp_path / "elsewhere"
    shutil.copytree(vault.root, elsewhere)

    def other_account(data: bytes, *, decrypt: bool = False) -> bytes:
        if decrypt:
            raise OSError("DPAPI refused")
        return fake_protect(data)

    there = Wallet(elsewhere, protect=other_account, clock=clock, memory=FakeMemory().pair())
    with pytest.raises(WalletError):
        there.unlock_with_recovery(text)
    assert not there.unlocked
    # Here, a vouch Windows won't unprotect is no vouch: the next change of K seals nothing to that slot.
    real = vault._protect_fn

    def refuses_the_vouch(data: bytes, *, decrypt: bool = False) -> bytes:
        if decrypt and data == stored:
            raise OSError("DPAPI refused")
        return real(data, decrypt=decrypt)

    vault._protect_fn = refuses_the_vouch
    vault.change_passphrase(PHRASE, NEW)
    vault._protect_fn = real
    assert vault.status()["recovery"] is False and vault.status()["recovery_lost"] is True
    vault.lock()
    with pytest.raises(WalletError):
        vault.unlock_with_recovery(text)


@pytest.mark.parametrize("check", ["as it was", "made again with today's K"])
def test_a_replaced_recovery_key_put_back_opens_nothing_after_the_next_change(tmp_path, check):
    """Fourth review: the old printout and its old entry put back. The vouch covers today's K and is made again at
    every change, and the check must hold today's K, so the next change seals the new K to nothing but the
    current key (even for a program that holds today's K and makes the check again)."""
    vault, clock, hello = with_hello(tmp_path)
    handle = login(vault)
    old_text = vault.make_recovery_key(PHRASE, hello)
    path = vault.root / wallet_slots.FILE
    old_entry = json.loads(path.read_text(encoding="utf-8"))["slots"]["recovery"]
    new_text = vault.make_recovery_key(PHRASE, hello)
    data = json.loads(path.read_text(encoding="utf-8"))
    entry = dict(old_entry)
    file_id, k2 = vault._hdr.file_id, bytes(vault._key)
    if check != "as it was":
        entry["sealed"] = wallet_slots._sealed(base64.b64decode(entry["public"]), k2, file_id, vault._protect_bytes)
        entry["check"] = wallet_slots._check(k2, file_id, entry["sealed"])
    data["slots"]["recovery"] = entry
    path.write_text(json.dumps(data), encoding="utf-8")
    vault.change_passphrase(PHRASE, NEW)  # K changes: K3 must not be sealed to the old printout's key.
    assert bytes(vault._key) != k2
    assert "recovery" not in wallet_slots.read(path, file_id)  # Nothing sealed to it (an "always" Hello goes too).
    assert vault.status()["recovery"] is False and vault.status()["recovery_lost"] is True
    vault.lock()
    for text in (old_text, new_text):
        with pytest.raises(WalletError):
            vault.unlock_with_recovery(text)
        assert not vault.unlocked
    vault.unlock(NEW)
    assert [row["handle"] for row in vault.list_items()] == [handle]


def test_every_change_of_k_vouches_again_with_the_new_k(tmp_path):
    vault, clock, hello = with_hello(tmp_path)
    vault.make_recovery_key(PHRASE, hello)
    path = vault.root / wallet_slots.FILE
    before = json.loads(path.read_text(encoding="utf-8"))["slots"]["recovery"]
    vault.set_hello_mode(hello, PHRASE, "session")
    after = json.loads(path.read_text(encoding="utf-8"))["slots"]["recovery"]
    assert after["public"] == before["public"]  # The same recovery key...
    assert after["vouch"] != before["vouch"] and after["vouch_salt"] != before["vouch_salt"]  # ...vouched anew.
    assert vault._recovery_trusted(after, PHRASE, vault._hdr.file_id, bytes(vault._key))
    assert not vault._recovery_trusted(before, PHRASE, vault._hdr.file_id, bytes(vault._key))


@pytest.mark.parametrize("damage", ["unknown field", "unreadable file", "another wallet's id"])
def test_a_damaged_hello_entry_is_reported_and_off_makes_it_safe(tmp_path, damage):
    """Fourth review: a program holding K damages the hello entry so it reads as off: Off is never offered and K
    never changes. A damaged entry is reported instead, and Off (the passphrase typed, K changed) works on it."""
    vault, clock, hello = with_hello(tmp_path)
    handle = login(vault)
    old_slots, old_signature, old_key = captured(vault, hello)
    path = vault.root / wallet_slots.FILE
    if damage == "unknown field":
        put_record(vault, planted=1)
    elif damage == "unreadable file":
        path.write_text("not json", encoding="utf-8")
    else:
        data = json.loads(path.read_text(encoding="utf-8"))
        data["file_id"] = bytes(16).hex()
        path.write_text(json.dumps(data), encoding="utf-8")
    status = vault.status()
    assert status["hello"] is False and status["hello_damaged"] is True
    vault.lock()
    assert vault.status()["hello_damaged"] is True
    vault.unlock(PHRASE)  # A passphrase unlock leaves the damaged entry in place, still reported.
    assert vault.status()["hello_damaged"] is True
    with pytest.raises(WalletPhraseNeeded):
        vault.disable_hello(hello)
    assert bytes(vault._key) == old_key
    vault.disable_hello(hello, PHRASE)
    assert bytes(vault._key) != old_key
    status = vault.status()
    assert status["hello"] is False and status["hello_damaged"] is False
    assert hello.ops("forget") == [wallet_slots.hello_name(vault._hdr.file_id)]
    vault.lock()
    path.write_bytes(old_slots)
    hello.answer = lambda name, challenge: old_signature
    with pytest.raises(WalletError):
        vault.unlock_with_hello(hello)
    assert not vault.unlocked
    hello.answer = None
    path.unlink()
    vault.unlock(PHRASE)
    assert [row["handle"] for row in vault.list_items()] == [handle]


def test_a_damaged_hello_entry_on_the_page_offers_off_with_the_passphrase(client):
    test_client, app, headers, hello = client
    test_client.post("/api/wallet/setup", json={"passphrase": PHRASE, "currency": "USD"}, headers=headers)
    on = test_client.post("/api/wallet/hello", json={"enabled": True, "passphrase": PHRASE}, headers=headers)
    assert on.status_code == 200
    put_record(app.state.wallet, planted=1)
    status = test_client.get("/api/wallet").json()
    assert status["hello"] is False and status["hello_damaged"] is True
    asked = test_client.post("/api/wallet/hello", json={"enabled": False}, headers=headers)
    assert asked.status_code == 409 and asked.json()["code"] == "wallet_passphrase"
    off = test_client.post("/api/wallet/hello", json={"enabled": False, "passphrase": PHRASE}, headers=headers)
    assert off.status_code == 200 and off.json()["hello_damaged"] is False and hello.calls[-1][0] == "forget"


def test_a_crash_between_the_two_writes_leaves_an_openable_wallet(tmp_path, monkeypatch):
    vault, clock, hello = with_hello(tmp_path)
    handle = login(vault)
    text = vault.make_recovery_key(PHRASE, hello)

    class Crash(BaseException):
        pass

    def crash(*args, **kwargs):
        raise Crash

    real_save = Wallet._save_slots
    monkeypatch.setattr(Wallet, "_save_slots", crash)
    with pytest.raises(Crash):
        vault.change_passphrase(PHRASE, NEW)  # wallet.enc is written; the process "dies" before wallet.slots.
    monkeypatch.setattr(Wallet, "_save_slots", real_save)
    restarted = Wallet(vault.root, protect=fake_protect, clock=clock, memory=FakeMemory().pair())
    assert restarted.status()["recovery"] is True  # The stale slots file is still there...
    with pytest.raises(WalletError) as stale_key:
        restarted.unlock_with_recovery(text)  # ...and opens nothing: K is new.
    assert str(stale_key.value) == wallet.RECOVERY_UNUSABLE
    with pytest.raises(WalletError):
        restarted.unlock_with_hello(hello)
    restarted.unlock(NEW)  # The passphrase opens it, with every item.
    assert [row["handle"] for row in restarted.list_items()] == [handle]
    status = restarted.status()  # Third review: the stale recovery slot is dropped and the page told once.
    assert status["recovery"] is False and status["recovery_lost"] is True
    assert "recovery" not in wallet_slots.read(restarted.root / wallet_slots.FILE, restarted._hdr.file_id)
    restarted.lock()
    with pytest.raises(WalletError) as none:
        restarted.unlock_with_recovery(text)
    assert str(none.value) == wallet.RECOVERY_NONE


def test_the_three_strike_pause_survives_a_restart_and_a_lower_count_on_disk(tmp_path):
    vault, clock, hello = with_hello(tmp_path)
    vault.lock()
    stranger = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    hello.answer = lambda name, challenge: stranger.sign(challenge, padding.PKCS1v15(), hashes.SHA256())
    for _ in range(wallet.HELLO_FAILURES):
        with pytest.raises(WalletError):
            vault.unlock_with_hello(hello)
    hello.answer = None
    record = json.loads((vault.root / wallet_slots.FILE).read_text(encoding="utf-8"))["slots"]["hello"]
    assert record["strikes"] == wallet.HELLO_FAILURES
    restarted = Wallet(vault.root, protect=fake_protect, clock=clock, memory=FakeMemory().pair())
    assert restarted.status()["hello_blocked"] is True
    with pytest.raises(WalletError) as paused:
        restarted.unlock_with_hello(hello)
    assert str(paused.value) == wallet.HELLO_BLOCKED
    put_record(vault, strikes=1)  # A lower count on disk never lowers the one held here.
    assert vault.status()["hello_blocked"] is True
    vault.unlock(PHRASE)  # The passphrase typed: the count starts again, on disk too.
    assert "strikes" not in json.loads((vault.root / wallet_slots.FILE).read_text(encoding="utf-8"))["slots"]["hello"]
    vault.lock()
    vault.unlock_with_hello(hello)
    assert vault.unlocked


@pytest.mark.parametrize("before", [False, True])
def test_a_timed_out_enrol_removes_the_entry_and_says_turn_hello_on_again(tmp_path, before):
    vault, _ = make(tmp_path)
    hello = FakeHello()
    if before:
        vault.enable_hello(hello, PHRASE)
    name = wallet_slots.hello_name(vault._hdr.file_id)
    real_enroll = hello.enroll

    def timed_out(name_):
        real_enroll(name_)  # Windows replaced the key...
        raise wallet_hello.HelloError(wallet_hello.TIMED_OUT)  # ...and then the 180 s kill came.

    hello.enroll = timed_out
    with pytest.raises(WalletError) as failed:
        vault.enable_hello(hello, PHRASE)
    assert str(failed.value) == (wallet.HELLO_AGAIN if before else wallet_hello.TIMED_OUT)
    assert "Turn Windows Hello on again." in wallet.HELLO_AGAIN
    assert vault.status()["hello"] is False and hello.ops("forget") == [name]


# ---- Windows Hello, mode "session": the quick unlock ----------------------------------------------


def test_an_idle_lock_keeps_a_held_copy_and_hello_opens_it_without_the_passphrases_window(tmp_path):
    vault, clock, hello = with_hello(tmp_path, mode="session")
    handle = login(vault)
    key = bytes(vault._key)
    idle_lock(vault, clock)
    assert vault._held is not None and key not in vault._held  # Protected, never the plain key.
    assert vault.memory.protected == 1
    assert vault.status()["hello_ready"] is True
    assert wallet_session.current() is None  # Locked all the same: no value held for masking.
    with pytest.raises(WalletLocked):
        vault.list_items()
    vault.unlock_with_hello(hello)
    assert vault.unlocked and vault.memory.unprotected == 1 and vault._held is None
    with pytest.raises(WalletPhraseNeeded):  # Hello isn't the passphrase: Copy password asks.
        vault.secret_for(handle, "password", purpose="copy")
    vault.confirm_with_hello(hello)  # Hello instead, for Copy password.
    vault.secret_for(handle, "password", purpose="copy")
    idle_lock(vault, clock)  # And again, after a Hello unlock.
    vault.unlock_with_hello(hello)
    assert vault.unlocked


@pytest.mark.parametrize("ending", ["lock now", "restart", "passphrase change", "hello off", "hold", "lockdown"])
def test_hello_cant_unlock_after_what_ends_the_held_copy(tmp_path, ending):
    vault, clock, hello = with_hello(tmp_path, mode="session")
    if ending == "lock now":
        vault.lock()
    elif ending == "restart":
        idle_lock(vault, clock)
        vault = Wallet(vault.root, protect=fake_protect, clock=clock, memory=FakeMemory().pair())
    elif ending == "passphrase change":
        vault.change_passphrase(PHRASE, NEW)
        idle_lock(vault, clock)
    elif ending == "hello off":
        with pytest.raises(WalletPhraseNeeded):
            vault.disable_hello(hello)  # Third review: in any mode.
        vault.disable_hello(hello, PHRASE)
        idle_lock(vault, clock)
    elif ending == "hold":
        idle_lock(vault, clock)
        clock.now += wallet.HELLO_HOLD
    else:
        idle_lock(vault, clock)
        assert vault.status()["hello_ready"] is True
        vault.forget_quick_unlock()  # What lockdown's switch calls (wallet_web.install).
    assert vault.status()["hello_ready"] is False
    with pytest.raises(WalletError) as refused:
        vault.unlock_with_hello(hello)
    assert str(refused.value) in (wallet.HELLO_NOT_READY, wallet.HELLO_NONE)
    assert not vault.unlocked
    if ending == "passphrase change":
        vault.unlock(NEW)  # Typed at an unlock, the quick unlock follows the next idle lock again.
        idle_lock(vault, clock)
        vault.unlock_with_hello(hello)
        assert vault.unlocked


def test_no_held_copy_is_made_while_lockdown_is_on(tmp_path):
    vault, clock, hello = with_hello(tmp_path, mode="session")
    vault.hold_allowed = lambda: not lockdown.active()
    lockdown._active = True
    idle_lock(vault, clock)
    assert vault._held is None and vault.status()["hello_ready"] is False


def test_three_failed_hello_checks_end_the_held_copy_and_a_cancel_counts_for_nothing(tmp_path):
    vault, clock, hello = with_hello(tmp_path, mode="session")
    idle_lock(vault, clock)
    hello.cancel_sign = True
    for _ in range(5):
        with pytest.raises(WalletError) as cancelled:
            vault.unlock_with_hello(hello)
        assert str(cancelled.value) == wallet_hello.CANCELLED and not vault.unlocked
    hello.cancel_sign = False
    stranger = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    hello.answer = lambda name, challenge: stranger.sign(challenge, padding.PKCS1v15(), hashes.SHA256())
    for _ in range(wallet.HELLO_FAILURES - 1):
        with pytest.raises(WalletError) as wrong:
            vault.unlock_with_hello(hello)  # Another key's signature: refused, and counted.
        assert str(wrong.value) == wallet.HELLO_WRONG
    assert vault.status()["hello_ready"] is True
    hello.answer = None
    hello.fail_sign = True
    with pytest.raises(WalletError):
        vault.unlock_with_hello(hello)  # A provider error counts too: the third.
    assert vault.status()["hello_ready"] is False and vault._held is None
    hello.fail_sign = False
    with pytest.raises(WalletError) as refused:
        vault.unlock_with_hello(hello)
    assert str(refused.value) == wallet.HELLO_BLOCKED
    vault.unlock(PHRASE)  # The passphrase typed: Hello may be tried again (after the next idle lock).
    idle_lock(vault, clock)
    vault.unlock_with_hello(hello)
    assert vault.unlocked


def test_a_signature_over_an_old_challenge_is_refused(tmp_path):
    """Mode "session": every unlock signs a fresh random challenge, so a signature seen once is useless."""
    vault, clock, hello = with_hello(tmp_path, mode="session")
    idle_lock(vault, clock)
    vault.unlock_with_hello(hello)
    old_challenge, old_signature = hello.signed[-1]
    idle_lock(vault, clock)
    asked = []
    hello.answer = lambda name, challenge: asked.append(challenge) or old_signature
    with pytest.raises(WalletError) as replayed:
        vault.unlock_with_hello(hello)
    assert str(replayed.value) == wallet.HELLO_WRONG and not vault.unlocked
    assert asked and asked[0] != old_challenge and len(asked[0]) == wallet.CHALLENGE_BYTES
    with pytest.raises(WalletError) as replayed:
        vault.confirm_with_hello(hello)  # Locked: the confirm needs an open Wallet first.
    assert isinstance(replayed.value, WalletLocked)


@pytest.mark.parametrize("mode", ["always", "session"])
def test_a_hello_unlock_never_resets_the_passphrases_failure_count(tmp_path, mode):
    vault, clock, hello = with_hello(tmp_path, mode=mode)
    idle_lock(vault, clock)
    for _ in range(2):
        with pytest.raises(WalletError):
            vault.unlock(WRONG)
    assert vault._failures == 2
    vault.unlock_with_hello(hello)
    assert vault.unlocked and vault._failures == 2
    vault.confirm_with_hello(hello)
    assert vault._failures == 2


@pytest.mark.parametrize("mode", ["always", "session"])
def test_a_hello_unlock_and_confirm_never_reach_what_needs_the_passphrase_typed(tmp_path, mode):
    """Review finding 2, walked as the reviewer described: Hello unlock, Hello confirm, then each change that needs
    the passphrase typed in the request is refused, and nothing was changed."""
    vault, clock, hello = with_hello(tmp_path, mode=mode)
    idle_lock(vault, clock)
    vault.unlock_with_hello(hello)
    vault.confirm_with_hello(hello)  # The PHRASE_WINDOW is open now.
    before = (vault.root / wallet.FILE).read_bytes(), (vault.root / wallet_slots.FILE).read_bytes()
    refusals = {
        "recovery key": lambda: vault.make_recovery_key(None),
        "hello on again": lambda: vault.enable_hello(hello, None),
        "hello mode": lambda: vault.set_hello_mode(hello, None, "session" if mode == "always" else "always"),
        "change the passphrase": lambda: vault.change_passphrase(None, NEW),
        "remove the passphrase": lambda: vault.change_passphrase(None, None),
        "purchase check off": lambda: vault.set_purchase_check(False, confirm=wallet.PURCHASE_OFF_CONFIRM),
        "full access no ask": lambda: vault.set_full_access_no_ask(True),
    }
    for what, call in refusals.items():
        with pytest.raises(WalletError):
            call()
        assert vault.unlocked, what
    assert ((vault.root / wallet.FILE).read_bytes(), (vault.root / wallet_slots.FILE).read_bytes()) == before
    settings = vault.settings()
    assert settings["purchase_check"] is True and settings["full_access_no_ask"] is False
    assert vault.status()["recovery"] is False


def test_turning_hello_off_forgets_this_wallets_key_even_when_windows_fails_to(tmp_path):
    vault, clock, hello = with_hello(tmp_path)
    name = vault.hello_credential()
    stale(vault, clock)
    hello.forget_fails = True
    with pytest.raises(WalletPhraseNeeded):
        vault.disable_hello(hello)  # Off in "always" changes K: the passphrase typed.
    vault.disable_hello(hello, PHRASE)
    assert hello.ops("forget") == [name] and vault.status()["hello"] is False
    assert [row["outcome"] for row in vault.activity() if row["field"] == "windows_hello"] == [
        "turned_off",
        "turned_on",
    ]
    vault.disable_hello(hello)  # Off again: nothing to forget, Windows isn't asked.
    assert hello.ops("forget") == [name]


def test_a_lock_while_windows_asks_makes_turning_hello_on_refuse(tmp_path):
    vault, _ = make(tmp_path)

    class LocksMidway(FakeHello):
        def sign(self, name, challenge):
            vault.lock()
            return super().sign(name, challenge)

    with pytest.raises(WalletLocked):
        vault.enable_hello(LocksMidway(), PHRASE)
    vault.unlock(PHRASE)
    assert vault.status()["hello"] is False


@pytest.mark.skipif(sys.platform != "win32", reason="CryptProtectMemory is Windows'")
def test_the_real_process_memory_protection_round_trips_in_this_process():
    """wallet_memory: in-process only (no prompt, no file, no other process). The protected bytes aren't the key."""
    key = secrets.token_bytes(32)
    held = wallet_memory.protect(key)
    assert held != key and len(held) == 32
    assert wallet_memory.unprotect(held) == key
    with pytest.raises(ValueError):
        wallet_memory.protect(bytes(20))


# ---- The provider (wallet_hello): its answers, never Windows -------------------------------------

NAME = "Foldmate Wallet 0123456789ab"


@pytest.mark.parametrize(
    ("why", "message", "cancelled"),
    [
        ("unsupported", wallet_hello.NOT_SET_UP, False),
        ("cancelled", wallet_hello.CANCELLED, True),
        ("locked", wallet_hello.DEVICE_LOCKED, False),
        ("notfound", wallet_hello.NOT_TURNED_ON, False),
        ("timeout", wallet_hello.TIMED_OUT, False),
        ("error", wallet_hello.NO_ANSWER, False),
        ("<script>", wallet_hello.NO_ANSWER, False),
        (None, wallet_hello.NO_ANSWER, False),
    ],
)
def test_the_providers_failures_are_fixed_texts(monkeypatch, why, message, cancelled):
    monkeypatch.setattr(wallet_hello.sys, "platform", "win32")
    monkeypatch.setattr(wallet_hello, "run_script", lambda op, name, data, seal, timeout: {"ok": False, "why": why})
    provider = wallet_hello.Provider()
    for call in (lambda: provider.enroll(NAME), lambda: provider.sign(NAME, bytes(32)), lambda: provider.forget(NAME)):
        with pytest.raises(wallet_hello.HelloError) as failed:
            call()
        assert str(failed.value) == message and failed.value.cancelled is cancelled
    assert provider.available() is False
    assert "cancel it" in wallet_hello.TIMED_OUT  # A timeout says Windows' prompt may still be open.


def test_the_provider_checks_names_answers_and_sends_data_only(monkeypatch):
    monkeypatch.setattr(wallet_hello.sys, "platform", "win32")
    seen = []
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    signature = key.sign(bytes(range(32)), padding.PKCS1v15(), hashes.SHA256())
    answers = {"public": base64.b64encode(der(key)).decode()}
    seals = []
    raw_out = []

    def run(op, name, data, seal, timeout):
        """As the script answers: for sign, only the signature sealed under the one-time key it was given."""
        seen.append((op, name, data))
        answer = {"ok": True, "available": True, **answers}
        if op == "sign" and "sealed" not in answers:
            one_time = base64.b64decode(seal)
            seals.append(one_time)
            answer["sealed"] = wallet_hello.seal(one_time, signature)
        raw_out.append(json.dumps(answer).encode())  # What would be on PowerShell's stdout.
        return answer

    monkeypatch.setattr(wallet_hello, "run_script", run)
    provider = wallet_hello.Provider()
    assert provider.enroll(NAME) == der(key)
    challenge = bytes(range(32))
    assert provider.sign(NAME, challenge) == signature
    assert seen[-1] == ("sign", NAME, base64.b64encode(challenge).decode())
    # The transport: the signature never crosses stdout as itself, in any spelling.
    out = raw_out[-1]
    for spelling in (signature, base64.b64encode(signature), signature.hex().encode(), signature.hex().upper().encode()):
        assert spelling not in out
    assert set(json.loads(out)) == {"ok", "available", "public", "sealed"}
    assert len(seals) == 1 and len(seals[0]) == 32
    provider.sign(NAME, challenge)
    assert seals[1] != seals[0]  # A fresh one-time key for every signature.
    # A sealed answer that was changed, or sealed under another key, gives nothing.
    good = wallet_hello.seal(seals[1], signature)
    flipped = bytearray(base64.b64decode(good))
    flipped[20] ^= 1
    for bad in (base64.b64encode(bytes(flipped)).decode(), wallet_hello.seal(bytes(32), signature)):
        with pytest.raises(wallet_hello.HelloError):
            wallet_hello.unseal(seals[1], bad)
    assert wallet_hello.unseal(seals[1], good) == signature
    count = len(seen)
    for bad in ("Foldmate Wallet", "Foldmate Wallet 0123456789AB", "Foldmate Wallet 0123456789ab\n", "x", None):
        for call in (
            lambda bad=bad: provider.enroll(bad),
            lambda bad=bad: provider.sign(bad, challenge),
            lambda bad=bad: provider.forget(bad),
        ):
            with pytest.raises(wallet_hello.HelloError):
                call()
    assert len(seen) == count  # A bad name never reaches the script.
    for bad in ("not base64!", base64.b64encode(bytes(10)).decode(), 7, "A" * 50000, good):
        answers["sealed"] = bad  # good: sealed under an earlier one-time key, not this call's.
        with pytest.raises(wallet_hello.HelloError):
            provider.sign(NAME, challenge)
    for bad in (b"", bytes(65), "text"):
        with pytest.raises(wallet_hello.HelloError):
            provider.sign(NAME, bad)
    seen.clear()
    assert provider.available() is True and provider.available() is True
    assert [op for op, _, _ in seen] == ["available"]


def test_the_provider_runs_one_fixed_script_from_windows_own_system_folder(monkeypatch):
    command = wallet_hello.command()
    assert command[0] == str(wallet_hello.system_folder() / "WindowsPowerShell" / "v1.0" / "powershell.exe")
    monkeypatch.setenv("SystemRoot", r"D:\elsewhere")  # The environment is not asked.
    assert wallet_hello.command()[0] == command[0]
    assert command[1:4] == ["-NoProfile", "-NonInteractive", "-Command"] and command[4] == wallet_hello.SCRIPT
    script = wallet_hello.SCRIPT
    assert "-cnotmatch '^Foldmate Wallet [0-9a-f]{12}$'" in script and "ReplaceExisting" in script
    assert "X509SubjectPublicKeyInfo" in script
    assert "HMACSHA256" in script and "CipherMode]::CBC" in script and "EncodeToBase64String($signed" not in script
    for variable in (
        "$env:FOLDMATE_HELLO_OP",
        "$env:FOLDMATE_HELLO_NAME",
        "$env:FOLDMATE_HELLO_DATA",
        "$env:FOLDMATE_HELLO_SEAL",
    ):
        assert variable in script
    for reach in ("Invoke-Expression", "iex ", "Start-Process", "Invoke-WebRequest", "DownloadString", "http"):
        assert reach not in script


def test_the_test_session_never_reaches_windows_hello():
    with pytest.raises(AssertionError):
        wallet_hello.run_script("available", "", "", "", 1)
    assert wallet_web.HELLO.available() is False


# ---- Where the slots file lives ------------------------------------------------------------------


def test_the_slots_file_is_treated_exactly_as_the_wallet_file():
    assert {"wallet.enc", "wallet.slots"} <= profile_storage.TOP_FILES
    assert {"wallet.enc", "wallet.slots"} <= release_manifest.FORBIDDEN
    assert backup_format.allowed_name(wallet_slots.FILE) is False


def test_the_slots_file_goes_with_its_profile(tmp_path):
    from bot_shell.profile_storage import SavedData
    from bot_shell.profiles import Profiles

    home = tmp_path / "home"
    profile = home / "profiles" / ("ab" * 16)
    profile.mkdir(parents=True)
    (profile / "state.enc").write_bytes(b"synthetic")
    (profile / "state-key.dpapi").write_bytes(b"synthetic")
    vault = Wallet(profile, protect=fake_protect, clock=Clock(), memory=FakeMemory().pair())
    vault.setup(passphrase=PHRASE)
    vault.make_recovery_key(PHRASE)
    vault.lock()
    saved = SavedData(Profiles(home), tmp_path / "elsewhere", set())
    assert wallet_slots.FILE in saved.scan("profile", "ab" * 16).files
    review = saved.review("profile", "ab" * 16)
    assert saved.delete(review["review_token"], review["confirmation"])["deleted"] is True
    assert not (profile / wallet_slots.FILE).exists()


# ---- The page's routes ---------------------------------------------------------------------------


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(wallet_web, "PROTECT", fake_protect)
    memory = FakeMemory()
    monkeypatch.setattr(wallet_web, "MEMORY", memory.pair())
    hello = FakeHello()
    monkeypatch.setattr(wallet_web, "HELLO", hello)
    store = EncryptedStore(tmp_path / "state.enc", AESGCM.generate_key(bit_length=256))
    app = create_app(store, "key")
    app.test_store = store
    with TestClient(app, base_url=ORIGIN) as test_client:
        csrf = test_client.post("/api/unlock", json={"key": "key"}, headers={"Origin": ORIGIN}).json()["csrf"]
        yield test_client, app, {"Origin": ORIGIN, "X-CSRF-Token": csrf}, hello
    store.close()


def page_idle_lock(app) -> None:
    vault = app.state.wallet
    with vault._lock:
        vault._touched -= vault._doc["settings"]["idle_seconds"] + 1
    assert vault.unlocked is False


def test_the_recovery_key_is_in_one_answer_only(client):
    test_client, app, headers, hello = client
    bodies = []

    def keep(answer, status=200):
        assert answer.status_code == status, answer.text
        bodies.append(answer.text)
        return answer.json()

    keep(test_client.post("/api/wallet/setup", json={"passphrase": PHRASE, "currency": "USD"}, headers=headers))
    asked = keep(test_client.post("/api/wallet/recovery-key", json={}, headers=headers), 409)
    assert asked["code"] == "wallet_passphrase"  # Every time, even just after setup.
    made = test_client.post("/api/wallet/recovery-key", json={"passphrase": PHRASE}, headers=headers)
    assert made.status_code == 200
    key = made.json()["recovery_key"]
    assert made.json()["recovery"] is True and made.json()["recovery_made"]
    assert made.headers["cache-control"] == "no-store"
    keep(test_client.get("/api/wallet"))
    keep(test_client.get("/api/wallet/state"))
    keep(test_client.get("/api/wallet/activity"))
    keep(test_client.post("/api/wallet/hello", json={"enabled": True, "passphrase": PHRASE}, headers=headers))
    keep(test_client.post("/api/wallet/lock", json={}, headers=headers))
    wrong = keep(
        test_client.post("/api/wallet/unlock-recovery", json={"recovery_key": "A" * 32}, headers=headers), 409
    )
    assert wrong["detail"] == wallet.RECOVERY_WRONG
    opened = keep(test_client.post("/api/wallet/unlock-recovery", json={"recovery_key": key}, headers=headers))
    assert opened["recovering"] is True and opened["unlocked"] is True and "settings" not in opened
    refused = keep(test_client.get("/api/wallet/items"), 409)
    assert refused["code"] == "wallet_recovering" and refused["detail"] == wallet.RECOVERING
    keep(test_client.post("/api/wallet/recovery-key", json={"passphrase": PHRASE}, headers=headers), 409)
    keep(test_client.get("/api/wallet"))
    reset = keep(test_client.post("/api/wallet/reset-passphrase", json={"new": NEW}, headers=headers))
    assert reset["hello"] is False and reset["recovery"] is False  # Hello is off after a recovery.
    assert len(hello.ops("forget")) == 1
    keep(test_client.get("/api/wallet/activity"))
    keep(test_client.post("/api/wallet/lock", json={}, headers=headers))
    keep(test_client.post("/api/wallet/unlock-recovery", json={"recovery_key": key}, headers=headers), 409)
    keep(test_client.post("/api/wallet/unlock", json={"passphrase": NEW}, headers=headers))
    plain = key.replace("-", "")
    for body in bodies:
        assert key not in body and plain not in body and plain.lower() not in body.lower()
        for secret in (PHRASE, NEW):
            assert secret not in body


def test_hello_session_mode_on_the_page_needs_the_passphrase_and_unlocks_only_when_ready(client):
    test_client, app, headers, hello = client
    test_client.post("/api/wallet/setup", json={"passphrase": PHRASE, "currency": "USD"}, headers=headers)
    asked = test_client.post("/api/wallet/hello", json={"enabled": True}, headers=headers)
    assert asked.status_code == 409 and asked.json()["code"] == "wallet_passphrase" and hello.calls == []
    wrong = test_client.post("/api/wallet/hello", json={"enabled": True, "passphrase": WRONG}, headers=headers)
    assert wrong.status_code == 409 and wrong.json()["detail"] == wallet.PHRASE_WRONG_SIGN_IN
    on = test_client.post(
        "/api/wallet/hello", json={"enabled": True, "passphrase": PHRASE, "mode": "session"}, headers=headers
    )
    assert on.status_code == 200 and on.json()["hello"] is True and on.json()["hello_mode"] == "session"
    status = test_client.get("/api/wallet?hello=1").json()  # Sign-in and recovery's own read (1.1.77): Windows is asked.
    assert status["hello_available"] is True and status["hello_made"] and status["hello_ready"] is False
    # Mode "session", Lock now: Hello isn't ready (the passphrase opens it next).
    test_client.post("/api/wallet/lock", json={}, headers=headers)
    locked = test_client.get("/api/wallet/state").json()
    assert locked["hello"] is True and locked["hello_ready"] is False
    refused = test_client.post("/api/wallet/unlock-hello", json={}, headers=headers)
    assert refused.status_code == 409 and refused.json()["detail"] == wallet.HELLO_NOT_READY
    test_client.post("/api/wallet/unlock", json={"passphrase": PHRASE}, headers=headers)
    page_idle_lock(app)
    assert test_client.get("/api/wallet/state").json()["hello_ready"] is True
    hello.cancel_sign = True
    cancelled = test_client.post("/api/wallet/unlock-hello", json={}, headers=headers)
    assert cancelled.status_code == 409 and cancelled.json()["detail"] == wallet_hello.CANCELLED
    hello.cancel_sign = False
    opened = test_client.post("/api/wallet/unlock-hello", json={}, headers=headers)
    assert opened.status_code == 200 and opened.json()["unlocked"] is True
    assert test_client.post("/api/wallet/confirm-hello", json={}, headers=headers).json() == {"confirmed": True}
    asked = test_client.post("/api/wallet/hello", json={"enabled": False}, headers=headers)
    assert asked.status_code == 409 and asked.json()["code"] == "wallet_passphrase"  # In "session" too.
    off = test_client.post("/api/wallet/hello", json={"enabled": False, "passphrase": PHRASE}, headers=headers)
    assert off.status_code == 200 and off.json()["hello"] is False and hello.calls[-1][0] == "forget"


def test_lockdown_ends_the_quick_unlock_on_the_page(client):
    test_client, app, headers, hello = client
    test_client.post("/api/wallet/setup", json={"passphrase": PHRASE, "currency": "USD"}, headers=headers)
    test_client.post(
        "/api/wallet/hello", json={"enabled": True, "passphrase": PHRASE, "mode": "session"}, headers=headers
    )
    page_idle_lock(app)
    assert test_client.get("/api/wallet/state").json()["hello_ready"] is True
    asyncio.run(lockdown.change(app.test_store, True))  # The switch itself: saved, then its listeners.
    assert lockdown.active()
    assert test_client.get("/api/wallet/state").json()["hello_ready"] is False


def test_hello_always_mode_on_the_page_and_the_mode_switch(client):
    test_client, app, headers, hello = client
    test_client.post("/api/wallet/setup", json={"passphrase": PHRASE, "currency": "USD"}, headers=headers)
    bad = test_client.post(
        "/api/wallet/hello", json={"enabled": True, "passphrase": PHRASE, "mode": "sometimes"}, headers=headers
    )
    assert bad.status_code == 400 and hello.calls == []
    on = test_client.post("/api/wallet/hello", json={"enabled": True, "passphrase": PHRASE}, headers=headers)
    assert on.status_code == 200 and on.json()["hello_mode"] == "always"  # The default.
    test_client.post("/api/wallet/lock", json={}, headers=headers)
    locked = test_client.get("/api/wallet/state").json()
    assert locked["hello_ready"] is True and locked["hello_blocked"] is False
    opened = test_client.post("/api/wallet/unlock-hello", json={}, headers=headers)
    assert opened.status_code == 200 and opened.json()["unlocked"] is True
    asked = test_client.post("/api/wallet/hello-mode", json={"mode": "session"}, headers=headers)
    assert asked.status_code == 409 and asked.json()["code"] == "wallet_passphrase"
    switched = test_client.post(
        "/api/wallet/hello-mode", json={"mode": "session", "passphrase": PHRASE}, headers=headers
    )
    assert switched.status_code == 200 and switched.json()["hello_mode"] == "session"
    back = test_client.post("/api/wallet/hello-mode", json={"mode": "always", "passphrase": PHRASE}, headers=headers)
    assert back.status_code == 200 and back.json()["hello_mode"] == "always"
    bad = test_client.post("/api/wallet/hello-mode", json={"mode": 7, "passphrase": PHRASE}, headers=headers)
    assert bad.status_code == 400


def test_removing_the_passphrase_on_the_page_forgets_this_wallets_hello_key(client):
    test_client, app, headers, hello = client
    test_client.post("/api/wallet/setup", json={"passphrase": PHRASE, "currency": "USD"}, headers=headers)
    test_client.post("/api/wallet/hello", json={"enabled": True, "passphrase": PHRASE}, headers=headers)
    name = app.state.wallet.hello_credential()
    answer = test_client.post("/api/wallet/passphrase", json={"current": PHRASE, "remove": True}, headers=headers)
    assert answer.status_code == 200 and answer.json()["passphrase"] is False and answer.json()["hello"] is False
    assert hello.calls[-1] == ("forget", name)


@pytest.mark.parametrize("data", [{}, {"recovery_key": ""}, {"recovery_key": 7}, {"recovery_key": ["x"]}])
def test_an_empty_recovery_key_is_an_invalid_request(client, data):
    test_client, _, headers, _ = client
    test_client.post("/api/wallet/setup", json={"passphrase": PHRASE, "currency": "USD"}, headers=headers)
    test_client.post("/api/wallet/lock", json={}, headers=headers)
    answer = test_client.post("/api/wallet/unlock-recovery", json=data, headers=headers)
    assert answer.status_code == 400 and answer.json()["detail"] == wallet_web.RECOVERY_KEY_FIELD


def test_the_blocking_calls_run_off_the_event_loop(client, monkeypatch):
    test_client, app, headers, hello = client
    test_client.post("/api/wallet/setup", json={"passphrase": PHRASE, "currency": "USD"}, headers=headers)
    loops = []
    real_sign = hello.sign

    def sign(name, challenge):
        try:
            asyncio.get_running_loop()
            loops.append("on the loop")
        except RuntimeError:
            loops.append("in a thread")
        return real_sign(name, challenge)

    monkeypatch.setattr(hello, "sign", sign)
    on = test_client.post("/api/wallet/hello", json={"enabled": True, "passphrase": PHRASE}, headers=headers)
    assert on.status_code == 200
    assert loops == ["in a thread"]
