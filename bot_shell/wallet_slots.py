"""More ways to open the Wallet than its master passphrase (1.2 chunk two; the owner, 2026-11-12: "Yes to recovery
key ... and yes windows hello"), in a small file beside it, so wallet.enc's own format is untouched (an older build
reads the Wallet as before and ignores this file).

File, wallet.slots in the profile folder (out of backups, exactly as wallet.enc is):
  JSON {"v": 1, "file_id": hex(16 bytes), "slots": {"recovery": {...}, "hello": {...}}}

  recovery  an X25519 key pair of its own, so K can be sealed again whenever it changes, without the recovery key.
            {"salt": hex(16), "wrapped": base64, "public": base64(32), "sealed": base64, "check": hex,
             "vouch_salt": hex(16), "vouch": base64, "made": seconds}
            wrapped = DPAPI(nonce(12) || AES-256-GCM_KEK(the private key)), AAD = MAGIC || "recovery" || NUL ||
              file id || salt; KEK = scrypt(the recovery key's 20 bytes, salt, n=2**17, r=8, p=1).
            sealed = DPAPI(ephemeral public(32) || nonce(12) || AES-256-GCM(HKDF(X25519 shared secret), K)), bound
              to the file id and the public key.
            vouch = DPAPI(HMAC-SHA256(scrypt(passphrase, vouch_salt), file id || public || SHA-256(K))): K is only
              ever sealed to a public key the passphrase vouches for with today's K (third review: not K alone,
              which the program shut out by a change of K already holds), so one planted in the file, by anyone
              without the passphrase, is dropped, never used. It is made again at every change of K (the passphrase
              is typed for each), so an older entry put back, such as a replaced key's, is vouched for by nothing
              (fourth review). DPAPI: a copy of wallet.slots alone gives no way to test passphrases, as with the
              header. wallet.enc's header is not used for this: its layout stays what older builds read.
            check = HMAC-SHA256(K, file id || sealed): tells a slot holding today's K from a stale one.
            The recovery key is shown once, to be printed or written down, and is never stored.

  hello     Windows Hello (wallet.py has the whole rule), in one of two modes; the owner's default is "always".
            Both keep the Windows credential's public key (base64 DER SubjectPublicKeyInfo) and name (this Wallet's
            own, hello_name), and every signature is checked against that key before anything else.
            "session": {"public", "name", "mode": "session", "made"}: nothing in it opens the Wallet. After the
              passphrase was typed, an idle lock keeps K in this process's memory only, and a Hello signature over a
              fresh random challenge releases it.
            "always":  {"public", "name", "mode": "always", "made", "challenge": base64(32), "salt": hex(16),
              "wrapped": base64}: one more wrapped copy of K, so Hello opens the Wallet at any time, even right after
              Foldmate starts. wrapped as for recovery, with KEK = HKDF-SHA256(the signature over this challenge,
              salt) and AAD = MAGIC || "hello" || NUL || file id || salt || SHA-256(public key) || challenge || name,
              so a swapped key, challenge or name opens nothing. Only an RSA PKCS#1 v1.5 SHA-256 signature, which is
              the same every time for the same challenge, works; wallet.py checks one against the public key before
              it makes this entry. The signature is never stored.

            Both modes may carry "strikes": failed Hello checks in a row, so a restart doesn't clear the pause. It is
            not protected: a program that can write this file can lower or remove it after a restart (within one
            run, wallet.py keeps the higher of disk and memory). That only undoes a pause it could cause anyway.

A slot opens only the Wallet file it was made for, only as its own kind, only on this Windows account (DPAPI). K
changes (wallet.py writes wallet.enc first, in one write) when the passphrase is changed or removed, Windows Hello is
turned off or changes mode, and after a recovery unlock (which also changes the file id). So a copy of an older
wallet.slots, with whatever was once used to open it, opens nothing in the Wallet as it is now; the recovery slot is
sealed again to the new K each time and keeps working. Everything here is removed when the Wallet stops having a
passphrase or is made anew (another file id). This module is pure: no Windows calls (protect/unprotect are handed in,
as wallet.py hands them), no network, no logging."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from bot_shell.secure_store import atomic_write

FILE = "wallet.slots"
MAGIC = b"PRM-WALLET-SLOT-1\x00"
KINDS = ("recovery", "hello")
MODES = ("always", "session")  # Windows Hello's two modes; "always" is the default (wallet.py).
SCRYPT_N = 2**17  # As wallet.SCRYPT_N.
MAX_FILE = 16 * 1024
MAX_WRAPPED = 4096
RECOVERY_BYTES = 20  # 160 bits: 32 base32 characters, in eight groups of four.
CHALLENGE_BYTES = 32
SIGNATURE_BYTES = (256, 1024)  # An RSA signature of 2048 to 8192 bits.
MAX_MADE = 2**40  # An entry's "made" time, in seconds: anything past this is not one we wrote.
PUBLIC_BYTES = (128, 2048)  # A Hello public key, DER SubjectPublicKeyInfo (RSA-2048 is 294 bytes).
HELLO_NAME = re.compile(r"Foldmate Wallet [0-9a-f]{12}")
Protect = Callable[[bytes], bytes]


class Wrong(Exception):
    """The material (the recovery key, or Hello's signature) does not open this slot."""


class Unusable(Exception):
    """The slot or its file can't be read as one made here: treated as not there."""


def hello_name(file_id: bytes) -> str:
    """The Windows Hello credential of this Wallet file: its own name, so two Wallets never share or replace a key."""
    return "Foldmate Wallet " + file_id.hex()[:12]


def new_recovery_key() -> str:
    """A fresh recovery key as the person sees it: XXXX-XXXX-... (A-Z and 2-7, no look-alike digits)."""
    text = base64.b32encode(secrets.token_bytes(RECOVERY_BYTES)).decode("ascii")
    return "-".join(text[at : at + 4] for at in range(0, len(text), 4))


def recovery_bytes(text: Any) -> bytes | None:
    """What a typed recovery key stands for, or None when it can't be one. Spaces, dashes and case don't matter,
    and the digits people mistype for letters are read as those letters (0 as O, 1 as I, 8 as B)."""
    if not isinstance(text, str) or len(text) > 128:
        return None
    plain = "".join(ch for ch in text.upper() if ch not in " -\t\r\n")
    plain = plain.translate(str.maketrans({"0": "O", "1": "I", "8": "B"}))
    if len(plain) != 32:
        return None
    try:
        raw = base64.b32decode(plain)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == RECOVERY_BYTES else None


def hello_binding(public: bytes, challenge: bytes, name: str) -> bytes:
    """What a hello slot is bound to beyond its file and salt: its public key, its challenge and its name."""
    return hashlib.sha256(public).digest() + challenge + name.encode("ascii")


def _aad(kind: str, file_id: bytes, salt: bytes, bind: bytes) -> bytes:
    return MAGIC + kind.encode("ascii") + b"\x00" + file_id + salt + bind


def _kek(kind: str, material: bytes, salt: bytes) -> bytes:
    if kind == "recovery":
        return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=8, p=1).derive(material)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=MAGIC + b"hello").derive(material)


def _material_ok(kind: str, material: Any) -> bool:
    if not isinstance(material, bytes | bytearray):
        return False
    if kind == "recovery":
        return len(material) == RECOVERY_BYTES
    return SIGNATURE_BYTES[0] <= len(material) <= SIGNATURE_BYTES[1]


def wrap(
    kind: str, material: bytes, file_id: bytes, key: bytes, protect: Protect, bind: bytes = b""
) -> dict[str, Any]:
    """A slot holding K for this Wallet file, opened by ``material`` (the recovery key's bytes, or Hello's signature
    over the hello entry's challenge, with ``bind`` = hello_binding)."""
    if kind not in KINDS or len(file_id) != 16 or len(key) != 32 or not _material_ok(kind, material):
        raise ValueError("Not a slot this Wallet can make")
    if (kind == "hello") != bool(bind):
        raise ValueError("Not a slot this Wallet can make")
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    sealed = AESGCM(_kek(kind, bytes(material), salt)).encrypt(nonce, key, _aad(kind, file_id, salt, bind))
    return {"salt": salt.hex(), "wrapped": base64.b64encode(protect(nonce + sealed)).decode("ascii")}


def unwrap(
    kind: str, slot: dict[str, Any], material: bytes, file_id: bytes, unprotect: Protect, bind: bytes = b""
) -> bytes:
    """K from a slot. Wrong: the material isn't this slot's (or the slot isn't bound to what ``bind`` says).
    Unusable: the slot isn't one made here."""
    if kind not in KINDS or not isinstance(slot, dict) or (kind == "hello") != bool(bind):
        raise Unusable
    try:
        salt = bytes.fromhex(slot["salt"])
        outer = base64.b64decode(slot["wrapped"], validate=True)
    except (KeyError, TypeError, ValueError):
        raise Unusable from None
    if len(salt) != 16 or not 1 <= len(outer) <= MAX_WRAPPED:
        raise Unusable
    if not _material_ok(kind, material):
        raise Wrong
    inner = unprotect(outer)
    if len(inner) != 12 + 32 + 16:
        raise Unusable
    try:
        return AESGCM(_kek(kind, bytes(material), salt)).decrypt(
            inner[:12], inner[12:], _aad(kind, file_id, salt, bind)
        )
    except InvalidTag:
        raise Wrong from None


def _seal_kek(shared: bytes, ephemeral: bytes, public: bytes, file_id: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=ephemeral + public, info=MAGIC + b"recovery-seal" + file_id
    ).derive(shared)


def _check(key: bytes, file_id: bytes, sealed: str) -> str:
    """Made with K over the sealed K: tells a slot sealed to today's K from a stale one (a second write that never
    landed). It vouches for nothing else: anyone holding K can make one."""
    return hmac.new(key, MAGIC + b"recovery-check\x00" + file_id + sealed.encode("ascii"), hashlib.sha256).hexdigest()


def vouch(vouch_key: bytes, file_id: bytes, public: bytes, key: bytes) -> bytes:
    """Made with a key only the passphrase gives (wallet.py: scrypt(passphrase, vouch_salt), as the header's KEK): K
    is only ever sealed to a public key the passphrase vouches for. Third review: a vouch made with K would prove
    nothing, since the program being shut out by a change of K already holds K. Fourth review: it covers today's K
    (its SHA-256) as well, so it is made again at every change of K, and an older entry put back (a replaced key's
    printout) is vouched for by nothing. Stored DPAPI-protected (protected_vouch), so a copy of wallet.slots alone
    can't be used to guess the passphrase, as the header's own check can't."""
    digest = hashlib.sha256(MAGIC + b"recovery-k\x00" + key).digest()
    return hmac.new(vouch_key, MAGIC + b"recovery-vouch\x00" + file_id + public + digest, hashlib.sha256).digest()


def protected_vouch(vouch_key: bytes, file_id: bytes, public: bytes, key: bytes, protect: Protect) -> str:
    """The vouch as stored: protected by this Windows account (DPAPI), never the bare HMAC."""
    return base64.b64encode(protect(vouch(vouch_key, file_id, public, key))).decode("ascii")


def _sealed(public: bytes, key: bytes, file_id: bytes, protect: Protect) -> str:
    """K sealed to the recovery key's public key: X25519 with a fresh ephemeral key, HKDF, AES-256-GCM, then DPAPI."""
    ephemeral = X25519PrivateKey.generate()
    mine = ephemeral.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(public))
    nonce = secrets.token_bytes(12)
    body = AESGCM(_seal_kek(shared, mine, public, file_id)).encrypt(
        nonce, key, MAGIC + b"recovery-sealed\x00" + file_id + public
    )
    return base64.b64encode(protect(mine + nonce + body)).decode("ascii")


def recovery_slot(
    material: bytes, file_id: bytes, key: bytes, protect: Protect, vouch_key: bytes, vouch_salt: bytes
) -> dict[str, Any]:
    """The recovery slot: an X25519 key pair of its own. Its private key is wrapped by the recovery key's bytes (wrap,
    as before); K is sealed to its public key, and the passphrase vouches for that public key and this K (vouch). So
    K can be sealed again when it changes (reseal_recovery) without the recovery key, which is never stored."""
    if not _material_ok("recovery", material) or len(file_id) != 16 or len(key) != 32 or len(vouch_salt) != 16:
        raise ValueError("Not a slot this Wallet can make")
    private = X25519PrivateKey.generate()
    raw_private = private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    slot = wrap("recovery", material, file_id, raw_private, protect)
    sealed = _sealed(public, key, file_id, protect)
    return slot | {
        "public": base64.b64encode(public).decode("ascii"),
        "sealed": sealed,
        "check": _check(key, file_id, sealed),
        "vouch_salt": vouch_salt.hex(),
        "vouch": protected_vouch(vouch_key, file_id, public, key, protect),
    }


def vouch_salt(slot: dict[str, Any]) -> bytes:
    """The salt the passphrase's vouch key is made with. Unusable when it isn't one."""
    try:
        salt = bytes.fromhex(slot["vouch_salt"])
    except (KeyError, TypeError, ValueError):
        raise Unusable from None
    if len(salt) != 16:
        raise Unusable
    return salt


def vouched(slot: dict[str, Any], vouch_key: bytes, file_id: bytes, key: bytes, unprotect: Protect) -> bool:
    """Whether the passphrase (its vouch key) vouches for this slot's public key with today's K. False when Windows
    can't unprotect the stored vouch (another account or PC) or it is anything else."""
    try:
        public = _recovery_public(slot)
        stored = unprotect(base64.b64decode(slot["vouch"], validate=True))
    except Exception:
        return False
    return isinstance(stored, bytes) and hmac.compare_digest(stored, vouch(vouch_key, file_id, public, key))


def sealed_for(slot: dict[str, Any], key: bytes, file_id: bytes) -> bool:
    """Whether this slot holds today's K (and not a K from before a change whose second write never landed)."""
    sealed = slot.get("sealed")
    return isinstance(sealed, str) and hmac.compare_digest(str(slot.get("check", "")), _check(key, file_id, sealed))


def _recovery_public(slot: dict[str, Any]) -> bytes:
    try:
        public = base64.b64decode(slot["public"], validate=True)
    except (KeyError, TypeError, ValueError):
        raise Unusable from None
    if len(public) != 32:
        raise Unusable
    return public


def reseal_recovery(
    slot: dict[str, Any], new_key: bytes, file_id: bytes, protect: Protect, vouch_key: bytes, new_salt: bytes
) -> dict[str, Any]:
    """The same recovery slot with the new K sealed in and vouched for again (the passphrase as it now is, a new salt,
    the new K). The caller has checked first that the slot holds today's K (sealed_for) and that the passphrase
    vouches for it with today's K (vouched): K is never sealed to anything else. The recovery key keeps working."""
    public = _recovery_public(slot)
    sealed = _sealed(public, new_key, file_id, protect)
    return dict(slot) | {
        "sealed": sealed,
        "check": _check(new_key, file_id, sealed),
        "vouch_salt": new_salt.hex(),
        "vouch": protected_vouch(vouch_key, file_id, public, new_key, protect),
    }


def open_recovery(slot: dict[str, Any], material: bytes, file_id: bytes, unprotect: Protect) -> bytes:
    """K from the recovery slot. Wrong: the recovery key isn't this slot's. Unusable: the slot isn't one made here."""
    raw_private = unwrap("recovery", slot, material, file_id, unprotect)
    public = _recovery_public(slot)
    try:
        sealed = unprotect(base64.b64decode(slot["sealed"], validate=True))
    except (KeyError, TypeError, ValueError):
        raise Unusable from None
    if len(sealed) != 32 + 12 + 32 + 16:
        raise Unusable
    ephemeral, nonce, body = sealed[:32], sealed[32:44], sealed[44:]
    try:
        private = X25519PrivateKey.from_private_bytes(raw_private)
        shared = private.exchange(X25519PublicKey.from_public_bytes(ephemeral))
        return AESGCM(_seal_kek(shared, ephemeral, public, file_id)).decrypt(
            nonce, body, MAGIC + b"recovery-sealed\x00" + file_id + public
        )
    except (InvalidTag, ValueError):
        raise Unusable from None


def public_bytes(record: dict[str, Any]) -> bytes:
    """A hello entry's public key, as DER. Unusable when it isn't one."""
    try:
        raw = base64.b64decode(record["public"], validate=True)
    except (KeyError, TypeError, ValueError):
        raise Unusable from None
    if not PUBLIC_BYTES[0] <= len(raw) <= PUBLIC_BYTES[1]:
        raise Unusable
    return raw


def challenge_bytes(record: dict[str, Any]) -> bytes:
    """An "always" hello entry's challenge. Unusable when it isn't one."""
    try:
        raw = base64.b64decode(record["challenge"], validate=True)
    except (KeyError, TypeError, ValueError):
        raise Unusable from None
    if len(raw) != CHALLENGE_BYTES:
        raise Unusable
    return raw


def hello_record(
    public: bytes,
    file_id: bytes,
    made: int,
    *,
    mode: str,
    challenge: bytes | None = None,
    slot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The hello entry for this Wallet file. "always" also takes its challenge and its slot (wrap, bound by
    hello_binding); "session" takes neither."""
    if mode not in MODES or len(file_id) != 16 or not PUBLIC_BYTES[0] <= len(public) <= PUBLIC_BYTES[1]:
        raise ValueError("Not a Windows Hello key this Wallet can keep")
    record: dict[str, Any] = {
        "public": base64.b64encode(public).decode("ascii"),
        "name": hello_name(file_id),
        "mode": mode,
        "made": int(made),
    }
    if mode == "always":
        if challenge is None or len(challenge) != CHALLENGE_BYTES or slot is None or set(slot) != {"salt", "wrapped"}:
            raise ValueError("Not a Windows Hello key this Wallet can keep")
        record |= {"challenge": base64.b64encode(challenge).decode("ascii")} | slot
    elif challenge is not None or slot is not None:
        raise ValueError("Not a Windows Hello key this Wallet can keep")
    return record


def _made(raw: dict[str, Any], entry: dict[str, Any]) -> None:
    # When it was made (seconds since 1970), for the page's "made on <date>": not a secret. Anything but a whole,
    # plausible number is left out.
    made = raw.get("made")
    if type(made) is int and 0 <= made < MAX_MADE:
        entry["made"] = made


def _slot_fields(raw: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw.get("salt"), str) or not isinstance(raw.get("wrapped"), str):
        return None
    if len(raw["salt"]) != 32 or len(raw["wrapped"]) > MAX_WRAPPED * 2:
        return None
    return {"salt": raw["salt"], "wrapped": raw["wrapped"]}


def _clean_recovery(raw: Any) -> dict[str, Any] | None:
    """A recovery slot, strictly: its wrapped private key, public key, sealed K, check and the passphrase's vouch."""
    if not isinstance(raw, dict):
        return None
    slot = _slot_fields(raw)
    if slot is None:
        return None
    for name, limit in (("public", 64), ("sealed", 1024), ("check", 64), ("vouch_salt", 32), ("vouch", 1024)):
        if not isinstance(raw.get(name), str) or len(raw[name]) > limit:
            return None
        slot[name] = raw[name]
    if len(slot["check"]) != 64:
        return None
    try:
        _recovery_public(slot)
        vouch_salt(slot)
    except Unusable:
        return None
    _made(raw, slot)
    return slot


def _clean_hello(raw: Any, file_id: bytes) -> dict[str, Any] | None:
    """A hello entry, strictly: a known mode with exactly its fields, a public key, and exactly this Wallet's
    credential name. Anything else means it isn't one made by this build: not there."""
    if not isinstance(raw, dict) or raw.get("mode") not in MODES:
        return None
    mode = raw["mode"]
    allowed = {"public", "name", "mode", "made", "strikes"}
    allowed |= {"challenge", "salt", "wrapped"} if mode == "always" else set()
    if set(raw) - allowed:
        return None
    if not isinstance(raw.get("public"), str) or len(raw["public"]) > 4 * PUBLIC_BYTES[1]:
        return None
    if raw.get("name") != hello_name(file_id):
        return None
    record: dict[str, Any] = {"public": raw["public"], "name": raw["name"], "mode": mode}
    try:
        public_bytes(record)
        if mode == "always":
            slot = _slot_fields(raw)
            if slot is None or not isinstance(raw.get("challenge"), str) or len(raw["challenge"]) > 64:
                return None
            record |= {"challenge": raw["challenge"]} | slot
            challenge_bytes(record)
    except Unusable:
        return None
    _made(raw, record)
    # Failed Hello checks in a row, kept on disk so a restart doesn't clear the pause (second review). Not bound to
    # anything: a count on disk only ever makes Hello stricter (wallet.py takes the higher of disk and memory).
    strikes = raw.get("strikes")
    if type(strikes) is int and 0 < strikes <= 1000:
        record["strikes"] = strikes
    return record


def read(path: Path, file_id: bytes) -> dict[str, dict[str, Any]]:
    """What is saved for this Wallet file: {} when nothing is, the file is another Wallet's, or it can't be read as
    one made here (the passphrase always opens the Wallet)."""
    try:
        if path.stat().st_size > MAX_FILE:
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict) or data.get("v") != 1 or data.get("file_id") != file_id.hex():
        return {}
    entries = data.get("slots")
    if not isinstance(entries, dict):
        return {}
    found = {}
    recovery = _clean_recovery(entries.get("recovery"))
    if recovery is not None:
        found["recovery"] = recovery
    hello = _clean_hello(entries.get("hello"), file_id)
    if hello is not None:
        found["hello"] = hello
    return found


def damaged(path: Path, file_id: bytes) -> set[str]:
    """The kinds saved in wallet.slots that can't be read as made here (fourth review: an entry a program changed
    must not read as simply "off", or Off is never offered and K never changes). A file that can't be read at all,
    or one for another Wallet file (this Wallet's own changes never leave one), counts for both kinds."""
    try:
        if not path.exists():
            return set()
        if path.stat().st_size > MAX_FILE:
            return set(KINDS)
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set(KINDS)
    if not isinstance(data, dict) or data.get("v") != 1 or data.get("file_id") != file_id.hex():
        return set(KINDS)
    entries = data.get("slots")
    if not isinstance(entries, dict):
        return set(KINDS)
    found = set()
    if "recovery" in entries and _clean_recovery(entries["recovery"]) is None:
        found.add("recovery")
    if "hello" in entries and _clean_hello(entries["hello"], file_id) is None:
        found.add("hello")
    return found


def put(path: Path, file_id: bytes, kind: str, entry: dict[str, Any] | None) -> bool:
    """Sets one entry (None removes it) and leaves every other one as it is on disk, even one that can't be read
    (fourth review: a damaged hello entry stays reported until Off or another change of K replaces the file). A
    file that can't be read as this Wallet's is left as it is when removing; True when the file changed."""
    try:
        data = json.loads(path.read_text(encoding="utf-8")) if path.stat().st_size <= MAX_FILE else None
    except FileNotFoundError:
        data = {"v": 1, "file_id": file_id.hex(), "slots": {}}
    except (OSError, ValueError):
        data = None
    readable = isinstance(data, dict) and data.get("v") == 1 and data.get("file_id") == file_id.hex()
    if readable and not isinstance(data.get("slots"), dict):
        readable = False
    if not readable and entry is None:
        return False
    raw = {kind_: value for kind_, value in data["slots"].items() if kind_ in KINDS} if readable else {}
    if entry is None:
        if kind not in raw:
            return False
        raw.pop(kind)
    else:
        raw[kind] = entry
    write(path, file_id, raw)
    return True


def write(path: Path, file_id: bytes, entries: dict[str, dict[str, Any]]) -> None:
    """Save the entries for this Wallet file (only the known kinds), or remove the file when none is left."""
    kept = {kind: entries[kind] for kind in KINDS if kind in entries}
    if not kept:
        path.unlink(missing_ok=True)
        return
    blob = json.dumps({"v": 1, "file_id": file_id.hex(), "slots": kept}, sort_keys=True, separators=(",", ":"))
    atomic_write(path, blob.encode("utf-8"))
