"""Windows Hello for the Wallet (1.2 chunk two; the owner, 2026-11-12: "yes windows hello").

wallet.py has the whole rule and its two modes ("always", the default: a signature over a stored challenge opens a
wrapped copy of the key; "session": a fresh challenge's signature only releases a copy held in memory). This provider
asks Windows for three things, each under one Wallet's own credential name ("Foldmate Wallet " and 12 hex digits of its
file id, so two Wallets never share or replace a key):
- enroll(name): make (or replace) the key; returns its public half (DER SubjectPublicKeyInfo), which wallet.py keeps
  and checks every signature against. Windows asks the person first.
- sign(name, challenge): the key's signature over ``challenge``. Windows asks the person first. The signature is never
  written by the script as itself: Python hands the script a fresh one-time key (an environment variable) and the
  script prints only the signature sealed under it (AES-256-CBC, then HMAC-SHA256, encrypt-then-MAC: seal/unseal
  below), so nothing that logs PowerShell's output or pipeline sees it. Python checks the tag, decrypts, and drops
  the one-time key.
- forget(name): remove the key. available(): whether Hello is set up on this PC (never asks the person).
Windows shows its own Hello prompt for every enrol and every signature; nothing here can skip or answer it.

How: Windows' KeyCredentialManager (Windows.Security.Credentials), called from one fixed Windows PowerShell script, run
from Windows' own system folder (asked of Windows, not read from the environment) by full path with -NoProfile
-NonInteractive, no shell, a timeout, and JSON on stdout. Its only data are the operation, the credential name and, for
a signature, the challenge in base64, all through environment variables; the name is checked on both sides.

Every call blocks (a person may be at the prompt): callers run them in a thread. Every failure is a HelloError with one
of the fixed texts below; ``cancelled`` tells a cancelled prompt from a failure. Nothing here logs or keeps a signature.
This provider has never been run by the tests or the person writing it: tests/conftest.py refuses the script, and every
test hands the Wallet a fake. The owner's own try on a PC with Windows Hello is still needed."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import padding as symmetric_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

NAME = re.compile(r"Foldmate Wallet [0-9a-f]{12}")  # As wallet_slots.HELLO_NAME.
ASK_SECONDS = 180  # Enrol and sign: a person is at Windows' prompt.
QUICK_SECONDS = 30  # Whether Hello is set up; removing a key.
AVAILABLE_TTL = 600.0  # How long "Hello is set up here" is remembered (the page asks often).
# A "no", or no answer: only this long. The page says to set Hello up in Windows Settings and come back.
ABSENT_TTL = 3.0
MAX_OUTPUT = 16 * 1024
MAX_CHALLENGE = 64  # Bytes (wallet.CHALLENGE_BYTES is 32).
SIGNATURE_RANGE = (256, 1024)  # As wallet_slots.SIGNATURE_BYTES: RSA of 2048 to 8192 bits.
PUBLIC_RANGE = (128, 2048)  # As wallet_slots.PUBLIC_BYTES.
SEAL_BYTES = 32  # The one-time key a signature comes back sealed under.
SEAL_ENC, SEAL_MAC = b"foldmate-hello-enc", b"foldmate-hello-mac"

NOT_SET_UP = "Windows Hello isn't set up on this PC."
CANCELLED = "Windows Hello was cancelled."
DEVICE_LOCKED = "Windows Hello is locked for now. Sign in to Windows again, then try again."
NOT_TURNED_ON = "Windows Hello isn't turned on for this Wallet on this PC. Turn it on again."
NO_ANSWER = "Windows Hello didn't answer. Try again, or use your passphrase."
TIMED_OUT = (
    "Windows Hello didn't answer in time. If its window is still open, cancel it, then try again or use your"
    " passphrase."
)

_WHY = {
    "unsupported": NOT_SET_UP,
    "cancelled": CANCELLED,
    "locked": DEVICE_LOCKED,
    "notfound": NOT_TURNED_ON,
    "timeout": TIMED_OUT,
}


class HelloError(Exception):
    """Windows Hello could not do what was asked. The text is one of the fixed texts above."""

    def __init__(self, message: str, *, cancelled: bool = False) -> None:
        super().__init__(message)
        self.cancelled = cancelled


# The one script. It reads FOLDMATE_HELLO_OP (available, enroll, sign, forget), FOLDMATE_HELLO_NAME (checked against
# the one pattern) and, for sign, FOLDMATE_HELLO_DATA (the challenge, base64). It prints one JSON object: {"ok": true,
# ...} or {"ok": false, "why": <a word in _WHY or "error">}.
SCRIPT = r"""
$ErrorActionPreference = 'Stop'
function Say($table) { $table | ConvertTo-Json -Compress }
try {
  $op = [string]$env:FOLDMATE_HELLO_OP
  $name = [string]$env:FOLDMATE_HELLO_NAME
  if ($op -ne 'available' -and $name -cnotmatch '^Foldmate Wallet [0-9a-f]{12}$') { Say @{ ok = $false; why = 'error' }; exit 0 }
  Add-Type -AssemblyName System.Runtime.WindowsRuntime
  $null = [Windows.Security.Credentials.KeyCredentialManager, Windows.Security.Credentials, ContentType = WindowsRuntime]
  $null = [Windows.Security.Credentials.KeyCredentialRetrievalResult, Windows.Security.Credentials, ContentType = WindowsRuntime]
  $null = [Windows.Security.Credentials.KeyCredentialOperationResult, Windows.Security.Credentials, ContentType = WindowsRuntime]
  $null = [Windows.Security.Cryptography.CryptographicBuffer, Windows.Security.Cryptography, ContentType = WindowsRuntime]
  $null = [Windows.Security.Cryptography.Core.CryptographicPublicKeyBlobType, Windows.Security.Cryptography.Core, ContentType = WindowsRuntime]
  $methods = @([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 })
  $asOperation = $methods | Where-Object { $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' } | Select-Object -First 1
  $asAction = $methods | Where-Object { $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' } | Select-Object -First 1
  function Wait-Result($operation, [Type]$type) {
    $task = $asOperation.MakeGenericMethod($type).Invoke($null, @($operation))
    $null = $task.Wait()
    return $task.Result
  }
  function Wait-Done($action) {
    $task = $asAction.Invoke($null, @($action))
    $null = $task.Wait()
  }
  function Why($status) {
    switch ([string]$status) {
      'UserCanceled' { return 'cancelled' }
      'UserPrefersPassword' { return 'cancelled' }
      'NotFound' { return 'notfound' }
      'SecurityDeviceLocked' { return 'locked' }
      default { return 'error' }
    }
  }
  $manager = [Windows.Security.Credentials.KeyCredentialManager]
  $retrieval = [Windows.Security.Credentials.KeyCredentialRetrievalResult]
  if ($op -eq 'available') {
    Say @{ ok = $true; available = [bool](Wait-Result ($manager::IsSupportedAsync()) ([bool])) }
  } elseif ($op -eq 'enroll') {
    if (-not [bool](Wait-Result ($manager::IsSupportedAsync()) ([bool]))) { Say @{ ok = $false; why = 'unsupported' }; exit 0 }
    $made = Wait-Result ($manager::RequestCreateAsync($name, [Windows.Security.Credentials.KeyCredentialCreationOption]::ReplaceExisting)) $retrieval
    if ([string]$made.Status -ne 'Success') { Say @{ ok = $false; why = (Why $made.Status) }; exit 0 }
    $blob = $made.Credential.RetrievePublicKey([Windows.Security.Cryptography.Core.CryptographicPublicKeyBlobType]::X509SubjectPublicKeyInfo)
    Say @{ ok = $true; public = [Windows.Security.Cryptography.CryptographicBuffer]::EncodeToBase64String($blob) }
  } elseif ($op -eq 'sign') {
    $found = Wait-Result ($manager::OpenAsync($name)) $retrieval
    if ([string]$found.Status -ne 'Success') { Say @{ ok = $false; why = (Why $found.Status) }; exit 0 }
    $data = [Windows.Security.Cryptography.CryptographicBuffer]::DecodeFromBase64String([string]$env:FOLDMATE_HELLO_DATA)
    [byte[]]$seal = [Convert]::FromBase64String([string]$env:FOLDMATE_HELLO_SEAL)
    if ($seal.Length -ne 32) { Say @{ ok = $false; why = 'error' }; exit 0 }
    $signed = Wait-Result ($found.Credential.RequestSignAsync($data)) ([Windows.Security.Credentials.KeyCredentialOperationResult])
    if ([string]$signed.Status -ne 'Success') { Say @{ ok = $false; why = (Why $signed.Status) }; exit 0 }
    # The signature never goes out as itself: sealed under the one-time key Python gave (AES-256-CBC, then
    # HMAC-SHA256 over IV and ciphertext; both keys are HMAC-SHA256 of the one-time key over fixed labels).
    [byte[]]$signature = $null
    [Windows.Security.Cryptography.CryptographicBuffer]::CopyToByteArray($signed.Result, [ref]$signature)
    $derive = [System.Security.Cryptography.HMACSHA256]::new($seal)
    [byte[]]$encKey = $derive.ComputeHash([Text.Encoding]::ASCII.GetBytes('foldmate-hello-enc'))
    [byte[]]$macKey = $derive.ComputeHash([Text.Encoding]::ASCII.GetBytes('foldmate-hello-mac'))
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key = $encKey
    $aes.GenerateIV()
    [byte[]]$iv = $aes.IV
    [byte[]]$sealed = $aes.CreateEncryptor().TransformFinalBlock($signature, 0, $signature.Length)
    [Array]::Clear($signature, 0, $signature.Length)
    [byte[]]$both = [byte[]]($iv + $sealed)
    [byte[]]$tag = [System.Security.Cryptography.HMACSHA256]::new($macKey).ComputeHash($both)
    [Array]::Clear($encKey, 0, $encKey.Length)
    [Array]::Clear($macKey, 0, $macKey.Length)
    Say @{ ok = $true; sealed = [Convert]::ToBase64String([byte[]]($both + $tag)) }
  } elseif ($op -eq 'forget') {
    try { Wait-Done ($manager::DeleteAsync($name)) } catch { }
    Say @{ ok = $true }
  } else {
    Say @{ ok = $false; why = 'error' }
  }
} catch {
  Say @{ ok = $false; why = 'error' }
}
"""


def system_folder() -> Path:
    """Windows' own System32, asked of Windows rather than read from the environment (as container_engine's)."""
    if os.name == "nt":
        import ctypes

        buffer = ctypes.create_unicode_buffer(260)
        length = ctypes.windll.kernel32.GetSystemDirectoryW(buffer, len(buffer))
        if 0 < length < len(buffer):
            return Path(buffer.value)
    return Path(r"C:\Windows\System32")


def command() -> list[str]:
    """Windows PowerShell from the system folder, by its full path, running the fixed script."""
    exe = system_folder() / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return [str(exe), "-NoProfile", "-NonInteractive", "-Command", SCRIPT]


def run_script(op: str, name: str, data: str, seal: str, timeout: float) -> dict[str, Any]:
    """Runs the script for one operation and reads its one JSON answer (blocking). A timeout is {"why": "timeout"};
    any other failure to run it, or an answer that isn't one, is {"why": "error"}. Tests replace this function."""
    env = dict(os.environ) | {
        "FOLDMATE_HELLO_OP": op,
        "FOLDMATE_HELLO_NAME": name,
        "FOLDMATE_HELLO_DATA": data,
        "FOLDMATE_HELLO_SEAL": seal,
    }
    try:
        done = subprocess.run(  # noqa: S603 -- Windows PowerShell by full path, a fixed script, data in env only
            command(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "why": "timeout"}
    except (OSError, subprocess.SubprocessError):
        return {"ok": False, "why": "error"}
    out = done.stdout[:MAX_OUTPUT]
    try:
        answer = json.loads(out.decode("utf-8", "replace").strip() or "null")
    except ValueError:
        return {"ok": False, "why": "error"}
    return answer if isinstance(answer, dict) else {"ok": False, "why": "error"}


def _refusal(answer: dict[str, Any]) -> HelloError:
    why = answer.get("why")
    message = _WHY.get(why, NO_ANSWER) if isinstance(why, str) else NO_ANSWER
    return HelloError(message, cancelled=why == "cancelled")


def _checked_name(name: Any) -> str:
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise HelloError(NO_ANSWER)
    return name


def _base64(answer: dict[str, Any], key: str, size: tuple[int, int]) -> bytes:
    text = answer.get(key)
    if not isinstance(text, str) or len(text) > 4 * size[1]:
        raise HelloError(NO_ANSWER)
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise HelloError(NO_ANSWER) from None
    if not size[0] <= len(raw) <= size[1]:
        raise HelloError(NO_ANSWER)
    return raw


def seal(key: bytes, signature: bytes, iv: bytes | None = None) -> str:
    """What the script sends for a signature (and what tests' fakes send): base64(IV || AES-256-CBC(signature) ||
    HMAC-SHA256(IV || ciphertext)), the two keys HMAC-SHA256 of the one-time key over SEAL_ENC and SEAL_MAC."""
    enc = hmac.new(key, SEAL_ENC, hashlib.sha256).digest()
    mac = hmac.new(key, SEAL_MAC, hashlib.sha256).digest()
    iv = iv or secrets.token_bytes(16)
    padder = symmetric_padding.PKCS7(128).padder()
    plain = padder.update(signature) + padder.finalize()
    encryptor = Cipher(algorithms.AES(enc), modes.CBC(iv)).encryptor()
    body = iv + encryptor.update(plain) + encryptor.finalize()
    return base64.b64encode(body + hmac.new(mac, body, hashlib.sha256).digest()).decode("ascii")


def unseal(key: bytes, text: Any) -> bytes:
    """The signature from the script's sealed answer: the tag checked first (in constant time), then decrypted.
    Anything else is HelloError(NO_ANSWER)."""
    if not isinstance(text, str) or len(text) > 8 * SIGNATURE_RANGE[1]:
        raise HelloError(NO_ANSWER)
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise HelloError(NO_ANSWER) from None
    if len(raw) < 16 + 16 + 32 or (len(raw) - 48) % 16:
        raise HelloError(NO_ANSWER)
    body, tag = raw[:-32], raw[-32:]
    mac = hmac.new(key, SEAL_MAC, hashlib.sha256).digest()
    if not hmac.compare_digest(hmac.new(mac, body, hashlib.sha256).digest(), tag):
        raise HelloError(NO_ANSWER)
    enc = hmac.new(key, SEAL_ENC, hashlib.sha256).digest()
    decryptor = Cipher(algorithms.AES(enc), modes.CBC(body[:16])).decryptor()
    padded = decryptor.update(body[16:]) + decryptor.finalize()
    try:
        unpadder = symmetric_padding.PKCS7(128).unpadder()
        signature = unpadder.update(padded) + unpadder.finalize()
    except ValueError:
        raise HelloError(NO_ANSWER) from None
    if not SIGNATURE_RANGE[0] <= len(signature) <= SIGNATURE_RANGE[1]:
        raise HelloError(NO_ANSWER)
    return signature


class Provider:
    """Windows Hello on this PC. ``available`` is remembered (a yes for AVAILABLE_TTL seconds, a no for ABSENT_TTL);
    the rest asks Windows each time, and Windows asks the person."""

    def __init__(self) -> None:
        self._lock = threading.Lock()  # Held while asking: one check at a time, and the next caller reads its answer.
        self._known: tuple[float, bool] | None = None

    @staticmethod
    def _ask(
        op: str, name: str = "", data: str = "", timeout: float = ASK_SECONDS, seal: str = ""
    ) -> dict[str, Any]:
        if sys.platform != "win32":
            raise HelloError(NOT_SET_UP)
        answer = run_script(op, name, data, seal, timeout)
        if answer.get("ok") is not True:
            raise _refusal(answer)
        return answer

    def available(self) -> bool:
        """Whether Windows Hello is set up on this PC (a face, a fingerprint or a PIN). Never asks the person."""
        with self._lock:
            if self._known is not None:
                at, found = self._known
                if time.monotonic() - at < (AVAILABLE_TTL if found else ABSENT_TTL):
                    return found
            try:
                found = self._ask("available", timeout=QUICK_SECONDS).get("available") is True
            except HelloError:
                found = False
            self._known = (time.monotonic(), found)
            return found

    def enroll(self, name: str) -> bytes:
        """Makes (or replaces) this Wallet's Hello key and returns its public half (DER SubjectPublicKeyInfo)."""
        answer = self._ask("enroll", _checked_name(name))
        return _base64(answer, "public", PUBLIC_RANGE)

    def sign(self, name: str, challenge: bytes) -> bytes:
        """The Hello key's signature over ``challenge``. Windows asks the person first."""
        if not isinstance(challenge, bytes | bytearray) or not 1 <= len(challenge) <= MAX_CHALLENGE:
            raise HelloError(NO_ANSWER)
        seal = bytearray(secrets.token_bytes(SEAL_BYTES))  # One-time: this signature only.
        try:
            answer = self._ask(
                "sign",
                _checked_name(name),
                base64.b64encode(bytes(challenge)).decode("ascii"),
                seal=base64.b64encode(bytes(seal)).decode("ascii"),
            )
            return unseal(bytes(seal), answer.get("sealed"))
        finally:
            seal[:] = bytes(len(seal))

    def forget(self, name: str) -> None:
        """Removes this Wallet's Hello key from Windows. Removing one that isn't there is fine."""
        self._ask("forget", _checked_name(name), timeout=QUICK_SECONDS)
