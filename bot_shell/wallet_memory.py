"""The Wallet's held copy of its key (1.2 chunk two, Windows Hello's quick unlock): Windows' CryptProtectMemory with
CRYPTPROTECTMEMORY_SAME_PROCESS, so the copy kept in memory across an idle lock is readable only by this same process,
and only through CryptUnprotectMemory. It is never written anywhere; it ends with the process.

What it protects against: a copy of the Wallet's files (nothing on disk opens the Wallet in mode "session"), and a
program that only reads files. What it does not: a program running as the person that attacks Foldmate itself. Such a
program can inject code into Foldmate's process and call CryptUnprotectMemory there while a held copy exists (up to
12 hours after the passphrase was typed), as it can read the key while the Wallet is open. Windows gives no protection
between two processes of the same person.

wallet.py receives these two functions (as it receives DPAPI); tests hand it fakes."""

from __future__ import annotations

import ctypes
import sys

BLOCK = 16  # CRYPTPROTECTMEMORY_BLOCK_SIZE: the data's length must be a multiple of it.
SAME_PROCESS = 0x00  # CRYPTPROTECTMEMORY_SAME_PROCESS


def _call(name: str, data: bytes) -> bytes:
    if sys.platform != "win32":
        raise OSError("Windows can't protect this memory here.")
    if not data or len(data) % BLOCK:
        raise ValueError("The data is not a whole number of blocks.")
    buffer = ctypes.create_string_buffer(bytes(data), len(data))
    try:
        function = getattr(ctypes.WinDLL("crypt32", use_last_error=True), name)
        function.argtypes = (ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32)
        function.restype = ctypes.c_int
        if not function(buffer, len(data), SAME_PROCESS):
            raise OSError("Windows couldn't protect this memory.")
        return buffer.raw[: len(data)]
    finally:
        ctypes.memset(buffer, 0, len(data))


def protect(data: bytes) -> bytes:
    """``data`` protected for this process only (CryptProtectMemory, SAME_PROCESS)."""
    return _call("CryptProtectMemory", data)


def unprotect(data: bytes) -> bytes:
    """The bytes ``protect`` was given, in this same process (CryptUnprotectMemory)."""
    return _call("CryptUnprotectMemory", data)
