"""Paired-phone remote access: device trust, pairing, sessions and durable request records.

Off by default. The phone listener binds 127.0.0.1 only; private HTTPS reaches it solely
through Tailscale Serve, which the person sets up and turns on themselves. Device trust is
kept in its own DPAPI-protected file beside the chat profile. It is never part of chat
backups, so restoring a backup cannot bring back a revoked phone. Pairing offers, claims
and attempt counters live in memory only and end when the host stops.

Nothing here reads or stores message text. Request records keep a digest of the action,
its state and the small JSON result that was already shown to the phone.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import secrets
import socket
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import uvicorn

from bot_shell import hidden_chars, i18n, qr_code
from bot_shell.desktop import LAYOUT
from bot_shell.secure_store import atomic_write, dpapi
from bot_shell.store import StateError
from local_llama.hardware import port_listening

REMOTE_PORT = 8117 if LAYOUT.port != 8117 else 8127
# The private link's own loopback listener (Tor connects to it), apart from the tailnet's.
LINK_PORT = 8137 if LAYOUT.port != 8137 else 8147
LINK_CONCURRENCY = 32  # Each Tor stream is a loopback connection: a flood stops here.
# Every phone listener's cap (W623): the tailnet's too, which had none (a phone keeps a few at once).
LISTENER_CONCURRENCY = LINK_CONCURRENCY
# "documents" (batch 257c, the user's choice): open the text of a reply's source passages from
# documents attached on the PC. Off unless the PC turns it on for that phone; the list of
# sources itself comes with "view".
# "model_use" (1.1.8, the owner's OK 2026-10-31): the phone's own chat on this PC's model
# (remote_control.py /api/infer). It uses the GPU without a chat on the PC, a different power
# from Send, so it is its own permission, off unless the PC turns it on for that phone.
# "screen" and "screen_control" (1.1.8, W542, the owner's "view and control the screen just like
# grok bot"): see this PC's screen, and use its mouse and keyboard while the phone holds control
# (screen_share.py). Off for every phone until the PC turns them on, so a phone paired before has
# neither (its list never named them); control needs the screen too (permissions()). "lan" (W543):
# the same Wi-Fi link (lan_link.py), whose switch (off) is the real gate. "imagine" (1.1.21, W719): the phone's
# Imagine tab (phone_imagine.py), off for every phone until the PC turns it on, as model_use and screen are.
# "camera" (1.2, PHONE-CAMERA-LIVE-1132.md): send this phone's camera to a chat (phone_live_camera.py), off for every
# phone until the PC turns it on; it needs send (the frames go with the phone's messages).
# "mic" (C3, docs/phone-mic-c3.md): this phone's microphone into a call on the PC, on its live camera (phone_mic.py),
# off for every phone until the PC turns it on; it needs the camera (and so send: its words are the phone's messages).
# "scans" (1.1.60, phone_scans.py): this phone's 3D scans (an object, a room or a space) sent to a conversation here;
# off for every phone until the PC turns it on; it needs send, which the permission adds itself (NEEDS).
# "relay" (RELAY, 1.1.59; MONETIZATION-PLAN section 14): connect through the person's Foldmate account's relay away
# from home (relay_link.py), off for every phone until the PC turns it on, as "lan" is; its switch (off) is the real gate.
# "companions" (1.1.68, PHONECOMP; the owner, 2026-12-01: the phone "should be able to see and use locked companions which
# shouldn't be counted as "bots" in permission"): every companion of this PC is one of the phone's bots (usable_bots), so
# none is ticked as a bot; on for every phone, paired before too (companions_once), until the PC turns it off.
# "terminal" (1.1.72, PHONETERM; the owner, 2026-12-04: "running code from the phone should absolutely not be restricted
# there is plenty of security in the pairing process and they can choose to block that permission in the pairing if
# necessary"): run lines in a Code project's terminal (phone_code.py, through code_terminal.phone_operations). It needs
# send (NEEDS). On for a new pairing (remote-panel.js ticks it; _decide_claim marks it) and once for a phone paired
# before that may send (terminal_once); the PC can untick it for any phone.
CAPABILITIES = (
    "view", "send", "stop", "approve", "documents", "model_use", "lan", "relay", "imagine", "camera", "mic", "scans",
    "companions",
    "terminal",
    "screen",
    "screen_control",
)  # fmt: skip
LABELS = {
    "view": "Read chats",
    "send": "Send and queue messages",
    "stop": "Stop work",
    "approve": "Approve actions",
    "documents": "Read documents",
    "model_use": "Use this computer's model",
    "lan": "Connect on the same Wi-Fi",  # W543: lan_link.py; its switch (off) is the real gate.
    "relay": "Connect through your Foldmate account",  # RELAY: relay_link.py; its switch (off) is the real gate.
    "imagine": "Use Imagine on this computer",  # W719: phone_imagine.py; a cloud run needs approve too.
    "screen": "See this computer's screen",  # Everything on it since 1.1.9 (PHONESEESALL).
    "screen_control": "Control this computer's mouse and keyboard",
    "camera": "Send this phone's camera to a chat",
    "mic": "Send this phone's microphone to a call on this computer",
    "scans": "Send 3D scans",
    "companions": "See and use companions",
    "terminal": "Run commands in the Code terminal",
}
# A permission that needs another: control is done while seeing the screen; the camera's frames go with messages; the
# microphone rides on the live camera. Applied until nothing more is added (mic needs camera, which needs send).
NEEDS = {"screen_control": "screen", "camera": "send", "mic": "camera", "scans": "send", "terminal": "send"}
# 1.1.24 (the owner, through the iOS app: "Imagine should always be on if remote is connected"): a new pairing has
# Imagine ticked (remote-panel.js), and a phone paired before that may send gets it once, on load. The mark in the
# phone's record keeps a later switch-off in the Remote tab: a phone is changed at most once.
IMAGINE_MARK = "imagine_on_1124"


def imagine_once(device: Any) -> None:
    if not isinstance(device, dict) or device.get(IMAGINE_MARK) is True or not isinstance(device.get("capabilities"), list):
        return
    if "send" in device["capabilities"]:
        chosen = set(device["capabilities"]) | {"imagine"}
        device["capabilities"] = [c for c in CAPABILITIES if c in chosen]
    device[IMAGINE_MARK] = True


# 1.1.68 (PHONECOMP): a phone paired before gets "companions" once, on load, as Imagine was given in 1.1.24; the mark keeps
# a later switch-off in the Remote tab. A new pairing is marked (the pairing card ticks the group).
COMPANIONS_MARK = "companions_on_1168"


def companions_once(device: Any) -> None:
    if not isinstance(device, dict) or device.get(COMPANIONS_MARK) is True or not isinstance(device.get("capabilities"), list):
        return
    chosen = set(device["capabilities"]) | {"companions"}
    device["capabilities"] = [c for c in CAPABILITIES if c in chosen]
    device[COMPANIONS_MARK] = True


# 1.1.72 (PHONETERM): a phone paired before gets "terminal" once, on load, as imagine_once gives Imagine: only one that may
# send, since the terminal's lines are the phone's sends (NEEDS). A phone that may not send gets the mark and no terminal,
# so none can run a line it was not allowed to send. The mark keeps a later switch-off in the Remote tab.
TERMINAL_MARK = "terminal_on_1172"


def terminal_once(device: Any) -> None:
    if not isinstance(device, dict) or device.get(TERMINAL_MARK) is True or not isinstance(device.get("capabilities"), list):
        return
    if "send" in device["capabilities"]:
        chosen = set(device["capabilities"]) | {"terminal"}
        device["capabilities"] = [c for c in CAPABILITIES if c in chosen]
    device[TERMINAL_MARK] = True


# 1.1.77 (ACCOUNTS): turning the account connection on lets every phone paired over the private link use it, once: it is the same
# phone, already trusted with the same things over Tor, and a tick for each would be one more thing to set up. The mark keeps a
# later switch-off in the Remote tab; saving a phone's permissions marks it too.
RELAY_MARK = "relay_on_1177"


def relay_once(device: Any) -> None:
    if not isinstance(device, dict) or device.get(RELAY_MARK) is True or not isinstance(device.get("capabilities"), list):
        return
    if device.get("via") == "onion":
        chosen = set(device["capabilities"]) | {"relay"}
        device["capabilities"] = [c for c in CAPABILITIES if c in chosen]
        device[RELAY_MARK] = True


def usable_bots(device: dict[str, Any], companions: set[str] | frozenset[str]) -> list[str]:
    """1.1.68 (PHONECOMP): the bots a paired phone may see and use: its own (the ones ticked for it, and the characters
    it made or added), and, with "companions", every companion of this PC (``companions``: characters.ids)."""
    own = [bot for bot in device.get("bots") or [] if isinstance(bot, str)]
    if "companions" not in (device.get("capabilities") or []):
        return own
    return own + sorted(set(companions) - set(own))


MAX_PHONE_BOTS = 64  # The bots ticked for one phone, and the companions it made.
OFFER_SECONDS = 300
CLAIM_SECONDS = 300
CLAIM_PICKUP_SECONDS = 60  # After an approval, however late: the phone's next poll collects it.
CLAIM_END_SHOWN_SECONDS = 60  # The computer's one line about a request that ended unpaired (1.1.10).
# A request that ended without a pairing: its state for the phone (denied only for an explicit Deny).
ENDED = frozenset({"denied", "code_mismatch", "superseded", "cancelled"})
SESSION_SECONDS = 30 * 86400  # Hard cap: pair again after 30 days.
SESSION_IDLE_SECONDS = 14 * 86400  # Unused this long, a phone signs out; each use renews it.
FAILURE_WINDOW = 600
LOGIN_FAILURES = 5  # Wrong pairing codes per Tailscale login (or unnamed device) per window.
GLOBAL_FAILURES = 20  # Backstop across every login.
OFFER_FAILURES = 10  # A code is burned after this many wrong guesses from anyone.
# Pairing attempts per minute on the private link, right or wrong: everyone there is unnamed, so a
# leaked onion address can't hammer the code check (private link, 2026-10-02). The tailnet's
# attempts are limited per Tailscale login, as before.
CLAIM_ATTEMPTS = 10
ATTEMPT_WINDOW = 60
WAYS = {"tailnet", "onion"}
ONION = re.compile(r"[a-z2-7]{56}\.onion")  # A v3 onion service's address.
VERIFY_MISTAKES = 3  # Wrong verification codes typed on the PC before a request is denied.
MAX_DEVICES = 8
REQUEST_SECONDS = 86400
REQUEST_LIMIT = 2000
USED_LIMIT = 1000
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
CODE_LENGTH = 10
REQUEST_ID = re.compile(r"[A-Za-z0-9_-]{16,64}")
HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){2,}ts\.net")
PORTS = {443, 8443, 10000}
SERVE_COMMAND = "tailscale serve --bg --https={https} http://127.0.0.1:{port}"
# The Remote tab (1.1.7). The Foldmate app's X-Foldmate-Client header, e.g. "ios/0.1 (1)": untrusted
# text, kept per device only as a label for the PC's list, never used for any decision (the lead's
# review). Browsers send none.
CLIENT = re.compile(r"[a-z]{2,10}/[0-9A-Za-z.\-]{1,16}(?: \([0-9]{1,6}\))?")
ONLINE_SECONDS = 30  # "Online now": a request this recently, read from what's already kept.
# The name a paired phone shows for this computer (GET /api/session only): the person's own
# words, never the hostname.
COMPUTER_NAME = "My computer"
COMPUTER_NAME_LIMIT = 40
# Kept-alive phone connections on the private link (proposal 11): idle this long, they close.
# 15 s (1.1.8, W538; was 5): the phones' home list polls every 8 s, plus Tor's latency both ways,
# so with 5 s no home poll ever reused its connection and each paid a new Tor stream. Revoke still
# closes at once (Gateway.close_device); kept answers say "Keep-Alive: timeout=60".
# 60 s (1.1.59, the iOS session's measurement on the owner's ask "make the Tor connection faster"): a tap after a
# minute's reading reuses its Tor stream (0.40 s) instead of opening a new one (0.95 s). At most 32 connections at once
# (LINK_CONCURRENCY) and a paired owner's few phones, so the longer idle hold costs nothing that matters.
KEEP_ALIVE_SECONDS = 60


class RemoteError(StateError):
    """A refused phone request with an HTTP status; never carries secrets."""

    def __init__(self, status: int, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        if code:
            self.code = code


def refused(status: int, said: i18n.Text, code: str | None = None) -> RemoteError:
    """A RemoteError the page and the phone say in their own language (the key and values travel with it; 1.1.77)."""
    exc = RemoteError(status, said.text, code)
    exc.key, exc.vars = said.key, dict(said.vars)  # type: ignore[attr-defined]
    return exc


LAN_OFF = i18n.fixed(i18n.text("phone.lan_off", "The same Wi-Fi connection is off on the PC."))
NOT_PERMITTED = i18n.text(
    "phone.not_permitted", "This phone isn't allowed to do that. Change its permissions on your computer, under Remote."
)


def not_permitted(words: str) -> RemoteError:
    """A permission this phone doesn't have: its English names it, a translated page says NOT_PERMITTED."""
    exc = RemoteError(403, f"This phone may not {words}. Change its permissions on the PC.", "not_permitted")
    exc.key = NOT_PERMITTED.key  # type: ignore[attr-defined]
    return exc


def clean_key(value: Any) -> str | None:
    """The phone's stable key for this install (1.1.10): printable, at most 100 characters."""
    if isinstance(value, str) and 1 <= len(value) <= 100 and value.isprintable():
        return value
    return None


def same_phone(old: dict[str, Any], new: dict[str, Any]) -> bool:
    """One phone asking again: the same key when both send one, otherwise the same name."""
    if old.get("client_key") and new.get("client_key"):
        return bool(old["client_key"] == new["client_key"])
    return str(old["name"]).casefold() == str(new["name"]).casefold()


def digest(value: str | bytes) -> str:
    return hashlib.sha256(value.encode() if isinstance(value, str) else value).hexdigest()


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def normalize_origin(value: Any) -> str:
    """The PC's Tailscale HTTPS address, e.g. https://my-pc.tail1234.ts.net."""
    problem = "Enter your computer's Tailscale HTTPS address, like https://my-pc.tail1234.ts.net"
    if not isinstance(value, str) or not 10 <= len(value.strip()) <= 300:
        raise StateError(problem)
    try:
        parsed = urlsplit(value.strip().rstrip("/").lower())
        port = parsed.port
    except ValueError:
        raise StateError(problem) from None
    if (
        parsed.scheme != "https"
        or parsed.username
        or parsed.password
        or parsed.path
        or parsed.query
        or parsed.fragment
        or not parsed.hostname
        or not HOST.fullmatch(parsed.hostname)
    ):
        raise StateError(problem)
    if port not in {None, *PORTS}:
        raise i18n.error(
            StateError,
            "remote.tailscale_port",
            "Tailscale only offers this on port 443, 8443 or 10000. Use one of these in the address, or leave the port out.",
        )
    return f"https://{parsed.hostname}" + ("" if port in {None, 443} else f":{port}")


def clean_name(value: Any) -> str:
    if not isinstance(value, str):
        return "Phone"
    name = " ".join("".join(c for c in value if c.isprintable()).split())[:40]
    return name or "Phone"


def computer_name(value: Any) -> str:
    """The Remote tab's "Name shown on your phone": 1-40 characters once trimmed, refused (never
    cleaned) when it holds a control, format or other invisible character."""
    problem = f"Enter a name of 1 to {COMPUTER_NAME_LIMIT} letters, numbers or symbols"
    if not isinstance(value, str):
        raise StateError(problem)
    name = value.strip()
    if (
        not 1 <= len(name) <= COMPUTER_NAME_LIMIT
        or not name.isprintable()
        or hidden_chars.PATTERN.search(name)
    ):
        raise StateError(problem)
    return name


def client_label(value: Any) -> str | None:
    """The X-Foldmate-Client header when it is exactly the allowed shape, else None."""
    return value if isinstance(value, str) and CLIENT.fullmatch(value) else None


class RemoteStore:
    def __init__(
        self,
        path: Path,
        *,
        protect: Callable[[bytes], bytes] | None = None,
        unprotect: Callable[[bytes], bytes] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.path = path
        self.protect = protect or dpapi
        self.unprotect = unprotect or (lambda data: dpapi(data, decrypt=True))
        self.clock = clock
        self.lock = threading.RLock()
        self.load_error: str | None = None
        # The file's SHA-256 as this host last read or wrote it. The running host never reads it
        # again: the trusted list is the one in memory, changed only by its own pairing flow.
        # OpenCode on this PC runs commands as the same Windows user, so a change made outside
        # Foldmate is noticed (changed_outside) and undone from memory (rewrite; native_guard.py).
        self.written: str | None = None
        self.data = self.load()
        self.offer: dict[str, Any] | None = None
        self.claims: dict[str, dict[str, Any]] = {}
        # The last request that ended unpaired, for the computer's one line (1.1.10).
        self.claim_end: dict[str, Any] | None = None
        self.failures: list[float] = []
        self.login_failures: dict[str, list[float]] = {}
        self.attempts: dict[str, list[float]] = {}  # Pairing attempts, per way in.
        self.saved_seen: dict[str, float] = {}
        # Called once a device's access or sessions end (revoke, its own logout, forget), or with
        # None for every device: the private link's listener closes their kept-alive connections
        # then (remote_web.install_private_link).
        self.on_revoke: Callable[[str | None], None] = lambda _device: None
        # Called with a claim's id once it's denied (1.1.8): the private link's listener closes the
        # pairing poll's kept-alive connection then.
        self.on_claim_end: Callable[[str], None] = lambda _claim: None

    # ---- persistence -----------------------------------------------------------------
    @staticmethod
    def fresh() -> dict[str, Any]:
        return {
            "version": 1,
            "enabled": False,
            "origin": None,
            "secret": secrets.token_hex(32),
            "devices": {},
            "sessions": {},
            "requests": {},
            "used": {},
        }

    def load(self) -> dict[str, Any]:
        if not self.path.exists():
            return self.fresh()
        try:
            raw = self.path.read_bytes()
            data = json.loads(self.unprotect(raw))
            if not isinstance(data, dict) or data.get("version") != 1:
                raise ValueError
            for key in ("devices", "sessions", "requests", "used"):
                if not isinstance(data.get(key), dict):
                    raise ValueError
            if not isinstance(data.get("secret"), str) or len(data["secret"]) != 64:
                raise ValueError
            for session in data["sessions"].values():
                # Saved before idle sign-out existed: start its 14 days now (the cap still holds).
                if isinstance(session, dict):
                    session.setdefault("used", self.clock())
            for device in data["devices"].values():
                imagine_once(device)
                companions_once(device)
                terminal_once(device)
            self.written = hashlib.sha256(raw).hexdigest()
            return data
        except (OSError, ValueError, StateError):
            # Keep the unreadable file untouched and stay off until the person resets it.
            self.load_error = "Saved phone access could not be read. Reset remote access to start again; no phone is trusted meanwhile."
            return self.fresh()

    def save(self) -> None:
        if self.load_error:
            raise StateError(self.load_error)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        sealed = self.protect(canonical(self.data).encode())
        atomic_write(self.path, sealed)
        self.written = hashlib.sha256(sealed).hexdigest()

    def changed_outside(self) -> bool:
        """The file is no longer what this host last read or wrote (or is gone)."""
        with self.lock:
            if self.load_error or (self.written is None and not self.path.exists()):
                return False
            try:
                return hashlib.sha256(self.path.read_bytes()).hexdigest() != self.written
            except OSError:
                return True

    def rewrite(self) -> None:
        """Put the trusted list back from memory over a file changed outside Foldmate, so the
        next start doesn't load what was changed."""
        with self.lock:
            if not self.load_error:
                self.save()

    def reset(self) -> None:
        """Forget every paired phone and setting after an unreadable file."""
        with self.lock:
            if self.path.exists():
                self.path.replace(self.path.with_suffix(".unreadable"))
            self.load_error = None
            self.data = self.fresh()
            self.offer, self.claims = None, {}
            self.save()
        self.on_revoke(None)

    # ---- settings --------------------------------------------------------------------
    @property
    def enabled(self) -> bool:
        return bool(self.data["enabled"] and self.data["origin"] and not self.load_error)

    @property
    def origin(self) -> str | None:
        origin = self.data["origin"]
        return origin if isinstance(origin, str) else None

    @property
    def host(self) -> str | None:
        return urlsplit(self.data["origin"]).netloc if self.data["origin"] else None

    @property
    def computer_name(self) -> str:
        """The name paired phones show for this computer. Files from before 1.1.7 have none."""
        try:
            return computer_name(self.data.get("computer_name"))
        except StateError:
            return COMPUTER_NAME

    def set_computer_name(self, value: Any) -> str:
        name = computer_name(value)
        with self.lock:
            self.data["computer_name"] = name
            self.save()
        return name

    def configure(self, *, enabled: Any, origin: Any) -> None:
        if type(enabled) is not bool:
            raise StateError("Choose remote access on or off")
        with self.lock:
            if origin is not None or enabled:
                normalized = normalize_origin(origin if origin is not None else self.origin)
                if normalized != self.data["origin"]:
                    # A new address is a new trust boundary: its old sessions end (the private
                    # link's are another way in, kept).
                    self.data["sessions"] = {
                        k: v for k, v in self.data["sessions"].items() if v.get("via") == "onion"
                    }
                    self.data["origin"] = normalized
            self.data["enabled"] = enabled
            if not enabled:
                self.offer = self.offer if (self.offer or {}).get("via") == "onion" else None
                self.claims = {k: v for k, v in self.claims.items() if v.get("via") == "onion"}
            self.save()
        if not enabled:
            self.on_revoke(None)

    def serve_command(self, local_port: int = REMOTE_PORT) -> str:
        port = urlsplit(self.origin).port if self.origin else None
        return SERVE_COMMAND.format(https=port or 443, port=local_port)

    # ---- pairing ---------------------------------------------------------------------
    def create_offer(self, via: str = "tailnet", address: str | None = None) -> dict[str, Any]:
        """A single-use pairing code for one way in: the tailnet address, or the private link's
        onion address, which the PC's own page passes while the link is on (never a request's)."""
        with self.lock:
            if via == "onion":
                if not isinstance(address, str) or not ONION.fullmatch(address):
                    raise i18n.error(StateError, "remote.private_link_first", "Turn on the private link first")
            elif via != "tailnet":
                raise StateError("Choose how the phone connects")
            elif not self.enabled:
                raise StateError("Turn on remote access and enter your Tailscale address first")
            if len(self.data["devices"]) >= MAX_DEVICES:
                raise i18n.error(
                    StateError,
                    "remote.phones_full",
                    "At most {count} phones can be paired. Remove one first, then pair this one.",
                    count=MAX_DEVICES,
                )
            code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))
            expires = self.clock() + OFFER_SECONDS
            self.offer = {"digest": digest(code), "expires": expires, "failures": 0, "via": via}
        url = f"{f'http://{address}' if via == 'onion' else self.origin}/pair#{code}"
        return {
            "code": f"{code[:5]}-{code[5:]}",
            "url": url,
            "expires_in": OFFER_SECONDS,
            # On the private link the QR opens Onion Browser (its onionhttp: scheme): the
            # iPhone's Camera would hand an http .onion link to Safari, which can't open it.
            "qr": qr_code.encode(f"onion{url}" if via == "onion" else url),
            "via": via,
        }

    def cancel_offer(self) -> None:
        with self.lock:
            self.offer = None

    def claim(
        self,
        code: Any,
        name: Any,
        login: str | None,
        via: str = "tailnet",
        client_key: Any = None,
    ) -> tuple[str, dict[str, Any]]:
        now = self.clock()
        if via not in WAYS:
            raise RemoteError(403, "Pairing isn't available here.")
        login = login if via == "tailnet" else None  # No Tailscale identity on the private link.
        who = login or ""  # Devices without a Tailscale login share one allowance.
        with self.lock:
            if via == "onion":
                recent = [t for t in self.attempts.get(via, []) if t > now - ATTEMPT_WINDOW]
                if len(recent) >= CLAIM_ATTEMPTS:
                    self.attempts[via] = recent
                    raise refused(
                        429,
                        i18n.text("phone.pair_too_many", "Too many pairing attempts. Wait a minute, then try again."),
                    )
                self.attempts[via] = [*recent, now]
            # One device's wrong guesses must not lock pairing for everyone else.
            self.failures = [t for t in self.failures if t > now - FAILURE_WINDOW]
            self.login_failures = {
                key: kept
                for key, times in self.login_failures.items()
                if (kept := [t for t in times if t > now - FAILURE_WINDOW])
            }
            if (
                len(self.failures) >= GLOBAL_FAILURES
                or len(self.login_failures.get(who, [])) >= LOGIN_FAILURES
            ):
                raise refused(
                    429,
                    i18n.text(
                        "phone.pair_too_many_code",
                        "Too many pairing attempts. Wait 10 minutes, then create a new code on the PC.",
                    ),
                )
            supplied = re.sub(r"[\s-]", "", code).upper() if isinstance(code, str) else ""
            offer = self.offer
            if (
                offer is None
                or offer["expires"] <= now
                or len(supplied) != CODE_LENGTH
                or not hmac.compare_digest(digest(supplied), offer["digest"])
                or offer.get("via", "tailnet") != via  # A code works only on its own way in.
            ):
                self.failures.append(now)
                self.login_failures.setdefault(who, []).append(now)
                if offer is not None:
                    offer["failures"] += 1
                    if offer["failures"] >= OFFER_FAILURES or offer["expires"] <= now:
                        self.offer = None  # Too many guesses burn the code.
                raise refused(
                    403,
                    i18n.text(
                        "phone.pair_code_wrong",
                        "That pairing code is wrong, expired or already used. Create a new one on the PC.",
                    ),
                )
            self.offer = None  # Single use, even if the phone never finishes.
            # An approved claim waits only for its phone's repeat poll: it holds no pairing slot.
            # Nor does one that ended (W576: a phone that cancelled or asked again twice, never
            # polling its old request, kept pairing refused for five minutes).
            waiting = [
                c for c in self.claims.values() if c["expires"] > now and c["state"] == "waiting"
            ]
            if len(waiting) >= 3:
                raise refused(
                    429,
                    i18n.text(
                        "phone.pair_others_wait",
                        "Other phones are waiting for an answer on the PC. Answer those there first.",
                    ),
                )
            token = secrets.token_urlsafe(32)
            claim: dict[str, Any] = {
                "id": secrets.token_hex(8),
                "digest": digest(token),
                "name": clean_name(name),
                "login": login,
                "verification": f"{secrets.randbelow(10**6):06d}",
                "mistakes": 0,
                "created": now,
                "expires": now + CLAIM_SECONDS,
                "state": "waiting",
                "device": None,
                "via": via,
                "client_key": clean_key(client_key),
            }
            for other in self.claims.values():  # The same phone asking again: its older request ends.
                if other["state"] == "waiting" and same_phone(other, claim):
                    self.end_claim(other, "superseded")
            self.claims = {k: v for k, v in self.claims.items() if v["expires"] > now}
            self.claims[claim["id"]] = claim
            return token, claim

    def claim_for(self, token: Any) -> dict[str, Any] | None:
        if not isinstance(token, str) or len(token) > 100:
            return None
        wanted = digest(token)
        return next((c for c in self.claims.values() if c["digest"] == wanted), None)

    def claim_status(self, token: Any) -> tuple[str, dict[str, Any] | None, str | None]:
        """Phone side. Returns (state, claim, session token). An approved claim is kept until its
        expiry: a repeat poll by the same claimer, whose first answer was lost on the way, gets the
        same session token again, and never a second, different session (521)."""
        now = self.clock()
        with self.lock:
            claim = self.claim_for(token)
            if claim is None:
                return "unknown", None, None
            if claim["state"] in ENDED:
                self.claims.pop(claim["id"], None)
                return claim["state"], claim, None
            if claim["expires"] <= now:  # An approved claim too: after its expiry, nothing.
                if claim["state"] == "waiting":
                    self.end_claim(claim, "expired")
                self.claims.pop(claim["id"], None)
                return "expired", claim, None
            if claim["state"] == "approved":
                device = self.data["devices"].get(claim["device"])
                if device is None:  # Paired, but the device is gone: not a denial.
                    self.claims.pop(claim["id"], None)
                    return "unknown", claim, None
                issued = claim.get("issued")
                if isinstance(issued, str):
                    # A repeat poll (its first answer was lost): the same session, if still valid.
                    kept = self.data["sessions"].get(digest(issued))
                    if kept is None or not self.live(kept, now) or kept["device"] != device["id"]:
                        self.claims.pop(claim["id"], None)
                        return "unknown", claim, None
                    return "approved", claim, issued
                session = secrets.token_urlsafe(32)
                self.data["sessions"] = {
                    k: v for k, v in self.data["sessions"].items() if self.live(v, now)
                }
                self.data["sessions"][digest(session)] = {
                    "device": device["id"],
                    "created": now,
                    "used": now,
                    "expires": now + SESSION_SECONDS,
                    "via": claim.get("via", "tailnet"),  # Valid only on the way in it was made.
                }
                self.save()
                claim["issued"] = session  # Kept with the claim, in memory, for a repeat poll.
                return "approved", claim, session
            return "waiting", claim, None

    def cancel_by_phone(self, token: Any) -> str:
        """The phone's own cancel (1.1.10): a waiting request ends as cancelled; anything else is unknown."""
        now = self.clock()
        with self.lock:
            claim = self.claim_for(token)
            if claim is None or claim["state"] != "waiting" or claim["expires"] <= now:
                return "unknown"
            self.end_claim(claim, "cancelled")
            return "cancelled"

    def end_claim(self, claim: dict[str, Any], state: str) -> None:
        """A request ends (1.1.10): its state for the phone, and the computer's one line about it."""
        claim["state"] = state
        self.claim_end = {
            "id": claim["id"],
            "name": claim["name"],
            "state": state,
            "until": self.clock() + CLAIM_END_SHOWN_SECONDS,
        }

    def claim_open(self, claim_id: str) -> bool:
        """The claim still waits for the PC, or was approved and not yet expired: its pairing poll's
        connection may stay open."""
        with self.lock:
            claim = self.claims.get(claim_id)
            return bool(
                claim
                and claim["state"] in {"waiting", "approved"}
                and claim["expires"] > self.clock()
            )

    def pending_claims(self) -> list[dict[str, Any]]:
        now = self.clock()
        return [
            {
                "id": c["id"],
                "name": c["name"],
                "login": c["login"],
                "via": c.get("via", "tailnet"),
                "expires_in": int(c["expires"] - now),
                "created": c["created"],
            }
            for c in self.claims.values()
            if c["state"] == "waiting" and c["expires"] > now
        ]

    def permissions(self, bots: Any, capabilities: Any, known_bots: set[str]) -> dict[str, Any]:
        # 1.1.68 (PHONECOMP): with the Companions group a phone may have no other bot (its companions are its bots).
        if (
            not isinstance(bots, list)
            or (not bots and not (isinstance(capabilities, list) and "companions" in capabilities))
            or len(bots) > MAX_PHONE_BOTS
            or not all(isinstance(b, str) and b in known_bots for b in bots)
        ):
            raise StateError("Choose at least one bot this phone may use")
        if (
            not isinstance(capabilities, list)
            or not capabilities
            or not all(c in CAPABILITIES for c in capabilities)
        ):
            raise StateError("Choose what this phone may do")
        chosen = set(capabilities) | {"view"}  # Everything else needs to see the chat.
        while needed := {NEEDS[c] for c in chosen if c in NEEDS} - chosen:
            chosen |= needed
        return {
            "bots": sorted(set(bots)),
            "capabilities": [c for c in CAPABILITIES if c in chosen],
        }

    def decide_claim(
        self,
        claim_id: Any,
        *,
        approve: Any,
        verification: Any = None,
        name: Any = None,
        bots: Any = None,
        capabilities: Any = None,
        known_bots: set[str],
    ) -> dict[str, Any] | None:
        """Desktop side: the person types the code the phone shows and chooses permissions. A
        denial (Deny, or the code wrong three times) closes the phone's kept pairing poll."""
        try:
            return self._decide_claim(
                claim_id,
                approve=approve,
                verification=verification,
                name=name,
                bots=bots,
                capabilities=capabilities,
                known_bots=known_bots,
            )
        finally:
            claim = self.claims.get(claim_id) if isinstance(claim_id, str) else None
            if claim is not None and claim["state"] in {"denied", "code_mismatch"}:
                self.on_claim_end(claim["id"])

    def _decide_claim(
        self,
        claim_id: Any,
        *,
        approve: Any,
        verification: Any,
        name: Any,
        bots: Any,
        capabilities: Any,
        known_bots: set[str],
    ) -> dict[str, Any] | None:
        if type(approve) is not bool:
            raise StateError("Choose allow or deny")
        now = self.clock()
        with self.lock:
            claim = self.claims.get(claim_id) if isinstance(claim_id, str) else None
            if claim is None or claim["state"] != "waiting" or claim["expires"] <= now:
                raise i18n.error(
                    StateError,
                    "remote.request_gone",
                    "This phone's request has expired or was already answered. Start again from the phone.",
                )
            if not approve:
                self.end_claim(claim, "denied")
                return None
            typed = (
                "".join(c for c in verification if c.isdigit())
                if isinstance(verification, str)
                else ""
            )
            if not hmac.compare_digest(typed.encode(), claim["verification"].encode()):
                claim["mistakes"] += 1
                if claim["mistakes"] >= VERIFY_MISTAKES:
                    self.end_claim(claim, "code_mismatch")
                    raise i18n.error(
                        StateError,
                        "remote.number_wrong_thrice",
                        "The number was wrong three times, so this phone's pairing was stopped. Start again from the phone.",
                    )
                raise i18n.error(
                    StateError,
                    "remote.number_wrong",
                    "That code doesn't match the one on the phone. Check the phone and try again.",
                )
            if len(self.data["devices"]) >= MAX_DEVICES:
                raise i18n.error(
                    StateError,
                    "remote.phones_full",
                    "At most {count} phones can be paired. Remove one first, then pair this one.",
                    count=MAX_DEVICES,
                )
            device = {
                "id": secrets.token_hex(8),
                "name": clean_name(name if name is not None else claim["name"]),
                "created": now,
                "last_seen": None,
                "tailnet_login": claim["login"],
                "via": claim.get("via", "tailnet"),
            } | self.permissions(bots, capabilities, known_bots) | {IMAGINE_MARK: True, COMPANIONS_MARK: True, TERMINAL_MARK: True}
            if self.data.get("relay_enabled") is True:
                device[RELAY_MARK] = True  # Its tick on the pairing card is the person's answer.
            self.data["devices"][device["id"]] = device
            self.save()
            claim["state"], claim["device"] = "approved", device["id"]
            # Approved just before its expiry, the claim still waits for the phone's next poll
            # (over Tor, seconds away): never a paired device whose session no one can collect.
            claim["expires"] = max(claim["expires"], now + CLAIM_PICKUP_SECONDS)
            return device

    # ---- sessions --------------------------------------------------------------------
    @staticmethod
    def live(session: dict[str, Any], now: float) -> bool:
        """Within the hard cap and used recently (older records count from their creation)."""
        used = session.get("used", session["created"])
        return bool(session["expires"] > now and now - used <= SESSION_IDLE_SECONDS)

    def authenticate(
        self, token: Any, login: str | None, via: str = "tailnet"
    ) -> dict[str, Any] | None:
        """The paired device of a session, on its own way in only. The private link's listener
        answers only while the link is on, so its sessions don't need remote access on."""
        if via not in WAYS or (via == "tailnet" and not self.enabled):
            return None
        if not isinstance(token, str) or not 20 <= len(token) <= 100:
            return None
        login = login if via == "tailnet" else None
        now = self.clock()
        with self.lock:
            key = digest(token)
            session = self.data["sessions"].get(key)
            if session is None:
                return None
            if not self.live(session, now):
                self.data["sessions"].pop(key, None)  # Idle or past the cap: sign out.
                self.save()
                return None
            if session.get("via", "tailnet") != via:
                return None  # A copied token doesn't cross to the other way in.
            device = self.data["devices"].get(session["device"])
            # Tailscale Serve sets and strips this header; it must match the paired person.
            if device is None or (login or None) != device["tailnet_login"]:
                return None
            if device.get("via", "tailnet") != via:
                return None
            session["used"] = now  # Saved with last_seen below, at most every 10 minutes.
            if now - self.saved_seen.get(device["id"], 0) > 600:
                self.saved_seen[device["id"]] = now
                device["last_seen"] = now
                self.save()
            return dict(device) | {"session": key}

    def still_valid(self, device: dict[str, Any]) -> bool:
        with self.lock:
            session = self.data["sessions"].get(device["session"])
            return bool(
                session
                and (self.enabled or session.get("via") == "onion")
                and session["device"] == device["id"]
                and self.live(session, self.clock())
                and device["id"] in self.data["devices"]
            )

    def end_session(self, device: dict[str, Any]) -> None:
        """The phone's own Sign out (POST /api/logout): this session ends, and the device's
        kept-alive connections close."""
        with self.lock:
            self.data["sessions"].pop(device["session"], None)
            self.save()
        self.on_revoke(device["id"])

    def note_client(self, device_id: str, value: Any) -> None:
        """The last valid X-Foldmate-Client label this device sent (a label only). Anything else,
        or nothing (a browser), leaves what's kept."""
        label = client_label(value)
        if label is None:
            return
        with self.lock:
            device = self.data["devices"].get(device_id)
            if device is not None and device.get("client") != label:
                device["client"] = label
                self.save()

    def keyed(self, *parts: str) -> str:
        return hmac.new(
            bytes.fromhex(self.data["secret"]), "\x1f".join(parts).encode(), hashlib.sha256
        ).hexdigest()

    def csrf(self, device: dict[str, Any]) -> str:
        return self.keyed("csrf", device["session"])

    def check_csrf(self, device: dict[str, Any], supplied: Any) -> bool:
        return isinstance(supplied, str) and hmac.compare_digest(
            supplied.encode(), self.csrf(device).encode()
        )

    def approval_version(
        self, device: dict[str, Any], thread: str, kind: str, identifier: str, review: Any
    ) -> str:
        """Binds a remote decision to this phone, conversation, action and exact content."""
        return self.keyed(
            "approval", device["id"], thread, kind, identifier, digest(canonical(review))
        )

    # ---- devices ---------------------------------------------------------------------
    def devices(self) -> list[dict[str, Any]]:
        return sorted((dict(d) for d in self.data["devices"].values()), key=lambda d: d["created"])

    def update_device(
        self, device_id: Any, *, name: Any, bots: Any, capabilities: Any, known_bots: set[str]
    ) -> dict[str, Any]:
        with self.lock:
            device = self.data["devices"].get(device_id) if isinstance(device_id, str) else None
            if device is None:
                raise i18n.error(StateError, "remote.phone_gone", "That phone isn't paired any more.")
            device.update(self.permissions(bots, capabilities, known_bots) | {RELAY_MARK: True})
            if name is not None:
                device["name"] = clean_name(name)
            self.save()
            return dict(device)

    def add_bot(self, device_id: str, bot: str, known_bots: set[str]) -> None:
        """One more bot for a paired phone (a companion it made or added), beside those it has now, read under the
        lock. 1.1.77: without any deleted since; one of those used to refuse the whole list."""
        with self.lock:
            device = self.data["devices"].get(device_id)
            if device is None:
                raise i18n.error(StateError, "remote.phone_gone", "That phone isn't paired any more.")
            kept = [item for item in device["bots"] if item in known_bots and item != bot]
            if len(kept) >= MAX_PHONE_BOTS:
                raise i18n.error(
                    StateError,
                    "remote.phone_bots_full",
                    "This phone already has {count} bots, the most it can have. Take one away on your computer (Settings & tools → Remote → Permissions), then try again.",
                    count=MAX_PHONE_BOTS,
                )
            device.update(
                self.permissions([*kept, bot], device["capabilities"], known_bots | {bot})
            )
            self.save()

    def remove_bot(self, bot: str) -> None:
        """A deleted bot leaves every phone's list (1.1.77). Not through permissions(): a phone whose only bot it was
        keeps its pairing, with no bot until the person ticks one."""
        with self.lock:
            holders = [device for device in self.data["devices"].values() if bot in device["bots"]]
            for device in holders:
                device["bots"] = [item for item in device["bots"] if item != bot]
            if holders:
                self.save()

    def revoke(self, device_id: Any) -> None:
        with self.lock:
            if not isinstance(device_id, str) or device_id not in self.data["devices"]:
                raise i18n.error(StateError, "remote.phone_gone", "That phone isn't paired any more.")
            self.data["devices"].pop(device_id)
            self.data["sessions"] = {
                k: v for k, v in self.data["sessions"].items() if v["device"] != device_id
            }
            self.data["requests"] = {
                k: v for k, v in self.data["requests"].items() if v["device"] != device_id
            }
            self.save()
        self.on_revoke(device_id)

    def forget(self, device: dict[str, Any]) -> None:
        """POST /api/pair/forget: the phone's own Unpair. Only the device of the session that
        asked: it's revoked, with its sessions and request records."""
        self.revoke(device["id"])

    def revoke_via(self, via: str) -> None:
        """Every phone, session, claim and code of one way in: "Make a new address" for the private
        link (its old address stops working, so nothing paired through it is kept). The other
        way in is untouched."""
        if via not in WAYS:
            raise StateError("Choose how the phone connects")
        with self.lock:
            gone = {k for k, d in self.data["devices"].items() if d.get("via", "tailnet") == via}
            self.data["devices"] = {k: d for k, d in self.data["devices"].items() if k not in gone}
            self.data["sessions"] = {
                k: v
                for k, v in self.data["sessions"].items()
                if v.get("via", "tailnet") != via and v["device"] not in gone
            }
            self.data["requests"] = {
                k: v for k, v in self.data["requests"].items() if v["device"] not in gone
            }
            self.claims = {k: c for k, c in self.claims.items() if c.get("via", "tailnet") != via}
            if (self.offer or {}).get("via", "tailnet") == via:
                self.offer = None
            self.attempts.pop(via, None)
            self.save()
        for device_id in gone:
            self.on_revoke(device_id)

    def revoke_all(self) -> None:
        with self.lock:
            self.data["devices"], self.data["sessions"], self.data["requests"] = {}, {}, {}
            self.offer, self.claims = None, {}
            self.save()
        self.on_revoke(None)

    # ---- durable request records -----------------------------------------------------
    def seen_request(self, device: dict[str, Any], request_id: Any) -> bool:
        """1.1.34 (the review's B1133-03): whether this phone's request ID already has a record (a retry), as
        begin_request would find it; nothing is recorded."""
        if not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id):
            return False
        with self.lock:
            return (device["id"] + ":" + request_id) in self.data["requests"]

    def begin_request(
        self, device: dict[str, Any], request_id: Any, action: str, payload: Any
    ) -> dict[str, Any] | None:
        """Record a phone action before it runs. A repeat returns the first record."""
        if not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id):
            raise RemoteError(400, "This phone request is missing its request ID", "request_id")
        key = device["id"] + ":" + request_id
        fingerprint = digest(canonical([action, payload]))
        now = self.clock()
        with self.lock:
            record = self.data["requests"].get(key)
            if record is not None:
                if record["digest"] != fingerprint:
                    raise RemoteError(409, "This request ID was already used for another action", "request_reused")
                return dict(record)
            requests = {
                k: v
                for k, v in self.data["requests"].items()
                if v["created"] > now - REQUEST_SECONDS
            }
            if len(requests) >= REQUEST_LIMIT:
                oldest = sorted(requests, key=lambda k: requests[k]["created"])
                for k in oldest[: len(requests) - REQUEST_LIMIT + 1]:
                    requests.pop(k)
            requests[key] = {
                "device": device["id"],
                "action": action,
                "digest": fingerprint,
                "state": "started",
                "created": now,
            }
            self.data["requests"] = requests
            self.save()
        return None

    def finish_request(
        self, device: dict[str, Any], request_id: str, status: int, response: dict[str, Any]
    ) -> None:
        key = device["id"] + ":" + request_id
        body = response if len(canonical(response)) <= 4096 else {"detail": "Done."}
        with self.lock:
            record = self.data["requests"].get(key)
            if record is None:
                return
            record.update(state="done", status=status, response=body)
            self.save()

    def request_status(self, device: dict[str, Any], request_id: Any) -> dict[str, Any]:
        if not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id):
            raise RemoteError(400, "Invalid request ID")
        record = self.data["requests"].get(device["id"] + ":" + request_id)
        if record is None:
            return {"known": False}
        return {
            "known": True,
            "state": record["state"],
            "action": record["action"],
            "status": record.get("status"),
            "response": record.get("response"),
        }

    def use_approval(self, kind: str, thread: str, identifier: str) -> None:
        """A remote approval id is decided at most once, whatever the request ID."""
        key = f"{kind}:{thread}:{identifier}"
        now = self.clock()
        with self.lock:
            if key in self.data["used"]:
                raise refused(409, i18n.text("phone.approval_decided", "This approval was already answered."))
            used = {k: v for k, v in self.data["used"].items() if v > now - REQUEST_SECONDS}
            if len(used) >= USED_LIMIT:
                for k in sorted(used, key=used.__getitem__)[: len(used) - USED_LIMIT + 1]:
                    used.pop(k)
            used[key] = now
            self.data["used"] = used
            self.save()

    def release_approval(self, kind: str, thread: str, identifier: str) -> None:
        """Undo use_approval when the PC refused before deciding anything (it was busy), so the
        phone can answer the same card again; the services' approvals stay single-use."""
        key = f"{kind}:{thread}:{identifier}"
        with self.lock:
            if self.data["used"].pop(key, None) is not None:
                self.save()

    # ---- desktop view ----------------------------------------------------------------
    def view(self, bot_names: dict[str, str], gateway: Gateway) -> dict[str, Any]:
        now = self.clock()
        with self.lock:
            for claim in self.claims.values():
                if claim["state"] == "waiting" and claim["expires"] <= now:
                    self.end_claim(claim, "expired")
        offer = self.offer if self.offer and self.offer["expires"] > now else None
        return {
            "enabled": self.enabled,
            "origin": self.origin,
            "listener": f"127.0.0.1:{gateway.port}",
            "running": gateway.running,
            "error": self.load_error or gateway.error,
            "serve_command": self.serve_command(gateway.port),
            "offer_expires_in": int(offer["expires"] - now) if offer else 0,
            "offer_via": offer.get("via", "tailnet") if offer else None,
            "claims": self.pending_claims(),
            "claim_end": (
                self.claim_end if self.claim_end and self.claim_end["until"] > now else None
            ),
            "devices": [self.device_view(d, bot_names, now) for d in self.devices()],
            "capabilities": [{"id": c, "label": LABELS[c]} for c in CAPABILITIES],
            "computer_name": self.computer_name,
        }

    def last_used(self, now: float) -> float | None:
        """When any signed-in phone last asked for anything (in memory, renewed on every request), or None."""
        with self.lock:
            used = [s.get("used", s["created"]) for s in self.data["sessions"].values() if self.live(s, now)]
        return max((t for t in used if isinstance(t, int | float)), default=None)

    def device_view(
        self, device: dict[str, Any], bot_names: dict[str, str], now: float
    ) -> dict[str, Any]:
        """One phone for the Remote tab. Its last request comes from what is already kept: the
        saved last_seen, and its live sessions' last use (in memory, renewed on every request)."""
        used = [
            s.get("used", s["created"])
            for s in self.data["sessions"].values()
            if s["device"] == device["id"] and self.live(s, now)
        ]
        seen = max(
            (t for t in (device.get("last_seen"), *used) if isinstance(t, int | float)),
            default=None,
        )
        # The marks are this file's own.
        shown = {
            key: value for key, value in device.items() if key not in (IMAGINE_MARK, COMPANIONS_MARK, TERMINAL_MARK)
        }
        return shown | {
            "bot_names": [bot_names.get(b, "Removed bot") for b in device["bots"]],
            "sessions": len(used),
            "client": client_label(device.get("client")),
            "paired_at": device.get("created"),
            "last_seen": seen,
            "online": seen is not None and 0 <= now - seen <= ONLINE_SECONDS,
        }


class QuietServer(uvicorn.Server):
    """A second listener inside the host: the desktop host owns process signals."""

    @contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


def exclusive(host: str, port: int) -> socket.socket:
    """A listening socket on exactly host:port that no other socket can share while it's open (Windows'
    SO_EXCLUSIVEADDRUSE, as lan_link.listening; W623): another program can't bind the same port with
    SO_REUSEADDR and take the phones' connections."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind((host, port))
        sock.listen(2048)  # uvicorn's own backlog.
        sock.setblocking(False)
    except BaseException:
        sock.close()
        raise
    return sock


class Gateway:
    """The loopback-only phone listener, its port its own (exclusive) and at most LISTENER_CONCURRENCY
    connections and requests at once. Stopping it closes every phone connection."""

    def __init__(self, port: int = REMOTE_PORT, *, options: dict[str, Any] | None = None) -> None:
        self.port = port
        self.options = options or {}  # Tests only: e.g. a local TLS certificate.
        self.server: QuietServer | None = None
        self.task: asyncio.Task[None] | None = None
        self.turn = asyncio.Lock()  # One start or stop at a time: the listeners open beside the window's start (web.py's lifespan).
        self.error: str | None = None
        self.loop: asyncio.AbstractEventLoop | None = None
        # Kept-alive connections (the private link only): the peer address uvicorn gave each one,
        # and the paired device whose response kept it open. Each Tor stream is its own loopback
        # connection, so the address names one connection while it is open.
        self.kept: dict[tuple[str, int], str] = {}

    def keep(self, client: Any, device_id: str) -> bool:
        """Mark this connection as kept alive for device_id. False (so the response closes it)
        when it can't be told apart, or the listener isn't the one serving it."""
        if (
            self.server is None
            or not isinstance(client, tuple | list)
            or len(client) != 2
            or not isinstance(client[0], str)
            or not isinstance(client[1], int)
        ):
            return False
        key = (client[0], client[1])
        self.kept[key] = device_id  # A reused port's earlier owner is replaced here.
        if len(self.kept) > LINK_CONCURRENCY * 2:
            # Entries otherwise leave only in close_device: a link up for days would keep one per
            # closed connection. The ones uvicorn no longer holds go (this one stays).
            live = {getattr(p, "client", None) for p in list(self.server.server_state.connections)}
            self.kept = {k: v for k, v in self.kept.items() if k in live or k == key}
        return True

    def close_device(self, device_id: str | None) -> None:
        """End the kept-alive connections of device_id (None: of every device) now: an idle one
        closes at once, one mid-request closes after that response (uvicorn's shutdown)."""
        loop = self.loop
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if loop is not None and running is not loop and not loop.is_closed():
            loop.call_soon_threadsafe(self.close_device, device_id)
            return
        server = self.server
        if server is None:
            self.kept.clear()
            return
        live = {getattr(p, "client", None): p for p in list(server.server_state.connections)}
        self.kept = {k: v for k, v in self.kept.items() if k in live}  # Closed ones go.
        for key, owner in list(self.kept.items()):
            if device_id is None or owner == device_id:
                del self.kept[key]
                try:
                    live[key].shutdown()
                except Exception:  # Never stops the revoke that called this; drop it outright.
                    transport = getattr(live[key], "transport", None)
                    if transport is not None:
                        transport.close()

    @property
    def running(self) -> bool:
        return bool(
            self.server is not None
            and self.server.started
            and self.task is not None
            and not self.task.done()
        )

    async def start(self, app: Any) -> None:
        async with self.turn:
            await self._start(app)

    async def stop(self) -> None:
        async with self.turn:
            await self._stop()

    async def _start(self, app: Any) -> None:
        if self.running:
            return
        await self._stop()
        if port_listening(self.port):
            self.error = f"Port {self.port} is already used by another program."
            raise StateError(self.error)
        try:
            sock = exclusive("127.0.0.1", self.port)
        except OSError:
            self.error = f"Port {self.port} is already used by another program."
            raise StateError(self.error) from None
        server = QuietServer(
            uvicorn.Config(
                app,
                host="127.0.0.1",
                port=self.port,
                access_log=False,
                proxy_headers=False,
                log_config=None,  # Leave the host's logging (and uvicorn logger levels) alone.
                log_level=None,
                lifespan="off",
                server_header=False,
                date_header=False,
                timeout_graceful_shutdown=2,
                **({"limit_concurrency": LISTENER_CONCURRENCY} | self.options),
            )
        )

        async def serve() -> None:
            try:
                await server.serve(sockets=[sock])  # Its own socket: uvicorn never binds one.
            except SystemExit:  # uvicorn exits on bind errors; never end the host.
                self.error = f"The phone listener could not use port {self.port}."
            finally:
                sock.close()  # Closed by uvicorn's own shutdown already, unless it never started.

        self.server, self.error, self.kept = server, None, {}
        self.loop = asyncio.get_running_loop()
        self.task = asyncio.create_task(serve())
        for _ in range(250):
            if server.started or self.task.done():
                break
            await asyncio.sleep(0.02)
        if not self.running:
            await self._stop()
            self.error = self.error or "The phone listener did not start."
            raise StateError(self.error)

    async def _stop(self) -> None:
        server, task = self.server, self.task
        self.server = self.task = None
        self.kept = {}  # The server's shutdown below closes every connection.
        if server is None or task is None:
            return
        server.should_exit = True
        try:
            await asyncio.wait_for(asyncio.shield(task), 5)
        except (TimeoutError, asyncio.CancelledError):
            server.force_exit = True
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
