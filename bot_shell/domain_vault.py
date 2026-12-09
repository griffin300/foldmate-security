"""Independent Windows-user credential vault, deliberately absent from backups."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from app.domains.policy import bounded
from bot_shell.profiles import safe_path
from bot_shell.secure_store import atomic_write, dpapi
from bot_shell.store import StateError

MAGIC = b"PRM-DOMAIN-VAULT-1\x00"
LIMIT = 2 * 1024 * 1024
FILE = "connections.dpapi"
# Outlook and Gmail (W560, mail_accounts.py) live in a file of their own beside it, with its own
# mark: a Foldmate that doesn't know mail connections never reads them, so going back to one keeps
# every other connection working (it would refuse the whole file over one unknown kind).
MAIL_FILE = "mail-accounts.dpapi"
MAIL_MAGIC = b"PRM-MAIL-VAULT-1\x00"


class Vault:
    def __init__(
        self,
        root: Path,
        protect: Callable[..., bytes] = dpapi,
        *,
        name: str = FILE,
        magic: bytes = MAGIC,
    ) -> None:
        self.root, self.protect = root, protect
        self.name, self.magic = name, magic

    def read(self) -> dict[str, Any]:
        path = safe_path(self.root, self.name)
        if not path.exists():
            return {}
        try:
            if path.stat().st_size > LIMIT + 16384:
                raise ValueError
            plain = self.protect(path.read_bytes(), decrypt=True)
            if not plain.startswith(self.magic):
                raise ValueError
            value = json.loads(plain[len(self.magic) :])
            bounded(value, LIMIT)
            if not isinstance(value, dict) or set(value) != {"version", "connections"}:
                raise ValueError
            if value["version"] != 1 or not isinstance(value["connections"], dict):
                raise ValueError
            return dict(value["connections"])
        except Exception:
            raise StateError(
                "Connection storage could not be verified. Connections are disabled and the original file was kept."
            ) from None

    def write(self, connections: dict[str, Any]) -> None:
        try:
            plain = bounded({"version": 1, "connections": connections}, LIMIT).encode()
            sealed = self.protect(self.magic + plain)
            if len(sealed) > LIMIT + 16384:
                raise ValueError
            atomic_write(safe_path(self.root, self.name), sealed)
        except Exception:
            raise StateError(
                "Connection settings could not be saved. Changed permissions stay revoked; retry only after checking local storage."
            ) from None


def mail_vault(main: Any) -> Any:
    """The mail file beside a connections vault (the same folder and protection), or one held in
    memory for a vault that isn't a file (a test's)."""
    if isinstance(main, Vault):
        return Vault(main.root, main.protect, name=MAIL_FILE, magic=MAIL_MAGIC)
    return Memory()


class Memory:
    """A vault kept in memory only."""

    def __init__(self) -> None:
        self.saved: dict[str, Any] = {}

    def read(self) -> dict[str, Any]:
        return json.loads(json.dumps(self.saved))

    def write(self, connections: dict[str, Any]) -> None:
        self.saved = json.loads(json.dumps(connections))


class Split:
    """The connections file and the mail file as one vault (W560). Reading joins them; writing
    puts each connection in its own file, and writes a file only when its part changed, so a
    change to mail never rewrites connections.dpapi, and no mail file appears until there is a
    mail connection. Each part is checked: a mail connection in the connections file, or the
    other way round, is refused (connections are then disabled, as for any unreadable vault)."""

    def __init__(self, main: Any, mail: Any, is_mail: Callable[[Any], bool]) -> None:
        self.main, self.mail, self.is_mail = main, mail, is_mail
        self.seen: dict[str, str | None] = {"main": None, "mail": None}

    def __getattr__(self, name: str) -> Any:  # root, protect, ... of the connections vault
        return getattr(self.main, name)

    @staticmethod
    def dumped(part: dict[str, Any]) -> str:
        return json.dumps(part, sort_keys=True, ensure_ascii=False)

    def read(self) -> dict[str, Any]:
        main, mail = self.main.read(), self.mail.read()
        if (
            set(main) & set(mail)
            or any(self.is_mail(item) for item in main.values())
            or not all(self.is_mail(item) for item in mail.values())
        ):
            raise StateError(
                "Connection storage could not be verified. Connections are disabled and the original file was kept."
            )
        self.seen = {"main": self.dumped(main), "mail": self.dumped(mail)}
        return main | mail

    def write(self, connections: dict[str, Any]) -> None:
        mail = {key: item for key, item in connections.items() if self.is_mail(item)}
        main = {key: item for key, item in connections.items() if key not in mail}
        if self.dumped(mail) != self.seen["mail"] and (mail or self.seen["mail"] not in (None, "{}")):
            self.mail.write(mail)
            self.seen["mail"] = self.dumped(mail)
        if self.dumped(main) != self.seen["main"]:
            self.main.write(main)
            self.seen["main"] = self.dumped(main)
