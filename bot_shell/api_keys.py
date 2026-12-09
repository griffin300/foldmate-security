"""Named Developer API keys with permissions (LM Studio 0.4.0's API tokens; the fork's 275 H8,
batch 281).

The Developer API panel's own key keeps every permission, as before; the person can add named
keys, each allowed only some of:
- ``inference``: replies, completions, embeddings and token counts (every generation route);
- ``models``: the model lists, the loaded model's status and memory estimates (reading only);
- ``load``: loading and unloading models, choosing a runtime build, and just-in-time loading;
- ``research``: private web research (/foldmate/v1/research);
- ``chat``: chatting with the person's bots (/foldmate/v1/bots, /chat, /conversations).
Load, research and chat still need their own switches in the panel, for every key.

A named key is shown once, when it's made, and kept only as its SHA-256 (``shell_meta``
``developer-keys``; no schema change). What a key started is its own: a /v1/responses or v1
chat it stored, and a conversation it began with a bot, can't be continued or read with another
named key (the panel's key reaches them all, as before). Revoking a key ends its stored chats
(memory only); its bot conversations stay in Foldmate for the person, as every conversation
does. Up to 20 keys.
"""

from __future__ import annotations

import contextvars
import hashlib
import json
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any

from bot_shell.store import StateError, Store

PERMISSIONS = ("inference", "models", "load", "research", "chat")
WORDS = {  # "This key can't …": what a permission lets a key do.
    "inference": "write replies or embeddings",
    "models": "read the models",
    "load": "load or unload models",
    "research": "use private web research",
    "chat": "chat with your bots",
}
LIMIT = 20
MAIN = "main"
STORE_KEY = "developer-keys"
NAME = re.compile(r"[^\x00-\x1f\x7f-\x9f]{1,40}")
ID = re.compile(r"[0-9a-f]{8}")
HASH = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Caller:
    """Who made the request: the panel's key (``main``), a named key's id, or nobody ("")."""

    id: str
    name: str
    permissions: frozenset[str]


NOBODY = Caller("", "", frozenset())
PANEL = Caller(MAIN, MAIN, frozenset(PERMISSIONS))
# The current request's key, set by the Developer API's check (developer_api.allowed). Outside a
# request (the app itself, tests) it's the panel's, so nothing there changes.
CURRENT: contextvars.ContextVar[Caller] = contextvars.ContextVar("developer_key", default=PANEL)


def digest(key: str | bytes) -> str:
    data = key.encode() if isinstance(key, str) else key
    return hashlib.sha256(data).hexdigest()


def saved(store: Store) -> list[dict[str, Any]]:
    """The named keys, each checked; a damaged entry is left out, never trusted."""
    with store.db() as db:
        row = db.execute("SELECT value FROM shell_meta WHERE key=?", (STORE_KEY,)).fetchone()
    try:
        entries = json.loads(row[0]) if row else []
    except ValueError:
        return []
    kept: list[dict[str, Any]] = []
    for entry in entries if isinstance(entries, list) else []:
        if (
            isinstance(entry, dict)
            and isinstance(entry.get("id"), str)
            and ID.fullmatch(entry["id"])
            and isinstance(entry.get("name"), str)
            and NAME.fullmatch(entry["name"])
            and isinstance(entry.get("hash"), str)
            and HASH.fullmatch(entry["hash"])
            and isinstance(entry.get("prefix"), str)
            and isinstance(entry.get("permissions"), list)
            and set(entry["permissions"]) <= set(PERMISSIONS)
            and type(entry.get("created")) in (int, float)
        ):
            kept.append(entry)
    return kept[:LIMIT]


def save(store: Store, entries: list[dict[str, Any]]) -> None:
    with store.db() as db:
        db.execute(
            "INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (STORE_KEY, json.dumps(entries))
        )


def shown(entry: dict[str, Any], used: dict[str, float]) -> dict[str, Any]:
    """A key as the panel lists it: never the key or its hash."""
    return {
        "id": entry["id"],
        "name": entry["name"],
        "prefix": entry["prefix"],
        "permissions": [p for p in PERMISSIONS if p in entry["permissions"]],
        "created": entry["created"],
        "used": used.get(entry["id"]),  # Since Foldmate started (memory only).
    }


def checked_name(value: Any) -> str:
    name = " ".join(value.split()) if isinstance(value, str) else ""
    if not NAME.fullmatch(name):
        raise StateError("Name the key in 1-40 characters")
    return name


def checked_permissions(value: Any) -> list[str]:
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(item, str) and item in PERMISSIONS for item in value)
    ):
        raise StateError("Choose what the key may do: " + ", ".join(PERMISSIONS))
    return [p for p in PERMISSIONS if p in value]


def create(store: Store, name: Any, permissions: Any) -> dict[str, Any]:
    """A new named key; its value is in this answer only."""
    name, chosen = checked_name(name), checked_permissions(permissions)
    entries = saved(store)
    if len(entries) >= LIMIT:
        raise StateError(f"Foldmate keeps at most {LIMIT} named keys; revoke one first")
    if any(entry["name"].casefold() == name.casefold() for entry in entries):
        raise StateError("A key has that name already")
    key = "lb-" + secrets.token_urlsafe(32)
    entry = {
        "id": secrets.token_hex(4),
        "name": name,
        "prefix": key[:9],  # Enough to recognise it; 36 of its 256 bits.
        "hash": digest(key),
        "permissions": chosen,
        "created": time.time(),
    }
    while any(other["id"] == entry["id"] for other in entries):
        entry["id"] = secrets.token_hex(4)
    save(store, [*entries, entry])
    return shown(entry, {}) | {"key": key}


def change(store: Store, identifier: Any, permissions: Any) -> dict[str, Any]:
    chosen = checked_permissions(permissions)
    entries = saved(store)
    entry = next((e for e in entries if e["id"] == identifier), None)
    if entry is None:
        raise StateError("No named key has that id")
    entry["permissions"] = chosen
    save(store, entries)
    return shown(entry, {})


def revoke(store: Store, identifier: Any) -> None:
    entries = saved(store)
    kept = [e for e in entries if e["id"] != identifier]
    if len(kept) == len(entries):
        raise StateError("No named key has that id")
    save(store, kept)


def identify(store: Store, main: str, bearer: bytes, direct: bytes) -> Caller | None:
    """The key a request carries (``Authorization: Bearer`` or Anthropic's ``x-api-key``)."""
    expected = main.encode()
    if secrets.compare_digest(bearer, b"Bearer " + expected) or secrets.compare_digest(
        direct, expected
    ):
        return PANEL
    presented = [bearer[7:] if bearer.startswith(b"Bearer ") else b"", direct]
    hashes = [digest(value) for value in presented if value]
    found = None
    for entry in saved(store):  # Every entry is compared, whichever matches.
        for value in hashes:
            if secrets.compare_digest(value, entry["hash"]):
                found = entry
    if found is None:
        return None
    return Caller(found["id"], found["name"], frozenset(found["permissions"]))


def owns(owner: Any) -> bool:
    """Whether the current request may use what ``owner`` started: the panel's key may use
    anything (and what was started before named keys has no owner); a named key only its own."""
    caller = CURRENT.get()
    return caller.id == MAIN or (isinstance(owner, str) and owner == caller.id)
