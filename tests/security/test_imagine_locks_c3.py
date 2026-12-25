"""Locked Imagine folders (C3, the owner 2026-11-12: "add the lock feature to imagine content (folders within library)
and the content within these folders is also encrypted").

The sealing format, Lock folder / open / Lock now / Remove lock / move / export / delete, crash recovery at each step of
a move, the several-folders rule, the path-needing tools' refusal, the phone, the MCP server, every Imagine route of the
real route table while a folder is closed, and nothing logged. Synthetic pictures in pytest's temporary folders only
(the conftest guard points Windows' Pictures folder at one too); a synthetic encrypted profile; no network, no GPU."""

from __future__ import annotations

import asyncio
import io
import json
import logging
import re
import struct
import zlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.routing import Route

from bot_shell import imagine_locks as il
from bot_shell import imagine_web, locks
from bot_shell.imagine import Imagine, ImagineError, RequestContext
from bot_shell.imagine_library import get_library
from bot_shell.secure_store import EncryptedStore
from bot_shell.store import StateError

PASSWORD = "synthetic lock words"  # noqa: S105 -- a synthetic test value
NAME = "Secret garden FOLDERNAMECANARY"
PROMPT = "a lantern PROMPTCANARY"
MARKER = b"PIXELMARKERCANARY"


class Crash(BaseException):
    """A hard stop at a journaled step: no cleanup runs, as when the process dies."""


async def json_body(request: Any) -> dict[str, Any]:
    raw = await request.body()
    return json.loads(raw) if raw else {}


def make_service(tmp: Path) -> Imagine:
    home = tmp / "work"
    home.mkdir(parents=True, exist_ok=True)

    async def transfer(request: dict[str, Any], tor: bool):  # pragma: no cover - never called here
        raise AssertionError("no network in tests")
        yield b""

    return Imagine(lambda: home, transfer=transfer, gallery=lambda: tmp / "Pictures" / "Foldmate")


def build(tmp_path: Path, store: EncryptedStore | None = None, service: Imagine | None = None) -> SimpleNamespace:
    store = store or EncryptedStore(tmp_path / "profile" / "state.enc", AESGCM.generate_key(bit_length=256))
    view = locks.VIEWS.get(store) or locks.Locks(store)
    service = service or make_service(tmp_path)
    app = FastAPI()
    imagine_web.install(app, service, authorize=lambda request: None, body=json_body, store=store)
    client = TestClient(app)
    return SimpleNamespace(
        store=store, view=view, service=service, app=app, client=client,
        folders=service.imagine_locked, library=get_library(service), tmp=tmp_path,
    )


def put(service: Imagine, n: int, *, kind: str = "image", prompt: str = PROMPT, size: int = 64,
        poster: bool = False, sketch: bool = False, sources: list[str] | None = None, marker: bytes = MARKER) -> str:
    folder = service.gallery()
    folder.mkdir(parents=True, exist_ok=True)
    image_id = f"foldmate-20261112-12{n:02d}00-0abc{n:04x}-0"
    ext = {"image": "png", "video": "webm", "audio": "wav"}[kind]
    body = (b"\x89PNG\r\n\x1a\n" if kind == "image" else b"\x1a\x45\xdf\xa3") + marker + bytes(range(256)) * (size // 256 + 1)
    (folder / f"{image_id}.{ext}").write_bytes(body[: max(size, len(marker) + 8)])
    if poster:
        (folder / f"{image_id}.poster.png").write_bytes(b"\x89PNG\r\n\x1a\n" + marker + b"poster")
    if sketch:
        (folder / f"{image_id}.sketch.png").write_bytes(b"\x89PNG\r\n\x1a\n" + marker + b"sketch")
    side = {"app": "foldmate-imagine", "version": 1, "kind": kind, "ext": ext, "mode": kind, "prompt": prompt,
            "model": "flux1-schnell", "seed": 7, "width": 64, "height": 64, "created_at": "2026-11-12T12:00:00-08:00"}
    if kind != "image":
        side["duration"] = 2.0
    if sources:
        side["sources"] = sources
    (folder / f"{image_id}.json").write_text(json.dumps(side), encoding="utf-8")
    return image_id


def folder_with(h: SimpleNamespace, ids: list[str], name: str = NAME) -> str:
    made = h.client.post("/api/imagine/library/projects", json={"name": name}).json()
    moved = h.client.post("/api/imagine/library/move", json={"ids": ids, "project": made["id"], "copy": True})
    assert moved.status_code == 200, moved.text
    return made["id"]


def locked_folder(h: SimpleNamespace, ids: list[str], name: str = NAME) -> str:
    if not locks.has_password(h.store):
        locks.set_password(h.store, PASSWORD)
    pid = folder_with(h, ids, name)
    answer = h.client.post(f"/api/imagine/locked/{pid}/lock", json={"confirm": True})
    assert answer.status_code == 200, answer.text
    return pid


def every_file(root: Path) -> list[Path]:
    return [path for path in root.rglob("*") if path.is_file()]


def leaks(root: Path, *needles: bytes) -> list[str]:
    """Files under ``root`` whose name or bytes hold one of the needles."""
    found = []
    for path in every_file(root):
        data = path.read_bytes()
        if any(needle in data or needle.decode() in path.name for needle in needles):
            found.append(str(path.relative_to(root)))
    return found


# ---- the sealing format ---------------------------------------------------------------------------------------------
KEY = bytes(range(32))
FID = "a" * 32


def sealed_bytes(plain: bytes, key: bytes = KEY, fid: str = FID) -> bytes:
    out = io.BytesIO()
    digest = il.seal(key, fid, io.BytesIO(plain), len(plain), out)
    import hashlib

    assert digest == hashlib.sha256(plain).hexdigest()
    return out.getvalue()


def opened(tmp_path: Path, data: bytes, key: bytes = KEY, fid: str = FID) -> il.Sealed:
    path = tmp_path / f"{fid}.fmil"
    path.write_bytes(data)
    return il.Sealed(key, fid, path)


@pytest.mark.parametrize("size", [0, 1, il.CHUNK - 1, il.CHUNK, il.CHUNK + 1, 3 * il.CHUNK + 5])
def test_a_sealed_file_reads_back_whole_and_its_length_is_exact(tmp_path, size):
    plain = bytes((index * 7) % 251 for index in range(size))
    data = sealed_bytes(plain)
    assert len(data) == il.sealed_size(size) and MARKER not in data
    with opened(tmp_path, data) as sealed:
        assert sealed.size == size and b"".join(sealed.pieces()) == plain


def test_ranges_at_chunk_borders_read_only_their_chunks(tmp_path):
    plain = bytes((index * 13) % 256 for index in range(3 * il.CHUNK + 100))
    with opened(tmp_path, sealed_bytes(plain)) as sealed:
        for start, end in [(0, 0), (il.CHUNK - 2, il.CHUNK + 1), (il.CHUNK, il.CHUNK), (2 * il.CHUNK - 1, 3 * il.CHUNK),
                           (len(plain) - 3, len(plain) + 50), (5, 4)]:
            assert b"".join(sealed.pieces(start, end)) == plain[start : min(end, len(plain) - 1) + 1]


def test_tamper_truncation_reorder_wrong_key_and_another_files_chunk_fail_closed(tmp_path):
    plain = bytes(range(256)) * (2 * il.CHUNK // 256 + 9)
    data = sealed_bytes(plain)
    step = il.CHUNK + il.TAG
    # One byte changed in the second chunk: that chunk fails, the first still reads (each is checked alone).
    flipped = bytearray(data)
    flipped[il.HEADER_SIZE + step + 10] ^= 1
    with opened(tmp_path, bytes(flipped)) as sealed:
        assert sealed.chunk(0) == plain[: il.CHUNK]
        with pytest.raises(il.SealError):
            sealed.chunk(1)
    # Truncated: the length no longer matches the header, so nothing opens.
    for cut in (1, il.TAG, step):
        with pytest.raises(il.SealError):
            opened(tmp_path, data[:-cut])
    # Truncated at a chunk border with the header's size rewritten to match: the last chunk's flag fails.
    last_start = il.HEADER_SIZE + 2 * step
    shorter = bytearray(data[:last_start])
    shorter[len(il.MAGIC) : il.HEADER_SIZE] = il.HEADER.pack(il.CHUNK, 2 * il.CHUNK, data[len(il.MAGIC) + 12 : il.HEADER_SIZE])
    with opened(tmp_path, bytes(shorter)) as sealed, pytest.raises(il.SealError):
        sealed.chunk(1)
    # Two chunks swapped.
    swapped = data[: il.HEADER_SIZE] + data[il.HEADER_SIZE + step : il.HEADER_SIZE + 2 * step] + data[il.HEADER_SIZE : il.HEADER_SIZE + step] + data[il.HEADER_SIZE + 2 * step :]
    with opened(tmp_path, swapped) as sealed, pytest.raises(il.SealError):
        sealed.chunk(0)
    # Another key, another file id.
    with opened(tmp_path, data, key=bytes(32)) as sealed, pytest.raises(il.SealError):
        sealed.chunk(0)
    with opened(tmp_path, data, fid="b" * 32) as sealed, pytest.raises(il.SealError):
        sealed.chunk(0)
    # Another file's chunk spliced in (same key, same size, its own file id).
    other = sealed_bytes(plain, fid="c" * 32)
    spliced = data[: il.HEADER_SIZE] + other[il.HEADER_SIZE : il.HEADER_SIZE + step] + data[il.HEADER_SIZE + step :]
    with opened(tmp_path, spliced) as sealed, pytest.raises(il.SealError):
        sealed.chunk(0)
    # A header from another file: every chunk fails.
    with opened(tmp_path, other[: il.HEADER_SIZE] + data[il.HEADER_SIZE :]) as sealed, pytest.raises(il.SealError):
        sealed.chunk(0)
    # Not a sealed file at all.
    with pytest.raises(il.SealError):
        opened(tmp_path, b"\x89PNG" + bytes(100))


def test_the_key_is_derived_from_the_profiles_key_with_its_own_label(tmp_path):
    store = EncryptedStore(tmp_path / "p" / "state.enc", AESGCM.generate_key(bit_length=256))
    try:
        derived = il.derive_key(store.output_key)
        assert derived != store.output_key and len(derived) == 32
        assert il.derive_key(store.output_key) == derived
        assert il.LockedFolders(make_service(tmp_path), get_library(make_service(tmp_path)), store).key == derived
    finally:
        store.close()


# ---- lock, open, Lock now, Remove lock ------------------------------------------------------------------------------
def test_lock_moves_every_file_out_of_the_gallery_and_leaves_no_plain_copy(tmp_path):
    h = build(tmp_path)
    picture = put(h.service, 1, sketch=True)
    clip = put(h.service, 2, kind="video", poster=True, size=3 * il.CHUNK + 17)
    outside = put(h.service, 3, prompt="an open meadow", marker=b"OPENMARKER")
    h.client.get("/api/imagine/library")  # The search index is written with every prompt.
    pid = locked_folder(h, [picture, clip])
    gallery = h.service.gallery()
    names = sorted(path.name for path in gallery.iterdir())
    assert all(not name.startswith((picture, clip)) for name in names) and f"{outside}.png" in names
    assert not [name for name in names if name.startswith(".")]  # No staged file left behind.
    # Not in the gallery, the library's files (library.json, the search index), the sealed files or the profile.
    assert leaks(tmp_path, MARKER, PROMPT.encode(), NAME.encode(), picture.encode(), clip.encode()) == []
    sealed = sorted(path.name for path in (tmp_path / "profile" / "imagine-locked").iterdir())
    assert len(sealed) == 6 and all(re.fullmatch(r"[a-f0-9]{32}\.fmil", name) for name in sealed)
    listed = h.client.get("/api/imagine/library/projects").json()
    assert {"id": pid, "name": "", "locked": True, "open": False, "count": None, "created_at": ""} in listed["projects"]
    assert listed["total"] == 1


def test_open_shows_the_items_streams_them_and_lock_now_closes_it(tmp_path):
    h = build(tmp_path)
    picture = put(h.service, 1)
    clip = put(h.service, 2, kind="video", poster=True, size=2 * il.CHUNK + 9)
    whole = (h.service.gallery() / f"{clip}.webm").read_bytes()
    pid = locked_folder(h, [picture, clip])
    closed = h.client.get(f"/api/imagine/library?project={pid}")
    assert closed.status_code == 423 and closed.json()["code"] == "imagine_locked" and PROMPT not in closed.text
    assert h.client.get(f"/api/imagine/locked/{pid}/items/{clip}/file").status_code == 423
    wrong = h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": "not it"})
    assert wrong.status_code == 409 and "isn't right" in wrong.text
    assert h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD}).status_code == 200
    page = h.client.get(f"/api/imagine/library?project={pid}").json()
    assert {item["id"] for item in page["items"]} == {picture, clip} and page["total"] == 2
    row = next(item for item in page["items"] if item["id"] == clip)
    assert row["prompt"] == PROMPT and row["src"].endswith(f"/{clip}/file") and row["poster_src"]
    named = next(each for each in h.client.get("/api/imagine/library/projects").json()["projects"] if each["id"] == pid)
    assert named["name"] == NAME and named["count"] == 2 and named["open"] is True
    full = h.client.get(row["src"])
    assert full.status_code == 200 and full.content == whole and full.headers["cache-control"] == "no-store"
    part = h.client.get(row["src"], headers={"Range": f"bytes={il.CHUNK - 3}-{il.CHUNK + 4}"})
    assert part.status_code == 206 and part.content == whole[il.CHUNK - 3 : il.CHUNK + 5]
    assert part.headers["content-range"] == f"bytes {il.CHUNK - 3}-{il.CHUNK + 4}/{len(whole)}"
    tail = h.client.get(row["src"], headers={"Range": "bytes=-5"})
    assert tail.status_code == 206 and tail.content == whole[-5:]
    for bad in (f"bytes={len(whole)}-", f"bytes={len(whole) + 10}-{len(whole) + 20}", "bytes=9-3", "bytes=-", "items=0-1"):
        refused = h.client.get(row["src"], headers={"Range": bad})
        assert refused.status_code == 416 and refused.content == b"", bad
    assert h.client.get(row["poster_src"]).status_code == 200
    assert h.client.get(f"/api/imagine/locked/{pid}/items/..%2F..%2Fstate/file").status_code == 404
    assert h.client.get(f"/api/imagine/locked/{pid}/items/foldmate-20990101-000000-00000000-0/file").status_code == 404
    assert h.client.post(f"/api/imagine/locked/{pid}/close", json={}).status_code == 200
    assert h.client.get(f"/api/imagine/library?project={pid}").status_code == 423
    assert h.client.get(row["src"]).status_code == 423
    h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD})
    h.view.close_all()  # The lock settings' "Lock now" (and the lock options' idle rule) close it too.
    assert h.client.get(f"/api/imagine/library?project={pid}").status_code == 423


def test_wrong_passwords_wait_like_chats(tmp_path):
    h = build(tmp_path)
    pid = locked_folder(h, [put(h.service, 1)])
    for _ in range(locks.FREE_TRIES):
        assert "isn't right" in h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": "no"}).text
    waited = h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD})
    assert waited.status_code == 409 and "Too many tries" in waited.text
    assert not h.folders.is_open(pid)


def test_lock_needs_a_password_and_a_confirmation(tmp_path):
    h = build(tmp_path)
    pid = folder_with(h, [put(h.service, 1)])
    none = h.client.post(f"/api/imagine/locked/{pid}/lock", json={"confirm": True})
    assert none.status_code == 409 and none.json()["key"] == "imagine.locked_need_password_privacy"
    locks.set_password(h.store, PASSWORD)
    assert h.client.post(f"/api/imagine/locked/{pid}/lock", json={}).json()["key"] == "imagine.locked_confirm"
    assert h.client.post("/api/imagine/locked/pzzzzzzzzzzzz/lock", json={"confirm": True}).status_code == 404


def test_remove_lock_puts_every_file_back_with_its_folders_and_favourite(tmp_path):
    h = build(tmp_path)
    picture = put(h.service, 1, sketch=True)
    clip = put(h.service, 2, kind="video", poster=True, size=il.CHUNK + 1)
    before = {path.name: path.read_bytes() for path in h.service.gallery().iterdir()}
    other = folder_with(h, [picture], "Other")
    h.client.post("/api/imagine/library/favourite", json={"ids": [clip], "favourite": True})
    pid = locked_folder(h, [picture, clip])
    assert h.client.post(f"/api/imagine/locked/{pid}/remove", json={"password": "wrong"}).status_code == 409
    assert len(list(h.service.gallery().iterdir())) == 0
    back = h.client.post(f"/api/imagine/locked/{pid}/remove", json={"password": PASSWORD})
    assert back.status_code == 200, back.text
    assert {path.name: path.read_bytes() for path in h.service.gallery().iterdir()} == before
    assert list((tmp_path / "profile" / "imagine-locked").iterdir()) == []
    projects = {each["id"]: each for each in h.client.get("/api/imagine/library/projects").json()["projects"]}
    assert projects[pid]["name"] == NAME and projects[pid]["count"] == 2 and projects[other]["count"] == 1
    assert "locked" not in projects[pid]
    assert h.client.get("/api/imagine/library?favourites=1").json()["items"][0]["id"] == clip


def test_remove_password_is_refused_while_a_folder_is_locked(tmp_path):
    h = build(tmp_path)
    locked_folder(h, [put(h.service, 1)])
    with pytest.raises(StateError, match="locked Imagine folders first"):
        locks.remove_password(h.store, PASSWORD)
    assert locks.has_password(h.store)


# ---- several folders, favourites, move, export, delete --------------------------------------------------------------
def test_an_item_in_several_folders_is_hidden_everywhere_while_one_is_locked(tmp_path):
    h = build(tmp_path)
    shared = put(h.service, 1)
    alone = put(h.service, 2, prompt="a plain cup")
    other = folder_with(h, [shared, alone], "Other")
    h.client.post("/api/imagine/library/favourite", json={"ids": [shared], "favourite": True})
    pid = locked_folder(h, [shared])
    assert [item["id"] for item in h.client.get(f"/api/imagine/library?project={other}").json()["items"]] == [alone]
    assert h.client.get("/api/imagine/library?favourites=1").json()["items"] == []
    assert h.client.get("/api/imagine/library/projects").json()["favourites"] == 0
    found = h.client.get(f"/api/imagine/library?q={PROMPT.split()[-1]}").json()
    assert found["total"] == 0 and PROMPT not in json.dumps(found)
    h.client.post(f"/api/imagine/locked/{pid}/remove", json={"password": PASSWORD})
    assert {item["id"] for item in h.client.get(f"/api/imagine/library?project={other}").json()["items"]} == {shared, alone}


def test_a_gallery_item_never_names_a_locked_item_as_its_source(tmp_path):
    h = build(tmp_path)
    secret = put(h.service, 1)
    child = put(h.service, 2, prompt="a copy", sources=[])
    side = json.loads((h.service.gallery() / f"{child}.json").read_text())
    (h.service.gallery() / f"{child}.json").write_text(json.dumps(side | {"sources": [secret], "start": secret}))
    locked_folder(h, [secret])
    item = h.service.gallery_item(child)
    assert item["sources"] == [] and item["start"] is None
    assert secret not in h.client.get("/api/imagine/library").text
    assert secret not in h.client.post("/api/imagine/gallery/items", json={"ids": [child, secret]}).text


def test_moves_into_out_of_and_between_open_locked_folders(tmp_path):
    h = build(tmp_path)
    first, second, third, fourth = put(h.service, 1), put(h.service, 2), put(h.service, 3), put(h.service, 4)
    plain = folder_with(h, [third], "Plain")
    pid = locked_folder(h, [first])
    other = locked_folder(h, [fourth], "Second lock")
    into = h.client.post("/api/imagine/library/move", json={"ids": [second], "project": pid})
    assert into.status_code == 423  # Closed: the page asks for the password.
    h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD})
    into = h.client.post("/api/imagine/library/move", json={"ids": [second], "project": pid})
    assert into.json()["changed"] == 1 and not (h.service.gallery() / f"{second}.png").exists()
    out = h.client.post("/api/imagine/library/move", json={"ids": [first], "project": plain, "from": pid})
    assert out.json()["changed"] == 1 and (h.service.gallery() / f"{first}.png").exists()
    assert {item["id"] for item in h.client.get(f"/api/imagine/library?project={plain}").json()["items"]} == {first, third}
    copy = h.client.post("/api/imagine/library/move", json={"ids": [second], "project": plain, "copy": True})
    assert copy.json()["changed"] == 1 and not (h.service.gallery() / f"{second}.png").exists()  # The lock wins.
    assert h.client.post("/api/imagine/library/move", json={"ids": [second], "project": other}).status_code == 423
    h.client.post(f"/api/imagine/locked/{other}/open", json={"password": PASSWORD})
    between = h.client.post("/api/imagine/library/move", json={"ids": [second], "project": other, "from": pid})
    assert between.json()["changed"] == 1
    assert {item["id"] for item in h.client.get(f"/api/imagine/library?project={other}").json()["items"]} == {second, fourth}
    removed = h.client.post("/api/imagine/library/move", json={"ids": [second], "project": None, "from": other})
    assert removed.json()["changed"] == 1 and (h.service.gallery() / f"{second}.png").exists()
    projects = {each["id"]: each for each in h.client.get("/api/imagine/library/projects").json()["projects"]}
    assert projects[plain]["count"] == 3  # The copy's folder has it back once it left the lock.


def test_favourite_rename_export_and_delete_in_an_open_locked_folder(tmp_path, monkeypatch):
    h = build(tmp_path)
    first, second = put(h.service, 1, poster=False), put(h.service, 2, kind="audio")
    whole = (h.service.gallery() / f"{first}.png").read_bytes()
    pid = locked_folder(h, [first, second])
    out = tmp_path / "chosen"
    out.mkdir()
    h.library.picker = lambda: str(out)
    shut = h.client.post("/api/imagine/library/export", json={"ids": [first]}).json()
    assert shut["copied"] == 0 and shut["skipped"] == [first] and list(out.iterdir()) == []  # Closed: as unknown.
    assert h.client.post(f"/api/imagine/library/projects/{pid}/rename", json={"name": "New"}).status_code == 423
    h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD})
    assert h.client.post("/api/imagine/library/favourite", json={"ids": [first], "favourite": True}).json()["changed"] == 1
    page = h.client.get(f"/api/imagine/library?project={pid}&favourites=1").json()
    assert [item["id"] for item in page["items"]] == [first]
    renamed = h.client.post(f"/api/imagine/library/projects/{pid}/rename", json={"name": "Renamed lock"})
    assert renamed.json()["name"] == "Renamed lock"
    done = h.client.post("/api/imagine/library/export", json={"ids": [first, second]}).json()
    assert done["copied"] == 2 and (out / f"{first}.png").read_bytes() == whole and (out / f"{first}.json").exists()
    again = h.client.post("/api/imagine/library/export", json={"ids": [first]}).json()
    assert again["copied"] == 0  # Nothing is overwritten.
    deleted = h.client.post("/api/imagine/library/delete", json={"ids": [first], "confirm": True}).json()
    assert deleted["deleted"] == 1
    assert [item["id"] for item in h.client.get(f"/api/imagine/library?project={pid}").json()["items"]] == [second]
    assert len(list((tmp_path / "profile" / "imagine-locked").iterdir())) == 2  # The second's sound and sidecar.
    gone = h.client.post(f"/api/imagine/library/projects/{pid}/delete", json={"confirm": True, "also_delete_images": True})
    assert gone.json() == {"deleted": True, "images_deleted": 1}
    assert list((tmp_path / "profile" / "imagine-locked").iterdir()) == []
    assert all(each["id"] != pid for each in h.client.get("/api/imagine/library/projects").json()["projects"])


def test_deleting_an_open_locked_folder_keeps_its_pictures_in_the_gallery(tmp_path):
    h = build(tmp_path)
    first = put(h.service, 1)
    pid = locked_folder(h, [first])
    h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD})
    gone = h.client.post(f"/api/imagine/library/projects/{pid}/delete", json={"confirm": True})
    assert gone.json()["deleted"] is True and (h.service.gallery() / f"{first}.png").exists()
    assert all(each["id"] != pid for each in h.client.get("/api/imagine/library/projects").json()["projects"])


# ---- tools that need a file path -------------------------------------------------------------------------------------
def test_tools_that_need_a_file_path_say_move_it_out_first_only_for_an_open_folder(tmp_path):
    h = build(tmp_path)
    first = put(h.service, 1)
    pid = locked_folder(h, [first])

    def refused() -> str:
        with pytest.raises(ImagineError) as info:
            RequestContext(h.service).references({"references": [f"g:{first}"]})
        return info.value.key  # type: ignore[attr-defined]

    assert refused() == "imagine.err_reference"  # Closed: it reads as gone, never as locked.
    h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD})
    assert refused() == "imagine.locked_move_out_first"
    with pytest.raises(KeyError):
        h.service.media_path(first)


# ---- crash recovery -------------------------------------------------------------------------------------------------
def snapshot(root: Path) -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in root.iterdir()} if root.exists() else {}


@pytest.mark.parametrize("step", ["sealed", "hidden", "committed", "library", "finished"])
def test_a_lock_stopped_at_any_step_is_finished_or_undone_at_the_next_start(tmp_path, step):
    h = build(tmp_path)
    first = put(h.service, 1, sketch=True)
    second = put(h.service, 2, kind="video", poster=True, size=il.CHUNK + 3)
    before = snapshot(h.service.gallery())
    locks.set_password(h.store, PASSWORD)
    pid = folder_with(h, [first, second])
    seen = []

    def stop(name: str) -> None:
        seen.append(name)
        if name == step and seen.count(name) == (2 if step in ("sealed", "hidden") else 1):
            raise Crash

    h.folders.step = stop
    if step == "finished":
        h.folders.step = lambda name: None
        h.client.post(f"/api/imagine/locked/{pid}/lock", json={"confirm": True})
    else:
        with pytest.raises(Crash):
            h.folders.lock(pid, {"confirm": True})
    again = build(tmp_path, store=h.store, service=make_service(tmp_path))  # The next start: recover() runs.
    gallery = snapshot(again.service.gallery())
    sealed = sorted(path.name for path in (tmp_path / "profile" / "imagine-locked").iterdir())
    if again.folders.is_locked(pid):
        assert gallery == {}, step
        assert len(sealed) == 6
        again.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD})
        assert {item["id"] for item in again.client.get(f"/api/imagine/library?project={pid}").json()["items"]} == {first, second}
    else:
        assert gallery == before and sealed == [], step
        assert {item["id"] for item in again.client.get(f"/api/imagine/library?project={pid}").json()["items"]} == {first, second}
    assert again.folders.stages() == {}
    assert step not in ("committed", "library", "finished") or again.folders.is_locked(pid)


@pytest.mark.parametrize("step", ["written", "placed", "committed", "library"])
def test_a_remove_lock_stopped_at_any_step_is_finished_or_undone_at_the_next_start(tmp_path, step):
    h = build(tmp_path)
    first = put(h.service, 1)
    second = put(h.service, 2, kind="audio", size=il.CHUNK + 3)
    before = snapshot(h.service.gallery())
    pid = locked_folder(h, [first, second])
    seen = []

    def stop(name: str) -> None:
        seen.append(name)
        if name == step and seen.count(name) == 2 - (step in ("committed", "library")):
            raise Crash

    h.folders.step = stop
    with pytest.raises(Crash):
        h.folders.remove(pid, {"password": PASSWORD})
    again = build(tmp_path, store=h.store, service=make_service(tmp_path))
    gallery = snapshot(again.service.gallery())
    sealed = list((tmp_path / "profile" / "imagine-locked").iterdir())
    if again.folders.is_locked(pid):
        assert gallery == {} and len(sealed) == 4, step
    else:
        assert gallery == before and sealed == [], step
        assert any(each["id"] == pid for each in again.client.get("/api/imagine/library/projects").json()["projects"])
    assert again.folders.stages() == {}
    assert step not in ("committed", "library") or not again.folders.is_locked(pid)


def test_a_file_held_open_stops_the_lock_and_nothing_moves(tmp_path, monkeypatch):
    h = build(tmp_path)
    first, second = put(h.service, 1), put(h.service, 2)
    before = snapshot(h.service.gallery())
    locks.set_password(h.store, PASSWORD)
    pid = folder_with(h, [first, second])
    real = il.os.rename
    calls = []

    def busy(source, target):
        calls.append(source)
        if len(calls) == 3:
            raise PermissionError("held open")
        return real(source, target)

    monkeypatch.setattr(il.os, "rename", busy)
    answer = h.client.post(f"/api/imagine/locked/{pid}/lock", json={"confirm": True})
    assert answer.status_code == 409 and answer.json()["key"] == "imagine.locked_failed"
    monkeypatch.setattr(il.os, "rename", real)
    assert snapshot(h.service.gallery()) == before and list((tmp_path / "profile" / "imagine-locked").iterdir()) == []
    assert not h.folders.is_locked(pid) and h.folders.stages() == {}


def test_orphans_are_deleted_at_start_and_a_damaged_file_is_never_served(tmp_path):
    h = build(tmp_path)
    first = put(h.service, 1)
    pid = locked_folder(h, [first])
    root = tmp_path / "profile" / "imagine-locked"
    (root / ("f" * 32 + ".fmil")).write_bytes(b"left by a crash")
    age(root)  # Only a file older than a day is set aside (C3 review).
    record = h.folders.record(pid)
    main = record["items"][first]["files"]["png"]["f"]
    damaged = bytearray((root / f"{main}.fmil").read_bytes())
    damaged[-1] ^= 1
    (root / f"{main}.fmil").write_bytes(bytes(damaged))
    again = build(tmp_path, store=h.store, service=make_service(tmp_path))
    assert not (root / ("f" * 32 + ".fmil")).exists() and (root / f"{main}.fmil").exists()
    assert (tmp_path / "profile" / il.ORPHANS / ("f" * 32 + ".fmil")).exists()  # Set aside, not deleted.
    again.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD})
    answer = again.client.get(f"/api/imagine/locked/{pid}/items/{first}/file")
    assert answer.status_code == 404 and MARKER not in answer.content


def test_two_requests_racing_a_lock_are_refused_not_interleaved(tmp_path):
    h = build(tmp_path)
    first = put(h.service, 1)
    locks.set_password(h.store, PASSWORD)
    pid = folder_with(h, [first])
    answers = []

    def during(name: str) -> None:
        if name == "sealed" and not answers:
            try:
                h.folders.lock(pid, {"confirm": True})
            except ImagineError as exc:
                answers.append(exc.key)  # type: ignore[attr-defined]

    h.folders.step = during
    h.folders.lock(pid, {"confirm": True})
    assert answers == ["imagine.locked_busy"] and h.folders.is_locked(pid)


# ---- storage, the profile folder ------------------------------------------------------------------------------------
def test_storage_shows_one_line_without_names_and_the_profile_folder_is_known(tmp_path):
    from bot_shell import profile_storage

    h = build(tmp_path)
    locked_folder(h, [put(h.service, 1, size=5000)])
    shown = il.usage(h.service)
    assert set(shown) == {"bytes"} and shown["bytes"] > 5000
    pattern = profile_storage.DIRECTORIES[il.FOLDER]
    assert all(re.fullmatch(pattern, path.name) for path in (tmp_path / "profile" / il.FOLDER).iterdir())


def test_sealing_keeps_the_drives_free_space_floor(tmp_path, monkeypatch):
    from bot_shell import disk_floor

    h = build(tmp_path)
    first = put(h.service, 1)
    locks.set_password(h.store, PASSWORD)
    pid = folder_with(h, [first])
    monkeypatch.setattr(disk_floor, "disk_usage", lambda path: SimpleNamespace(free=10, total=100, used=90))
    answer = h.client.post(f"/api/imagine/locked/{pid}/lock", json={"confirm": True})
    assert answer.status_code == 409 and answer.json()["key"] == "storage.disk_floor"
    assert (h.service.gallery() / f"{first}.png").exists() and not h.folders.is_locked(pid)


# ---- memory: jobs, previews, the queue --------------------------------------------------------------------------------
def test_finished_jobs_and_queue_records_naming_a_locked_item_are_cleared(tmp_path):
    from bot_shell import imagine_queue

    h = build(tmp_path)
    first, kept = put(h.service, 1), put(h.service, 2)
    h.service.jobs["0123456789abcdef"] = {"id": "0123456789abcdef", "status": "done", "images": [first], "label": PROMPT, "created": 1}
    h.service.jobs["fedcba9876543210"] = {"id": "fedcba9876543210", "status": "done", "images": [first, kept], "label": "x", "created": 2}
    h.service.previews["0123456789abcdef"] = MARKER
    queue = imagine_queue.get_queue(h.service)
    queue.finished.append({"id": "e1", "label": PROMPT, "images": [first], "state": "done"})
    locked_folder(h, [first])
    assert "0123456789abcdef" not in h.service.jobs and "0123456789abcdef" not in h.service.previews
    assert h.service.jobs["fedcba9876543210"]["images"] == [kept]
    assert all(first not in view["images"] for view in queue.finished) and PROMPT not in json.dumps(list(queue.finished))
    assert h.client.get("/api/imagine/jobs/0123456789abcdef").status_code == 404


# ---- every Imagine route of the real route table, while the folder is closed ----------------------------------------
# Each route of the real table is decided: "swept" routes are called below with the locked item's and folder's ids in
# every path, query and body field that takes one; the rest say why not. A new route fails until it is decided here.
SKIPPED = {
    "POST /api/imagine/install": "downloads the engine (no gallery item)",
    "POST /api/imagine/install/cancel": "the engine's download",
    "POST /api/imagine/engine/update": "downloads the engine's newer build (no gallery item)",
    "POST /api/imagine/remove": "removes Imagine's own engine and models (never the gallery)",
    "POST /api/imagine/models/reveal": "1.1.76: File Explorer on an installed model's own file, named by model (never the gallery)",
    "POST /api/imagine/locked/{pid}/lock": "this feature's own: tested above",
    "POST /api/imagine/locked/{pid}/open": "this feature's own: tested above",
    "POST /api/imagine/locked/{pid}/remove": "this feature's own: tested above",
    "POST /api/imagine/locked/close": "this feature's own: tested above",
    "POST /api/imagine/locked/{pid}/close": "this feature's own: tested above",
    "POST /api/imagine/locked/{pid}/forget": "this feature's own: tested below",
    "GET /api/imagine/locked/{pid}/check": "this feature's own: a count of saved projects, tested below",
    "GET /api/imagine/jobs/{job_id}/events": "a long-lived event stream (the job is checked by GET /api/imagine/jobs/{job_id})",
    "POST /api/imagine/storage/move": "moves Imagine's own models folder (no gallery item), like install and remove",
    # IMAGINEMEDIA (1.1.61): moves the gallery folder's files as they are; a closed locked folder's items are sealed in
    # Imagine's own folder, not the gallery, so none is read, named or moved (GET /api/imagine/media is swept below).
    "POST /api/imagine/media/move": "moves the gallery folder's files (a closed locked folder's are sealed elsewhere)",
    "POST /api/imagine/media/open": "1.1.77: File Explorer on the gallery folder itself (a closed locked folder's files aren't in it)",
    # 1.1.59: neither takes or returns a gallery item.
    "POST /api/imagine/cloud/live/refresh": "reads the providers' public model lists and prices (no gallery item)",
    "POST /api/imagine/mcp/cloud-budget": "the person's monthly budget for agents' cloud runs (a number, no gallery item)",
    # 1.1.68 (VIDIN, imagine_video.py): pick opens Windows' Open dialog for a file outside the gallery (no gallery item);
    # check reads a gallery item only through RequestContext.media -> gallery_item, which leaves a closed locked folder's
    # items out (the answer is "gone", as for a removed item) and refuses an open one's with its own words.
    "POST /api/imagine/video/pick": "a file the person picks in Windows' Open dialog (no gallery item)",
    "POST /api/imagine/video/check": "gallery_item only: a closed locked folder's item is gone, an open one's refused",
    # 1.1.71 (imagine_autotune.py): a take and a backing track the person uploads as WAV bytes, kept in
    # WORK/imagine/autotune only (never the gallery); runs and their audio are named by the run's own id.
    "GET /api/imagine/autotune": "what is ready and the limits (no gallery item)",
    "POST /api/imagine/autotune/upload": "WAV bytes the person uploads, kept outside the gallery (no gallery item)",
    "POST /api/imagine/autotune/run": "the uploads' own ids (no gallery item)",
    "GET /api/imagine/autotune/run/{run}": "a run's step and result, by the run's id (no gallery item)",
    "GET /api/imagine/autotune/run/{run}/audio": "the tuned take in WORK/imagine/autotune (no gallery item)",
    "POST /api/imagine/autotune/run/{run}/cancel": "ends a run (no gallery item)",
    # 1.1.71 (Phase 5, imagine_upscale.view): the upscale models and the saved choice; reads no gallery item.
    "GET /api/imagine/upscalers": "the upscale models this PC has and the saved choice (no gallery item)",
    # HARU (1.1.72, imagine_talk.py): Talk's conversation is microphone audio in and the model's audio out, kept in
    # memory only; no route takes or returns a gallery item.
    "GET /api/imagine/talk": "what is installed and the voices' names (no gallery item)",
    "POST /api/imagine/talk/start": "starts the speech worker (no gallery item)",
    "POST /api/imagine/talk/stop": "stops the speech worker (no gallery item)",
    "POST /api/imagine/talk/conversation": "a character card (no gallery item)",
    "POST /api/imagine/talk/conversation/{talk_id}/hear": "microphone PCM, in memory only (no gallery item)",
    "POST /api/imagine/talk/conversation/{talk_id}/hang_up": "ends a conversation (no gallery item)",
    "GET /api/imagine/talk/conversation/{talk_id}/said": "the model's audio frames as they come (no gallery item)",
    "POST /api/imagine/talk/voice": "a voice recording the person uploads, kept in talk-voices (no gallery item)",
    "POST /api/imagine/talk/voice/{name}/remove": "removes one of Talk's voices (no gallery item)",
    # LIDARWORLD (1.1.77, scan_worlds.py): Brush and the world being made from a phone scan; no gallery item.
    "GET /api/imagine/threed/worlds": "Brush's install and the world being made (no gallery item)",
    "POST /api/imagine/threed/worlds/brush": "downloads Brush (no gallery item)",
    "POST /api/imagine/threed/worlds/stop": "stops the world being made (no gallery item)",
}


def route_table(app: FastAPI) -> list[tuple[str, str]]:
    rows = set()
    for route in app.routes:
        if isinstance(route, Route) and route.path.startswith(("/api/imagine", "/imagine-")):
            for method in sorted(route.methods or ()):
                if method in ("GET", "POST"):
                    rows.add((method, route.path))
    return sorted(rows)


def test_every_imagine_route_returns_nothing_of_a_closed_locked_folder(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    h = build(tmp_path)
    secret = put(h.service, 1, poster=True, kind="video")
    put(h.service, 2, prompt="an open meadow", marker=b"OPENMARKER")
    # The control: before the lock, the same routes do show it.
    assert PROMPT in h.client.get("/api/imagine/gallery").text and PROMPT in h.client.get("/api/imagine/library").text
    assert MARKER in h.client.get(f"/api/imagine/gallery/{secret}/file").content
    assert MARKER in h.client.get(f"/api/imagine/gallery/{secret}/poster").content
    pid = locked_folder(h, [secret])
    table = route_table(h.app)
    decided = set(SKIPPED) | set(SWEPT)
    undecided = {f"{method} {path}" for method, path in table} - decided
    assert not undecided, f"Decide these new Imagine routes in this test: {sorted(undecided)}"
    never = "foldmate-20990101-000000-0fff0fff-0"  # An id no folder or gallery has, for comparison.
    client = TestClient(h.app, raise_server_exceptions=False)  # A route's own failure is still checked for a leak.

    def ask(method: str, path: str, image_id: str, project: str) -> tuple[int, str]:
        names = {"image_id": image_id, "project_id": project, "pid": project, "id": image_id}
        url = re.sub(r"\{([^}:]+)(?::[^}]+)?\}", lambda found: names.get(found.group(1), "x0"), path)
        query = f"?project={project}&id={image_id}&image_id={image_id}&ids={image_id}&q=PROMPTCANARY"
        body = {"ids": [image_id], "id": image_id, "image_id": image_id, "item": image_id, "references": [f"g:{image_id}"],
                "project": project, "from": project, "source": image_id, "start": f"g:{image_id}", "items": [image_id]}
        answers = []
        for target in (url, url + query):
            answer = client.get(target) if method == "GET" else client.post(target, json=body)
            answers.append((answer.status_code, answer.content.decode("utf-8", "replace")))
        return answers[0][0] * 1000 + answers[1][0], answers[0][1] + "\n" + answers[1][1]

    needles = (PROMPT, NAME, MARKER.decode())
    for method, path in table:
        key = f"{method} {path}"
        if key in SKIPPED:
            continue
        status, text = ask(method, path, secret, pid)
        assert not any(needle in text for needle in needles), (key, status, text[:300])
        if secret in text:  # Only as the answer to an id nobody has: the id the request itself sent, said back.
            unknown_status, unknown = ask(method, path, never, pid)
            assert never in unknown and unknown_status == status, (key, status, text[:300])
    # 1.1.77: a download's mark says no more of a closed folder's item than of one nobody has.
    drawn = b"\x89PNG\r\n\x1a\n" + b"".join(
        struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
        for kind, body in ((b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)), (b"IDAT", zlib.compress(bytes(4))), (b"IEND", b""))
    )
    marks = [client.post(f"/api/imagine/photo/mark?ext=png&parts={each}", content=drawn).content for each in (secret, never)]
    assert marks == [drawn, drawn]
    needles = (secret, PROMPT, NAME, MARKER.decode())
    for record in caplog.records:
        if record.name.startswith("httpx"):
            continue  # The test client's own request lines, not the app's.
        line = record.getMessage()
        assert not any(needle in line for needle in needles), line


def test_nothing_of_a_lock_is_logged(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    h = build(tmp_path)
    first = put(h.service, 1)
    pid = locked_folder(h, [first])
    h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD})
    h.client.get(f"/api/imagine/library?project={pid}")
    h.client.get(f"/api/imagine/locked/{pid}/items/{first}/file")
    h.client.post(f"/api/imagine/locked/{pid}/remove", json={"password": PASSWORD})
    for record in caplog.records:
        if record.name.startswith("httpx"):
            continue  # The test client's own request lines, not the app's.
        line = record.getMessage()
        assert not any(needle in line for needle in (first, PROMPT, NAME, PASSWORD)), line


# ---- the MCP server and the phone -----------------------------------------------------------------------------------
def test_the_mcp_server_finds_nothing_of_a_locked_folder_open_or_closed(tmp_path):
    from bot_shell import imagine_mcp

    h = build(tmp_path)
    secret = put(h.service, 1)
    put(h.service, 2, prompt="an open meadow", marker=b"OPENMARKER")
    pid = locked_folder(h, [secret])
    listener = imagine_mcp.Listener(h.store, h.service, port=0)
    agent = imagine_mcp.Caller("c" * 32, "Agent", frozenset({"view", "files"}))
    h.service.jobs["0123456789abcdef"] = {"id": "0123456789abcdef", "status": "done", "images": [secret], "created": 1}
    for state in ("closed", "open"):
        if state == "open":
            h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD})
        found = asyncio.run(listener.gallery_search(agent, None, {"limit": 50}))  # type: ignore[arg-type]
        text = json.dumps(found)
        assert secret not in text and PROMPT not in text and "meadow" in text, state
        searched = json.dumps(asyncio.run(listener.gallery_search(agent, None, {"query": "lantern"})))  # type: ignore[arg-type]
        assert secret not in searched and PROMPT not in searched
        read = json.dumps(asyncio.run(listener.get_image(agent, None, {"id": secret})))  # type: ignore[arg-type]
        assert MARKER.decode() not in read and PROMPT not in read and "imagine-locked" not in read, state


# Every other route of the real table on 2026-11-12, swept by the test above.
SWEPT = {
    # 1.1.77 (the Imagine pass): voices and LoRA covers, sets of pictures, the Storyboard's writer, the logos.
    "GET /api/imagine/audio/samples/{model}/{voice}",
    "GET /api/imagine/audio/voices/{voice_id}/clip",
    "GET /api/imagine/fonts",
    "GET /api/imagine/now",  # 1.1.77: the small answer beside the status: the download, the job, a revision.
    "GET /api/imagine/loras/cover/{name}",
    "GET /api/imagine/loras/picture/{key}",
    "GET /api/imagine/place/{image_id}",  # 1.1.77: a picture made for a place in the app, held in memory until it is taken; never the gallery.
    "POST /api/imagine/place/done",
    "GET /api/imagine/loras/shared",
    "GET /api/imagine/loras/state",
    "GET /api/imagine/sets/{set_id}",
    "GET /api/imagine/story/audio/{audio_id}",
    "GET /imagine-logos/{name}.svg",
    "POST /api/imagine/loras/bring",
    "POST /api/imagine/loras/cover",
    "GET /api/imagine/private",  # 1.1.77: Private's own state (test_imagine_private_1177.py).
    "POST /api/imagine/private/password",
    "POST /api/imagine/private/password/remove",
    "POST /api/imagine/private/password/recover",
    "POST /api/imagine/private/start-over",
    "GET /api/imagine/private/drafts",  # The person's own unsaved private work, 423 while Private is shut (test_imagine_private_1177.py).
    "GET /api/imagine/private/draft",
    "POST /api/imagine/private/draft",
    "POST /api/imagine/loras/note",
    "POST /api/imagine/sets",
    "POST /api/imagine/sets/{set_id}/stop",
    "POST /api/imagine/story/write",
    "GET /api/imagine",
    "GET /api/imagine/advanced/picture",
    "GET /api/imagine/advanced/state",
    "GET /api/imagine/agent/planner",
    "GET /api/imagine/agent/runs/current",
    "GET /api/imagine/agent/runs/{run_id}",
    "GET /api/imagine/audio/support",
    "GET /api/imagine/audio/voices",
    "GET /api/imagine/catalog",
    "GET /api/imagine/characters",
    "GET /api/imagine/characters/{cid}/export",
    "GET /api/imagine/characters/{cid}/lora",
    "GET /api/imagine/characters/{cid}/references/{number}",
    "GET /api/imagine/cloud",
    "GET /api/imagine/cloud/plans",
    "GET /api/imagine/comfy",
    "GET /api/imagine/community/library",
    "GET /api/imagine/community/loras",
    "GET /api/imagine/community/state",
    "GET /api/imagine/community/thumb/{token}/{size}",
    "GET /api/imagine/draw/{image_id}/sketch",
    "GET /api/imagine/enhance/status",
    "GET /api/imagine/explore/presets",
    "GET /api/imagine/explore/preview/{name}",
    "GET /api/imagine/gallery",
    "GET /api/imagine/gallery/{image_id}/file",
    "GET /api/imagine/gallery/{image_id}/image",
    "GET /api/imagine/gallery/{image_id}/poster",
    "GET /api/imagine/guide/preview",
    "GET /api/imagine/jobs/{job_id}",
    "GET /api/imagine/jobs/{job_id}/preview",
    "GET /api/imagine/library",
    "GET /api/imagine/library/ids",
    "GET /api/imagine/library/projects",
    "GET /api/imagine/locked",
    "GET /api/imagine/locked/{pid}/items/{image_id}/file",
    "GET /api/imagine/locked/{pid}/items/{image_id}/poster",
    "GET /api/imagine/material/ai",
    "GET /api/imagine/material/pack",
    "GET /api/imagine/motion",  # 1.1.60: the motion maker's state and a made motion's file (no gallery item).
    "GET /api/imagine/motion/{name}",
    "GET /api/imagine/matte",
    "GET /api/imagine/layers",  # MINGLAYER (1.1.77): Split into layers' state (no gallery item).
    "GET /api/imagine/mcp",
    "GET /api/imagine/mcp/connect",
    "GET /api/imagine/meta/embed",
    "GET /api/imagine/meta/settings/upload/{upload_id}",
    "GET /api/imagine/meta/settings/{image_id}",
    "GET /api/imagine/pipelines",
    "GET /api/imagine/pipelines/library",
    "GET /api/imagine/pipelines/lineage/{image_id}",
    "GET /api/imagine/pipelines/nodes",
    "GET /api/imagine/pipelines/runs",
    "GET /api/imagine/pipelines/runs/{run_id}",
    "GET /api/imagine/pipelines/{pipeline_id}",
    "GET /api/imagine/prefs/{namespace}",
    "GET /api/imagine/queue",
    "GET /api/imagine/queue/plot/{plot_id}",
    "GET /api/imagine/speak/jobs/{job_id}",
    "GET /api/imagine/speak/status",
    "GET /api/imagine/media",
    "GET /api/imagine/storage",
    "GET /api/imagine/story/engine",
    "GET /api/imagine/animate/exports/{job_id}/file",
    "GET /api/imagine/story/exports/{job_id}",
    "GET /api/imagine/story/motion/{image_id}",
    "GET /api/imagine/story/previews/{job_id}",
    "GET /api/imagine/story/projects",
    "GET /api/imagine/story/projects/{project_id}",
    "GET /api/imagine/story/state",
    "GET /api/imagine/studio/encoded/{download}",
    "GET /api/imagine/studio/formats",
    "GET /api/imagine/studio/import/{upload_id}",
    "GET /api/imagine/studio/projects",
    "GET /api/imagine/studio/projects/{project_id}",
    "GET /api/imagine/styles",
    "GET /api/imagine/templates",
    "GET /api/imagine/templates/cover/{name}",
    "GET /api/imagine/templates/licence",
    "GET /api/imagine/templates/workflow/{name}",
    # 3D1170: the 3D hub reads the gallery through gallery_item and list_gallery, which never see a locked item.
    "GET /api/imagine/threed/library",
    "GET /api/imagine/threed/models/{image_id}/export",
    "GET /api/imagine/threed/scans/{scan}/export",
    "GET /api/imagine/threed/scans/{scan}/files/{file}",
    "GET /api/imagine/threed/scans/{scan}/model",
    "GET /api/imagine/video/presets",
    "GET /api/imagine/videoedit/export/{job_id}",
    "GET /api/imagine/videoedit/export/{job_id}/file",
    "GET /api/imagine/videoedit/luts",
    "GET /api/imagine/videoedit/luts/{lut_id}",
    "GET /api/imagine/videoedit/presets",
    "GET /api/imagine/videoedit/preview/{upload_id}",
    "GET /api/imagine/videoedit/preview/{upload_id}/file",
    "GET /api/imagine/videoedit/projects",
    "GET /api/imagine/videoedit/projects/{project_id}",
    "GET /api/imagine/videoedit/sound/{kind}/{source_id}",
    "GET /api/imagine/videoedit/treat/{job_id}",
    "GET /api/imagine/videoedit/upload/{upload_id}",
    "GET /api/imagine/videoedit/uploads",
    "GET /imagine-3d-ideas/{name}.jpg",
    "GET /imagine-agent-ideas/{name}.jpg",
    "GET /imagine-pipeline-art/{name}.jpg",
    "GET /imagine-covers/{name}.webp",
    "GET /imagine-features/{name}.{ext}",
    "GET /imagine-styles/{name}.webp",
    "POST /api/imagine/advanced/check",
    "POST /api/imagine/advanced/loras",
    "POST /api/imagine/advanced/loras/delete",
    "POST /api/imagine/advanced/recipes",
    "POST /api/imagine/advanced/recipes/delete",
    "POST /api/imagine/advanced/recipes/import",
    "POST /api/imagine/advanced/recipes/rename",
    "POST /api/imagine/agent/plan",
    "POST /api/imagine/agent/run",
    "POST /api/imagine/agent/runs/{run_id}/answer",
    "POST /api/imagine/agent/runs/{run_id}/cancel",
    "POST /api/imagine/agent/runs/{run_id}/film",
    "POST /api/imagine/audio/voices",
    "POST /api/imagine/audio/voices/clip",
    "POST /api/imagine/audio/voices/{voice_id}/delete",
    "POST /api/imagine/audio/voices/{voice_id}/edit",
    # 1.1.55: Reverb-TTS's parts for the window (imagine_reverb.py): a part's words, its voice's clip and the window's answer.
    "GET /api/imagine/audio/page-task",
    "GET /api/imagine/audio/page-task/{identifier}/clip",
    "POST /api/imagine/audio/page-task/{identifier}/audio",
    "POST /api/imagine/audio/page-task/{identifier}/fail",
    "POST /api/imagine/audio/page-task/{identifier}/voice",
    "POST /api/imagine/characters",
    "POST /api/imagine/characters/import",
    "POST /api/imagine/characters/{cid}/delete",
    "POST /api/imagine/characters/{cid}/duplicate",
    "POST /api/imagine/characters/{cid}/lora/quote",
    "POST /api/imagine/characters/{cid}/lora/start",
    "POST /api/imagine/characters/{cid}/references",
    "POST /api/imagine/characters/{cid}/references/{number}/remove",
    "POST /api/imagine/characters/{cid}/update",
    "POST /api/imagine/checkpoints/remove",
    "POST /api/imagine/cloud/checkout",
    "POST /api/imagine/cloud/estimate",
    "POST /api/imagine/cloud/providers/{provider}",
    "POST /api/imagine/cloud/providers/{provider}/remove",
    "POST /api/imagine/comfy/connect",
    "POST /api/imagine/comfy/disconnect",
    "POST /api/imagine/comfy/find",
    "POST /api/imagine/comfy/privacy",
    "POST /api/imagine/comfy/refresh",
    "POST /api/imagine/community/adult",
    "POST /api/imagine/community/hf/model",
    "POST /api/imagine/community/install",
    "POST /api/imagine/community/install/cancel",
    "POST /api/imagine/community/install/status",
    "POST /api/imagine/community/key",
    "POST /api/imagine/community/library/publish",
    "POST /api/imagine/community/model",
    "POST /api/imagine/community/open",
    "POST /api/imagine/community/publish",
    "POST /api/imagine/community/search",
    "POST /api/imagine/draft",
    "POST /api/imagine/draw/sketch",
    "POST /api/imagine/enhance/prompt",
    "POST /api/imagine/enhance/settings",
    "POST /api/imagine/gallery/items",
    "POST /api/imagine/gallery/{image_id}/copy",  # 1.1.40: a locked item isn't in the gallery: 404, nothing copied.
    "POST /api/imagine/gallery/{image_id}/delete",
    "POST /api/imagine/gallery/{image_id}/reveal",  # 1.1.40: likewise, File Explorer never opens on it.
    "POST /api/imagine/generate",
    "POST /api/imagine/hf/browse",
    "POST /api/imagine/hf/community",  # 1.1.43: the curated community list (no gallery item).
    "POST /api/imagine/hf/card",
    "POST /api/imagine/hf/control",
    "POST /api/imagine/hf/curated",
    "POST /api/imagine/hf/install",
    "POST /api/imagine/hf/plan",
    "POST /api/imagine/hf/queue",  # 1.1.77: the open downloads (no gallery item).
    "POST /api/imagine/hf/readme",
    "POST /api/imagine/hf/sizes",
    "POST /api/imagine/import/civitai",
    "POST /api/imagine/import/settings",
    "POST /api/imagine/jobs/{job_id}/cancel",
    "POST /api/imagine/library/delete",
    "POST /api/imagine/library/export",
    "POST /api/imagine/library/favourite",
    "POST /api/imagine/library/move",
    "POST /api/imagine/library/projects",
    "POST /api/imagine/library/projects/{project_id}/delete",
    "POST /api/imagine/library/projects/{project_id}/rename",
    "POST /api/imagine/lingbot/caption",  # 1.1.68: a clip description from words; reads no gallery item.
    "POST /api/imagine/locked/{pid}/rename",
    "POST /api/imagine/material/ai",
    "POST /api/imagine/material/ai/runtime",
    "POST /api/imagine/material/maps",
    "POST /api/imagine/material/pack",  # 773 (1.1.76): the GET's checks, with the page's PNG of a non-PNG picture as the body.
    "POST /api/imagine/motion",  # 1.1.60: makes a motion from its own inputs; reads no gallery item.
    "POST /api/imagine/matte",
    "POST /api/imagine/layers",  # MINGLAYER (1.1.77): splits the page's own PNG (its body); reads no gallery item.
    "POST /api/imagine/layers/runtime",
    "POST /api/imagine/layers/stop",
    "POST /api/imagine/mcp/approvals/{identifier}",
    "POST /api/imagine/mcp/clients",
    "POST /api/imagine/mcp/clients/{identifier}",
    "POST /api/imagine/mcp/clients/{identifier}/asset-folder",
    "POST /api/imagine/mcp/clients/{identifier}/revoke",
    "POST /api/imagine/mcp/connect/{identifier}",
    "POST /api/imagine/mcp/connect/{identifier}/remove",
    "POST /api/imagine/mcp/listener",
    "POST /api/imagine/meta/embed",
    "POST /api/imagine/own/folders",
    "POST /api/imagine/own/list",
    "POST /api/imagine/own/open",
    "POST /api/imagine/own/remove",
    "POST /api/imagine/own/settings",
    "POST /api/imagine/photo/mark",
    "POST /api/imagine/photo/save",
    "POST /api/imagine/pipelines/check",
    "POST /api/imagine/pipelines/import",
    "POST /api/imagine/pipelines/library/save",
    "POST /api/imagine/pipelines/library/{item_id}/delete",
    "POST /api/imagine/pipelines/runs/{run_id}/stop",
    "POST /api/imagine/pipelines/runs/{run_id}/tool",
    "POST /api/imagine/pipelines/save",
    "POST /api/imagine/pipelines/{pipeline_id}/delete",
    "POST /api/imagine/pipelines/{pipeline_id}/duplicate",
    "POST /api/imagine/pipelines/{pipeline_id}/rename",
    "POST /api/imagine/pipelines/{pipeline_id}/run",
    "POST /api/imagine/pipelines/{pipeline_id}/run-graph",
    "POST /api/imagine/pixelart",
    "POST /api/imagine/prefs/{namespace}",
    "POST /api/imagine/queue/add",
    "POST /api/imagine/queue/batch",
    "POST /api/imagine/queue/batch/preview",
    "POST /api/imagine/queue/clear",
    "POST /api/imagine/queue/pause",
    "POST /api/imagine/queue/plot",
    "POST /api/imagine/queue/told",  # 1.1.77: ids of messages the page showed; it answers the queue, as GET does.
    "POST /api/imagine/queue/{entry_id}/cancel",
    "POST /api/imagine/queue/{entry_id}/move",
    "POST /api/imagine/queue/{entry_id}/next",
    "POST /api/imagine/queue/{entry_id}/again",  # 1.1.44: a copy of a queued job (no gallery item).
    "POST /api/imagine/queue/{entry_id}/resume",
    "GET /api/imagine/queue/{entry_id}/settings",  # 1.1.77: a queued job's own request; one that names a locked item is gone (scrubber).
    # 1.1.77 (imagine_trash.py): what was deleted. A locked item is sealed and never goes there.
    "GET /api/imagine/trash",
    "GET /api/imagine/trash/{entry_id}/picture",
    "POST /api/imagine/trash/expire",
    "POST /api/imagine/trash/empty",
    "POST /api/imagine/trash/{entry_id}/restore",
    "POST /api/imagine/trash/{entry_id}/delete",
    "POST /api/imagine/reload-chat",
    "POST /api/imagine/speak/audio",
    "POST /api/imagine/speak/generate",
    "POST /api/imagine/speak/track",
    "POST /api/imagine/speak/jobs/{job_id}/cancel",
    "POST /api/imagine/speak/jobs/{job_id}/save",
    "POST /api/imagine/speak/quote",
    "POST /api/imagine/stop",
    "POST /api/imagine/story/audio",
    "POST /api/imagine/story/captions",
    "POST /api/imagine/story/clean",
    "POST /api/imagine/story/engine/cancel",
    "POST /api/imagine/story/engine/install",
    "POST /api/imagine/story/engine/remove",
    "POST /api/imagine/story/estimate",
    "POST /api/imagine/animate/exports",
    "POST /api/imagine/animate/exports/{job_id}/frames/{at}",
    "POST /api/imagine/story/export",
    "POST /api/imagine/story/exports/{job_id}/cancel",
    "POST /api/imagine/story/motion",
    "POST /api/imagine/story/pauses",
    "POST /api/imagine/story/projects",
    "POST /api/imagine/story/projects/{project_id}/delete",
    "POST /api/imagine/story/projects/{project_id}/save",
    "POST /api/imagine/story/reframe",
    "POST /api/imagine/story/retime",
    "POST /api/imagine/studio/encode",
    "POST /api/imagine/studio/projects",
    "POST /api/imagine/studio/projects/{project_id}/delete",
    "POST /api/imagine/studio/projects/{project_id}/save",
    "POST /api/imagine/styles/custom",
    "POST /api/imagine/styles/custom/delete",
    "POST /api/imagine/templates/library",
    "POST /api/imagine/templates/run",
    "POST /api/imagine/threed/import",
    "POST /api/imagine/threed/models/{image_id}/action",
    "POST /api/imagine/threed/models/{image_id}/poster",
    "POST /api/imagine/threed/scans/{scan}/action",
    "POST /api/imagine/threed/scans/{scan}/files/{file}/remove",  # A phone scan's own result, never a gallery item.
    "POST /api/imagine/threed/scans/{scan}/world",  # LIDARWORLD: a phone scan's id only; a gallery id is no scan.
    "POST /api/imagine/uploads",
    "POST /api/imagine/video/{item_id}/poster",
    "POST /api/imagine/videoedit/export",
    "POST /api/imagine/videoedit/export/{job_id}/cancel",
    "POST /api/imagine/videoedit/interchange",
    "POST /api/imagine/videoedit/luts",
    "POST /api/imagine/videoedit/luts/{lut_id}/delete",
    "POST /api/imagine/videoedit/preview",
    "POST /api/imagine/videoedit/project",
    "POST /api/imagine/videoedit/projects",
    "POST /api/imagine/videoedit/projects/{project_id}/delete",
    "POST /api/imagine/videoedit/projects/{project_id}/save",
    "POST /api/imagine/videoedit/scenes",
    "POST /api/imagine/videoedit/silences",
    "POST /api/imagine/videoedit/treat",
    "POST /api/imagine/videoedit/treat/{job_id}/cancel",
    "POST /api/imagine/videoedit/upload",
    "POST /api/imagine/videoedit/uploads/clear",
    "POST /api/imagine/workflow/check",
    "POST /api/imagine/workflow/export",
    "POST /api/imagine/workflow/run",
}


def test_a_paired_phone_sees_nothing_of_a_locked_folder_open_or_closed(tmp_path, monkeypatch):
    from tests.security import test_phone_imagine_1121 as phone_side

    t = phone_side.host(tmp_path, monkeypatch)
    try:
        service = t.service
        secret = phone_side.put_item(service, "20261112-120000", prompt=PROMPT)
        clip = phone_side.put_item(service, "20261112-120001", kind="video", prompt=PROMPT)
        kept = phone_side.put_item(service, "20261112-120002", prompt="an open meadow")
        assert PROMPT in t.phone.get("/api/imagine/gallery").text  # The control.
        assert t.phone.get(f"/api/imagine/items/{secret}/thumb").status_code == 200  # Its small picture is cached.
        library = get_library(service)
        folders = il.LockedFolders(service, library, t.h.store)
        library.locked, service.hidden_ids, service.locked_open = folders, folders.hidden, folders.open_item
        folders.on_change.append(il.scrubber(service, t.h.app))
        locks.set_password(t.h.store, PASSWORD)
        pid = library.create_project({"name": NAME})["id"]
        library.move({"ids": [secret, clip], "project": pid})
        assert t.h.app.state.operations.phone_imagine.thumbs.kept
        folders.lock(pid, {"confirm": True})
        assert not t.h.app.state.operations.phone_imagine.thumbs.kept  # Its small pictures went with the lock.
        for state in ("closed", "open"):
            if state == "open":
                folders.open(pid, PASSWORD)
            listed = t.phone.get("/api/imagine/gallery").text
            assert kept in listed and secret not in listed and PROMPT not in listed, state
            assert PROMPT not in t.phone.get("/api/imagine/gallery?q=lantern").text
            for part in ("thumb", "preview", "full"):
                answer = t.phone.get(f"/api/imagine/items/{secret}/{part}")
                assert answer.status_code == 404 and MARKER not in answer.content, (state, part)
            assert t.phone.get(f"/api/imagine/items/{clip}/video").status_code == 404
    finally:
        phone_side.close(t)


def test_streaming_a_large_clip_reads_one_chunk_at_a_time(tmp_path, monkeypatch):
    h = build(tmp_path)
    clip = put(h.service, 1, kind="video", size=6 * il.CHUNK + 123)
    whole = (h.service.gallery() / f"{clip}.webm").read_bytes()
    pid = locked_folder(h, [clip])
    h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD})
    reads: list[int] = []
    real = il.Sealed.chunk

    def counted(self, index):
        data = real(self, index)
        reads.append(len(data))
        return data

    monkeypatch.setattr(il.Sealed, "chunk", counted)
    answer = h.client.get(f"/api/imagine/locked/{pid}/items/{clip}/file")
    assert answer.content == whole and max(reads) <= il.CHUNK and len(reads) == 7
    reads.clear()
    h.client.get(f"/api/imagine/locked/{pid}/items/{clip}/file", headers={"Range": f"bytes={4 * il.CHUNK}-{4 * il.CHUNK + 9}"})
    assert len(reads) == 1  # A range reads only the chunks it covers.


def test_a_link_in_the_gallery_or_a_redirected_store_is_refused(tmp_path):
    h = build(tmp_path)
    first = put(h.service, 1)
    target = tmp_path / "elsewhere.png"
    target.write_bytes(b"\x89PNG" + MARKER)
    (h.service.gallery() / f"{first}.sketch.png").unlink(missing_ok=True)
    try:
        (h.service.gallery() / f"{first}.sketch.png").symlink_to(target)
    except OSError:
        pytest.skip("This Windows account can't make symbolic links")
    locks.set_password(h.store, PASSWORD)
    pid = folder_with(h, [first])
    answer = h.client.post(f"/api/imagine/locked/{pid}/lock", json={"confirm": True})
    assert answer.status_code == 409 and answer.json()["key"] == "imagine.locked_link"
    assert (h.service.gallery() / f"{first}.png").exists() and not h.folders.is_locked(pid)
    (h.service.gallery() / f"{first}.sketch.png").unlink()
    root = tmp_path / "profile" / il.FOLDER
    if root.exists():
        root.rmdir()
    (tmp_path / "decoy").mkdir()
    root.symlink_to(tmp_path / "decoy", target_is_directory=True)
    refused = h.client.post(f"/api/imagine/locked/{pid}/lock", json={"confirm": True})
    assert refused.status_code == 409 and list((tmp_path / "decoy").iterdir()) == []
    assert (h.service.gallery() / f"{first}.png").exists()


def test_a_folder_whose_sealed_files_are_gone_can_still_have_its_lock_removed(tmp_path):
    """A profile restored from a backup carries the folder's record (in the profile) but not its sealed files (the
    portable backup holds none, as it holds no Imagine gallery): Remove lock clears the record instead of failing."""
    h = build(tmp_path)
    first, second = put(h.service, 1), put(h.service, 2)
    pid = locked_folder(h, [first, second])
    record = h.folders.record(pid)
    for part in record["items"][first]["files"].values():
        (tmp_path / "profile" / il.FOLDER / f"{part['f']}.fmil").unlink()
    h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD})
    assert [item["id"] for item in h.client.get(f"/api/imagine/library?project={pid}").json()["items"]] == [second]
    assert h.client.post(f"/api/imagine/locked/{pid}/remove", json={"password": PASSWORD}).status_code == 200
    assert not h.folders.is_locked(pid) and (h.service.gallery() / f"{second}.png").exists()
    assert not (h.service.gallery() / f"{first}.png").exists()


# ---- the security review's findings (C3 review, 2026-11-12) -----------------------------------------------------------
def age(root: Path, days: float = 2) -> None:
    import os
    import time as clock

    when = clock.time() - days * 86400
    for path in root.iterdir():
        os.utime(path, (when, when))


def sealed_names(tmp_path: Path) -> set[str]:
    return {path.name for path in (tmp_path / "profile" / il.FOLDER).iterdir()}


def test_review_1_a_damaged_or_newer_record_keeps_its_files_and_shows_as_damaged(tmp_path):
    h = build(tmp_path)
    pid = locked_folder(h, [put(h.service, 1), put(h.service, 2)])
    before = sealed_names(tmp_path)
    age(tmp_path / "profile" / il.FOLDER)
    with h.store.db() as db:
        raw = json.loads(db.execute("SELECT value FROM shell_meta WHERE key=?", (il.RECORD + pid,)).fetchone()[0])
        first = next(iter(raw["items"]))
        raw["items"][first]["files"]["png"]["n"] = "not a number"  # One entry fails validation.
        db.execute("UPDATE shell_meta SET value=? WHERE key=?", (json.dumps(raw), il.RECORD + pid))
    again = build(tmp_path, store=h.store, service=make_service(tmp_path))
    assert sealed_names(tmp_path) == before  # Nothing moved, nothing deleted.
    stub = next(each for each in again.client.get("/api/imagine/library/projects").json()["projects"] if each["id"] == pid)
    assert stub["damaged"] is True and stub["name"] == "" and stub["count"] is None
    with h.store.db() as db:
        raw["v"] = 2  # A newer build's record after a downgrade.
        raw["items"][first]["files"]["png"]["n"] = 1
        db.execute("UPDATE shell_meta SET value=? WHERE key=?", (json.dumps(raw), il.RECORD + pid))
    build(tmp_path, store=h.store, service=make_service(tmp_path))
    assert sealed_names(tmp_path) == before


def test_review_1_every_record_is_read_however_many_there_are(tmp_path):
    h = build(tmp_path)
    pid = locked_folder(h, [put(h.service, 1)])
    before = sealed_names(tmp_path)
    age(tmp_path / "profile" / il.FOLDER)
    empty = json.dumps({"v": 1, "name": "x", "created_at": "", "items": {}})
    with h.store.db() as db:  # 600 folders whose keys sort before the real one.
        db.executemany("INSERT INTO shell_meta VALUES (?,?)",
                       [(f"{il.RECORD}p0000000{n:05x}", empty) for n in range(600)])
    build(tmp_path, store=h.store, service=make_service(tmp_path))
    assert sealed_names(tmp_path) == before and pid


def test_review_1_orphans_are_set_aside_for_30_days_and_young_files_stay(tmp_path):
    import os
    import time as clock

    h = build(tmp_path)
    locked_folder(h, [put(h.service, 1)])
    root = tmp_path / "profile" / il.FOLDER
    young, old = root / ("a" * 32 + ".fmil"), root / ("b" * 32 + ".fmil")
    young.write_bytes(b"young")
    old.write_bytes(b"old")
    os.utime(old, (clock.time() - 3 * 86400,) * 2)
    build(tmp_path, store=h.store, service=make_service(tmp_path))
    orphans = tmp_path / "profile" / il.ORPHANS
    assert young.exists() and not old.exists() and (orphans / old.name).read_bytes() == b"old"
    os.utime(orphans / old.name, (clock.time() - 31 * 86400,) * 2)
    build(tmp_path, store=h.store, service=make_service(tmp_path))
    assert not (orphans / old.name).exists()


def test_review_1_locked_folders_have_a_stated_cap(tmp_path):
    h = build(tmp_path)
    empty = json.dumps({"v": 1, "name": "x", "created_at": "", "items": {}})
    with h.store.db() as db:
        db.executemany("INSERT INTO shell_meta VALUES (?,?)",
                       [(f"{il.RECORD}p0000000{n:05x}", empty) for n in range(il.MAX_FOLDERS)])
    locks.set_password(h.store, PASSWORD)
    pid = folder_with(h, [put(h.service, 1)])
    answer = h.client.post(f"/api/imagine/locked/{pid}/lock", json={"confirm": True})
    assert answer.status_code == 409 and answer.json()["key"] == "imagine.locked_too_many"


def test_review_2_no_plain_text_or_bytes_of_a_locked_item_stay_in_foldmates_own_folders(tmp_path):
    from bot_shell import imagine_queue

    h = build(tmp_path)
    secret = put(h.service, 1)
    root = Path(h.service.root)
    studio = root / "studio-projects"
    studio.mkdir(parents=True)
    project = {"id": "0123456789abcdef", "name": "My mix", "tracks": [{"clips": [
        {"item": secret, "prompt": PROMPT, "name": "lantern clip PROMPTCANARY", "transcript": "PROMPTCANARY words"}]}]}
    (studio / "0123456789abcdef.json").write_text(json.dumps(project), encoding="utf-8")
    for name in ("story-previews/a.mp4",):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(b"render of " + MARKER)
    queue = imagine_queue.get_queue(h.service)
    queue.items.append({"id": "q1", "label": PROMPT, "mode": "image", "kind": "job", "state": "queued", "blocked": None,
                        "images": [], "error": None, "group": {}, "created": 1,
                        "body": {"prompt": PROMPT, "references": [f"g:{secret}"]}})
    queue.plots["p-1"] = {"id": "p-1", "title": PROMPT, "cells": [{"entry": "e", "image": secret}], "sheet": None,
                          "base": {"prompt": PROMPT}}
    queue.save()
    assert b"PROMPTCANARY" in (root / "queue.json").read_bytes()  # The control.
    pid = folder_with(h, [secret])
    assert h.client.get(f"/api/imagine/locked/{pid}/check").json() == {"projects": 1}
    locks.set_password(h.store, PASSWORD)
    assert h.client.post(f"/api/imagine/locked/{pid}/lock", json={"confirm": True}).status_code == 200
    for folder in (tmp_path / "profile", root, h.service.gallery()):
        assert leaks(folder, MARKER, b"PROMPTCANARY") == [], folder
    kept = json.loads((studio / "0123456789abcdef.json").read_text(encoding="utf-8"))
    clip = kept["tracks"][0]["clips"][0]
    assert clip["item"] == secret and "locked" not in clip and clip["prompt"] == clip["name"] == clip["transcript"] == ""
    assert kept["name"] == "My mix"  # The person's own project is otherwise as it was.


def test_review_3_the_record_goes_with_its_files_inside_one_busy_section(tmp_path):
    import contextlib as ctx

    h = build(tmp_path)
    pid = locked_folder(h, [put(h.service, 1)])
    h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD})
    real_db = h.store.db
    seen = []

    class Watch:
        def __init__(self, connection):
            self.connection = connection

        def execute(self, sql, *args):
            if sql.startswith("DELETE FROM shell_meta") and args and args[0] == (il.RECORD + pid,):
                seen.append(h.folders.moving.locked())
            return self.connection.execute(sql, *args)

    @ctx.contextmanager
    def watched():
        with real_db() as connection:
            yield Watch(connection)

    h.store.db = watched
    try:
        h.folders.delete_folder(pid, True)
    finally:
        h.store.db = real_db
    assert seen == [True]


def test_review_4_an_item_added_while_sealing_leaves_the_now_locked_folder(tmp_path):
    h = build(tmp_path)
    first, late = put(h.service, 1), put(h.service, 2)
    locks.set_password(h.store, PASSWORD)
    pid = folder_with(h, [first])

    def add(name: str) -> None:
        if name == "sealed":
            h.folders.step = lambda name: None
            h.library.move({"ids": [late], "project": pid, "copy": True})

    h.folders.step = add
    h.folders.lock(pid, {"confirm": True})
    raw = (Path(h.service.root) / "library.json").read_text(encoding="utf-8")
    assert pid not in raw and (h.service.gallery() / f"{late}.png").exists()


def test_review_6_each_file_has_its_own_key_and_journal_ids_are_checked(tmp_path):
    from cryptography.exceptions import InvalidTag

    plain = b"x" * 100
    data = sealed_bytes(plain)
    prefix = data[len(il.MAGIC) + 12 : il.HEADER_SIZE]
    nonce = prefix + struct.pack("!I", 0)
    aad = il._aad(data[: il.HEADER_SIZE], FID, 0, True)
    body = data[il.HEADER_SIZE :]
    with pytest.raises(InvalidTag):  # The folders' key alone opens nothing.
        AESGCM(KEY).decrypt(nonce, body, aad)
    assert AESGCM(il.file_key(KEY, FID)).decrypt(nonce, body, aad) == plain
    h = build(tmp_path)
    gallery = h.service.gallery()
    gallery.mkdir(parents=True, exist_ok=True)
    fid = "d" * 32
    (gallery / f".{fid}{il.LOCKING}").write_bytes(b"hidden")
    h.folders._write_stage("p0123456789ab", {"op": "seal", "phase": "copying", "plan": {
        "..\\..\\outside": {"files": {"png": {"f": fid, "n": 6}}}}})
    build(tmp_path, store=h.store, service=make_service(tmp_path))
    assert not list(tmp_path.glob("**/outside.png"))


def test_review_7_the_idle_option_closes_an_open_locked_folder(tmp_path):
    h = build(tmp_path)
    pid = locked_folder(h, [put(h.service, 1)])
    now = [1000.0]
    h.folders.clock = lambda: now[0]
    h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD})
    h.view.settings = {"idle_minutes": 1, "on_switch": False}
    now[0] += 30
    assert h.client.get(f"/api/imagine/library?project={pid}").status_code == 200  # Used: its clock starts again.
    now[0] += 59
    assert h.folders.is_open(pid)
    now[0] += 2
    assert not h.folders.is_open(pid)
    assert h.client.get(f"/api/imagine/library?project={pid}").status_code == 423


# ---- the second review (C3, 2026-11-13) -------------------------------------------------------------------------------
def test_review2_1_storyboards_studio_and_pipelines_still_load_and_save_after_a_lock(tmp_path):
    h = build(tmp_path)
    secret = put(h.service, 1, kind="audio")
    still = put(h.service, 2)
    c = h.client
    story = c.post("/api/imagine/story/projects", json={"title": "Pier"}).json()
    shot = {"id": "a1b2c3d4", "prompt": "a lantern PROMPTCANARY", "duration": 2.0, "still": still, "status": "still"}
    saved_story = c.post(f"/api/imagine/story/projects/{story['id']}/save", json={"project": story | {"shots": [shot]}})
    assert saved_story.status_code == 200, saved_story.text
    studio = c.post("/api/imagine/studio/projects", json={"title": "Mix"}).json()
    track = {"id": "t1", "name": "Voice"}
    clip = {"id": "c1", "track": "t1", "item": secret, "prompt": PROMPT, "name": "clip PROMPTCANARY", "start": 0}
    saved_studio = c.post(f"/api/imagine/studio/projects/{studio['id']}/save",
                          json={"project": studio | {"tracks": [track], "clips": [clip]}})
    assert saved_studio.status_code == 200 and saved_studio.json()["clips"], saved_studio.text
    pipe = c.post("/api/imagine/pipelines/save", json={"pipeline": {"name": "Pipe", "steps": [
        {"mode": "image", "prompt": "a lantern PROMPTCANARY", "options": {"start": f"g:{still}"}}]}})
    assert pipe.status_code == 200, pipe.text
    pipe_id = pipe.json()["pipeline"]["id"] if "pipeline" in pipe.json() else pipe.json()["id"]
    pid = locked_folder(h, [secret, still])
    for folder in ("stories", "studio-projects"):  # Pipelines keep the person's own recipe text (never rewritten).
        for path in (Path(h.service.root) / folder).rglob("*.json"):
            text = path.read_text(encoding="utf-8")
            assert "PROMPTCANARY" not in text and '"locked"' not in text, path
    loaded_story = c.get(f"/api/imagine/story/projects/{story['id']}")
    assert loaded_story.status_code == 200 and loaded_story.json()["shots"][0]["still"] == still
    assert c.post(f"/api/imagine/story/projects/{story['id']}/save", json={"project": loaded_story.json()}).status_code == 200
    loaded_studio = c.get(f"/api/imagine/studio/projects/{studio['id']}")
    assert loaded_studio.status_code == 200 and loaded_studio.json()["clips"][0]["item"] == secret
    assert c.post(f"/api/imagine/studio/projects/{studio['id']}/save", json={"project": loaded_studio.json()}).status_code == 200
    loaded_pipe = c.get(f"/api/imagine/pipelines/{pipe_id}")
    assert loaded_pipe.status_code == 200
    body = loaded_pipe.json().get("pipeline", loaded_pipe.json())
    assert c.post("/api/imagine/pipelines/save", json={"pipeline": body}).status_code == 200
    c.post(f"/api/imagine/locked/{pid}/remove", json={"password": PASSWORD})
    assert c.get(f"/api/imagine/gallery/{secret}/file").status_code == 200  # The item works there again.
    assert c.get(f"/api/imagine/studio/projects/{studio['id']}").json()["clips"][0]["item"] == secret


def test_a_kept_video_project_shows_nothing_of_an_item_locked_away(tmp_path):
    """1.1.77: a kept timeline has its clips' names (a gallery clip's is its prompt), a title (its first clip's name) and a
    small picture. All of a locked item's go at the lock; the clip itself stays and works again once the lock is off."""
    h = build(tmp_path)
    secret, other = put(h.service, 1, kind="video"), put(h.service, 2, kind="video", prompt="an open meadow", marker=b"OPENMARKER")
    cover, plain = "data:image/jpeg;base64,PROMPTCANARY", "data:image/jpeg;base64,AAAA"

    def timeline(*clips: tuple[str, str]) -> dict:
        return {"app": "videoedit", "version": 1, "title": clips[0][1][:20], "fps": 30, "size": "1080p", "tracks": [{"id": "v", "kind": "video", "name": "Video 1"}],
                "clips": [{"id": f"c{n}", "track": "v", "kind": "video", "start": n * 2, "duration": 2, "name": name, "source": {"kind": "gallery", "id": item}}
                          for n, (item, name) in enumerate(clips)]}

    c = h.client
    made = [c.post("/api/imagine/videoedit/projects", json={"title": file["title"], "file": file, "cover": picture}).json()["id"]
            for file, picture in ((timeline((secret, PROMPT), (other, "an open meadow")), cover), (timeline((other, "an open meadow")), plain))]
    assert PROMPT[:20] in c.get("/api/imagine/videoedit/projects").text  # The control.
    pid = locked_folder(h, [secret])
    listed = {line["id"]: line for line in c.get("/api/imagine/videoedit/projects").json()["items"]}
    assert (listed[made[0]]["title"], listed[made[0]]["cover"], listed[made[0]]["clips"]) == ("", "", 2)
    assert (listed[made[1]]["title"], listed[made[1]]["cover"]) == ("an open meadow", plain)
    opened = c.get(f"/api/imagine/videoedit/projects/{made[0]}")
    assert PROMPT not in opened.text and [clip["name"] for clip in opened.json()["file"]["clips"]] == ["", "an open meadow"]
    # An editor left open with it writes it back: nothing of the item comes with it.
    late = c.post(f"/api/imagine/videoedit/projects/{made[0]}/save", json={"title": PROMPT[:20], "file": timeline((secret, PROMPT)), "cover": cover})
    assert late.status_code == 200
    for path in (Path(h.service.root) / "video-editor" / "projects").glob("*.json"):
        assert "PROMPTCANARY" not in path.read_text(encoding="utf-8") and PROMPT[:20] not in path.read_text(encoding="utf-8")
    c.post(f"/api/imagine/locked/{pid}/remove", json={"password": PASSWORD})
    assert c.get(f"/api/imagine/videoedit/projects/{made[0]}").json()["file"]["clips"][0]["source"]["id"] == secret


def test_review2_2_exports_and_a_running_jobs_folder_survive_a_lock_its_preview_does_not(tmp_path):
    import os
    import time as clock

    h = build(tmp_path)
    secret = put(h.service, 1, kind="video")
    root = Path(h.service.root)
    kept = {
        "video-editor/downloads/0123456789abcdef.mp4": b"an unrelated export",
        "studio-encode/mix.wav": b"a finished mix",
        "exports/maps-1a2b3c4d.zip": b"an agent's export",
        "video-editor/previews/0123456789abcdef.mp4": b"a preview of the person's own upload",
        "story-work/fedcba9876543210/motion.mp4": b"a job still writing",
    }
    for name, data in kept.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(data)
    stale = root / "story-work" / "0000111122223333" / "motion.mp4"
    stale.parent.mkdir(parents=True)
    stale.write_bytes(b"left by a finished job " + MARKER)
    old = clock.time() - 2 * il.WORK_IDLE_SECONDS
    os.utime(stale, (old, old))
    os.utime(stale.parent, (old, old))
    preview = root / "story-previews" / "0123456789abcdef.mp4"
    preview.parent.mkdir(parents=True)
    preview.write_bytes(b"motion preview of " + MARKER)
    locked_folder(h, [secret])
    assert all((root / name).read_bytes() == data for name, data in kept.items())
    assert not preview.exists() and not stale.exists()


def test_review2_3_the_idle_option_closes_a_folder_after_a_restart_with_no_chat_opened(tmp_path):
    h = build(tmp_path)
    pid = locked_folder(h, [put(h.service, 1)])
    locks.set_options(h.store, {"idle_minutes": 1, "on_switch": False})
    locks.VIEWS.pop(h.store, None)
    again = build(tmp_path, store=h.store, service=make_service(tmp_path))  # A restart: a fresh Locks view.
    assert again.view.settings is None
    now = [5000.0]
    again.folders.clock = lambda: now[0]
    assert again.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD}).status_code == 200
    now[0] += 59
    assert again.folders.is_open(pid)
    now[0] += 2
    assert not again.folders.is_open(pid)


def test_review2_4_a_damaged_folders_record_can_be_removed_and_its_files_are_kept_as_orphans(tmp_path):
    h = build(tmp_path)
    pid = locked_folder(h, [put(h.service, 1)])
    sealed = sealed_names(tmp_path)
    with h.store.db() as db:
        db.execute("UPDATE shell_meta SET value=? WHERE key=?",
                   (json.dumps({"v": 9, "items": {"x": [n.split(".")[0] for n in sealed]}}), il.RECORD + pid))
    with pytest.raises(StateError):
        locks.remove_password(h.store, PASSWORD)  # The guard holds while the damaged record is there.
    assert h.client.post(f"/api/imagine/locked/{pid}/forget", json={"password": PASSWORD}).status_code == 409
    assert h.client.post(f"/api/imagine/locked/{pid}/forget", json={"password": "wrong", "confirm": True}).status_code == 409
    done = h.client.post(f"/api/imagine/locked/{pid}/forget", json={"password": PASSWORD, "confirm": True})
    assert done.status_code == 200 and all(each["id"] != pid for each in done.json()["folders"])
    assert {path.name for path in (tmp_path / "profile" / il.ORPHANS).iterdir()} == sealed
    locks.remove_password(h.store, PASSWORD)  # Now the password can go.


def test_a_timeline_export_names_no_media_of_a_closed_folder(tmp_path):
    """TIMELINEX: the interchange file names each clip's file on this PC. A clip in a closed folder is refused as
    missing, and nothing of its file, its name or its prompt comes back; the same timeline with an open clip works."""
    h = build(tmp_path)
    secret = put(h.service, 1, kind="video")
    open_id = put(h.service, 2, kind="video", prompt="an open meadow", marker=b"OPENMARKER")
    locked_folder(h, [secret])

    def timeline(clip_id: str) -> dict:
        return {
            "app": "videoedit", "version": 1, "title": "Locked", "fps": 30, "size": "1080p",
            "tracks": [{"id": "t-a", "kind": "video", "name": "Video 1"}],
            "clips": [{"id": "c1", "track": "t-a", "kind": "video", "start": 0, "duration": 2,
                       "source": {"kind": "gallery", "id": clip_id}}],
        }

    # The test app has no HTTP error mapping, so the refusal arrives as the editor's own error.
    with pytest.raises(ImagineError) as refused:
        h.client.post("/api/imagine/videoedit/interchange", json={"format": "edl", "project": timeline(secret)})
    words = str(refused.value)
    assert "no longer available" in words, words
    for needle in (secret, PROMPT, NAME, MARKER.decode(), "file://", str(tmp_path)):
        assert needle not in words, needle
    control = h.client.post("/api/imagine/videoedit/interchange", json={"format": "edl", "project": timeline(open_id)})
    assert control.status_code == 200, control.text
    assert f"{open_id}.webm" in control.text  # the open clip is named by its file (the EDL's FROM CLIP NAME)


def test_an_export_that_fails_mid_write_leaves_no_partial_file(tmp_path, monkeypatch):
    # 1.1.64 (BUG3-27): a failure while a copy was written left the partial file under its final name, so every later
    # export skipped that picture as already there.
    from bot_shell import imagine_locks as locks_module

    h = build(tmp_path)
    first = put(h.service, 1, poster=False)
    pid = locked_folder(h, [first])
    out = tmp_path / "chosen"
    out.mkdir()
    h.library.picker = lambda: str(out)
    h.client.post(f"/api/imagine/locked/{pid}/open", json={"password": PASSWORD})
    real = locks_module.Sealed.pieces

    def broken(self):
        yield next(iter(real(self)))
        raise locks_module.SealError("Invalid sealed file")

    monkeypatch.setattr(locks_module.Sealed, "pieces", broken)
    failed = h.client.post("/api/imagine/library/export", json={"ids": [first]}).json()
    assert failed["copied"] == 0 and list(out.iterdir()) == []
    monkeypatch.setattr(locks_module.Sealed, "pieces", real)
    assert h.client.post("/api/imagine/library/export", json={"ids": [first]}).json()["copied"] == 1
