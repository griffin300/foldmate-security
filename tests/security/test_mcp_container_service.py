"""Container mode for MCP programs through Connections (2026-10-01): review (a lock resolved
through the relay), prepare on the person's click, start, save, the saved list, approvals and
removal. A synthetic registry, a fake Docker and the synthetic stdio server stand in; nothing is
downloaded and no container runs."""

from __future__ import annotations

import asyncio
import json
import re
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from bot_shell import history, isolated_coder, mcp_packages, mcp_programs
from bot_shell.domain_service import Domains
from bot_shell.domain_vault import Vault
from bot_shell.mcp_programs import NotStarted, ProgramChanged, Programs
from bot_shell.router import InferenceQueue, Router
from bot_shell.store import StateError, Store
from tests.security.test_domain_service import protected
from tests.security.test_mcp_packages import FakeDocker, Registry
from tests.security.test_mcp_programs import FIXTURE, SECRET


def registry() -> Registry:
    r = Registry()
    r.add("srv", "1.0.0", bin={"srv": "index.js"}, dependencies={"dep": "^1"})
    r.add("dep", "1.0.0")
    return r


def images_for(tmp_path: Path, r: Registry, docker: FakeDocker) -> mcp_packages.Images:
    async def transfer(request):
        yield r.files[request["url"]]

    return mcp_packages.Images(
        mcp_packages.Store(tmp_path / "packages"),
        lookup=r.lookup,
        transfer=transfer,
        run=docker,
        docker=Path("docker.exe"),
    )


@pytest.fixture
def launched(monkeypatch):
    """docker run is replaced by the synthetic stdio server; its arguments are kept."""
    calls = []
    real = mcp_packages.container_command

    def fake(record, args, env_keys, folder, writable, name, home):
        calls.append({"command": real(record, args, env_keys, folder, writable, name, home)})
        calls[-1].update(args=args, env_keys=env_keys, folder=folder, writable=writable, name=name)
        return [sys.executable, FIXTURE]

    monkeypatch.setattr(mcp_packages, "container_command", fake)
    monkeypatch.setattr(isolated_coder, "base_image", lambda: "sha256:" + "0" * 64)
    return calls


def setup(tmp_path, docker=None, r=None):
    store = Store(tmp_path / "fixture.sqlite")
    bot = store.create_bot("Synthetic bot", "", None, history.NAMES)
    folder = tmp_path / "work"
    folder.mkdir()
    docker = docker or FakeDocker()
    images = images_for(tmp_path, r or registry(), docker)
    forbidden = [Path(__file__).resolve().parents[2], tmp_path / "profile"]
    domains = Domains(
        store, Vault(tmp_path, protected()), programs=Programs(lambda: forbidden, images=images)
    )
    router = Router(store, history.tools(store), InferenceQueue())
    domains.attach(router)
    domains.set_programs(True)
    return store, bot, folder, domains, router, docker


def form(folder, **changes):
    return {
        "name": "Synthetic server",
        "program": "npx",
        "args": ["-y", "srv@1.0.0", str(folder)],
        "env": {"API_KEY": SECRET},
        "cwd": str(folder),
        "mode": "container",
        "writable": False,
    } | changes


async def ready(domains, bot, lock):
    for _ in range(300):
        status = domains.preparing(bot, lock)
        if not status["preparing"]:
            return status
        await asyncio.sleep(0.01)
    raise AssertionError("still preparing")


async def test_review_prepare_start_save_and_remove(tmp_path, launched):
    store, bot, folder, domains, router, docker = setup(tmp_path)
    review = await domains.review_program(bot, form(folder))
    assert review["mode"] == "container" and review["package"] == "srv@1.0.0"
    assert review["server_args"] == ["/work"] and review["dependencies"] == 1
    assert review["command_line"] == "npx srv@1.0.0 /work (in a container)"
    assert review["warning"] == mcp_programs.CONTAINED and review["image"]["ready"] is False
    assert SECRET not in json.dumps(review)
    data = form(folder) | {"token": review["token"], "confirm": True}
    # Not prepared yet: nothing starts.
    with pytest.raises(NotStarted, match="isn't prepared"):
        await domains.inspect_program(bot, data)
    with pytest.raises(StateError, match="Tick that you trust"):
        domains.prepare_program(bot, {"token": review["token"], "confirm": False})
    other = store.create_bot("Other bot", "", None, history.NAMES)
    with pytest.raises(ProgramChanged):
        domains.prepare_program(other, {"token": review["token"], "confirm": True})
    assert domains.prepare_program(bot, {"token": review["token"], "confirm": True})["preparing"]
    with pytest.raises(StateError, match="Review the server first"):
        domains.preparing(other, review["lock"])
    status = await ready(domains, bot, review["lock"])
    assert status["ready"] is True and status["error"] is None
    # The form must still be what was reviewed.
    with pytest.raises(ProgramChanged):
        await domains.inspect_program(bot, data | {"writable": True})
    with pytest.raises(ProgramChanged):
        await domains.inspect_program(bot, data | {"env": {"API_KEY": "other-value-1234"}})
    draft = await domains.inspect_program(bot, data)
    started = launched[-1]
    assert started["args"] == ["/work"] and started["env_keys"] == ["API_KEY"]
    assert started["folder"] == folder.resolve() and started["writable"] is False
    assert re.fullmatch(r"prm-mcp-[0-9a-f]{32}", started["name"])
    assert SECRET not in " ".join(started["command"])  # Keys by name only.
    saved = domains.save(bot, draft["draft_id"], ["echo"])
    connection = saved["connection_id"]
    listed = next(c for c in domains.status(bot)["connections"] if c["id"] == connection)
    assert listed["mode"] == "container" and listed["package"] == "srv@1.0.0"
    assert listed["writable"] is False and listed["image"]["image_bytes"] == 12345
    assert listed["endpoint"].endswith("(in a container)")
    tool = next(t for t in router.tools.values() if t.name.startswith("mcp_" + connection))
    assert tool.leaves_machine is False
    assert "(a program in a container on this PC)" in tool.schema["function"]["description"]
    with pytest.raises(StateError, match="remove it and add it again"):
        domains.review_saved(bot, connection)
    # A saved server loads back from the vault as it was.
    again = Domains(store, domains.vault, programs=domains.programs)
    assert (
        again.error is None and again.connections[connection]["program"]["lock"] == review["lock"]
    )
    # Stopping removes the container too (Docker's CLI ending doesn't).
    domains.programs.stop(draft["draft_id"])
    domains.programs.stop(connection)
    await asyncio.sleep(0)
    await asyncio.gather(*domains.programs.images().cleanups)
    assert ["container", "rm", "--force", started["name"]] in docker.calls
    # Removing the server sweeps its image: no saved server uses that lock any more.
    docker.home = domains.programs.images().home
    docker.keep = {review["lock"]}  # What Docker lists: the image just built.
    domains.disconnect(bot, connection)
    await asyncio.gather(*domains.sweeps)
    tag = mcp_packages.tag(domains.programs.images().home, review["lock"])
    assert ["image", "rm", tag] in docker.calls


async def test_container_reviews_refuse_what_the_container_cant_honour(tmp_path, launched):
    _store, bot, folder, domains, _router, _docker = setup(tmp_path)
    for changes, message in (
        ({"env": {"NODE_OPTIONS": "--require x"}}, "isn't passed"),
        ({"env": {"PYTHONPATH": "x"}}, "PYTHON"),
        ({"args": ["-y", "srv@1.0.0", "C:\\Windows\\System32"]}, "can't see"),
        ({"program": "node", "args": ["server.js"]}, "npx and uvx"),
        ({"writable": "yes"}, "change files"),
        ({"mode": "elsewhere"}, "where the program runs"),
        ({"cwd": str(tmp_path)}, "Foldmate's own folders"),  # It holds the profile folder.
    ):
        with pytest.raises(StateError, match=message):
            await domains.review_program(bot, form(folder, **changes))
    with pytest.raises(StateError, match="npm doesn't have"):
        await domains.review_program(bot, form(folder, args=["-y", "absent@1.0.0"]))


async def test_a_pruned_image_must_be_prepared_again(tmp_path, launched):
    _store, bot, folder, domains, _router, docker = setup(tmp_path)
    review = await domains.review_program(bot, form(folder))
    domains.prepare_program(bot, {"token": review["token"], "confirm": True})
    await ready(domains, bot, review["lock"])
    data = form(folder) | {"token": review["token"], "confirm": True}
    draft = await domains.inspect_program(bot, data)
    connection = domains.save(bot, draft["draft_id"], ["echo"])["connection_id"]
    domains.programs.stop(connection)
    docker.images.clear()  # docker image prune
    item = domains.connections[connection]
    with pytest.raises(NotStarted, match="isn't prepared"):
        await domains.program_operation(connection, item, {"operation": "discover"})
    assert domains.status(bot)["connections"][0]["image"]["ready"] is False
    with pytest.raises(StateError, match="Confirm"):
        domains.prepare_saved(bot, connection, {})
    assert domains.prepare_saved(bot, connection, {"confirm": True})["preparing"] is True
    assert (await ready(domains, bot, review["lock"]))["ready"] is True


def test_prepare_routes_need_the_session_and_csrf(tmp_path, monkeypatch, launched):
    from bot_shell.web import ORIGIN
    from tests.security.test_bot_storage import state, unlock
    from tests.security.test_domain_web import host

    store, _, bot, _, _thread = state(tmp_path)
    app, _manager, domains, _transport = host(store)
    domains.programs._images = images_for(tmp_path, registry(), FakeDocker())
    folder = tmp_path / "work"
    folder.mkdir()
    base = f"/api/bots/{bot}/connections/program"
    with TestClient(app, base_url=ORIGIN) as client:
        assert client.post(base + "/prepare", json={"token": "x", "confirm": True}).status_code in (
            401,
            403,
        )
        headers = unlock(client)
        client.post(
            "/api/connections/programs", json={"enabled": True, "confirm": True}, headers=headers
        )
        review = client.post(base + "/review", json=form(folder), headers=headers)
        assert review.status_code == 200, review.text
        token, lock = review.json()["token"], review.json()["lock"]
        assert client.post(
            base + "/prepare", json={"token": token, "confirm": True}, headers={"Origin": ORIGIN}
        ).status_code in (401, 403)
        assert (
            client.post(
                base + "/prepare", json={"token": "nope", "confirm": True}, headers=headers
            ).status_code
            == 409
        )
        started = client.post(
            base + "/prepare", json={"token": token, "confirm": True}, headers=headers
        )
        assert started.status_code == 200 and started.json()["lock"] == lock
        assert (
            client.get(base + "/prepare", params={"lock": "f" * 64}, headers=headers).status_code
            == 409
        )
        for _ in range(300):
            status = client.get(base + "/prepare", params={"lock": lock}, headers=headers).json()
            if not status["preparing"]:
                break
        assert status["ready"] is True


async def test_preparing_uses_the_download_route_the_review_stated(tmp_path, launched):
    """Cross-feature review 2026-10-01 (MCP L6): if the Models download switch changed after the
    review, preparing downloads nothing and asks for a new review."""
    store, bot, folder, domains, router, docker = setup(tmp_path)
    review = await domains.review_program(bot, form(folder))
    assert review["lookup"] == "tor"
    images = domains.programs.images()
    images.tor = lambda: False  # The person switched downloads to direct after reviewing.
    with pytest.raises(mcp_packages.PackageError, match="download route changed"):
        domains.prepare_program(bot, {"token": review["token"], "confirm": True})
    assert not images.tasks
    images.tor = lambda: True
    assert domains.prepare_program(bot, {"token": review["token"], "confirm": True})["preparing"]
    await ready(domains, bot, review["lock"])
