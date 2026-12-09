"""Local-only lockdown's service side (2026-10-02): turning it on stops the phone listeners and
this folder's private web stack (never anything else); while it's on, startup leaves the web
stack stopped, no phone listener starts, and the Tor bundle isn't fetched. Docker and Tor are
faked."""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from bot_shell import lockdown, tor_bundle
from bot_shell.web import ORIGIN
from tests.security.test_private_link_listener import FakeLink
from tests.security.test_private_link_wiring import host, recording_gateway
from tests.security.test_startup import (  # noqa: F401 -- root is a fixture
    STRICT,
    FakeDocker,
    make,
    root,
    settle,
)


@pytest.fixture(autouse=True)
def lockdown_off():
    lockdown._active = False  # Process-wide state: never leak into another test.
    yield
    lockdown._active = False


async def test_stopping_the_web_stack_stops_only_this_folders_stack(root):  # noqa: F811
    docker = FakeDocker(root)
    service = make(root, docker)
    assert await service.stop_web() is None
    stops = [
        call.args for call in docker.calls if call.args[1] == "compose" and "stop" in call.args
    ]
    assert len(stops) == 1
    stop = stops[0]
    assert stop[-1] == "stop" and "--profile" in stop and "browser" in stop  # The browser too.
    assert str(root / "docker-compose.yml") in stop
    assert {step["id"]: step for step in service.view()["steps"]}["web"]["state"] == "off"
    assert not docker.stack("down") and not docker.stack("rm")  # Stopped, never removed.


async def test_a_stack_from_another_folder_is_left_running(root, tmp_path):  # noqa: F811
    docker = FakeDocker(root, owners=str(tmp_path / "another-foldmate"))
    service = make(root, docker)
    problem = await service.stop_web()
    assert problem and "another Foldmate folder" in problem
    assert not [call for call in docker.calls if "stop" in call.args]


async def test_without_docker_running_there_is_nothing_to_stop(root):  # noqa: F811
    docker = FakeDocker(root, engine_after=None)
    service = make(root, docker)
    assert await service.stop_web() is None
    assert not [call for call in docker.calls if call.args[1] == "compose"]


async def test_a_failed_stop_says_how_to_be_sure(root):  # noqa: F811
    docker = FakeDocker(root)
    docker.compose = 1
    service = make(root, docker)
    problem = await service.stop_web()
    assert problem and "Quit Docker Desktop" in problem


async def test_while_on_startup_never_starts_the_web_stack(root):  # noqa: F811
    lockdown._active = True
    docker = FakeDocker(root)
    service = make(root, docker, answers=({"status": "unavailable"},))
    service.begin(set())
    await asyncio.gather(*(task for task in (service.services, service.model_task) if task))
    web = {step["id"]: step for step in service.view()["steps"]}["web"]
    assert web["state"] == "off" and "lockdown" in web["message"].lower()
    assert not docker.stack("up") and not docker.stack("build")


async def test_while_on_opencode_is_never_built_but_a_built_one_is_ready(root):  # noqa: F811
    lockdown._active = True
    docker = FakeDocker(root)
    docker.images = set()  # Not built yet: building downloads its image.
    steps = await settle(make(root, docker, answers=({"status": "unavailable"},)))
    assert steps["coder"]["state"] == "off" and "lockdown" in steps["coder"]["message"].lower()
    assert not docker.named("build")
    built = FakeDocker(root)  # Already built: nothing to download, so it's ready.
    steps = await settle(make(root, built, answers=({"status": "unavailable"},)))
    assert steps["coder"]["state"] == "ready" and not built.named("build")


async def test_the_tor_bundle_is_never_fetched_while_on(tmp_path):
    lockdown._active = True
    with pytest.raises(lockdown.LockdownError):
        await tor_bundle.fetch(tmp_path / "tor", client=lambda: pytest.fail("no connection"))
    assert not (tmp_path / "tor").exists()


async def test_turning_it_on_stops_both_phone_listeners(tmp_path):
    link = FakeLink()
    gateway, stopped = recording_gateway()
    app, store = host(tmp_path, link, gateway=gateway)
    async with app.router.lifespan_context(app):
        link.begin(8137)
        await lockdown.change(store, True)
        assert link.stopped >= 1 and link.state == "off"
        assert stopped  # The Tailscale gateway too.
    store.close()


def unlock(client):
    """The wiring host's launch key ("fixture-launch")."""
    csrf = client.post(
        "/api/unlock", json={"key": "fixture-launch"}, headers={"Origin": ORIGIN}
    ).json()["csrf"]
    return {"Origin": ORIGIN, "X-CSRF-Token": csrf}


def test_while_on_no_phone_listener_starts(tmp_path):
    link = FakeLink()
    gateway, _ = recording_gateway()
    app, store = host(tmp_path, link, gateway=gateway)
    lockdown._active = True
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        for path, body in (
            ("/api/remote/settings", {"enabled": True}),
            ("/api/remote/pairing", {}),
            ("/api/remote/private-link", {"action": "on"}),
            ("/api/remote/private-link/pairing", {}),
        ):
            refused = client.post(path, json=body, headers=headers)
            assert refused.status_code >= 400, path
            assert "local_lockdown" in refused.text or "lockdown" in refused.text.lower(), path
        assert not link.began and not gateway.running
    store.close()


class FakeGateway:
    """The phone gateway's shape, recording starts: no port is ever bound."""

    def __init__(self) -> None:
        self.port, self.running, self.starts = 1, False, 0

    async def start(self, app) -> None:
        self.starts += 1
        self.running = True

    async def stop(self) -> None:
        self.running = False


async def test_lockdown_off_during_an_engine_step_starts_phone_access_and_owes_the_web_step(
    tmp_path,
    root,  # noqa: F811 -- test_startup's root fixture
):
    """Inspector's review of 204 (Required 2): while an engine step holds startup's Retry, turning
    lockdown off still starts phone access, and the web step runs once the step ends."""
    import time
    from unittest.mock import AsyncMock

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from bot_shell.manager import Manager
    from bot_shell.remote_access import RemoteStore
    from bot_shell.router import InferenceQueue, Router
    from bot_shell.secure_store import EncryptedStore
    from bot_shell.web import create_app
    from tests.security.test_remote_access import PHONE

    store = EncryptedStore(tmp_path / "state.enc", AESGCM.generate_key(bit_length=256))
    manager = Manager(store, Router(store, [], InferenceQueue()))
    manager.schemas = AsyncMock(return_value=[])
    remote = RemoteStore(tmp_path / "remote-access.dpapi", protect=lambda data: b"T" + data,
                         unprotect=lambda data: data[1:], clock=time.time)  # fmt: skip
    remote.configure(enabled=True, origin=PHONE)
    startup = make(root, FakeDocker(root))
    gateway = FakeGateway()
    app = create_app(store, "fixture-launch", manager=manager, remote=remote, gateway=gateway,
                     startup=startup)  # fmt: skip
    async with app.router.lifespan_context(app):
        await asyncio.gather(*(t for t in (startup.services, startup.model_task) if t))
        await lockdown.change(store, True)
        assert not gateway.running
        startup.held = "Foldmate's engine is being changed. Try again when that's done."
        starts = gateway.starts
        await lockdown.change(store, False)
        assert gateway.starts == starts + 1 and gateway.running  # Phone access, as at a launch.
        assert startup.web_owed and startup.steps["web"].state == "off"  # Not yet.
        startup.held = None
        startup.settled()
        assert not startup.web_owed and not startup.services.done()  # The web step runs now.
        await startup.services
        assert startup.steps["web"].state == "ready"
    store.close()
