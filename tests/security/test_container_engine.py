"""One place reaches the container engine (bot_shell/container_engine.py; phase 3 of
docs/CONTAINER_ENGINE_DESIGN_2026-10-05.md). With Docker Desktop, every call site's command line
and environment are what they were before the module existed: the heads are pinned here, and no
other module builds a Docker command line or names the engine pipe by hand. Fakes only: nothing
runs Docker."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from types import SimpleNamespace

from bot_shell import container_engine, isolated_coder, mcp_packages, startup, web_stack

DOCKER = r"C:\Program Files\Docker\Docker\resources\bin\docker.exe"
PIPE = "npipe:////./pipe/dockerDesktopLinuxEngine"
SOURCE = Path(container_engine.__file__).parent


def test_docker_desktop_is_the_engine_and_names_its_pipe_as_asked(tmp_path):
    engine = container_engine.current()
    assert (str(engine.executable), engine.host) == (DOCKER, PIPE)
    assert engine.command("version") == [DOCKER, "version"]
    assert engine.command("run", "x", host_flag="--host") == [DOCKER, "--host", PIPE, "run", "x"]
    assert engine.command("version", host_flag="-H") == [DOCKER, "-H", PIPE, "version"]
    fake = tmp_path / "docker.exe"
    assert container_engine.current(fake).command("ps") == [str(fake), "ps"]
    assert not container_engine.current(fake).available()
    fake.write_bytes(b"MZ")
    assert container_engine.current(fake).available()


def test_its_environments_never_carry_a_persons_redirects(monkeypatch, tmp_path):
    for name, value in {
        "DOCKER_HOST": "tcp://elsewhere:2375",
        "DOCKER_CONTEXT": "theirs",
        "BUILDX_BUILDER": "remote",
        "COMPOSE_FILE": "other.yml",
        "PERSON_SETTING": "kept",
    }.items():
        monkeypatch.setenv(name, value)
    engine = container_engine.current()
    bare = engine.bare_environment()
    assert set(bare) == {"SystemRoot", "WINDIR", "PATH"}
    assert bare["PATH"] == str(Path(DOCKER).parent)
    person = engine.person_environment()
    assert person["DOCKER_HOST"] == PIPE and person["BUILDX_BUILDER"] == "default"
    assert "DOCKER_CONTEXT" not in person and "COMPOSE_FILE" not in person
    assert person["PERSON_SETTING"] == "kept"
    client = engine.client_environment(tmp_path, {"API_KEY": "k", "DOCKER_HOST": "tcp://x"})
    assert client["DOCKER_HOST"] == PIPE and client["DOCKER_CONFIG"] == str(tmp_path)
    assert client["API_KEY"] == "k" and "PERSON_SETTING" not in client


def test_every_call_site_keeps_its_exact_command_line(tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    coder = isolated_coder.container_command(project, "prm-coder-" + "a" * 32)
    assert coder[:5] == [DOCKER, "--host", PIPE, "run", "--rm"]
    assert coder[-1] == isolated_coder.image()

    seen = []

    async def fake_exec(*args, **options):
        seen.append((list(args), options["env"]))
        return SimpleNamespace(wait=lambda: asyncio.sleep(0, result=1), kill=lambda: None)

    monkeypatch.setattr(isolated_coder.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(isolated_coder, "DOCKER", tmp_path / "docker.exe")
    (tmp_path / "docker.exe").write_bytes(b"MZ")
    asyncio.run(isolated_coder.docker_reason(None))
    assert seen[0][0][:4] == [str(tmp_path / "docker.exe"), "-H", PIPE, "version"]
    assert seen[0][1]["PATH"] == str(tmp_path)  # The engine follows a patched DOCKER.

    record = {
        "version": 1,
        "image": "sha256:" + "a" * 64,
        "lock": "b" * 64,
        "entry": ["node", "/mcp/node_modules/srv/cli.js"],
        "size": 10,
    }
    work = tmp_path / "work"
    work.mkdir()
    server = mcp_packages.container_command(
        record, ["/work"], [], work, False, "prm-mcp-" + "c" * 32, "d" * 12
    )
    assert server[:4] == [str(tmp_path / "docker.exe"), "--host", PIPE, "run"]

    calls = []

    async def fake_run(argv, *, timeout, env=None, **options):  # noqa: ASYNC109 -- the Runner shape
        calls.append((list(argv), env))
        return 0, ""

    docker = tmp_path / "docker.exe"
    images = mcp_packages.Images(mcp_packages.Store(tmp_path / "mcp"), run=fake_run, docker=docker)
    asyncio.run(images.docker_cli("image", "ls", timeout=5))
    assert calls[-1][0] == [str(docker), "image", "ls"]
    assert calls[-1][1]["DOCKER_HOST"] == PIPE  # Named by the environment here.
    boot = startup.Startup.__new__(startup.Startup)
    boot.run, boot.docker = fake_run, docker
    asyncio.run(boot.docker_cli("info", timeout=5))
    assert calls[-1][0] == [str(docker), "info"] and calls[-1][1]["DOCKER_HOST"] == PIPE

    target = tmp_path / "stack"
    target.mkdir()
    (target / "docker-compose.yml").write_text("services: {}\n")
    removed = []

    def fake_subprocess(argv, **options):
        removed.append(list(argv))
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    assert web_stack.remove(target, run=fake_subprocess, docker=docker) == "no_docker"
    assert removed == [[str(docker), "info", "--format", "{{.ServerVersion}}"]]


def test_no_other_module_builds_a_docker_command_by_hand():
    """A Docker command line or the engine's pipe outside container_engine.py would bypass the
    engine choice when Foldmate's own engine arrives."""
    hand_built = re.compile(
        r"str\((?:self\.)?docker\)|str\(DOCKER\)|\[\s*str\((?:self\.)?docker|"
        r"\"(?:--host|-H)\",\s*(?:ENGINE|isolated_coder\.ENGINE)|npipe:////"
    )
    offenders = []
    for path in sorted(SOURCE.rglob("*.py")):
        if path.name == "container_engine.py":
            continue
        text = path.read_text(encoding="utf-8")
        offenders += [f"{path.name}: {match.group(0)}" for match in hand_built.finditer(text)]
    assert offenders == []
