"""The one place that knows how to reach a container engine
(docs/CONTAINER_ENGINE_DESIGN_2026-10-05.md, sections 6 and 14).

Docker Desktop is the engine today. Every call site's command line and environment are byte for
byte what they were before this module existed (tests/security/test_container_engine.py pins
them). Foldmate's own engine (WSL2 + Podman in a private network namespace) plugs in behind the
same calls in a later phase, chosen by a setting; nothing here changes which engine runs.

The call sites write Docker's command lines. Two hooks let another engine stand behind them
(14.9, phase 6a): ``contained`` for an interactive contained run (the coder's, an MCP
server's) and ``output`` for what a call prints. On Docker both are the identity.

Callers that take an executable for tests (``docker: Path``) pass it on: ``current(docker)``.
"""

from __future__ import annotations

import asyncio
import configparser
import contextlib
import os
import re
import subprocess
from collections.abc import Awaitable, Callable, Coroutine
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bot_shell import build_identity, engine_grammar
from bot_shell.owned_task import finish as join_owned

DOCKER = build_identity.program(Path(r"C:\Program Files\Docker\Docker\resources\bin\docker.exe"))
DOCKER_ENGINE = "npipe:////./pipe/dockerDesktopLinuxEngine"
# Settings and host overrides that could point Docker at another engine, project or file.
# Redirects and builder choices from the person's environment never reach Foldmate's Docker calls.
DOCKER_OVERRIDES = (
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_TLS",
    "DOCKER_CERT_PATH",
    "DOCKER_BUILDKIT",
    "BUILDX_",
    "COMPOSE_",
)

Cleanup = Callable[[], Coroutine[Any, Any, None]]


@dataclass(frozen=True)
class Prepared:
    """What to start for one interactive contained run, and what to do once it has ended.
    ``cleanup`` is None when the engine needs nothing afterwards (Docker: ``--rm``)."""

    argv: list[str]
    env: dict[str, str]
    cleanup: Cleanup | None = None


_LATER: set[asyncio.Task[None]] = set()


def later(cleanup: Cleanup | None) -> None:
    """A contained run's cleanup from synchronous code (MCP's ``Programs.stop``): on the running
    loop, held until it's done. Without a loop nothing runs; the engine's next start removes
    what a run left behind (14.9, G)."""
    if cleanup is None:
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    task = loop.create_task(cleanup())
    _LATER.add(task)
    task.add_done_callback(_settled)


async def finish(cleanup: Cleanup | None) -> None:
    """A contained run's cleanup, awaited. A failure is left to the engine's next start (14.9, G),
    never raised into the caller's own closing. It is an owned task: a cancelled caller waits for
    it, so the container and the mount never outlive a close half-way."""
    if cleanup is not None:

        async def quiet() -> None:
            with contextlib.suppress(Exception):
                await cleanup()

        task = asyncio.create_task(quiet(), name="contained-engine-cleanup")
        _LATER.add(task)
        task.add_done_callback(_settled)
        await join_owned(task)


async def drain() -> None:
    """Every cleanup still running (later()'s, from MCP's synchronous stop) ends before the event
    loop does: the host's shutdown waits for them (web.py's lifespan)."""

    async def wait_all() -> None:
        while _LATER:
            batch = tuple(_LATER)
            await asyncio.gather(*batch, return_exceptions=True)
            # gather() over finished tasks need not yield, so their _settled callbacks may still
            # be queued: prune them here, or this would spin.
            _LATER.difference_update(task for task in batch if task.done())

    await join_owned(asyncio.create_task(wait_all(), name="contained-engine-drain"))


def _settled(task: asyncio.Task[None]) -> None:
    _LATER.discard(task)
    if not task.cancelled():
        task.exception()  # Taken quietly: what a failed cleanup left, the next start removes.


@dataclass(frozen=True)
class DockerDesktop:
    """Docker Desktop's own CLI, always on its own Linux engine's named pipe."""

    executable: Path = DOCKER
    host: str = DOCKER_ENGINE

    def available(self) -> bool:
        return self.executable.is_file()

    def command(self, *args: str, host_flag: str | None = None) -> list[str]:
        """The command line for these arguments. With ``host_flag`` ("--host" or "-H", as each
        call site always wrote it) the engine is named on the command line; without it, the
        environment names it (``person_environment`` and ``client_environment``)."""
        head = [str(self.executable)]
        if host_flag is not None:
            head += [host_flag, self.host]
        return [*head, *args]

    def bare_environment(self) -> dict[str, str]:
        """Windows' own folders and Docker's: no person's DOCKER_HOST, proxy, context or
        credentials (OpenCode's container and the engine checks)."""
        system = os.environ.get("SystemRoot", r"C:\Windows")
        return {"SystemRoot": system, "WINDIR": system, "PATH": str(self.executable.parent)}

    def person_environment(self) -> dict[str, str]:
        """The person's environment for Docker's CLI plugins (Compose, buildx), pinned to this
        engine and its own BuildKit builder, never a remote one a global `docker buildx use`
        chose (review 2026-10-01)."""
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.upper().startswith(DOCKER_OVERRIDES)
        }
        env["DOCKER_HOST"] = self.host
        env["BUILDX_BUILDER"] = "default"
        return env

    def client_environment(
        self, config: Path, person: dict[str, str] | None = None
    ) -> dict[str, str]:
        """The minimum for MCP images: Windows' own folders, Docker Desktop's plugin folders, an
        empty configuration folder of Foldmate's, the person's keys (for ``--env NAME``), and
        then the pins again, so no key can override them (security review H1, L6)."""
        base = self.bare_environment()
        for name in ("ProgramData", "ProgramFiles"):  # Where Docker Desktop's CLI plugins live.
            if os.environ.get(name):
                base[name] = os.environ[name]
        pins = {"DOCKER_HOST": self.host, "DOCKER_CONFIG": str(config), "BUILDX_BUILDER": "default"}
        return {**base, **(person or {}), **pins}

    async def contained(self, argv: list[str], env: dict[str, str]) -> Prepared:
        """An interactive ``run --rm`` exactly as its call site wrote it, in that environment.
        Docker needs nothing first, and its ``--rm`` (or the caller's ``container rm``) is the
        whole cleanup."""
        return Prepared(argv, env)

    def output(self, args: tuple[str, ...], text: str) -> str:
        """What ``command(*args)`` printed, in Docker's form: Docker's own already."""
        return text


ENGINES = ("docker", "foldmate")
_chosen = "docker"


def choose(name: str) -> None:
    """The host's choice, once at its start, from the setting (shell_meta ``container-engine``,
    engine_service.setting; phase 7 lets the person set it)."""
    global _chosen
    if name not in ENGINES:
        raise ValueError(f"No container engine is called {name!r}")
    _chosen = name


def chosen() -> str:
    return _chosen


def says(docker: str, foldmate: str) -> str:
    """What a message tells the person, for the engine in use: each names what they can act on
    (Docker Desktop's settings, or Foldmate's own engine in Settings). Docker's words are as
    they always were."""
    return foldmate if _chosen == "foldmate" else docker


def current(executable: Path | None = None) -> DockerDesktop | FoldmateEngine:
    """The engine to use: Docker Desktop (at ``executable`` when a caller names one; tests do),
    or Foldmate's own once the host chose it."""
    if _chosen == "foldmate":
        return FoldmateEngine()
    return DockerDesktop(executable or DOCKER)


# ---- Foldmate's own engine (phase 5; not chosen anywhere yet) -------------------------------


def system_folder() -> Path:
    """Windows' own System32, from the system itself rather than the environment (6.2)."""
    if os.name == "nt":
        import ctypes

        windll = getattr(ctypes, "windll", None)  # Absent off Windows (code_run imports this module with the manager).
        if windll is not None:
            buffer = ctypes.create_unicode_buffer(260)
            length = windll.kernel32.GetSystemDirectoryW(buffer, len(buffer))
            if 0 < length < len(buffer):
                return Path(buffer.value)
    return Path(r"C:\Windows\System32")


WSL = system_folder() / "wsl.exe"  # By full path, never through PATH (6.2).
ENGINE_DISTRO = build_identity.own("foldmate-engine")  # One for every released Foldmate on a PC.
NETNS = "/run/netns/foldmate"
# Podman never runs in the shared namespace: the stack's namespace, or the build namespace for
# builds and pulls (B1, measured 3.11), which the engine starts only for them.
NAMESPACES = {"stack": NETNS, "build": "/run/netns/foldmate-build"}
LINUX_PATH = "PATH=/usr/sbin:/usr/bin:/sbin:/bin"
# All wsl.exe gets from Windows' environment. Without WSLENV nothing the person or another tool
# set (CONTAINER_HOST, CONTAINERS_CONF, proxies, LD_PRELOAD) crosses into the distro (6.2).
WINDOWS_KEEP = ("SystemRoot", "windir", "SystemDrive", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA")
START_CHECK = "/usr/local/lib/foldmate/start-check.sh"
STACK_ROOT = "/mnt/foldmate/stack"
PROJECTS = "/mnt/foldmate/projects"
# The installer's image archives, read-only, only while an import loads them (batch 530): Podman
# reads each archive in place, so the archive is never first copied into the distro's disk.
PAYLOAD_ROOT = "/mnt/foldmate/payload"
OWNED = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")  # Project mount names are Foldmate's own.
CODER_IDS = "uid=10001,gid=10001,umask=022"  # The coder and the app (4.6); never `metadata`.
CODER_READS = "ro," + CODER_IDS  # A folder a server only reads: read-only for the distro too.
# Not a program: ``command("run", …)`` is a request only ``contained`` makes runnable, so a run
# can never start without its folder mounted and its cleanup known (6b). Nothing can exist at
# this name ('<' and '>' aren't allowed in Windows file names).
RUN = "<foldmate run>"
OPTIONS = ("ro", CODER_IDS, CODER_READS)
ENV_FOLDER = "/run/foldmate/env"  # tmpfs, 0700 root: a server's env file for seconds (14.9).
# Exclusive (noclobber), 0600, from stdin; the path is "$1", never part of the script.
WRITE_ENV = 'umask 077 && mkdir -p /run/foldmate/env && set -C && exec cat > "$1"'
BUILD = "/usr/local/lib/foldmate/build.sh"  # A build that needs the network (B1).
BUILD_NS = "/usr/local/lib/foldmate/build-ns.sh"  # The build namespace's users, counted.
# One of Foldmate's own files written from stdin: a temporary file beside it, its mode, then
# renamed over it, so nothing ever reads half a file. $1 the place, $2 the octal mode. A folder a
# newer Foldmate adds is made first, readable as the distro's own (0755: the file's umask would
# lock it to root, Inspector's 240 note), so an older engine never asks for repair every start.
PUT_FILE = (
    '(umask 022; mkdir -p "${1%/*}") || exit 1; '
    'umask 077; t=$(mktemp "$1.XXXXXX") || exit 1; '
    'if cat >"$t" && chmod "$2" "$t" && mv -f "$t" "$1"; then exit 0; fi; rm -f "$t"; exit 1'
)
START_REASONS = frozenset({"netns", "guard", "uplink", "leftover", "stale_mount", "direct_dns"})
# The engine's journal cap (batch 530): config/engine/journald.conf's SystemMaxUse, and the size
# EngineService.refresh vacuums to once, when it first writes that file.
JOURNALD = "/etc/systemd/journald.conf.d/foldmate.conf"
JOURNAL_CAP = "64M"


class EngineError(RuntimeError):
    pass


def windows_path(path: str) -> str:
    """A Windows folder as drvfs takes it: absolute, on a drive, below its root, nothing relative
    or wild."""
    drive, *rest = path.replace("/", "\\").split("\\")
    rest = [part for part in rest if part]
    if (
        not re.fullmatch(r"[A-Za-z]:", drive)
        or not rest
        or any(part in (".", "..") for part in rest)
        or any(char in part for part in rest for char in '*?"<>|:\0\r\n')
    ):
        raise EngineError("Only an absolute folder on a drive can be shared with the engine")
    return "\\".join([drive, *rest])


@dataclass(frozen=True)
class FoldmateEngine:
    """Foldmate's distro: rootful Podman inside the private network namespace, reached through
    one ``wsl.exe`` argv with no shell (docs/CONTAINER_ENGINE_DESIGN_2026-10-05.md 2, 6.2)."""

    executable: Path = WSL
    distro: str = ENGINE_DISTRO

    def available(self) -> bool:
        return self.executable.is_file()

    def root(self, *argv: str) -> list[str]:
        """A fixed program in the distro as root, with an empty Linux environment."""
        head = [str(self.executable), "--distribution", self.distro, "--user", "root", "--exec"]
        return [*head, "/usr/bin/env", "-i", LINUX_PATH, *argv]

    def podman(self, *args: str, namespace: str = "stack") -> list[str]:
        """``podman`` with these arguments, inside the stack's private namespace (containers,
        networks, volumes) or the build namespace (builds and pulls, with ``--network host``
        meaning that namespace; between ``build_up`` and ``build_down``). Podman's own
        arguments: ``command`` (6b) is the one that takes Docker's."""
        if namespace not in NAMESPACES:
            raise EngineError("Podman runs only in Foldmate's own namespaces")
        return self.root(
            "/usr/bin/nsenter", f"--net={NAMESPACES[namespace]}", "/usr/bin/podman", *args
        )

    def build_up(self) -> list[str]:
        """The build namespace and its pasta uplink, for a build or pull (B1): one use of it,
        counted (build-ns.sh), since another build may use it at the same time."""
        return self.root("/bin/sh", BUILD_NS, "acquire")

    def build_down(self) -> list[str]:
        """That use ends: the namespace (and its uplink) goes with the last one."""
        return self.root("/bin/sh", BUILD_NS, "release")

    def digests(self, places: list[str]) -> list[str]:
        """The SHA-256 of Foldmate's own files in the distro (EngineService.refresh)."""
        return self.root("/usr/bin/sha256sum", "--", *places)

    def put_file(self, place: str, mode: int) -> list[str]:
        """One of Foldmate's own files written in place from stdin (EngineService.refresh)."""
        return self.root("/bin/sh", "-c", PUT_FILE, "sh", place, f"{mode:o}")

    def reload_units(self) -> list[str]:
        return self.root("/usr/bin/systemctl", "daemon-reload")

    def vacuum_journal(self) -> list[str]:
        """The distro's own journal down to its cap now (batch 530): the archived files go, oldest
        first; the cap itself (journald.conf) holds from the next boot."""
        return self.root("/usr/bin/journalctl", f"--vacuum-size={JOURNAL_CAP}")

    def bridge_up(self) -> list[str]:
        """8088 on Windows: the bridge's socket. Never at boot, only when the stack is Foldmate's
        (at a start with the setting on Foldmate, or once Docker's stack has stopped in a
        migration), so the distro never takes 8088 from Docker Desktop's stack (14.9, C). Its
        exit code says only that the distro listens: with Windows' 8088 still held, WSL's relay
        sends Windows' traffic to the holder until it lets go, then to the distro within a
        second (measured 2026-10-06). So the strict check after it proves the answer is
        Foldmate's stack's (the nonce, 6d)."""
        return self.root("/usr/bin/systemctl", "start", "foldmate-bridge.socket")

    def bridge_down(self) -> list[str]:
        return self.root(
            "/usr/bin/systemctl", "stop", "foldmate-bridge.socket", "foldmate-bridge.service"
        )

    def windows_environment(self) -> dict[str, str]:
        return {name: os.environ[name] for name in WINDOWS_KEEP if os.environ.get(name)}

    def start_check(self) -> list[str]:
        return self.root("/bin/sh", START_CHECK)

    def keep_alive(self) -> list[str]:
        """Held in Foldmate's Windows job for as long as Foldmate runs: WSL stops an idle distro,
        and its containers with it (3.2). 7.8 MB."""
        return self.root("/bin/sleep", "infinity")

    def terminate(self) -> list[str]:
        """Only this distro, never ``wsl --shutdown``."""
        return [str(self.executable), "--terminate", self.distro]

    def unregister(self) -> list[str]:
        """Only a distro Foldmate's own install imported (engine_setup; Inspector's B)."""
        return [str(self.executable), "--unregister", self.distro]

    def import_distro(self, folder: str, tar: str) -> list[str]:
        """The engine from the tar Foldmate built, at the person's click (engine_setup)."""
        return [str(self.executable), "--import", self.distro, folder, tar, "--version", "2"]

    def list_distros(self) -> list[str]:
        return [str(self.executable), "--list", "--verbose"]

    def wsl_version(self) -> list[str]:
        """Answers only once WSL itself is installed, not Windows' built-in wsl.exe stub."""
        return [str(self.executable), "--version"]

    def mount(self, folder: str, target: str, options: str) -> list[str]:
        """A Windows folder at one of Foldmate's own mount points, read-only or as the coder."""
        if not own_target(target) or target == PROJECTS or options not in OPTIONS:
            raise EngineError("Only Foldmate's own mounts are made, read-only or as the coder")
        return self.root(
            "/usr/bin/mount", "-t", "drvfs", windows_path(folder), target,
            "-o", f"{options},noatime,X-mount.mkdir",
        )  # fmt: skip

    def stack_mounts(self, folder: str, writable: list[str]) -> list[list[str]]:
        """The web stack's folder read-only, and the folders it writes (podman_stack's
        ``Stack.writable``) read-write over it, owned by the app's user (4.6)."""
        base = windows_path(folder)
        mounts = [self.mount(base, STACK_ROOT, "ro")]
        for relative in writable:
            if not plain(relative):
                raise EngineError("A writable stack folder must be a plain relative path")
            parts = relative.split("/")
            target = "/".join([STACK_ROOT, *parts])
            mounts.append(self.mount("\\".join([base, *parts]), target, CODER_IDS))
        return mounts

    def payload_mount(self, folder: str) -> list[str]:
        """The payload's ``images`` folder at PAYLOAD_ROOT, read-only (engine_offline's import;
        batch 530). Unmounted again when the import's loads end."""
        return self.mount(folder, PAYLOAD_ROOT, "ro")

    def project_mount(self, folder: str, name: str, writable: bool = True) -> list[str]:
        """A contained run's folder (an OpenCode project, an MCP server's), owned by the coder,
        read-only when the run only reads it, and only while its container runs."""
        if not OWNED.fullmatch(name):
            raise EngineError("A project's mount name is Foldmate's own")
        return self.mount(folder, f"{PROJECTS}/{name}", CODER_IDS if writable else CODER_READS)

    def unmount(self, target: str) -> list[str]:
        """Only Foldmate's own mounts: the stack folder, a plain folder inside it, or a project
        by its owned name. A prefix alone isn't enough: "…/projects/../../../" would be ``/``."""
        if not own_target(target):
            raise EngineError("Only Foldmate's own mounts are unmounted")
        return self.root("/usr/bin/umount", "--lazy", target)

    async def run(
        self,
        argv: list[str],
        *,
        stdin: bytes | None = None,
        timeout: float = 60.0,  # noqa: ASYNC109 -- the call's own deadline
    ) -> tuple[int, str, str]:
        """One call: (exit code, stdout, stderr). Standard input is always closed after
        ``stdin``, so wsl.exe never waits on a console. A timeout or a cancellation (lockdown or
        quit cancelling startup) kills wsl.exe and reaps it; what it started in the distro may
        still finish."""
        if Path(argv[0]) != self.executable:
            raise EngineError("Only the pinned wsl.exe is run")
        try:
            process = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=self.windows_environment(),
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError:
            raise EngineError("WSL couldn't be started") from None
        try:
            out, err = await asyncio.wait_for(process.communicate(stdin or b""), timeout)
        except (TimeoutError, asyncio.CancelledError) as exc:
            # A cancelled call never leaves its wsl.exe running (port046, from the 2026-10-13
            # lifecycle review); one that already exited isn't killed, only reaped.
            if process.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    process.kill()
            await process.wait()
            if isinstance(exc, asyncio.CancelledError):
                raise
            raise EngineError("The engine didn't answer in time") from None
        return process.returncode or 0, decode(out), decode(err)

    def cli(self, *, namespace: str = "stack") -> Callable[..., Awaitable[tuple[int, str]]]:
        """podman_stack's ``cli``: stdout when the call succeeds. WSL writes its own notices on
        stderr (measured: "Failed to start the systemd user session"), so they never reach
        what's parsed. A failure's text is stdout, then stderr, so its last line (the one
        podman_stack.must reports) is Podman's own "Error: …"."""

        async def call(
            *args: str,
            stdin: bytes | None = None,
            timeout: float = 60.0,  # noqa: ASYNC109 -- the call's own deadline
        ) -> tuple[int, str]:
            code, out, err = await self.run(
                self.podman(*args, namespace=namespace), stdin=stdin, timeout=timeout
            )
            return code, out if code == 0 else (out + err)

        return call

    # ---- the call sites' Docker command lines (phase 6b; engine_grammar) ---------------------

    def command(self, *args: str, host_flag: str | None = None) -> list[str]:
        """A call site's Docker arguments, as Podman runs them (engine_grammar's closed grammar;
        anything else is refused). ``host_flag`` names Docker's pipe and means nothing here. A
        build that needs the network runs in the build namespace; an interactive run comes back
        as a request that only ``contained`` makes runnable."""
        try:
            where, words = engine_grammar.translate(args)
        except engine_grammar.GrammarError as exc:
            raise EngineError(str(exc)) from None
        if where == "run":
            return [RUN, *words]
        if where == "build":
            return self.root("/bin/sh", BUILD, *words[1:])
        return self.podman(*words)

    async def contained(self, argv: list[str], env: dict[str, str]) -> Prepared:
        """Make a ``command("run", …)`` request runnable:
        1. its Windows folder is mounted under its container's own name (read-only when the
           run only reads it);
        2. without variables, that's ``podman run``; with them, they go into an env file
           (exclusive, 0600, on tmpfs), ``podman create`` reads it, the file goes, and
           ``podman start --attach --interactive`` is what runs: no value is ever on a command
           line, and the file lives for seconds (14.9);
        3. the cleanup removes the container (killing wsl.exe leaves it running, measured
           2026-10-06), the mount and any env file.
        A failure on the way cleans up before it's raised."""
        if argv[:1] != [RUN]:
            raise EngineError("Only a contained run this engine prepared can start")
        try:
            run = engine_grammar.parse_run(argv[1:])
            variables = engine_grammar.env_file(run, env)
        except engine_grammar.GrammarError as exc:
            raise EngineError(str(exc)) from None
        target = f"{PROJECTS}/{run.name}"
        env_path = None if variables is None else f"{ENV_FOLDER}/{run.name}.env"

        mount = self.project_mount(run.source, run.name, writable=not run.readonly)

        async def cleanup() -> None:
            await self.ended(run.name, target, env_path)

        try:
            code, _, _ = await self.run(mount)
            if code != 0:
                raise EngineError("The folder couldn't be shared with Foldmate's engine")
            if env_path is None:
                argv = self.podman(*engine_grammar.render_run(run, target))
                return Prepared(argv, self.windows_environment(), cleanup)
            write = self.root("/bin/sh", "-c", WRITE_ENV, "sh", env_path)
            code, _, _ = await self.run(write, stdin=variables)
            if code != 0:
                raise EngineError("The server's settings couldn't be handed to the engine")
            code, _, _ = await self.run(
                self.podman(*engine_grammar.render_run(run, target, env_path)), timeout=120
            )
            gone, _, _ = await self.run(self.root("/bin/rm", "-f", "--", env_path))
            if code != 0 or gone != 0:
                raise EngineError("Foldmate's engine couldn't create the server's container")
            argv = self.podman("start", "--attach", "--interactive", run.name)
            return Prepared(argv, self.windows_environment(), cleanup)
        except BaseException:
            await finish(cleanup)
            raise

    async def ended(self, name: str, target: str, env_path: str | None) -> None:
        """After a contained run: its container, its folder's mount and mount point, and any env
        file. Each step runs even when one before it failed."""
        steps = [
            self.podman("container", "rm", "--force", "--time", "0", name),
            self.unmount(target),
            self.remove_mount_point(target),
        ]
        if env_path is not None:
            steps.append(self.root("/bin/rm", "-f", "--", env_path))
        for argv in steps:
            with contextlib.suppress(EngineError):
                await self.run(argv)

    def remove_mount_point(self, target: str) -> list[str]:
        """A project's mount point, once unmounted (``X-mount.mkdir`` made it). ``rmdir`` takes
        only an empty folder, so a mount still there is never touched."""
        if not target.startswith(PROJECTS + "/") or not own_target(target):
            raise EngineError("Only a project's own mount point is removed")
        return self.root("/bin/rmdir", "--", target)

    def output(self, args: tuple[str, ...], text: str) -> str:
        """What ``command(*args)`` printed, in Docker's form (``sha256:`` image ids)."""
        return engine_grammar.normalise(args, text)

    def bare_environment(self) -> dict[str, str]:
        """wsl.exe's environment for every call: Windows' own folders only (6.2)."""
        return self.windows_environment()

    def person_environment(self) -> dict[str, str]:
        return self.windows_environment()

    def client_environment(
        self, config: Path, person: dict[str, str] | None = None
    ) -> dict[str, str]:
        """For MCP: the person's keys, which only ``contained`` reads (for ``--env NAME``, into
        the env file), then Windows' own folders over them. Nothing reaches the distro through
        it: there is no WSLENV, and every program there starts with ``env -i``."""
        return {**(person or {}), **self.windows_environment()}


def decode(data: bytes) -> str:
    """Linux programs answer in UTF-8. wsl.exe's own messages ("There is no distribution with the
    supplied name") come in UTF-16LE, on stdout, with exit code -1 (measured, 3.10)."""
    if len(data) >= 2 and len(data) % 2 == 0 and data[1::2].count(0) * 2 > len(data) // 2:
        return data.decode("utf-16-le", errors="replace").replace("\ufeff", "")
    return data.decode("utf-8", errors="replace")


def own_target(target: str) -> bool:
    """Foldmate's own mount points only: the stack folder, a plain folder inside it, a project
    by its owned name, or the payload's archives (530). A prefix alone isn't enough:
    "…/projects/../../../" is ``/``."""
    return (
        target in (STACK_ROOT, PAYLOAD_ROOT)
        or (
            target.startswith(PROJECTS + "/") and bool(OWNED.fullmatch(target[len(PROJECTS) + 1 :]))
        )
        or (target.startswith(STACK_ROOT + "/") and plain(target[len(STACK_ROOT) + 1 :]))
    )


def plain(relative: str) -> bool:
    """A relative posix path of plain names only: no "", ".", ".." or anything else."""
    return all(
        re.fullmatch(r"[A-Za-z0-9_.-]+", part) and part not in (".", "..")
        for part in relative.split("/")
    )


def distros(output: bytes) -> dict[str, str]:
    """``wsl --list --verbose`` (UTF-16LE): each distro's name and state. The header and the
    states are in Windows' language (German's "Running" is two words), so a state is whatever
    stands between the name and the version number, compared only with itself."""
    text = output.decode("utf-16-le", errors="replace").replace("\ufeff", "").replace("\0", "")
    found = {}
    for line in text.splitlines()[1:]:
        words = line.strip().removeprefix("*").split()
        if len(words) >= 3 and words[-1].isdigit():
            found[words[0]] = " ".join(words[1:-1])
    return found


def networking_mode(text: str | None) -> str:
    """The person's ``networkingMode`` from .wslconfig, read only ([wsl2], or [experimental] on
    older WSL, in any letter case): "nat" when unset. Foldmate's engine runs only in NAT mode
    (12), so any section naming another mode wins."""
    # strict: a key or section given twice is unreadable, which refuses (WSL's own precedence
    # for duplicates isn't known; Inspector's review of 192).
    # A comment may follow a value or a section on its line, as WSL allows (1.1.77).
    parser = configparser.ConfigParser(
        interpolation=None, strict=True, inline_comment_prefixes=("#",)
    )
    try:
        parser.read_string(text or "")
    except configparser.Error:
        return "unreadable"
    modes = [
        parser.get(section, "networkingMode").strip().strip("\"'").lower()
        for section in parser.sections()
        if section.strip().lower() in ("wsl2", "experimental")
        and parser.has_option(section, "networkingMode")
    ]
    return next((mode for mode in modes if mode != "nat"), "nat")


def start_problems(code: int, output: str) -> list[str]:
    """The start check's verdict: [] when it printed exactly "ok" and exited 0; otherwise its
    reasons, or "unknown" when it printed something else."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if code == 0 and lines == ["ok"]:
        return []
    reasons = []
    for line in lines:
        word = line.removeprefix("fail ")
        if line.startswith("fail ") and (word in START_REASONS or word.startswith("unmasked:")):
            reasons.append(word)
    return reasons or ["unknown"]
