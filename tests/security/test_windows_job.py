import asyncio
import json
import os
import subprocess
import sys

import pytest

from bot_shell.windows_job import WindowsJob
from local_llama.runtime import ROOT, process_identity

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows owned process job")


def still_running(identity: dict) -> bool:
    """The same process is still there. A process that can be opened but whose path can't be read
    is being torn down (seen under full-suite load, 2026-09-30), so it counts as gone."""
    try:
        return process_identity(identity["pid"]) == identity
    except OSError:
        return False


async def test_owned_job_close_terminates_child_and_grandchild():
    job = WindowsJob()
    child = await asyncio.create_subprocess_exec(
        *job.wrap([sys.executable, str(ROOT / "tests/fixtures/job_tree.py")]),
        stdin=subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    identity = None
    try:
        data = json.loads(await asyncio.wait_for(child.stdout.readline(), 5))
        identity = process_identity(data["child"])
        assert identity is not None
        job.close()
        await asyncio.wait_for(child.wait(), 5)
        async with asyncio.timeout(3):
            while still_running(identity):  # noqa: ASYNC110 -- external Windows process state
                await asyncio.sleep(0.01)
    finally:
        job.close()
        if child.returncode is None:
            child.kill()
            await child.wait()
        if identity and still_running(identity):
            process_identity(identity["pid"], terminate=True, expected=identity)


async def test_abrupt_owner_death_terminates_owned_descendants():
    owner = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "tests.fixtures.job_owner",
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    identities = []
    try:
        data = json.loads(await asyncio.wait_for(owner.stdout.readline(), 5))
        identities = [process_identity(data[key]) for key in ("helper", "child")]
        assert all(identities)
        owner.terminate()
        await asyncio.wait_for(owner.wait(), 5)
        for identity in identities:
            async with asyncio.timeout(3):
                while still_running(identity):  # noqa: ASYNC110 -- external Windows process state
                    await asyncio.sleep(0.01)
    finally:
        if owner.returncode is None:
            owner.kill()
            await owner.wait()
        for identity in identities:
            if identity and still_running(identity):
                process_identity(identity["pid"], terminate=True, expected=identity)
