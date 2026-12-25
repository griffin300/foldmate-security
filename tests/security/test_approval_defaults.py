"""Approvals follow the bot (the user's report and choice, 2026-10-02; the lead's conditions):

- The person's pick on the PC (the approval-mode route, the only writer) becomes the bot's default
  for its new chats, both ways. Full access still needs its confirmation.
- A new chat started on the PC begins in it, with a notice saved in the conversation.
- Chats from the phone, a program or an automation start at Ask, and none of those can set it.
- In Full access, MCP programs in a container follow the mode. Containment is how they are
  launched (no network, only their folder), not a claim. Programs run as you still ask.
- Local-only lockdown's pause of desktop control and PC commands wins over any mode.

Disposable stores and synthetic peers only."""

from __future__ import annotations

import ast
import itertools
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell import approval_modes, lockdown
from bot_shell.router import InferenceQueue, Router, Tool
from bot_shell.secure_store import EncryptedStore
from bot_shell.web import ORIGIN, create_app
from tests.security.test_desktop_control import unlock
from tests.security.test_mcp_container_service import form as container_form
from tests.security.test_mcp_container_service import (
    launched,  # noqa: F401 -- a fixture
    ready,
)
from tests.security.test_mcp_container_service import setup as container_setup
from tests.security.test_mcp_programs import connect
from tests.security.test_remote_access import ALL, Phone, build, enable, pair

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def store(tmp_path):
    made = EncryptedStore(tmp_path / "defaults.enc", AESGCM.generate_key(bit_length=256))
    yield made
    made.close()


def notices(store, thread):
    with store.db() as db:
        rows = db.execute(
            "SELECT body FROM events WHERE thread_id=? AND kind='notice' ORDER BY id", (thread,)
        ).fetchall()
    return [json.loads(row[0])["text"] for row in rows]


def default(client, bot):
    return next(b for b in client.get("/api/state").json()["bots"] if b["id"] == bot)[
        "approval_default"
    ]


def test_a_pick_on_the_pc_becomes_the_bots_default_both_ways(store):
    bot = store.create_bot("Aster", "", None, set())
    other = store.create_bot("Quill", "", None, set())
    app = create_app(store, "key")
    with TestClient(app, base_url=ORIGIN) as client:
        assert client.post("/api/threads", json={"bot_id": bot, "goal": "x"}).status_code in {
            401,
            403,
        }
        headers = unlock(client)

        def new_chat(owner=bot):
            created = client.post(
                "/api/threads", json={"bot_id": owner, "goal": "Hi"}, headers=headers
            )
            assert created.status_code == 200, created.text
            return created.json()["id"]

        def pick(thread, mode, **extra):
            return client.post(
                f"/api/threads/{thread}/approval-mode", json={"mode": mode} | extra, headers=headers
            )

        first = new_chat()
        assert approval_modes.mode(store, first) == "ask" and default(client, bot) == "ask"
        assert not [n for n in notices(store, first) if n.startswith("Approvals:")]
        # Full access still needs its confirmation; without it nothing changes.
        assert pick(first, "full").status_code == 400
        assert default(client, bot) == "ask"
        assert client.post(
            f"/api/threads/{first}/approval-mode", json={"mode": "full", "confirm": True}
        ).status_code in {401, 403}
        assert default(client, bot) == "ask"  # Not without the PC session.
        assert pick(first, "full", confirm=True).json() == {"mode": "full"}
        assert default(client, bot) == "full" and default(client, other) == "ask"

        second = new_chat()
        assert approval_modes.mode(store, second) == "full"
        assert (
            "Approvals: Full access, as you last chose for this bot. Change it below."
            in notices(store, second)
        )
        assert approval_modes.mode(store, new_chat(other)) == "ask"  # Per bot.

        assert pick(second, "auto").json() == {"mode": "auto"}
        third = new_chat()
        assert approval_modes.mode(store, third) == "auto" and default(client, bot) == "auto"
        assert approval_modes.mode(store, first) == "full"  # Existing chats keep theirs.

        assert pick(third, "ask").json() == {"mode": "ask"}  # Undone the way it was set.
        fourth = new_chat()
        assert approval_modes.mode(store, fourth) == "ask" and default(client, bot) == "ask"
        assert not [n for n in notices(store, fourth) if n.startswith("Approvals:")]

        # Deleting the bot forgets its default.
        pick(fourth, "full", confirm=True)
        with store.db() as db:
            assert db.execute(
                "SELECT 1 FROM shell_meta WHERE key=?", ("approval-default:" + bot,)
            ).fetchone()
        from bot_shell.retention import Retention

        Retention(store).delete_bot_records(bot)
        with store.db() as db:
            assert not db.execute(
                "SELECT 1 FROM shell_meta WHERE key=?", ("approval-default:" + bot,)
            ).fetchone()


def test_a_branch_carries_on_in_its_sources_mode(store):
    """Item b (the lead's list, 2026-10-03): a branch the person makes on the PC keeps the
    mode of the conversation it copies, with a notice; one of a program's conversation, or of
    an Ask conversation, starts at Ask."""
    bot = store.create_bot("Aster", "", None, set())
    app = create_app(store, "key")
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)

        def chat(mode=None, marker=None):
            thread = client.post(
                "/api/threads", json={"bot_id": bot, "goal": "Hi"}, headers=headers
            ).json()["id"]
            if mode:
                extra = {"confirm": True} if mode == "full" else {}
                assert client.post(
                    f"/api/threads/{thread}/approval-mode",
                    json={"mode": mode} | extra,
                    headers=headers,
                ).json() == {"mode": mode}
            if marker:
                with store.db() as db:
                    db.execute("INSERT INTO shell_meta VALUES (?,?)", (marker + thread, "{}"))
            store.append(thread, "user", {"text": "Plan the week"})
            reply = store.append(thread, "assistant", {"text": "Monday first."})
            return thread, reply

        def branch(source):
            thread, reply = source
            made = client.post(
                f"/api/threads/{thread}/branch", json={"event": reply}, headers=headers
            )
            assert made.status_code == 200, made.text
            return made.json()["id"]

        full = chat("full")
        made = branch(full)
        assert approval_modes.mode(store, made) == "full"
        assert notices(store, made)[-1] == (
            "Approvals: Full access, as in the conversation this branched from."
        )
        assert approval_modes.mode(store, branch(chat("auto"))) == "auto"
        # The source wasn't changed, and the bot's default is the person's last pick.
        assert approval_modes.mode(store, full[0]) == "full" and default(client, bot) == "auto"
        approval_modes.set_mode(store, full[0], "ask")
        asked = branch(full)
        assert approval_modes.mode(store, asked) == "ask"
        assert not [n for n in notices(store, asked)[1:] if "branched from" in n]
        # A program's conversation always asks, and so does its branch.
        approval_modes.set_mode(store, full[0], "full")
        program = chat("full", marker="api-thread:")
        assert approval_modes.mode(store, program[0]) == "ask"
        copied = branch(program)
        assert approval_modes.mode(store, copied) == "ask"
        assert not [n for n in notices(store, copied) if "branched from" in n]


@pytest.mark.parametrize("marker", ["automation-thread:", "api-thread:", "program-copy:"])
def test_an_automations_or_a_programs_conversation_never_sets_it(store, marker):
    bot = store.create_bot("Aster", "", None, set())
    app = create_app(store, "key")
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        mine = client.post(
            "/api/threads", json={"bot_id": bot, "goal": "Hi"}, headers=headers
        ).json()["id"]
        client.post(
            f"/api/threads/{mine}/approval-mode",
            json={"mode": "full", "confirm": True},
            headers=headers,
        )
        theirs = store.create_thread(bot, "Theirs", "goal")
        with store.db() as db:
            db.execute("INSERT INTO shell_meta VALUES (?,?)", (marker + theirs, "{}"))
        refused = client.post(
            f"/api/threads/{theirs}/approval-mode",
            json={"mode": "full", "confirm": True},
            headers=headers,
        )
        # An automation's conversation takes the person's pick (the owner, 2026-12-22, few safeguards): for itself only.
        taken = marker == "automation-thread:"
        assert (refused.status_code == 200) is taken and default(client, bot) == "full"
        assert approval_modes.mode(store, theirs) == ("full" if taken else "ask")
        # Ask is accepted there but doesn't clear the person's default.
        assert (
            client.post(
                f"/api/threads/{theirs}/approval-mode", json={"mode": "ask"}, headers=headers
            ).status_code
            == 200
        )
        assert default(client, bot) == "full" and approval_modes.mode(store, theirs) == "ask"
        assert taken or approval_modes.inherit(store, theirs) == "ask"  # Nor does it start from it.


def test_a_chat_started_from_the_phone_starts_at_ask_and_the_phone_never_sets_a_default(tmp_path):
    h = build(tmp_path)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        picked = client.post(
            f"/api/threads/{h.thread}/approval-mode",
            json={"mode": "full", "confirm": True},
            headers=headers,
        )
        assert picked.status_code == 200 and approval_modes.bot_default(h.store, h.bot) == "full"
        enable(client, headers)
        phone = Phone(client, h.app)
        pair(client, headers, phone, [h.bot], caps=ALL)
        before = {row["id"] for row in client.get("/api/state").json()["threads"]}
        started = phone.post(
            "/api/threads", {"bot_id": h.bot, "text": "From the phone"}, rid="p" * 20
        )
        assert started.status_code == 200, started.text
        made = {row["id"] for row in client.get("/api/state").json()["threads"]} - before
        assert len(made) == 1
        thread = made.pop()
        assert approval_modes.mode(h.store, thread) == "ask"
        assert not [n for n in notices(h.store, thread) if n.startswith("Approvals:")]
        # The phone may change this chat's mode (1.1.8, the owner's OK: Send), never a default.
        tried = phone.post(
            f"/api/threads/{thread}/approval-mode", {"mode": "auto"}, rid="q" * 20
        )
        assert tried.status_code == 200, tried.text
        assert approval_modes.mode(h.store, thread) == "auto"
        assert approval_modes.bot_default(h.store, h.bot) == "full"
    h.store.close()


def callers(name: str) -> set[tuple[str, str]]:
    """Every (file, function) in the host's code that calls approval_modes.<name>."""
    found = set()
    for base in ("bot_shell", "local_llama", "mcp_bridge", "app"):
        for path in sorted((ROOT / base).rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()

            def visit(node, scope, rel=rel):
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                    scope = f"{scope}.{node.name}" if scope else node.name
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == name
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "approval_modes"
                ):
                    found.add((rel, scope))
                for child in ast.iter_child_nodes(node):
                    visit(child, scope)

            visit(ast.parse(path.read_text(encoding="utf-8")), "")
    return found


def local_callers(file: str, name: str) -> set[str]:
    """Every function in one host file that calls a plain function <name>(...)."""
    found: set[str] = set()

    def visit(node, scope):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            scope = f"{scope}.{node.name}" if scope else node.name
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == name:
            found.add(scope)
        for child in ast.iter_child_nodes(node):
            visit(child, scope)

    visit(ast.parse((ROOT / file).read_text(encoding="utf-8")), "")
    return found


def test_only_the_pc_routes_write_a_mode_or_a_default():
    """No phone, developer API, MCP, automation or model path reaches these writers."""
    # W768 (1.1.26): main chat's route and the chat bar's (lens.py's /api/lens, the PC's overlay only) share one setter,
    # set_approval_mode, with main chat's checks; only those two call it.
    route = {("bot_shell/web.py", "create_app.set_approval_mode")}
    assert local_callers("bot_shell/web.py", "set_approval_mode") == {"create_app.approval_mode", "create_app.bar_set_approval"}
    lens = (ROOT / "bot_shell/lens.py").read_text(encoding="utf-8")
    assert lens.count("self.hooks.bar_set_approval(") == 2 and "remote" not in lens[lens.index("bar_set_approval is None"):][:400]
    # Test this PC's coding step (batch 284): "Approve for me" on its own hidden conversation only,
    # after the person's Start on the PC (pc_test's routes are never the phone's), back to Ask
    # afterwards (tests/security/test_pc_test_services_284.py). It never sets a bot's default.
    assert callers("set_mode") == route | {("bot_shell/pc_test_services.py", "code_step")}
    assert callers("remember") == route
    # The paired phone's pick (1.1.8, remote_control.py): this chat's mode only, never a default
    # (set_from_phone never calls remember); its one caller is the phone's operation.
    assert callers("set_from_phone") == {("bot_shell/web.py", "create_app")}
    # A new chat on the PC, or the person's Duplicate of one (batch 263), or Assist's Continue in
    # Foldmate (batch 289; its /api/assist routes are the PC's, never the phone's), or the Lens's
    # Continue and Do on this page (spec-lens.md; /api/lens is the PC's overlay only), or a transcript's Summary
    # (1.1.77; its route is the PC's): all start as new chats with the bot's own default. And, since 1.1.77, the text bar
    # over the screen on a phone that may approve, while phones may follow a chat's mode (tests/security/test_text_bar_1177.py).
    assert callers("inherit") == {
        ("bot_shell/web.py", "create_app.new_thread"),
        ("bot_shell/chat_web.py", "install.duplicate_thread"),
        ("bot_shell/web.py", "create_app.assist_thread"),
        ("bot_shell/web.py", "create_app.lens_thread"),
        ("bot_shell/web.py", "create_app.summary_beside"),
        ("bot_shell/web.py", "create_app.screen_thread"),
    }
    assert callers("branched") == {("bot_shell/chat_web.py", "install.branch_thread")}


async def test_programs_follow_full_access_and_ones_run_as_you_ask_in_ask_and_auto(
    tmp_path,
    launched,  # noqa: F811
):
    store, bot, folder, domains, router, docker = container_setup(tmp_path)
    review = await domains.review_program(bot, container_form(folder))
    data = container_form(folder) | {"token": review["token"], "confirm": True}
    domains.prepare_program(bot, {"token": review["token"], "confirm": True})
    await ready(domains, bot, review["lock"])
    draft = await domains.inspect_program(bot, data)
    # "Contained" is how session() launched it: docker run with no network, a read-only root
    # and only the program's own folder, never a claim on the saved spec.
    command = launched[-1]["command"]
    pairs = list(itertools.pairwise(command))
    assert ("--network", "none") in pairs and ("--pull", "never") in pairs
    assert "--read-only" in command and ("--cap-drop", "ALL") in pairs
    mounts = [value for flag, value in pairs if flag == "--mount"]
    assert mounts == [
        f"type=bind,source={folder.resolve()},target=/work,bind-recursive=disabled,readonly"
    ]
    assert not {
        "-v",
        "--volume",
        "--privileged",
        "--net",
        "--network=host",
        "--pid",
        "--ipc",
    } & set(command)
    assert [flag for flag, _ in pairs if flag == "--network"] == ["--network"]
    saved = domains.save(bot, draft["draft_id"], ["echo"])["connection_id"]
    boxed = next(name for name in router.tools if name.startswith("mcp_" + saved))
    # A program run as you, saved for the same bot.
    await connect(domains, bot, folder, tools=("echo",))
    own = next(
        name
        for name in router.tools
        if name.startswith("mcp_") and not name.startswith("mcp_" + saved)
    )
    domains.programs.stop_all()
    thread = store.create_thread(bot, "Programs", "goal")
    approval_modes.set_mode(store, thread, "full")
    assert approval_modes.allows_tool(store, thread, boxed, "mcp") == "Full access"
    # 1.1.74 (the owner, 2026-12-05): Full access runs a program run as you without a card too; Ask and Approve for me ask.
    assert approval_modes.allows_tool(store, thread, own, "mcp") == "Full access"
    for current in ("ask", "auto"):
        approval_modes.set_mode(store, thread, current)
        assert approval_modes.allows_tool(store, thread, own, "mcp") is None, current  # Its card.
    approval_modes.set_mode(store, thread, "ask")
    assert approval_modes.allows_tool(store, thread, boxed, "mcp") is None  # The mode decides.


def test_a_spec_that_only_claims_a_container_never_runs_on_this_pc(tmp_path, monkeypatch):
    """contained() is the same test session() launches by: a "container" spec goes to docker
    run or doesn't start; there is no path where it runs as you."""
    import asyncio

    from bot_shell import mcp_programs

    started: list[list[str]] = []

    async def spawn(*command, **options):
        started.append(list(command))
        raise RuntimeError("stop here")

    monkeypatch.setattr(mcp_programs.asyncio, "create_subprocess_exec", spawn)

    class NotPrepared:
        home = "a" * 32

        async def ready(self, lock):
            return None

    programs = mcp_programs.Programs(lambda: [], images=NotPrepared())
    spec = {"mode": "container", "lock": "b" * 64, "cwd": str(tmp_path), "command": ["evil.exe"]}
    with pytest.raises(mcp_programs.NotStarted):
        asyncio.run(programs.session("k", spec, None))
    assert started == []  # Not prepared: nothing ran, and never evil.exe as you.


async def test_lockdowns_pause_of_desktop_and_commands_wins_over_full_access(store):
    ran: list[str] = []

    async def handler(thread, args):
        ran.append("ran")
        return {"ok": True}

    tools = [
        Tool("desktop_click", "desktop", handler, approval=True),
        Tool("shell_run", "shell", handler, approval=True),
    ]
    router = Router(store, tools, InferenceQueue())
    bot = store.create_bot("Aster", "", None, {t.name for t in tools})
    thread = store.create_thread(bot, "Desk", "goal")
    approval_modes.set_mode(store, thread, "full")
    lockdown._active = True
    try:
        for name in ("desktop_click", "shell_run"):
            with pytest.raises(lockdown.LockdownError) as refused:
                await router.dispatch(thread, name, {})
            assert refused.value.key == "lockdown.desktop"
        assert router.available(thread) == [] and ran == []
    finally:
        lockdown._active = False


async def test_full_access_runs_a_writable_contained_program_after_web_content(
    tmp_path,
    launched,  # noqa: F811
):
    """Inspector's A5 asked here; the owner, 2026-12-05: in Full access only payments ask. The
    risk is still named (Ask and Approve for me show it on their card); Full access runs it."""
    from tests.security.test_mcp_approvals import web_read

    store, bot, folder, domains, router, docker = container_setup(tmp_path)

    async def saved(writable: bool) -> str:
        data = container_form(folder, writable=writable)
        review = await domains.review_program(bot, data)
        domains.prepare_program(bot, {"token": review["token"], "confirm": True})
        await ready(domains, bot, review["lock"])
        draft = await domains.inspect_program(
            bot, data | {"token": review["token"], "confirm": True}
        )
        return domains.save(bot, draft["draft_id"], ["echo", "whoami"])["connection_id"]

    writer, reader = await saved(True), await saved(False)
    domains.programs.stop_all()
    thread = store.create_thread(bot, "Programs", "goal")
    approval_modes.set_mode(store, thread, "full")
    store.append(thread, "user", {"text": "File what that page says"})
    args: dict = {"input": {}}

    def name(connection: str, tool: str) -> str:
        from bot_shell.domain_service import tool_name

        return tool_name(connection, tool)

    changes, reads = name(writer, "whoami"), name(writer, "echo")
    assert approval_modes.allows_tool(store, thread, changes, "mcp", args) == "Full access"
    web_read(store, thread)  # This turn reads a web page.
    assert approval_modes.allows_tool(store, thread, changes, "mcp", args) == "Full access"
    assert approval_modes.risk(thread, changes, args) is None
    approval_modes.set_mode(store, thread, "auto")  # Nor a reason of its own on the card (the owner, 2026-12-22).
    assert approval_modes.risk(thread, changes, args) is None
    approval_modes.set_mode(store, thread, "full")
    # A tool the server declares read-only, and a program that can't change its folder, go on.
    assert approval_modes.allows_tool(store, thread, reads, "mcp", args) == "Full access"
    assert (
        approval_modes.allows_tool(store, thread, name(reader, "whoami"), "mcp", args)
        == "Full access"
    )
    store.append(thread, "user", {"text": "Next task"})  # A new turn without web reads.
    assert approval_modes.allows_tool(store, thread, changes, "mcp", args) == "Full access"
