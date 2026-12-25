"""Local-only lockdown's refusals, one test per way off this PC (the lead's list, 2026-10-02):
the model's web tools, the private browser and approving its steps, online connectors and MCP
programs run as you, model/engine/dictation/package downloads (refused before any request, and
stopped mid-transfer), private research for programs, hosted updates, and opening links. Then
a structural check: every network client and docker build or run in the host's code is in a
reviewed list, and each one that can leave this PC checks lockdown itself.

Disposable stores and synthetic peers only; nothing connects anywhere."""

from __future__ import annotations

import ast
import contextlib
import functools
import itertools
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import respx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell import (
    dictation,
    domain_client,
    links,
    lockdown,
    mcp_programs,
    model_hub_client,
    updates,
)
from bot_shell.desktop_service import Desktop
from bot_shell.developer_api import NativeError
from bot_shell.domain_service import Domains
from bot_shell.manager import Manager
from bot_shell.native_api import NativeResearch
from bot_shell.router import InferenceQueue, Router, Tool
from bot_shell.secure_store import EncryptedStore
from bot_shell.web import ORIGIN, create_app
from tests.security import test_runtime_web as engines
from tests.security.test_desktop_control import unlock
from tests.security.test_model_library import CONTENT, review
from tests.security.test_model_library import setup as library_setup

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def lockdown_off():
    lockdown._active = False
    yield
    lockdown._active = False  # Process-wide state: never leak into another test.
    lockdown._listeners.clear()


@pytest.fixture
def store(tmp_path):
    made = EncryptedStore(tmp_path / "egress.enc", AESGCM.generate_key(bit_length=256))
    yield made
    made.close()


@contextlib.contextmanager
def refused(feature):
    with pytest.raises(lockdown.LockdownError) as caught:
        yield
    assert caught.value.key == f"lockdown.{feature}" and caught.value.code == "local_lockdown"
    assert "Local-only lockdown is on" in str(caught.value)


# ---- The model's tools: web research, the private browser, online connectors; PC commands and
# desktop control are paused (the user's choice: they act as the person) ----
async def test_tools_that_leave_this_pc_are_refused_before_they_are_queued(store):
    ran: list[str] = []

    def handler(name):
        async def run(thread, args):
            ran.append(name)
            return {"ok": True}

        return run

    tools = [
        Tool("search_web", "browser", handler("search_web"), approval=False, leaves_machine=True),
        Tool(
            "browser_open", "browser", handler("browser_open"), approval=False, leaves_machine=True
        ),
        Tool("mcp_remote_find", "mcp", handler("mcp_remote_find"), leaves_machine=True),
        Tool("canvas_note", "canvas", handler("canvas_note"), approval=False),
        Tool("desktop_click", "desktop", handler("desktop_click"), approval=False),
        Tool("shell_run", "shell", handler("shell_run"), approval=False),
    ]
    router = Router(store, tools, InferenceQueue())
    bot = store.create_bot("Aster", "", None, {tool.name for tool in tools})
    thread = store.create_thread(bot, "Egress", "goal")
    pending = await router.dispatch(thread, "mcp_remote_find", {})  # Before lockdown: a card.
    assert pending["status"] == "approval_required"
    store.decide(thread, pending["call_id"], approve=True)
    lockdown._active = True
    for name, feature in (
        ("search_web", "web"),
        ("browser_open", "browser"),
        ("mcp_remote_find", "connectors"),
        ("desktop_click", "desktop"),
        ("shell_run", "desktop"),
    ):
        with refused(feature):
            await router.dispatch(thread, name, {})
    with refused("connectors"):  # Approved before lockdown came on: still refused as it runs.
        await router.continue_call(thread, pending["call_id"])
    assert ran == []
    await router.dispatch(thread, "canvas_note", {})  # Work on this PC goes on.
    assert ran == ["canvas_note"]
    assert [tool["name"] for tool in router.available(thread)] == ["canvas_note"]  # Not offered.
    assert await Manager(store, router).web_tools() == []  # The model isn't offered the web.
    lockdown._active = False
    assert len(router.available(thread)) == len(tools)  # All back once it's off.


@respx.mock(assert_all_called=False)
def test_approving_a_private_browser_step_is_refused_and_denying_still_works(store, respx_mock):
    service = respx_mock.route(host="127.0.0.1", port=8088).mock(
        side_effect=AssertionError("the private browser was asked")
    )
    app = create_app(store, "key")
    bot = store.create_bot("Aster", "", None, set())
    thread = store.create_thread(bot, "Browse", "goal")
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        assert client.post("/api/lockdown", json={"on": True}, headers=headers).status_code == 200
        url = f"/api/threads/{thread}/browser-approvals/{'a' * 32}"
        approved = client.post(url, json={"approve": True}, headers=headers).json()
        assert approved["code"] == "local_lockdown" and approved["key"] == "lockdown.browser"
        denied = client.post(url, json={"approve": False}, headers=headers)
        assert denied.status_code >= 400 and denied.json().get("code") != "local_lockdown"
    assert not service.called


async def test_email_is_refused_before_anything_is_queued_or_sent(store):
    """Email (W560): mail_send isn't offered and is refused before it is queued, even when it
    was approved before lockdown came on; the relay refuses Outlook's and Gmail's addresses;
    a draft, which sends nothing, goes on."""
    from bot_shell import mail_accounts, mail_tools

    sent: list[dict] = []

    async def mail_send(thread, kind, mail):
        sent.append(mail)
        return {"sent": True}

    async def mail_fresh(thread, kind):
        return None

    account = {"kind": "outlook", "label": "Outlook", "account": "you@example.com"}
    domains = SimpleNamespace(
        mail_accounts_of=lambda _thread: [account | {"default": True, "state": "ready"}],
        mail_send=mail_send,
        mail_fresh=mail_fresh,
    )
    router = Router(store, [], InferenceQueue())
    router.register_mail(mail_tools.MailTools(store, domains).tools())
    router.offered = lambda _thread, tool: tool.family == "mail"
    bot = store.create_bot("Aster", "", None, set())
    thread = store.create_thread(bot, "Mail", "goal")
    email = {"to": ["sam@example.com"], "subject": "S", "body": "B"}
    pending = await router.dispatch(thread, "mail_send", email)  # Before lockdown: a card.
    store.decide(thread, pending["call_id"], approve=True)
    lockdown._active = True
    assert [tool["name"] for tool in router.available(thread)] == ["mail_draft"]
    with refused("connectors"):
        await router.dispatch(thread, "mail_send", email)
    with refused("connectors"):  # Approved before lockdown came on: still refused as it runs.
        await router.continue_call(thread, pending["call_id"])
    for url in mail_accounts.SEND_URL.values():
        with refused("connectors"):
            await domain_client.graph(
                {"operation": "graph", "method": "POST", "url": url, "bearer": "x" * 16, "json": {}}
            )
    assert sent == []
    drafted = await router.dispatch(thread, "mail_draft", email)
    assert drafted["status"] == "returned" and sent == []


async def test_online_connectors_and_programs_run_as_you_are_refused():
    lockdown._active = True
    with refused("connectors"):
        await domain_client.exchange(False, {"endpoint": "https://mcp.example.com/mcp"})
    with refused("connectors"):  # OAuth sign-in's exchanges, refreshes and revocations.
        await domain_client.oauth({"operation": "get_json", "url": "https://as.example.com/x"})
    with pytest.raises(Exception) as local:  # Anything but a lockdown refusal.
        await domain_client.exchange(True, {})
    assert not isinstance(local.value, lockdown.LockdownError)  # 127.0.0.1 connectors still work.

    class Reached(Exception):
        pass

    checked: list[str] = []

    async def session(_key, spec, _version):
        checked.append(spec["mode"])
        raise Reached

    programs = SimpleNamespace(session=session, stop=lambda key: None)
    domains = SimpleNamespace(programs_enabled=lambda: True, programs=programs)
    discover = {"operation": "discover"}
    with refused("connectors"):
        await Domains.program_operation(domains, "own", {"program": {"mode": "host"}}, discover)
    assert checked == []  # Never started.
    with pytest.raises(Reached):
        await Domains.program_operation(
            domains, "box", {"program": {"mode": "container"}}, discover
        )
    assert checked == ["container"]  # No network in its container: it goes on.


def test_lockdown_stops_programs_run_as_you_and_keeps_contained_ones():
    stopped: list[str] = []
    running = {
        "own": SimpleNamespace(container=None, kill=lambda: stopped.append("own")),
        "box": SimpleNamespace(container="foldmate-mcp-box", kill=lambda: stopped.append("box")),
    }
    programs = mcp_programs.Programs()
    programs.running.update(running)
    programs.stop_uncontained()
    assert stopped == ["own"]
    assert set(programs.running) == {"box"}


# ---- Models, engines, dictation and packages (all through model_hub_client) ----
@respx.mock(assert_all_called=False)
async def test_download_requests_are_refused_before_any_is_sent(respx_mock):
    anything = respx_mock.route().mock(side_effect=AssertionError("a request was sent"))
    lockdown._active = True
    for opened in (model_hub_client.relay, model_hub_client.direct):
        with refused("downloads"):
            async with opened():
                pass
    with refused("downloads"):
        await model_hub_client.lookup({"operation": "search", "query": "qwen"})
    with refused("downloads"):
        await model_hub_client.direct_lookup({"operation": "search", "query": "qwen"})
    with refused("downloads"):
        await model_hub_client.runtime_lookup({"operation": "latest"})
    with refused("downloads"):
        await model_hub_client.direct_runtime_lookup({"operation": "latest"})
    assert not anything.called


@respx.mock(assert_all_called=False)
async def test_lockdown_coming_on_refuses_the_next_request_on_an_open_client(respx_mock):
    capability = {
        "transport": "tor-only",
        "direct_fallback": False,
        "account_used": False,
        "capability": "c" * 40,
        "features": [],
    }
    respx_mock.get(model_hub_client.RELAY + "/admin/model-hub/capability").mock(
        return_value=httpx.Response(200, json=capability)
    )
    metadata = respx_mock.post(model_hub_client.RELAY + "/admin/model-hub/metadata").mock(
        return_value=httpx.Response(200, json={"transport": "tor-only"})
    )
    files = respx_mock.get("https://huggingface.co/api/models").mock(
        return_value=httpx.Response(200, json=[])
    )
    with refused("downloads"):  # Not turned into "the relay couldn't be verified".
        async with model_hub_client.relay() as (client, headers, _features):
            lockdown._active = True
            await client.post(model_hub_client.RELAY + "/admin/model-hub/metadata", headers=headers)
    lockdown._active = False
    with refused("downloads"):
        async with model_hub_client.direct() as client:
            assert (await client.get("https://huggingface.co/api/models")).status_code == 200
            lockdown._active = True
            await client.get("https://huggingface.co/api/models")
    assert not metadata.called and files.call_count == 1


async def test_a_transfer_in_progress_stops_at_its_next_chunk():
    closed: list[bool] = []

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self):
            for chunk in (b"first", b"second", b"third"):
                yield chunk

        async def aclose(self):
            closed.append(True)

    stream = model_hub_client.LockdownStream(Body())
    seen = []
    with refused("downloads"):
        async for chunk in stream:
            seen.append(chunk)
            lockdown._active = True
    await stream.aclose()
    assert seen == [b"first"] and closed == [True]


async def test_a_model_download_is_refused_to_start_and_pauses_when_lockdown_comes_on(
    tmp_path, monkeypatch
):
    library, selected, _, calls = library_setup(tmp_path, monkeypatch)
    draft, choice = await review(library, selected)
    lockdown._active = True
    with refused("downloads"):
        library.install(draft, choice, confirm=True)
    assert not library.identifiers() and not calls  # Not even a paused stub.
    lockdown._active = False

    async def interrupted(data):
        calls.append(data)
        yield CONTENT[:40]
        lockdown._active = True
        lockdown.refuse("downloads")  # What the relay and direct clients do at the next chunk.
        yield CONTENT[40:]

    library.transfer = interrupted
    identifier = library.install(draft, choice, confirm=True)
    await library.tasks[identifier]
    saved = library.read(identifier)
    assert saved["status"] == "paused" and "local-only lockdown is on" in saved["message"]
    assert (library.path(identifier) / "part-000.partial").stat().st_size == 40  # Kept.
    with refused("downloads"):
        library.resume(identifier, confirm=True)
    lockdown._active = False

    async def rest(data):
        calls.append(data)
        yield CONTENT[data["offset"] :]

    library.transfer = rest
    await library.resume(identifier, confirm=True)
    assert library.path(identifier, installed=True).is_dir() and calls[-1]["offset"] == 40


async def test_dictation_installs_are_refused_and_a_stopped_one_says_why(tmp_path):
    async def transfer(request, tor):
        lockdown._active = True
        lockdown.refuse("downloads")
        yield b""

    service = dictation.Dictation(lambda: tmp_path / "dictation", transfer=transfer)
    service.start_install({"model": "base.en"})
    await service.task
    assert service.last_error is not None and "Local-only lockdown is on" in service.last_error.text
    with refused("downloads"):
        service.start_install({"model": "base.en"})


async def test_engine_checks_and_installs_are_refused_and_automatic_checks_skip(
    tmp_path, monkeypatch
):
    app, *_ = engines.fixture(tmp_path, monkeypatch)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as client,
    ):
        headers = await engines.unlock(client)
        on = await client.post("/api/lockdown", json={"on": True}, headers=headers)
        assert on.json()["local_lockdown"] is True
        quiet = await client.post("/api/runtimes/check", json={"automatic": True}, headers=headers)
        assert quiet.status_code == 200 and "outcome" not in quiet.json()
        for path, data in (
            ("check", {"confirm_network": True}),
            ("install", {"confirm_install": True, "offer_id": "x" * 16}),
            ("prism/install", {"confirm_install": True, "backend": "vulkan"}),
            ("strata/install", {"confirm_install": True}),  # The big model engine (T003).
            ("strata/mtp/install", {"confirm_install": True}),  # Its draft layer (MTP).
            ("strata/engines/install", {"confirm_install": True, "families": ["main"]}),  # A model's engines (1.1.77).
            ("strata/arrival", {"action": "go"}),  # "Download now" on Strata's own download.
        ):
            answer = await client.post("/api/runtimes/" + path, json=data, headers=headers)
            body = answer.json()
            assert body["code"] == "local_lockdown" and body["key"] == "lockdown.downloads"


# ---- Private research for programs (the developer API) ----
async def test_private_research_for_programs_is_refused_and_not_counted():
    def session():
        raise AssertionError("searched")

    research = NativeResearch(allowed=lambda: True, session=session)
    lockdown._active = True
    with pytest.raises(NativeError) as caught:
        await research.research({"query": "weather"})
    assert caught.value.status == 403 and caught.value.code == "local_lockdown"
    assert "Local-only lockdown is on" in str(caught.value) and research.used() == 0


# ---- Foldmate's own updates ----
async def test_hosted_updates_are_refused_and_a_folder_channel_is_not(tmp_path, monkeypatch):
    lockdown._active = True
    with refused("updates"):
        updates.transport_for({"kind": "hosted"})
    with refused("updates"):  # The GitHub channel through the Tor relay (batch 322).
        updates.transport_for({"kind": "relay"})
    with refused("updates"):  # The GitHub channel straight over HTTPS (batch 333).
        updates.transport_for({"kind": "direct"})
    with refused("updates"):  # Even a transport made before lockdown came on.
        updates.DirectTransport(client=lambda: pytest.fail("connected")).client()
    folder = updates.transport_for({"kind": "folder", "folder": str(tmp_path)})
    assert isinstance(folder, updates.FolderTransport)  # A release folder on this PC.
    monkeypatch.setattr(updates, "load_channel", lambda root: {"kind": "hosted"})
    updater = SimpleNamespace(
        manifest={"package": {"name": "foldmate-update.zip", "size": 1}},
        signed=(b"manifest", b"signature"),
        state={"state": "available"},
        root=tmp_path,
        home=tmp_path / "home",
        unwanted=lambda: False,  # 1.1.77: it is still an update of the kind the person wants.
    )
    with refused("updates"):
        await updates.Updater.download(updater)
    assert updater.state == {"state": "available"}  # Never left "downloading".


# ---- Opening links in the person's normal browser ----
def test_links_do_not_open_in_the_browser_from_a_reply_or_desktop_control(store, monkeypatch):
    monkeypatch.setattr(links.os, "startfile", lambda *_: pytest.fail("opened"), raising=False)
    lockdown._active = True
    with refused("links"):
        links.open_in_browser("https://example.com/")
    with refused("links"):  # Checked before it's queued, and again as it runs.
        Desktop(store).validate("thread", "desktop_open_url", {"url": "https://example.com/"})


# ---- Turning it on: one failing step never leaves the others running (Inspector's S1) ----
async def test_one_failing_step_never_leaves_the_others_running(tmp_path, monkeypatch):
    from bot_shell import remote_web
    from tests.security.test_private_link_listener import FakeLink
    from tests.security.test_private_link_wiring import host, recording_gateway

    gateway, stopped = recording_gateway()
    app, made = host(tmp_path, FakeLink(), gateway=gateway)

    async def stuck(app):
        raise RuntimeError("Tor didn't stop")

    async with app.router.lifespan_context(app):
        monkeypatch.setattr(remote_web, "stop_private_link", stuck)
        view = await lockdown.change(made, True)
        monkeypatch.undo()  # The host's own shutdown stops the link as usual.
        assert view["local_lockdown"] is True and lockdown.active()
        assert stopped  # The Tailscale gateway stopped all the same.
        assert any("Tor didn't stop" in problem for problem in view["problems"])
    made.close()


# ---- The model is told web search isn't possible (Inspector's S4) ----
def test_under_lockdown_the_model_is_told_web_search_isnt_possible(store):
    import json

    from bot_shell import history

    asked = json.dumps({"text": "Search the web for the weather in Oslo"})
    deep = json.dumps({"text": "The weather in Oslo", "research": "deep"})
    assert history.SEARCH_ASKED_NOTE in history.event_text("user", asked, newest=True)
    assert history.LOCKDOWN_NOTE not in history.event_text("user", asked, newest=True)
    lockdown._active = True
    for raw in (asked, deep):
        text = history.event_text("user", raw, newest=True)
        assert history.SEARCH_OFF_NOTE in text and history.SEARCH_ASKED_NOTE not in text
        assert history.LOCKDOWN_NOTE in text
        # The person's own words (OpenCode's task, the goal check) never carry it.
        assert history.LOCKDOWN_NOTE not in history.event_text(
            "user", raw, newest=True, notes=False
        )
    plain = history.event_text("user", json.dumps({"text": "Hi"}), newest=True)
    assert plain == "Hi\n\n" + history.LOCKDOWN_NOTE  # Every newest message, not only a search.
    assert "answer from what you know" in history.SEARCH_OFF_NOTE
    assert "answer the rest from what you know" in history.LOCKDOWN_NOTE


# ---- The cached prompt survives a toggle (the lead's speed item, 2026-10-03) ----
def test_switching_lockdown_changes_only_the_newest_user_message(store):
    """The system prompt and every older message stay byte-identical, so llama-server reuses
    its cached prompt up to the newest message. (A bot with web, browser, connector, desktop
    or command tools still sees its tool list change: those aren't offered under lockdown.)"""
    from bot_shell import context, history

    router = Router(store, history.tools(store), InferenceQueue())
    manager = Manager(store, router)
    bot = store.create_bot("Aster", "", None, set(history.NAMES))
    thread = store.create_thread(bot, "Weather", "goal")
    for kind, text in [
        ("user", "Search the web for the weather in Oslo"),
        ("assistant", "It's 4 degrees and cloudy [1]."),
        ("user", "And tomorrow?"),
    ]:
        store.append(thread, kind, {"text": text})

    def seen():
        items, _ = context.entries(store, thread)
        return manager.system_prompt(thread, []), [item.text for item in items]

    system_off, off = seen()
    lockdown._active = True
    system_on, on = seen()
    assert system_on == system_off
    assert on[:-1] == off[:-1]  # The older search request keeps its usual note.
    assert history.SEARCH_ASKED_NOTE in on[0] and history.LOCKDOWN_NOTE not in on[0]
    assert on[-1] == "And tomorrow?\n\n" + history.LOCKDOWN_NOTE and off[-1] == "And tomorrow?"


# ---- Structural: every network client and docker build or run is reviewed ----
LOCKDOWN = "lockdown"
CLIENTS = {
    # Cloud models (cloud_transport.py): Direct to a public https provider, or the loopback
    # relay to the private web service (Tor); both refuse under lockdown, also per chunk.
    ("bot_shell/cloud_transport.py", "direct_client"): LOCKDOWN,
    ("bot_shell/cloud_transport.py", "relay_client"): LOCKDOWN,
    # GOALCHECK (1.1.77): one more request to the model gateway's own app, inside this process (no socket).
    ("bot_shell/code_goal_check.py", "ask"): "in process: the model gateway's app, which sends it as any step's request",
    # OpenCode Zen's tunnel (zen_tunnel.py, phase 1): one plain TCP connection to a checked public
    # address of opencode.ai:443 (TLS stays end to end). Lockdown is checked before it resolves and
    # before it connects; turning lockdown on closes its sockets (Tunnel._on_lockdown).
    ("bot_shell/zen_tunnel.py", "connect_direct"): LOCKDOWN,
    ("bot_shell/cli.py", "web_status"): "loopback: the private web service's health",
    ("bot_shell/cli.py", "developer"): "loopback: the Developer API, with the person's key",
    ("bot_shell/research_route.py", "direct_available"): "loopback: the web service's health",
    ("bot_shell/native_web.py", "NativeWeb.healthy"): "loopback: the native web service's health (NATIVEWEB)",
    ("bot_shell/native_web.py", "NativeWeb.keep_tor"): "loopback: tells the native web service that private search was turned on or off",
    ("bot_shell/native_web.py", "NativeWeb.tor_view"): "loopback: how far the native web service's Tor is",
    # PLANSEARCH (1.1.77): the plan's searches left, from Foldmate's own server; lockdown is checked first.
    ("bot_shell/own_search.py", "Own.premium"): LOCKDOWN,
    ("bot_shell/native_web.py", "free_port"): "loopback: a bind test on 127.0.0.1:0 for the native web service's ports",
    ("bot_shell/native_web.py", "service_port"): "loopback: a bind test: whether its own port is free",
    ("bot_shell/desktop_install.py", "Installation.stopped"): "loopback: a bind test",
    ("bot_shell/models_folder.py", "own_address"): "a bind test: whether an IP address is one of this PC's own; nothing is sent",
    # 1.1.37 (c3-tts): the speech-only llama-server, on 127.0.0.1 only (tts_server.py).
    ("bot_shell/tts_server.py", "free_port"): "loopback: a bind test on 127.0.0.1:0 for the speech server's port",
    ("bot_shell/dexter_worker.py", "free_port"): "loopback: a bind test on 127.0.0.1:0 for Dexter's keyed server",
    # POINTER STUDENT (1.1.77 dev): our pointer model's llama-server, on 127.0.0.1 only (student_host.py).
    ("bot_shell/student_host.py", "free_port"): "loopback: a bind test on 127.0.0.1:0 for the pointer student's server",
    ("bot_shell/student_host.py", "healthy"): "loopback: the pointer student's llama-server /health on 127.0.0.1",
    ("bot_shell/student_pointer.py", "ask"): "loopback: the pointer student's llama-server; any URL but http://127.0.0.1:<port> is refused first",
    ("bot_shell/tts_server.py", "default_health"): "loopback: the speech server's /health on 127.0.0.1",
    ("bot_shell/tts_server.py", "post_tts"): "loopback: the speech server; any URL but http://127.0.0.1:<port> is refused first",
    # ComfyUI (W649): the person's own ComfyUI on 127.0.0.1 only (plain HTTP; redirects refused, no proxy).
    ("bot_shell/imagine_comfy.py", "Client.call"): "loopback: the person's ComfyUI on 127.0.0.1 only",
    # Imagine's stdio launcher for outside agents (W657): forwards a client's messages, with its
    # token, to the agents listener on 127.0.0.1 only (imagine_mcp_stdio.target refuses anything else).
    ("bot_shell/imagine_mcp_stdio.py", "forward"): "loopback: the Imagine agents listener",
    ("bot_shell/developer_api.py", "DeveloperApi._start"): "loopback: the developer API listener",
    # PREVIEW (1.1.71, reviewed by the lead 2026-12-04 in the bug hunt): the Code tab preview's own browser's DevTools on
    # 127.0.0.1 (no proxy); the bridge refuses the preview under lockdown before a browser starts (code_preview WORDS lockdown).
    ("bot_shell/code_preview.py", "page_socket"): "loopback: the preview browser's DevTools on 127.0.0.1",
    # The phone gateway's own listening socket (W623, reviewed by the lead 2026-11-04): it only listens,
    # with an exclusive port; its one caller (Gateway, remote_access.py) binds 127.0.0.1.
    ("bot_shell/remote_access.py", "exclusive"): "loopback: the phone gateway's own listener",
    # The opt-in embedding server (batch 262): llama-server on 127.0.0.1, its own key.
    ("bot_shell/developer_api.py", "DeveloperApi.__init__"): "loopback: the embedding and decision servers",
    ("local_llama/embeddings.py", "EmbeddingServer.wait_ready"): "loopback: its readiness",
    ("local_llama/embeddings.py", "free_port"): "loopback: a bind test for its port",
    ("bot_shell/embeddings_service.py", "Embeddings.embed"): "loopback: vectors for documents",
    # The opt-in decision model (round 06): llama-server on 127.0.0.1, its own key; its answers go
    # through developer_api's decision_client, loopback too.
    ("local_llama/decisions.py", "DecisionServer.wait_ready"): "loopback: its readiness",
    # The engine distro's pinned packages, from Debian's onion mirror through Foldmate's own Tor;
    # refuses under lockdown before it starts and at every chunk.
    ("bot_shell/engine_build.py", "download.fresh"): LOCKDOWN,
    ("bot_shell/vc_fetch.py", "fetch"): LOCKDOWN,  # Microsoft's runtime, from Microsoft, at the person's click (1.1.77).
    # Foldmate's own updates straight from its GitHub releases over HTTPS (the user's choice,
    # batch 333); refuses under lockdown before it connects and at every chunk.
    ("bot_shell/updates.py", "DirectTransport.client"): LOCKDOWN,
    # One sign-in's callback (127.0.0.1); the sign-in itself refuses under lockdown first.
    ("bot_shell/domain_oauth.py", "Callback.start"): "loopback: a sign-in's callback listener",
    ("bot_shell/engine_service.py", "port_taken"): "loopback: is Windows' 8088 already answering",
    ("bot_shell/isolated_coder.py", "WorkerChannel.__call__"): "loopback: the model gateway",
    ("bot_shell/launch.py", "asked"): "loopback: the app's own health",
    # The update card watches the app's own /health while it restarts (W554, http.client).
    ("bot_shell/update_card.py", "host_health"): "loopback: the app's own health",
    # Explorer's Foldmate menu (batch 289): one file's path to the app's own host.
    ("bot_shell/assist_shell.py", "explorer_main"): "loopback: the app's own host",
    ("bot_shell/loopback_http.py", "client"): "loopback: Foldmate's own services",
    # The same, for the model server only: a request it dropped before answering goes once more.
    ("bot_shell/loopback_http.py", "model_client"): "loopback: llama-server",
    ("bot_shell/model_controls.py", "ModelControls._read_status"): "loopback: llama-server",
    ("bot_shell/model_gateway.py", "ModelGateway.start"): "loopback: the gateway's listener",
    # Foldmate's Blender connector (1.1.60): calls to Foldmate Bridge, the add-on on this PC; 127.0.0.1 only.
    ("bot_shell/blender_bridge.py", "call"): "loopback: Blender's Foldmate Bridge on this PC",
    # A free loopback port for a new pairing: a bind test, no connection.
    ("bot_shell/blender_bridge.py", "_free_loopback_port"): "loopback: a bind test for the pairing's port",
    # Test this PC's model matrix (batch 284, pc_test_models.py), its own sealed process: the
    # llama-server it starts on 127.0.0.1 with a throwaway key, a bind test for its port, and
    # the seal's self-test (every other address is refused, which it proves first).
    ("bot_shell/pc_test_models.py", "complete"): "loopback: its own llama-server",
    ("bot_shell/pc_test_models.py", "model_server"): "loopback: its own llama-server",
    ("bot_shell/pc_test_models.py", "free_port"): "loopback: a bind test for its port",
    (
        "bot_shell/pc_test_models.py",
        "Redirect.__init__",
    ): "loopback: the app path's model calls, to its own llama-server",
    ("bot_shell/pc_test_models.py", "self_test"): "the seal's self-test: refused by design",
    ("bot_shell/pc_test_models.py", "self_test.both"): "the seal's self-test: refused by design",
    ("bot_shell/model_hub_client.py", "relay"): LOCKDOWN,
    ("bot_shell/model_hub_client.py", "direct"): LOCKDOWN,
    ("bot_shell/private_link.py", "Control.connect"): "loopback: Tor's control port",
    # The same Wi-Fi link (W543): its LAN listener refuses under lockdown itself; its forward goes
    # to the private link's own loopback listener.
    ("bot_shell/lan_link.py", "listening"): LOCKDOWN,
    ("bot_shell/lan_link.py", "LanLink._forward"): "loopback: the private link's own listener",
    # The Foldmate account (ACCOUNTS, 1.1.77): its server refuses here; none is chosen in a shipped build.
    ("bot_shell/foldmate_account.py", "Session._ask"): LOCKDOWN,
    ("bot_shell/cloud_credits.py", "loopback"): "loopback: in development only, an account server on this PC (foldmate_account.DEVELOPMENT); LOCKDOWN too",
    # The account relay (RELAY, 1.1.59): its WebSockets to the person's relay host refuse under lockdown
    # themselves (and no host is set by default); its forward goes to the private link's own listener.
    ("bot_shell/relay_link.py", "RelayLink._dial"): LOCKDOWN,
    ("bot_shell/relay_link.py", "RelayLink._forward"): "loopback: the private link's own listener",
    ("bot_shell/startup.py", "web_health"): "loopback: the private web service's health",
    # MONITOR (1.1.74; reviewed 2026-12-05): the System monitor reads Strata's own GET /metrics on 127.0.0.1 with the key
    # Strata was started with (no proxy, no redirects, a short timeout); nothing is sent but that request.
    ("bot_shell/system_monitor.py", "fetch_strata_metrics"): "loopback: Strata's /metrics for the System monitor",
    ("bot_shell/tor_bundle.py", "fetch"): LOCKDOWN,
    ("bot_shell/web.py", "create_app.browser_review"): "loopback: a pending step, read only",
    ("bot_shell/web.py", "create_app.browser_decide"): LOCKDOWN,
    # WALLETBROWSER (1.1.74; reviewed 2026-12-05): a Wallet fill the Wallet can't make is denied on the private browser's
    # own admin channel at 127.0.0.1:8088 only (no proxy, no redirects); unanswered, it expires on its own.
    ("bot_shell/web.py", "create_app.browser_refuse_wallet"): "loopback: the private browser's deny on 127.0.0.1:8088",
    ("local_llama/runtime.py", "http_client"): "loopback: llama-server",
    ("local_llama/runtime.py", "check_port"): "loopback: a port check",
    ("local_llama/runtime.py", "gone"): "loopback: whether the model server still has its engine",
    ("local_llama/runtime.py", "check_private_web"): "loopback: the private web service",
    ("mcp_bridge/browser_smoke_test.py", "smoke"): "loopback: a developer smoke test",
    # The private web service (stopped in lockdown); its callers refuse first (router, research).
    ("mcp_bridge/llama_stdio.py", "private_session"): "loopback: the private web service",
}
# What opens something in the person's own browser or shell (Inspector's M1).
OPENERS = {
    ("bot_shell/links.py", "open_in_browser"): LOCKDOWN,
    # Desktop control's helper process: its caller (desktop_service, the desktop family)
    # is refused under lockdown before anything reaches it.
    ("bot_shell/desktop_worker.py", "open_url"): "desktop helper",
    ("bot_shell/desktop_worker.py", "start_app"): "desktop helper",
    ("bot_shell/desktop_worker.py", "open_settings"): "desktop helper",  # Windows Settings' own link (SETTINGSOPEN).
    ("bot_shell/desktop_worker.py", "open_path"): "desktop helper",
    # The person's own click in the setup window, before Foldmate runs.
    ("bot_shell/desktop_setup.py", "main"): "the person's click in setup",
    # A Mac's `open` (seen since batch 299): the browser's caller, open_in_browser, refuses
    # under lockdown before run_open is reached; Show in folder opens Finder at a local file.
    ("bot_shell/links.py", "run_open"): "its caller open_in_browser refuses under lockdown",
    ("bot_shell/model_controls.py", "run_reveal"): "Finder at a local model file: a click",
}
DOCKER = {
    ("bot_shell/analysis_tools.py", "AnalysisTools._build"): "offline",
    ("bot_shell/code_checkers.py", "CodeCheckers._build"): "offline",
    ("bot_shell/isolated_coder.py", "container_command"): "offline",
    ("bot_shell/mcp_packages.py", "Images._build"): "offline",
    ("bot_shell/mcp_packages.py", "container_command"): "offline",
    # Docker Desktop's engine on this PC: OpenCode and contained programs (no network) need it.
    ("bot_shell/startup.py", "Startup.start_docker"): "local",
    ("bot_shell/startup.py", "Startup.start_web"): LOCKDOWN,
    ("bot_shell/startup.py", "Startup.prepare_coder"): LOCKDOWN,
    # Moving the web service to Foldmate's engine (engine_migrate): the data's copy reads the
    # volume with no network and never pulls; Docker's stack starts again only off lockdown.
    ("bot_shell/engine_migrate.py", "Migration.copy"): "offline",
    ("bot_shell/engine_migrate.py", "Migration.stats"): "offline",
    # `podman start` of a container `podman create` made from a run engine_grammar.parse_run
    # held to --network none and --pull never (an MCP server with variables).
    ("bot_shell/container_engine.py", "FoldmateEngine.contained"): "contained by the grammar",
    ("bot_shell/engine_migrate.py", "Migration.put_back"): LOCKDOWN,
    ("bot_shell/engine_migrate.py", "Migration.back"): LOCKDOWN,
    # Batch 530: `podman pull docker-archive:<PAYLOAD_ROOT>/<role>.tar`, the installer's own archive
    # from its read-only mount (no registry, no network: the transport is a local file), in place
    # of `podman load` from stdin. Offline by design: an import under lockdown still works.
    ("bot_shell/engine_offline.py", "Offline.load"): "a payload archive, read in place",
    # 1.1.77: `podman pull dir:<PAYLOAD_ROOT>/<role>`, an update's image as a local folder on a read-only mount (no
    # registry). Its download refuses under lockdown; turning lockdown on stops a load (Startup.cancel_services).
    ("bot_shell/engine_update.py", "EngineUpdate.pull"): "an update's image folder, read in place",
}
NETWORK = {
    "httpx.Client",
    "httpx.AsyncClient",
    "httpx.HTTPTransport",
    "httpx.AsyncHTTPTransport",
    # The MCP SDK's HTTP client (SDK 2.x, mcp_bridge/llama_stdio.py), imported as httpx2.
    "httpx2.Client",
    "httpx2.AsyncClient",
    "httpx2.HTTPTransport",
    "httpx2.AsyncHTTPTransport",
    "urllib.request.urlopen",
    "urllib.request.Request",
    "socket.socket",
    "socket.create_connection",
    "asyncio.open_connection",
    "websockets.connect",
    # The standard library's HTTP client (W616: the launcher's look at /health uses it).
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
}
VERBS = {"build", "run", "create", "pull", "up", "start"}
OPENS = {"webbrowser.open", "webbrowser.open_new", "webbrowser.open_new_tab", "os.startfile"}
# Programs that open things in the person's own apps, however they're started: a Mac's `open`
# and Linux's `xdg-open` as a command list's first word (batch 299).
OPEN_PROGRAMS = {"open", "/usr/bin/open", "xdg-open", "/usr/bin/xdg-open"}


def opens_program(node: ast.Call) -> bool:
    first = node.args[0] if node.args else None
    return (
        isinstance(first, ast.List | ast.Tuple)
        and bool(first.elts)
        and isinstance(first.elts[0], ast.Constant)
        and first.elts[0].value in OPEN_PROGRAMS
    )


def dotted(node: ast.AST) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return ".".join([node.id, *reversed(parts)])
    return None


def engine_command(func: ast.AST) -> bool:
    """A container engine's command line (bot_shell/container_engine.py): ``engine.command(...)``,
    ``container_engine.current(...).command(...)``, or Podman's own words through any
    ``….podman(...)`` (FoldmateEngine's, or a caller's helper such as engine_migrate's)."""
    return isinstance(func, ast.Attribute) and (
        func.attr == "podman"
        or (func.attr == "command" and "engine" in ast.unparse(func.value).lower())
    )


def docker_words(node: ast.AST) -> list[str] | None:
    """The literal words of a docker command: a docker_cli(...) call, an engine's command(...),
    or a list or tuple that starts with the docker program."""
    if isinstance(node, ast.Call) and (
        "docker" in (dotted(node.func) or "").lower() or engine_command(node.func)
    ):
        items = node.args
    elif isinstance(node, ast.List | ast.Tuple) and node.elts:
        if "docker" not in ast.unparse(node.elts[0]).lower():
            return None
        items = node.elts
    else:
        return None
    words = [i.value for i in items if isinstance(i, ast.Constant) and isinstance(i.value, str)]
    if words[:1] in (["volume"], ["network"]):
        return None  # `volume create`, `network create`: no container runs.
    return words if set(words) & VERBS else None


@functools.cache  # Parsing every host file takes tens of seconds; each case reads the same result.
def sites():
    """{(file, function): [(kind, source of that function, docker words)]} for the host's code."""
    found: dict[tuple[str, str], list[tuple[str, str, list[str]]]] = {}
    # Not sdk/: the SDK runs inside a person's own programs, not in Foldmate (Inspector's B1).
    for base in ("bot_shell", "local_llama", "mcp_bridge"):
        for path in sorted((ROOT / base).rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            rel = path.relative_to(ROOT).as_posix()

            def visit(node, scope, function, rel=rel, text=text):
                name = scope
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                    name = f"{scope}.{node.name}" if scope else node.name
                    if not isinstance(node, ast.ClassDef):
                        function = ast.get_source_segment(text, node) or ""
                if isinstance(node, ast.Call) and dotted(node.func) in NETWORK:
                    found.setdefault((rel, name), []).append(("client", function, []))
                called = dotted(node.func) if isinstance(node, ast.Call) else None
                if called and (called in OPENS or called.endswith(".ShellExecuteW")):
                    found.setdefault((rel, name), []).append(("opener", function, []))
                elif isinstance(node, ast.Call) and opens_program(node):
                    found.setdefault((rel, name), []).append(("opener", function, []))
                words = docker_words(node)
                if words is not None:
                    found.setdefault((rel, name), []).append(("docker", function, words))
                for child in ast.iter_child_nodes(node):
                    visit(child, name, function)

            visit(ast.parse(text), "", "")
    return found


def offline(words: list[str]) -> bool:
    pairs = set(itertools.pairwise(words))
    no_pull = "--pull=false" in words or ("--pull", "never") in pairs
    return ("--network", "none") in pairs and no_pull


def test_every_network_client_and_docker_command_is_reviewed():
    found = sites()
    clients = {key for key, items in found.items() if any(k == "client" for k, _, _ in items)}
    docker = {key for key, items in found.items() if any(k == "docker" for k, _, _ in items)}
    assert clients == set(CLIENTS), "Review new network clients for lockdown (CLIENTS above)"
    assert docker == set(DOCKER), "Review new docker builds or runs for lockdown (DOCKER above)"
    openers = {key for key, items in found.items() if any(k == "opener" for k, _, _ in items)}
    assert openers == set(OPENERS), "Review new browser or shell openers (OPENERS above)"


@pytest.mark.parametrize(
    "key",
    [key for key, reason in {**CLIENTS, **DOCKER, **OPENERS}.items() if reason == LOCKDOWN],
    ids="::".join,
)
def test_each_way_off_this_pc_checks_lockdown_itself(key):
    for _kind, function, _words in sites()[key]:
        assert "lockdown.refuse(" in function or "lockdown.active()" in function, key


@pytest.mark.parametrize(
    "key", [key for key, reason in DOCKER.items() if reason == "offline"], ids="::".join
)
def test_offline_docker_commands_have_no_network_and_never_pull(key):
    for kind, _function, words in sites()[key]:
        if kind == "docker":
            assert offline(words), (key, words)


def test_foldmate_engines_own_podman_calls_are_scanned_too():
    """FoldmateEngine.podman (phase 6a's name for its Podman-native argv) is a docker command
    to this scanner, as ``engine.command`` is: a pull or build through it can't go unreviewed.
    So is a caller's own ``….podman`` helper (engine_migrate's; Inspector's review of 202)."""
    for source in (
        'engine.podman("pull", "x")',
        'container_engine.FoldmateEngine().podman("build", "-", namespace="build")',
        'container_engine.current(DOCKER).command("run", "x")',
        'self.podman("run", "--rm", "x")',
    ):
        assert docker_words(ast.parse(source).body[0].value), source
    for source in (
        'helper.command("pull", "x")',  # Not an engine's.
        'self.podman("volume", "create", "x")',  # No container runs.
        'self.podman("network", "create", "x")',
    ):
        assert docker_words(ast.parse(source).body[0].value) is None, source
