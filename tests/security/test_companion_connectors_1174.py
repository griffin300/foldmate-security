"""COMPANIONMCP (lead, 1.1.74; the owner, 2026-12-05: "Ensure companions can use connectors this MCP is made for that",
then "And I don't want any permission popups in full access on that either"). A companion is a bot like any other to a
connection: an MCP program saved for a companion is offered in its chat, runs there without a card in Full access, and
asks in Ask. Synthetic program and profile; nothing outside the test folder runs."""

from __future__ import annotations

from bot_shell import approval_modes, characters
from tests.security.test_mcp_programs import connect, setup, tool


async def test_a_companion_uses_its_connection_and_full_access_never_asks(tmp_path):
    store, _bot, _thread, folder, domains, router = setup(tmp_path)
    companion = characters.create(store, "Coyote friend", "A friendly companion.", None, set())
    assert characters.voice_of(store, companion) is not None  # A companion, not an ordinary bot.
    await connect(domains, companion, folder, tools=("echo",))
    name = tool(domains, router, "echo").name
    thread = store.create_thread(companion, "Chat", "")
    approval_modes.set_mode(store, thread, "full")
    result = await router.dispatch(thread, name, {"input": {"text": "hi"}})
    assert result["status"] == "returned", result  # Offered in its chat, and no card in Full access.
    approval_modes.set_mode(store, thread, "ask")
    asked = await router.dispatch(thread, name, {"input": {"text": "again"}})
    assert asked["status"] == "approval_required"  # Ask still asks.
    domains.programs.stop_all()
