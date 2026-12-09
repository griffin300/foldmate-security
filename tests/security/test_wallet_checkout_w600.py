"""W600 (the owner, 2026-11-02: checkouts with the Wallet): a fill brings the page back as an action's
look after does, its field shown by its mask; the Wallet's guidance joins the prompt only with its
tools; the browser tip no longer sends what the Wallet holds to the person (1.1.14: it hands a
CAPTCHA over, test_captcha_w600).

The desktop helper is the W4 tests' stub, answering a look too. Nothing reaches UI Automation,
SendInput or the real desktop; the canaries are synthetic and may appear in no result or record.
"""

from __future__ import annotations

import asyncio
import copy

from bot_shell.desktop_service import CHANGED_STEP, SCHEMAS, WALLET_GUIDANCE
from bot_shell.manager import Manager
from bot_shell.wallet_redact import FIELD_MASK
from bot_shell.wallet_tools import FILL, FILL_SCHEMA, LIST_SCHEMA, NEXT_STEP
from tests.security.test_wallet_tools_w4 import (  # noqa: F401 -- host and nothing_held are fixtures
    CHROME,
    USER,
    assert_clean,
    decide,
    fill_args,
    host,
    look_elements,
    nothing_held,
    observe,
    send,
    set_mode,
    stored,
)


class LookingHelper:
    """The W4 stub, which also answers a look of the shop window (as the helper's observe)."""

    def __init__(self, inner) -> None:
        self.inner = inner
        self.looks = 0

    async def __call__(self, request: dict) -> dict:
        if request["op"] == "observe":
            self.looks += 1
            elements = copy.deepcopy(look_elements())
            elements[0]["value"] = self.email  # The page as it is after the fill (the helper reads it).
            return {"windows": [copy.deepcopy(CHROME)], "elements": elements, "target": 111}
        return await self.inner(request)

    email = USER


def test_a_fill_brings_the_page_back_with_the_filled_field_masked(host):  # noqa: F811 -- the fixture
    looking = LookingHelper(host.helper)
    host.desktop.worker = looking
    set_mode(host, "full")
    observe(host)
    host.desktop.grant_session(host.thread)
    sent = send(host, FILL, fill_args(host, element=1, field="username"))
    assert sent["status"] == "returned"
    result = sent["result"]
    assert result["filled"] == "Username for github.com"
    assert result["next_step"] == CHANGED_STEP
    assert looks_after(result) == 1 and looking.looks == 1
    email = next(line for line in result["screen_after"]["elements"] if "“Email”" in line)
    assert email == f"1. Edit “Email” value=“{FIELD_MASK}” [set_text]"
    # The look is the conversation's latest: its numbers are the ones the next step uses.
    assert host.desktop.observed[host.thread]["elements"][0]["name"] == "Email"
    assert USER not in str(result)
    assert_clean(sent, stored(host))


def test_a_filled_field_the_page_emptied_shows_as_empty(host):  # noqa: F811 -- the fixture
    """after-r1-X1: past a sign-in, the shop showed its form again, empty, and every field the Wallet had
    filled still read "(filled from Wallet)", so the 27B took the form for re-filled. An emptied field
    shows as empty; a password field, whose text is never read, keeps its mark."""
    looking = LookingHelper(host.helper)
    host.desktop.worker = looking
    set_mode(host, "full")
    observe(host)
    host.desktop.grant_session(host.thread)
    send(host, FILL, fill_args(host, element=1, field="username"))
    send(host, FILL, fill_args(host, element=2, field="password"))
    looking.email = ""  # The page cleared its form.
    look = asyncio.run(host.desktop.observe(host.thread, {}))["elements"]
    assert look[0] == "1. Edit “Email” [set_text]"
    assert look[1] == f"2. Edit “Password” value=“{FIELD_MASK}” [password field] [set_text]"
    looking.email = "someone@example.test"  # Text typed there since: still shown by its mask only.
    look = asyncio.run(host.desktop.observe(host.thread, {}))["elements"]
    assert look[0] == f"1. Edit “Email” value=“{FIELD_MASK}” [set_text]"


def looks_after(result: dict) -> int:
    return 1 if isinstance(result.get("screen_after"), dict) else 0


def test_without_a_screen_session_a_fill_still_asks_for_a_look(host):  # noqa: F811 -- the fixture
    """Ask every time, no screen-reading session: the person let the conversation fill, not read the
    screen, so the fill reads nothing back."""
    looking = LookingHelper(host.helper)
    host.desktop.worker = looking
    set_mode(host, "ask")
    observe(host)
    asked = send(host, FILL, fill_args(host, element=1, field="username"))
    assert asked["status"] == "approval_required"
    sent = decide(host, asked["call_id"])
    assert sent["status"] == "returned"
    assert "screen_after" not in sent["result"]
    assert sent["result"]["next_step"] == NEXT_STEP
    assert looking.looks == 0
    assert host.desktop.observed.get(host.thread) is None  # Numbers start over from a look.


def test_a_page_that_changed_during_the_fill_gets_no_look(host):  # noqa: F811 -- the fixture
    looking = LookingHelper(host.helper)
    host.desktop.worker = looking
    host.helper.same = False
    set_mode(host, "full")
    observe(host)
    host.desktop.grant_session(host.thread)
    sent = send(host, FILL, fill_args(host, element=1, field="username"))
    assert sent["result"]["page_changed"] is True
    assert "screen_after" not in sent["result"]
    assert looking.looks == 0
    assert host.desktop.observed.get(host.thread) is None


def test_the_wallet_guidance_joins_the_prompt_only_with_the_wallet(host):  # noqa: F811 -- the fixture
    manager = Manager(host.store, host.router)
    desktop = [SCHEMAS["desktop_observe"], SCHEMAS["desktop_press"]]
    assert WALLET_GUIDANCE not in manager.system_prompt(host.thread, desktop)
    prompt = manager.system_prompt(host.thread, [*desktop, LIST_SCHEMA, FILL_SCHEMA])
    assert WALLET_GUIDANCE in prompt
    # The Wallet's tools without desktop control (never offered so) bring no desktop guidance.
    assert WALLET_GUIDANCE not in manager.system_prompt(host.thread, [LIST_SCHEMA, FILL_SCHEMA])
    # It keeps the security code and every card: the CVC is the person's, the purchase is shown.
    assert "security code (CVC)" in WALLET_GUIDANCE and "desktop_hand_over" in WALLET_GUIDANCE
    assert "Foldmate shows the person the purchase" in WALLET_GUIDANCE
    assert len(WALLET_GUIDANCE) < 950  # Small: one paragraph (1.1.14: a failed payment, a bank password).
