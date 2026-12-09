"""W600 safety (2026-11-02, real 27B checkout runs): the security code the person types at a hand-over
never reaches the model, a list that takes no text takes no Wallet fill, and a fill into a list that
doesn't read back says so.

- Base runs showed the person's CVC in every look after the hand-over, and the model repeated it in its
  reply ("The CVC (737) is entered"). The Wallet never stores a CVC, so no Wallet mask covered it.
- The Wallet's country "US", typed into a country list, picked "United Kingdom"; the fill's result said
  only "verified": false, and the model shipped the order there.
- Told so (the note above), the model still filled the Wallet's "US" into a country list that takes no
  text, and the United Kingdom stayed picked (after-r1-H1). Such a list now takes no fill at all.

The desktop helper is the W4 tests' stub. Nothing reaches UI Automation or the real desktop; the values
are synthetic. Literal texts on purpose: these are what the model reads.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from bot_shell.desktop_service import Desktop, element_line
from bot_shell.store import StateError
from bot_shell.wallet_tools import FILL
from tests.security.test_wallet_tools_w4 import (  # noqa: F401 -- host and nothing_held are fixtures
    CHROME,
    host,
    nothing_held,
    observe,
    send,
    set_mode,
)

CODE = "737"
MASKED = "(hidden: security code)"
LIST_NOTE = (
    "This list doesn't show the Wallet's value: choose the option only if the person named it, "
    "otherwise hand this field over."
)
LIST_REFUSED = (
    "That is a list, and the Wallet fills text fields only, so nothing was filled. Choose the option "
    "yourself only if the person named it; otherwise hand this field over."
)


def field(name: str, value: str = CODE, role: str = "Edit") -> dict:
    return {"role": role, "name": name, "value": value, "rect": [10, 210, 300, 230], "enabled": True,
            "focused": False, "offscreen": False, "password": False, "actions": ["set_text"]}


def test_a_security_code_field_shows_it_has_a_value_never_the_value():
    line = element_line(6, field("Security code (CVC)"), 111, [CHROME])
    assert line == "6. Edit “Security code (CVC)” value=“(hidden: security code)” [set_text]"
    for name in ("CVV", "cvc", "Sicherheitscode", "Card security code"):
        shown = element_line(1, field(name), 111, [CHROME])
        assert CODE not in shown and MASKED in shown
    # Other fields, and an empty code field, read as before.
    assert element_line(1, field("Postal code", "73701"), 111, [CHROME]) == "1. Edit “Postal code” value=“73701” [set_text]"
    assert element_line(1, field("CVC", ""), 111, [CHROME]) == "1. Edit “CVC” [set_text]"
    # A static text that names the code is no field: its own text stays.
    text = field("CVC", "") | {"role": "Text", "actions": []}
    assert element_line(2, text, 111, [CHROME]) == "2. Text “CVC”"


def test_a_read_of_a_security_code_field_never_asks_the_helper(host):  # noqa: F811 -- the fixture
    set_mode(host, "full")
    observe(host)
    host.desktop.observed[host.thread]["elements"][5] = field("Security code")
    read = asyncio.run(host.desktop.read_field(host.thread, {"read": 6}))
    assert (read["shows"], read["text"]) == ("value", MASKED)
    assert host.helper.ops("read_field") == []
    assert CODE not in json.dumps(read)


def test_the_submit_check_leaves_a_security_code_out():
    fields = Desktop.submit_fields(111, [CHROME], [field("CVV"), field("Name on card", "Dana Reyes")])
    assert fields == ["“Name on card”: “Dana Reyes”"]


def test_a_list_fill_that_does_not_read_back_says_so(host):  # noqa: F811 -- the fixture
    """A list that takes text (an editable combo box) whose fill isn't read back."""
    host.helper.site = "shop.example"

    async def unread(request: dict) -> dict:
        if request["op"] == "wallet_fill":
            return {"filled": True, "verified": False, "method": "typed", "page_same": True}
        return await host.helper(request)

    host.desktop.worker = unread
    set_mode(host, "full")
    observe(host)
    host.desktop.observed[host.thread]["elements"][6] = field("Country", "", "ComboBox") | {"actions": ["press", "set_text"]}
    sent = send(host, FILL, {"element": 7, "handle": host.address, "field": "address_country"})
    assert sent["status"] == "returned"
    assert sent["result"]["check"] == LIST_NOTE
    assert "US" not in json.dumps(sent["result"])  # The Wallet's value is never in a result.
    # A text field that took its value, and a list that did, have no note.
    observe(host)
    host.desktop.worker = host.helper
    assert "check" not in send(host, FILL, {"element": 7, "handle": host.address, "field": "address_line1"})["result"]
    observe(host)
    host.desktop.observed[host.thread]["elements"][6] = field("Country", "", "ComboBox") | {"actions": ["press", "set_text"]}
    assert "check" not in send(host, FILL, {"element": 7, "handle": host.address, "field": "address_country"})["result"]


def test_a_list_that_takes_no_text_is_refused_before_anything_is_typed(host):  # noqa: F811 -- the fixture
    host.helper.site = "shop.example"
    set_mode(host, "full")
    observe(host)
    country = field("Country", "", "ComboBox") | {"actions": ["press"]}
    host.desktop.observed[host.thread]["elements"][6] = country
    with pytest.raises(StateError) as info:
        send(host, FILL, {"element": 7, "handle": host.address, "field": "address_country"})
    assert str(info.value) == LIST_REFUSED
    assert host.helper.ops("wallet_fill") == []  # Nothing typed.
    # The same list that takes text still fills.
    observe(host)
    host.desktop.observed[host.thread]["elements"][6] = country | {"actions": ["press", "set_text"]}
    assert send(host, FILL, {"element": 7, "handle": host.address, "field": "address_country"})["status"] == "returned"
    assert len(host.helper.ops("wallet_fill")) == 1
