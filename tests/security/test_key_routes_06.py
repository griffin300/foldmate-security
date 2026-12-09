"""KEYROUTES (round 06, 2026-10-25): keyboard routes in a look, behind FOLDMATE_KEY_ROUTES=1.

Off, a look reads exactly as it did before the flag existed: the lines below were captured from the
unchanged code. On, a short fixed route is added to a combo box with no select action, to a slider
with no set-text action, and to an element marked scrollable, and nothing else changes: numbering
is the same, and no route names a send, close or delete key. Synthetic elements only: no PC is read
or driven, no helper starts, and no model runs.
"""

from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell import approval_modes, desktop_service
from bot_shell.desktop_service import (
    CLOSING_KEYS,
    KEY_ROUTE_COMBO,
    KEY_ROUTE_SCROLL,
    KEY_ROUTE_SLIDER,
    NAMES,
    SCHEMAS,
    Desktop,
    element_line,
    key_route,
    key_routes,
    look_lines,
)
from bot_shell.router import InferenceQueue, Router
from bot_shell.secure_store import EncryptedStore

ROUTES = (KEY_ROUTE_COMBO, KEY_ROUTE_SLIDER, KEY_ROUTE_SCROLL)


def q(name: str) -> str:
    return f"“{name}”"


def el(role, name, rect, actions=("press",), **extra):
    item = {
        "role": role,
        "name": name,
        "rect": list(rect),
        "enabled": True,
        "focused": False,
        "offscreen": False,
        "password": False,
        "actions": list(actions),
    }
    return item | extra


def fixtures():
    return [
        el("ComboBox", "Quality", [0, 0, 200, 30], (), value="Standard"),
        el("ComboBox", "Font", [0, 40, 200, 70], ("press", "select"), value="Arial"),
        el("ComboBox", "Size", [0, 80, 200, 110], ("press",), value="12"),
        el("ComboBox", "Mode", [0, 120, 200, 150], ("set_text",), value="Auto"),
        el("ComboBox", "Off", [0, 160, 200, 190], (), enabled=False, value="x"),
        el(
            "Slider",
            "Brightness",
            [0, 200, 200, 220],
            (),
            range={"value": 20, "min": 0, "max": 100},
        ),
        el(
            "Slider",
            "Volume",
            [0, 230, 200, 250],
            ("set_text",),
            range={"value": 5, "min": 0, "max": 10},
        ),
        el("Slider", "Bare", [0, 260, 200, 280], ()),
        el(
            "Slider",
            "",
            [0, 290, 200, 310],
            (),
            automation_id="Zoom",
            range={"value": 1, "min": 0, "max": 4},
        ),
        el("List", "Songs", [0, 320, 200, 400], ("scroll",), scroll={"percent": 40}),
        el("ListItem", "Row", [0, 410, 200, 430], ("press",), selected=True),
        el(
            "Document",
            "Notes",
            [0, 440, 400, 600],
            ("set_text", "scroll"),
            value="hello",
            scroll={"percent": 10},
        ),
        el("Text", "Banner", [0, 610, 200, 630], ()),
        el("Button", "Save", [0, 640, 80, 670], ("press",), shortcut="Ctrl+S"),
        el("Edit", "Name", [0, 680, 200, 700], ("set_text",), value="Ann"),
        el("Button", "", [0, 710, 30, 740], ("press",), help="Bold (Ctrl+B)"),
        el("Pane", "Side", [0, 750, 200, 800], (), scroll={"percent": -1}),
        el("Slider", "Hidden", [0, 810, 200, 830], (), expand="expanded", toggle="on"),
    ]


# Captured from the unchanged code (before KEYROUTES): look_lines(fixtures(), None, [], set(), None).
GOLDEN_OFF = [
    f"1. ComboBox {q('Quality')} value={q('Standard')}",
    f"2. ComboBox {q('Font')} value={q('Arial')} [press, select]",
    f"3. ComboBox {q('Size')} value={q('12')} [press]",
    f"4. ComboBox {q('Mode')} value={q('Auto')} [set_text]",
    f"5. ComboBox {q('Off')} value={q('x')} [disabled]",
    f"6. Slider {q('Brightness')} [value 20, 0-100]",
    f"7. Slider {q('Volume')} [value 5, 0-10] [set_text]",
    f"8. Slider {q('Bare')}",
    "9. Slider id=Zoom [value 1, 0-4]",
    f"10. List {q('Songs')} [scroll 40%, more below] [scroll]",
    f"11. ListItem {q('Row')} [selected] [press]",
    f"12. Document {q('Notes')} value={q('hello')} [scroll 10%, more below] [set_text, scroll]",
    f"13. Text {q('Banner')}",
    f"14. Button {q('Save')} [shortcut Ctrl+S] [press]",
    f"15. Edit {q('Name')} value={q('Ann')} [set_text]",
    "16. Button help=Bold (Ctrl+B) [press]",
    f"17. Pane {q('Side')} [scroll unknown]",
    f"18. Slider {q('Hidden')} [on] [expanded]",
]

# Which numbered lines get which route, flag on. Every other line gets none.
ROUTED_ON = {
    1: KEY_ROUTE_COMBO,
    3: KEY_ROUTE_COMBO,
    4: KEY_ROUTE_COMBO,
    5: KEY_ROUTE_COMBO,
    6: KEY_ROUTE_SLIDER,
    8: KEY_ROUTE_SLIDER,
    9: KEY_ROUTE_SLIDER,
    10: KEY_ROUTE_SCROLL,
    12: KEY_ROUTE_SCROLL,
    17: KEY_ROUTE_SCROLL,
    18: KEY_ROUTE_SLIDER,
}


def route_on(line: str):
    return next((route for route in ROUTES if route in line), None)


def strip_routes(line: str) -> str:
    for route in ROUTES:
        line = line.replace(" " + route, "")
    return line


@pytest.fixture
def flag_off(monkeypatch):
    monkeypatch.setenv("FOLDMATE_KEY_ROUTES", "0")


@pytest.fixture
def flag_on(monkeypatch):
    monkeypatch.setenv("FOLDMATE_KEY_ROUTES", "1")


def test_routes_are_on_unless_the_value_is_zero(monkeypatch):
    monkeypatch.delenv("FOLDMATE_KEY_ROUTES", raising=False)
    assert key_routes() is True
    for value in ("1", "true", "yes", "", " 0"):
        monkeypatch.setenv("FOLDMATE_KEY_ROUTES", value)
        assert key_routes() is True, value
    monkeypatch.setenv("FOLDMATE_KEY_ROUTES", "0")
    assert key_routes() is False


def test_flag_off_the_look_is_exactly_as_before(flag_off, monkeypatch):
    lines, matched = look_lines(fixtures(), None, [], set(), None)
    assert lines == GOLDEN_OFF and matched == 18


def test_flag_on_only_adds_routes_and_numbering_stays(flag_off, monkeypatch):
    off, _ = look_lines(fixtures(), None, [], set(), None)
    monkeypatch.setenv("FOLDMATE_KEY_ROUTES", "1")
    on, matched = look_lines(fixtures(), None, [], set(), None)
    assert matched == 18 and len(on) == len(off)
    assert on != off and sum(1 for line in on if route_on(line)) == len(ROUTED_ON)
    assert [strip_routes(line) for line in on] == off  # Nothing else moved or changed.
    assert [line.split(".", 1)[0] for line in on] == [str(n) for n in range(1, 19)]


def test_flag_on_each_route_lands_on_the_right_elements_only(flag_on):
    lines, _ = look_lines(fixtures(), None, [], set(), None)
    routed = {number: route_on(line) for number, line in enumerate(lines, 1)}
    assert {n: r for n, r in routed.items() if r} == ROUTED_ON
    # The Font combo box has a select action: none. The Volume slider has a set-text action: none.
    assert routed[2] is None and routed[7] is None


def test_a_route_needs_its_pattern_gap():
    assert key_route(el("ComboBox", "A", [0, 0, 1, 1], ("press", "select"))) is None
    assert key_route(el("ComboBox", "A", [0, 0, 1, 1], ("press",))) == KEY_ROUTE_COMBO
    assert key_route({"role": "ComboBox", "name": "A"}) == KEY_ROUTE_COMBO  # No actions at all.
    assert key_route(el("Slider", "A", [0, 0, 1, 1], ("set_text",))) is None
    assert key_route(el("Slider", "A", [0, 0, 1, 1], ())) == KEY_ROUTE_SLIDER
    assert key_route(el("List", "A", [0, 0, 1, 1], ("scroll",), scroll={"percent": 5})) == (
        KEY_ROUTE_SCROLL
    )
    assert key_route(el("Button", "A", [0, 0, 1, 1], ("press",))) is None
    assert key_route(el("Edit", "A", [0, 0, 1, 1], ("set_text",), value="x")) is None


def test_no_route_names_a_send_close_or_delete_key():
    forbidden = {key.lower() for key in CLOSING_KEYS} | {"ctrl+enter", "alt+s", "delete"}
    for route in ROUTES:
        text = route.lower()
        assert not any(key in text for key in forbidden), route
        assert "close" not in text and "send" not in text and "delete" not in text, route


def test_the_guidance_and_the_schemas_do_not_mention_routes():
    assert "[keys:" not in desktop_service.GUIDANCE
    assert "[keys:" not in json.dumps(SCHEMAS, sort_keys=True)


def test_a_route_is_only_a_mark_on_an_element_line(flag_on):
    line = element_line(3, el("Slider", "Brightness", [0, 0, 1, 1], ()), None, [])
    assert line == f"3. Slider {q('Brightness')} {KEY_ROUTE_SLIDER}"


# ---- a real observe through the router: the same result with the flag off, a route each on -----
class Screen:
    def __init__(self):
        self.view = {
            "windows": [
                {
                    "hwnd": 333,
                    "pid": 4003,
                    "title": "Preferences",
                    "app": "contoso.exe",
                    "focused": True,
                    "minimized": False,
                    "rect": [0, 0, 400, 600],
                    "owner": 0,
                    "enabled": True,
                }
            ],
            "target": 333,
            "elements": fixtures(),
            "truncated": False,
        }

    async def __call__(self, request):
        if request["op"] == "observe":
            view = json.loads(json.dumps(self.view))
            view["target"] = request.get("hwnd") or view["target"]
            return view
        return {"done": request["op"]}


@pytest.fixture
def desk(tmp_path):
    store = EncryptedStore(tmp_path / "keyroutes.enc", AESGCM.generate_key(bit_length=256))
    desktop = Desktop(store)
    desktop.worker = Screen()
    router = Router(store, [], InferenceQueue())
    router.register_desktop(desktop.tools())
    router.offered = desktop.offers
    bot = store.create_bot("Aster", "", None, set(NAMES))
    thread = store.create_thread(bot, "Desk", "goal")
    store.append(thread, "user", {"text": "Use Preferences"})
    approval_modes.set_mode(store, thread, "full")
    yield store, router, thread
    store.close()


def observe(router, thread) -> dict:
    import asyncio

    feed = asyncio.run(router.dispatch(thread, "desktop_observe", {}))
    result = dict(feed["result"])
    return json.loads(json.dumps(result, sort_keys=True, default=str))


def without_ids(result: dict) -> dict:
    return {key: value for key, value in result.items() if key not in {"call_id", "look"}}


def test_a_real_observe_with_routes_off_is_the_look_from_before(desk, monkeypatch):
    store, router, thread = desk
    monkeypatch.setenv("FOLDMATE_KEY_ROUTES", "0")
    zero = observe(router, thread)
    assert zero["elements"] == GOLDEN_OFF
    monkeypatch.delenv("FOLDMATE_KEY_ROUTES", raising=False)
    unset = observe(router, thread)
    assert [strip_routes(line) for line in unset["elements"]] == GOLDEN_OFF
    assert unset["elements"] != GOLDEN_OFF  # Unset means on.


def test_a_real_observe_with_the_flag_on_adds_only_the_routes(desk, monkeypatch):
    store, router, thread = desk
    monkeypatch.setenv("FOLDMATE_KEY_ROUTES", "1")
    on = observe(router, thread)
    assert [strip_routes(line) for line in on["elements"]] == GOLDEN_OFF
    assert sum(1 for line in on["elements"] if route_on(line)) == len(ROUTED_ON)
    assert on["windows"] == observe(router, thread)["windows"]
