"""Every display, listed when there's more than one (agentic controls plan, 2026-10-02, item 14):
which windows are on each and which one the screenshot shows. Made-up displays and a mocked
helper; nothing reads this PC's screen."""

from __future__ import annotations

import asyncio
import json

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell import approval_modes
from bot_shell import desktop_worker as worker
from bot_shell.desktop_service import NAMES, Desktop
from bot_shell.router import InferenceQueue, Router
from bot_shell.secure_store import EncryptedStore
from tests.security.test_desktop_control import OBSERVED

TWO = [
    {"rect": [0, 0, 1920, 1080], "primary": True},
    {"rect": [1920, 0, 4480, 1440], "primary": False},
]


def test_two_displays_list_their_windows_and_the_one_in_the_screenshot():
    windows = json.loads(json.dumps(OBSERVED["windows"]))
    windows[1]["rect"] = [2000, 100, 2400, 400]  # Notes, on the second display.
    assert Desktop.screens(TWO, windows, 111) == [
        "1. 1920x1080, main: windows 1 (in the screenshot)",
        "2. 2560x1440: windows 2",
    ]
    windows[1]["minimized"] = True  # Minimised windows are on no display.
    assert Desktop.screens(TWO, windows, 111)[1] == "2. 2560x1440: no windows"


def test_one_display_or_a_garbled_list_adds_nothing():
    windows = OBSERVED["windows"]
    assert Desktop.screens(TWO[:1], windows, 111) is None
    assert Desktop.screens([{"rect": [0, 0, "x", 1]}, None, 7], windows, 111) is None
    assert Desktop.screens("two", windows, 111) is None


def test_the_helper_lists_each_display_once(monkeypatch):
    class Displays:
        def EnumDisplayMonitors(self, dc, clip, visit, data):
            for handle in (11, 22):
                if not visit(handle, None, None, 0):
                    break
            return True

        def GetMonitorInfoW(self, monitor, pointer):
            info = pointer._obj
            left, top, right, bottom = TWO[0 if monitor == 11 else 1]["rect"]
            info.rcMonitor.left, info.rcMonitor.top = left, top
            info.rcMonitor.right, info.rcMonitor.bottom = right, bottom
            info.dwFlags = 1 if monitor == 11 else 0
            return True

    monkeypatch.setattr(worker, "user32", Displays())
    assert worker.monitors() == TWO


@pytest.fixture
def desk(tmp_path):
    store = EncryptedStore(tmp_path / "screens.enc", AESGCM.generate_key(bit_length=256))
    desktop = Desktop(store)
    view = json.loads(json.dumps(OBSERVED)) | {"monitors": TWO}
    view["windows"][1]["rect"] = [2000, 100, 2400, 400]

    async def helper(request):
        return json.loads(json.dumps(view))

    desktop.worker = helper
    router = Router(store, [], InferenceQueue())
    router.register_desktop(desktop.tools())
    bot = store.create_bot("Aster", "", None, set(NAMES))
    thread = store.create_thread(bot, "Desk", "goal")
    approval_modes.set_mode(store, thread, "full")
    yield desktop, router, thread
    store.close()


def test_the_observation_carries_the_display_list(desk):
    desktop, router, thread = desk
    desktop.grant_session(thread)
    seen = asyncio.run(router.dispatch(thread, "desktop_observe", {}))["result"]
    assert seen["monitors"][0].endswith("(in the screenshot)")
    assert seen["monitors"][1] == "2. 2560x1440: windows 2"
