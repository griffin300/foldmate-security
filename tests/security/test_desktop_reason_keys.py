"""The desktop's Full-access reasons in the person's language (note 4 of Inspector's A6 review,
2026-10-03): each reason the high-risk check gives carries its catalog key (i18n.text), its
English stays the card's detail and the fallback, and every language's file covers every one. Since 1.1.77 (the owner,
2026-12-22: few safeguards) there are far fewer: none for a kind of window, none for closing, agreeing or installing.
Mocked helper: nothing reaches this PC's screen or input."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from bot_shell import approval_modes, desktop_service, i18n
from bot_shell.desktop_service import BUTTON_RISKS
from bot_shell.desktop_worker import hidden_window, system_window
from tests.security.test_desktop_high_risk import button, desk, observed  # noqa: F401 -- fixture

ROOT = Path(__file__).resolve().parents[2]
_SPEC = importlib.util.spec_from_file_location("i18n_check", ROOT / "scripts" / "i18n_check.py")
assert _SPEC is not None and _SPEC.loader is not None
check = importlib.util.module_from_spec(_SPEC)
sys.modules.setdefault("i18n_check", check)  # Its dataclass looks itself up there.
_SPEC.loader.exec_module(check)
HAND = desktop_service.HAND_OVER


def fixed() -> list[i18n.Text]:
    """Every reason written as a constant: the module's and the buttons'.
    The chat notices (notice.*: desktop_service's TAINT and CLIPBOARD sentences) are not
    reasons, so they are left out."""
    return (
        [
            value
            for value in vars(desktop_service).values()
            if isinstance(value, i18n.Text) and not value.key.startswith("notice.")
        ]
        + list(BUTTON_RISKS.values())
    )


def test_each_reason_has_a_key_of_its_own():
    texts = {(text.key, text.text) for text in fixed()}
    # PC commands: risky, a download or install, a licence, text it builds. The screen: instruction-like text, the
    # clipboard, a file that runs something, keys that send, delete or send in a chat, a terminal, Foldmate's own window,
    # a restart, an erased drive, orders on a page read for the reply; a button that sends, pays or deletes. 35 until 1.1.77.
    assert len(texts) == 18, sorted(key for key, _ in texts)
    assert all(key.startswith("risk.") for key, _ in texts)
    assert len({key for key, _ in texts}) == len(texts) == len({english for _, english in texts})
    assert all(not text.vars for text in fixed())


def test_windows_own_tools_are_read_and_foldmates_window_is_not_hidden():
    # OWNWINDOW (1.1.74; the owner: "it should be unrestricted"): Foldmate's own window isn't a protected one.
    assert hidden_window("anything.exe", "Foldmate") is None
    for app, title in (("systemsettings.exe", "Settings"), ("applicationframehost.exe", "Settings"),
                       ("taskmgr.exe", "Task Manager"), ("regedit.exe", "Registry Editor"), ("mmc.exe", "Services"),
                       ("applicationframehost.exe", "Windows Security"), ("sechealthui.exe", "Windows Security")):
        assert hidden_window(app, title) is None and system_window(app, title)


def test_the_drafts_translate_every_reason():
    report = check.check()
    assert report.errors == []
    source = (ROOT / "bot_shell" / "desktop_service.py").read_text(encoding="utf-8")
    keys = {key for key in report.catalog if key.startswith("risk.") and f'"{key}"' in source}
    assert {text.key for text in fixed()} | {"risk.new_app"} == keys
    for code in ("es", "de", "ar", "fr", "pt", "ja", "zh", "ko", "it", "ru"):
        path = ROOT / "bot_shell" / "ui" / "locales" / f"{code}.js"
        strings = check.read_language_file(path)["strings"]
        assert keys <= set(strings), (code, sorted(keys - set(strings)))


def test_a_full_access_card_carries_the_key_and_the_values(desk, monkeypatch):  # noqa: F811
    store, desktop, _router, thread, _calls = desk
    # Full access never asks for a new app or a send (batch 338): no card, so no reason.
    desktop.scope[thread] = set()  # Chrome is new to this conversation.
    desktop.observed[thread] = observed(elements=[button("Search"), button("Send")])
    card = desktop.describe(thread, "desktop_click", {"element": 2})
    assert not {"asks_because", "asks_because_key", "asks_because_vars"} & set(card)
    # A reason with values carries them.
    english = "Foldmate hasn't acted in Example Vault in this conversation yet"
    said = i18n.text(
        "risk.new_app",
        "Foldmate hasn't acted in {app} in this conversation yet",
        app="Example Vault",
    )
    monkeypatch.setitem(approval_modes.BOUNDARY, "test-vault", lambda *_: said)
    card = desktop.describe(thread, "desktop_click", {"element": 2})
    assert card["asks_because"] == english
    assert card["asks_because_key"] == "risk.new_app"
    assert card["asks_because_vars"] == {"app": "Example Vault"}
    assert card["detail"].endswith(f"Asks even in Full access: {english}.")
    # Outside Full access there's no reason at all.
    approval_modes.set_mode(store, thread, "ask")
    card = desktop.describe(thread, "desktop_click", {"element": 2})
    assert not {"asks_because", "asks_because_key", "asks_because_vars"} & set(card)


def test_a_press_that_pays_and_a_reason_without_a_key(desk):  # noqa: F811
    _store, desktop, _router, thread, _calls = desk
    desktop.observed[thread] = observed(elements=[button("Search"), button("Pay now")])
    card = desktop.describe(thread, "desktop_click", {"element": 2})
    assert card["asks_because_key"] == "risk.button_pays"
    assert card["asks_because"] == BUTTON_RISKS["pays"].text
    # Asked for another reason (a hand-over always asks): no Full access tag (338 review 5).
    card = desktop.describe(thread, HAND, {"reason": "Sign in yourself"})
    assert not {"asks_because", "asks_because_key", "asks_because_vars"} & set(card)
    # A boundary check that gives a bare sentence: no key, so the card shows its English.
    owner = "test-plain-reason"
    approval_modes.boundary(owner, lambda _thread, name, _args: "plain" if name == HAND else None)
    try:
        card = desktop.describe(thread, HAND, {"reason": "Sign in yourself"})
        assert (card["asks_because"], card["asks_because_key"]) == ("plain", None)
        assert card["asks_because_vars"] == {}
    finally:
        approval_modes.BOUNDARY.pop(owner, None)
