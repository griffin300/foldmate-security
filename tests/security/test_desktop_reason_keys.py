"""The desktop's Full-access reasons in the person's language (note 4 of Inspector's A6 review,
2026-10-03): each reason the high-risk check gives carries its catalog key (i18n.text), its
English stays the card's detail and the fallback, and the es/de/ar drafts cover every one. A
sensitive window has a whole sentence of its own, so no language fits a name into its grammar.
Mocked helper: nothing reaches this PC's screen or input."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from bot_shell import approval_modes, desktop_service, i18n
from bot_shell.desktop_service import CONTROL_WORDS, SENSITIVE_REASONS, SYSTEM_REASONS
from bot_shell.desktop_worker import (
    SENSITIVE_APPS,
    SENSITIVE_FRAMES,
    SYSTEM_APPS,
    SYSTEM_FRAMES,
    hidden_window,
    system_window,
)
from tests.security.test_desktop_high_risk import button, desk, observed  # noqa: F401 -- fixture

ROOT = Path(__file__).resolve().parents[2]
_SPEC = importlib.util.spec_from_file_location("i18n_check", ROOT / "scripts" / "i18n_check.py")
assert _SPEC is not None and _SPEC.loader is not None
check = importlib.util.module_from_spec(_SPEC)
sys.modules.setdefault("i18n_check", check)  # Its dataclass looks itself up there.
_SPEC.loader.exec_module(check)
HAND = desktop_service.HAND_OVER


def fixed() -> list[i18n.Text]:
    """Every reason written as a constant: the module's, the controls' and the windows'.
    The chat notices (notice.*: desktop_service's TAINT and CLIPBOARD sentences) are not
    reasons, so they are left out."""
    return (
        [
            value
            for value in vars(desktop_service).values()
            if isinstance(value, i18n.Text) and not value.key.startswith("notice.")
        ]
        + list(CONTROL_WORDS.values())
        + list(SENSITIVE_REASONS.values())
        + list(SYSTEM_REASONS.values())
    )


def test_each_reason_has_a_key_of_its_own():
    texts = {(text.key, text.text) for text in fixed()}
    # 16 constants (a download or install, accepting a licence, a command that decodes or builds
    # what it runs; OWNWINDOW 1.1.74: acting in Foldmate's own window, a card outside Full access), 7 controls, 8 windows
    # (4 protected, and Windows' 4 own tools, 1.1.40), and SYSTEMASK's 4 system changes (1.1.65 owner decision #29:
    # renaming this PC, power, default apps, System Properties).
    assert len(texts) == 35
    assert all(key.startswith("risk.") for key, _ in texts)
    assert len({key for key, _ in texts}) == len(texts) == len({english for _, english in texts})
    assert all(not text.vars for text in fixed())


def test_each_sensitive_window_has_its_own_sentence_in_the_same_english():
    labels = set(SENSITIVE_APPS.values()) | set(SENSITIVE_FRAMES.values())
    # OWNWINDOW (1.1.74; the owner: "it should be unrestricted"): Foldmate's own window isn't a protected one.
    assert hidden_window("anything.exe", "Foldmate") is None
    assert set(SENSITIVE_REASONS) == labels
    # Windows' own tools (1.1.40): read and acted in, with a sentence each for their cards.
    tools = set(SYSTEM_APPS.values()) | set(SYSTEM_FRAMES.values())
    assert set(SYSTEM_REASONS) == tools and not tools & labels
    for label, text in (SENSITIVE_REASONS | SYSTEM_REASONS).items():
        assert text.text == f"it acts in {label}, where Foldmate never acts on its own"
    for app, title in (("systemsettings.exe", "Settings"), ("applicationframehost.exe", "Settings"),
                       ("taskmgr.exe", "Task Manager"), ("regedit.exe", "Registry Editor"), ("mmc.exe", "Services")):
        assert hidden_window(app, title) is None and system_window(app, title) in tools
    assert hidden_window("applicationframehost.exe", "Windows Security") == "Windows Security"
    assert system_window("applicationframehost.exe", "Windows Security") is None


def test_the_drafts_translate_every_reason():
    report = check.check()
    assert report.errors == []
    source = (ROOT / "bot_shell" / "desktop_service.py").read_text(encoding="utf-8")
    keys = {key for key in report.catalog if key.startswith("risk.") and f'"{key}"' in source}
    assert {text.key for text in fixed()} | {"risk.new_app", "risk.in_app"} == keys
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
    # A protected window keeps its card, and a reason with values carries them.
    english = "it acts in Example Vault, where Foldmate never acts on its own"
    said = i18n.text(
        "risk.in_app",
        "it acts in {label}, where Foldmate never acts on its own",
        label="Example Vault",
    )
    monkeypatch.setitem(approval_modes.BOUNDARY, "test-vault", lambda *_: said)
    card = desktop.describe(thread, "desktop_click", {"element": 2})
    assert card["asks_because"] == english
    assert card["asks_because_key"] == "risk.in_app"
    assert card["asks_because_vars"] == {"label": "Example Vault"}
    assert card["detail"].endswith(f"Asks even in Full access: {english}.")
    # Outside Full access there's no reason at all.
    approval_modes.set_mode(store, thread, "ask")
    card = desktop.describe(thread, "desktop_click", {"element": 2})
    assert not {"asks_because", "asks_because_key", "asks_because_vars"} & set(card)


def test_a_sensitive_window_and_a_reason_without_a_key(desk):  # noqa: F811
    _store, desktop, _router, thread, _calls = desk
    desktop.observed[thread] = observed(app="keepassxc.exe", title="Passwords - KeePassXC")
    card = desktop.describe(thread, "desktop_click", {"element": 2})
    assert card["asks_because_key"] == "risk.in_password_manager"
    assert card["asks_because"] == SENSITIVE_REASONS["your password manager"].text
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
