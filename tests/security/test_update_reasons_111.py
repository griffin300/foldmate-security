"""1.1.1 polish (UXFINAL, 2026-10-28): About > Check for updates, and the update sheet, showed a
failed check's reason in raw English in every language. The page now translates the known reasons
by their exact English (UPDATE_REASONS in bot_shell/ui/updates.js) and shows any other as sent.
Each English there must still be one the host says, or a reworded reason would quietly show in
English again; and the reasons a check can end with must have their rows."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from bot_shell import lockdown, updates

ROOT = Path(__file__).resolve().parents[2]
ROW = re.compile(r'^\s*("(?:[^"\\]|\\.)*"):\(\)=>T\("([a-z0-9_.]+)",("(?:[^"\\]|\\.)*")\)', re.M)
ENDING = ". Download gets the full update instead."


def table() -> dict[str, str]:
    source = (ROOT / "bot_shell/ui/updates.js").read_text(encoding="utf-8")
    start = source.index("const UPDATE_REASONS={")
    body = source[start : source.index("\n};\n", start)]
    rows = {}
    for english, key, said in ROW.findall(body):
        assert ast.literal_eval(english) == ast.literal_eval(said), key
        rows[ast.literal_eval(english)] = key
    assert len(rows) == body.count("()=>T("), "a row this test can't read"
    return rows


def host_strings() -> set[str]:
    """String constants as Python reads them (implicit concatenation joined)."""
    found: set[str] = set()
    for folder in ("bot_shell", "app/model_hub"):
        for path in (ROOT / folder).rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    found.add(node.value)
    return found


def test_each_row_is_one_key_and_a_reason_the_host_gives():
    rows = table()
    strings = host_strings()
    assert len(rows) >= 30
    missing = sorted(english for english in rows if english not in strings)
    assert missing == []
    for english, key in rows.items():
        assert key.startswith("updates.reason_") or key in {
            "lockdown.updates",
            "hub.err_relay_unreachable",
        }, (key, english)


def test_the_reasons_a_check_can_end_with_have_rows():
    """The check's own reasons (Updater.check, the manifest's verify, the channel, the routes'
    refusals and lockdown), read from the host as it is, not copied here."""
    rows = table()
    assert updates.RELAY_REFUSED in rows
    lockdown_words = str(lockdown.REFUSALS["updates"]())
    assert lockdown_words in rows and rows[lockdown_words] == "lockdown.updates"
    source = (ROOT / "bot_shell/updates.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    functions = {"verify_manifest", "load_channel", "public_keys", "transport_for", "direct_file", "web_file", "web_safe_url"}
    places = [
        node
        for node in tree.body
        if (isinstance(node, ast.FunctionDef) and node.name in functions)
        or (isinstance(node, ast.ClassDef) and node.name in {"RelayTransport", "DirectTransport", "WebTransport", "FallbackTransport"})
    ]
    updater = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Updater")
    places += [n for n in updater.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "check"]
    said: set[str] = set()
    for place in places:
        for inner in ast.walk(place):
            if (
                isinstance(inner, ast.Call)
                and isinstance(inner.func, ast.Name)
                and inner.func.id in {"UpdateError", "UpdateUnreachable"}
                and inner.args
                and isinstance(inner.args[0], ast.Constant)
            ):
                said.add(inner.args[0].value)
            if isinstance(inner, ast.Dict):
                for key, value in zip(inner.keys, inner.values, strict=True):
                    if (
                        isinstance(key, ast.Constant)
                        and key.value == "error"
                        and isinstance(value, ast.Constant)
                    ):
                        said.add(value.value)
    # 1.1.34: why a download couldn't be written is read from the error itself (updates.save_failure): its three
    # sentences are constants, not literals at a raise.
    said |= {updates.IN_USE, updates.NO_ROOM, updates.NOT_SAVED}
    assert len(said) >= 25, said
    # A malformed signed manifest names its field ("The update's notes are unreadable"), and a
    # file name the code itself didn't choose: Foldmate's own release mistakes, not something a
    # person meets or can act on, so they may stay English.
    rare = {
        text
        for text in said
        if text.startswith(("The update has no", "The update's", "The update names"))
        or text in {"Unreadable version", "Unexpected release file name"}
    }
    missing = sorted(said - rare - set(rows))
    assert missing == []


def test_a_small_updates_failure_keeps_its_ending_the_page_reads():
    """updates.py adds ". Download gets the full update instead." after a small update's reason
    (its own last period dropped); updateReason() reads that ending."""
    source = (ROOT / "bot_shell/updates.py").read_text(encoding="utf-8")
    assert "Download gets the full update instead." in source
    assert "message.rstrip('.')" in source
    assert f'const ending="{ENDING}";' in (ROOT / "bot_shell/ui/updates.js").read_text(
        encoding="utf-8"
    )
