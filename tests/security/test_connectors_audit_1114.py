"""Connectors, first-run audit (1.1.14): the words a new person reads for a connector's route,
a failed sign-in, a missing Docker Desktop, Office steps, the files count and a program's
disconnect. Each test reads the literal text or the behaviour, so putting an old string back
fails it."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

from bot_shell import domain_oauth, domain_service, i18n, mcp_packages, research_route
from bot_shell.store import StateError
from tests.security.test_bot_storage import state

ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / "bot_shell" / "ui"
LOCALES = UI / "locales"
LANGUAGES = ("ar", "de", "es", "fr", "it", "ja", "ko", "pt", "ru", "zh")
NEW_KEYS = (
    "connections.transport_online",
    "connections.transport_local",
    "connections.transport_container",
    "connections.sign_in_timeout",
    "connections.sign_in_failed",
    "connections.docker_missing",
    "connections.disconnected_program",
    "office.step_read",
    "office.step_edit",
)
DOCKER_ENGLISH = "Docker Desktop isn't installed or running. Install or start it, then prepare again."


def catalog(lang: str) -> dict[str, str]:
    text = (LOCALES / f"{lang}.js").read_text(encoding="utf-8")
    start = text.index("FOLDMATE_I18N.load(") + len("FOLDMATE_I18N.load(")
    return json.loads(text[start : text.rindex(")")])["strings"]


def test_default_route_is_direct_and_connector_calls_follow_it(tmp_path):
    store, *_ = state(tmp_path)
    assert research_route.tor_on(store) is False
    assert domain_service.Domains.connector_route(SimpleNamespace(store=store)) == "direct"


def test_declined_sign_in_keeps_its_catalog_key():
    exc = i18n.error(
        domain_oauth.SignInError,
        "oauth.declined",
        "The sign-in was declined or failed. Try signing in again.",
    )
    entry = {"bot": "bot-1", **domain_service.failed(exc)}
    status = domain_service.Domains.sign_in_status(
        SimpleNamespace(signins={"sign": entry}), "bot-1", "sign"
    )
    assert status == {
        "state": "failed",
        "error": "The sign-in was declined or failed. Try signing in again.",
        "key": "oauth.declined",
    }


def test_sign_in_timeout_and_failure_carry_their_keys():
    timeout = i18n.error(
        StateError,
        "connections.sign_in_timeout",
        "The service didn't answer in time; nothing was saved",
    )
    assert domain_service.failed(timeout)["keyed"] == {"key": "connections.sign_in_timeout"}
    failure = i18n.error(StateError, "connections.sign_in_failed", "Sign-in didn't finish; nothing was saved")
    assert domain_service.failed(failure)["keyed"] == {"key": "connections.sign_in_failed"}


def test_missing_docker_desktop_is_named_when_preparing(tmp_path):
    async def no_docker(argv, *, timeout, env=None, **options):  # noqa: ASYNC109 -- the Runner shape
        raise FileNotFoundError(2, "No such file or directory", argv[0])

    images = mcp_packages.Images(
        mcp_packages.Store(tmp_path / "mcp"), run=no_docker, docker=tmp_path / "docker.exe"
    )
    digest = "d" * 64
    images.progress[digest] = {"step": "Starting", "done": 0, "total": 0}
    asyncio.run(images._prepare(digest, {"packages": [], "ecosystem": "npm"}))
    status = images.status(digest)
    assert status["key"] == "connections.docker_missing"
    assert status["error"] == DOCKER_ENGLISH


def test_connector_routes_and_mail_read_as_words():
    text = (UI / "connections.js").read_text(encoding="utf-8")
    assert (
        '"tor-only":()=>T("connections.transport_online","Online service")' in text
    )
    assert '"local-loopback":()=>T("connections.transport_local","A server on this computer")' in text
    assert '${connectionTransport(item.transport)} · ${item.endpoint}' in text
    assert "{transport:connectionTransport(intent.transport)," in text
    assert 'asYou=intent.transport==="program-on-this-pc";' in text
    composer = (UI / "composer.js").read_text(encoding="utf-8")
    assert 'transport:typeof connectionTransport==="function"?connectionTransport(item.transport)' in composer


def test_custom_form_states_the_real_route():
    page = (UI / "index.html").read_text(encoding="utf-8")
    assert (
        "Foldmate reaches it directly, or through Tor when Web research through Tor is on in the chat bar."
        in page
    )
    assert "Foldmate reaches it through Tor;" not in page


def test_failed_sign_in_is_shown_in_the_page_language():
    text = (UI / "connections.js").read_text(encoding="utf-8")
    assert "status.textContent=FOLDMATE_I18N.error(result,result.error);" in text
    assert "status.textContent=result.error;" not in text


def test_files_count_has_no_plural_error():
    text = (UI / "connections.js").read_text(encoding="utf-8")
    assert 'T("connections.google_files_count","Files Foldmate may use: {count}.",{count:files.length})' in text
    assert "these {count} files" not in text


def test_program_disconnect_names_the_program_not_a_token():
    text = (UI / "connections.js").read_text(encoding="utf-8")
    assert 'item.kind==="stdio"?T("connections.disconnected_program",' in text


def test_office_tools_have_step_words_in_both_pages():
    for name in ("app.js", "phone.js"):
        text = (UI / name).read_text(encoding="utf-8")
        assert 'excel_write:T("office.step_cells","Edited cells")' in text, name
        assert 'word_edit:T("office.step_edit","Edited a file")' in text, name
        assert 'excel_read:T("office.step_read","Read cells")' in text, name


def test_every_language_has_the_new_words():
    for lang in LANGUAGES:
        words = catalog(lang)
        for key in NEW_KEYS:
            assert isinstance(words.get(key), str) and words[key].strip(), (lang, key)
        assert "{count}" in words["connections.google_files_count"], lang
        assert "through Tor;" not in words["connections.online_detail"], lang
