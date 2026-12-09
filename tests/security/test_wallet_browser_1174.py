"""WALLETBROWSER (lead, 1.1.74; the owner, 2026-12-05: "let it handle sign ins"; 2026-11-04: "the browser can use the
cards and logins stored in the vault? If not it should"). A sign-in field in Foldmate's own browser filled from the
Wallet: the model names the field, the host picks the login bound to exactly the page's https host and sends its value
with the approval over the loopback admin channel; the value never reaches the model, the chat, the events or the
approval store. Full access runs it (not after instruction-like text); a fill the Wallet can't make is denied and the
model reads why. Synthetic Wallet, page and services: nothing outside the test folder runs."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from app.browser.approvals import ApprovalError, ApprovalStore
from bot_shell import approval_modes, wallet_browser
from bot_shell.store import StateError
from bot_shell.web import ORIGIN
from browser_service.sessions import BrowserSession, BrowserSessionError
from tests.security.test_bot_shell_web import fixture_app, unlock
from tests.security.test_browser_approvals import setup_client

SECRET = "SYNTHETIC_WALLET_PASSWORD_7f3a"  # noqa: S105 -- a synthetic value
INTENT = {
    "revision": 3,
    "url": "https://shop.example/login",
    "ref": "r3-abcdef",
    "fingerprint": "f" * 16,
    "label": "Password",
    "action": "wallet_fill",
    "value": "password",
    "host": "shop.example",
}


class FakeSecret:
    def __init__(self, value):
        self.value = value

    def use(self):
        return self.value


class FakeWallet:
    def __init__(self, items, unlocked=True):
        self.items, self.unlocked, self.audits = items, unlocked, []

    def list_items(self, *, all_items=False):
        return [{"handle": h, "kind": kind, "label": h, "bound_sites": sites} for h, kind, sites in self.items]

    def target(self, handle):
        for h, kind, sites in self.items:
            if h == handle:
                return {"kind": kind, "sites": list(sites), "label": h}
        raise StateError("No such item")

    def secret_for(self, handle, field, *, purpose):
        assert purpose == "fill"
        return FakeSecret(f"{SECRET}:{handle}:{field}")

    def record(self, handle, field, site, outcome):
        self.audits.append((handle, field, site, outcome))


# ---- the host's Wallet rule ---------------------------------------------------------------------------------------
def test_the_one_login_bound_to_exactly_this_host_is_used():
    wallet = FakeWallet([("w-login1", "login", ["shop.example"]), ("w-other1", "login", ["other.example"])])
    assert wallet_browser.secret(wallet, INTENT) == (f"{SECRET}:w-login1:password", "w-login1", "password", "shop.example")
    assert wallet.audits == []  # The fill's own row is written once the browser filled it (web.py).


@pytest.mark.parametrize(
    "wallet,intent,said",
    [
        (None, INTENT, wallet_browser.UNAVAILABLE),
        (FakeWallet([("w-login1", "login", ["shop.example"])], unlocked=False), INTENT, wallet_browser.LOCKED),
        (FakeWallet([("w-login1", "login", ["shop.example"])]), INTENT | {"url": "http://shop.example/login"}, wallet_browser.NOT_HTTPS),
        (FakeWallet([("w-login1", "login", ["shop.example"])]), INTENT | {"host": "evil.example"}, wallet_browser.NOT_HTTPS),
        (FakeWallet([("w-login1", "login", ["login.shop.example"])]), INTENT, "No Wallet login is saved for shop.example"),
        (FakeWallet([("w-card01", "card", ["shop.example"])]), INTENT, "No Wallet login is saved for shop.example"),
        (FakeWallet([("w-login1", "login", ["shop.example"]), ("w-login2", "login", ["shop.example"])]), INTENT, "Several Wallet logins"),
        (FakeWallet([("w-login1", "login", ["shop.example"])]), INTENT | {"value": "card_number"}, wallet_browser.BAD_VALUE),
        (FakeWallet([("w-login1", "login", ["shop.example"])]), INTENT | {"value": "password w-login1 extra"}, wallet_browser.BAD_VALUE),
    ],
)
def test_nothing_is_given_when_the_wallet_cant_say_which_login(wallet, intent, said):
    with pytest.raises(StateError, match=said[:30].replace(".", r"\.")):
        wallet_browser.secret(wallet, intent)


def test_a_chosen_login_must_be_bound_here_and_be_a_login():
    wallet = FakeWallet([("w-login1", "login", ["shop.example"]), ("w-login2", "login", ["other.example"]), ("w-card01", "card", ["shop.example"])])
    assert wallet_browser.secret(wallet, INTENT | {"value": "username w-login1"})[0] == f"{SECRET}:w-login1:username"
    with pytest.raises(StateError, match="isn't saved for shop.example"):
        wallet_browser.secret(wallet, INTENT | {"value": "password w-login2"})
    assert wallet.audits == [("w-login2", "password", "shop.example", "unbound")]
    with pytest.raises(StateError, match="isn't a login"):
        wallet_browser.secret(wallet, INTENT | {"value": "password w-card01"})


# ---- the approval mode ----------------------------------------------------------------------------------------------
def test_full_access_runs_a_wallet_fill_except_after_instruction_like_text(monkeypatch):
    for value, expected in (("ask", None), ("auto", None), ("full", "Full access")):
        monkeypatch.setattr(approval_modes, "mode", lambda store, thread, value=value: value)
        monkeypatch.setattr(approval_modes, "phone_turn", lambda store, thread: False)
        assert approval_modes.allows_browser(None, "t", "wallet_fill") == expected
    monkeypatch.setitem(approval_modes.CAUTIOUS, "test", lambda thread: True)
    assert approval_modes.allows_browser(None, "t", "wallet_fill") is None


# ---- the approval store and the app's channel ---------------------------------------------------------------------
def test_a_wallet_fill_is_never_approved_by_the_ordinary_channel_and_is_taken_once():
    store = ApprovalStore()
    identifier = store.request("fixture", dict(INTENT))
    with pytest.raises(ApprovalError):
        store.decide(identifier, "approve", store.csrf)
    with pytest.raises(ApprovalError):
        store.consume_wallet_fill(identifier, "invalid")
    assert store.consume_wallet_fill(identifier, store.csrf) == ("fixture", INTENT)
    with pytest.raises(ApprovalError):
        store.consume_wallet_fill(identifier, store.csrf)
    other = store.request("fixture", {"action": "click", "ref": "r1-aa"})
    with pytest.raises(ApprovalError):
        store.consume_wallet_fill(other, store.csrf)  # Only a Wallet fill's approval.


def test_the_app_channel_takes_the_value_once_from_loopback_and_keeps_none_of_it(tmp_path):
    client, runtime = setup_client(tmp_path)
    agent = runtime.browser_agent
    identifier = agent.approvals.request("fixture", dict(INTENT))
    agent._call = AsyncMock(return_value={"status": "ok", "observation": {"text": "Signed-in page"}})
    route, headers = "/admin/browser/wallet-fill", {"Origin": "http://127.0.0.1:8088"}
    payload = {"approval_id": identifier, "csrf": agent.approvals.csrf, "secret": SECRET}
    assert client.post(route, json=payload, headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post(route, json=payload | {"csrf": "wrong"}, headers=headers).status_code == 403
    assert client.post(route, json=payload | {"extra": "x"}, headers=headers).status_code == 403
    assert client.post(route, data=payload, headers=headers).status_code == 403  # JSON only.
    agent._call.assert_not_awaited()
    result = client.post(route, json=payload, headers=headers)
    assert result.status_code == 200 and SECRET not in result.text
    assert result.headers["cache-control"] == "no-store"
    assert agent._call.call_args.args[0] == "wallet-fill"
    assert agent._call.call_args.args[1] == {"session": "fixture", "intent": INTENT, "secret": SECRET}
    assert SECRET not in str(agent.approvals._items)
    assert client.post(route, json=payload, headers=headers).status_code == 403
    assert agent._call.await_count == 1


# ---- the host's decision --------------------------------------------------------------------------------------------
def chat(tmp_path):
    app, store, manager = fixture_app(tmp_path)
    manager.model.measure = AsyncMock(return_value={"tokens": 1000, "capacity": 131072})
    bot = store.create_bot("Fixture", "", None, set())
    thread = store.create_thread(bot, "Sign in", "Fixture")
    return app, store, manager, thread


@respx.mock
def test_an_approved_fill_sends_the_value_once_and_it_never_reaches_the_chat(tmp_path, monkeypatch):
    app, store, manager, thread = chat(tmp_path)
    audits = []
    monkeypatch.setattr(wallet_browser, "secret", lambda wallet, intent: (SECRET, "w-login1", "password", "shop.example"))
    monkeypatch.setattr(wallet_browser, "audit", lambda wallet, *row: audits.append(row))
    approval = "a" * 32
    with TestClient(app, base_url=ORIGIN) as client, respx.mock as mocked:
        store.bind_handle(thread, "browser_approval", approval)
        headers = unlock(client)
        mocked.post("http://127.0.0.1:8088/admin/browser/review").mock(
            return_value=httpx.Response(200, json={"intent": INTENT, "csrf": "upstream-nonce", "message": "Fixture"})
        )
        filled = mocked.post("http://127.0.0.1:8088/admin/browser/wallet-fill").mock(
            return_value=httpx.Response(200, json={"status": "ok", "observation": {"text": "Password: ••••"}})
        )
        decided = mocked.post("http://127.0.0.1:8088/admin/browser/decide")
        result = client.post(f"/api/threads/{thread}/browser-approvals/{approval}", json={"approve": True}, headers=headers)
        assert result.status_code == 200
        assert filled.call_count == 1 and decided.call_count == 0
        assert json.loads(filled.calls[0].request.content) == {"approval_id": approval, "csrf": "upstream-nonce", "secret": SECRET}
        for _ in range(20):
            if not client.get(f"/api/threads/{thread}").json()["busy"]:
                break
        events = json.dumps(store.events(thread))
        assert SECRET not in events and "browser_wallet_fill" in events
        assert SECRET not in str(manager.model.complete.call_args_list)
        assert SECRET not in json.dumps(manager.context(thread))
    assert audits == [("w-login1", "password", "shop.example", "filled")]
    store.close()


@respx.mock
def test_a_fill_the_wallet_cant_make_is_denied_and_the_model_reads_why(tmp_path, monkeypatch):
    app, store, manager, thread = chat(tmp_path)

    def refuse(wallet, intent):
        raise StateError(wallet_browser.NONE_HERE.format(host="shop.example"))

    monkeypatch.setattr(wallet_browser, "secret", refuse)
    approval = "b" * 32
    with TestClient(app, base_url=ORIGIN) as client, respx.mock as mocked:
        store.bind_handle(thread, "browser_approval", approval)
        headers = unlock(client)
        mocked.post("http://127.0.0.1:8088/admin/browser/review").mock(
            return_value=httpx.Response(200, json={"intent": INTENT, "csrf": "upstream-nonce", "message": "Fixture"})
        )
        filled = mocked.post("http://127.0.0.1:8088/admin/browser/wallet-fill")
        decided = mocked.post("http://127.0.0.1:8088/admin/browser/decide").mock(return_value=httpx.Response(303))
        result = client.post(f"/api/threads/{thread}/browser-approvals/{approval}", json={"approve": True}, headers=headers)
        assert result.status_code == 200
        assert filled.call_count == 0 and decided.call_count == 1
        assert "decision=deny" in decided.calls[0].request.content.decode()
        said = [e for e in store.events(thread) if e["kind"] == "specialist"]
        assert said and said[-1]["body"]["response"]["status"] == "refused"
        assert "No Wallet login is saved for shop.example" in said[-1]["body"]["response"]["message"]
    store.close()


# ---- the browser's own field check -----------------------------------------------------------------------------------
def page_session(url="https://Shop.Example/login"):
    fake = SimpleNamespace(
        page=SimpleNamespace(url=url),
        controls={"r3-abcdef": SimpleNamespace(fingerprint="f" * 16)},
        revision=3,
        private_entries=SimpleNamespace(text=lambda label: label),
    )
    return fake


def field(tag="input", kind="password", autocomplete="", label="Password"):
    return {"tag": tag, "type": kind, "autocomplete": autocomplete, "label": label}


def test_the_browser_puts_a_password_only_in_a_password_box_on_an_https_page():
    intent = BrowserSession.wallet_intent(page_session(), "r3-abcdef", field(), "password")
    assert intent["action"] == "wallet_fill" and intent["value"] == "password" and intent["host"] == "shop.example"
    assert BrowserSession.wallet_intent(page_session(), "r3-abcdef", field(kind="text", label="Email"), "username")["value"] == "username"
    assert BrowserSession.wallet_intent(page_session(), "r3-abcdef", field(kind="text", autocomplete="one-time-code"), "totp_code")
    refused = [
        (page_session(), field(kind="text", label="Password"), "password"),  # A plain box named Password.
        (page_session(), field(), "username"),  # A name never into a password box.
        (page_session(), field(kind="text", autocomplete="current-password"), "username"),
        (page_session(), field(kind="text", autocomplete="cc-number"), "username"),  # Never a card field.
        (page_session(), field(tag="textarea", kind="", label="Message"), "username"),
        (page_session(), field(kind="hidden"), "password"),
        (page_session("http://shop.example/login"), field(), "password"),  # Never a plain http page.
        (page_session(), field(), "card_number"),
        (page_session(), field(), None),
    ]
    for session, current, name in refused:
        with pytest.raises(BrowserSessionError):
            BrowserSession.wallet_intent(session, "r3-abcdef", current, name)
