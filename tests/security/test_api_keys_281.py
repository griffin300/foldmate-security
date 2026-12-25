"""Batch 281, the fork's 275 H8: named Developer API keys with permissions (LM Studio 0.4.0's API
tokens). Each named key may do only what it was given; it's shown once and kept as its SHA-256;
what it stored is its own; revoking it ends it at once. The panel's key is unchanged.
Fakes only: an in-process model server, no model, GPU or network."""

from __future__ import annotations

import hashlib
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from bot_shell import api_keys, lmstudio_v1
from bot_shell.web import ORIGIN
from tests.security.test_desktop_control import unlock
from tests.security.test_developer_api import build

REPLY = {"choices": [{"message": {"role": "assistant", "content": "hi"}}]}
CHAT = {"model": "local", "messages": [{"role": "user", "content": "Hi"}]}


@pytest.fixture
def keyed(tmp_path):
    """The developer API on, a fake model server, and helpers to make keys and call with them."""
    store, manager, app, port, upstream = build(tmp_path)
    developer = app.state.developer
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json=REPLY)

    developer.client_factory = lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with TestClient(app, base_url=ORIGIN) as client:
        headers = unlock(client)
        main = client.post("/api/developer", json={"enabled": True}, headers=headers).json()["key"]
        base = f"http://127.0.0.1:{port}"

        def make(name, permissions):
            answer = client.post(
                "/api/developer/keys",
                json={"name": name, "permissions": permissions},
                headers=headers,
            )
            assert answer.status_code == 200, answer.text
            return answer.json()["created"]

        def call(key, method, path, **options):
            with httpx.Client(base_url=base, timeout=10) as http:
                return http.request(
                    method, path, headers={"Authorization": "Bearer " + key}, **options
                )

        yield SimpleState(store, developer, client, headers, main, make, call, seen)
        client.post("/api/developer", json={"enabled": False}, headers=headers)
    store.close()


class SimpleState:
    def __init__(self, store, developer, client, headers, main, make, call, seen):
        self.store, self.developer, self.client, self.headers = store, developer, client, headers
        self.main, self.make, self.call, self.seen = main, make, call, seen


# ---- made, shown once, kept as a hash ----------------------------------------------------------
def test_a_named_key_is_shown_once_and_kept_only_as_its_hash(keyed):
    made = keyed.make("CI bot", ["models", "inference"])
    key = made["key"]
    assert key.startswith("lb-") and len(key) > 40 and made["prefix"] == key[:9]
    assert made["permissions"] == ["inference", "models"]  # In the panel's order.
    view = keyed.client.get("/api/developer").json()
    listed = view["keys"]
    assert [k["name"] for k in listed] == ["CI bot"] and listed[0]["used"] is None
    assert key not in json.dumps(view) and "hash" not in listed[0]
    assert view["permissions"] == list(api_keys.PERMISSIONS)
    with keyed.store.db() as db:
        raw = db.execute("SELECT value FROM shell_meta WHERE key='developer-keys'").fetchone()[0]
    assert key not in raw and hashlib.sha256(key.encode()).hexdigest() in raw
    assert keyed.call(key, "GET", "/v1/models").status_code == 200
    used = keyed.client.get("/api/developer").json()["keys"][0]["used"]
    assert isinstance(used, float)


def test_names_permissions_and_the_limit(keyed):
    def refused(name, permissions):
        return keyed.client.post(
            "/api/developer/keys",
            json={"name": name, "permissions": permissions},
            headers=keyed.headers,
        )

    for name, permissions in (
        ("", ["models"]),
        ("x" * 41, ["models"]),
        ("bell\x07", ["models"]),  # Control characters; spaces and tabs are tidied, not refused.
        ("Fine", []),
        ("Fine", ["models", "admin"]),
        ("Fine", "models"),
    ):
        answer = refused(name, permissions)
        assert answer.status_code >= 400, (name, permissions)
    keyed.make("Build", ["models"])
    assert refused("build", ["models"]).status_code >= 400  # Names are unique, any case.
    for n in range(api_keys.LIMIT - 1):
        keyed.make(f"key {n}", ["models"])
    over = refused("one more", ["models"])
    assert over.status_code >= 400 and "at most 20" in over.text


def test_the_panel_routes_need_the_persons_session(keyed):
    plain = TestClient(keyed.client.app, base_url=ORIGIN)
    assert plain.post(
        "/api/developer/keys", json={"name": "x", "permissions": ["models"]}
    ).status_code in {401, 403}
    made = keyed.make("Mine", ["models"])
    no_csrf = keyed.client.post(f"/api/developer/keys/{made['id']}/revoke", json={})
    assert no_csrf.status_code in {401, 403}
    assert keyed.call(made["key"], "GET", "/v1/models").status_code == 200  # Not revoked.


# ---- each route takes its permission ----------------------------------------------------------
def test_each_route_takes_its_permission(keyed):
    models = keyed.make("Reader", ["models"])["key"]
    writer = keyed.make("Writer", ["inference"])["key"]
    assert keyed.call(models, "GET", "/v1/models").status_code == 200
    assert keyed.call(models, "GET", "/foldmate/v1/status").status_code != 403
    for method, path, body in (
        ("POST", "/v1/chat/completions", CHAT),
        (
            "POST",
            "/v1/messages",
            {"max_tokens": 9, "messages": [{"role": "user", "content": "Hi"}]},
        ),
        ("POST", "/v1/embeddings", {"model": "x", "input": "Hi"}),
        ("POST", "/foldmate/v1/load", {"model": "x"}),
        ("POST", "/foldmate/v1/research", {"query": "x"}),
        ("GET", "/foldmate/v1/bots", None),
    ):
        refused = keyed.call(models, method, path, json=body)
        assert refused.status_code == 403, (path, refused.text)
        assert "This key can't" in refused.text and "Developer API panel" in refused.text
    assert keyed.call(writer, "POST", "/v1/chat/completions", json=CHAT).status_code == 200
    assert keyed.call(writer, "GET", "/v1/models").status_code == 403
    assert keyed.call(writer, "POST", "/foldmate/v1/unload", json={}).status_code == 403
    # The panel's key: everything, as before.
    assert keyed.call(keyed.main, "GET", "/v1/models").status_code == 200
    assert keyed.call(keyed.main, "POST", "/v1/chat/completions", json=CHAT).status_code == 200
    assert keyed.call("lb-" + "x" * 43, "GET", "/v1/models").status_code == 401


def test_anthropic_clients_send_a_named_key_as_x_api_key(keyed):
    writer = keyed.make("Claude Code", ["inference"])["key"]
    with httpx.Client(base_url=str(keyed.call.__closure__ and ""), timeout=10):
        pass
    port = keyed.developer.port
    answer = httpx.post(
        f"http://127.0.0.1:{port}/v1/messages",
        headers={"x-api-key": writer},
        json={"max_tokens": 9, "messages": [{"role": "user", "content": "Hi"}]},
        timeout=10,
    )
    assert answer.status_code == 200, answer.text


def test_changing_a_keys_permissions_applies_at_once(keyed):
    made = keyed.make("Switch", ["models"])
    assert keyed.call(made["key"], "GET", "/v1/models").status_code == 200
    changed = keyed.client.post(
        f"/api/developer/keys/{made['id']}",
        json={"permissions": ["inference"]},
        headers=keyed.headers,
    )
    assert changed.status_code == 200
    assert keyed.call(made["key"], "GET", "/v1/models").status_code == 403
    assert keyed.call(made["key"], "POST", "/v1/chat/completions", json=CHAT).status_code == 200


# ---- just-in-time loading takes "load" too ------------------------------------------------------
def test_just_in_time_loading_needs_the_load_permission(keyed):
    loads: list[str] = []

    async def jit_load(name):
        loads.append(name)
        return False

    keyed.developer.jit_load = jit_load
    keyed.developer.installed_models = lambda: ["Qwen3.8-27B-Q4_K_P.gguf", "gemma-3-4b"]
    keyed.client.post("/api/developer", json={"enabled": True, "jit": True}, headers=keyed.headers)
    writer = keyed.make("Writer", ["inference", "models"])["key"]
    loader = keyed.make("Loader", ["inference", "models", "load"])["key"]
    asked = CHAT | {"model": "gemma-3-4b"}
    assert keyed.call(writer, "POST", "/v1/chat/completions", json=asked).status_code == 200
    assert loads == []  # It uses the model that's loaded; nothing was switched.
    listed = [m["id"] for m in keyed.call(writer, "GET", "/v1/models").json()["data"]]
    assert "gemma-3-4b" not in listed  # Only what it can use.
    assert keyed.call(loader, "POST", "/v1/chat/completions", json=asked).status_code == 200
    assert loads == ["gemma-3-4b"]
    assert "gemma-3-4b" in [m["id"] for m in keyed.call(loader, "GET", "/v1/models").json()["data"]]


# ---- what a key stored is its own; revoking ends it --------------------------------------------
def test_stored_chats_reach_only_the_key_that_stored_them():
    chains = lmstudio_v1.ResponseChains()
    kept = chains.owned("k1", "k1").put([{"role": "user", "content": "mine"}])
    assert chains.owned("k1", "k1").get(kept)[0]["content"] == "mine"
    with pytest.raises(lmstudio_v1.ChatError, match="No stored response"):
        chains.owned("k2", "k2").get(kept)  # Another key's is "not found", never confirmed.
    assert chains.owned(api_keys.MAIN, None).get(kept)  # The panel's key reaches any.
    chains.drop_owner("k1")
    with pytest.raises(lmstudio_v1.ChatError):
        chains.get(kept)


def test_a_responses_conversation_continues_only_with_its_own_key(keyed):
    a = keyed.make("A", ["inference"])["key"]
    b = keyed.make("B", ["inference"])["key"]
    first = keyed.call(a, "POST", "/v1/responses", json={"model": "x", "input": "Hello"})
    assert first.status_code == 200, first.text
    previous = first.json()["id"]
    follow = {"model": "x", "input": "Again", "previous_response_id": previous}
    other = keyed.call(b, "POST", "/v1/responses", json=follow)
    assert other.status_code == 400 and "No stored response" in other.text
    assert keyed.call(a, "POST", "/v1/responses", json=follow).status_code == 200
    assert keyed.call(keyed.main, "POST", "/v1/responses", json=follow).status_code == 200


def test_a_revoked_key_stops_at_once_and_its_stored_chats_go(keyed):
    made = keyed.make("Temp", ["inference"])
    first = keyed.call(made["key"], "POST", "/v1/responses", json={"model": "x", "input": "Hi"})
    kept = first.json()["id"]
    assert kept in keyed.developer.responses.chains
    revoke = f"/api/developer/keys/{made['id']}/revoke"
    gone = keyed.client.post(revoke, json={}, headers=keyed.headers)
    assert gone.status_code == 200 and gone.json()["keys"] == []
    assert keyed.call(made["key"], "POST", "/v1/chat/completions", json=CHAT).status_code == 401
    assert kept not in keyed.developer.responses.chains
    again = keyed.client.post(revoke, json={}, headers=keyed.headers)
    assert again.status_code >= 400  # Unknown now.


def test_rotating_the_panels_key_leaves_named_keys_and_their_chats(keyed):
    made = keyed.make("Stays", ["inference"])
    mine = keyed.call(made["key"], "POST", "/v1/responses", json={"model": "x", "input": "Hi"})
    panel = keyed.call(keyed.main, "POST", "/v1/responses", json={"model": "x", "input": "Hi"})
    rotated = keyed.client.post(
        "/api/developer/rotate", json={"confirm": True}, headers=keyed.headers
    )
    assert rotated.status_code == 200
    assert mine.json()["id"] in keyed.developer.responses.chains
    assert panel.json()["id"] not in keyed.developer.responses.chains  # The old key's went.
    assert keyed.call(made["key"], "POST", "/v1/chat/completions", json=CHAT).status_code == 200
    assert keyed.call(keyed.main, "GET", "/v1/models").status_code == 401  # The old panel key.


# ---- the request log names the key -------------------------------------------------------------
def test_the_request_log_names_the_key(keyed):
    made = keyed.make("Logger", ["inference"])  # The generation routes are the logged ones.
    keyed.call(made["key"], "POST", "/v1/chat/completions", json=CHAT)
    keyed.call(keyed.main, "POST", "/v1/chat/completions", json=CHAT)
    keyed.call("lb-wrong", "POST", "/v1/chat/completions", json=CHAT)
    log = keyed.client.get("/api/developer").json()["log"]
    assert [entry["key"] for entry in log[:3]] == [None, "main", "Logger"]  # Newest first.
    assert made["key"] not in json.dumps(log)


# ---- a bot conversation a key started is its own -----------------------------------------------
async def test_a_named_keys_bot_conversations_are_its_own(tmp_path):
    from bot_shell.developer_api import NativeError
    from tests.security.test_native_chat import Host, service, state

    store, _, _, _, _ = state(tmp_path)
    store.create_bot("Helper", "", None, set())
    chats = service(store, Host(store))

    def as_key(identifier):
        return api_keys.CURRENT.set(api_keys.Caller(identifier, identifier, frozenset({"chat"})))

    token = as_key("aaaa0001")
    try:
        started = await chats.chat({"bot": "Helper", "message": "Plan my week", "wait_seconds": 0})
        thread = started["conversation"]
        assert [c["id"] for c in (await chats.conversations())["data"]] == [thread]
        api_keys.CURRENT.set(api_keys.Caller("bbbb0002", "B", frozenset({"chat"})))
        assert (await chats.conversations())["data"] == []
        for call in (
            chats.conversation({"conversation": thread}),
            chats.chat({"conversation": thread, "message": "Hi"}),
        ):
            with pytest.raises(NativeError) as caught:
                await call
            assert caught.value.code == "conversation_not_found"  # Never confirmed.
        api_keys.CURRENT.set(api_keys.PANEL)
        assert [c["id"] for c in (await chats.conversations())["data"]] == [thread]
    finally:
        api_keys.CURRENT.reset(token)
    store.close()


# ---- a damaged or altered entry is never trusted -------------------------------------------------
def test_a_damaged_or_altered_key_entry_is_ignored(tmp_path):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from bot_shell.secure_store import EncryptedStore

    store = EncryptedStore(tmp_path / "k.enc", AESGCM.generate_key(bit_length=256))
    good = {
        "id": "0123abcd",
        "name": "Good",
        "prefix": "lb-abcdef",
        "hash": hashlib.sha256(b"lb-good").hexdigest(),
        "permissions": ["models"],
        "created": 1.0,
    }
    bad = [
        good | {"id": "1111aaaa", "permissions": ["models", "admin"]},  # An unknown power.
        good | {"id": "2222bbbb", "hash": "lb-plaintext-key"},  # Not a hash.
        good | {"id": "XYZ"},
        good | {"id": "3333cccc", "name": "x" * 41},
        "not an entry",
    ]
    api_keys.save(store, [*bad, good])
    assert [entry["id"] for entry in api_keys.saved(store)] == ["0123abcd"]
    found = api_keys.identify(store, "lb-panel", b"Bearer lb-good", b"")
    assert found is not None and found.permissions == frozenset({"models"})
    assert api_keys.identify(store, "lb-panel", b"Bearer lb-plaintext-key", b"") is None
    with store.db() as db:
        db.execute("UPDATE shell_meta SET value='{not json' WHERE key='developer-keys'")
    assert api_keys.saved(store) == []
    store.close()


async def test_a_conversation_past_the_first_thousand_still_opens_for_its_own_key(tmp_path):
    """The Inspector's 281 review: the listing reads at most 1,000 markers, and opening one
    went through it, so past 1,000 program conversations a key's own could answer 404."""
    from bot_shell import native_chat
    from bot_shell.developer_api import NativeError
    from tests.security.test_native_chat import Host, service, state

    store, _, _, _, _ = state(tmp_path)
    store.create_bot("Helper", "", None, set())
    chats = service(store, Host(store))
    owner = api_keys.Caller("aaaa0001", "A", frozenset({"chat"}))
    token = api_keys.CURRENT.set(owner)
    try:
        started = await chats.chat({"bot": "Helper", "message": "Hi", "wait_seconds": 0})
        thread = started["conversation"]
        assert thread in chats.threads(mine=True)
        with store.db() as db:  # 1,000 newer ones, in insertion and in key order ("!" < "0").
            for n in range(1000):
                db.execute(
                    "INSERT INTO shell_meta VALUES (?,?)",
                    (native_chat.MARK + f"!{n:04d}", json.dumps({"created": 1.0, "key": "aaaa0001"})),
                )
        assert thread not in chats.threads(mine=True)  # Past what the listing reads.
        assert (await chats.conversation({"conversation": thread}))["conversation"] == thread
        api_keys.CURRENT.set(api_keys.PANEL)
        assert (await chats.conversation({"conversation": thread}))["conversation"] == thread
        api_keys.CURRENT.set(api_keys.Caller("bbbb0002", "B", frozenset({"chat"})))
        with pytest.raises(NativeError) as caught:
            await chats.conversation({"conversation": thread})
        assert caught.value.code == "conversation_not_found"
    finally:
        api_keys.CURRENT.reset(token)
    store.close()
