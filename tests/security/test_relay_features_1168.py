"""RELAYFEATURES (1.1.68): the host reads every feature word the app container's relay names, not just the first 16.

model_hub_client.relay() kept ``features[:16]``. protocol.FEATURES passed 16 words on 2026-11-13 ("strata-mtp"), so
since then the host never saw "strata-mtp", "strata-gguf", "voice-supertonic", "voice-tts", and RELAY1117's
"strata-0221", "strata-shapes" and "sdcpp-1117": through Tor, the big model engine's files, Supertonic's voices, the
llama.cpp speech engines and Imagine's engine were refused as if the relay were older, while the relay had them. The
stand-in tests passed because they replaced relay() itself. Here the real relay() reads a stand-in capability (respx):
every word is kept, up to 64 short ones, and the answer's 2048-byte bound is unchanged. Nothing connects anywhere.
"""

from __future__ import annotations

import httpx
import pytest

from app.model_hub import protocol, supertonic, tts_models
from bot_shell import imagine_web, lockdown, model_hub_client, runtime_web, voice_natural_web
from local_llama import strata_pins

RELAY = "http://127.0.0.1:8088"


@pytest.fixture(autouse=True)
def no_lockdown():
    lockdown._active = False
    yield
    lockdown._active = False


def capability(respx_mock, features, **extra):
    answer = {"capability": "c" * 43, "transport": "tor-only", "direct_fallback": False, "account_used": False,
              "features": features, **extra}
    return respx_mock.get(RELAY + "/admin/model-hub/capability").mock(return_value=httpx.Response(200, json=answer))


async def kept(respx_mock, features, **extra) -> set[str]:
    capability(respx_mock, features, **extra)
    async with model_hub_client.relay() as (_client, _headers, seen):
        return seen


async def test_every_word_the_relay_names_reaches_the_host(respx_mock):
    assert len(protocol.FEATURES) > 16  # The bug's condition: words past the 16th.
    assert await kept(respx_mock, list(protocol.FEATURES)) == set(protocol.FEATURES)


async def test_the_words_stay_bounded(respx_mock):
    words = [f"word-{index}" for index in range(80)]
    assert await kept(respx_mock, [*words[:3], 7, None, "x" * 65]) == set(words[:3])  # Not a string, or too long: out.
    respx_mock.reset()
    assert await kept(respx_mock, words) == set(words[:64])
    respx_mock.reset()
    with pytest.raises(protocol.HubError):  # The answer itself is still read within 2048 bytes.
        await kept(respx_mock, ["w" * 60] * 40)


def served(body: bytes) -> httpx.Response:
    return httpx.Response(
        200, headers={"X-Model-Transport": "tor-only", "X-Model-Expected-Bytes": str(len(body))},
        stream=httpx.ByteStream(body),
    )


async def drain(chunks) -> bytes:
    return b"".join([chunk async for chunk in chunks])


async def test_through_the_real_client_1168_s_relay_is_asked_for_imagine_s_engine(respx_mock, monkeypatch):
    monkeypatch.setitem(imagine_web.pins.FILES, "engine-vulkan", dict(imagine_web.pins.FILES["engine-vulkan"], size=16))
    capability(respx_mock, list(protocol.FEATURES))
    route = respx_mock.post(RELAY + imagine_web.PATH).mock(return_value=served(b"e" * 16))
    assert await drain(imagine_web.relay_bytes({"file": "engine-vulkan"})) == b"e" * 16 and route.call_count == 1


async def test_through_the_real_client_1168_s_relay_is_asked_for_strata(respx_mock, monkeypatch):
    monkeypatch.setitem(strata_pins.FILES, "control", dict(strata_pins.FILES["control"], size=16))
    capability(respx_mock, list(protocol.FEATURES))
    route = respx_mock.post(RELAY + runtime_web.STRATA_PATH).mock(return_value=served(b"s" * 16))
    assert await drain(runtime_web.strata_relay_bytes({"file": "control"})) == b"s" * 16 and route.call_count == 1


@pytest.mark.parametrize("module", [supertonic, tts_models], ids=["voice-supertonic", "voice-tts"])
async def test_through_the_real_client_the_relay_is_asked_for_the_newer_voices(respx_mock, monkeypatch, module):
    key = next(key for key in module.FILES if not key.startswith("rv-"))
    monkeypatch.setitem(module.FILES, key, dict(module.FILES[key], size=16))
    capability(respx_mock, list(protocol.FEATURES))
    route = respx_mock.post(RELAY + voice_natural_web.PATH).mock(return_value=served(b"v" * 16))
    assert await drain(voice_natural_web.relay_bytes({"file": key})) == b"v" * 16 and route.call_count == 1
