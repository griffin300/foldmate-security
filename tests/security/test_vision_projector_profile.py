"""Vision: GPU or CPU (2026-10-23) through the saved profile: the choice is kept per model, loads
with --no-mmproj-offload, and a profile saved before the option still loads as GPU (Vision on) or
Off (Vision off). Synthetic models only; the load is faked, so nothing is started."""

from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell import model_controls
from bot_shell.model_controls import ModelControls
from bot_shell.secure_store import EncryptedStore
from bot_shell.store import StateError
from local_llama import runtime
from tests.security.test_model_presets import fake_start, identifier, installed  # noqa: F401

BASE = {"context": 65536, "cache": "f16", "backend": "vulkan"}


def options(**changes):
    return BASE | {"runtime_options": changes}


async def test_the_place_is_kept_per_model_and_the_load_passes_it_on(installed, monkeypatch):  # noqa: F811
    model, _other, _profile = installed
    calls = []
    monkeypatch.setattr(runtime, "start", fake_start(calls))
    store = EncryptedStore(model.parent / "vision.enc", AESGCM.generate_key(bit_length=256))
    try:
        controls = ModelControls(store)
        saved = controls.save_profile(
            identifier(model), options(vision=True, vision_projector="cpu")
        )
        assert saved["profile"]["runtime_options"]["vision_projector"] == "cpu"
        assert calls == []  # Saving never loads.
        remembered = controls.saved_profiles()[identifier(model)]["runtime_options"]
        assert remembered["vision"] is True and remembered["vision_projector"] == "cpu"
        request = {"model_id": identifier(model)} | options(vision=True, vision_projector="cpu")
        await controls.change("load", request)
        config = calls[-1][0]
        assert config["runtime_options"]["vision_projector"] == "cpu"
        assert config["mmproj"].endswith("mmproj-Demo-F16.gguf")
        args = runtime.command(config, diagnostic=True)
        at = args.index("--mmproj")
        assert args[at + 2] == "--no-mmproj-offload"
    finally:
        store.close()


async def test_a_load_without_the_option_keeps_the_gpu_projector(installed, monkeypatch):  # noqa: F811
    model, _other, _profile = installed
    calls = []
    monkeypatch.setattr(runtime, "start", fake_start(calls))
    controls = ModelControls()
    await controls.change("load", {"model_id": identifier(model)} | options(vision=True))
    config = calls[-1][0]
    assert config["runtime_options"]["vision_projector"] == "gpu"
    assert "--no-mmproj-offload" not in runtime.command(config, diagnostic=True)


async def test_a_bad_place_is_refused_before_anything_loads(installed, monkeypatch):  # noqa: F811
    model, _other, _profile = installed
    calls = []
    monkeypatch.setattr(runtime, "start", fake_start(calls))
    controls = ModelControls()
    for bad in ("ram", "CPU", None):
        with pytest.raises(StateError, match="Vision projector"):
            await controls.change(
                "load",
                {"model_id": identifier(model)} | options(vision=True, vision_projector=bad),
            )
    assert calls == []


def test_a_profile_saved_before_the_option_still_loads_as_gpu(installed):  # noqa: F811
    """The profile file as it was saved before this option: no vision_projector key."""
    model, _other, profile = installed
    before = {
        "model": str(model),
        "model_bytes": model.stat().st_size,
        "context": 131072,
        "backend": "vulkan",
        "cache": "q8_0",
        "port": 8099,
        "mmproj": str(model.parent / "mmproj-Demo-F16.gguf"),
        "runtime_options": {"vision": True, "threads": 8},
    }
    profile.write_text(json.dumps(before), encoding="utf-8")
    read = runtime.read_config()
    assert read["runtime_options"] == before["runtime_options"]  # Kept as saved...
    legacy = runtime.command(read, diagnostic=True)
    explicit = runtime.command(
        read | {"runtime_options": read["runtime_options"] | {"vision_projector": "gpu"}},
        diagnostic=True,
    )
    assert legacy == explicit  # ...and launched exactly as the GPU choice.
    assert "--no-mmproj-offload" not in legacy and "--mmproj" in legacy
    off = before | {"runtime_options": {"vision": False}}
    profile.write_text(json.dumps(off), encoding="utf-8")
    assert "--mmproj" not in runtime.command(runtime.read_config(), diagnostic=True)


def test_the_option_belongs_to_each_model_when_recent_models_reset_theirs():
    assert "vision_projector" in model_controls.MODEL_OWN_OPTIONS
    assert "vision" in model_controls.MODEL_OWN_OPTIONS
