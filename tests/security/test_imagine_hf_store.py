"""Imagine's Hugging Face path through the REAL model store (W646, bot_shell/imagine_store.py) with W646's adapters
(bot_shell/imagine_hub.py). The store is wired the way W636's make_store wires it, but on the direct client: an
un-curated repository is read through the Models page's inspect and download routes, and the store refuses what it
must (gated, an unknown family, a family whose companions aren't in the catalog, several weight files). Hugging Face
is stubbed with respx; no model file is downloaded."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from bot_shell import imagine_hub, imagine_store, lockdown, model_hub_client
from tests.security.test_imagine_hf import REPO, REV, SHA, detail, hf


def gguf_header(architecture: str) -> bytes:
    """A GGUF v3 header with one string key, general.architecture (built as data; never executed)."""
    key, value = b"general.architecture", architecture.encode()
    kv = (
        struct.pack("<Q", len(key))
        + key
        + struct.pack("<I", 8)
        + struct.pack("<Q", len(value))
        + value
    )
    return b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + kv


def synthetic(architecture: str, size: int = 2048) -> bytes:
    head = gguf_header(architecture)
    return head + b"\x00" * (size - len(head))


@pytest.fixture(autouse=True)
def quiet():
    lockdown._active = False
    yield
    lockdown._active = False


async def lookup(data: dict) -> dict:
    """The Models page's lookup in direct mode (what make_store passes when Tor is off)."""
    return await model_hub_client.direct_lookup(data)


def read_bytes(data: dict):
    return model_hub_client.direct_file_bytes(data)


def pins_open(item, offset):
    raise AssertionError("no curated pins are used in this test")


def store_for(root: Path) -> imagine_store.Store:
    return imagine_store.Store(
        root,
        [],
        {},
        imagine_hub.Downloader(read_bytes, pins_open),
        hub_metadata=imagine_hub.metadata_reader(lookup),
        hub_header=imagine_hub.header_reader(read_bytes),
        autorun=False,
    )


def refusal_code(error) -> str:
    return getattr(error, "code", "")


def test_gated_repository_is_refused_before_any_file_is_read(tmp_path):
    name = "synthetic-Q4_0.gguf"
    files = [(name, 2048, SHA)]
    with hf({REPO: detail(REPO, files, gated="manual", arch="qwen_image")}) as calls:
        with pytest.raises(imagine_store.StoreError) as raised:
            store_for(tmp_path).resolve_remote(REPO)
    assert refusal_code(raised.value) == "gated"
    assert not any("/resolve/" in str(call.url) for call in calls)  # Nothing downloaded or read.


def test_unknown_family_is_refused_with_the_store_key(tmp_path):
    name = "synthetic-Q4_0.gguf"
    data = synthetic("qwen_image")
    files = [(name, len(data), SHA)]
    with hf({REPO: detail(REPO, files, arch="qwen_image")}, blobs={f"{REPO}/{name}": data}):
        with pytest.raises(imagine_store.StoreError) as raised:
            store_for(tmp_path).resolve_remote(REPO)
    assert refusal_code(raised.value) in {"family", "companions"}  # 1.1.24: no unverified refusal.


def test_a_known_family_without_its_companions_in_the_catalog_is_refused(tmp_path):
    name = "synthetic-Q4_0.gguf"
    data = synthetic("flux")
    files = [(name, len(data), SHA)]
    with hf({REPO: detail(REPO, files, arch="flux")}, blobs={f"{REPO}/{name}": data}):
        with pytest.raises(imagine_store.StoreError) as raised:
            store_for(tmp_path).resolve_remote(REPO)
    assert refusal_code(raised.value) in {"companions", "missing"}


def test_several_weight_files_are_refused_until_one_is_chosen(tmp_path):
    files = [("a-Q4_0.gguf", 2048, SHA), ("a-Q8_0.gguf", 4096, SHA)]
    with hf({REPO: detail(REPO, files, arch="flux")}):
        with pytest.raises(imagine_store.StoreError) as raised:
            store_for(tmp_path).resolve_remote(REPO)
    assert refusal_code(raised.value) == "weights"


def test_the_metadata_adapter_is_the_one_the_store_reads():
    files = [("only-Q4_0.gguf", 2048, SHA)]
    with hf({REPO: detail(REPO, files, arch="flux")}):
        info = imagine_hub.metadata_reader(lookup)(REPO)
    assert info == {
        "revision": REV,
        "gated": False,
        "license": "apache-2.0",
        "base_model": "example/base",  # 1.1.77: which entry's settings its file runs with (Store.original_of).
        "files": [{"path": "only-Q4_0.gguf", "size": 2048, "sha256": SHA}],
    }


def safetensors_header(names: list[str]) -> bytes:
    """A safetensors header (the JSON after its 8-byte length) with the given tensor names, as data."""
    import json

    body = json.dumps({n: {"dtype": "F16", "shape": [1], "data_offsets": [0, 2]} for n in names}).encode()
    return struct.pack("<Q", len(body)) + body + b"\x00" * 64


def gguf_with_tensors(architecture: str, names: list[str], size: int = 4096) -> bytes:
    """A GGUF v3 file head that lists tensors by name (data only; nothing is executed)."""
    key, value = b"general.architecture", architecture.encode()
    kv = struct.pack("<Q", len(key)) + key + struct.pack("<I", 8) + struct.pack("<Q", len(value)) + value
    infos = b"".join(
        struct.pack("<Q", len(n)) + n.encode() + struct.pack("<I", 1) + struct.pack("<Q", 1) + struct.pack("<IQ", 0, 0)
        for n in names
    )
    head = b"GGUF" + struct.pack("<IQQ", 3, len(names), 1) + kv + infos
    return head + b"\x00" * (size - len(head))


FLUX_LORA = [
    "double_blocks.0.img_attn.qkv.lora_down.weight",
    "double_blocks.0.img_attn.qkv.lora_up.weight",
    "single_blocks.0.linear1.lora_down.weight",
]
FLUX_MODEL = ["double_blocks.0.img_attn.qkv.weight", "single_blocks.0.linear1.weight"]


def test_a_lora_is_told_from_a_whole_model_by_its_tensor_names():
    assert imagine_store.is_lora(safetensors_header(FLUX_LORA))
    assert imagine_store.is_lora(safetensors_header(["lora_unet_down_blocks_0.lora_A.weight"]))
    assert imagine_store.is_lora(gguf_with_tensors("flux", FLUX_LORA))
    assert not imagine_store.is_lora(safetensors_header(FLUX_MODEL))
    assert not imagine_store.is_lora(gguf_with_tensors("flux", FLUX_MODEL))
    assert not imagine_store.is_lora(b"not a weights file")


def test_a_lora_file_is_refused_even_when_its_tensor_names_look_like_a_family(tmp_path):
    """1.1.68 (HFEXPLORE): Explore's Hugging Face cards are LoRAs. A FLUX LoRA names its tensors like the FLUX
    checkpoint (double_blocks, single_blocks) plus lora_down/lora_up, so the family check alone would have taken it
    as a whole model. The store says plainly that it is a LoRA."""
    name = "synthetic-lora-Q8_0.gguf"
    data = gguf_with_tensors("flux", FLUX_LORA)
    files = [(name, len(data), SHA)]
    with hf({REPO: detail(REPO, files, arch="flux")}, blobs={f"{REPO}/{name}": data}):
        with pytest.raises(imagine_store.StoreError) as raised:
            store_for(tmp_path).resolve_remote(REPO)
    assert refusal_code(raised.value) == "lora"
    assert "yet" not in str(raised.value).lower()
