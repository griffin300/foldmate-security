"""System monitor's route (GET /api/system/monitor, 1.1.75): behind the launch session, read-only, one snapshot.

Synthetic only: the engine's answer and this computer's counters are stubbed; nothing is started or contacted."""

from types import SimpleNamespace

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell import system_monitor
from bot_shell.secure_store import EncryptedStore
from bot_shell.web import ORIGIN, create_app
from local_llama import monitor, runtime
from tests.security.test_desktop_control import unlock

GIB = 2**30
KEYS = {"time", "engine", "model", "state", "progress", "tok_s", "context", "experts", "gpu", "pcie", "cpu", "ram", "disk", "requests"}
SAMPLE = {
    "cpu_percent": 9.5,
    "ram_total": 64 * GIB,
    "ram_available": 32 * GIB,
    "model_ram": None,
    "gpus": [{"key": "luid", "name": "Synthetic GPU", "vram_bytes": 24 * GIB, "vram_used": 2 * GIB, "model_vram": None, "load": 4.0}],
}
STRATA = {
    "engine": {"model": "synthetic.gguf", "max_context": 8192, "expert_slots": 12},
    "live": {"state": "reading", "queued": 0, "prompt_read": 1024, "prompt_total": 4096},
    "hardware": {"gpu_util": 12.0, "gpu_mem_used": 3 * GIB, "gpu_mem_total": 24 * GIB, "cpu": 8.0, "ram_used": 30 * GIB, "ram_total": 64 * GIB},
    "hardware_static": {"gpu_name": "Synthetic GPU", "cores": 8, "threads": 16},
    "requests": [{"time": 1765000100.0, "duration_s": 2.0, "finish": "cancel", "prompt_tokens": 4096, "reused": 0, "output_tokens": 5, "decode_tok_s": 9.0}],
}


class Sampler:
    def sample(self, server_pid=None, also=frozenset()):
        return SAMPLE


def build(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor.Monitor, "sample", lambda self, server_pid=None, also=frozenset(): SAMPLE)
    store = EncryptedStore(tmp_path / "monitor.enc", AESGCM.generate_key(bit_length=256))
    app = create_app(store, "key", models=SimpleNamespace(busy=False, listening=lambda: True, owned_model=lambda: None))
    return store, app


def test_the_route_needs_the_session_and_answers_only_reads(tmp_path, monkeypatch):
    monkeypatch.setattr(runtime, "running_engine", lambda: None)
    monkeypatch.setattr(runtime, "saved_process", lambda: None)
    store, app = build(tmp_path, monkeypatch)
    try:
        with TestClient(app, base_url=ORIGIN) as client:
            assert client.get("/api/system/monitor").status_code in (401, 403)
            headers = unlock(client)
            response = client.get("/api/system/monitor", headers=headers)
            assert response.status_code == 200
            data = response.json()
            assert set(data) == KEYS
            assert data["engine"] is None and data["state"] is None and data["requests"] is None
            assert data["gpu"]["load"] == 4.0 and data["ram"] == {"used": 32 * GIB, "total": 64 * GIB}
            assert client.post("/api/system/monitor", headers=headers).status_code == 405
    finally:
        store.close()


def test_the_route_maps_the_engines_figures_when_strata_serves(tmp_path, monkeypatch):
    monkeypatch.setattr(runtime, "running_engine", lambda: runtime.STRATA)
    asked = []

    def fake_fetch(port=runtime.PORT):
        asked.append(port)
        return STRATA

    monkeypatch.setattr(system_monitor, "fetch_strata_metrics", fake_fetch)
    store, app = build(tmp_path, monkeypatch)
    try:
        with TestClient(app, base_url=ORIGIN) as client:
            headers = unlock(client)
            data = client.get("/api/system/monitor", headers=headers).json()
    finally:
        store.close()
    assert asked == [runtime.PORT]  # One loopback read of the engine, per snapshot.
    assert set(data) == KEYS
    assert data["engine"] == "strata" and data["model"] == "synthetic.gguf"
    assert data["state"] == "reading" and data["progress"] == 0.25
    assert data["context"] == {"used": 1024, "total": 8192}
    assert data["experts"] == {"cached": 12}
    assert data["requests"][0]["status"] == "cancel"
    assert set(data["requests"][0]) == {"time", "status", "prompt_tokens", "reused", "output_tokens", "tok_s", "duration_s"}
