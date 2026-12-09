"""Security review #9 and #10: a single-use launch key, and headers on unexpected errors."""

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell.secure_store import EncryptedStore
from bot_shell.web import HEADERS, ORIGIN, create_app


def app_with(tmp_path, **options):
    store = EncryptedStore(tmp_path / "s.enc", AESGCM.generate_key(bit_length=256))
    return create_app(store, "first-key", **options)


def unlock(client, key):
    return client.post("/api/unlock", json={"key": key}, headers={"Origin": ORIGIN})


def test_the_launch_key_works_once_and_the_launcher_gets_the_next(tmp_path):
    saved = []
    app = app_with(tmp_path, on_launch_key=saved.append)
    with TestClient(app, base_url=ORIGIN) as client:
        assert unlock(client, "first-key").status_code == 200
        assert len(saved) == 1 and saved[0] != "first-key"
        assert unlock(client, "first-key").status_code == 403  # The command-line copy is spent.
        assert unlock(client, saved[0]).status_code == 200  # The next launch reads the new one.
        assert len(saved) == 2


def test_a_failed_key_write_keeps_the_current_key(tmp_path):
    def broken(key):
        raise OSError("disk full")

    app = app_with(tmp_path, on_launch_key=broken)
    with TestClient(app, base_url=ORIGIN) as client:
        assert unlock(client, "first-key").status_code == 200
        assert unlock(client, "first-key").status_code == 200


def test_without_a_launcher_the_key_is_not_rotated(tmp_path):
    with TestClient(app_with(tmp_path), base_url=ORIGIN) as client:
        assert unlock(client, "first-key").status_code == 200
        assert unlock(client, "first-key").status_code == 200


def test_unexpected_errors_keep_the_security_headers_and_hide_details(tmp_path):
    app = app_with(tmp_path)

    @app.get("/api/fixture-crash")
    async def crash():
        raise RuntimeError("secret-token-in-provider-message")

    with TestClient(app, base_url=ORIGIN, raise_server_exceptions=False) as client:
        response = client.get("/api/fixture-crash")
    assert response.status_code == 500
    assert "secret-token" not in response.text
    for name, value in HEADERS.items():
        assert response.headers.get(name) == value
