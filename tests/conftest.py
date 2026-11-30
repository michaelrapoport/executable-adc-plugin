"""Shared pytest fixtures for executable-adc-plugin tests."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from keyring.errors import PasswordDeleteError

from exec_adc.config import ProfilesStore
from exec_adc.keyring_store import KeyringStore


class InMemoryKeyringBackend:
    """In-memory KeyringBackendProtocol implementation for isolated unit tests."""

    def __init__(self) -> None:
        self._store: dict[tuple[str, str], str] = {}

    def get_password(self, service_name: str, username: str) -> str | None:
        return self._store.get((service_name, username))

    def set_password(self, service_name: str, username: str, password: str) -> None:
        self._store[(service_name, username)] = password

    def delete_password(self, service_name: str, username: str) -> None:
        key = (service_name, username)
        if key not in self._store:
            raise PasswordDeleteError("Secret not found")
        del self._store[key]

    def dump(self) -> dict[tuple[str, str], str]:
        return dict(self._store)


@pytest.fixture()
def memory_backend() -> InMemoryKeyringBackend:
    return InMemoryKeyringBackend()


@pytest.fixture()
def keyring_store(memory_backend: InMemoryKeyringBackend) -> KeyringStore:
    return KeyringStore(backend=memory_backend)


@pytest.fixture()
def profiles_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ProfilesStore:
    cfg_dir = tmp_path / "exec-adc-config"
    monkeypatch.setenv("EXEC_ADC_CONFIG_DIR", str(cfg_dir))
    return ProfilesStore(config_dir=cfg_dir)


def make_test_rsa_jwt(
    *,
    issuer: str = "https://idp.example.test",
    subject: str = "test-user@example.test",
    audience: str = "test-client-id",
    ttl_seconds: int = 300,
    extra_claims: dict[str, Any] | None = None,
) -> tuple[str, int]:
    """Generate an ephemeral RS256 JWT purely for unit testing (no real secrets)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    exp = now + ttl_seconds
    claims: dict[str, Any] = {
        "iss": issuer,
        "sub": subject,
        "aud": audience,
        "iat": now,
        "exp": exp,
    }
    if extra_claims:
        claims.update(extra_claims)
    token = jwt.encode(claims, private_key, algorithm="RS256")
    return token, exp
