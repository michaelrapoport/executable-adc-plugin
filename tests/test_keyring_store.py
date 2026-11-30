"""Tests for OS keyring store wrapper and graceful unavailability errors."""

from __future__ import annotations

import pytest
from keyring.backends import fail as fail_backend
from keyring.errors import NoKeyringError

from exec_adc.keyring_store import KeyringStore, KeyringUnavailableError, make_keyring_key
from tests.conftest import InMemoryKeyringBackend


def test_make_keyring_key_namespacing_and_validation() -> None:
    assert make_keyring_key("default", "oidc_refresh_token") == "exec-adc:default:oidc_refresh_token"
    assert make_keyring_key("corp-prod_1", "signing_private_key_pem") == (
        "exec-adc:corp-prod_1:signing_private_key_pem"
    )

    with pytest.raises(ValueError):
        make_keyring_key("../escape", "oidc_refresh_token")
    with pytest.raises(ValueError):
        make_keyring_key("default", "bad key")


def test_keyring_store_crud_and_clear(
    keyring_store: KeyringStore,
    memory_backend: InMemoryKeyringBackend,
) -> None:
    assert keyring_store.get_secret("work", "oidc_refresh_token") is None
    assert not keyring_store.has_secret("work", "oidc_refresh_token")

    keyring_store.set_secret("work", "oidc_refresh_token", "fake-refresh-token-value")
    assert keyring_store.has_secret("work", "oidc_refresh_token")
    assert keyring_store.get_secret("work", "oidc_refresh_token") == "fake-refresh-token-value"
    assert ("exec-adc", "exec-adc:work:oidc_refresh_token") in memory_backend.dump()

    deleted = keyring_store.clear_profile("work")
    assert deleted == ["oidc_refresh_token"]
    assert keyring_store.get_secret("work", "oidc_refresh_token") is None
    assert keyring_store.delete_secret("work", "oidc_refresh_token") is False


def test_keyring_store_graceful_error_when_headless_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("exec_adc.keyring_store.keyring.get_keyring", lambda: fail_backend.Keyring())
    store = KeyringStore()
    with pytest.raises(KeyringUnavailableError, match="D-Bus Secret Service"):
        store.get_secret("default", "oidc_refresh_token")

    class BrokenBackend:
        def get_password(self, service_name: str, username: str) -> str | None:
            raise NoKeyringError("no backend")

        def set_password(self, service_name: str, username: str, password: str) -> None:
            raise NoKeyringError("no backend")

        def delete_password(self, service_name: str, username: str) -> None:
            raise NoKeyringError("no backend")

    broken_store = KeyringStore(backend=BrokenBackend())
    with pytest.raises(KeyringUnavailableError, match="OS keyring backend is unavailable"):
        broken_store.set_secret("default", "oidc_refresh_token", "abc")
