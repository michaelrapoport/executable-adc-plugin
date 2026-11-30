"""Cross-platform OS keyring wrapper with namespaced keys and graceful errors."""

from __future__ import annotations

import re
from typing import Protocol, Sequence

import keyring
from keyring.backends import fail as fail_backend
from keyring.errors import InitError, KeyringError, NoKeyringError, PasswordDeleteError

SERVICE_NAME = "exec-adc"
_SAFE_PART_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

STANDARD_SECRET_KEYS: tuple[str, ...] = (
    "oidc_refresh_token",
    "oidc_id_token",
    "signing_private_key_pem",
    "signing_key_id",
)


class KeyringUnavailableError(RuntimeError):
    """Raised when no usable OS keyring backend is available."""


class KeyringBackendProtocol(Protocol):
    """Minimal keyring backend interface for dependency injection and testing."""

    def get_password(self, service_name: str, username: str) -> str | None: ...
    def set_password(self, service_name: str, username: str, password: str) -> None: ...
    def delete_password(self, service_name: str, username: str) -> None: ...


def make_keyring_key(profile: str, key_name: str) -> str:
    """Build the namespaced keyring identifier ``exec-adc:<profile>:<key_name>``."""
    if not _SAFE_PART_PATTERN.match(profile):
        raise ValueError(f"Invalid profile name '{profile}'.")
    if not _SAFE_PART_PATTERN.match(key_name):
        raise ValueError(f"Invalid keyring key name '{key_name}'.")
    return f"{SERVICE_NAME}:{profile}:{key_name}"


class KeyringStore:
    """Safe OS credential manager wrapper that never leaks stored secrets."""

    def __init__(self, backend: KeyringBackendProtocol | None = None) -> None:
        self._backend = backend

    def _resolve_backend(self) -> KeyringBackendProtocol:
        if self._backend is not None:
            return self._backend
        try:
            active = keyring.get_keyring()
        except (NoKeyringError, InitError, KeyringError) as exc:
            raise KeyringUnavailableError(self._unavailable_message()) from exc

        if isinstance(active, fail_backend.Keyring):
            raise KeyringUnavailableError(self._unavailable_message())
        return active

    @staticmethod
    def _unavailable_message() -> str:
        return (
            "OS keyring backend is unavailable. On headless Linux, ensure a D-Bus "
            "Secret Service (gnome-keyring or kwallet) or supported keyring backend "
            "is running and unlocked."
        )

    def get_secret(self, profile: str, key_name: str) -> str | None:
        """Retrieve a secret from the OS keyring, or None if absent."""
        namespaced_key = make_keyring_key(profile, key_name)
        backend = self._resolve_backend()
        try:
            return backend.get_password(SERVICE_NAME, namespaced_key)
        except (NoKeyringError, InitError) as exc:
            raise KeyringUnavailableError(self._unavailable_message()) from exc
        except KeyringError as exc:
            raise KeyringUnavailableError(
                f"Failed to read secret from OS keyring: {type(exc).__name__}"
            ) from exc

    def set_secret(self, profile: str, key_name: str, value: str) -> None:
        """Store a secret in the OS keyring under ``exec-adc:<profile>:<key_name>``."""
        if not value:
            raise ValueError("Secret value must not be empty.")
        namespaced_key = make_keyring_key(profile, key_name)
        backend = self._resolve_backend()
        try:
            backend.set_password(SERVICE_NAME, namespaced_key, value)
        except (NoKeyringError, InitError) as exc:
            raise KeyringUnavailableError(self._unavailable_message()) from exc
        except KeyringError as exc:
            raise KeyringUnavailableError(
                f"Failed to store secret in OS keyring: {type(exc).__name__}"
            ) from exc

    def delete_secret(self, profile: str, key_name: str) -> bool:
        """Delete a secret from the OS keyring. Returns True if deleted, False if absent."""
        namespaced_key = make_keyring_key(profile, key_name)
        backend = self._resolve_backend()
        try:
            backend.delete_password(SERVICE_NAME, namespaced_key)
            return True
        except PasswordDeleteError:
            return False
        except (NoKeyringError, InitError) as exc:
            raise KeyringUnavailableError(self._unavailable_message()) from exc
        except KeyringError as exc:
            raise KeyringUnavailableError(
                f"Failed to delete secret from OS keyring: {type(exc).__name__}"
            ) from exc

    def has_secret(self, profile: str, key_name: str) -> bool:
        """Return True if a secret exists in the OS keyring without exposing its value."""
        return self.get_secret(profile, key_name) is not None

    def clear_profile(
        self,
        profile: str,
        key_names: Sequence[str] = STANDARD_SECRET_KEYS,
    ) -> list[str]:
        """Delete all known secrets for a profile and return the deleted key names."""
        deleted: list[str] = []
        for key_name in key_names:
            if self.delete_secret(profile, key_name):
                deleted.append(key_name)
        return deleted
