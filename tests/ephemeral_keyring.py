"""Test-only keyring backend for isolated subprocess integration tests."""

from __future__ import annotations

import json
import os
from pathlib import Path

from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError


class TestFileKeyring(KeyringBackend):
    """Stores test secrets in a temporary file specified by EXEC_ADC_TEST_KEYRING_FILE."""

    priority = 10

    def _path(self) -> Path:
        raw = os.environ["EXEC_ADC_TEST_KEYRING_FILE"]
        return Path(raw)

    def _load(self) -> dict[str, str]:
        path = self._path()
        if not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    def _save(self, data: dict[str, str]) -> None:
        path = self._path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")

    def get_password(self, service: str, username: str) -> str | None:
        return self._load().get(f"{service}\0{username}")

    def set_password(self, service: str, username: str, password: str) -> None:
        data = self._load()
        data[f"{service}\0{username}"] = password
        self._save(data)

    def delete_password(self, service: str, username: str) -> None:
        data = self._load()
        key = f"{service}\0{username}"
        if key not in data:
            raise PasswordDeleteError("not found")
        del data[key]
        self._save(data)
