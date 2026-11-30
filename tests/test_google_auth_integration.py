"""End-to-end integration test with official google-auth Pluggable Credentials."""

from __future__ import annotations

import json
import os
import sys
import urllib.parse
from pathlib import Path
from typing import Any

import google.auth
import jwt
import pytest
from google.auth import exceptions as google_exceptions
from google.auth import pluggable
from google.auth.transport import Request, Response

from exec_adc.config import ProfileConfig, ProfilesStore, build_external_account_config
from exec_adc.keyring_store import KeyringStore
from exec_adc.providers.local_jwt import LocalJWTProvider


class _MockHTTPResponse(Response):
    def __init__(self, status: int, body: dict[str, Any]) -> None:
        self._status = status
        self._headers = {"content-type": "application/json"}
        self._data = json.dumps(body).encode("utf-8")

    @property
    def status(self) -> int:
        return self._status

    @property
    def headers(self) -> dict[str, str]:
        return self._headers

    @property
    def data(self) -> bytes:
        return self._data


class _MockSTSTransport(Request):
    """Captures outgoing Google STS token-exchange calls without network access."""

    def __init__(
        self,
        jwks_dict: dict[str, Any],
        expected_audience: str,
        expected_subject: str = "exec-adc:integration-test",
    ) -> None:
        self.calls: list[dict[str, Any]] = []
        self.jwks_dict = jwks_dict
        self.expected_audience = expected_audience
        self.expected_subject = expected_subject

    def __call__(
        self,
        url: str,
        method: str = "GET",
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> Response:
        parsed_body: dict[str, list[str]] = {}
        if body:
            parsed_body = urllib.parse.parse_qs(body.decode("utf-8"))
        self.calls.append(
            {
                "url": url,
                "method": method,
                "headers": dict(headers or {}),
                "form": parsed_body,
            }
        )

        if url == "https://sts.googleapis.com/v1/token" and method == "POST":
            subject_token = parsed_body["subject_token"][0]
            signing_key = jwt.PyJWK.from_dict(self.jwks_dict["keys"][0]).key
            decoded = jwt.decode(
                subject_token,
                signing_key,
                algorithms=["RS256"],
                audience=self.expected_audience,
                issuer="https://local-wif-test.example.test",
            )
            assert decoded["sub"] == self.expected_subject
            return _MockHTTPResponse(
                200,
                {
                    "access_token": "mocked-gcp-federated-access-token",
                    "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
            )

        return _MockHTTPResponse(404, {"error": "unexpected_url"})


def test_google_auth_load_credentials_from_file_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg_dir = tmp_path / "exec-adc-cfg"
    keyring_file = tmp_path / "test-keyring.json"
    tests_dir = Path(__file__).resolve().parent

    monkeypatch.setenv("EXEC_ADC_CONFIG_DIR", str(cfg_dir))
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "ephemeral_keyring.TestFileKeyring")
    monkeypatch.setenv("EXEC_ADC_TEST_KEYRING_FILE", str(keyring_file))
    existing_pythonpath = os.environ.get("PYTHONPATH")
    monkeypatch.setenv(
        "PYTHONPATH",
        f"{tests_dir}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else str(tests_dir),
    )
    monkeypatch.setenv("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", "1")

    audience = (
        "//iam.googleapis.com/projects/123456789012/locations/global/"
        "workloadIdentityPools/dev-pool/providers/exec-adc-test"
    )
    profile = ProfileConfig(
        name="integration-test",
        provider="local-jwt",
        issuer="https://local-wif-test.example.test",
        audience=audience,
        algorithm="RS256",
        token_ttl_seconds=300,
    )
    ProfilesStore(config_dir=cfg_dir).upsert_profile(profile)

    # Ensure keypair & export JWKS via KeyringStore (uses TestFileKeyring via env)
    kr = KeyringStore()
    jwks = LocalJWTProvider(profile=profile, keyring_store=kr).export_jwks()

    # Generate external_account JSON pointing to python -m exec_adc inside .venv
    py_posix = Path(sys.executable).resolve().as_posix()
    output_cache = tmp_path / "cached_subject_token.json"
    adc_config = build_external_account_config(
        profile="integration-test",
        audience=audience,
        output_file=output_cache,
        executable_path=f"{py_posix} -m exec_adc",
    )
    adc_file = tmp_path / "external_account_adc.json"
    adc_file.write_text(json.dumps(adc_config, indent=2), encoding="utf-8")

    mock_transport = _MockSTSTransport(jwks_dict=jwks, expected_audience=audience)

    # Load via official google.auth.load_credentials_from_file()
    credentials, project_id = google.auth.load_credentials_from_file(
        str(adc_file),
        request=mock_transport,
    )
    assert isinstance(credentials, pluggable.Credentials)
    assert project_id is None

    # Refresh triggers real subprocess invocation of `exec_adc fetch` -> STS mock exchange
    credentials.refresh(mock_transport)
    assert credentials.token == "mocked-gcp-federated-access-token"
    assert len(mock_transport.calls) == 1
    sts_call = mock_transport.calls[0]
    assert sts_call["url"] == "https://sts.googleapis.com/v1/token"
    assert sts_call["form"]["audience"] == [audience]
    assert sts_call["form"]["subject_token_type"] == ["urn:ietf:params:oauth:token-type:jwt"]
    assert output_cache.exists()


def test_google_auth_rejects_when_allow_executables_not_set(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", raising=False)

    audience = "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/p/providers/prov"
    adc_config = build_external_account_config(
        profile="default",
        audience=audience,
        executable_path=f"{Path(sys.executable).resolve().as_posix()} -m exec_adc",
    )
    adc_file = tmp_path / "adc.json"
    adc_file.write_text(json.dumps(adc_config), encoding="utf-8")

    mock_transport = _MockSTSTransport(jwks_dict={"keys": []}, expected_audience=audience)
    credentials, _ = google.auth.load_credentials_from_file(str(adc_file), request=mock_transport)

    with pytest.raises(google_exceptions.MalformedError, match="GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES"):
        credentials.refresh(mock_transport)


def test_google_auth_cached_output_file_and_structured_error_propagation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg_dir = tmp_path / "exec-adc-cfg"
    keyring_file = tmp_path / "test-keyring.json"
    tests_dir = Path(__file__).resolve().parent

    monkeypatch.setenv("EXEC_ADC_CONFIG_DIR", str(cfg_dir))
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "ephemeral_keyring.TestFileKeyring")
    monkeypatch.setenv("EXEC_ADC_TEST_KEYRING_FILE", str(keyring_file))
    existing_pythonpath = os.environ.get("PYTHONPATH")
    monkeypatch.setenv(
        "PYTHONPATH",
        f"{tests_dir}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else str(tests_dir),
    )
    monkeypatch.setenv("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", "1")

    audience = (
        "//iam.googleapis.com/projects/123456789012/locations/global/"
        "workloadIdentityPools/dev-pool/providers/exec-adc-test"
    )
    profile = ProfileConfig(
        name="cache-test",
        provider="local-jwt",
        issuer="https://local-wif-test.example.test",
        audience=audience,
        algorithm="RS256",
        token_ttl_seconds=300,
    )
    ProfilesStore(config_dir=cfg_dir).upsert_profile(profile)
    kr = KeyringStore()
    jwks = LocalJWTProvider(profile=profile, keyring_store=kr).export_jwks()

    output_cache = tmp_path / "cached_subject_token.json"
    exec_adc_bin = Path(sys.executable).parent / ("exec-adc.exe" if os.name == "nt" else "exec-adc")
    adc_config = build_external_account_config(
        profile="cache-test",
        audience=audience,
        output_file=output_cache,
        executable_path=exec_adc_bin if exec_adc_bin.exists() else None,
    )
    adc_file = tmp_path / "external_account_adc.json"
    adc_file.write_text(json.dumps(adc_config, indent=2), encoding="utf-8")

    mock_transport = _MockSTSTransport(
        jwks_dict=jwks,
        expected_audience=audience,
        expected_subject="exec-adc:cache-test",
    )
    credentials = pluggable.Credentials.from_file(str(adc_file))

    # First refresh spawns exec-adc executable and populates output_file cache
    credentials.refresh(mock_transport)
    assert credentials.token == "mocked-gcp-federated-access-token"
    assert output_cache.exists()

    # Delete profile and confirm cached output_file still satisfies refresh while unexpired
    ProfilesStore(config_dir=cfg_dir).delete_profile("cache-test")
    credentials.refresh(mock_transport)
    assert credentials.token == "mocked-gcp-federated-access-token"

    # Remove cache file -> executable returns PROFILE_NOT_FOUND JSON -> google-auth raises RefreshError
    output_cache.unlink()
    with pytest.raises(google_exceptions.RefreshError, match="PROFILE_NOT_FOUND"):
        credentials.refresh(mock_transport)
