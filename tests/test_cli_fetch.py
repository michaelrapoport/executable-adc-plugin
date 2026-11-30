"""Tests for CLI commands, stdout purity during fetch, and secret-free profiles.json."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from exec_adc.cli import app
from exec_adc.keyring_store import KeyringStore, KeyringUnavailableError
from tests.conftest import InMemoryKeyringBackend


@pytest.fixture()
def runner() -> CliRunner:
    return CliRunner()


def test_cli_local_jwt_configure_export_generate_fetch_logout(
    runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg_dir = tmp_path / "cfg"
    monkeypatch.setenv("EXEC_ADC_CONFIG_DIR", str(cfg_dir))

    backend = InMemoryKeyringBackend()
    kr = KeyringStore(backend=backend)
    monkeypatch.setattr("exec_adc.cli._get_keyring_store", lambda: kr)

    # 1. Configure local-jwt profile
    res = runner.invoke(
        app,
        [
            "configure",
            "--profile",
            "dev",
            "--provider",
            "local-jwt",
            "--issuer",
            "https://issuer.example.test",
            "--algorithm",
            "ES256",
            "--subject",
            "ci-runner@example.test",
        ],
    )
    assert res.exit_code == 0, res.output

    # Verify profiles.json holds NO secrets
    profiles_text = (cfg_dir / "profiles.json").read_text(encoding="utf-8")
    assert "BEGIN PRIVATE KEY" not in profiles_text
    assert "refresh_token" not in profiles_text
    assert "signing_private_key_pem" not in profiles_text

    # 2. Export JWKS
    jwks_path = tmp_path / "jwks.json"
    res_jwks = runner.invoke(app, ["export-jwks", "--profile", "dev", "--out", str(jwks_path)])
    assert res_jwks.exit_code == 0, res_jwks.output
    jwks_data = json.loads(jwks_path.read_text(encoding="utf-8"))
    assert jwks_data["keys"][0]["alg"] == "ES256"

    # 3. Generate ADC config
    adc_path = tmp_path / "adc.json"
    audience = "//iam.googleapis.com/projects/111222333/locations/global/workloadIdentityPools/dev/providers/jwt"
    res_adc = runner.invoke(
        app,
        [
            "generate-adc-config",
            "--profile",
            "dev",
            "--audience",
            audience,
            "--out",
            str(adc_path),
            "--impersonate-sa",
            "vertex-runner@example-proj.iam.gserviceaccount.com",
        ],
    )
    assert res_adc.exit_code == 0, res_adc.output
    adc_json = json.loads(adc_path.read_text(encoding="utf-8"))
    assert adc_json["type"] == "external_account"
    assert adc_json["audience"] == audience
    assert "service_account_impersonation_url" in adc_json

    # 4. Fetch must write ONLY a single valid JSON line to stdout
    cache_file = tmp_path / "sdk_cache.json"
    monkeypatch.setenv("GOOGLE_EXTERNAL_ACCOUNT_OUTPUT_FILE", str(cache_file))
    res_fetch = runner.invoke(app, ["fetch", "--profile", "dev"])
    assert res_fetch.exit_code == 0
    lines = res_fetch.stdout.splitlines()
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["version"] == 1
    assert payload["success"] is True
    assert payload["token_type"] == "urn:ietf:params:oauth:token-type:jwt"
    assert isinstance(payload["expiration_time"], int)
    assert cache_file.exists()

    # 5. Status reports presence without revealing key material
    res_status = runner.invoke(app, ["status", "--profile", "dev"])
    assert res_status.exit_code == 0
    status_json = json.loads(res_status.stdout)
    assert status_json["dev"]["keyring_credential"] == "present"
    assert "BEGIN PRIVATE KEY" not in res_status.stdout

    # 6. Logout clears secrets
    res_logout = runner.invoke(app, ["logout", "--profile", "dev"])
    assert res_logout.exit_code == 0
    assert backend.dump() == {}


def test_cli_fetch_error_outputs_clean_json_only(
    runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg_dir = tmp_path / "cfg"
    monkeypatch.setenv("EXEC_ADC_CONFIG_DIR", str(cfg_dir))

    # Missing profile -> structured PluggableErrorResponse on stdout, exit 0
    res_missing = runner.invoke(app, ["fetch", "--profile", "nonexistent"])
    assert res_missing.exit_code == 0
    err_json = json.loads(res_missing.stdout.strip())
    assert err_json["version"] == 1
    assert err_json["success"] is False
    assert err_json["code"] == "PROFILE_NOT_FOUND"

    # Keyring unavailable -> structured KEYRING_UNAVAILABLE JSON on stdout
    backend = InMemoryKeyringBackend()
    kr = KeyringStore(backend=backend)
    monkeypatch.setattr("exec_adc.cli._get_keyring_store", lambda: kr)
    runner.invoke(
        app,
        [
            "configure",
            "--profile",
            "corp",
            "--provider",
            "oidc",
            "--issuer",
            "https://idp.example.test",
            "--client-id",
            "fake-client",
        ],
    )

    def _raise_keyring() -> KeyringStore:
        raise KeyringUnavailableError("D-Bus secret service not running")

    monkeypatch.setattr("exec_adc.cli._get_keyring_store", _raise_keyring)
    res_kr = runner.invoke(app, ["fetch", "--profile", "corp"])
    assert res_kr.exit_code == 0
    kr_json = json.loads(res_kr.stdout.strip())
    assert kr_json["success"] is False
    assert kr_json["code"] == "KEYRING_UNAVAILABLE"
