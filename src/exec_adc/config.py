"""Non-secret profile storage and Google external_account ADC config generator."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import sys
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from exec_adc.protocol import TOKEN_TYPE_JWT

ProviderType = Literal["oidc", "local-jwt"]
AlgorithmType = Literal["RS256", "ES256"]

_PROFILE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SA_EMAIL_PATTERN = re.compile(r"^[^/\s@]+@[^/\s@]+\.[^/\s@]+$")

DEFAULT_TOKEN_URL = "https://sts.googleapis.com/v1/token"
DEFAULT_TIMEOUT_MILLIS = 30_000
MIN_TIMEOUT_MILLIS = 5_000
MAX_TIMEOUT_MILLIS = 120_000


class ProfileNotFoundError(KeyError):
    """Raised when a requested profile does not exist in profiles.json."""


class ProfileConfig(BaseModel):
    """Non-secret profile metadata stored on disk in profiles.json."""

    model_config = ConfigDict(extra="forbid")

    name: str
    provider: ProviderType
    issuer: str = Field(min_length=1)
    client_id: str | None = None
    scopes: list[str] = Field(default_factory=lambda: ["openid", "profile", "email"])
    audience: str | None = None
    subject: str | None = None
    algorithm: AlgorithmType = "RS256"
    token_ttl_seconds: int = Field(default=300, ge=60, le=3600)
    clock_skew_seconds: int = Field(default=30, ge=0, le=300)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        if not _PROFILE_NAME_PATTERN.match(value):
            raise ValueError(
                "Profile name must start with an alphanumeric character and contain only "
                "alphanumerics, '.', '_', or '-' (max 64 chars)."
            )
        return value

    @field_validator("issuer")
    @classmethod
    def _validate_issuer(cls, value: str) -> str:
        cleaned = value.strip()
        if not (cleaned.startswith("https://") or cleaned.startswith("http://127.0.0.1") or cleaned.startswith("http://localhost")):
            raise ValueError(
                "Issuer must be an https:// URL (or http://127.0.0.1 / http://localhost for local testing)."
            )
        return cleaned.rstrip("/")

    @field_validator("scopes")
    @classmethod
    def _validate_scopes(cls, value: list[str]) -> list[str]:
        cleaned = [item.strip() for item in value if item and item.strip()]
        if not cleaned:
            return ["openid"]
        return cleaned

    @model_validator(mode="after")
    def _validate_provider_fields(self) -> "ProfileConfig":
        if self.provider == "oidc" and not (self.client_id and self.client_id.strip()):
            raise ValueError("client_id is required when provider is 'oidc'.")
        return self


class ProfilesFile(BaseModel):
    """Top-level schema for ~/.config/exec-adc/profiles.json."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    profiles: dict[str, ProfileConfig] = Field(default_factory=dict)


def default_config_dir() -> Path:
    """Resolve the configuration directory (~/.config/exec-adc or EXEC_ADC_CONFIG_DIR)."""
    override = os.environ.get("EXEC_ADC_CONFIG_DIR")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".config" / "exec-adc"


class ProfilesStore:
    """Persists non-secret profile metadata to profiles.json."""

    def __init__(self, config_dir: Path | str | None = None) -> None:
        self.config_dir = Path(config_dir) if config_dir is not None else default_config_dir()
        self.profiles_path = self.config_dir / "profiles.json"

    def load(self) -> ProfilesFile:
        if not self.profiles_path.exists():
            return ProfilesFile()
        raw = json.loads(self.profiles_path.read_text(encoding="utf-8"))
        return ProfilesFile.model_validate(raw)

    def save(self, data: ProfilesFile) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(data.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"
        self.profiles_path.write_text(serialized, encoding="utf-8")
        if os.name == "posix":
            os.chmod(self.profiles_path, 0o600)

    def get_profile(self, name: str) -> ProfileConfig:
        data = self.load()
        profile = data.profiles.get(name)
        if profile is None:
            raise ProfileNotFoundError(
                f"Profile '{name}' is not configured. Run 'exec-adc configure --profile {name} ...'."
            )
        return profile

    def upsert_profile(self, profile: ProfileConfig) -> None:
        data = self.load()
        data.profiles[profile.name] = profile
        self.save(data)

    def delete_profile(self, name: str) -> bool:
        data = self.load()
        if name not in data.profiles:
            return False
        del data.profiles[name]
        self.save(data)
        return True

    def list_profiles(self) -> dict[str, ProfileConfig]:
        return dict(self.load().profiles)


def resolve_executable_command(
    profile: str,
    executable_path: str | Path | None = None,
) -> str:
    """Resolve a shlex-safe, shell-free command string for google.auth.pluggable."""
    if not _PROFILE_NAME_PATTERN.match(profile):
        raise ValueError(f"Invalid profile name '{profile}'.")

    if executable_path is not None:
        raw_cmd = str(executable_path).strip()
        if not raw_cmd:
            raise ValueError("executable_path must not be empty.")
        # Allow explicit "python -m exec_adc" style invocations if passed, or quote path.
        if " -m " in raw_cmd:
            return f"{raw_cmd} fetch --profile {profile}"
        posix_exe = Path(raw_cmd).expanduser().resolve().as_posix()
        return f"{shlex.quote(posix_exe)} fetch --profile {profile}"

    candidate = Path(sys.executable).parent / ("exec-adc.exe" if os.name == "nt" else "exec-adc")
    if candidate.exists():
        return f"{shlex.quote(candidate.resolve().as_posix())} fetch --profile {profile}"

    which_path = shutil.which("exec-adc")
    if which_path:
        return f"{shlex.quote(Path(which_path).resolve().as_posix())} fetch --profile {profile}"

    py_exe = Path(sys.executable).resolve().as_posix()
    return f"{shlex.quote(py_exe)} -m exec_adc fetch --profile {profile}"


def build_external_account_config(
    profile: str,
    audience: str,
    *,
    impersonate_sa: str | None = None,
    output_file: str | Path | None = None,
    timeout_millis: int = DEFAULT_TIMEOUT_MILLIS,
    executable_path: str | Path | None = None,
    token_url: str = DEFAULT_TOKEN_URL,
    subject_token_type: str = TOKEN_TYPE_JWT,
    workforce_pool_user_project: str | None = None,
) -> dict[str, Any]:
    """Generate a Google Cloud external_account ADC JSON configuration dictionary."""
    clean_audience = audience.strip()
    if not clean_audience:
        raise ValueError("audience must not be empty.")
    if not (MIN_TIMEOUT_MILLIS <= timeout_millis <= MAX_TIMEOUT_MILLIS):
        raise ValueError(
            f"timeout_millis must be between {MIN_TIMEOUT_MILLIS} and {MAX_TIMEOUT_MILLIS}."
        )

    executable_cfg: dict[str, Any] = {
        "command": resolve_executable_command(profile, executable_path=executable_path),
        "timeout_millis": timeout_millis,
    }
    if output_file is not None and str(output_file).strip():
        executable_cfg["output_file"] = Path(output_file).expanduser().resolve().as_posix()

    config: dict[str, Any] = {
        "type": "external_account",
        "audience": clean_audience,
        "subject_token_type": subject_token_type,
        "token_url": token_url,
        "credential_source": {
            "executable": executable_cfg,
        },
    }

    if impersonate_sa is not None and impersonate_sa.strip():
        sa_email = impersonate_sa.strip()
        if not _SA_EMAIL_PATTERN.match(sa_email):
            raise ValueError(f"Invalid service account email '{sa_email}'.")
        config["service_account_impersonation_url"] = (
            f"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{sa_email}:generateAccessToken"
        )

    if workforce_pool_user_project is not None and workforce_pool_user_project.strip():
        config["workforce_pool_user_project"] = workforce_pool_user_project.strip()

    return config
