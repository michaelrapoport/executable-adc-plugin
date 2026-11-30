"""Google Pluggable Auth executable stdout JSON protocol models and emitters."""

from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Literal, TextIO

from pydantic import BaseModel, ConfigDict, Field, field_validator

PLUGGABLE_VERSION = 1
TOKEN_TYPE_JWT = "urn:ietf:params:oauth:token-type:jwt"
TOKEN_TYPE_ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token"
TOKEN_TYPE_SAML2 = "urn:ietf:params:oauth:token-type:saml2"

SUPPORTED_OIDC_TOKEN_TYPES = frozenset({TOKEN_TYPE_JWT, TOKEN_TYPE_ID_TOKEN})

_JWT_PATTERN = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}")


def redact_secrets(text: str) -> str:
    """Redact JWT-like tokens or credential values from diagnostic messages."""
    return _JWT_PATTERN.sub("[REDACTED_TOKEN]", text)


class PluggableSuccessResponse(BaseModel):
    """Stdout JSON envelope emitted on successful token retrieval."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = Field(default=PLUGGABLE_VERSION)
    success: Literal[True] = Field(default=True)
    token_type: str = Field(default=TOKEN_TYPE_JWT)
    id_token: str = Field(min_length=1)
    expiration_time: int = Field(ge=0)

    @field_validator("token_type")
    @classmethod
    def _validate_token_type(cls, value: str) -> str:
        if value not in SUPPORTED_OIDC_TOKEN_TYPES:
            raise ValueError(
                f"Unsupported token_type '{value}'. Expected one of {sorted(SUPPORTED_OIDC_TOKEN_TYPES)}."
            )
        return value


class PluggableErrorResponse(BaseModel):
    """Stdout JSON envelope emitted on failure."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = Field(default=PLUGGABLE_VERSION)
    success: Literal[False] = Field(default=False)
    code: str = Field(min_length=1)
    message: str = Field(min_length=1)

    @field_validator("message")
    @classmethod
    def _redact_message(cls, value: str) -> str:
        return redact_secrets(value)


def _atomic_write_text(path: Path, content: str) -> None:
    """Write text atomically to a target file path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".exec-adc-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        if os.name == "posix":
            os.chmod(tmp_path, 0o600)
        tmp_path.replace(path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def emit_success(
    id_token: str,
    expiration_time: int,
    token_type: str = TOKEN_TYPE_JWT,
    stream: TextIO | None = None,
    output_file: str | Path | None = None,
) -> PluggableSuccessResponse:
    """Serialize and write a PluggableSuccessResponse as single-line JSON to stdout."""
    payload = PluggableSuccessResponse(
        version=PLUGGABLE_VERSION,
        success=True,
        token_type=token_type,
        id_token=id_token,
        expiration_time=int(expiration_time),
    )
    serialized = payload.model_dump_json()

    target_stream = stream if stream is not None else sys.stdout
    target_stream.write(serialized + "\n")
    target_stream.flush()

    if output_file is not None and str(output_file).strip():
        _atomic_write_text(Path(output_file), serialized + "\n")

    return payload


def emit_error(
    code: str,
    message: str,
    stream: TextIO | None = None,
) -> PluggableErrorResponse:
    """Serialize and write a PluggableErrorResponse as single-line JSON to stdout."""
    payload = PluggableErrorResponse(
        version=PLUGGABLE_VERSION,
        success=False,
        code=code,
        message=redact_secrets(message),
    )
    serialized = payload.model_dump_json()
    target_stream = stream if stream is not None else sys.stdout
    target_stream.write(serialized + "\n")
    target_stream.flush()
    return payload
