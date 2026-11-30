"""Tests for Google Pluggable Auth stdout JSON protocol."""

from __future__ import annotations

import io
import json
import time
from pathlib import Path

import pytest
from google.auth import exceptions as google_exceptions
from google.auth import pluggable
from pydantic import ValidationError

from exec_adc.protocol import (
    PLUGGABLE_VERSION,
    TOKEN_TYPE_ID_TOKEN,
    TOKEN_TYPE_JWT,
    PluggableErrorResponse,
    PluggableSuccessResponse,
    emit_error,
    emit_success,
)


def test_emit_success_writes_single_line_pluggable_json(tmp_path: Path) -> None:
    stream = io.StringIO()
    cache_file = tmp_path / "cached_token.json"
    exp = int(time.time()) + 300
    fake_token = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig"

    model = emit_success(
        id_token=fake_token,
        expiration_time=exp,
        token_type=TOKEN_TYPE_JWT,
        stream=stream,
        output_file=cache_file,
    )

    raw_output = stream.getvalue()
    assert raw_output.endswith("\n")
    lines = raw_output.splitlines()
    assert len(lines) == 1

    parsed = json.loads(lines[0])
    assert parsed == {
        "version": 1,
        "success": True,
        "token_type": TOKEN_TYPE_JWT,
        "id_token": fake_token,
        "expiration_time": exp,
    }
    assert isinstance(parsed["expiration_time"], int)
    assert model.version == PLUGGABLE_VERSION

    # Also persisted cleanly to output_file
    assert cache_file.exists()
    assert json.loads(cache_file.read_text(encoding="utf-8")) == parsed


def test_emit_error_redacts_tokens_and_formats_json() -> None:
    stream = io.StringIO()
    leaked_like_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef123456"

    emit_error(
        code="TOKEN_EXPIRED",
        message=f"Refresh failed for token {leaked_like_jwt}",
        stream=stream,
    )

    lines = stream.getvalue().splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["version"] == 1
    assert parsed["success"] is False
    assert parsed["code"] == "TOKEN_EXPIRED"
    assert leaked_like_jwt not in parsed["message"]
    assert "[REDACTED_TOKEN]" in parsed["message"]


def test_protocol_rejects_unsupported_token_type_or_empty_token() -> None:
    with pytest.raises(ValidationError):
        PluggableSuccessResponse(
            id_token="abc",
            expiration_time=12345,
            token_type="urn:unsupported:type",
        )
    with pytest.raises(ValidationError):
        PluggableSuccessResponse(
            id_token="",
            expiration_time=12345,
            token_type=TOKEN_TYPE_ID_TOKEN,
        )
    with pytest.raises(ValidationError):
        PluggableErrorResponse(code="", message="fail")


def test_google_auth_pluggable_parser_accepts_emitted_envelopes() -> None:
    creds = pluggable.Credentials(
        audience="//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/p/providers/prov",
        subject_token_type=TOKEN_TYPE_JWT,
        token_url="https://sts.googleapis.com/v1/token",
        credential_source={"executable": {"command": "exec-adc fetch --profile default"}},
    )

    ok_stream = io.StringIO()
    exp = int(time.time()) + 600
    emit_success("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1In0.sig", exp, stream=ok_stream)
    token = creds._parse_subject_token(json.loads(ok_stream.getvalue()))
    assert token == "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1In0.sig"

    err_stream = io.StringIO()
    emit_error("TOKEN_EXPIRED", "Expired refresh token", stream=err_stream)
    with pytest.raises(google_exceptions.RefreshError, match="TOKEN_EXPIRED"):
        creds._parse_subject_token(json.loads(err_stream.getvalue()))
