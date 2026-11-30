"""Typer CLI for executable-adc-plugin."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError

from exec_adc.config import (
    DEFAULT_TIMEOUT_MILLIS,
    ProfileConfig,
    ProfileNotFoundError,
    ProfilesStore,
    build_external_account_config,
)
from exec_adc.keyring_store import KeyringStore, KeyringUnavailableError
from exec_adc.protocol import emit_error, emit_success, redact_secrets
from exec_adc.providers.base import ProviderError, TokenProvider
from exec_adc.providers.local_jwt import KEY_PRIVATE_PEM, LocalJWTProvider
from exec_adc.providers.oidc_pkce import KEY_REFRESH_TOKEN, OIDCPKCEProvider

app = typer.Typer(
    name="exec-adc",
    help=(
        "Pluggable executable credential provider for Google Cloud external_account ADC "
        "(Workload Identity Federation). Stores secrets in the OS keyring instead of plaintext files."
    ),
    no_args_is_help=True,
    add_completion=False,
)


def _get_profiles_store() -> ProfilesStore:
    return ProfilesStore()


def _get_keyring_store() -> KeyringStore:
    return KeyringStore()


def _build_provider(profile: ProfileConfig, keyring_store: KeyringStore) -> TokenProvider:
    if profile.provider == "oidc":
        return OIDCPKCEProvider(profile=profile, keyring_store=keyring_store)
    if profile.provider == "local-jwt":
        return LocalJWTProvider(profile=profile, keyring_store=keyring_store)
    raise ProviderError("UNSUPPORTED_PROVIDER", f"Unsupported provider '{profile.provider}'.")


def _parse_scopes(raw_scopes: list[str] | None) -> list[str]:
    if not raw_scopes:
        return ["openid", "profile", "email"]
    parsed: list[str] = []
    for item in raw_scopes:
        for part in item.replace(",", " ").split():
            if part and part not in parsed:
                parsed.append(part)
    return parsed or ["openid"]


@app.command()
def configure(
    profile: Annotated[str, typer.Option("--profile", help="Profile name.")] = "default",
    provider: Annotated[
        str,
        typer.Option("--provider", help="Credential provider type: 'oidc' or 'local-jwt'."),
    ] = "oidc",
    issuer: Annotated[
        str,
        typer.Option("--issuer", help="OIDC issuer URL (https://...) or local JWT issuer."),
    ] = ...,
    client_id: Annotated[
        str | None,
        typer.Option("--client-id", help="OAuth2/OIDC client ID (required for 'oidc')."),
    ] = None,
    scope: Annotated[
        list[str] | None,
        typer.Option("--scope", help="OIDC scopes (repeatable or space/comma-separated)."),
    ] = None,
    audience: Annotated[
        str | None,
        typer.Option(
            "--audience",
            help="Optional default GCP WIF audience (//iam.googleapis.com/...) for local-jwt.",
        ),
    ] = None,
    subject: Annotated[
        str | None,
        typer.Option("--subject", help="JWT 'sub' claim for 'local-jwt'."),
    ] = None,
    algorithm: Annotated[
        str,
        typer.Option("--algorithm", help="Signing algorithm for 'local-jwt': RS256 or ES256."),
    ] = "RS256",
    ttl: Annotated[
        int,
        typer.Option("--ttl", help="Short-lived JWT TTL in seconds (60-3600) for 'local-jwt'."),
    ] = 300,
    clock_skew: Annotated[
        int,
        typer.Option("--clock-skew", help="Clock skew buffer in seconds when validating cached tokens."),
    ] = 30,
) -> None:
    """Configure a non-secret credential profile (and generate local signing keys if local-jwt)."""
    try:
        cfg = ProfileConfig(
            name=profile,
            provider=provider,  # type: ignore[arg-type]
            issuer=issuer,
            client_id=client_id,
            scopes=_parse_scopes(scope),
            audience=audience,
            subject=subject,
            algorithm=algorithm,  # type: ignore[arg-type]
            token_ttl_seconds=ttl,
            clock_skew_seconds=clock_skew,
        )
    except ValidationError as exc:
        typer.echo(f"Configuration error: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    store = _get_profiles_store()
    if cfg.provider == "local-jwt":
        try:
            kr = _get_keyring_store()
            local_provider = LocalJWTProvider(cfg, kr)
            _, kid = local_provider.ensure_keypair()
        except KeyringUnavailableError as exc:
            typer.echo(f"Keyring error: {exc}", err=True)
            raise typer.Exit(code=1) from exc
        store.upsert_profile(cfg)
        typer.echo(
            f"Configured local-jwt profile '{cfg.name}' (alg={cfg.algorithm}, kid={kid}) "
            f"in {store.profiles_path}."
        )
        return

    store.upsert_profile(cfg)
    typer.echo(
        f"Configured oidc profile '{cfg.name}' (issuer={cfg.issuer}) in {store.profiles_path}. "
        f"Run 'exec-adc login --profile {cfg.name}' to authenticate."
    )


@app.command()
def login(
    profile: Annotated[str, typer.Option("--profile", help="Profile name.")] = "default",
    no_browser: Annotated[
        bool,
        typer.Option("--no-browser", help="Do not launch a web browser automatically; print URL."),
    ] = False,
    timeout: Annotated[
        int,
        typer.Option("--timeout", help="Seconds to wait for the loopback OIDC callback."),
    ] = 180,
) -> None:
    """Perform interactive OIDC Authorization Code + PKCE login and store refresh token in keyring."""
    store = _get_profiles_store()
    try:
        cfg = store.get_profile(profile)
    except ProfileNotFoundError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc

    if cfg.provider != "oidc":
        typer.echo(
            f"Profile '{profile}' uses provider '{cfg.provider}'. "
            "'login' is only required for 'oidc' profiles.",
            err=True,
        )
        raise typer.Exit(code=2)

    kr = _get_keyring_store()
    oidc = OIDCPKCEProvider(profile=cfg, keyring_store=kr)
    try:
        result = oidc.interactive_login(
            open_browser=not no_browser,
            timeout_seconds=timeout,
            on_auth_url=lambda url: typer.echo(
                f"Open this URL in your browser to authenticate:\n{url}",
                err=True,
            ),
        )
    except (ProviderError, KeyringUnavailableError) as exc:
        typer.echo(redact_secrets(str(exc)), err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(
        f"Authenticated profile '{cfg.name}' with issuer {cfg.issuer} "
        f"(id_token expires_at={result.expiration_time})."
    )


@app.command("export-jwks")
def export_jwks(
    profile: Annotated[str, typer.Option("--profile", help="Profile name.")] = "default",
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Optional output file path to write the public JWKS JSON."),
    ] = None,
) -> None:
    """Export the public JWKS JSON for a local-jwt profile (for GCP Workload Identity Pool upload)."""
    store = _get_profiles_store()
    try:
        cfg = store.get_profile(profile)
    except ProfileNotFoundError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc

    if cfg.provider != "local-jwt":
        typer.echo(
            f"Profile '{profile}' uses provider '{cfg.provider}'. "
            "'export-jwks' is only supported for 'local-jwt' profiles.",
            err=True,
        )
        raise typer.Exit(code=2)

    kr = _get_keyring_store()
    try:
        jwks = LocalJWTProvider(cfg, kr).export_jwks()
    except (ProviderError, KeyringUnavailableError) as exc:
        typer.echo(redact_secrets(str(exc)), err=True)
        raise typer.Exit(code=1) from exc

    formatted = json.dumps(jwks, indent=2) + "\n"
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(formatted, encoding="utf-8")
        typer.echo(f"Wrote public JWKS for profile '{cfg.name}' to {out}.")
    else:
        sys.stdout.write(formatted)
        sys.stdout.flush()


@app.command("generate-adc-config")
def generate_adc_config(
    profile: Annotated[str, typer.Option("--profile", help="Configured profile name.")] = "default",
    audience: Annotated[
        str,
        typer.Option(
            "--audience",
            help=(
                "Full GCP Workload Identity Pool or Workforce Pool Provider audience, e.g. "
                "//iam.googleapis.com/projects/<PROJECT_NUMBER>/locations/global/"
                "workloadIdentityPools/<POOL_ID>/providers/<PROVIDER_ID>. "
                "Must match an existing WIF provider configured in GCP IAM."
            ),
        ),
    ] = ...,
    out: Annotated[
        Path,
        typer.Option("--out", help="Output path for the generated external_account JSON file."),
    ] = ...,
    impersonate_sa: Annotated[
        str | None,
        typer.Option("--impersonate-sa", help="Optional GCP Service Account email to impersonate."),
    ] = None,
    output_file: Annotated[
        Path | None,
        typer.Option(
            "--output-file",
            help="Optional short-lived subject token cache file path for Google Auth SDK.",
        ),
    ] = None,
    timeout_millis: Annotated[
        int,
        typer.Option("--timeout-millis", help="Executable timeout in milliseconds (5000-120000)."),
    ] = DEFAULT_TIMEOUT_MILLIS,
    command: Annotated[
        str | None,
        typer.Option("--command", help="Optional explicit exec-adc executable path override."),
    ] = None,
    workforce_pool_user_project: Annotated[
        str | None,
        typer.Option("--workforce-pool-user-project", help="Optional project number for workforce pools."),
    ] = None,
) -> None:
    """Generate a Google Cloud external_account ADC JSON configuration file."""
    store = _get_profiles_store()
    try:
        store.get_profile(profile)
    except ProfileNotFoundError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc

    try:
        adc_cfg = build_external_account_config(
            profile=profile,
            audience=audience,
            impersonate_sa=impersonate_sa,
            output_file=output_file,
            timeout_millis=timeout_millis,
            executable_path=command,
            workforce_pool_user_project=workforce_pool_user_project,
        )
    except ValueError as exc:
        typer.echo(f"Invalid configuration: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(adc_cfg, indent=2) + "\n", encoding="utf-8")
    typer.echo(
        f"Wrote external_account ADC config to {out}.\n"
        f"Set GOOGLE_APPLICATION_CREDENTIALS={out} and "
        "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1 before running Google Cloud SDKs."
    )


@app.command()
def fetch(
    profile: Annotated[str, typer.Option("--profile", help="Profile name.")] = "default",
) -> None:
    """Emit a single-line Google Pluggable Auth JSON envelope to stdout (invoked by Google SDK)."""
    store = _get_profiles_store()
    output_file = os.environ.get("GOOGLE_EXTERNAL_ACCOUNT_OUTPUT_FILE")
    try:
        cfg = store.get_profile(profile)
        kr = _get_keyring_store()
        provider = _build_provider(cfg, kr)
        result = provider.fetch_subject_token()
    except ProfileNotFoundError as exc:
        emit_error(code="PROFILE_NOT_FOUND", message=str(exc))
        raise typer.Exit(code=0) from None
    except KeyringUnavailableError as exc:
        emit_error(code="KEYRING_UNAVAILABLE", message=str(exc))
        raise typer.Exit(code=0) from None
    except ProviderError as exc:
        emit_error(code=exc.code, message=exc.message)
        raise typer.Exit(code=0) from None
    except Exception as exc:
        emit_error(
            code="INTERNAL_ERROR",
            message=redact_secrets(f"Unexpected credential fetch failure: {type(exc).__name__}"),
        )
        raise typer.Exit(code=0) from None

    emit_success(
        id_token=result.id_token,
        expiration_time=result.expiration_time,
        token_type=result.token_type,
        output_file=output_file,
    )


@app.command()
def status(
    profile: Annotated[
        str | None,
        typer.Option("--profile", help="Optional profile name to inspect."),
    ] = None,
) -> None:
    """Display configured profile metadata and keyring secret presence (never reveals secrets)."""
    store = _get_profiles_store()
    profiles = store.list_profiles()
    if profile is not None:
        if profile not in profiles:
            typer.echo(f"Profile '{profile}' is not configured.", err=True)
            raise typer.Exit(code=1)
        profiles = {profile: profiles[profile]}

    if not profiles:
        typer.echo("No profiles configured.")
        return

    kr = _get_keyring_store()
    summary: dict[str, dict[str, object]] = {}
    for name, cfg in profiles.items():
        secret_key = KEY_REFRESH_TOKEN if cfg.provider == "oidc" else KEY_PRIVATE_PEM
        try:
            has_credential = kr.has_secret(name, secret_key)
            keyring_status = "present" if has_credential else "missing"
        except KeyringUnavailableError:
            keyring_status = "unavailable"
        summary[name] = {
            "provider": cfg.provider,
            "issuer": cfg.issuer,
            "client_id": cfg.client_id,
            "algorithm": cfg.algorithm if cfg.provider == "local-jwt" else None,
            "keyring_credential": keyring_status,
        }

    typer.echo(json.dumps(summary, indent=2))


@app.command()
def logout(
    profile: Annotated[str, typer.Option("--profile", help="Profile name.")] = "default",
) -> None:
    """Delete stored credentials/keys for a profile from the OS keyring."""
    store = _get_profiles_store()
    kr = _get_keyring_store()
    try:
        try:
            cfg = store.get_profile(profile)
            deleted = _build_provider(cfg, kr).logout()
        except ProfileNotFoundError:
            deleted = kr.clear_profile(profile)
    except KeyringUnavailableError as exc:
        typer.echo(f"Keyring error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if deleted:
        typer.echo(f"Removed {len(deleted)} keyring secret(s) for profile '{profile}': {', '.join(deleted)}.")
    else:
        typer.echo(f"No keyring secrets found for profile '{profile}'.")
