"""Tests for OIDC Discovery + PKCE S256 + refresh token provider."""

from __future__ import annotations

import threading
import time
import urllib.parse
import urllib.request

import httpx
import pytest
import respx

from exec_adc.config import ProfileConfig
from exec_adc.keyring_store import KeyringStore
from exec_adc.providers.base import ProviderError
from exec_adc.providers.oidc_pkce import (
    KEY_ID_TOKEN,
    KEY_REFRESH_TOKEN,
    OIDCPKCEProvider,
    compute_code_challenge_s256,
)
from tests.conftest import make_test_rsa_jwt


def _make_oidc_profile(name: str = "corp") -> ProfileConfig:
    return ProfileConfig(
        name=name,
        provider="oidc",
        issuer="https://idp.example.test",
        client_id="fake-client-id",
        scopes=["openid", "profile", "offline_access"],
        clock_skew_seconds=30,
    )


def test_pkce_s256_challenge_deterministic() -> None:
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    challenge = compute_code_challenge_s256(verifier)
    assert challenge == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


@respx.mock
def test_oidc_interactive_login_and_headless_refresh(keyring_store: KeyringStore) -> None:
    profile = _make_oidc_profile()
    provider = OIDCPKCEProvider(profile=profile, keyring_store=keyring_store)

    initial_id_token, initial_exp = make_test_rsa_jwt(ttl_seconds=300)
    refreshed_id_token, refreshed_exp = make_test_rsa_jwt(ttl_seconds=600)

    respx.get("https://idp.example.test/.well-known/openid-configuration").mock(
        return_value=httpx.Response(
            200,
            json={
                "issuer": "https://idp.example.test",
                "authorization_endpoint": "https://idp.example.test/oauth2/authorize",
                "token_endpoint": "https://idp.example.test/oauth2/token",
                "jwks_uri": "https://idp.example.test/oauth2/jwks",
            },
        )
    )

    token_route = respx.post("https://idp.example.test/oauth2/token").mock(
        side_effect=[
            httpx.Response(
                200,
                json={
                    "id_token": initial_id_token,
                    "refresh_token": "fake-refresh-token-1",
                    "expires_in": 300,
                    "token_type": "Bearer",
                },
            ),
            httpx.Response(
                200,
                json={
                    "id_token": refreshed_id_token,
                    "refresh_token": "fake-refresh-token-2",
                    "expires_in": 600,
                    "token_type": "Bearer",
                },
            ),
        ]
    )

    captured_auth_params: dict[str, str] = {}

    def simulate_browser(auth_url: str) -> None:
        parsed = urllib.parse.urlparse(auth_url)
        qs = urllib.parse.parse_qs(parsed.query)
        captured_auth_params["redirect_uri"] = qs["redirect_uri"][0]
        captured_auth_params["state"] = qs["state"][0]
        captured_auth_params["code_challenge"] = qs["code_challenge"][0]
        captured_auth_params["code_challenge_method"] = qs["code_challenge_method"][0]

        def _hit_callback() -> None:
            cb_url = (
                f"{captured_auth_params['redirect_uri']}?"
                + urllib.parse.urlencode(
                    {"code": "fake-auth-code", "state": captured_auth_params["state"]}
                )
            )
            with urllib.request.urlopen(cb_url, timeout=5) as resp:
                assert resp.status == 200

        threading.Thread(target=_hit_callback, daemon=True).start()

    login_result = provider.interactive_login(
        open_browser=False,
        timeout_seconds=10,
        on_auth_url=simulate_browser,
    )

    assert captured_auth_params["redirect_uri"].startswith("http://127.0.0.1:")
    assert captured_auth_params["code_challenge_method"] == "S256"
    assert login_result.id_token == initial_id_token
    assert login_result.expiration_time == initial_exp
    assert keyring_store.get_secret(profile.name, KEY_REFRESH_TOKEN) == "fake-refresh-token-1"

    # First fetch hits the cached id_token without calling token_endpoint again
    cached_result = provider.fetch_subject_token()
    assert cached_result.id_token == initial_id_token
    assert token_route.call_count == 1

    # Simulate near-expiry cached id_token -> forces headless refresh_token grant
    near_expiry_token, _ = make_test_rsa_jwt(ttl_seconds=10)
    keyring_store.set_secret(profile.name, KEY_ID_TOKEN, near_expiry_token)

    refreshed_result = provider.fetch_subject_token()
    assert refreshed_result.id_token == refreshed_id_token
    assert refreshed_result.expiration_time == refreshed_exp
    assert token_route.call_count == 2
    assert keyring_store.get_secret(profile.name, KEY_REFRESH_TOKEN) == "fake-refresh-token-2"


@respx.mock
def test_oidc_state_mismatch_rejected(keyring_store: KeyringStore) -> None:
    profile = _make_oidc_profile()
    provider = OIDCPKCEProvider(profile=profile, keyring_store=keyring_store)

    respx.get("https://idp.example.test/.well-known/openid-configuration").mock(
        return_value=httpx.Response(
            200,
            json={
                "issuer": "https://idp.example.test",
                "authorization_endpoint": "https://idp.example.test/oauth2/authorize",
                "token_endpoint": "https://idp.example.test/oauth2/token",
            },
        )
    )

    def send_bad_state(auth_url: str) -> None:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(auth_url).query)
        redirect_uri = qs["redirect_uri"][0]

        def _hit() -> None:
            cb_url = f"{redirect_uri}?code=fake-code&state=wrong-state"
            try:
                urllib.request.urlopen(cb_url, timeout=5)
            except urllib.error.HTTPError as err:
                assert err.code == 400

        threading.Thread(target=_hit, daemon=True).start()

    with pytest.raises(ProviderError) as exc_info:
        provider.interactive_login(open_browser=False, timeout_seconds=10, on_auth_url=send_bad_state)
    assert exc_info.value.code == "LOGIN_FAILED"


@respx.mock
def test_oidc_fetch_missing_and_expired_refresh_token(keyring_store: KeyringStore) -> None:
    profile = _make_oidc_profile()
    provider = OIDCPKCEProvider(profile=profile, keyring_store=keyring_store)

    with pytest.raises(ProviderError) as missing_err:
        provider.fetch_subject_token()
    assert missing_err.value.code == "TOKEN_MISSING"

    keyring_store.set_secret(profile.name, KEY_REFRESH_TOKEN, "expired-fake-refresh")
    respx.get("https://idp.example.test/.well-known/openid-configuration").mock(
        return_value=httpx.Response(
            200,
            json={
                "issuer": "https://idp.example.test",
                "authorization_endpoint": "https://idp.example.test/oauth2/authorize",
                "token_endpoint": "https://idp.example.test/oauth2/token",
            },
        )
    )
    respx.post("https://idp.example.test/oauth2/token").mock(
        return_value=httpx.Response(
            400,
            json={"error": "invalid_grant", "error_description": "Refresh token expired"},
        )
    )

    with pytest.raises(ProviderError) as expired_err:
        provider.fetch_subject_token()
    assert expired_err.value.code == "TOKEN_EXPIRED"
    assert "exec-adc login" in expired_err.value.message

    deleted = provider.logout()
    assert KEY_REFRESH_TOKEN in deleted
    assert keyring_store.get_secret(profile.name, KEY_REFRESH_TOKEN) is None
