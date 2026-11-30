"""Tests for local_jwt RS256/ES256 keypair, JWKS export, and JWT assertion provider."""

from __future__ import annotations

import jwt
import pytest

from exec_adc.config import ProfileConfig
from exec_adc.keyring_store import KeyringStore
from exec_adc.protocol import TOKEN_TYPE_JWT
from exec_adc.providers.local_jwt import KEY_PRIVATE_PEM, LocalJWTProvider


@pytest.mark.parametrize("algorithm", ["RS256", "ES256"])
def test_local_jwt_signs_verifiable_jwt_against_exported_jwks(
    algorithm: str,
    keyring_store: KeyringStore,
) -> None:
    audience = "//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/local/providers/self"
    profile = ProfileConfig(
        name=f"local-{algorithm.lower()}",
        provider="local-jwt",
        issuer="https://local-issuer.example.test",
        audience=audience,
        subject="developer@example.test",
        algorithm=algorithm,  # type: ignore[arg-type]
        token_ttl_seconds=300,
    )
    provider = LocalJWTProvider(profile=profile, keyring_store=keyring_store)

    jwks = provider.export_jwks()
    assert "keys" in jwks and len(jwks["keys"]) == 1
    jwk_dict = jwks["keys"][0]
    assert jwk_dict["alg"] == algorithm
    assert jwk_dict["use"] == "sig"

    result = provider.fetch_subject_token()
    assert result.token_type == TOKEN_TYPE_JWT

    # Verify cryptographic signature using the exported public JWK
    signing_key = jwt.PyJWK.from_dict(jwk_dict).key
    header = jwt.get_unverified_header(result.id_token)
    assert header["kid"] == jwk_dict["kid"]
    assert header["alg"] == algorithm

    decoded = jwt.decode(
        result.id_token,
        signing_key,
        algorithms=[algorithm],
        audience=audience,
        issuer="https://local-issuer.example.test",
    )
    assert decoded["sub"] == "developer@example.test"
    assert decoded["iss"] == "https://local-issuer.example.test"
    assert decoded["aud"] == audience
    assert decoded["exp"] == result.expiration_time
    assert decoded["iat"] <= decoded["exp"]
    assert len(decoded["jti"]) >= 16

    # Reloading keypair from keyring preserves the exact kid
    _, reloaded_kid = provider.ensure_keypair()
    assert reloaded_kid == jwk_dict["kid"]

    # Logout removes private key from keyring
    deleted = provider.logout()
    assert KEY_PRIVATE_PEM in deleted
    assert keyring_store.get_secret(profile.name, KEY_PRIVATE_PEM) is None
