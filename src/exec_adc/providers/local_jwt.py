"""Local asymmetric key (RS256/ES256) self-issued OIDC JWT assertion provider."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import uuid
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from exec_adc.config import AlgorithmType, ProfileConfig
from exec_adc.keyring_store import KeyringStore
from exec_adc.protocol import TOKEN_TYPE_JWT
from exec_adc.providers.base import ProviderError, SubjectTokenResult, TokenProvider

KEY_PRIVATE_PEM = "signing_private_key_pem"
KEY_ID = "signing_key_id"


def _b64url_uint(value: int, length: int | None = None) -> str:
    """Encode a non-negative integer as unpadded base64url big-endian bytes."""
    if length is None:
        byte_len = max(1, (value.bit_length() + 7) // 8)
    else:
        byte_len = length
    raw = value.to_bytes(byte_len, byteorder="big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _compute_jwk_thumbprint(jwk_core: dict[str, str]) -> str:
    """Compute RFC 7638 JWK SHA-256 thumbprint for deterministic `kid`."""
    canonical = json.dumps(jwk_core, separators=(",", ":"), sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(canonical).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _build_public_jwk(private_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey, algorithm: AlgorithmType) -> dict[str, Any]:
    """Build an RFC 7517 public JWK dictionary from a private key."""
    public_key = private_key.public_key()
    if algorithm == "RS256":
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise ProviderError("KEY_MISMATCH", "Stored key is not an RSA key for RS256.")
        numbers = public_key.public_numbers()
        core = {
            "e": _b64url_uint(numbers.e),
            "kty": "RSA",
            "n": _b64url_uint(numbers.n),
        }
        kid = _compute_jwk_thumbprint(core)
        return {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid,
            "n": core["n"],
            "e": core["e"],
        }

    if algorithm == "ES256":
        if not isinstance(public_key, ec.EllipticCurvePublicKey):
            raise ProviderError("KEY_MISMATCH", "Stored key is not an EC key for ES256.")
        numbers = public_key.public_numbers()
        core = {
            "crv": "P-256",
            "kty": "EC",
            "x": _b64url_uint(numbers.x, length=32),
            "y": _b64url_uint(numbers.y, length=32),
        }
        kid = _compute_jwk_thumbprint(core)
        return {
            "kty": "EC",
            "use": "sig",
            "alg": "ES256",
            "crv": "P-256",
            "kid": kid,
            "x": core["x"],
            "y": core["y"],
        }

    raise ProviderError("UNSUPPORTED_ALGORITHM", f"Unsupported JWT signing algorithm '{algorithm}'.")


def _generate_private_key(algorithm: AlgorithmType) -> rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey:
    if algorithm == "RS256":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if algorithm == "ES256":
        return ec.generate_private_key(ec.SECP256R1())
    raise ProviderError("UNSUPPORTED_ALGORITHM", f"Unsupported JWT signing algorithm '{algorithm}'.")


class LocalJWTProvider(TokenProvider):
    """Mints short-lived OIDC-compatible JWT assertions signed by a keyring-backed key."""

    def __init__(self, profile: ProfileConfig, keyring_store: KeyringStore) -> None:
        if profile.provider != "local-jwt":
            raise ValueError(
                f"LocalJWTProvider requires provider='local-jwt', got '{profile.provider}'."
            )
        self.profile = profile
        self.keyring_store = keyring_store

    def ensure_keypair(self) -> tuple[rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey, str]:
        """Load the signing key from the OS keyring, generating and storing one if absent."""
        pem = self.keyring_store.get_secret(self.profile.name, KEY_PRIVATE_PEM)
        if pem is not None:
            try:
                loaded = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
            except Exception as exc:
                raise ProviderError(
                    code="KEY_CORRUPTED",
                    message=f"Stored private key for profile '{self.profile.name}' could not be parsed.",
                ) from exc
            if not isinstance(loaded, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
                raise ProviderError(
                    code="KEY_MISMATCH",
                    message="Stored private key type is unsupported.",
                )
            jwk = _build_public_jwk(loaded, self.profile.algorithm)
            return loaded, jwk["kid"]

        private_key = _generate_private_key(self.profile.algorithm)
        pem_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        jwk = _build_public_jwk(private_key, self.profile.algorithm)
        self.keyring_store.set_secret(
            self.profile.name, KEY_PRIVATE_PEM, pem_bytes.decode("utf-8")
        )
        self.keyring_store.set_secret(self.profile.name, KEY_ID, jwk["kid"])
        return private_key, jwk["kid"]

    def export_jwks(self) -> dict[str, Any]:
        """Return the RFC 7517 public JWKS dictionary for GCP Workload Identity Provider setup."""
        private_key, _ = self.ensure_keypair()
        jwk = _build_public_jwk(private_key, self.profile.algorithm)
        return {"keys": [jwk]}

    def fetch_subject_token(self) -> SubjectTokenResult:
        """Sign a short-lived JWT assertion (`iss`, `sub`, `aud`, `iat`, `exp`, `jti`)."""
        private_key, kid = self.ensure_keypair()
        now = int(time.time())
        exp = now + self.profile.token_ttl_seconds
        audience = (
            self.profile.audience
            or os.environ.get("GOOGLE_EXTERNAL_ACCOUNT_AUDIENCE")
            or self.profile.issuer
        )
        subject = self.profile.subject or f"exec-adc:{self.profile.name}"

        claims: dict[str, Any] = {
            "iss": self.profile.issuer,
            "sub": subject,
            "aud": audience,
            "iat": now,
            "exp": exp,
            "jti": str(uuid.uuid4()),
        }
        token = jwt.encode(
            claims,
            private_key,
            algorithm=self.profile.algorithm,
            headers={"kid": kid, "typ": "JWT"},
        )
        return SubjectTokenResult(
            id_token=token,
            expiration_time=exp,
            token_type=TOKEN_TYPE_JWT,
        )

    def logout(self) -> list[str]:
        """Delete the stored local signing key and key ID from the OS keyring."""
        return self.keyring_store.clear_profile(
            self.profile.name,
            key_names=(KEY_PRIVATE_PEM, KEY_ID),
        )
