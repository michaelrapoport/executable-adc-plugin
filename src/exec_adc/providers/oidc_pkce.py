"""Generic OIDC Discovery + PKCE (S256) + Refresh Token provider."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import secrets
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Callable

import httpx
import jwt
from pydantic import BaseModel, ConfigDict

from exec_adc.config import ProfileConfig
from exec_adc.keyring_store import KeyringStore
from exec_adc.protocol import TOKEN_TYPE_JWT, redact_secrets
from exec_adc.providers.base import ProviderError, SubjectTokenResult, TokenProvider

KEY_REFRESH_TOKEN = "oidc_refresh_token"
KEY_ID_TOKEN = "oidc_id_token"


class OIDCDiscoveryDocument(BaseModel):
    """Subset of OpenID Connect Discovery 1.0 metadata required for PKCE + refresh."""

    model_config = ConfigDict(extra="ignore")

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str | None = None


def generate_code_verifier(num_bytes: int = 48) -> str:
    """Generate an RFC 7636 PKCE code_verifier (43-128 URL-safe characters)."""
    return secrets.token_urlsafe(num_bytes)


def compute_code_challenge_s256(code_verifier: str) -> str:
    """Compute the RFC 7636 S256 code_challenge from a code_verifier."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def extract_jwt_expiration(token: str) -> int | None:
    """Extract integer `exp` claim from a JWT without verifying signature."""
    try:
        claims = jwt.decode(
            token,
            options={"verify_signature": False, "verify_exp": False, "verify_aud": False},
        )
    except jwt.PyJWTError:
        return None
    exp = claims.get("exp")
    if isinstance(exp, (int, float)):
        return int(exp)
    return None


def _validate_endpoint_url(url: str, name: str) -> str:
    cleaned = url.strip()
    if cleaned.startswith("https://"):
        return cleaned
    if cleaned.startswith("http://127.0.0.1") or cleaned.startswith("http://localhost"):
        return cleaned
    raise ProviderError(
        code="INVALID_DISCOVERY",
        message=f"OIDC {name} must use HTTPS (got an insecure non-localhost scheme).",
    )


class OIDCPKCEProvider(TokenProvider):
    """OIDC Discovery + loopback PKCE login + headless refresh token provider."""

    def __init__(
        self,
        profile: ProfileConfig,
        keyring_store: KeyringStore,
        http_client: httpx.Client | None = None,
    ) -> None:
        if profile.provider != "oidc":
            raise ValueError(f"OIDCPKCEProvider requires provider='oidc', got '{profile.provider}'.")
        self.profile = profile
        self.keyring_store = keyring_store
        self._http_client = http_client

    def _get_client(self) -> tuple[httpx.Client, bool]:
        if self._http_client is not None:
            return self._http_client, False
        return httpx.Client(timeout=15.0, follow_redirects=False), True

    def discover(self) -> OIDCDiscoveryDocument:
        """Fetch and validate the IdP's `.well-known/openid-configuration` document."""
        discovery_url = f"{self.profile.issuer.rstrip('/')}/.well-known/openid-configuration"
        client, should_close = self._get_client()
        try:
            response = client.get(discovery_url)
            response.raise_for_status()
            doc = OIDCDiscoveryDocument.model_validate(response.json())
        except ProviderError:
            raise
        except httpx.HTTPError as exc:
            raise ProviderError(
                code="IDP_UNAVAILABLE",
                message=redact_secrets(f"Failed to fetch OIDC discovery document: {type(exc).__name__}"),
            ) from exc
        except Exception as exc:
            raise ProviderError(
                code="INVALID_DISCOVERY",
                message=redact_secrets(f"Invalid OIDC discovery metadata: {type(exc).__name__}"),
            ) from exc
        finally:
            if should_close:
                client.close()

        _validate_endpoint_url(doc.authorization_endpoint, "authorization_endpoint")
        _validate_endpoint_url(doc.token_endpoint, "token_endpoint")
        return doc

    def interactive_login(
        self,
        *,
        open_browser: bool = True,
        timeout_seconds: int = 180,
        on_auth_url: Callable[[str], None] | None = None,
    ) -> SubjectTokenResult:
        """Run an interactive Authorization Code + PKCE S256 login over 127.0.0.1."""
        doc = self.discover()
        code_verifier = generate_code_verifier()
        code_challenge = compute_code_challenge_s256(code_verifier)
        expected_state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)

        callback_result: dict[str, str] = {}
        done_event = threading.Event()

        class _CallbackHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path != "/callback":
                    self.send_response(404)
                    self.end_headers()
                    self.wfile.write(b"Not Found")
                    return

                params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                error = params.get("error", [None])[0]
                error_desc = params.get("error_description", [""])[0]
                code = params.get("code", [None])[0]
                state = params.get("state", [None])[0]

                if error:
                    callback_result["error"] = error
                    callback_result["error_description"] = error_desc
                    status_code = 400
                    body_html = (
                        "<html><body><h2>Authentication failed</h2>"
                        f"<p>Error: {html.escape(error)}</p>"
                        "<p>You may close this window.</p></body></html>"
                    )
                elif not state or not hmac.compare_digest(state, expected_state):
                    callback_result["error"] = "state_mismatch"
                    callback_result["error_description"] = "OAuth state verification failed."
                    status_code = 400
                    body_html = (
                        "<html><body><h2>Authentication failed</h2>"
                        "<p>State verification failed. You may close this window.</p></body></html>"
                    )
                elif not code:
                    callback_result["error"] = "missing_code"
                    callback_result["error_description"] = "Authorization code missing from callback."
                    status_code = 400
                    body_html = (
                        "<html><body><h2>Authentication failed</h2>"
                        "<p>Missing authorization code.</p></body></html>"
                    )
                else:
                    callback_result["code"] = code
                    status_code = 200
                    body_html = (
                        "<html><body><h2>Authentication complete</h2>"
                        "<p>You may close this window and return to the terminal.</p></body></html>"
                    )

                encoded = body_html.encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)
                done_event.set()

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                # Suppress default BaseHTTPRequestHandler stderr logging.
                return

        server = HTTPServer(("127.0.0.1", 0), _CallbackHandler)
        server.timeout = 0.5
        port = server.server_address[1]
        redirect_uri = f"http://127.0.0.1:{port}/callback"

        auth_query = urllib.parse.urlencode(
            {
                "response_type": "code",
                "client_id": self.profile.client_id,
                "redirect_uri": redirect_uri,
                "scope": " ".join(self.profile.scopes),
                "state": expected_state,
                "nonce": nonce,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
            }
        )
        separator = "&" if "?" in doc.authorization_endpoint else "?"
        auth_url = f"{doc.authorization_endpoint}{separator}{auth_query}"

        def _serve() -> None:
            deadline = time.monotonic() + timeout_seconds
            while not done_event.is_set() and time.monotonic() < deadline:
                server.handle_request()

        server_thread = threading.Thread(target=_serve, daemon=True)
        server_thread.start()

        try:
            if on_auth_url is not None:
                on_auth_url(auth_url)
            if open_browser:
                webbrowser.open(auth_url)

            if not done_event.wait(timeout=timeout_seconds):
                raise ProviderError(
                    code="LOGIN_TIMEOUT",
                    message=f"Timed out waiting for OIDC callback after {timeout_seconds}s.",
                )
        finally:
            done_event.set()
            server.server_close()
            server_thread.join(timeout=2.0)

        if "error" in callback_result:
            raise ProviderError(
                code="LOGIN_FAILED",
                message=redact_secrets(
                    f"OIDC login failed ({callback_result['error']}): "
                    f"{callback_result.get('error_description', '')}".strip()
                ),
            )

        return self._exchange_authorization_code(
            token_endpoint=doc.token_endpoint,
            code=callback_result["code"],
            redirect_uri=redirect_uri,
            code_verifier=code_verifier,
        )

    def _exchange_authorization_code(
        self,
        *,
        token_endpoint: str,
        code: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> SubjectTokenResult:
        client, should_close = self._get_client()
        try:
            response = client.post(
                token_endpoint,
                data={
                    "grant_type": "authorization_code",
                    "client_id": self.profile.client_id,
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "code_verifier": code_verifier,
                },
                headers={"Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            raise ProviderError(
                code="IDP_UNAVAILABLE",
                message=redact_secrets(f"Failed to exchange authorization code: {type(exc).__name__}"),
            ) from exc
        finally:
            if should_close:
                client.close()

        return self._handle_token_response(response, require_refresh_token=False)

    def _handle_token_response(
        self,
        response: httpx.Response,
        *,
        require_refresh_token: bool,
    ) -> SubjectTokenResult:
        if response.status_code in (400, 401, 403):
            error_code = "TOKEN_EXPIRED"
            detail = "IdP rejected token request."
            try:
                err_json = response.json()
                idp_err = err_json.get("error", "")
                idp_desc = err_json.get("error_description", "")
                if idp_err:
                    detail = f"IdP error '{idp_err}'" + (f": {idp_desc}" if idp_desc else "")
            except ValueError:
                pass
            raise ProviderError(
                code=error_code,
                message=f"{detail} Run 'exec-adc login --profile {self.profile.name}'.",
            )

        if response.status_code >= 500 or response.status_code < 200:
            raise ProviderError(
                code="IDP_UNAVAILABLE",
                message=f"OIDC token endpoint returned HTTP {response.status_code}.",
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise ProviderError(
                code="IDP_UNAVAILABLE",
                message="OIDC token endpoint returned invalid JSON.",
            ) from exc

        id_token = payload.get("id_token")
        if not isinstance(id_token, str) or not id_token.strip():
            raise ProviderError(
                code="TOKEN_MISSING",
                message=(
                    "OIDC token endpoint did not return an id_token. "
                    "Ensure the 'openid' scope is requested and enabled on the IdP."
                ),
            )

        refresh_token = payload.get("refresh_token")
        if isinstance(refresh_token, str) and refresh_token.strip():
            self.keyring_store.set_secret(self.profile.name, KEY_REFRESH_TOKEN, refresh_token)
        elif require_refresh_token and not self.keyring_store.has_secret(
            self.profile.name, KEY_REFRESH_TOKEN
        ):
            raise ProviderError(
                code="TOKEN_MISSING",
                message=(
                    f"IdP did not issue a refresh_token for profile '{self.profile.name}'. "
                    "Ensure offline_access / refresh token grant is enabled."
                ),
            )

        exp = extract_jwt_expiration(id_token)
        if exp is None:
            expires_in = payload.get("expires_in", 300)
            try:
                ttl = max(1, int(expires_in))
            except (TypeError, ValueError):
                ttl = 300
            exp = int(time.time()) + ttl

        self.keyring_store.set_secret(self.profile.name, KEY_ID_TOKEN, id_token)
        return SubjectTokenResult(
            id_token=id_token,
            expiration_time=exp,
            token_type=TOKEN_TYPE_JWT,
        )

    def fetch_subject_token(self) -> SubjectTokenResult:
        """Return a valid cached id_token or refresh one from the OS keyring headlessly."""
        now = int(time.time())
        cached_id_token = self.keyring_store.get_secret(self.profile.name, KEY_ID_TOKEN)
        if cached_id_token:
            cached_exp = extract_jwt_expiration(cached_id_token)
            if cached_exp is not None and cached_exp - self.profile.clock_skew_seconds > now:
                return SubjectTokenResult(
                    id_token=cached_id_token,
                    expiration_time=cached_exp,
                    token_type=TOKEN_TYPE_JWT,
                )

        refresh_token = self.keyring_store.get_secret(self.profile.name, KEY_REFRESH_TOKEN)
        if not refresh_token:
            raise ProviderError(
                code="TOKEN_MISSING",
                message=(
                    f"No OIDC refresh token found for profile '{self.profile.name}'. "
                    f"Run 'exec-adc login --profile {self.profile.name}'."
                ),
            )

        doc = self.discover()
        client, should_close = self._get_client()
        try:
            response = client.post(
                doc.token_endpoint,
                data={
                    "grant_type": "refresh_token",
                    "client_id": self.profile.client_id,
                    "refresh_token": refresh_token,
                    "scope": " ".join(self.profile.scopes),
                },
                headers={"Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            raise ProviderError(
                code="IDP_UNAVAILABLE",
                message=redact_secrets(f"Failed to refresh OIDC token: {type(exc).__name__}"),
            ) from exc
        finally:
            if should_close:
                client.close()

        return self._handle_token_response(response, require_refresh_token=False)

    def logout(self) -> list[str]:
        """Remove stored OIDC refresh and cached ID tokens from the OS keyring."""
        return self.keyring_store.clear_profile(
            self.profile.name,
            key_names=(KEY_REFRESH_TOKEN, KEY_ID_TOKEN),
        )
