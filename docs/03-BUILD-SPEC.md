# LLM Build Specification: Executable ADC Plugin

## 1. Tech Stack

- **Language:** Python 3.11+ (can optionally be packaged as a single binary via PyInstaller/shiv, or pipx-installed CLI)
- **CLI:** `typer`
- **OS Secret Storage:** `keyring`
- **HTTP / OIDC:** `httpx`
- **JWT Signing (for `local_jwt` provider):** `PyJWT` + `cryptography`
- **Validation:** `pydantic` v2
- **Testing:** `pytest`, `respx`

> Before coding, verify exact Pluggable Auth executable response schemas (`id_token` vs `saml_response`, `token_type` URNs, `expiration_time` integer epoch seconds) against the installed `google-auth` package (`google.auth.identity_pool` / `pluggable`).

## 2. Phased Implementation Plan

### Phase 1: Protocol & Config Scaffolding
1. Initialize `pyproject.toml` with console entry point `exec-adc = "exec_adc.cli:app"`.
2. Implement `src/exec_adc/protocol.py`:
   - Pydantic models for `PluggableSuccessResponse` (`version=1`, `success=True`, `token_type`, `id_token`, `expiration_time`) and `PluggableErrorResponse` (`version=1`, `success=False`, `code`, `message`).
   - Helper `emit_success(...)` and `emit_error(...)` writing clean single-line JSON to `stdout`.
3. Implement `src/exec_adc/config.py`:
   - Store non-secret profile metadata (issuer URL, client ID, audience, provider type) in `~/.config/exec-adc/profiles.json`.
   - Generate valid `external_account` JSON configs for `GOOGLE_APPLICATION_CREDENTIALS`.

### Phase 2: Keyring Store & Token Providers
1. Implement `src/exec_adc/keyring_store.py`:
   - Namespace keys as `exec-adc:<profile>:<key_name>` (e.g., `oidc_refresh_token`, `signing_private_key_pem`).
   - Graceful fallback error message if running on headless Linux without a D-Bus secret service (`KeyringUnavailableError`).
2. Implement `src/exec_adc/providers/oidc_pkce.py`:
   - Fetch OIDC `.well-known/openid-configuration`.
   - `interactive_login()`: Loopback `127.0.0.1` + PKCE `S256` flow to obtain `refresh_token` and `id_token`, storing `refresh_token` in OS keyring.
   - `fetch_subject_token()`: Uses stored `refresh_token` to obtain a fresh `id_token` (decodes JWT `exp` without needing signature verification just to extract `expiration_time`, or relies on `expires_in`).
3. Implement `src/exec_adc/providers/local_jwt.py`:
   - Generates/loads an RS256/ES256 keypair in OS keyring, prints the public JWKS JSON (for uploading to a GCP Workload Identity Provider as an OIDC JWKS), and signs short-lived JWTs (`iss`, `sub`, `aud`, `iat`, `exp`, `jti`) on `fetch`.

### Phase 3: CLI Commands
Implement in `src/exec_adc/cli.py`:
- `exec-adc configure --profile <name> --provider <oidc|local-jwt> ...`
- `exec-adc login --profile <name>` (for OIDC PKCE interactive sign-in)
- `exec-adc export-jwks --profile <name>` (prints public JWKS for `local-jwt` WIF setup)
- `exec-adc generate-adc-config --profile <name> --audience <wif-audience> --out <file> [--impersonate-sa <email>]`
- `exec-adc fetch --profile <name>` (invoked by Google Auth Library; prints Pluggable Auth JSON to stdout)
- `exec-adc logout --profile <name>` (deletes secrets from OS keyring)

### Phase 4: Verification & Testing
1. `tests/test_protocol.py`: Validate emitted JSON matches Google Pluggable Auth format (`version: 1`, integer `expiration_time`).
2. `tests/test_oidc_pkce.py`: Mock OIDC discovery & token endpoint with `respx`; mock `keyring` backend in-memory; test `login` + `fetch` + expired refresh token error handling.
3. `tests/test_local_jwt.py`: Verify generated RS256 JWT validates against exported public JWKS, contains required `iss`/`aud`/`sub`/`exp`, and `expiration_time` matches `exp`.
4. `tests/test_google_auth_integration.py`: Use `google.auth.load_credentials_from_file()` pointing at a generated `external_account` JSON (with `GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1`) and mocked `sts.googleapis.com` transport to prove the official Google SDK invokes `exec-adc fetch` end-to-end.

## 3. Acceptance Criteria

- [ ] `pytest` passes all unit and `google-auth` integration tests.
- [ ] `exec-adc fetch` writes **only** valid JSON to `stdout` and never logs secrets.
- [ ] No refresh tokens or private keys are written to plaintext config files.
- [ ] Generated `external_account` JSON passes `google.auth.load_credentials_from_file()` validation.

## 4. Guardrails for the Implementing LLM

- **Do NOT** write plaintext `refresh_token` or private keys into `~/.config/exec-adc/profiles.json`.
- **Do NOT** use `shell=True` anywhere when invoking or generating executable commands.
- **Do NOT** print banner text, Rich tables, or progress bars to `stdout` during the `fetch` subcommand—it will break the Google Auth Library parser.
- **Do NOT** bypass Workload Identity Federation; document clearly in CLI help that `audience` must match an existing GCP Workload Identity Pool Provider.
