# Executable ADC Plugin (`executable-adc-plugin`)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python >= 3.11](https://img.shields.io/badge/Python-%3E%3D3.11-3776AB.svg)](https://www.python.org/)

A pluggable executable credential provider built for Google Cloud’s official **Pluggable / Executable-Sourced External Account Credentials** (`external_account` + Workload Identity Federation). Instead of storing plaintext OAuth refresh tokens or Service Account JSON keys on disk, `exec-adc` stores secrets in your **OS Keyring** and emits short-lived OIDC/JWT subject tokens on `stdout` whenever any Google Cloud or Vertex AI SDK initializes Application Default Credentials (ADC).

## Why This Exists

Zero-trust workstations and regulated teams often prohibit plaintext refresh tokens (`~/.config/gcloud`) or static Service Account keys on disk. Google’s official auth libraries (`google-auth`, `google-auth-library`, Go `oauth2/google`) natively support `credential_source.executable` inside `external_account` ADC configs, exchanging the executable’s `stdout` subject token at `https://sts.googleapis.com/v1/token` via Workload Identity Federation.

## Features

- **Zero Plaintext Secrets on Disk:** OIDC refresh tokens and asymmetric private keys are stored in the OS Keyring (`keyring`: Windows Credential Manager, macOS Keychain, Linux Secret Service).
- **Two Token Providers:**
  - `oidc`: Generic OIDC Discovery + `127.0.0.1` loopback PKCE `S256` interactive `login` + headless refresh during `fetch`.
  - `local-jwt`: Generates/loads an `RS256` or `ES256` keypair in the OS Keyring, exports RFC 7517 JWKS (`export-jwks`), and signs short-lived JWT assertions on demand.
- **Official Pluggable Auth Envelope:** `exec-adc fetch` emits strictly single-line `version: 1` JSON to `stdout` compatible with `google-auth`.
- **Config Generator:** `exec-adc generate-adc-config` writes compliant `external_account` JSON (see [examples/external_account.example.json](examples/external_account.example.json)).

## Installation & Quick Start

```bash
git clone https://github.com/michaelrapoport/executable-adc-plugin.git
cd executable-adc-plugin
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/python -m pytest -v
```

### Example: OIDC Provider Workflow

```bash
# 1. Configure profile (non-secret metadata stored in ~/.config/exec-adc/profiles.json)
exec-adc configure --profile default --provider oidc \
  --issuer https://accounts.example.com --client-id your-oidc-client-id

# 2. Authenticate once via browser PKCE (stores refresh_token in OS keyring)
exec-adc login --profile default

# 3. Generate Google external_account ADC file
exec-adc generate-adc-config --profile default \
  --audience //iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/dev-pool/providers/oidc \
  --out ./wif-adc.json

# 4. Run any unmodified GCP / Vertex AI SDK
export GOOGLE_APPLICATION_CREDENTIALS=./wif-adc.json
export GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1
```

## CLI Reference

| Command | Description |
|---|---|
| `exec-adc configure` | Save non-secret profile metadata (`oidc` or `local-jwt`) and initialize keypair if `local-jwt`. |
| `exec-adc login` | Run interactive OIDC PKCE browser login and store refresh token in OS keyring. |
| `exec-adc export-jwks` | Output public RFC 7517 JWKS JSON for configuring a `local-jwt` WIF provider. |
| `exec-adc generate-adc-config` | Write a Google `external_account` JSON file pointing to `exec-adc fetch`. |
| `exec-adc fetch` | Invoked by Google Auth Library; prints Pluggable Auth JSON envelope to `stdout`. |
| `exec-adc status` | Inspect profile configuration and keyring secret presence (without revealing secrets). |
| `exec-adc logout` | Delete stored keyring secrets for the profile. |

## Documentation

- [Concept & Use Cases](docs/01-CONCEPT.md)
- [Software Architecture](docs/02-ARCHITECTURE.md)
- [Build Specification](docs/03-BUILD-SPEC.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Support & Donations

If you find this project helpful and want to support ongoing open-source work:

- **Cash / Card (GitHub Sponsors):** [https://github.com/sponsors/michaelrapoport](https://github.com/sponsors/michaelrapoport)
- **Crypto:**
  - **Bitcoin (BTC):** `19ZDZWMcUYhwPaHSft7ghB1cuYctBA4VYS`
  - **Ethereum (ETH):** `0xEa467B363C4169eE5FcF2878afA2a97Bd75CB915`
  - **Solana (SOL):** `HwPfCHhCJPXCuTjYYBPqJFSX5TdsREhbCSkUjYdj1Vxq`
  - **Tezos (XTZ):** `tz1bWf2GpN49cxUujBs2rDd852bbDgjKbWWo`

## Author & License

- **Author:** **Michael Rapoport** — [michaelrapoport@gmail.com](mailto:michaelrapoport@gmail.com) · [github.com/michaelrapoport](https://github.com/michaelrapoport)
- **License:** [MIT License](LICENSE) — Copyright (c) 2026 Michael Rapoport
