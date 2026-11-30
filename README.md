![executable-adc-plugin banner](assets/banner.png)

# executable-adc-plugin

**Diskless pluggable credential provider for Google Cloud `external_account` ADC and Workload Identity Federation.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python >= 3.11](https://img.shields.io/badge/Python-%3E%3D3.11-3776AB.svg)](https://www.python.org/)
[![Sponsor](https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-ea4aaa.svg)](https://github.com/sponsors/michaelrapoport)

`executable-adc-plugin` (`exec-adc`) eliminates plaintext OAuth refresh tokens and static Service Account JSON keys on developer machines. It plugs directly into Google's official `credential_source.executable` ADC protocol—pulling OIDC refresh tokens or asymmetric signing keys from your **OS Keyring** and emitting short-lived subject tokens for Google Security Token Service (`sts.googleapis.com`) exchange.

---

## What Makes It Different

- **Zero Plaintext Secrets on Disk:** Only non-secret profile metadata lives in `~/.config/exec-adc/profiles.json`; refresh tokens and `RS256`/`ES256` private keys stay inside Windows Credential Manager, macOS Keychain, or Linux Secret Service.
- **Drop-In Compatibility with Unmodified SDKs:** Generates standard `external_account` ADC JSON files (`GOOGLE_APPLICATION_CREDENTIALS`) that work natively with Google Cloud and Vertex AI libraries when `GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1` is set.
- **Verified Pluggable Protocol:** `exec-adc fetch` runs non-interactively with strict `stdout` JSON hygiene (`version: 1` envelope), clock-skew buffering, and zero shell interpolation.

## Key Capabilities

- **Corporate & Custom OIDC Support (`oidc`):** Discovers `.well-known/openid-configuration`, authenticates via `127.0.0.1` loopback PKCE (`S256`), and refreshes `id_token`s headlessly during `fetch`.
- **Self-Issued Asymmetric Assertions (`local-jwt`):** Generates keyring-backed `RS256` or `ES256` keypairs, exports RFC 7517 public JWKS (`export-jwks`) for Workload Identity Pool setup, and mints short-lived JWTs.
- **One-Command ADC Config Generation:** `generate-adc-config` outputs ready-to-use `external_account` configs with optional service account impersonation.

## Tech Stack

- **CLI & Config:** Python `>=3.11`, `Typer`, `Pydantic v2`
- **Secret Storage & Crypto:** `keyring`, `PyJWT[crypto]`, `cryptography`
- **HTTP & Federation:** `httpx`, verified against `google-auth` (`pluggable` / `identity_pool`)
- **Testing:** `pytest`, `respx`, end-to-end `google.auth.load_credentials_from_file()` test suite

## Quick Start

```bash
git clone https://github.com/michaelrapoport/executable-adc-plugin.git
cd executable-adc-plugin
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/python -m pytest -v
```

Configure an OIDC profile, sign in once, generate the `external_account` config (see [examples/external_account.example.json](examples/external_account.example.json)), and enable pluggable ADC execution:

```bash
exec-adc configure --profile default --provider oidc --issuer https://accounts.example.com --client-id your-client-id
exec-adc login --profile default
exec-adc generate-adc-config --profile default \
  --audience //iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/dev-pool/providers/oidc \
  --out ./wif-adc.json

export GOOGLE_APPLICATION_CREDENTIALS=./wif-adc.json
export GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1
```

## Provider Variants

| Provider | Command Flag | Best For |
|---|---|---|
| **OIDC PKCE (`oidc`)** | `--provider oidc` | Integrating enterprise IdPs (Okta, Entra ID, Keycloak) with GCP Workload Identity Pools |
| **Local JWT (`local-jwt`)** | `--provider local-jwt` | Environments without an external IdP—exports public JWKS for a WIF OIDC provider while keeping private keys in the OS keyring |

## Documentation

- [Concept & Use Cases](docs/01-CONCEPT.md)
- [Software Architecture](docs/02-ARCHITECTURE.md)
- [Build Specification](docs/03-BUILD-SPEC.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Support

If this project helps keep plaintext credentials off your disks, consider supporting its development:

- **GitHub Sponsors (Cash / Card):** [https://github.com/sponsors/michaelrapoport](https://github.com/sponsors/michaelrapoport)
- **Buy Me a Coffee:** [https://www.buymeacoffee.com/michaelrapoport](https://www.buymeacoffee.com/michaelrapoport)
- **Ko-fi:** [https://ko-fi.com/michaelrapoport](https://ko-fi.com/michaelrapoport)
- **Crypto:**
  - **Bitcoin (BTC):** `19ZDZWMcUYhwPaHSft7ghB1cuYctBA4VYS`
  - **Ethereum (ETH):** `0xEa467B363C4169eE5FcF2878afA2a97Bd75CB915`
  - **Solana (SOL):** `HwPfCHhCJPXCuTjYYBPqJFSX5TdsREhbCSkUjYdj1Vxq`
  - **Tezos (XTZ):** `tz1bWf2GpN49cxUujBs2rDd852bbDgjKbWWo`

## Author & License

- **Author:** **Michael Rapoport** — [michaelrapoport@gmail.com](mailto:michaelrapoport@gmail.com) · [github.com/michaelrapoport](https://github.com/michaelrapoport)
- **License:** [MIT License](LICENSE)
