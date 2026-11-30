# Concept Document: Executable ADC Plugin

## 1. Problem Statement

When local applications use Vertex AI or Google Cloud SDKs via ADC:
- `gcloud auth application-default login` stores a plaintext `refresh_token` on disk.
- Service Account JSON files store a plaintext RSA private key on disk.

In regulated environments, shared developer machines, or strict zero-trust workstations:
- Plaintext credential files on disk fail security audits.
- Teams may already have an enterprise OIDC Identity Provider (Okta, Entra ID, Keycloak, GitHub/GitLab OIDC, or a local hardware-key-backed signer) and want GCP SDKs to authenticate seamlessly via **Workload Identity Federation (WIF)** without requiring `gcloud` CLI wrappers.

## 2. Core Concept

Google Cloud’s official **Pluggable Auth (`executable` credential source)** allows an `external_account` JSON file (`GOOGLE_APPLICATION_CREDENTIALS`) to specify a local binary/script command. Whenever an SDK needs credentials:
1. The Google Auth Library spawns the configured executable (`executable-adc-plugin fetch ...`).
2. `executable-adc-plugin` retrieves or mints a fresh **OIDC ID Token / JWT** from a secure backend adapter:
   - **Adapter 1 — OS Keyring / Credential Manager:** Stores encrypted OIDC refresh token or client credentials in Windows Credential Manager / macOS Keychain / Linux Secret Service (`libsecret`), refreshes an OIDC ID token from the configured IdP, and returns it.
   - **Adapter 2 — Keychain / Hardware-Signed JWT Assertion:** Signs a short-lived OIDC/JWT assertion using a locally protected key (e.g., OS keystore or PKCS#11 / TPM-backed signer) trusted by the configured GCP Workload Identity Pool.
   - **Adapter 3 — Local Cache File (`output_file`) + Interactive Re-auth:** Optionally writes a short-lived cached response to the SDK-configured `GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES`-compatible `output_file` so repeated SDK calls don't re-prompt.
3. The executable prints the standardized JSON envelope to `stdout` and exits `0`.
4. Google Auth Library automatically exchanges that subject token at `https://sts.googleapis.com/v1/token` (and optionally impersonates a Service Account) without any custom code inside the downstream Vertex AI / GCP application.

## 3. Useful Circumstances ("When to Use")

| Circumstance | Why Executable ADC Helps |
|---|---|
| **Zero Plaintext Secrets on Disk** | Refresh tokens / private keys reside in OS Keyring or hardware tokens rather than `~/.config/gcloud`. |
| **Corporate OIDC -> Vertex AI** | Developers sign into their corporate IdP (Okta/Entra/Keycloak) and run unmodified Vertex AI Python/Node scripts via WIF. |
| **Strict Audit & Short TTLs** | Every token exchange goes through GCP Security Token Service (STS) and Workload Identity Pool attribute mappings. |
| **Unmodified Third-Party Tools** | Works transparently with any tool that honors `GOOGLE_APPLICATION_CREDENTIALS` and `GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1`. |

## 4. Security Boundaries & Non-Goals

- **Requires GCP Workload Identity Federation Setup:** Google STS only accepts subject tokens from an explicitly configured **Workload Identity Pool & Provider** in the target GCP project. This plugin cannot mint valid GCP tokens without legitimate WIF trust configuration in GCP IAM.
- **Explicit Opt-In Env Var:** Google Auth Libraries require `GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1` before executing external commands as a defense-in-depth measure against untrusted credential configs.
- **No Arbitrary Command Execution:** The plugin itself must validate all config inputs, never shell-interpolate arguments (`shell: false`), and never emit secrets to `stderr` or logs.
- **Non-Goals:** Replacing GCP Workload Identity Pool setup (though it can generate Terraform/CLI setup snippets for the admin), or acting as an OIDC server itself.
