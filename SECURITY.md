# Security Policy

## Reporting a Vulnerability

Please report security issues privately rather than opening a public issue:

- **Email:** [michaelrapoport@gmail.com](mailto:michaelrapoport@gmail.com)
- **GitHub:** [Private Security Advisories](https://github.com/michaelrapoport/executable-adc-plugin/security/advisories)

## Security Model

- Keeps refresh tokens and signing private keys in the OS keyring (Windows Credential Manager, macOS Keychain, Linux Secret Service) rather than plaintext `~/.config/gcloud` files.
- Uses official Google Cloud Workload Identity Federation (`sts.googleapis.com`) and requires `GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1` opt-in.
- Enforces `https://` issuer URLs (allowing `127.0.0.1` / `localhost` only for local testing) and redacts secrets in diagnostics.
