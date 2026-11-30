# Contributing to `executable-adc-plugin`

Thank you for contributing to `executable-adc-plugin`!

## Development Setup

```bash
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/python -m pytest -v
```

On Windows PowerShell:

```powershell
uv venv .venv --python 3.12
uv pip install --python .venv\Scripts\python.exe -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest -v
```

## Guidelines

1. Keep `exec-adc fetch` `stdout` strictly limited to a single Google Pluggable Auth JSON line (never print banners or logs to `stdout`).
2. Store OIDC refresh tokens and asymmetric private keys only in the OS keyring (`keyring`), never in `profiles.json`.
3. Never use `shell=True` when generating or invoking executable credential commands.
4. Include `pytest` unit and `google-auth` integration tests for all changes.

## Maintainer

- **Michael Rapoport** — [michaelrapoport@gmail.com](mailto:michaelrapoport@gmail.com) · [GitHub](https://github.com/michaelrapoport)
