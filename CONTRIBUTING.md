# Contributing to csp-builder

Thanks for helping out.

## Development setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
```

All four must pass; CI runs them on Python 3.11, 3.12 and 3.13. Tests never touch the network.

## Pull requests

- One change per PR, with a test.
- Update `CHANGELOG.md` under *Unreleased*.
- Keep the library dependency-free.

## Good first issues

- Fetch and lint a URL's live header (opt-in, `--url`)
- Trusted Types directives support
- `merge` command to combine policies
- Suggest hashes for inline scripts from an HTML file
- Cloudflare Transform Rule output format
- Explain each finding with an MDN link in text mode
- Report-To / Reporting-Endpoints header builder
- pre-commit hook
