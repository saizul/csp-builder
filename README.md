# csp-builder

[![CI](https://github.com/saizul/csp-builder/actions/workflows/ci.yml/badge.svg)](https://github.com/saizul/csp-builder/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/saizul/csp-builder?sort=semver)](https://github.com/saizul/csp-builder/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Stars](https://img.shields.io/github/stars/saizul/csp-builder?style=social)](https://github.com/saizul/csp-builder/stargazers)

**Write your Content-Security-Policy as a readable config file, get a correct header for nginx, Apache or Caddy, and a lint report that explains what weakens it.**

## Why

A CSP header is one long line that nobody wants to edit, so it collects `'unsafe-inline'`, stray wildcards and forgotten domains. `csp-builder` keeps the policy in a reviewable file and checks it against the mistakes that make a CSP useless against XSS.

## Features

- Build from TOML or JSON, with deduplicated, sorted sources and keyword quoting done for you
- Lint any policy string or a live header you paste in:
  - `'unsafe-inline'` in script-src without a nonce or hash (and the reverse: ignored when `'strict-dynamic'` is present)
  - `'unsafe-eval'`, `*`, `data:` in script-src, `http:` sources
  - missing `default-src`, `object-src 'none'`, `base-uri`, `frame-ancestors`
  - unknown, duplicate and deprecated directives (`block-all-mixed-content`, `plugin-types`, `prefetch-src`)
  - unquoted keywords such as `self` or `none`
- Output as a raw value, nginx `add_header`, Apache `Header always set`, Caddy `header`, or an HTML meta tag (skipping directives meta does not support)
- `lint --links` prints an MDN reference link under each finding (JSON always includes `url`)
- `merge` combines a base policy with per-page or per-tool additions (files or strings)
- `--report-only` switches to `Content-Security-Policy-Report-Only`

## Quick start

```toml
# csp.toml
[directives]
default-src = ["self"]
script-src = ["self", "https://www.googletagmanager.com"]
style-src = ["self", "unsafe-inline"]
img-src = ["self", "data:", "https:"]
object-src = ["none"]
base-uri = ["self"]
frame-ancestors = ["none"]
upgrade-insecure-requests = []
```

```bash
csp-builder build csp.toml --format nginx
csp-builder lint "default-src *; script-src 'self' 'unsafe-inline'"
csp-builder lint csp.toml --format json
```

Exit codes for `lint`: `0` no high findings, `1` high findings, `2` usage error.

## Python API

```python
from csp_builder import build, lint, parse

header = build({"default-src": ["self"], "object-src": ["none"]})
```

## FAQ

**Does it fetch my site?** No. Paste the header from your browser's network tab.

**Nonces?** Use `nonce-{NONCE}` as a placeholder source; the lint treats any nonce or hash as valid.

## Install

```bash
pip install git+https://github.com/saizul/csp-builder@v0.1.0
```

Python 3.11+, no runtime dependencies. Wheels and an sdist are attached to each [GitHub release](https://github.com/saizul/csp-builder/releases).

## Roadmap and good first issues

- Fetch and lint a URL's live header (opt-in, `--url`)
- Trusted Types directives support
- Suggest hashes for inline scripts from an HTML file
- Cloudflare Transform Rule output format
- Report-To / Reporting-Endpoints header builder
- pre-commit hook

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

MIT, Saizul Amin.
