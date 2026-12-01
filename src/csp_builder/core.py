"""Content-Security-Policy parsing, building and linting."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import asdict, dataclass
from pathlib import Path

Policy = dict[str, list[str]]

FETCH = {
    "default-src",
    "script-src",
    "script-src-elem",
    "script-src-attr",
    "style-src",
    "style-src-elem",
    "style-src-attr",
    "img-src",
    "font-src",
    "connect-src",
    "media-src",
    "object-src",
    "frame-src",
    "child-src",
    "worker-src",
    "manifest-src",
}
OTHER = {
    "base-uri",
    "form-action",
    "frame-ancestors",
    "sandbox",
    "report-uri",
    "report-to",
    "upgrade-insecure-requests",
    "require-trusted-types-for",
    "trusted-types",
    "fenced-frame-src",
}
DEPRECATED = {
    "block-all-mixed-content",
    "plugin-types",
    "prefetch-src",
    "referrer",
    "reflected-xss",
}
KEYWORDS = {
    "self",
    "none",
    "unsafe-inline",
    "unsafe-eval",
    "strict-dynamic",
    "unsafe-hashes",
    "report-sample",
    "wasm-unsafe-eval",
    "inline-speculation-rules",
}
META_UNSUPPORTED = {"frame-ancestors", "report-uri", "report-to", "sandbox"}
NONCE_HASH = re.compile(r"^'(nonce-[^']+|sha(256|384|512)-[A-Za-z0-9+/=_-]+)'$")
SEVERITY = {"high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass(frozen=True)
class Finding:
    severity: str
    directive: str
    code: str
    message: str

    @property
    def url(self) -> str:
        """MDN reference page for the directive."""
        base = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy"
        return f"{base}/{self.directive}" if self.directive in FETCH | OTHER else base

    def as_dict(self) -> dict[str, str]:
        return {**asdict(self), "url": self.url}


def _quote(src: str) -> str:
    s = src.strip()
    bare = s.strip("'")
    if bare in KEYWORDS or bare.startswith(("nonce-", "sha256-", "sha384-", "sha512-")):
        return f"'{bare}'"
    return s


def build(directives: Policy) -> str:
    """Return a policy value; keywords are quoted and sources deduplicated."""
    parts = []
    for name, sources in directives.items():
        name = name.strip().lower()
        seen: list[str] = []
        for src in sources:
            q = _quote(src)
            if q and q not in seen:
                seen.append(q)
        if "'none'" in seen and len(seen) > 1:
            raise ValueError(f"{name}: 'none' cannot be combined with other sources")
        parts.append(" ".join([name, *seen]))
    return "; ".join(parts)


def parse(value: str) -> tuple[Policy, list[str]]:
    """Parse a policy value. Returns (policy, duplicate directive names)."""
    policy: Policy = {}
    dups: list[str] = []
    for chunk in value.split(";"):
        tokens = chunk.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name in policy:
            dups.append(name)  # browsers ignore repeated directives
            continue
        policy[name] = tokens[1:]
    return policy, dups


def merge(*policies: Policy) -> Policy:
    """Union of sources per directive, e.g. a base policy plus a page's analytics needs.

    'none' is dropped when other sources are added to the same directive.
    """
    out: Policy = {}
    for policy in policies:
        for name, sources in policy.items():
            key = name.strip().lower()
            cur = out.setdefault(key, [])
            for src in sources:
                q = _quote(src)
                if q and q not in cur:
                    cur.append(q)
    for key, sources in out.items():
        if "'none'" in sources and len(sources) > 1:
            out[key] = [x for x in sources if x != "'none'"]
    return out


def load_policy(path: str | Path) -> Policy:
    """Load directives from a .toml or .json file (top-level or under 'directives')."""
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    data = tomllib.loads(text) if p.suffix == ".toml" else json.loads(text)
    data = data.get("directives", data)
    if not isinstance(data, dict):
        raise ValueError("policy file must be a table of directive -> list of sources")
    out: Policy = {}
    for k, v in data.items():
        if isinstance(v, str):
            v = v.split()
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise ValueError(f"{k}: sources must be a list of strings")
        out[str(k)] = v
    return out


def _effective(policy: Policy, name: str) -> tuple[str, list[str]] | None:
    for cand in (name, "script-src" if name.startswith("script-src-") else "", "default-src"):
        if cand and cand in policy:
            return cand, policy[cand]
    return None


def lint(policy: Policy, duplicates: list[str] | None = None) -> list[Finding]:
    """Check a parsed policy; findings are ordered by severity."""
    f: list[Finding] = []
    for d in duplicates or []:
        f.append(Finding("medium", d, "duplicate", "repeated directive is ignored by browsers"))
    for name, sources in policy.items():
        if name in DEPRECATED:
            f.append(Finding("low", name, "deprecated", f"{name} is deprecated"))
        elif name not in FETCH and name not in OTHER:
            f.append(Finding("medium", name, "unknown-directive", f"unknown directive {name}"))
        for s in sources:
            if s.lower() in KEYWORDS:
                f.append(Finding("high", name, "unquoted-keyword", f"{s} must be quoted: '{s}'"))
            if s.lower().startswith("http:") or s == "http:":
                f.append(Finding("medium", name, "insecure-scheme", f"{s} allows plain HTTP"))
    if "default-src" not in policy:
        f.append(Finding("medium", "default-src", "missing-default", "no default-src fallback"))
    eff = _effective(policy, "script-src")
    if eff is None:
        f.append(Finding("high", "script-src", "no-script-policy", "scripts are unrestricted"))
    else:
        src_name, srcs = eff
        lower = [x.lower() for x in srcs]
        has_nonce = any(NONCE_HASH.match(x) for x in srcs)
        strict = "'strict-dynamic'" in lower
        if "'unsafe-inline'" in lower and not has_nonce and not strict:
            f.append(
                Finding(
                    "high", src_name, "unsafe-inline", "inline scripts allowed: XSS not mitigated"
                )
            )
        if "'unsafe-eval'" in lower:
            f.append(
                Finding("medium", src_name, "unsafe-eval", "eval() and new Function() allowed")
            )
        if not strict:
            if "*" in srcs or "https:" in lower or "http:" in lower:
                f.append(
                    Finding("high", src_name, "wildcard-script", "scripts from any host allowed")
                )
            if "data:" in lower:
                f.append(Finding("high", src_name, "data-script", "data: URLs can carry scripts"))
    for name in ("default-src", "style-src", "img-src", "connect-src", "frame-src"):
        if "*" in policy.get(name, []):
            f.append(Finding("low", name, "wildcard", f"{name} allows any host"))
    obj = _effective(policy, "object-src")
    if obj is None or [x.lower() for x in obj[1]] != ["'none'"]:
        f.append(Finding("medium", "object-src", "object-src", "set object-src 'none'"))
    if "base-uri" not in policy:
        f.append(Finding("medium", "base-uri", "missing-base-uri", "set base-uri 'self' or 'none'"))
    if "frame-ancestors" not in policy:
        f.append(
            Finding("low", "frame-ancestors", "missing-frame-ancestors", "clickjacking not covered")
        )
    return sorted(f, key=lambda x: (-SEVERITY[x.severity], x.directive, x.code))


def render(value: str, fmt: str = "raw", *, report_only: bool = False) -> str:
    """Render a policy value for a web server or an HTML meta tag."""
    header = "Content-Security-Policy-Report-Only" if report_only else "Content-Security-Policy"
    if fmt == "raw":
        return value
    if fmt == "nginx":
        return f'add_header {header} "{value}" always;'
    if fmt == "apache":
        return f'Header always set {header} "{value}"'
    if fmt == "caddy":
        return f'header {header} "{value}"'
    if fmt == "meta":
        if report_only:
            raise ValueError("report-only is not supported in a meta tag")
        policy, _ = parse(value)
        kept = {k: v for k, v in policy.items() if k not in META_UNSUPPORTED}
        body = "; ".join(" ".join([k, *v]) for k, v in kept.items())
        return f'<meta http-equiv="Content-Security-Policy" content="{body}">'
    raise ValueError(f"unknown format {fmt!r}")
