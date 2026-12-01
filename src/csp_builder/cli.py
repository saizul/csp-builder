"""Command line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import SEVERITY, build, lint, load_policy, merge, parse, render


def _policy_value(arg: str) -> str:
    p = Path(arg)
    if p.suffix in (".toml", ".json") and p.is_file():
        return build(load_policy(p))
    if arg == "-":
        return sys.stdin.read().strip()
    return arg.removeprefix("Content-Security-Policy:").strip()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="csp-builder", description="Build and lint CSP headers.")
    ap.add_argument("--version", action="version", version=f"csp-builder {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build a header from a TOML/JSON file")
    b.add_argument("file")
    b.add_argument("--format", choices=["raw", "nginx", "apache", "caddy", "meta"], default="raw")
    b.add_argument("--report-only", action="store_true")
    b.add_argument("--no-lint", action="store_true")
    mg = sub.add_parser("merge", help="merge policy files or strings into one header")
    mg.add_argument("policies", nargs="+")
    mg.add_argument("--format", choices=["raw", "nginx", "apache", "caddy", "meta"], default="raw")
    li = sub.add_parser("lint", help="lint a policy string, file or stdin")
    li.add_argument("policy")
    li.add_argument("--format", choices=["text", "json"], default="text")
    li.add_argument("--fail-on", choices=["high", "medium", "low"], default="high")
    li.add_argument("--links", action="store_true", help="show an MDN link per finding")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "build":
            value = build(load_policy(args.file))
            print(render(value, args.format, report_only=args.report_only))
            if not args.no_lint:
                for f in lint(*parse(value)):
                    if f.severity in ("high", "medium"):
                        print(f"warning: {f.severity}: {f.directive}: {f.message}", file=sys.stderr)
            return 0
        if args.cmd == "merge":
            merged = merge(*(parse(_policy_value(p))[0] for p in args.policies))
            print(render(build(merged), args.format))
            return 0
        value = _policy_value(args.policy)
        findings = lint(*parse(value))
    except (OSError, ValueError) as exc:
        print(f"csp-builder: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps([f.as_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"{f.severity:<6} {f.directive:<16} {f.message} [{f.code}]")
            if args.links:
                print(f"       {f.url}")
        if not findings:
            print("no findings")
    limit = SEVERITY[args.fail_on]
    return 1 if any(SEVERITY[f.severity] >= limit for f in findings) else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
