import json

import pytest

from csp_builder import build, lint, load_policy, merge, parse, render

STRONG = (
    "default-src 'self'; script-src 'self' 'nonce-abc123'; object-src 'none'; "
    "base-uri 'self'; frame-ancestors 'none'"
)


def codes(value):
    return {f.code for f in lint(*parse(value))}


def test_build_quotes_and_dedupes():
    v = build(
        {
            "default-src": ["self", "'self'"],
            "img-src": ["self", "data:", "https:"],
            "upgrade-insecure-requests": [],
        }
    )
    assert v == "default-src 'self'; img-src 'self' data: https:; upgrade-insecure-requests"


def test_build_nonce_hash_quoted():
    assert (
        build({"script-src": ["nonce-xyz", "sha256-AAAA"]})
        == "script-src 'nonce-xyz' 'sha256-AAAA'"
    )


def test_build_none_conflict():
    with pytest.raises(ValueError):
        build({"object-src": ["none", "self"]})


def test_parse_duplicates():
    policy, dups = parse("default-src 'self'; script-src a; SCRIPT-SRC b;;")
    assert policy["script-src"] == ["a"] and dups == ["script-src"]


def test_strong_policy_clean():
    assert lint(*parse(STRONG)) == []


def test_unsafe_inline():
    assert "unsafe-inline" in codes("default-src 'self'; script-src 'self' 'unsafe-inline'")


def test_unsafe_inline_ok_with_nonce_or_strict_dynamic():
    assert "unsafe-inline" not in codes("script-src 'unsafe-inline' 'nonce-r4nd'")
    assert "unsafe-inline" not in codes("script-src 'unsafe-inline' 'strict-dynamic' 'sha256-abc='")


def test_default_src_fallback_for_script():
    assert "unsafe-inline" in codes("default-src 'self' 'unsafe-inline'")


def test_unsafe_eval():
    assert "unsafe-eval" in codes("script-src 'self' 'unsafe-eval'")


def test_wildcards_and_data():
    c = codes("default-src *; script-src https: data:")
    assert {"wildcard-script", "data-script", "wildcard"} <= c


def test_no_script_policy():
    assert "no-script-policy" in codes("img-src 'self'")


def test_missing_parts():
    c = codes("script-src 'self'")
    assert {"missing-default", "object-src", "missing-base-uri", "missing-frame-ancestors"} <= c


def test_object_src_from_default_none():
    assert "object-src" not in codes(
        "default-src 'none'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'"
    )


def test_unquoted_keyword():
    assert "unquoted-keyword" in codes("default-src self")


def test_http_source():
    assert "insecure-scheme" in codes("default-src 'self' http://cdn.example.com")


def test_deprecated_and_unknown():
    c = codes(STRONG + "; block-all-mixed-content; scrpt-src x")
    assert {"deprecated", "unknown-directive"} <= c


def test_duplicate_finding():
    assert "duplicate" in codes(STRONG + "; script-src *")


def test_sorted_by_severity():
    out = lint(*parse("script-src 'unsafe-inline'; foo-src x"))
    order = {"high": 3, "medium": 2, "low": 1}
    assert [order[f.severity] for f in out] == sorted(
        (order[f.severity] for f in out), reverse=True
    )


@pytest.mark.parametrize(
    "fmt,expected",
    [
        ("raw", STRONG),
        ("nginx", f'add_header Content-Security-Policy "{STRONG}" always;'),
        ("apache", f'Header always set Content-Security-Policy "{STRONG}"'),
        ("caddy", f'header Content-Security-Policy "{STRONG}"'),
    ],
)
def test_render(fmt, expected):
    assert render(STRONG, fmt) == expected


def test_render_report_only():
    assert "Report-Only" in render(STRONG, "nginx", report_only=True)


def test_render_meta_drops_unsupported():
    meta = render(STRONG, "meta")
    assert "frame-ancestors" not in meta and meta.startswith("<meta")
    with pytest.raises(ValueError):
        render(STRONG, "meta", report_only=True)
    with pytest.raises(ValueError):
        render(STRONG, "iis")


def test_load_toml_and_json(tmp_path):
    t = tmp_path / "csp.toml"
    t.write_text('[directives]\ndefault-src = ["self"]\nscript-src = "self https://a.example"\n')
    assert load_policy(t) == {"default-src": ["self"], "script-src": ["self", "https://a.example"]}
    j = tmp_path / "csp.json"
    j.write_text(json.dumps({"object-src": ["none"]}))
    assert load_policy(j) == {"object-src": ["none"]}


def test_load_invalid(tmp_path):
    j = tmp_path / "bad.json"
    j.write_text(json.dumps({"directives": {"img-src": [1, 2]}}))
    with pytest.raises(ValueError):
        load_policy(j)


def test_finding_url():
    f = next(x for x in lint(*parse("script-src 'unsafe-inline'")) if x.code == "unsafe-inline")
    assert f.url.endswith("/Content-Security-Policy/script-src")
    assert f.as_dict()["url"] == f.url
    unknown = next(x for x in lint(*parse("foo-src x")) if x.code == "unknown-directive")
    assert unknown.url.endswith("/Content-Security-Policy")


def test_merge():
    base = {"default-src": ["self"], "img-src": ["none"]}
    extra = {"script-src": ["https://www.googletagmanager.com"], "img-src": ["self", "data:"]}
    m = merge(base, extra)
    assert m["img-src"] == ["'self'", "data:"]
    assert m["script-src"] == ["https://www.googletagmanager.com"]
    assert build(m).startswith("default-src 'self'")
