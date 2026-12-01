import json

from csp_builder.cli import main


def test_build_nginx(tmp_path, capsys):
    f = tmp_path / "csp.toml"
    f.write_text('default-src = ["self"]\nobject-src = ["none"]\n')
    assert main(["build", str(f), "--format", "nginx"]) == 0
    out = capsys.readouterr()
    assert out.out.startswith("add_header Content-Security-Policy \"default-src 'self'")
    assert "warning" in out.err


def test_build_no_lint(tmp_path, capsys):
    f = tmp_path / "csp.json"
    f.write_text('{"script-src": ["self"]}')
    assert main(["build", str(f), "--no-lint"]) == 0
    assert capsys.readouterr().err == ""


def test_lint_string_exit(capsys):
    assert main(["lint", "Content-Security-Policy: script-src 'unsafe-inline'"]) == 1
    assert "unsafe-inline" in capsys.readouterr().out


def test_lint_fail_on(capsys):
    strong = "default-src 'self'; object-src 'none'; base-uri 'self'"
    assert main(["lint", strong]) == 0
    assert main(["lint", strong, "--fail-on", "low"]) == 1


def test_lint_json_file(tmp_path, capsys):
    f = tmp_path / "csp.toml"
    f.write_text('script-src = ["*"]\n')
    main(["lint", str(f), "--format", "json"])
    assert any(x["code"] == "wildcard-script" for x in json.loads(capsys.readouterr().out))


def test_lint_stdin(monkeypatch, capsys):
    import io

    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO(
            "default-src 'none'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'\n"
        ),
    )
    assert main(["lint", "-", "--fail-on", "low"]) == 0
    assert "no findings" in capsys.readouterr().out


def test_missing_file():
    assert main(["build", "nope.toml"]) == 2


def test_links_flag(capsys):
    main(["lint", "script-src 'unsafe-eval'", "--links"])
    assert "developer.mozilla.org" in capsys.readouterr().out


def test_merge_cli(tmp_path, capsys):
    f = tmp_path / "base.toml"
    f.write_text('default-src = ["self"]\n')
    assert main(["merge", str(f), "script-src https://cdn.example.com", "--format", "nginx"]) == 0
    out = capsys.readouterr().out
    assert "default-src 'self'; script-src https://cdn.example.com" in out
