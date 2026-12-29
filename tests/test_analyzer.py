"""Başlık doğrulayıcıları ve skor hesaplama için birim testleri.

Bu testler tamamen yerel veriler üzerinde çalışır; gerçek bir HTTP isteği
göndermez.
"""

from __future__ import annotations

import argparse
import io
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from rich.console import Console

import main as main_mod
from src import analyzer, visualizer
from src.analyzer import DEFAULT_TIMEOUT, analyze_headers
from src.headers_config import (
    validate_coep,
    validate_coop,
    validate_csp,
    validate_hsts,
    validate_referrer_policy,
    validate_xfo,
)
from src.reporter import _format_header_value, export_markdown
from src.scorer import GRADE_THRESHOLDS, calculate_score, letter_grade


def test_validate_hsts_valid():
    result = validate_hsts("max-age=31536000; includeSubDomains; preload")

    assert result["valid"] is True
    assert result["score"] == 1.0
    assert result["issues"] == []


def test_validate_hsts_short_maxage():
    result = validate_hsts("max-age=3600")

    assert result["valid"] is False
    assert result["score"] < 0.5
    assert any("1 yıl" in issue for issue in result["issues"])


def test_validate_csp_unsafe_inline():
    result = validate_csp("default-src 'self'; script-src 'self' 'unsafe-inline'")

    assert result["score"] < 0.7
    assert any("unsafe-inline" in issue for issue in result["issues"])


def test_validate_xfo_deny():
    result = validate_xfo("DENY")

    assert result["valid"] is True
    assert result["score"] == 1.0
    assert result["issues"] == []


def test_score_calculation_perfect():
    headers = {
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
        "X-XSS-Protection": "1; mode=block",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
    }

    analysis_result = {
        "https": True,
        "error": None,
        "headers_analysis": analyze_headers(headers),
    }

    result = calculate_score(analysis_result)

    assert result["letter_grade"] == "A+"
    assert result["headers_present"] == 10
    assert result["headers_missing"] == 0
    assert result["total_score"] >= 90


def test_score_calculation_missing_all():
    analysis_result = {
        "https": False,
        "error": None,
        "headers_analysis": analyze_headers({}),
    }

    result = calculate_score(analysis_result)

    assert result["letter_grade"] == "F"
    assert result["headers_present"] == 0
    assert result["headers_missing"] == 10
    assert len(result["critical_issues"]) > 0


def test_letter_grade_boundaries():
    assert letter_grade(100) == "A+"
    assert letter_grade(85) == "A+"
    assert letter_grade(84.99) == "A"
    assert letter_grade(75) == "A"
    assert letter_grade(74.99) == "B"
    assert letter_grade(65) == "B"
    assert letter_grade(64.99) == "C"
    assert letter_grade(50) == "C"
    assert letter_grade(49.99) == "D"
    assert letter_grade(35) == "D"
    assert letter_grade(34.99) == "F"
    assert letter_grade(0) == "F"


def test_analyze_url_handles_curl_cffi_exceptions(monkeypatch):
    if analyzer._CURL_CFFI_AVAILABLE and analyzer.cffi_requests is not None:
        cffi_excs = analyzer.cffi_requests.exceptions
        target_cffi = analyzer.cffi_requests
    else:
        class _FakeRequestException(Exception):
            pass

        class _FakeConnectionError(_FakeRequestException):
            pass

        class _FakeSSLError(_FakeConnectionError):
            pass

        class _FakeTimeout(_FakeRequestException):
            pass

        cffi_excs = SimpleNamespace(
            RequestException=_FakeRequestException,
            ConnectionError=_FakeConnectionError,
            SSLError=_FakeSSLError,
            Timeout=_FakeTimeout,
        )
        target_cffi = SimpleNamespace(exceptions=cffi_excs, get=None)
        monkeypatch.setattr(analyzer, "cffi_requests", target_cffi)
        monkeypatch.setattr(analyzer, "_CURL_CFFI_AVAILABLE", True)

    cases = [
        (cffi_excs.SSLError("ssl fail"), "SSL sertifika hatası"),
        (cffi_excs.Timeout("timed out"), "zaman aşımına uğradı"),
        (cffi_excs.ConnectionError("conn fail"), "Bağlantı kurulamadı"),
    ]
    for exc, expected in cases:
        def _raise(*args, _exc=exc, **kwargs):
            raise _exc

        monkeypatch.setattr(target_cffi, "get", _raise)
        res = analyzer.analyze_url("https://example.com", timeout=5)
        assert expected in res["error"]


def test_rich_output_escapes_untrusted_markup(monkeypatch):
    buf = io.StringIO()
    test_console = Console(file=buf, width=240, force_terminal=False, color_system=None)
    monkeypatch.setattr(main_mod, "console", test_console)

    malicious_val = "[/bold] [link=https://evil.example]x[/link]"
    headers_analysis = analyze_headers({"X-Frame-Options": malicious_val})
    ok_result = {
        "url": "https://example.com/[/bold]",
        "final_url": "https://example.com/[/red]",
        "status_code": 200,
        "https": True,
        "response_time_ms": 12.3,
        "redirected": False,
        "error": None,
        "headers_analysis": headers_analysis,
    }
    ok_result.update(calculate_score(ok_result))

    err_result = {
        "url": "https://bad.example/[/cyan]",
        "final_url": "https://bad.example/[/cyan]",
        "status_code": None,
        "https": True,
        "response_time_ms": 5.0,
        "redirected": False,
        "error": "Hata: [/bold] [link=https://evil.example]x[/link]",
        "headers_analysis": {},
    }
    err_result.update(calculate_score(err_result))

    main_mod.print_verbose_details(ok_result)
    main_mod.print_verbose_details(err_result)
    main_mod.print_summary_table([ok_result, err_result])
    main_mod.print_header_matrix([ok_result, err_result])

    output = buf.getvalue()
    assert "[/bold]" in output
    assert "[link=https://evil.example]x[/link]" in output


def test_validate_hsts_disabled_and_quoted():
    zero = validate_hsts("max-age=0; includeSubDomains; preload")
    assert zero["valid"] is False
    assert zero["score"] == 0.0

    neg = validate_hsts("max-age=-10; includeSubDomains; preload")
    assert neg["valid"] is False
    assert neg["score"] == 0.0

    quoted = validate_hsts('max-age="31536000"; includeSubDomains; preload')
    assert quoted["valid"] is True
    assert quoted["score"] == 1.0
    assert quoted["issues"] == []


def test_timeout_validation_and_streaming_close(monkeypatch):
    with pytest.raises(SystemExit):
        main_mod.parse_args(["--url", "https://example.com", "--timeout", "0"])

    with pytest.raises(SystemExit):
        main_mod.parse_args(["--url", "https://example.com", "--timeout", "-5"])

    with pytest.raises(ValueError):
        analyzer.analyze_url("https://example.com", timeout=0)

    monkeypatch.setattr(analyzer, "_CURL_CFFI_AVAILABLE", False)

    closed = {"called": False}
    captured_kwargs = {}

    class _FakeResponse:
        status_code = 200
        url = "https://example.com/"
        headers = {"X-Frame-Options": "DENY"}
        history = []

        def close(self):
            closed["called"] = True

    def _fake_get(self, url, **kwargs):
        captured_kwargs.update(kwargs)
        return _FakeResponse()

    monkeypatch.setattr(analyzer.requests.Session, "get", _fake_get)
    res = analyzer.analyze_url("https://example.com", timeout=5)

    assert res["error"] is None
    assert captured_kwargs.get("stream") is True
    assert closed["called"] is True


def test_empty_url_and_bom_or_invalid_utf8_file(tmp_path, monkeypatch):
    buf = io.StringIO()
    monkeypatch.setattr(
        main_mod,
        "console",
        Console(file=buf, width=200, force_terminal=False, color_system=None),
    )

    assert main_mod.main(["--url", ""]) == 1

    bom_file = tmp_path / "urls_bom.txt"
    bom_file.write_bytes(b"\xef\xbb\xbfhttps://example.com\n# comment\nhttps://example.org\n")
    urls = main_mod.load_urls(argparse.Namespace(url=None, file=str(bom_file)))
    assert urls == ["https://example.com", "https://example.org"]
    assert not urls[0].startswith("\ufeff")

    bad_file = tmp_path / "bad_encoding.txt"
    bad_file.write_bytes(b"\xff\xfe\x80\x81")
    with pytest.raises(ValueError):
        main_mod.load_urls(argparse.Namespace(url=None, file=str(bad_file)))


def test_analyze_url_no_false_redirect_on_trailing_slash(monkeypatch):
    fake_resp = SimpleNamespace(
        status_code=200,
        url="https://example.com/",
        headers={},
        history=[],
        redirect_count=0,
    )
    monkeypatch.setattr(analyzer, "_fetch", lambda url, timeout: fake_resp)

    res = analyzer.analyze_url("https://example.com")
    assert res["redirected"] is False

    real_redirect = SimpleNamespace(
        status_code=200,
        url="https://www.example.com/",
        headers={},
        history=[],
        redirect_count=1,
    )
    monkeypatch.setattr(analyzer, "_fetch", lambda url, timeout: real_redirect)
    res2 = analyzer.analyze_url("https://example.com")
    assert res2["redirected"] is True


def test_referrer_policy_fallback_and_coop_coep_reporting_params():
    strict_fb = validate_referrer_policy("strict-origin-when-cross-origin, future-token")
    assert strict_fb["valid"] is True
    assert strict_fb["score"] == 1.0

    unsafe_fb = validate_referrer_policy("unsafe-url, future-token")
    assert unsafe_fb["valid"] is False
    assert unsafe_fb["score"] == 0.0

    coop = validate_coop('same-origin; report-to="default"')
    assert coop["valid"] is True
    assert coop["score"] == 1.0

    coep = validate_coep('require-corp; report-to="default"')
    assert coep["valid"] is True
    assert coep["score"] == 1.0


def test_critical_issues_csp_script_scope_and_invalid_headers():
    safe_headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'"
        ),
        "X-Frame-Options": "DENY",
    }
    safe_res = calculate_score(
        {"https": True, "error": None, "headers_analysis": analyze_headers(safe_headers)}
    )
    assert safe_res["critical_issues"] == []

    broken_headers = {
        "Strict-Transport-Security": "max-age=0; includeSubDomains; preload",
        "Content-Security-Policy": "upgrade-insecure-requests",
        "X-Frame-Options": "INVALID",
    }
    broken_res = calculate_score(
        {"https": True, "error": None, "headers_analysis": analyze_headers(broken_headers)}
    )
    issues_text = "\n".join(broken_res["critical_issues"])
    assert "HSTS" in issues_text
    assert "Content-Security-Policy" in issues_text
    assert "X-Frame-Options" in issues_text


def test_markdown_escaping_partial_data_and_consistent_timestamps(tmp_path, monkeypatch):
    headers_analysis = analyze_headers({"X-Frame-Options": "bad|val\nline2"})
    result = {
        "url": "https://example.com",
        "final_url": "https://example.com/",
        "status_code": 200,
        "https": True,
        "response_time_ms": 10.0,
        "redirected": False,
        "error": None,
        "headers_analysis": headers_analysis,
    }
    result.update(calculate_score(result))

    md_path = export_markdown([result], str(tmp_path), timestamp="20260101_120000")
    content = Path(md_path).read_text(encoding="utf-8")
    xfo_line = next(line for line in content.splitlines() if line.startswith("| X-Frame-Options |"))
    assert "bad\\|val line2" in xfo_line
    assert len(re.findall(r"(?<!\\)\|", xfo_line)) == 5

    assert _format_header_value("a`b") == "``a`b``"
    assert _format_header_value("x" * 76 + "|tail").endswith("\\|...`")

    partial = {
        "url": "https://partial.example",
        "final_url": "https://partial.example/",
        "status_code": 200,
        "https": True,
        "response_time_ms": 5.0,
        "redirected": False,
        "error": None,
        "total_score": 0.0,
        "letter_grade": "F",
        "headers_present": 0,
        "headers_missing": 10,
        "critical_issues": [],
        "recommendations": [],
        "headers_analysis": {},
    }
    partial_md = export_markdown([partial], str(tmp_path), timestamp="20260101_120001")
    assert Path(partial_md).is_file()

    reports_dir = tmp_path / "reports"
    charts_dir = tmp_path / "charts"
    monkeypatch.setattr(main_mod, "REPORTS_DIR", str(reports_dir))
    monkeypatch.setattr(visualizer, "DEFAULT_OUTPUT_DIR", str(charts_dir))
    monkeypatch.setattr(
        main_mod,
        "console",
        Console(file=io.StringIO(), width=200, force_terminal=False, color_system=None),
    )

    ts = "20260203_040506"
    main_mod.export_results([result], "all", ts)

    assert (reports_dir / f"analysis_{ts}.json").is_file()
    assert (reports_dir / f"analysis_{ts}.csv").is_file()
    assert (reports_dir / f"analysis_{ts}.md").is_file()
    for prefix in ("scores", "grades", "coverage", "matrix"):
        assert (charts_dir / f"{prefix}_{ts}.png").is_file()


def test_readme_matches_code_constants():
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")

    assert "| `--timeout`" in readme
    assert f"| `{DEFAULT_TIMEOUT}`" in readme

    for threshold, grade in GRADE_THRESHOLDS:
        assert re.search(rf"\|\s*{threshold}\s*-\s*\d+\s*\|\s*{re.escape(grade)}\s*\|", readme)

    assert "{scores,grades,coverage,matrix}_*.png" in readme


def test_requirements_curl_cffi_version_supports_stream_and_exceptions(monkeypatch):
    req_text = (Path(__file__).resolve().parent.parent / "requirements.txt").read_text(
        encoding="utf-8"
    )
    match = re.search(r"^curl_cffi\s*>=\s*(\d+)\.(\d+)\.(\d+)\s*$", req_text, re.MULTILINE)
    assert match is not None
    version = tuple(int(part) for part in match.groups())
    assert version >= (0, 8, 0)

    captured_kwargs = {}
    closed = {"called": False}

    class _FakeResponse:
        status_code = 200
        url = "https://example.com/"
        headers = {"X-Frame-Options": "DENY"}
        history = []

        def close(self):
            closed["called"] = True

    def _fake_cffi_get(url, **kwargs):
        captured_kwargs.update(kwargs)
        return _FakeResponse()

    fake_cffi = SimpleNamespace(exceptions=SimpleNamespace(), get=_fake_cffi_get)
    monkeypatch.setattr(analyzer, "cffi_requests", fake_cffi)
    monkeypatch.setattr(analyzer, "_CURL_CFFI_AVAILABLE", True)

    res = analyzer.analyze_url("https://example.com", timeout=5)
    assert res["error"] is None
    assert captured_kwargs.get("stream") is True
    assert closed["called"] is True
