"""Characterization tests for the API security scanner (modules/api_security_scanner.py).

``BugBountyScanner`` talks to the target through an aiohttp session. These tests replace that
session with an in-memory fake, so the classification and test logic runs with no network.
They document current behaviour so the file can be split up safely; where a test notes a
quirk, changing it is allowed as long as the assertion is updated in the same commit.
"""
import asyncio

import pytest

pytest.importorskip("aiohttp")

from modules import api_security_scanner as mod  # noqa: E402
from modules.api_security_scanner import BugBountyScanner, PayloadManager  # noqa: E402


def run(coro):
    return asyncio.run(coro)


class FakeResponse:
    def __init__(self, status=200, body="", headers=None):
        self.status, self._body, self.headers = status, body, headers or {}

    async def text(self):
        return self._body

    async def read(self):
        return self._body.encode()

    async def json(self, **kw):
        import json
        return json.loads(self._body)


class _Ctx:
    def __init__(self, response):
        self.response = response

    async def __aenter__(self):
        return self.response

    async def __aexit__(self, *exc):
        return False


class FakeSession:
    """``route(method, url, kwargs) -> FakeResponse`` decides every answer."""
    closed = False

    def __init__(self, route):
        self.route, self.calls = route, []

    def _do(self, method, url, **kw):
        self.calls.append((method, url, kw))
        result = self.route(method, url, kw)
        if isinstance(result, Exception):
            raise result
        return _Ctx(result)

    def get(self, url, **kw):
        return self._do("GET", url, **kw)

    def post(self, url, **kw):
        return self._do("POST", url, **kw)

    def request(self, method, url, **kw):
        return self._do(method.upper(), url, **kw)

    async def close(self):
        self.closed = True


@pytest.fixture
def scanner(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)                          # PayloadManager writes ./payloads
    return BugBountyScanner("example.org", threads=2, aggressive=1)


# ─────────────────────────── payloads ───────────────────────────

def test_payload_manager_creates_and_loads_defaults(tmp_path):
    pm = PayloadManager(base_dir=str(tmp_path / "p"))
    assert set(pm.payloads) >= {"sql_injection", "xss", "ssti", "ssrf", "lfi", "xxe", "nosql_injection",
                                "command_injection", "auth_bypass_headers", "api_endpoints"}
    assert "{{7*7}}" in pm.get("ssti") and pm.get("does_not_exist") == []


def test_payload_files_ignore_blank_and_comment_lines(tmp_path):
    d = tmp_path / "p"
    d.mkdir()
    (d / "custom.txt").write_text("# comment\n\nfirst\n  second  \n")
    assert PayloadManager(base_dir=str(d)).get("custom") == ["first", "second"]


# ─────────────────────────── construction ───────────────────────────

def test_target_is_normalised(scanner):
    assert scanner.target == "https://example.org" and scanner.domain == "example.org"
    assert BugBountyScanner("http://x.io/api").target == "http://x.io/api"


def test_response_type_helpers(scanner):
    assert scanner.is_json_response('{"a": 1}') and not scanner.is_json_response("<html></html>")
    assert scanner.is_xml_response("<?xml version='1.0'?><a/>") and not scanner.is_xml_response('{"a": 1}')


# ─────────────────────────── is this an API endpoint? ───────────────────────────

def classify(scanner, url, status=200, body="", headers=None):
    return run(scanner.is_real_api_endpoint(url, FakeResponse(status, body, headers or {})))


@pytest.mark.parametrize("status", [404, 500, 502, 503])
def test_error_statuses_are_never_apis(scanner, status):
    assert classify(scanner, "https://example.org/api/x", status, '{"a": 1}') == (False, f"HTTP {status}")


def test_empty_and_html_responses_are_not_apis(scanner):
    assert classify(scanner, "https://example.org/x", 200, "  ") == (False, "Empty Response")
    assert classify(scanner, "https://example.org/x", 200, "<!doctype html><html></html>",
                    {"Content-Type": "application/json"}) == (False, "HTML/Error Page")


def test_json_content_type_with_valid_json_is_an_api(scanner):
    assert classify(scanner, "https://example.org/users", 200, '{"users": [1, 2]}',
                    {"Content-Type": "application/json"}) == (True, "REST/JSON")


def test_openapi_documents_are_not_apis(scanner):
    doc = '{"openapi": "3.0", "info": {}, "paths": {}, "components": {}}'
    assert classify(scanner, "https://example.org/openapi.json", 200, doc,
                    {"Content-Type": "application/json"}) == (False, "API Documentation")


def test_protected_apis_are_recognised_by_headers_or_error_bodies(scanner):
    assert classify(scanner, "https://example.org/x", 401, "denied", {"WWW-Authenticate": "Bearer"}) == (True, "Protected API")
    assert classify(scanner, "https://example.org/x", 403, '{"error": "unauthorized request"}') == (True, "Protected API")
    assert classify(scanner, "https://example.org/x", 403, "nope nope nope") == (False, "Not API")


def test_structure_and_path_heuristics(scanner):
    body = '{"data": [{"id": 1}], "version": "1"}'
    # one structural hit alone is not enough; a second signal (an API header) makes it a medium-confidence API
    assert classify(scanner, "https://example.org/anything", 200, body, {"Content-Type": "text/plain"}) == (False, "Not API")
    assert classify(scanner, "https://example.org/anything", 200, body,
                    {"Content-Type": "text/plain", "X-API-Version": "1"}) == (True, "REST API (Medium Confidence)")
    ok, kind = classify(scanner, "https://example.org/api/v1/ping", 200, '{"message": "hi", "status": 1, "x": []}',
                        {"Content-Type": "text/plain"})
    assert ok
    assert classify(scanner, "https://example.org/about", 200, "plain text page about us", {}) == (False, "Not API")


# ─────────────────────────── individual tests ───────────────────────────

def test_ssrf_is_reported_when_internal_data_comes_back(scanner):
    scanner.session = FakeSession(
        lambda m, u, kw: FakeResponse(200, "root:x:0:0:root:/root:/bin/bash" if "?" in u else "fetcher ready"))
    (finding,) = run(scanner.test_ssrf("https://example.org/fetch"))
    assert finding["type"] == "SSRF" and finding["severity"] == "CRITICAL"
    assert finding["parameter"] == "url" and "root:" in finding["evidence"]


def test_ssrf_ignores_reflected_payloads_and_indicators_already_in_the_page(scanner):
    from urllib.parse import parse_qs, urlparse

    def echo(method, url, kw):                                   # "You asked for <the url parameter>"
        query = parse_qs(urlparse(url).query)
        return FakeResponse(200, "You asked for " + "".join(v[0] for v in query.values()))
    scanner.session = FakeSession(echo)
    assert run(scanner.test_ssrf("https://example.org/search")) == []

    scanner.session = FakeSession(lambda m, u, kw: FakeResponse(200, "Docs: connect to localhost:8080 for the metadata service"))
    assert run(scanner.test_ssrf("https://example.org/docs")) == []     # same text with and without the payload


def test_ssrf_stays_quiet_on_normal_pages_and_errors(scanner):
    scanner.session = FakeSession(lambda m, u, kw: FakeResponse(200, "welcome"))
    assert run(scanner.test_ssrf("https://example.org/fetch")) == []
    scanner.session = FakeSession(lambda m, u, kw: OSError("down"))
    assert run(scanner.test_ssrf("https://example.org/fetch")) == []


def test_auth_bypass_needs_a_401_that_turns_into_a_200(scanner):
    def route(method, url, kw):
        return FakeResponse(200 if kw.get("headers") else 403, "ok")
    scanner.session = FakeSession(route)
    (finding,) = run(scanner.test_auth_bypass("https://example.org/admin"))
    assert finding["type"] == "AUTH_BYPASS" and finding["severity"] == "CRITICAL" and ":" in finding["technique"]

    scanner.session = FakeSession(lambda m, u, kw: FakeResponse(200, "public"))
    assert run(scanner.test_auth_bypass("https://example.org/public")) == []


def test_xss_payload_in_a_safe_context_is_not_a_finding(scanner):
    payload = "<script>alert(1)</script>"
    assert scanner.is_payload_safe_context("&lt;script&gt;alert(1)&lt;/script&gt;", payload)
    assert not scanner.is_payload_safe_context("<p><script>alert(1)</script></p>", payload)


# ─────────────────────────── orchestration ───────────────────────────

def test_test_endpoint_merges_results_and_survives_a_crashing_test(scanner, monkeypatch):
    async def ok(endpoint):
        return [{"type": "X", "endpoint": endpoint, "severity": "LOW"}]

    async def boom(endpoint):
        raise RuntimeError("boom")

    async def none(endpoint):
        return []

    async def fast_sleep(_):
        return None
    monkeypatch.setattr(mod.asyncio, "sleep", fast_sleep)
    for name in ("test_sql_injection_improved", "test_xss_improved", "test_ssti_improved", "test_ssrf", "test_auth_bypass",
                 "test_command_injection", "test_nosql_injection", "test_xxe", "test_lfi"):
        monkeypatch.setattr(scanner, name, none)
    monkeypatch.setattr(scanner, "test_xss_improved", ok)
    monkeypatch.setattr(scanner, "test_lfi", boom)
    assert run(scanner.test_endpoint("https://example.org/a")) == [{"type": "X", "endpoint": "https://example.org/a", "severity": "LOW"}]


def _stub_scan(scanner, monkeypatch, endpoints, per_endpoint):
    async def init():
        scanner.session = FakeSession(lambda *a: FakeResponse())

    async def discover():
        return endpoints

    async def test_endpoint(endpoint):
        return per_endpoint(endpoint)
    monkeypatch.setattr(scanner, "initialize", init)
    monkeypatch.setattr(scanner, "discover_endpoints_comprehensive", discover)
    monkeypatch.setattr(scanner, "test_endpoint", test_endpoint)


def test_scan_returns_a_report_and_closes_the_session(scanner, monkeypatch, capsys):
    _stub_scan(scanner, monkeypatch, {"https://example.org/a", "https://example.org/b"},
               lambda e: [{"type": "SQLI", "endpoint": e, "severity": "HIGH"}])
    result = run(scanner.scan())
    assert result["target"] == "https://example.org" and result["endpoints_found"] == 2 and result["endpoints_tested"] == 2
    assert len(result["vulnerabilities"]) == 2 and "scan_time" in result
    assert scanner.session.closed
    assert "SCAN RESULTS" in capsys.readouterr().out


def test_scan_falls_back_to_the_base_url_when_nothing_is_discovered(scanner, monkeypatch):
    seen = []
    _stub_scan(scanner, monkeypatch, set(), lambda e: seen.append(e) or [])
    result = run(scanner.scan())
    assert seen == ["https://example.org"] and result["vulnerabilities"] == []


def test_scan_stops_after_ten_critical_findings(scanner, monkeypatch):
    endpoints = {f"https://example.org/{i}" for i in range(5)}
    _stub_scan(scanner, monkeypatch, endpoints,
               lambda e: [{"type": "RCE", "endpoint": e, "severity": "CRITICAL"} for _ in range(6)])
    result = run(scanner.scan())
    assert result["endpoints_tested"] == 2 and len(result["vulnerabilities"]) == 12


def test_scan_reports_errors_without_raising(scanner, monkeypatch):
    async def init():
        scanner.session = FakeSession(lambda *a: FakeResponse())

    async def broken():
        raise RuntimeError("discovery failed")
    monkeypatch.setattr(scanner, "initialize", init)
    monkeypatch.setattr(scanner, "discover_endpoints_comprehensive", broken)
    result = run(scanner.scan())
    assert result["error"] == "discovery failed" and result["vulnerabilities"] == [] and scanner.session.closed


def test_module_level_entry_points(monkeypatch):
    assert isinstance(mod.run_scanner("example.org"), BugBountyScanner)       # returns the object, not a result
