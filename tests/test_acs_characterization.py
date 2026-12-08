"""Characterization tests for the Advanced Content Scanner (modules/advanced_content_scanner.py).

The scanner is a 2,500-line class that is hard to change safely. These tests pin down what
it does *today* - on offline inputs and against a tiny fake site served from memory - so
that the file can be split into smaller modules without changing behaviour. They describe
current behaviour, not necessarily ideal behaviour; a deliberate behaviour change should
update the matching assertion in the same commit.
"""
import json

import pytest
import requests

pytest.importorskip("bs4")
pytest.importorskip("validators")

from modules.advanced_content_scanner import (  # noqa: E402
    AdvancedContentScanner, PatternRegistry, TaintFlowTracker, WAFDetector,
)

HOST = "example.org"


def make_scanner(tmp_path, **kw):
    kw.setdefault("respect_robots", False)
    kw.setdefault("active_scan", False)
    kw.setdefault("rate_limit", 0)
    kw.setdefault("max_workers", 2)
    return AdvancedContentScanner(HOST, output_dir=str(tmp_path), **kw)


@pytest.fixture
def scanner(tmp_path):
    return make_scanner(tmp_path)


def response(url, body="", ctype="text/html", status=200, headers=None):
    r = requests.Response()
    r.status_code = status
    r._content = body.encode() if isinstance(body, str) else body
    r.url = url
    r.headers.update({"Content-Type": ctype, **(headers or {})})
    r.encoding = "utf-8"
    return r


class Site:
    """An in-memory web site: maps URL -> response, 404 for everything else."""

    def __init__(self, pages):
        self.pages = pages
        self.requested = []

    def __call__(self, method, url, **kw):
        self.requested.append((method, url))
        return self.pages.get(url) or response(url, "not found", "text/plain", 404)


# ─────────────────────────── construction & scope ───────────────────────────

def test_constructor_normalises_the_target(tmp_path):
    s = make_scanner(tmp_path)
    assert (s.base_url, s.domain_netloc, s.domain_root) == (f"https://{HOST}", HOST, HOST)
    s = AdvancedContentScanner("HTTP://Sub.Example.org/", output_dir=str(tmp_path), respect_robots=False, active_scan=False)
    assert s.base_url == "http://sub.example.org" and s.domain_netloc == "sub.example.org"


@pytest.mark.parametrize("bad", ["", "   ", None, 42])
def test_constructor_rejects_empty_targets(tmp_path, bad):
    with pytest.raises(ValueError):
        AdvancedContentScanner(bad, output_dir=str(tmp_path), respect_robots=False)


def test_scope_and_crawlability(scanner):
    assert scanner._in_scope(f"https://{HOST}/a")
    assert scanner._in_scope("/relative")                       # no host: treated as in scope
    assert not scanner._in_scope(f"https://www.{HOST}/a")       # subdomains are out unless requested
    assert not scanner._in_scope("https://other.com/")
    assert scanner._is_crawlable(f"https://{HOST}/page")
    assert not scanner._is_crawlable(f"https://{HOST}/logo.png")
    assert not scanner._is_crawlable("/relative")               # must be absolute http(s)
    assert not scanner._is_crawlable("ftp://example.org/")


def test_subdomains_in_scope_when_requested(tmp_path):
    s = make_scanner(tmp_path, include_subdomains=True)
    assert s._in_scope(f"https://www.{HOST}/a") and not s._in_scope("https://evil-example.org/")


def test_robots_disallow_rules_are_honoured(tmp_path):
    s = make_scanner(tmp_path, respect_robots=True) if False else make_scanner(tmp_path)
    s.respect_robots = True
    s._make_request = lambda method, url, **kw: response(
        url, "User-agent: *\nDisallow: /private\nDisallow: /tmp*\nSitemap: https://example.org/s.xml\n", "text/plain")
    s._process_robots_txt()
    assert s._url_allowed(f"https://{HOST}/public")
    assert not s._url_allowed(f"https://{HOST}/private/x")
    assert not s._url_allowed(f"https://{HOST}/tmpfile")
    assert s._extra_sitemaps == ["https://example.org/s.xml"]


def test_external_library_hosts_are_recognised(scanner):
    assert scanner._is_external_lib("https://cdnjs.cloudflare.com/ajax/libs/x.js")
    assert not scanner._is_external_lib(f"https://{HOST}/app.js")
    assert not scanner._is_external_lib("https://unknown-cdn.example.net/x.js")


# ─────────────────────────── small pure helpers ───────────────────────────

def test_entropy_and_masking(scanner):
    assert scanner._entropy("aaaa") == 0
    assert scanner._entropy("aB3$kL9#mQ2z") > 3.5
    assert scanner._mask("AKIAZ7Q2XW5MBN3KD9PR") == "AKIA****D9PR"


def test_severity_threshold(tmp_path):
    assert make_scanner(tmp_path)._sev_passes("Low")
    high_only = make_scanner(tmp_path, min_severity="High")
    assert not high_only._sev_passes("Medium") and high_only._sev_passes("High") and high_only._sev_passes("Critical")


def test_risk_score_orders_by_severity_and_confidence(scanner):
    assert scanner._risk_score("High", "HIGH") > scanner._risk_score("High", "LOW") > scanner._risk_score("Low", "LOW")
    assert 0 <= scanner._risk_score("Critical", "HIGH", 5.5) <= 10


def test_findings_are_deduplicated_and_ids_are_sequential(scanner):
    assert scanner._is_new("h1") and not scanner._is_new("h1")
    assert [scanner._next_id("secrets") for _ in range(3)] == [1, 2, 3]
    assert scanner._next_id("js_vulnerabilities") == 1


# ─────────────────────────── taint flow ───────────────────────────

def test_taint_flow_needs_the_same_variable_at_source_and_sink():
    chains = TaintFlowTracker().find_taint_chains(
        "var userQuery = location.search;\ndiv.innerHTML = userQuery;\n", "u.js")
    assert len(chains) == 1
    assert chains[0]["tainted_variable"] == "userQuery" and chains[0]["sink_line"] == 2


@pytest.mark.parametrize("code", [
    "var q = location.search;\ndiv.innerHTML = q;",                      # one-letter names are minified noise
    "var userQuery = location.search;\ndiv.innerHTML = '<b>hi</b>';",    # sink does not use the tainted value
    "var userQuery = location.search;\nconsole.log(userQuery); eval(\"1\");",
    "var userQuery = location.search;\nDrupal.settings.x = userQuery; el.innerHTML = Drupal.t(userQuery);",
])
def test_taint_flow_ignores_unrelated_or_safe_code(code):
    assert TaintFlowTracker().find_taint_chains(code, "u.js") == []


# ─────────────────────────── WAF detection ───────────────────────────

class FakeResp:
    def __init__(self, headers=None, text="", status=200):
        self.headers, self.text, self.status_code = headers or {}, text, status


def test_waf_detection_and_blocking():
    w = WAFDetector()
    assert w.detect(FakeResp({"cf-ray": "abc"})) == "Cloudflare"
    assert w.detect(FakeResp({"X-Sucuri-ID": "1"})) == "Sucuri"
    assert w.detect(FakeResp({"Server": "nginx"})) is None and w.detect(None) is None
    assert w.is_blocked(FakeResp(text="Access Denied", status=403))
    assert not w.is_blocked(FakeResp(text="hello", status=403))      # a plain 403 is not "blocked by a WAF"
    assert not w.is_blocked(FakeResp(text="Access Denied", status=200))
    assert w.is_blocked(None)


def test_a_detected_waf_slows_the_scanner_down(tmp_path):
    s = make_scanner(tmp_path)
    s.session.request = lambda method, url, **kw: response(url, "ok", headers={"cf-ray": "1"})
    assert s._make_request("GET", f"https://{HOST}/") is not None
    assert s._detected_waf == "Cloudflare" and s.rate_limit >= 0.5


def test_request_errors_return_none(tmp_path):
    s = make_scanner(tmp_path)

    def boom(*a, **k):
        raise requests.exceptions.ConnectionError("down")
    s.session.request = boom
    assert s._make_request("GET", f"https://{HOST}/") is None


# ─────────────────────────── JS analysis ───────────────────────────

def test_js_taint_flow_is_a_high_confidence_finding(scanner):
    scanner._analyze_js("var userQuery = location.search;\ndiv.innerHTML = userQuery;\n", f"https://{HOST}/app.js")
    (finding,) = scanner.findings["js_vulnerabilities"]
    assert (finding["type"], finding["severity"], finding["confidence"], finding["line"]) == (
        "Taint Flow: Source → Sink", "High", "HIGH", 2)
    assert finding["source_url"] == f"https://{HOST}/app.js" and finding["taint_chain"]


def test_math_random_is_only_reported_near_security_words(scanner):
    padding = "// " + "x" * 150 + "\n"
    scanner._analyze_js("var t = Math.random();\n" + padding + "var sessionToken = Math.random().toString(36);\n",
                        f"https://{HOST}/b.js")
    kinds = [(f["type"], f["line"]) for f in scanner.findings["js_vulnerabilities"]]
    assert kinds == [("Weak / Broken Crypto", 3)]          # the bare Math.random() on line 1 is ignored


def test_third_party_scripts_are_not_analysed(scanner):
    scanner._analyze_js("var userQuery = location.search;\ndiv.innerHTML = userQuery;", "https://cdnjs.cloudflare.com/x.js")
    assert scanner.findings["js_vulnerabilities"] == []


def test_min_severity_filters_pattern_findings(tmp_path):
    s = make_scanner(tmp_path, min_severity="Critical")
    s._analyze_js("var token = Math.random();", f"https://{HOST}/b.js")
    assert s.findings["js_vulnerabilities"] == []


def test_duplicate_js_findings_are_reported_once(scanner):
    code = "var userQuery = location.search;\ndiv.innerHTML = userQuery;\n"
    scanner._analyze_js(code, f"https://{HOST}/app.js")
    scanner._analyze_js(code, f"https://{HOST}/app.js")
    assert len(scanner.findings["js_vulnerabilities"]) == 1


# ─────────────────────────── secrets ───────────────────────────

SECRET_JS = 'const aws = "AKIAZ7Q2XW5MBN3KD9PR";\nconst gh = "ghp_a8Kd92LmQz7XvB3nTy5RcW1eHj6UoP4sFiG0";\n'


def test_secrets_are_detected_masked_and_located(scanner):
    scanner._scan_secrets(SECRET_JS, f"https://{HOST}/c.js")
    found = {f["type"]: f for f in scanner.findings["secrets"]}
    assert set(found) == {"AWS Access Key ID", "GitHub PAT (classic)"}
    assert found["AWS Access Key ID"]["masked_value"] == "AKIA****D9PR" and found["AWS Access Key ID"]["line"] == 1
    # the raw value never leaves the scanner - not even inside the code context shown for triage
    dumped = json.dumps(scanner.findings["secrets"])
    assert "Z7Q2XW5MBN3KD9PR" not in dumped and "a8Kd92LmQz7XvB3nTy5RcW1eHj6UoP4s" not in dumped
    assert "AKIA****D9PR" in found["AWS Access Key ID"]["context"]


def test_documentation_example_keys_are_not_secrets(scanner):
    scanner._scan_secrets('const k = "AKIAIOSFODNN7EXAMPLE";', f"https://{HOST}/c.js")
    assert scanner.findings["secrets"] == []


def test_secrets_in_third_party_scripts_are_ignored(scanner):
    scanner._scan_secrets(SECRET_JS, "https://cdnjs.cloudflare.com/c.js")
    assert scanner.findings["secrets"] == []


# ─────────────────────────── headers & tech ───────────────────────────

def test_security_headers_are_checked_once_per_origin(scanner):
    r = response(f"https://{HOST}/", headers={"X-Content-Type-Options": "nosniff"})
    scanner._check_security_headers(r, f"https://{HOST}/")
    scanner._check_security_headers(r, f"https://{HOST}/other")
    names = [f["header_name"] for f in scanner.findings["security_headers"]]
    assert "Content-Security-Policy" in names and "X-Content-Type-Options" not in names
    assert len(names) == len(set(names))


def test_missing_header_severity_and_advice_match_the_shared_table(scanner):
    scanner._check_security_headers(response(f"https://{HOST}/"), f"https://{HOST}/")
    by_name = {f["header_name"]: f for f in scanner.findings["security_headers"]}
    csp = by_name["Content-Security-Policy"]
    assert csp["severity"] == "Medium" and "Report-Only" in csp["recommendation"]    # not "High": see utils/header_advice.py
    assert by_name["X-Frame-Options"]["severity"] == "Low"
    assert by_name["Cross-Origin-Opener-Policy"]["recommendation"] == "Set to: same-origin"   # no shared advice: unchanged


def test_present_headers_are_not_reported(scanner):
    good = {n: "x" for n in PatternRegistry.SECURITY_HEADERS}
    good.update({"Strict-Transport-Security": "max-age=31536000; includeSubDomains", "X-Content-Type-Options": "nosniff",
                 "X-Frame-Options": "DENY", "Content-Security-Policy": "default-src 'self'"})
    scanner._check_security_headers(response(f"https://{HOST}/", headers=good), f"https://{HOST}/")
    reported = {f["header_name"] for f in scanner.findings["security_headers"]}
    assert not reported & {"Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy"}


# ─────────────────────────── crawling a fake site ───────────────────────────

HOME = """<html><body>
<a href="/about">About</a> <a href="https://other.com/x">external</a> <a href="/logo.png">img</a> <a href="#top">top</a>
<script src="/static/app.js"></script>
</body></html>"""
APP_JS = ("var userQuery = location.search;\ndiv.innerHTML = userQuery;\n"
          'const gh = "ghp_a8Kd92LmQz7XvB3nTy5RcW1eHj6UoP4sFiG0";\nfetch("/api/v1/users");\n')


@pytest.fixture
def site(tmp_path):
    s = make_scanner(tmp_path)
    s.session.request = Site({
        f"https://{HOST}": response(f"https://{HOST}", HOME),
        f"https://{HOST}/about": response(f"https://{HOST}/about", "<html>about</html>"),
        f"https://{HOST}/static/app.js": response(f"https://{HOST}/static/app.js", APP_JS, "application/javascript"),
    })
    return s


def test_crawl_follows_in_scope_links_and_scripts(site):
    site.crawl_website()
    fetched = {url for _, url in site.session.request.requested}
    assert {f"https://{HOST}", f"https://{HOST}/about", f"https://{HOST}/static/app.js"} <= fetched
    assert not any("other.com" in u or u.endswith(".png") for u in fetched)       # out of scope / not a page
    assert list(site.js_files) == [f"https://{HOST}/static/app.js"]              # scripts are fetched as they are found
    assert "/api/v1/users" in " ".join(site.api_endpoints)


def test_crawl_reports_findings_from_the_pages_it_fetched(site):
    site.crawl_website()
    assert {f["type"] for f in site.findings["secrets"]} == {"GitHub PAT (classic)"}
    assert [f["type"] for f in site.findings["js_vulnerabilities"]] == ["Taint Flow: Source → Sink"]
    assert site.findings["security_headers"]                    # the fake site sends none of them


def test_crawl_respects_the_page_limit_and_depth(tmp_path):
    s = make_scanner(tmp_path, max_pages=1)
    s.session.request = Site({f"https://{HOST}": response(f"https://{HOST}", HOME)})
    s.crawl_website()
    assert s.crawled_pages == 1 and f"https://{HOST}/about" not in {u for _, u in s.session.request.requested}
    shallow = make_scanner(tmp_path, max_depth=0)
    shallow.session.request = Site({f"https://{HOST}": response(f"https://{HOST}", HOME)})
    shallow.crawl_website()
    fetched = {url for _, url in shallow.session.request.requested}
    assert f"https://{HOST}/about" not in fetched


def test_sitemap_urls_seed_the_crawl(tmp_path):
    s = make_scanner(tmp_path)
    sitemap = f'<?xml version="1.0"?><urlset><url><loc>https://{HOST}/hidden</loc></url><url><loc>https://other.com/x</loc></url></urlset>'
    s.session.request = Site({
        f"https://{HOST}": response(f"https://{HOST}", "<html></html>"),
        f"https://{HOST}/sitemap.xml": response(f"https://{HOST}/sitemap.xml", sitemap, "application/xml"),
        f"https://{HOST}/hidden": response(f"https://{HOST}/hidden", "<html>x</html>"),
    })
    assert s._collect_sitemap_urls() == [f"https://{HOST}/hidden"]       # out-of-scope entries are dropped
    s.crawl_website()
    assert f"https://{HOST}/hidden" in s.visited_urls


def test_run_returns_findings_with_a_summary_and_saves_them(site, tmp_path):
    result = site.run()
    assert "error" not in result
    summary = result["summary"]
    assert summary["domain"] == HOST and summary["secrets_total"] == 1 and summary["js_vulns_total"] == 1
    assert summary["total_js_files"] == 1 and summary["total_urls_crawled"] >= 3
    assert set(result) >= {"secrets", "js_vulnerabilities", "ssrf_vulnerabilities", "active_vulnerabilities",
                           "security_headers", "exposed_endpoints", "exploit_chains", "summary"}
    saved = list(tmp_path.rglob("*.json"))
    assert saved, "run() writes its findings under the output directory"


def test_run_reports_a_fatal_error_instead_of_raising(tmp_path):
    s = make_scanner(tmp_path)
    s.crawl_website = lambda: (_ for _ in ()).throw(RuntimeError("boom"))
    assert s.run() == {"error": "boom", "domain": HOST}
