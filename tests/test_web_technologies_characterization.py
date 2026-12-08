"""Characterization tests for the Web Technologies module (modules/web_technologies.py).

The detectors are pure functions over (html, headers); these tests pin their behaviour on a
sample WordPress page and on look-alike pages that used to produce false positives, and run the
whole ``detect_web_technologies`` pipeline against a fake HTTP response.
"""
import pytest
from bs4 import BeautifulSoup
from requests.structures import CaseInsensitiveDict

from modules import web_technologies as wt

PAGE = """<html><head><meta name="generator" content="WordPress 6.2">
<link rel="stylesheet" href="/wp-content/themes/twentytwenty/style.css?ver=2.1">
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
<script src="https://code.jquery.com/jquery-3.6.0.min.js"></script>
<script src="/wp-content/plugins/akismet/x.js?ver=5"></script>
<script async src="https://www.googletagmanager.com/gtag/js?id=G-1"></script></head>
<body class="woocommerce"><div id="root"></div><script src="/static/react.production.min.js"></script></body></html>"""
HEADERS = CaseInsensitiveDict({"Server": "nginx/1.18.0", "X-Powered-By": "PHP/8.1.2", "CF-RAY": "1", "Set-Cookie": "sid=1; Path=/"})


def soup_of(html):
    return BeautifulSoup(html, "html.parser")


@pytest.fixture
def soup():
    return soup_of(PAGE)


# ─────────────────────────── stack detection ───────────────────────────

def test_web_server_detection():
    assert wt.detect_web_server(HEADERS) == "Nginx 1.18.0"
    assert wt.detect_web_server({}) == "Not Detected"
    assert wt.detect_web_server({"Server": "Foo/1"}) == "Foo"


def test_backend_cms_frontend_and_commerce(soup):
    assert wt.detect_backend_technologies(PAGE, HEADERS, soup) == ["PHP"]
    assert wt.detect_cms(PAGE, HEADERS, soup) == ["WordPress"]
    assert wt.detect_frontend_technologies(PAGE, soup) == ["React", "jQuery"]
    assert wt.detect_js_libraries(PAGE, soup) == ["jQuery"]
    assert wt.detect_ecommerce(PAGE, soup) == ["WooCommerce"]
    assert wt.detect_analytics(PAGE, soup) == ["Google Analytics", "Google Tag Manager"]


def test_cdn_detection_uses_headers_case_insensitively():
    assert wt.detect_cdn_services(HEADERS, "") == ["Cloudflare"]
    assert wt.detect_cdn_services(CaseInsensitiveDict({"Via": "1.1 abc.cloudfront.net"}), "") == ["AWS CloudFront"]
    assert wt.detect_cdn_services(CaseInsensitiveDict(), "") == ["Not Detected"]


def test_security_services():
    assert wt.detect_security_services(HEADERS, PAGE)["waf"] == ["Cloudflare"]


# ─────────────────────────── CSS frameworks (substring false positives) ───────────────────────────

def test_css_frameworks_from_stylesheets_and_class_combinations(soup):
    assert wt.detect_css_frameworks(PAGE, soup) == ["Bootstrap"]
    grid = '<div class="row"><div class="col-md-6"></div></div>'
    assert wt.detect_css_frameworks(grid, soup_of(grid)) == ["Bootstrap"]
    uk = '<div class="uk-container"></div>'
    assert wt.detect_css_frameworks(uk, soup_of(uk)) == ["UIKit"]


def test_tailwind_needs_several_utility_classes():
    one = '<div class="p-4"></div>'
    assert wt.detect_css_frameworks(one, soup_of(one)) == ["Not Detected"]
    many = '<div class="p-4 m-2 text-lg bg-blue-500 flex-1"></div>'
    assert "Tailwind CSS" in wt.detect_css_frameworks(many, soup_of(many))


@pytest.mark.parametrize("classes", ["arrow grow throw", "wp-block-group has-text-align-center is-layout-flow", "submenu-item"])
def test_unrelated_class_names_are_not_frameworks(classes):
    html = f'<div class="{classes}"></div>'
    assert wt.detect_css_frameworks(html, soup_of(html)) == ["Not Detected"]


# ─────────────────────────── vulnerability heuristics ───────────────────────────

def test_missing_headers_listed_without_the_deprecated_xss_header(soup):
    found = wt.detect_security_vulnerabilities(PAGE, HEADERS, soup)["missing_security_headers"]
    assert found == ["CSP Header Missing - XSS Risk", "Clickjacking Protection Missing",
                     "MIME Sniffing Protection Missing", "HSTS Missing - MITM Risk"]


def test_mixed_content_means_an_http_subresource_not_any_http_string():
    namespace = '<svg xmlns="http://www.w3.org/2000/svg"></svg><a href="http://old.example.com/">link</a>'
    assert wt.detect_security_vulnerabilities(namespace, {}, soup_of(namespace))["insecure_practices"] == []
    mixed = '<img src="http://cdn.example.com/a.png"><p>https://safe.example.com</p>'
    assert "Mixed Content - HTTP resources on HTTPS page" in wt.detect_security_vulnerabilities(mixed, {}, soup_of(mixed))["insecure_practices"]
    stylesheet = '<link rel="stylesheet" href="http://cdn.example.com/a.css">'
    assert wt.detect_security_vulnerabilities(stylesheet, {}, soup_of(stylesheet))["insecure_practices"]
    canonical = '<link rel="canonical" href="http://example.com/">'
    assert wt.detect_security_vulnerabilities(canonical, {}, soup_of(canonical))["insecure_practices"] == []


def test_password_field_without_hsts():
    html = '<input type="password">'
    assert "Password field without HSTS" in wt.detect_security_vulnerabilities(html, {}, soup_of(html))["insecure_practices"]
    assert not wt.detect_security_vulnerabilities(html, {"Strict-Transport-Security": "max-age=1"}, soup_of(html))["insecure_practices"]


@pytest.mark.parametrize("text, expected", [
    ("var config = {debug: true};", "Debug mode enabled"),
    ("You have an error in your SQL syntax near 'x'", "SQL errors exposed"),
    ("Traceback (most recent call last):", "Stack traces visible"),
])
def test_real_error_leaks_are_found(text, expected):
    assert expected in wt.detect_security_vulnerabilities(text, {}, soup_of(text))["exposed_information"]


@pytest.mark.parametrize("text", [
    "We debug our code daily and it is always true that testing helps.",
    "Read about SQL error handling and how to trace an error in your stack.",
])
def test_ordinary_prose_is_not_a_leak(text):
    assert wt.detect_security_vulnerabilities(text, {}, soup_of(text))["exposed_information"] == []


def test_information_disclosure_from_headers():
    out = wt.detect_information_disclosure(PAGE, HEADERS)
    assert out["server_info"] == ["Server version exposed: nginx/1.18.0"]
    assert out["technology_disclosure"] == ["Technology stack exposed: PHP/8.1.2"]


def test_cookie_flags():
    weak = wt.analyze_cookie_security(HEADERS)
    assert (weak["secure_flag"], weak["httponly_flag"], weak["samesite_attribute"]) == (False, False, False)
    assert weak["security_level"] == "Poor"
    strong = wt.analyze_cookie_security(CaseInsensitiveDict({"Set-Cookie": "sid=1; Secure; HttpOnly; SameSite=Lax"}))
    assert strong["secure_flag"] and strong["httponly_flag"] and strong["samesite_attribute"]


# ─────────────────────────── scoring ───────────────────────────

def test_header_table_and_levels():
    table = wt.analyze_security_headers({"X-Frame-Options": "DENY"})
    assert table["X-Frame-Options"]["present"] and table["Content-Security-Policy"]["security_level"] == "Low"
    assert (wt.get_security_level(80), wt.get_security_level(10)) == ("Good", "Poor")
    assert (wt.get_security_grade(95), wt.get_security_grade(40)) == ("A+", "D")
    assert (wt.get_risk_level(90), wt.get_risk_level(20)) == ("Low Risk", "Critical Risk")


def test_missing_headers_cost_points_by_importance():
    none = wt.calculate_security_score({"Security Headers": wt.analyze_security_headers({})})
    # CSP 8 + HSTS 8 + X-Frame-Options 3 + X-Content-Type-Options 3 + Referrer-Policy 3; X-XSS-Protection is free
    assert none["overall_score"] == 100 - (8 + 8 + 3 + 3 + 3)
    assert any("5 security header(s) missing" in i and "X-XSS-Protection" not in i for i in none["critical_issues"])
    only_xss = wt.analyze_security_headers({h: "x" for h in ("Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options",
                                                              "X-Content-Type-Options", "Referrer-Policy")})
    assert wt.calculate_security_score({"Security Headers": only_xss})["overall_score"] == 100


def test_each_missing_header_is_charged_once_and_no_cookie_data_is_not_a_penalty():
    headers = wt.analyze_security_headers({})
    once = wt.calculate_security_score({"Security Headers": headers})["overall_score"]
    with_list = wt.calculate_security_score({"Security Headers": headers, "Security Vulnerabilities": {
        "missing_security_headers": ["CSP Header Missing - XSS Risk", "HSTS Missing - MITM Risk"]}})["overall_score"]
    assert with_list == once
    insecure = wt.calculate_security_score({"Security Headers": headers, "Cookie Security": {"security_score": 0}})
    assert insecure["overall_score"] == once - 10 and "Insecure cookie configuration" in insecure["critical_issues"]


def test_poor_tls_lowers_the_score():
    base = wt.calculate_security_score({"Security Headers": {}})["overall_score"]
    poor = wt.calculate_security_score({"Security Headers": {}, "SSL/TLS Security": {"security_assessment": "Poor"}})
    assert poor["overall_score"] == base - 30 and "Poor SSL/TLS configuration" in poor["critical_issues"]


def test_cipher_and_wordpress_helpers():
    assert wt.analyze_cipher_security("TLS_AES_256_GCM_SHA384") == "Strong" and wt.analyze_cipher_security("RC4-MD5") == "Weak"
    assert wt.get_ssl_security_level("TLSv1.3", "TLS_AES_256_GCM_SHA384") == "Excellent"
    assert wt.get_ssl_security_level("TLSv1", "RC4") == "Weak"
    assert wt.is_wordpress_outdated("4.0") and not wt.is_wordpress_outdated("6.5")
    assert wt.check_wordpress_vulnerabilities("4.0").startswith("Critical")


def test_wordpress_detection_and_confidence(soup):
    assert wt.is_wordpress_site(PAGE, HEADERS, soup)
    assert not wt.is_wordpress_site("<html></html>", {}, soup_of("<html></html>"))
    conf = wt.calculate_wp_confidence(PAGE, HEADERS, soup)
    assert conf["certainty"] == "High" and "WordPress generator meta tag" in conf["methods"]


def test_technology_security_flags_php():
    out = wt.analyze_technology_security({"Backend Technologies": ["PHP"]})
    assert out["vulnerable_technologies"][0]["technology"] == "PHP"


def test_extract_domain_and_formatting():
    assert wt.extract_domain("https://a.b.com/x?y") == "a.b.com"
    assert "ENHANCED SECURITY WEB TECHNOLOGY ANALYSIS" in wt.format_results({"Web Server": "Nginx"})


# ─────────────────────────── the whole pipeline ───────────────────────────

class FakeHTTP:
    status_code = 200
    text = PAGE
    headers = HEADERS

    def raise_for_status(self):
        pass


def test_detect_web_technologies_end_to_end(monkeypatch):
    monkeypatch.setattr(wt.requests, "get", lambda *a, **k: FakeHTTP())
    monkeypatch.setattr(wt, "analyze_ssl_security", lambda d: {"security_assessment": "Good"})
    monkeypatch.setattr(wt, "enhanced_wordpress_analysis", lambda *a, **k: {"version": "6.2"})
    result = wt.detect_web_technologies("example.org")
    assert result["Web Server"] == "Nginx 1.18.0" and result["Content Management System"] == ["WordPress"]
    assert result["WordPress Analysis"] == {"WordPress Analysis": {"version": "6.2"}} or "WordPress Analysis" in result
    assert {"Security Headers", "Cookie Security", "Security Score", "Technology Security Analysis"} <= set(result)
    assert 0 <= result["Security Score"]["overall_score"] <= 100


def test_detect_web_technologies_reports_network_errors(monkeypatch):
    import requests

    def boom(*a, **k):
        raise requests.exceptions.ConnectionError("down")
    monkeypatch.setattr(wt.requests, "get", boom)
    assert wt.detect_web_technologies("example.org")["Error"].startswith("Could not analyze target")
