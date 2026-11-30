"""Front-end hardening analysis is a pure function over HTML."""
from modules.plugins.frontend_hardening import analyze_html, frontend_hardening

BASE = "https://example.org/"


def titles(findings):
    return {f["title"] for f in findings}


def test_flags_third_party_script_without_sri_but_not_same_site_or_with_sri():
    html = """
    <script src="https://cdn.evil.com/a.js"></script>
    <script src="https://cdn.ok.com/b.js" integrity="sha384-x" crossorigin="anonymous"></script>
    <script src="/local.js"></script>
    <script src="https://static.example.org/c.js"></script>
    <link rel="stylesheet" href="https://fonts.x.com/s.css">"""
    stats, findings = analyze_html(html, BASE)
    assert stats["external_without_sri"] == 2
    f = next(f for f in findings if "Subresource" in f["title"])
    assert "cdn.evil.com" in f["location"] and "cdn.ok.com" not in f["location"]


def test_mixed_content_and_http_form():
    html = '<img src="http://x.com/i.png"><form action="http://example.org/login"><input type="password"></form>'
    stats, findings = analyze_html(html, BASE)
    assert {"Mixed content", "Form submits over plain HTTP"} <= titles(findings)
    assert stats["password_forms"] == 1


def test_http_page_only_flags_form_with_password():
    _, findings = analyze_html('<form action="/s"><input name="q"></form>', "http://example.org/")
    assert not findings
    _, findings = analyze_html('<form action="/s"><input type="password"></form>', "http://example.org/")
    assert "Form submits over plain HTTP" in titles(findings)


def test_opener_links():
    html = ('<a href="https://other.com" target="_blank">x</a>'
            '<a href="https://safe.com" target="_blank" rel="noopener">y</a>'
            '<a href="/inner" target="_blank">z</a>')
    stats, findings = analyze_html(html, BASE)
    assert stats["opener_links"] == 1 and "External links open without rel=noopener" in titles(findings)


def test_clean_page_has_no_findings():
    assert analyze_html("<html><body><p>hi</p></body></html>", BASE)[1] == []


def test_module_handles_non_html_and_errors():
    class R:
        headers = {"Content-Type": "application/json"}
        content = b"{}"
        encoding = "utf-8"
        url = BASE
    assert frontend_hardening("example.org", get=lambda u: R())["checked"] is False

    def boom(u):
        raise OSError("down")
    out = frontend_hardening("example.org", get=boom)
    assert out["checked"] is False and out["findings"] == []
