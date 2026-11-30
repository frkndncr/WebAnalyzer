from datetime import datetime, timezone

from modules.plugins import csp_analysis as csp
from modules.plugins import subdomain_certs as sc

NOW = datetime(2026, 11, 1, tzinfo=timezone.utc)


def titles(findings):
    return {f["title"] for f in findings}


def test_parse_csp():
    p = csp.parse_csp("default-src 'self'; script-src 'self' cdn.x.com; ; Object-Src 'none'")
    assert p["script-src"] == ["'self'", "cdn.x.com"] and p["object-src"] == ["'none'"]


def test_weak_policy_is_flagged():
    p = csp.parse_csp("script-src 'self' 'unsafe-inline' 'unsafe-eval' *")
    t = titles(csp.analyze_csp(p))
    assert "CSP: script-src allows 'unsafe-inline'" in t
    assert "CSP: script-src allows 'unsafe-eval'" in t
    assert "CSP: script-src allows broad sources" in t
    assert "CSP: missing object-src" in t


def test_nonce_makes_unsafe_inline_irrelevant_and_strong_policy_is_clean():
    strong = csp.parse_csp("default-src 'self'; script-src 'nonce-abc' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'")
    assert csp.analyze_csp(strong) == []


def test_report_only_findings_are_downgraded():
    p = csp.parse_csp("script-src 'unsafe-inline'")
    assert all(f["severity"] in ("info", "low") for f in csp.analyze_csp(p, report_only=True))


class Resp:
    def __init__(self, headers):
        self.headers, self.status_code = headers, 200


def test_module_without_csp_and_with_report_only():
    out = csp.csp_analysis("example.org", get=lambda url, method="GET", headers=None: Resp({}))
    assert out["present"] is False and out["findings"][0]["title"] == "No Content-Security-Policy"
    out = csp.csp_analysis("example.org", get=lambda url, method="GET", headers=None: Resp({"Content-Security-Policy-Report-Only": "default-src 'self'"}))
    assert "CSP is report-only" in titles(out["findings"])


def test_module_unreachable():
    def boom(*a, **k):
        raise OSError("down")
    assert csp.csp_analysis("example.org", get=boom)["checked"] is False


def test_evaluate_host_expiry_and_trust():
    soon = {"verified": True, "not_after": "2026-11-05T00:00:00+00:00"}
    assert titles(sc.evaluate_host("a.example.org", soon, NOW)) == {"Certificate expires soon"}
    assert sc.evaluate_host("a.example.org", soon, NOW)[0]["severity"] == "medium"
    gone = {"verified": False, "verify_error": "expired", "not_after": "2026-10-01T00:00:00+00:00"}
    assert titles(sc.evaluate_host("a.example.org", gone, NOW)) == {"Certificate has expired", "Certificate is not trusted"}
    assert sc.evaluate_host("a.example.org", {"error": "no TLS"}, NOW) == []
    assert sc.evaluate_host("a.example.org", {"verified": True, "not_after": "2027-06-01T00:00:00+00:00"}, NOW) == []


def test_module_skips_internal_hosts_and_unreachable_ones():
    rows = [{"name_value": "a.example.org\nb.example.org\nintranet.example.org"}]
    inspected = []

    def inspect(host):
        inspected.append(host)
        return {"error": "no TLS"} if host == "b.example.org" else {"verified": True, "not_after": "2020-01-01T00:00:00+00:00"}

    out = sc.subdomain_certs("example.org", fetch_json=lambda url: rows, inspect=inspect,
                             allowed=lambda h: h != "intranet.example.org")
    assert "intranet.example.org" not in inspected
    assert out["checked"] == 1 and out["findings"][0]["title"] == "Certificate has expired"


def test_module_survives_ct_failure():
    def boom(url):
        raise OSError("crt.sh down")
    assert sc.subdomain_certs("example.org", fetch_json=boom)["findings"] == []
