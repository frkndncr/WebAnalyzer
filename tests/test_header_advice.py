import json

from scripts.export_header_advice import OUTPUT, build
from utils.header_advice import HEADER_ADVICE, missing_header_finding


def test_dashboard_copy_matches():
    with open(OUTPUT, encoding="utf-8") as handle:
        assert json.load(handle) == build(), "headerAdvice.json is stale - run: python scripts/export_header_advice.py"


def test_csp_is_not_critical_and_has_a_concrete_fix():
    f = missing_header_finding("Content-Security-Policy", "Critical", "https://example.org")
    assert f["severity"] == "medium" and f["location"] == "https://example.org"
    assert "script-src" in f["recommendation"] and "Report-Only" in f["recommendation"]
    assert "cross-site scripting" in f["description"]


def test_deprecated_header_is_info_and_unknown_header_uses_importance():
    assert missing_header_finding("X-XSS-Protection", "Medium")["severity"] == "info"
    other = missing_header_finding("X-Custom", "High")
    assert other["severity"] == "high" and "X-Custom" in other["recommendation"]
    assert missing_header_finding("X-Custom", "weird")["severity"] == "low"


def test_every_entry_is_complete():
    for name, a in HEADER_ADVICE.items():
        assert a["severity"] in ("critical", "high", "medium", "low", "info"), name
        assert all(a[k] for k in ("meaning", "fix", "example")), name
        assert a["example"].startswith(name), name
