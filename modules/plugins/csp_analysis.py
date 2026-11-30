"""Content-Security-Policy review: not just "is there a CSP" but whether it actually
stops script injection (``unsafe-inline``, wildcards, ``data:`` / ``http:`` sources,
missing ``object-src`` / ``base-uri`` / ``frame-ancestors``). Passive: one GET."""
from modules.registry import module
from utils import webprobe

SCRIPT_DIRECTIVES = ("script-src", "script-src-elem", "default-src")
DANGEROUS_SCHEMES = ("data:", "http:", "https:", "blob:", "filesystem:")


def parse_csp(header):
    """``"a b; c d"`` -> ``{"a": ["b"], "c": ["d"]}`` (directive names lower-cased, first occurrence wins)."""
    policy = {}
    for part in (header or "").split(";"):
        tokens = part.split()
        if tokens and tokens[0].lower() not in policy:
            policy[tokens[0].lower()] = [t for t in tokens[1:]]
    return policy


def _f(title, severity, description, recommendation):
    return {"title": title, "severity": severity, "description": description, "recommendation": recommendation}


def analyze_csp(policy, report_only=False):
    """Findings for a parsed policy (pure function)."""
    findings = []
    prefix = "CSP (report-only): " if report_only else "CSP: "
    effective = next((policy[d] for d in SCRIPT_DIRECTIVES if d in policy), None)
    lowered = [s.lower() for s in (effective or [])]

    if effective is None:
        findings.append(_f(prefix + "no script-src or default-src", "medium",
                           "The policy does not restrict where scripts may load from.",
                           "Add script-src (or default-src) with specific sources, nonces or hashes."))
    else:
        protected = any(s.startswith("'nonce-") or s.startswith("'sha") or s == "'strict-dynamic'" for s in lowered)
        if "'unsafe-inline'" in lowered and not protected:
            findings.append(_f(prefix + "script-src allows 'unsafe-inline'", "high",
                               "Inline scripts are allowed, which defeats CSP as an XSS defence.",
                               "Remove 'unsafe-inline' and use nonces or hashes for the scripts you need."))
        if "'unsafe-eval'" in lowered:
            findings.append(_f(prefix + "script-src allows 'unsafe-eval'", "medium",
                               "eval() and similar sinks are permitted.", "Remove 'unsafe-eval' and refactor code that needs it."))
        wild = [s for s in lowered if s == "*" or s in DANGEROUS_SCHEMES or s.startswith("*.") and s.count(".") < 2]
        if wild:
            findings.append(_f(prefix + "script-src allows broad sources", "high",
                               f"Sources such as {', '.join(wild)} let an attacker load script from almost anywhere.",
                               "List the exact origins you need instead of wildcards or whole schemes."))

    for directive, severity, why in (
        ("object-src", "medium", "Plugins/objects can be used to run script when object-src is not restricted."),
        ("base-uri", "low", "An injected <base> tag can redirect relative script URLs."),
        ("frame-ancestors", "low", "Without frame-ancestors the page can be framed (clickjacking)."),
    ):
        if directive not in policy and not (directive == "object-src" and "default-src" in policy):
            findings.append(_f(f"{prefix}missing {directive}", severity, why,
                               f"Add {directive} (for example {directive} 'none' or 'self')."))
    if report_only:
        for f in findings:                      # not enforced: it cannot block anything yet
            f["severity"] = "info" if f["severity"] in ("low", "medium") else "low"
    return findings


@module("CSP Analysis", description="Whether the Content-Security-Policy really blocks script injection",
        group="security", weight="light", order=174)
def csp_analysis(domain, get=None):
    response, url = webprobe.fetch(domain, "/", get=get)
    if response is None:
        return {"checked": False, "reason": "Home page unreachable", "findings": []}
    enforced = response.headers.get("Content-Security-Policy")
    report_only = response.headers.get("Content-Security-Policy-Report-Only")
    if not enforced and not report_only:
        return {"checked": True, "url": url, "present": False, "findings": [_f(
            "No Content-Security-Policy", "medium",
            "The home page is served without a CSP, so injected scripts run unrestricted.",
            "Start with a report-only policy, then enforce script-src, object-src and base-uri.")]}
    findings = []
    if enforced:
        findings += analyze_csp(parse_csp(enforced))
    else:
        findings.append(_f("CSP is report-only", "low", "A report-only policy is sent but nothing is enforced.",
                           "Switch to Content-Security-Policy once the reports are clean."))
        findings += analyze_csp(parse_csp(report_only), report_only=True)
    return {"checked": True, "url": url, "present": True, "enforced": bool(enforced),
            "policy": parse_csp(enforced or report_only), "findings": findings}
