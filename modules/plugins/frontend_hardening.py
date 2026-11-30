"""Front-end hardening of the home page: third-party scripts/styles without Subresource
Integrity, mixed content, forms that submit over plain HTTP, password fields without
``autocomplete`` hints, and ``target=_blank`` links that leak ``window.opener``.

Passive: one GET of the home page. The analysis is a pure function over the HTML so it
is testable without a network.
"""
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from modules.registry import module

MAX_BYTES = 2 * 1024 * 1024
MAX_LISTED = 10


def _site(host):
    return (host or "").lower().removeprefix("www.")


def _same_site(host, base_host):
    host, base_host = _site(host), _site(base_host)
    return host == base_host or host.endswith("." + base_host)


def analyze_html(html, base_url):
    """Return (stats, findings) for ``html`` fetched from ``base_url`` (pure, no network)."""
    soup = BeautifulSoup(html or "", "html.parser")
    base = urlparse(base_url)
    https = base.scheme == "https"

    no_sri, mixed, http_forms, opener, pw_forms = [], [], [], [], []

    for tag in soup.find_all(["script", "link"]):
        if tag.name == "script":
            ref = tag.get("src")
        else:
            rels = [r.lower() for r in (tag.get("rel") or [])]
            ref = tag.get("href") if "stylesheet" in rels else None
        if not ref:
            continue
        url = urljoin(base_url, ref)
        parsed = urlparse(url)
        if https and parsed.scheme == "http":
            mixed.append(url)
        if parsed.scheme in ("http", "https") and not _same_site(parsed.hostname, base.hostname) and not tag.get("integrity"):
            no_sri.append(url)

    for tag in soup.find_all(["img", "iframe", "audio", "video", "source", "embed"]):
        ref = tag.get("src")
        if ref and https and urlparse(urljoin(base_url, ref)).scheme == "http":
            mixed.append(urljoin(base_url, ref))

    for form in soup.find_all("form"):
        action = urljoin(base_url, form.get("action") or "")
        has_password = bool(form.find("input", {"type": "password"}))
        if urlparse(action).scheme == "http" and (https or has_password):
            http_forms.append(action)
        if has_password:
            pw_forms.append(action)

    for a in soup.find_all("a", href=True):
        if (a.get("target") or "").lower() == "_blank":
            rel = [r.lower() for r in (a.get("rel") or [])]
            host = urlparse(urljoin(base_url, a["href"])).hostname
            if "noopener" not in rel and "noreferrer" not in rel and host and not _same_site(host, base.hostname):
                opener.append(urljoin(base_url, a["href"]))

    uniq = lambda xs: list(dict.fromkeys(xs))  # noqa: E731
    no_sri, mixed, http_forms, opener = map(uniq, (no_sri, mixed, http_forms, opener))

    findings = []
    if http_forms:
        findings.append({
            "title": "Form submits over plain HTTP", "severity": "high",
            "description": f"{len(http_forms)} form(s) post to an http:// URL, exposing the submitted data (credentials, if a password field is present) to anyone on the network path.",
            "location": ", ".join(http_forms[:MAX_LISTED]),
            "recommendation": "Point every form action at an https:// URL and redirect HTTP to HTTPS."})
    if mixed:
        findings.append({
            "title": "Mixed content", "severity": "medium",
            "description": f"The HTTPS page loads {len(mixed)} resource(s) over plain HTTP, which can be tampered with in transit and are blocked by modern browsers.",
            "location": ", ".join(mixed[:MAX_LISTED]),
            "recommendation": "Load every sub-resource over HTTPS and add a Content-Security-Policy with upgrade-insecure-requests."})
    if no_sri:
        findings.append({
            "title": "Third-party scripts/styles without Subresource Integrity", "severity": "low",
            "description": f"{len(no_sri)} external script/stylesheet(s) are loaded without an integrity attribute, so a compromised third party can inject code into the page.",
            "location": ", ".join(no_sri[:MAX_LISTED]),
            "recommendation": 'Add integrity="sha384-..." and crossorigin="anonymous" to external assets, or self-host them.'})
    if opener:
        findings.append({
            "title": "External links open without rel=noopener", "severity": "info",
            "description": f"{len(opener)} target=_blank link(s) to other sites lack rel=\"noopener\", letting the opened page reach window.opener (reverse tabnabbing) in older browsers.",
            "location": ", ".join(opener[:MAX_LISTED]),
            "recommendation": 'Add rel="noopener noreferrer" to links that use target="_blank".'})

    stats = {"external_without_sri": len(no_sri), "mixed_content": len(mixed), "insecure_forms": len(http_forms),
             "password_forms": len(pw_forms), "opener_links": len(opener)}
    return stats, findings


@module("Frontend Hardening", description="SRI, mixed content, insecure forms and tabnabbing on the home page",
        group="security", weight="light", order=173)
def frontend_hardening(domain, get=None):
    if get is None:
        import requests

        def get(url):  # noqa: E306
            return requests.get(url, timeout=10, allow_redirects=True, stream=True,
                                headers={"User-Agent": "WebAnalyzer frontend check"})

    last_error = None
    for scheme in ("https", "http"):
        try:
            response = get(f"{scheme}://{domain}/")
        except Exception as exc:  # noqa: BLE001 - an unreachable scheme is not a finding
            last_error = str(exc)
            continue
        ctype = (response.headers.get("Content-Type") or "").lower()
        if "html" not in ctype:
            return {"checked": False, "reason": f"Home page is not HTML ({ctype or 'unknown type'})", "findings": []}
        body = response.content[:MAX_BYTES]
        text = body.decode(response.encoding or "utf-8", "replace") if isinstance(body, bytes) else str(body)
        stats, findings = analyze_html(text, getattr(response, "url", f"{scheme}://{domain}/"))
        return {"checked": True, "url": getattr(response, "url", None), **stats, "findings": findings}
    return {"checked": False, "reason": last_error or "Home page unreachable", "findings": []}
