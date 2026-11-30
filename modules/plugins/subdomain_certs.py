"""Certificate expiry across subdomains: host names found in certificate-transparency logs
are checked with an ordinary TLS handshake so an expiring or untrusted certificate on a
forgotten host is noticed. Hosts that resolve to internal addresses are never contacted."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from modules.plugins.asset_inventory import ct_subdomains
from modules.plugins.tls_health import inspect_server
from modules.registry import module
from utils import safety

MAX_HOSTS = 25
EXPIRY_WARN_DAYS = 30


def evaluate_host(host, info, now=None):
    """Findings for one host given what ``inspect_server`` returned (pure function)."""
    now = now or datetime.now(timezone.utc)
    if info.get("error"):
        return []                                          # nothing listens on 443: not a certificate problem
    out = []
    if info.get("not_after"):
        days = (datetime.fromisoformat(info["not_after"]) - now).days
        if days < 0:
            out.append(("Certificate has expired", "high", f"{host}: expired {-days} day(s) ago."))
        elif days <= EXPIRY_WARN_DAYS:
            out.append(("Certificate expires soon", "medium" if days <= 7 else "low", f"{host}: expires in {days} day(s)."))
    if not info.get("verified"):
        out.append(("Certificate is not trusted", "medium", f"{host}: {info.get('verify_error') or 'validation failed'}."))
    return [{"title": t, "severity": s, "description": d, "location": host,
             "recommendation": "Renew or replace the certificate, or retire the host name if it is no longer used."}
            for t, s, d in out]


@module("Subdomain Certificates", description="Expiring or untrusted certificates on subdomains seen in CT logs",
        group="security", weight="heavy", order=175)
def subdomain_certs(domain, fetch_json=None, inspect=None, allowed=None):
    inspect = inspect or inspect_server
    allowed = allowed or (lambda h: safety.classify_target(h)[0])
    try:
        names = [n for n in ct_subdomains(domain, fetch_json) if n != domain]
    except Exception as exc:  # noqa: BLE001 - crt.sh is flaky; report it instead of failing the scan
        return {"checked": 0, "hosts": [], "error": f"certificate-transparency lookup failed: {type(exc).__name__}", "findings": []}
    names = [n for n in names if allowed(n)][:MAX_HOSTS]
    with ThreadPoolExecutor(max_workers=8) as pool:
        infos = list(pool.map(inspect, names))
    hosts, findings = [], []
    for host, info in zip(names, infos):
        if info.get("error"):
            continue
        hosts.append({"host": host, "not_after": info.get("not_after"), "verified": info.get("verified")})
        findings += evaluate_host(host, info)
    return {"checked": len(hosts), "candidates": len(names), "hosts": hosts, "findings": findings}
