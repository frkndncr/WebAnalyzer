"""Plain-language advice for missing HTTP security headers.

A missing header is rarely "critical" on its own, and "add the header" is not advice.
Each entry says what the header protects against, how bad its absence really is, and
a concrete value to start with. ``dashboard/src/lib/headerAdvice.json`` is generated from
this table (``python scripts/export_header_advice.py``) so the dashboard and the Python
side word findings identically; tests/test_header_advice.py fails if it is stale.
"""

HEADER_ADVICE = {
    "Strict-Transport-Security": {
        "severity": "medium",
        "meaning": "Without HSTS a browser that is sent to http:// (a typed address, an old link, a hostile Wi-Fi) "
                   "makes its first request unencrypted, which lets an attacker on the network strip HTTPS or steal cookies.",
        "fix": "Serve HTTPS everywhere, then send the header on HTTPS responses. Start with a short max-age, "
               "raise it once nothing breaks, and add includeSubDomains only when every subdomain supports HTTPS.",
        "example": "Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "Content-Security-Policy": {
        "severity": "medium",
        "meaning": "CSP is the strongest browser-side defence against cross-site scripting: it limits where scripts, "
                   "styles and frames may load from. Without it an injected script runs unrestricted. "
                   "Its absence does not make the site vulnerable by itself; it removes the safety net.",
        "fix": "Begin with Content-Security-Policy-Report-Only to see what breaks, then enforce. Avoid 'unsafe-inline'; "
               "use nonces or hashes for the scripts you need.",
        "example": "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; "
                   "base-uri 'none'; frame-ancestors 'self'",
    },
    "X-Frame-Options": {
        "severity": "low",
        "meaning": "Another site can load this page in an invisible frame and trick visitors into clicking "
                   "(clickjacking). Matters most on pages with sensitive actions such as login or payments.",
        "fix": "Send X-Frame-Options, or the modern equivalent frame-ancestors in your CSP (which takes precedence).",
        "example": "X-Frame-Options: SAMEORIGIN",
    },
    "X-Content-Type-Options": {
        "severity": "low",
        "meaning": "Browsers may guess a file's type from its content (MIME sniffing), so an uploaded file "
                   "or an error page can be run as a script.",
        "fix": "Send the header on every response and make sure the Content-Type headers are correct.",
        "example": "X-Content-Type-Options: nosniff",
    },
    "X-XSS-Protection": {
        "severity": "info",
        "meaning": "This legacy header controlled a filter that modern browsers removed because it could itself "
                   "introduce vulnerabilities. Its absence is not a problem.",
        "fix": "Do not rely on it; use a Content-Security-Policy instead. If you do send it, send the value 0.",
        "example": "X-XSS-Protection: 0",
    },
    "Referrer-Policy": {
        "severity": "low",
        "meaning": "By default browsers send the full URL of the current page to other sites you link to or load "
                   "resources from, which can leak tokens, internal paths or search terms.",
        "fix": "Send a policy that shares only the origin across sites.",
        "example": "Referrer-Policy: strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "severity": "low",
        "meaning": "Lets the site switch off powerful browser features (camera, microphone, geolocation, payment) "
                   "for itself and for embedded third-party frames. Without it, embedded content may request them.",
        "fix": "Disable the features you do not use.",
        "example": "Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()",
    },
}

_IMPORTANCE = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}


def missing_header_finding(name, importance="", url=""):
    """The finding for a response header that is not set: ``{title, severity, description, recommendation, location}``.

    Known headers use the calibrated severity and advice above; any other header falls back
    to the importance the scanner assigned it.
    """
    advice = HEADER_ADVICE.get(name)
    if advice:
        description = advice["meaning"]
        recommendation = f"{advice['fix']}\nExample: {advice['example']}"
        severity = advice["severity"]
    else:
        description = f"The {name} response header is not set."
        recommendation = f"Add the {name} header to your server responses."
        severity = _IMPORTANCE.get(str(importance).lower(), "low")
    return {
        "title": f"Missing security header: {name}",
        "severity": severity,
        "description": description,
        "recommendation": recommendation,
        "location": url,
    }
