"""robots.txt and sitemap: what the site asks crawlers to skip, and how big it is.

``Disallow`` lines are often a list of the places an owner would rather nobody looked
at - admin panels, backups, staging copies, internal APIs. They are not a vulnerability
by themselves (robots.txt is public by design), but they are the first thing a tester
reads. Passive: two GETs.
"""
import re

from modules.registry import module
from utils import webprobe

ROBOTS_BYTES = 128 * 1024
SITEMAP_BYTES = 1024 * 1024
MAX_LISTED = 25
SENSITIVE = re.compile(
    r"(admin|administrator|backup|bak|\.old|staging|stage|dev\b|/test|internal|private|secret|config|debug|"
    r"phpmyadmin|cpanel|wp-admin|\.git|\.env|\.sql|dump|console|manage|dashboard|upload|export|logs?/|"
    r"api/|graphql|swagger|actuator|cgi-bin|install|setup)", re.I)
_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)


def parse_robots(text):
    """``{"disallow": [...], "allow": [...], "sitemaps": [...]}`` - None when the body is not a robots file."""
    text = text or ""
    if text.lstrip().lower().startswith(("<!doctype", "<html")):
        return None
    out = {"disallow": [], "allow": [], "sitemaps": []}
    recognised = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, value = (part.strip() for part in line.split(":", 1))
        key = key.lower()
        if key in ("user-agent", "crawl-delay", "host"):
            recognised = True
        elif key in ("disallow", "allow"):
            recognised = True
            if value and value not in out[key]:
                out[key].append(value)
        elif key == "sitemap":
            recognised = True
            if value and value not in out["sitemaps"]:
                out["sitemaps"].append(value)
    return out if recognised else None


def sensitive_paths(paths):
    return [p for p in paths if SENSITIVE.search(p)]


def count_sitemap(xml):
    """``(urls, child_sitemaps)`` in a sitemap or sitemap index."""
    xml = xml or ""
    locs = _LOC.findall(xml)
    if "<sitemapindex" in xml.lower():
        return 0, locs
    return len(locs), []


@module("Robots & Sitemap", description="robots.txt rules that point at sensitive areas, and sitemap size",
        group="recon", weight="light", order=178)
def robots_sitemap(domain, get=None):
    domain = webprobe.clean_host(domain)
    if not domain:
        return {"error": "not a valid domain name"}
    result = {"robots_found": False, "disallow": [], "sensitive_paths": [], "sitemaps": [],
              "sitemap_urls": None, "findings": []}

    response, robots_url = webprobe.fetch(domain, "/robots.txt", get=get)
    parsed = None
    if response is not None and response.status_code == 200:
        parsed = parse_robots(webprobe.text(response, ROBOTS_BYTES))
    if parsed:
        flagged = sensitive_paths(parsed["disallow"])
        result.update(robots_found=True, disallow=parsed["disallow"][:MAX_LISTED * 2],
                      sensitive_paths=flagged[:MAX_LISTED], sitemaps=parsed["sitemaps"][:MAX_LISTED])
        if flagged:
            shown = ", ".join(flagged[:8]) + (" ..." if len(flagged) > 8 else "")
            result["findings"].append({
                "title": "robots.txt lists sensitive-looking paths",
                "severity": "info",
                "location": robots_url,
                "description": (f"{len(flagged)} Disallow rule(s) point at areas such as {shown}. robots.txt is public, "
                                "so it works as a map for attackers rather than a protection."),
                "recommendation": ("Protect these areas with authentication or network rules; do not rely on "
                                   "robots.txt to hide them, and remove entries for paths that no longer exist."),
            })

    sitemap_url = next((s for s in result["sitemaps"] if s.startswith("https://")), f"https://{domain}/sitemap.xml")
    sitemap, _ = webprobe.fetch_url(sitemap_url, domain, get=get)
    if sitemap is not None and sitemap.status_code == 200:
        urls, children = count_sitemap(webprobe.text(sitemap, SITEMAP_BYTES))
        if urls or children:
            result["sitemap_urls"] = urls
            result["sitemap_children"] = len(children)
    return result
