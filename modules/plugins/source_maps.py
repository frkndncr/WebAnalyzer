"""JavaScript source maps left in production.

A ``.map`` file turns a minified bundle back into the original source tree: file and
folder names, comments, internal API routes and sometimes hard-coded keys. Passive: it
reads the home page, the site's own scripts and the source maps they point to (or the
``<script>.map`` next to them, which is what browser dev tools request too).
"""
import json
import re
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from modules.registry import module
from utils import webprobe

MAX_SCRIPTS = 8
SCRIPT_BYTES = 512 * 1024
MAP_BYTES = 256 * 1024
MAX_LISTED = 10
_SOURCE_MAPPING = re.compile(r"[#@]\s*sourceMappingURL\s*=\s*(\S+)\s*(?:\*/)?\s*$")


def script_urls(html, base_url, domain):
    """Same-site ``<script src>`` URLs of a page, in order, without duplicates."""
    soup = BeautifulSoup(html or "", "html.parser")
    seen = []
    for tag in soup.find_all("script", src=True):
        url = urljoin(base_url, tag["src"].strip())
        if url.startswith("https://") and url not in seen:
            host = url.split("/", 3)[2].split(":")[0]
            if webprobe.same_site(host, domain):
                seen.append(url)
    return seen


def map_reference(script_text, response_headers, script_url):
    """Where a script says its source map is (``SourceMap`` header or trailing comment), or None."""
    header = (response_headers or {}).get("SourceMap") or (response_headers or {}).get("X-SourceMap")
    if header:
        return urljoin(script_url, header.strip())
    tail = (script_text or "")[-2048:].rstrip()
    lines = tail.splitlines()
    match = _SOURCE_MAPPING.search(lines[-1]) if lines else None
    return urljoin(script_url, match.group(1)) if match else None


def parse_map(text):
    """``{"sources": [...], "has_content": bool}`` when ``text`` is a source map, else None.

    Large maps are truncated by the read limit, so fall back to a prefix check when the JSON is cut off.
    """
    text = (text or "").lstrip()
    if not text.startswith("{"):
        return None
    try:
        doc = json.loads(text)
        if isinstance(doc, dict) and "mappings" in doc and isinstance(doc.get("sources"), list):
            return {"sources": [str(s) for s in doc["sources"]], "has_content": bool(doc.get("sourcesContent"))}
        return None
    except ValueError:
        pass
    if '"mappings"' not in text and '"sources"' not in text:
        return None
    if not re.search(r'"version"\s*:\s*3', text):
        return None
    found = re.search(r'"sources"\s*:\s*\[(.*?)\]', text, re.S)
    sources = re.findall(r'"((?:[^"\\]|\\.)*)"', found.group(1)) if found else []
    return {"sources": sources, "has_content": '"sourcesContent"' in text}


def _inline_map(reference):
    return reference.startswith("data:application/json")


@module("Source Map Exposure", description="Production JavaScript source maps that reveal the original code",
        group="security", weight="light", order=176)
def source_maps(domain, get=None):
    domain = webprobe.clean_host(domain)
    if not domain:
        return {"error": "not a valid domain name"}
    page, page_url = webprobe.fetch(domain, "/", get=get)
    if page is None or page.status_code != 200:
        return {"error": "home page not reachable"}
    scripts = script_urls(webprobe.text(page), page_url, domain)[:MAX_SCRIPTS]

    exposed, inline, sources, with_content = [], [], [], False
    for script_url in scripts:
        response, _ = webprobe.fetch_url(script_url, domain, get=get)
        if response is None or response.status_code != 200:
            continue
        reference = map_reference(webprobe.text(response, SCRIPT_BYTES), response.headers, script_url)
        if reference and _inline_map(reference):
            inline.append(script_url)
            continue
        map_response, map_url = webprobe.fetch_url(reference or script_url.split("?")[0] + ".map", domain, get=get)
        if map_response is None or map_response.status_code != 200:
            continue
        parsed = parse_map(webprobe.text(map_response, MAP_BYTES))
        if parsed:
            exposed.append(map_url)
            sources.extend(s for s in parsed["sources"] if s not in sources)
            with_content = with_content or parsed["has_content"]

    findings = []
    if exposed:
        sample = ", ".join(s.replace("webpack://", "") for s in sources[:5]) or "not listed"
        findings.append({
            "title": "JavaScript source maps exposed",
            "severity": "medium" if with_content else "low",
            "location": exposed[0],
            "description": (f"{len(exposed)} source map(s) are publicly readable and reveal {len(sources)} original "
                            f"source file(s) (e.g. {sample})"
                            + (", including their full source code." if with_content else ".")
                            + " Attackers use them to read comments, internal routes and hard-coded keys."),
            "recommendation": ("Stop publishing .map files in production (e.g. webpack devtool: false or "
                               "'hidden-source-map', Vite build.sourcemap: false) or restrict them to your network; "
                               "check the exposed sources for secrets and rotate any you find."),
        })
    if inline:
        findings.append({
            "title": "Inline source maps in production bundles",
            "severity": "low",
            "location": inline[0],
            "description": f"{len(inline)} script(s) embed their source map, which ships the original code to every visitor.",
            "recommendation": "Build production bundles without inline source maps.",
        })
    return {"scripts_checked": len(scripts), "exposed_maps": exposed[:MAX_LISTED],
            "source_files": sources[:50], "source_file_count": len(sources), "findings": findings}
