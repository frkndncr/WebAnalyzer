"""Favicon fingerprint: the Shodan-style MurmurHash3 of the site's icon.

The same hash on another IP address usually means the same application, so it is a
quick way to find a site's other hosts, its origin server behind a CDN, or every
instance of a product (``http.favicon.hash:<n>`` on Shodan). A few well-known default
icons are recognised. Passive: one or two GETs.
"""
import base64
import hashlib
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from modules.registry import module
from utils import webprobe

ICON_BYTES = 512 * 1024

# Default favicons that identify a product (hash -> product). Only well-documented values.
KNOWN = {
    116323821: "Spring Boot (default favicon)",
    81586312: "Jenkins",
}


def murmur3_32(data: bytes, seed: int = 0) -> int:
    """Signed 32-bit MurmurHash3 (x86_32), the variant Shodan uses for favicons."""
    c1, c2, mask = 0xCC9E2D51, 0x1B873593, 0xFFFFFFFF
    h = seed & mask
    length = len(data)
    rounded = length & ~3
    for i in range(0, rounded, 4):
        k = int.from_bytes(data[i:i + 4], "little")
        k = (k * c1) & mask
        k = ((k << 15) | (k >> 17)) & mask
        k = (k * c2) & mask
        h ^= k
        h = ((h << 13) | (h >> 19)) & mask
        h = (h * 5 + 0xE6546B64) & mask
    k = 0
    tail = length & 3
    if tail == 3:
        k ^= data[rounded + 2] << 16
    if tail >= 2:
        k ^= data[rounded + 1] << 8
    if tail >= 1:
        k ^= data[rounded]
        k = (k * c1) & mask
        k = ((k << 15) | (k >> 17)) & mask
        k = (k * c2) & mask
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & mask
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & mask
    h ^= h >> 16
    return h - 0x100000000 if h & 0x80000000 else h


def favicon_hash(content: bytes) -> int:
    """Shodan's ``http.favicon.hash``: mmh3 of the base64 text with a newline every 76 characters."""
    return murmur3_32(base64.encodebytes(content))


def icon_url(html, base_url):
    """The page's declared icon (``<link rel="icon">`` and friends), or ``/favicon.ico``."""
    soup = BeautifulSoup(html or "", "html.parser")
    for tag in soup.find_all("link", href=True):
        rels = [r.lower() for r in (tag.get("rel") or [])]
        if "icon" in rels or "shortcut" in rels:
            return urljoin(base_url, tag["href"].strip())
    return urljoin(base_url, "/favicon.ico")


def _is_image(raw: bytes, content_type: str) -> bool:
    if content_type.startswith("image/"):
        return True
    return raw[:4] in (b"\x00\x00\x01\x00", b"\x89PNG") or raw[:3] == b"GIF" or raw[:5] == b"<?xml" or b"<svg" in raw[:256]


@module("Favicon Fingerprint", description="Shodan favicon hash to find related hosts and identify products",
        group="recon", weight="light", order=179)
def favicon_fingerprint(domain, get=None):
    domain = webprobe.clean_host(domain)
    if not domain:
        return {"error": "not a valid domain name"}
    page, page_url = webprobe.fetch(domain, "/", get=get)
    url = icon_url(webprobe.text(page) if page is not None and page.status_code == 200 else "", page_url)
    if url.startswith("data:"):
        return {"found": False, "note": "the icon is embedded in the page"}
    response, final = webprobe.fetch_url(url, domain, get=get)
    if response is None or response.status_code != 200:
        return {"found": False}
    raw = webprobe.body(response, ICON_BYTES)
    if not raw or not _is_image(raw, (response.headers.get("Content-Type") or "").lower()):
        return {"found": False}
    value = favicon_hash(raw)
    result = {"found": True, "url": final, "mmh3": value, "md5": hashlib.md5(raw).hexdigest(),  # noqa: S324 - an identifier, not security
              "shodan_query": f"http.favicon.hash:{value}", "product": KNOWN.get(value), "findings": []}
    if result["product"]:
        result["findings"].append({
            "title": f"Default favicon identifies the software: {result['product']}",
            "severity": "info",
            "location": final,
            "description": "The site still serves a product's default icon, which tells anyone which software it runs.",
            "recommendation": "Replace the default favicon and make sure the product's management endpoints are not public.",
        })
    return result
