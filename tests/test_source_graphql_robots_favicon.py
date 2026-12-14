"""Source Map Exposure, GraphQL Exposure, Robots & Sitemap, Favicon Fingerprint and the new Exposed Files checks."""
import base64
import json

from modules import registry
from modules.plugins import exposed_files as ef
from modules.plugins import favicon_hash as fh
from modules.plugins import graphql_exposure as gq
from modules.plugins import robots_sitemap as rs
from modules.plugins import source_maps as sm


class Resp:
    def __init__(self, status=200, body=b"", headers=None):
        self.status_code = status
        self.content = body if isinstance(body, bytes) else body.encode()
        self.headers = headers or {}


def site(routes):
    """A fake ``get`` serving ``{url: Resp}``; everything else is a 404. Records every request."""
    calls = []

    def get(url, method="GET", headers=None, data=None):
        calls.append((method, url, data))
        handler = routes.get((method, url)) or routes.get(url)
        if callable(handler):
            return handler(data)
        return handler or Resp(404)
    get.calls = calls
    return get


def no_sleep(_):
    return None


# ───────────────────────── Source maps ─────────────────────────

HOME = """<html><head>
<script src="/static/app.3f9a.js"></script>
<script src="https://cdn.example.org/vendor.js"></script>
<script src="https://www.googletagmanager.com/gtm.js"></script>
</head></html>"""

MAP = json.dumps({"version": 3, "sources": ["webpack://src/App.tsx", "webpack://src/api/admin.ts"],
                  "sourcesContent": ["export const KEY = 'x'", "..."], "mappings": "AAAA"})


def test_a_published_source_map_with_source_content_is_a_medium_finding():
    get = site({
        "https://example.org/": Resp(200, HOME),
        "https://example.org/static/app.3f9a.js": Resp(200, "console.log(1)\n//# sourceMappingURL=app.3f9a.js.map"),
        "https://example.org/static/app.3f9a.js.map": Resp(200, MAP),
        "https://cdn.example.org/vendor.js": Resp(200, "var a=1;"),
    })
    out = sm.source_maps("example.org", get=get)
    (finding,) = out["findings"]
    assert finding["title"] == "JavaScript source maps exposed" and finding["severity"] == "medium"
    assert finding["location"] == "https://example.org/static/app.3f9a.js.map"
    assert "src/App.tsx" in finding["description"]
    assert out["source_file_count"] == 2
    # third-party scripts are never requested
    assert not any("googletagmanager" in url for _m, url, _d in get.calls)


def test_the_guessed_map_next_to_a_script_is_checked_too():
    get = site({
        "https://example.org/": Resp(200, '<script src="/a.js"></script>'),
        "https://example.org/a.js": Resp(200, "var a=1;"),
        "https://example.org/a.js.map": Resp(200, json.dumps({"version": 3, "sources": ["a.ts"], "mappings": ";"})),
    })
    (finding,) = sm.source_maps("example.org", get=get)["findings"]
    assert finding["severity"] == "low"


def test_a_catch_all_html_page_at_the_map_url_is_not_a_finding():
    page = Resp(200, "<!doctype html><html>app shell</html>")
    get = site({"https://example.org/": Resp(200, '<script src="/a.js"></script>'),
                "https://example.org/a.js": Resp(200, "x"), "https://example.org/a.js.map": page})
    assert sm.source_maps("example.org", get=get)["findings"] == []


def test_truncated_maps_are_still_recognised():
    text = '{"version":3,"sources":["src/main.js","src/secret.js"],"sourcesContent":["very long' + "x" * 50
    assert sm.parse_map(text) == {"sources": ["src/main.js", "src/secret.js"], "has_content": True}
    assert sm.parse_map('{"name": "not a map"}') is None
    assert sm.parse_map("<html>") is None


def test_inline_source_maps_are_reported_without_another_request():
    get = site({"https://example.org/": Resp(200, '<script src="/a.js"></script>'),
                "https://example.org/a.js": Resp(200, "x\n//# sourceMappingURL=data:application/json;base64,eyJ9")})
    out = sm.source_maps("example.org", get=get)
    assert [f["title"] for f in out["findings"]] == ["Inline source maps in production bundles"]
    assert not any(url.endswith(".map") for _m, url, _d in get.calls)


def test_sourcemap_header_and_unreachable_home():
    assert sm.map_reference("", {"SourceMap": "/maps/a.map"}, "https://example.org/js/a.js") == "https://example.org/maps/a.map"
    assert sm.source_maps("example.org", get=site({}))["error"]


# ───────────────────────── GraphQL ─────────────────────────

def graphql_server(introspection=True, ide=False):
    def handle(data):
        query = json.loads(data)["query"]
        if "__schema" in query:
            if not introspection:
                return Resp(400, json.dumps({"errors": [{"message": "GraphQL introspection is not allowed"}]}))
            return Resp(200, json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"},
                                                               "types": [{"name": "Query"}, {"name": "User"}, {"name": "String"}, {"name": "__Type"}]}}}))
        return Resp(200, json.dumps({"data": {"__typename": "Query"}}))
    routes = {("POST", "https://example.org/graphql"): handle}
    if ide:
        routes[("GET", "https://example.org/graphql")] = Resp(200, "<html><title>GraphiQL</title></html>")
    return site(routes)


def test_introspection_and_an_exposed_ide_are_reported():
    out = gq.graphql_exposure("example.org", get=graphql_server(ide=True), sleep=no_sleep)
    assert {f["title"]: f["severity"] for f in out["findings"]} == {
        "GraphQL introspection enabled": "medium", "GraphQL IDE exposed": "low"}
    (endpoint,) = out["endpoints"]
    assert endpoint["introspection"] and endpoint["mutations"] and endpoint["custom_types"] == ["Query", "User"]


def test_a_graphql_endpoint_with_introspection_disabled_is_listed_but_not_a_finding():
    out = gq.graphql_exposure("example.org", get=graphql_server(introspection=False), sleep=no_sleep)
    assert out["findings"] == [] and out["endpoints"][0]["introspection"] is False


def test_non_graphql_json_and_html_pages_are_ignored():
    get = site({("POST", "https://example.org/graphql"): Resp(200, json.dumps({"status": "ok"})),
                ("POST", "https://example.org/api/graphql"): Resp(200, "<html>login</html>")})
    out = gq.graphql_exposure("example.org", get=get, sleep=no_sleep)
    assert out["endpoints"] == [] and out["findings"] == []


def test_graphql_is_an_active_module():
    assert registry.get("GraphQL Exposure").active is True
    assert registry.get("Source Map Exposure").active is False


# ───────────────────────── robots.txt & sitemap ─────────────────────────

ROBOTS = """User-agent: *
Disallow: /admin/
Disallow: /backup-2024/   # old
Disallow: /search
Allow: /public
Sitemap: https://example.org/sitemap_index.xml
"""


def test_sensitive_disallow_rules_are_an_info_finding_and_the_sitemap_is_counted():
    index = "<sitemapindex><sitemap><loc>https://example.org/s1.xml</loc></sitemap></sitemapindex>"
    out = rs.robots_sitemap("example.org", get=site({
        "https://example.org/robots.txt": Resp(200, ROBOTS),
        "https://example.org/sitemap_index.xml": Resp(200, index)}))
    assert out["robots_found"] and out["sensitive_paths"] == ["/admin/", "/backup-2024/"]
    (finding,) = out["findings"]
    assert finding["severity"] == "info" and "/admin/" in finding["description"]
    assert out["sitemap_children"] == 1 and out["sitemap_urls"] == 0


def test_an_html_robots_page_and_a_plain_sitemap():
    sitemap = "<urlset>" + "".join(f"<url><loc>https://example.org/p{i}</loc></url>" for i in range(7)) + "</urlset>"
    out = rs.robots_sitemap("example.org", get=site({
        "https://example.org/robots.txt": Resp(200, "<!DOCTYPE html><html>404</html>"),
        "https://example.org/sitemap.xml": Resp(200, sitemap)}))
    assert out["robots_found"] is False and out["findings"] == [] and out["sitemap_urls"] == 7


def test_a_sitemap_on_another_domain_is_not_fetched():
    robots = "User-agent: *\nDisallow:\nSitemap: https://evil.example.net/sitemap.xml\n"
    get = site({"https://example.org/robots.txt": Resp(200, robots)})
    rs.robots_sitemap("example.org", get=get)
    assert all("evil" not in url for _m, url, _d in get.calls)


# ───────────────────────── favicon ─────────────────────────

def test_murmur3_known_vectors():
    assert fh.murmur3_32(b"") == 0
    assert fh.murmur3_32(b"foo") == -156908512
    assert fh.murmur3_32(b"hello") == 613153351


def test_favicon_hash_follows_the_declared_icon():
    icon = b"\x89PNG\r\n\x1a\n" + bytes(range(200))
    out = fh.favicon_fingerprint("example.org", get=site({
        "https://example.org/": Resp(200, '<link rel="shortcut icon" href="/img/fav.png">'),
        "https://example.org/img/fav.png": Resp(200, icon, {"Content-Type": "image/png"})}))
    assert out["found"] and out["mmh3"] == fh.murmur3_32(base64.encodebytes(icon))
    assert out["shodan_query"] == f"http.favicon.hash:{out['mmh3']}" and out["findings"] == []


def test_a_known_default_icon_is_identified(monkeypatch):
    icon = b"\x00\x00\x01\x00default"
    monkeypatch.setitem(fh.KNOWN, fh.favicon_hash(icon), "Example Product")
    out = fh.favicon_fingerprint("example.org", get=site({"https://example.org/favicon.ico": Resp(200, icon)}))
    assert out["product"] == "Example Product" and out["findings"][0]["severity"] == "info"


def test_an_html_page_at_favicon_ico_is_not_an_icon():
    out = fh.favicon_fingerprint("example.org", get=site({"https://example.org/favicon.ico": Resp(200, "<html>nope</html>")}))
    assert out == {"found": False}


# ───────────────────────── Exposed Files additions ─────────────────────────

def test_new_exposed_file_checks():
    files = {
        "/.npmrc": Resp(200, "//registry.npmjs.org/:_authToken=npm_abc\n"),
        "/storage/logs/laravel.log": Resp(200, "[2026-12-01 10:00:00] production.ERROR: SQLSTATE password=x"),
        "/.svn/wc.db": Resp(200, b"SQLite format 3\x00rest"),
        "/docker-compose.yml": Resp(200, "services:\n  db:\n    image: mysql\n"),
    }

    def get(url, method="GET", headers=None):
        return files.get("/" + url.split("/", 3)[3], Resp(404))
    out = ef.exposed_files("example.org", sleep=no_sleep, get=get)
    assert {f["title"]: f["severity"] for f in out["findings"]} == {
        "npm credentials exposed": "critical", "Laravel log file exposed": "high",
        "Subversion working copy exposed": "high", "Docker Compose file exposed": "medium"}
