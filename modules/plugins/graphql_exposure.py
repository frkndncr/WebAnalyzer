"""GraphQL endpoints: is there one, does it answer introspection, is an IDE exposed?

Introspection hands anyone the full schema - every query, mutation and field, including
admin-only ones - which is the starting point for most GraphQL attacks.

ACTIVE: it sends a harmless ``{__typename}`` query, then one introspection query, to a few
common paths, so on the public demo it only runs for verified domains.
"""
import json
import time

from modules.registry import module
from utils import webprobe

PATHS = ("/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql", "/api/v1/graphql", "/query", "/gql")
PAUSE = 0.15
READ_BYTES = 512 * 1024
PROBE = {"query": "query{__typename}"}
INTROSPECTION = {"query": "query{__schema{queryType{name} mutationType{name} types{name kind}}}"}
IDE_MARKERS = ("graphiql", "graphql-playground", "graphql playground", "apollo sandbox",
               "embeddable-sandbox", "altair graphql", "graphql voyager")
HEADERS = {"Content-Type": "application/json", "Accept": "application/json"}


def post_json(url, payload, get):
    try:
        response = get(url, method="POST", headers=HEADERS, data=json.dumps(payload).encode())
    except Exception:  # noqa: BLE001 - unreachable is "no answer"
        return None
    if response is None or response.status_code not in (200, 400):
        return None
    try:
        doc = json.loads(webprobe.text(response, READ_BYTES))
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def is_graphql(doc):
    """A GraphQL-shaped answer to ``{__typename}``: data.__typename, or a GraphQL errors list."""
    if not doc:
        return False
    data = doc.get("data")
    if isinstance(data, dict) and "__typename" in data:
        return True
    errors = doc.get("errors")
    return isinstance(errors, list) and bool(errors) and all(isinstance(e, dict) and "message" in e for e in errors)


def schema_summary(doc):
    """``{"types": n, "mutations": bool, "custom_types": [...]}`` from an introspection answer, else None."""
    schema = ((doc or {}).get("data") or {}).get("__schema") if isinstance((doc or {}).get("data"), dict) else None
    if not isinstance(schema, dict) or not isinstance(schema.get("types"), list):
        return None
    names = [t.get("name") for t in schema["types"] if isinstance(t, dict) and t.get("name")]
    custom = [n for n in names if not n.startswith("__") and n not in ("String", "Int", "Float", "Boolean", "ID")]
    return {"types": len(names), "mutations": bool(schema.get("mutationType")), "custom_types": custom[:20]}


def has_ide(get, url):
    try:
        response = get(url, method="GET", headers={"Accept": "text/html"})
    except Exception:  # noqa: BLE001
        return False
    if response is None or response.status_code != 200:
        return False
    page = webprobe.text(response, 64 * 1024).lower()
    return any(marker in page for marker in IDE_MARKERS)


@module("GraphQL Exposure", description="GraphQL endpoints, introspection and exposed GraphQL IDEs",
        group="security", weight="light", active=True, order=182)
def graphql_exposure(domain, get=None, sleep=time.sleep):
    domain = webprobe.clean_host(domain)
    if not domain:
        return {"error": "not a valid domain name"}
    get = get or webprobe.default_get
    endpoints, findings = [], []
    for path in PATHS:
        sleep(PAUSE)
        url = f"https://{domain}{path}"
        if not is_graphql(post_json(url, PROBE, get)):
            continue
        entry = {"url": url, "introspection": False, "ide": False}
        sleep(PAUSE)
        summary = schema_summary(post_json(url, INTROSPECTION, get))
        if summary:
            entry.update(introspection=True, **summary)
            findings.append({
                "title": "GraphQL introspection enabled",
                "severity": "medium",
                "location": url,
                "description": (f"Anyone can download the full schema ({summary['types']} types"
                                + (", including mutations" if summary["mutations"] else "")
                                + "), which maps every query and field an attacker can try, admin-only ones included."),
                "recommendation": ("Disable introspection in production (Apollo: introspection: false; graphql-yoga/"
                                   "envelop: useDisableIntrospection; Hasura: disable for non-admin roles) and "
                                   "enforce authorization on every resolver."),
            })
        sleep(PAUSE)
        if has_ide(get, url):
            entry["ide"] = True
            findings.append({
                "title": "GraphQL IDE exposed",
                "severity": "low",
                "location": url,
                "description": "An interactive GraphQL IDE (GraphiQL / Playground / Sandbox) is served to anyone.",
                "recommendation": "Serve the GraphQL IDE only in development or behind authentication.",
            })
        endpoints.append(entry)
        if len(endpoints) >= 2:
            break
    return {"paths_checked": len(PATHS), "endpoints": endpoints, "findings": findings}
