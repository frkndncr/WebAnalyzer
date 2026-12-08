"""Detection patterns of the Advanced Content Scanner: secrets, JS sinks, security headers, fuzz payloads."""
from __future__ import annotations

import re
from typing import Dict, List


# ═══════════════════════════════════════════════════════════════════════════
#  PATTERN REGISTRY
# ═══════════════════════════════════════════════════════════════════════════

class PatternRegistry:

    # ── Secrets ──────────────────────────────────────────────────────────
    SECRETS: Dict[str, Dict] = {
        "AWS Access Key ID": {
            "pattern": r"(?<![A-Z0-9])(AKIA|ASIA|AIDA|AROA|ANPA|ANVA|APKA)[A-Z0-9]{16}(?![A-Z0-9])",
            "min_entropy": 3.2, "severity": "High",
        },
        "AWS Secret Access Key": {
            "pattern": r"(?i)(?:aws[_\-. ]?secret|secret[_\-. ]?access[_\-. ]?key)\s*[=:\"'`\s]+([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
            "min_entropy": 4.5, "severity": "Critical", "group": 1,
        },
        "AWS Session Token": {
            "pattern": r"(?i)aws[_\-. ]?session[_\-. ]?token\s*[=:\"'`\s]+([A-Za-z0-9/+=]{100,})",
            "min_entropy": 4.5, "severity": "Critical", "group": 1,
        },
        "Google API Key": {
            "pattern": r"(?<![A-Za-z0-9\-_])AIza[0-9A-Za-z\-_]{35}(?![A-Za-z0-9\-_])",
            "min_entropy": 4.0, "severity": "High",
        },
        "Google OAuth Client Secret": {
            "pattern": r"(?i)client[_\-. ]?secret\s*[=:\"'`\s]+([A-Za-z0-9\-_]{24,})(?![A-Za-z0-9\-_])",
            "min_entropy": 4.2, "severity": "High", "group": 1,
        },
        "GCP Service Account Key": {
            "pattern": r'"private_key"\s*:\s*"-----BEGIN RSA PRIVATE KEY-----',
            "min_entropy": 0, "severity": "Critical",
        },
        "Cloudflare API Token": {
            "pattern": r"(?i)cloudflare[_\-. ]?(?:api[_\-. ]?)?token\s*[=:\"'`\s]+([A-Za-z0-9_\-]{40})",
            "min_entropy": 4.0, "severity": "High", "group": 1,
        },
        "DigitalOcean PAT": {
            "pattern": r"(?:dop|doo|dov)_v1_[a-f0-9]{64}",
            "min_entropy": 4.5, "severity": "High",
        },
        "OpenAI API Key": {
            "pattern": r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}",
            "min_entropy": 4.5, "severity": "Critical",
        },
        "OpenAI API Key (new)": {
            "pattern": r"sk-(?:proj|svcacct)-[A-Za-z0-9_\-]{50,}",
            "min_entropy": 4.5, "severity": "Critical",
        },
        "Anthropic API Key": {
            "pattern": r"sk-ant-(?:api\d+-)?[A-Za-z0-9_\-]{80,}",
            "min_entropy": 4.5, "severity": "Critical",
        },
        "HuggingFace Token": {
            "pattern": r"hf_[A-Za-z0-9]{34}",
            "min_entropy": 4.0, "severity": "High",
        },
        "Replicate API Token": {
            "pattern": r"r8_[A-Za-z0-9]{38}",
            "min_entropy": 4.0, "severity": "High",
        },
        "Stripe Secret Key": {
            "pattern": r"sk_(live|test)_[0-9a-zA-Z]{24,34}",
            "min_entropy": 4.0, "severity": "Critical",
        },
        "Stripe Publishable Key": {
            "pattern": r"pk_(live|test)_[0-9a-zA-Z]{24,34}",
            "min_entropy": 4.0, "severity": "Low",
        },
        "PayPal/Braintree Access Token": {
            "pattern": r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}",
            "min_entropy": 4.5, "severity": "Critical",
        },
        "GitHub PAT (classic)": {
            "pattern": r"ghp_[0-9a-zA-Z]{36}",
            "min_entropy": 4.5, "severity": "High",
        },
        "GitHub Fine-grained PAT": {
            "pattern": r"github_pat_[0-9a-zA-Z_]{82}",
            "min_entropy": 4.5, "severity": "High",
        },
        "GitHub OAuth Token": {
            "pattern": r"gho_[0-9a-zA-Z]{36}",
            "min_entropy": 4.5, "severity": "High",
        },
        "GitLab PAT": {
            "pattern": r"glpat-[0-9a-zA-Z\-_]{20}",
            "min_entropy": 4.0, "severity": "High",
        },
        "Slack Bot/User Token": {
            "pattern": r"xox[baprs]-[0-9]{10,12}-[0-9]{10,12}-[0-9a-zA-Z]{24}",
            "min_entropy": 4.0, "severity": "High",
        },
        "Slack Webhook": {
            "pattern": r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,10}/B[A-Z0-9]{8,10}/[A-Za-z0-9]{24}",
            "min_entropy": 3.5, "severity": "Medium",
        },
        "SendGrid API Key": {
            "pattern": r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}",
            "min_entropy": 4.5, "severity": "High",
        },
        "Twilio Auth Token": {
            "pattern": r"(?i)twilio[_\-. ]?auth[_\-. ]?token\s*[=:\"'`\s]+([a-f0-9]{32})",
            "min_entropy": 3.5, "severity": "High", "group": 1,
        },
        "Mailgun API Key": {
            "pattern": r"key-[0-9a-zA-Z]{32}",
            "min_entropy": 4.0, "severity": "High",
        },
        "MongoDB Connection String": {
            "pattern": r"mongodb(?:\+srv)?://[^:@\s]+:[^@\s]+@[^/\s]+",
            "min_entropy": 3.0, "severity": "Critical",
        },
        "PostgreSQL Connection String": {
            "pattern": r"postgres(?:ql)?://[^:@\s]+:[^@\s]+@[^/\s]+",
            "min_entropy": 3.0, "severity": "Critical",
        },
        "MySQL Connection String": {
            "pattern": r"mysql://[^:@\s]+:[^@\s]+@[^/\s]+",
            "min_entropy": 3.0, "severity": "Critical",
        },
        "Redis Connection String": {
            "pattern": r"redis://(?:[^:@\s]+:[^@\s]+@)?[^/\s]+",
            "min_entropy": 2.5, "severity": "High",
        },
        "SSH/PEM Private Key": {
            "pattern": r"-----BEGIN (?:RSA|DSA|EC|OPENSSH|PRIVATE) (?:PRIVATE )?KEY(?: BLOCK)?-----",
            "min_entropy": 0, "severity": "Critical",
        },
        "PGP Private Key Block": {
            "pattern": r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "min_entropy": 0, "severity": "Critical",
        },
        "JWT Token": {
            "pattern": r"eyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}",
            "min_entropy": 4.2, "severity": "Medium",
        },
        "Password in URL": {
            "pattern": r"[a-zA-Z]{3,10}://[^/\s:@]{3,60}:[^/\s:@]{8,60}@[^/\s]{4,}",
            "min_entropy": 3.0, "severity": "High",
        },
        "HashiCorp Vault Token": {
            "pattern": r"(?:hvs|hvb|hvr)\.[A-Za-z0-9]{24,}",
            "min_entropy": 4.5, "severity": "Critical",
        },
        "Doppler Token": {
            "pattern": r"dp\.pt\.[A-Za-z0-9]{43}",
            "min_entropy": 4.5, "severity": "Critical",
        },
        "NPM Auth Token": {
            "pattern": r"(?:_authToken|NPM_TOKEN)\s*=\s*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
            "min_entropy": 3.5, "severity": "High", "group": 1,
        },
        "Generic High-Entropy Secret": {
            "pattern": r'(?i)(?:secret|password|passwd|pwd|token|api[_\-]?key|auth[_\-]?key|access[_\-]?key|private[_\-]?key)\s*[=:]\s*["\']([A-Za-z0-9+/=_\-]{32,128})["\']',
            "min_entropy": 5.0, "severity": "High", "group": 1,
        },
    }

    # ── JS Security Patterns ─────────────────────────────────────────────
    JS_SECURITY: Dict[str, List[Dict]] = {
        "DOM XSS": [
            {"p": r'\.innerHTML\s*[+]?=\s*[^;]*(?:location|URL|hash|search|referrer|document\.|window\.)', "c": "HIGH", "sink": "innerHTML"},
            {"p": r'\.outerHTML\s*[+]?=\s*[^;]*(?:location|URL|hash|search|referrer)', "c": "HIGH", "sink": "outerHTML"},
            {"p": r'document\.write\s*\([^)]*(?:location|URL|hash|search|referrer)', "c": "HIGH", "sink": "document.write"},
            {"p": r'dangerouslySetInnerHTML\s*=\s*\{', "c": "HIGH", "sink": "dangerouslySetInnerHTML"},
            {"p": r'v-html\s*=\s*["\'][^"\']*["\']', "c": "HIGH", "sink": "v-html"},
            {"p": r'\[innerHTML\]\s*=', "c": "HIGH", "sink": "[innerHTML]"},
            {"p": r'bypassSecurityTrust(?:Html|Url|Script|Style|ResourceUrl)', "c": "HIGH", "sink": "bypassSecurityTrust"},
            {"p": r'eval\s*\(\s*(?:atob|decodeURI(?:Component)?)\s*\(', "c": "HIGH", "sink": "eval(atob)"},
            {"p": r'eval\s*\(\s*["\'][^"\']{5,}["\']', "c": "HIGH", "sink": "eval(string)"},
        ],
        "Open Redirect": [
            {"p": r'(?:window\.)?location(?:\.href)?\s*=\s*[^;]*(?:URLSearchParams|getParam|getParameter|params\[|query\[|req\.query|req\.params|request\.query)', "c": "HIGH"},
            {"p": r'location\.replace\s*\(\s*[^)]*(?:URLSearchParams|getParam|params\[|req\.query|req\.params)', "c": "HIGH"},
            {"p": r'location\.assign\s*\(\s*[^)]*(?:URLSearchParams|getParam|params\[|req\.query|req\.params)', "c": "HIGH"},
        ],
        "Prototype Pollution": [
            {"p": r'__proto__\s*[\[=]', "c": "HIGH"},
            {"p": r'constructor\s*\[\s*["\']prototype["\']\s*\]', "c": "HIGH"},
            {"p": r'Object\.assign\s*\([^,]+?,\s*(?:JSON\.parse|req\.body|req\.query|request\.body)', "c": "MEDIUM"},
        ],
        "Dynamic Code Execution": [
            {"p": r'(?<!\w)eval\s*\([^)]{5,}\)', "c": "HIGH"},
            {"p": r'new\s+Function\s*\([^)]{5,}\)', "c": "HIGH"},
            {"p": r'setTimeout\s*\(\s*["\']', "c": "HIGH"},
            {"p": r'setInterval\s*\(\s*["\']', "c": "HIGH"},
        ],
        "Insecure postMessage": [
            {"p": r'\.postMessage\s*\([^,]+,\s*["\'\*]["\']?\*["\']?', "c": "HIGH"},
            {"p": r'addEventListener\s*\(\s*["\']message["\']\s*,[^)]+\)', "c": "MEDIUM"},
        ],
        "Sensitive Data in Client Storage": [
            {"p": r'localStorage\.setItem\s*\([^,]+,\s*[^)]*(?:password|passwd|token|secret|key|credential|auth)', "c": "HIGH"},
            {"p": r'sessionStorage\.setItem\s*\([^,]+,\s*[^)]*(?:password|passwd|token|secret|key)', "c": "HIGH"},
            {"p": r'document\.cookie\s*=\s*[^;]*(?:password|token|secret)', "c": "HIGH"},
        ],
        "WebSocket Plaintext": [
            {"p": r'new\s+WebSocket\s*\(\s*["\']ws://', "c": "HIGH"},
        ],
        "Weak / Broken Crypto": [
            {"p": r'(?:createHash|subtle\.digest)\s*\(\s*["\'](?:md5|sha1|sha-1)["\']', "c": "HIGH"},
            {"p": r'(?<!\w)Math\.random\s*\(\s*\)', "c": "MEDIUM"},
            {"p": r'(?:createCipher|createDecipher)\s*\(\s*["\'](?:des|rc4|blowfish)["\']', "c": "HIGH"},
        ],
        "Path Traversal": [
            {"p": r'(?:readFile|createReadStream|sendFile|readFileSync)\s*\([^)]*(?:req\.|user_?input|params\.|query\.)', "c": "HIGH"},
        ],
        "JSONP Callback Injection": [
            {"p": r'[?&]callback=', "c": "MEDIUM"},
            {"p": r'res\.jsonp\s*\(\s*req\.(?:query|body|params)', "c": "HIGH"},
        ],
        "Server-Side Request Forgery (JS)": [
            {"p": r'fetch\s*\(\s*(?:[^)]*(?:req\.|params\.|query\.|location\.|user_?input|url\s*[+\[]|URL\s*[+\[]))', "c": "HIGH"},
            {"p": r'axios\s*\.\s*(?:get|post|put|delete)\s*\(\s*(?:[^)]*(?:req\.|params\.|query\.|url\s*[+]))', "c": "HIGH"},
            {"p": r'XMLHttpRequest[^;]*\.open\s*\([^,]+,\s*(?:[^)]*(?:req\.|params\.|query\.|user_?input))', "c": "HIGH"},
        ],
        "Debug / Secret Console Leak": [
            {"p": r'console\s*\.\s*(?:log|warn|error|debug)\s*\([^)]{0,60}(?:password|passwd|token|secret|api_?key|private_?key|credential|auth_?key)[^)]{0,60}\)', "c": "HIGH"},
        ],
        "Hardcoded Internal IP": [
            {"p": r'(?:https?://)?(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?::\d+)?(?:/[^\s"\']+)?', "c": "MEDIUM"},
        ],
    }

    # ── SSRF Parameters ──────────────────────────────────────────────────
    SSRF_PARAMS: List[str] = [
        'url', 'uri', 'src', 'href', 'target', 'destination',
        'redirect', 'redirect_to', 'redirect_url', 'redirect_uri',
        'return', 'return_to', 'return_url', 'next', 'continue', 'goto',
        'load', 'file', 'path', 'filepath', 'filename',
        'image', 'img', 'image_url', 'avatar', 'thumbnail', 'photo',
        'document', 'doc', 'document_url', 'asset',
        'fetch', 'download', 'resource', 'endpoint', 'api_endpoint',
        'proxy', 'forward', 'origin', 'host', 'domain', 'site',
        'callback', 'callback_url', 'webhook', 'webhook_url',
        'feed', 'rss', 'content', 'data', 'html', 'template',
        'media', 'video', 'audio', 'stream', 'link',
        'report', 'export', 'import', 'preview',
    ]

    # ── Security Headers ─────────────────────────────────────────────────
    SECURITY_HEADERS: Dict[str, Dict] = {
        "Strict-Transport-Security": {
            "check": lambda v: bool(v and "max-age=" in v and
                int((re.search(r'max-age=(\d+)', v) or type('', (), {'group': lambda *a: '0'})()).group(1)) >= 15768000),
            "severity": "High",
            "rec": "Set: max-age=31536000; includeSubDomains; preload",
        },
        "Content-Security-Policy": {
            "check": lambda v: bool(v and "default-src" in v and "unsafe-inline" not in v and "unsafe-eval" not in v),
            "severity": "High",
            "rec": "Implement strict CSP without unsafe-inline or unsafe-eval",
        },
        "X-Content-Type-Options": {
            "check": lambda v: bool(v and v.lower().strip() == "nosniff"),
            "severity": "Medium", "rec": "Set to: nosniff",
        },
        "X-Frame-Options": {
            "check": lambda v: bool(v and v.upper().strip() in ("DENY", "SAMEORIGIN")),
            "severity": "Medium", "rec": "Set to: DENY or SAMEORIGIN",
        },
        "Referrer-Policy": {
            "check": lambda v: bool(v and v.strip()),
            "severity": "Low", "rec": "Set to: strict-origin-when-cross-origin",
        },
        "Permissions-Policy": {
            "check": lambda v: v is not None,
            "severity": "Low", "rec": "Restrict: camera=(), microphone=(), geolocation=()",
        },
        "Cross-Origin-Opener-Policy": {
            "check": lambda v: bool(v and v.strip() in ("same-origin", "same-origin-allow-popups")),
            "severity": "Low", "rec": "Set to: same-origin",
        },
        "Cross-Origin-Resource-Policy": {
            "check": lambda v: bool(v and v.strip() in ("same-origin", "same-site", "cross-origin")),
            "severity": "Low", "rec": "Set to: same-origin or same-site",
        },
    }

    # ── Active Fuzz Payloads ─────────────────────────────────────────────
    FUZZ_PAYLOADS: Dict[str, List[str]] = {
        "sqli": [
            "'", "''", "' OR '1'='1", "' OR 1=1--", "\" OR \"1\"=\"1",
            "1' AND SLEEP(2)--", "1; SELECT SLEEP(2)--",
            "' UNION SELECT NULL--", "') OR ('1'='1",
        ],
        "xss": [
            "<script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            "javascript:alert(1)",
            "'><script>alert(1)</script>",
            "<svg onload=alert(1)>",
            "{{7*7}}",          # SSTI check
            "${7*7}",
            "#{7*7}",
        ],
        "path_traversal": [
            "../etc/passwd", "../../etc/passwd", "../../../etc/passwd",
            "..%2Fetc%2Fpasswd", "%2e%2e%2fetc%2fpasswd",
            "....//....//etc/passwd",
        ],
        "ssti": [
            "{{7*7}}", "${7*7}", "#{7*7}", "<%= 7*7 %>",
            "{{config}}", "{{self.__class__.__mro__}}",
        ],
        "crlf": [
            "%0d%0aSet-Cookie:injected=1",
            "\r\nSet-Cookie:injected=1",
            "%0aSet-Cookie:injected=1",
        ],
        "open_redirect": [
            "https://evil.com", "//evil.com", "/\\evil.com",
            "https:evil.com", "javascript:alert(1)",
        ],
    }

    # ── Exposed Sensitive Paths ──────────────────────────────────────────
    SENSITIVE_PATHS: List[Dict] = [
        {"path": "/.env",                    "type": "Environment File",        "severity": "Critical"},
        {"path": "/.env.local",              "type": "Environment File",        "severity": "Critical"},
        {"path": "/.env.production",         "type": "Environment File",        "severity": "Critical"},
        {"path": "/.env.backup",             "type": "Environment File",        "severity": "Critical"},
        {"path": "/config.json",             "type": "Config File",             "severity": "High"},
        {"path": "/config.yml",              "type": "Config File",             "severity": "High"},
        {"path": "/config.yaml",             "type": "Config File",             "severity": "High"},
        {"path": "/.git/config",             "type": "Git Exposure",            "severity": "Critical"},
        {"path": "/.git/HEAD",               "type": "Git Exposure",            "severity": "High"},
        {"path": "/.svn/entries",            "type": "SVN Exposure",            "severity": "High"},
        {"path": "/wp-config.php.bak",       "type": "WordPress Backup",        "severity": "Critical"},
        {"path": "/wp-config.php~",          "type": "WordPress Backup",        "severity": "Critical"},
        {"path": "/backup.zip",              "type": "Backup File",             "severity": "Critical"},
        {"path": "/backup.sql",              "type": "Database Backup",         "severity": "Critical"},
        {"path": "/database.sql",            "type": "Database Backup",         "severity": "Critical"},
        {"path": "/dump.sql",                "type": "Database Backup",         "severity": "Critical"},
        {"path": "/debug",                   "type": "Debug Endpoint",          "severity": "High"},
        {"path": "/debug/vars",              "type": "Debug Endpoint",          "severity": "High"},
        {"path": "/actuator",                "type": "Spring Actuator",         "severity": "High"},
        {"path": "/actuator/env",            "type": "Spring Actuator",         "severity": "Critical"},
        {"path": "/actuator/health",         "type": "Spring Actuator",         "severity": "Medium"},
        {"path": "/actuator/beans",          "type": "Spring Actuator",         "severity": "High"},
        {"path": "/swagger",                 "type": "API Docs",                "severity": "Medium"},
        {"path": "/swagger-ui.html",         "type": "API Docs",                "severity": "Medium"},
        {"path": "/swagger-ui/index.html",   "type": "API Docs",                "severity": "Medium"},
        {"path": "/api-docs",                "type": "API Docs",                "severity": "Medium"},
        {"path": "/v2/api-docs",             "type": "API Docs",                "severity": "Medium"},
        {"path": "/v3/api-docs",             "type": "API Docs",                "severity": "Medium"},
        {"path": "/openapi.json",            "type": "API Docs",                "severity": "Medium"},
        {"path": "/phpinfo.php",             "type": "PHP Info",                "severity": "High"},
        {"path": "/info.php",                "type": "PHP Info",                "severity": "High"},
        {"path": "/server-status",           "type": "Apache Status",           "severity": "Medium"},
        {"path": "/server-info",             "type": "Apache Info",             "severity": "Medium"},
        {"path": "/.htpasswd",               "type": "Password File",           "severity": "Critical"},
        {"path": "/.htaccess",               "type": "Apache Config",           "severity": "Medium"},
        {"path": "/robots.txt",              "type": "Robots File",             "severity": "Info"},
        {"path": "/crossdomain.xml",         "type": "Flash Policy",            "severity": "Low"},
        {"path": "/clientaccesspolicy.xml",  "type": "Silverlight Policy",      "severity": "Low"},
        {"path": "/.well-known/security.txt","type": "Security Contact",        "severity": "Info"},
        {"path": "/package.json",            "type": "NPM Config",              "severity": "Medium"},
        {"path": "/composer.json",           "type": "PHP Config",              "severity": "Medium"},
        {"path": "/Gemfile",                 "type": "Ruby Config",             "severity": "Medium"},
        {"path": "/requirements.txt",        "type": "Python Config",           "severity": "Low"},
        {"path": "/.DS_Store",               "type": "macOS Artifact",          "severity": "Low"},
        {"path": "/Thumbs.db",               "type": "Windows Artifact",        "severity": "Low"},
        {"path": "/error_log",               "type": "Error Log",               "severity": "Medium"},
        {"path": "/access_log",              "type": "Access Log",              "severity": "Medium"},
        {"path": "/.npmrc",                  "type": "NPM Config",              "severity": "High"},
        {"path": "/.yarnrc",                 "type": "Yarn Config",             "severity": "Medium"},
        {"path": "/graphql/schema",          "type": "GraphQL Schema",          "severity": "Medium"},
        {"path": "/__graphql",               "type": "GraphQL Playground",      "severity": "Medium"},
        {"path": "/graphiql",                "type": "GraphQL IDE",             "severity": "Medium"},
    ]

    # ── Auth Bypass Payloads ─────────────────────────────────────────────
    FORBIDDEN_BYPASS_HEADERS: List[Dict] = [
        {"X-Original-URL": "/admin"},
        {"X-Rewrite-URL": "/admin"},
        {"X-Custom-IP-Authorization": "127.0.0.1"},
        {"X-Forwarded-For": "127.0.0.1"},
        {"X-Forward-For": "127.0.0.1"},
        {"X-Remote-IP": "127.0.0.1"},
        {"X-Originating-IP": "127.0.0.1"},
        {"X-Remote-Addr": "127.0.0.1"},
        {"X-Client-IP": "127.0.0.1"},
    ]

    # ── CORS Test Origins ────────────────────────────────────────────────
    CORS_TEST_ORIGINS: List[str] = [
        "https://evil.com",
        "https://attacker.com",
        "null",
    ]

    # ── FP Filters ───────────────────────────────────────────────────────
    FP_CONTEXT_TERMS: List[str] = [
        'example', 'sample', 'placeholder', 'dummy', 'test', 'demo',
        'your_', 'INSERT_', 'REPLACE_', 'TODO', 'FIXME', 'xxx',
        'xxxxxxxx', '00000000', 'aaaaaaaa', '12345678', 'changeme',
        'enter_your', 'put_your', 'add_your',
    ]

    FP_VALUE_PATTERNS: List[str] = [
        r'^[A-Za-z0-9]{200,}$',
        r'\\u[0-9a-fA-F]{4}',
        r'^[0-9a-f]{32}$',
        r'^[a-zA-Z]+$',
        r'^[0-9]+$',
        r'data:image/',
    ]

    EXTERNAL_LIB_HOSTS: List[str] = [
        "cdn.jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com",
        "ajax.googleapis.com", "code.jquery.com",
        "stackpath.bootstrapcdn.com", "maxcdn.bootstrapcdn.com",
        "fonts.googleapis.com", "cdn.datatables.net",
        "cdn.auth0.com", "widget.intercom.io", "js.stripe.com",
        "connect.facebook.net", "platform.twitter.com",
        "www.google-analytics.com", "www.googletagmanager.com",
        "static.hotjar.com", "bat.bing.com", "snap.licdn.com",
        "js.hs-scripts.com", "cdn.segment.com",
    ]

    # ── Severity weights for risk scoring ───────────────────────────────
    SEV_WEIGHT = {"Critical": 10.0, "High": 7.5, "Medium": 4.0, "Low": 1.5, "Info": 0.5}
