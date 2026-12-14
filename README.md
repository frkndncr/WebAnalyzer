<div align="center">

# WebAnalyzer

### Find what's exposed on your domain — and exactly how to fix it

**Open-source attack-surface scanner: 35 modules, findings with real severity, a fix and a location, plus monitoring that only pings you about what's new.**

CLI · GitHub Action (SARIF) · self-hosted dashboard · HTML/PDF report — MIT licensed.

[![Version](https://img.shields.io/pypi/v/webanalyzer-security?color=blue)](https://pypi.org/project/webanalyzer-security/)
[![Python](https://img.shields.io/badge/python-3.8+-green?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-red)](LICENSE)
[![PyPI](https://img.shields.io/badge/pip-webanalyzer--security-yellow?logo=pypi&logoColor=white)](https://pypi.org/project/webanalyzer-security/)
[![CI](https://github.com/frkndncr/WebAnalyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/frkndncr/WebAnalyzer/actions/workflows/ci.yml)
[![Stars](https://img.shields.io/github/stars/frkndncr/WebAnalyzer?style=social)](https://github.com/frkndncr/WebAnalyzer/stargazers)

**[🖥️ Live Dashboard](https://webanalyzer.c4softwarestudio.com/) · [⚡ API & Docs](https://webanalyzer-api.onrender.com/docs) · [📝 Deep-dive Article](https://medium.com/@frkndncr/webanalyzer-next-gen-domain-reconnaissance-vulnerability-scanner-94fe899a64d1)**

<img src="docs/assets/dashboard_overview.png" alt="WebAnalyzer dashboard overview: average score, findings by severity and recent scans" width="820" />

</div>

---

## Try it in 30 seconds

```bash
pip install webanalyzer-security
webanalyzer scan example.com --passive
```

```text
example.com  score 71/100 (C)  findings 3 [critical 0 high 0 medium 2 low 1 info 0]
  MEDIUM   Missing security header: Content-Security-Policy  (Security Analysis)
  MEDIUM   Missing security header: Strict-Transport-Security  (Security Analysis)
  LOW      Missing security header: X-Content-Type-Options  (Security Analysis)
```

Every finding comes with what it means, how to fix it and where — not just a red label:

```text
MEDIUM  Missing security header: Content-Security-Policy
What it means  CSP is the strongest browser-side defence against XSS. Its absence does not
               make the site vulnerable by itself; it removes the safety net.
How to fix     Start with Content-Security-Policy-Report-Only, then enforce. Avoid 'unsafe-inline'.
               Example: Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'
Where          https://example.com/
```

## Three ways to use it

| | Command | What you get |
|---|---|---|
| 🔍 **Audit a domain** | `webanalyzer scan example.com -f html -o report.html` | A client-ready report with severities, fixes and locations |
| 🚦 **Gate your CI** | `uses: frkndncr/WebAnalyzer@v3` with `fail-on: high` | Findings in GitHub's Security tab (SARIF) and a failed build above the severity you choose; `--baseline` in the CLI fails only on new findings |
| 🔔 **Monitor continuously** | `webanalyzer watch example.com --passive` | A daily re-scan and a Slack / Telegram / webhook ping only when something **new** appears — an expiring certificate on a forgotten subdomain, an exposed `.env`, a weakened DMARC |

## Why WebAnalyzer?

- **🎯 Findings you can act on.** Severity is calibrated (a missing header is not "critical"), every finding has a concrete fix with an example value and a location, secrets are always masked, and known false positives are tested away.
- **🎛️ One tool instead of ten.** WHOIS, DNS, subdomains, email security (SPF/DKIM/DMARC/MTA-STS), TLS, CSP, exposed files and source maps, GraphQL introspection, cloud buckets, JS secrets and vulnerable libraries, API testing — selectable per scan.
- **📊 A dashboard, not just logs.** A React command center with scores, findings, network maps and attack paths; `docker compose up -d` and it's running.
- **🧩 Easy to extend.** Each module is one Python file with a decorator — see [`docs/WRITING_A_MODULE.md`](docs/WRITING_A_MODULE.md).

> WebAnalyzer doesn't try to out-scan `nuclei` or `amass` — it gives you a cohesive **interface and reporting layer** on top of proven reconnaissance techniques.

---

## Quick start

### 🐳 Docker Compose (recommended — everything in one command)

Spins up the MySQL database, FastAPI backend, and React dashboard together, with all system dependencies (Python, Go, Node, Nmap, Subfinder) baked in.

```bash
git clone https://github.com/frkndncr/WebAnalyzer.git
cd WebAnalyzer
docker compose up -d --build
```

- **Dashboard:** http://localhost:8080
- **API docs:** http://localhost:8000/docs

### 📦 pip (CLI only)

```bash
pip install webanalyzer-security
webanalyzer
```

### ⚡ Manual (developer mode)

```bash
git clone https://github.com/frkndncr/WebAnalyzer.git
cd WebAnalyzer
pip install -r requirements.txt

# Backend
uvicorn api:app --host 0.0.0.0 --port 8000 --reload

# Frontend (in a second terminal)
cd dashboard && npm install && npm run dev   # http://localhost:5173
```

The database is optional for single scans (results also persist to `logs/<domain>/results.json`). To enable durable storage, set `DB_HOST`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` — the schema auto-initializes on first connect.

> **Running it on a server?** Set `API_KEYS` to require an API key on every `/api/*` call, `CORS_ORIGINS` to the dashboard's origin and `MAX_CONCURRENT_SCANS` to what the machine can handle (see [`.env.example`](.env.example)).
>
> **Hosting a public instance?** Set `DEMO_MODE=true` to rate-limit scan requests per client and refuse internal/private/reserved targets (SSRF protection). It's off by default so self-hosted users can scan their own infrastructure. See [`.env.example`](.env.example).
>
> In demo mode the **intrusive modules** (Nmap, active content testing, subdomain-takeover and origin probing, exposed-file, cloud-bucket and zone-transfer checks) only run on domains whose owner has proven control by publishing a DNS TXT record (`_webanalyzer.<domain>`, shown by the dashboard or `GET /api/verify/<domain>`). Passive modules (WHOIS, DNS, headers, certificates, archive lookups, ...) stay open to everyone, so a public instance can't be used to port-scan or attack third parties.

---

## What it does

<div align="center">
<img src="docs/assets/demo.gif" alt="WebAnalyzer scanning a domain: pick modules, watch results arrive, read the findings" width="820" />
</div>

### Analysis modules

| Module | What it finds | Risk |
|--------|---------------|:----:|
| **Domain Information** | WHOIS, registrar, registration & expiry dates | 🟢 |
| **DNS Analysis** | A / AAAA / MX / TXT / CNAME records | 🟢 |
| **SEO Analysis** | Meta tags, Open Graph, indexing signals | 🟢 |
| **Web Technologies** | Server, frameworks, CMS fingerprinting | 🟢 |
| **GEO Analysis** | IP geolocation & hosting provider | 🟢 |
| **Security Analysis** | Headers, SSL/TLS, WAF detection, scoring | 🟡 |
| **Subdomain Discovery** | Subdomain enumeration (Subfinder) | 🟡 |
| **Contact Intelligence** | Emails, phones, social profiles | 🟡 |
| **Advanced Content Scan** | Deep crawl, secrets, JS taint analysis, SSRF | 🟡 |
| **Web Archive Spy** | Wayback Machine historical secret scraping | 🟡 |
| **SSL SAN Association** | crt.sh & certificate-based asset mapping | 🟡 |
| **Subdomain Takeover** | Dangling CNAME / takeover detection | 🔴 |
| **CloudFlare Bypass** | Origin IP unmasking behind the WAF | 🔴 |
| **Nmap Zero-Day Scan** | Port scanning & service fingerprinting | 🔴 |
| **Phishing Detection** | Typosquatted / look-alike domain resolver | 🔴 |
| **API Security Scanner** | API endpoint discovery & vulnerability testing | 🟣 |
| **Email Security** | SPF, DKIM, DMARC and MTA-STS | 🟢 |
| **TLS Health** | Certificate expiry & trust, key strength, legacy protocols | 🟢 |
| **DNS Health** | Single/dangling nameservers, CAA, DNSSEC | 🟢 |
| **Cookies & CORS** | Cookie flags, permissive cross-origin policy | 🟢 |
| **HTTP Methods & Redirects** | HTTP→HTTPS redirect, risky methods, TRACE | 🟢 |
| **Privacy & Trackers** | Third-party trackers, consent and privacy-policy signals (KVKK/GDPR) | 🟢 |
| **JS Library Vulnerabilities** | Known CVEs in the JavaScript libraries a page loads (OSV) | 🟢 |
| **Asset Inventory** | Addresses, owning networks (ASN), certificate-transparency host names | 🟡 |
| **Security.txt** | RFC 9116 vulnerability-disclosure contact | 🟢 |
| **Exposed Files** | `.git`, `.env`, backups, phpinfo, actuator, debug consoles | 🔴 |
| **Cloud Storage** | Publicly listable S3 / GCS buckets named after the domain | 🔴 |
| **DNS Zone Transfer** | Open AXFR on the domain's nameservers | 🔴 |
| **CSP Analysis** | Whether the Content-Security-Policy really blocks script injection | 🟢 |
| **Frontend Hardening** | Third-party scripts without SRI, mixed content, forms over HTTP, tabnabbing | 🟢 |
| **Subdomain Certificates** | Expired / expiring / untrusted certificates on subdomains from CT logs | 🟡 |
| **Source Map Exposure** | Production `.map` files that hand out the original JavaScript source | 🟢 |
| **GraphQL Exposure** | GraphQL endpoints, enabled introspection, exposed GraphiQL / Playground | 🔴 |
| **Robots & Sitemap** | `robots.txt` rules pointing at admin/backup/staging areas, sitemap size | 🟢 |
| **Favicon Fingerprint** | Shodan favicon hash to find related hosts and the origin behind a CDN | 🟢 |

Plus an **Attack Path Planner** that chains findings into a logical exploit roadmap. See [`docs/Modules.md`](docs/Modules.md) for details.

### Command line and CI

```bash
pip install webanalyzer-security

webanalyzer scan example.com                      # standard preset
webanalyzer scan example.com --passive -f sarif -o out.sarif --fail-on high
webanalyzer scan -l domains.txt -f jsonl | jq .   # one JSON object per domain
webanalyzer modules                               # list the modules

# a report for your client (open it, then Save as PDF)
webanalyzer scan example.com --passive -f html -o report.html --client "Acme Corp" --author "Your Team"

# only alert on what is new since the last scan
webanalyzer scan example.com -f json -o today.json --baseline last.json --fail-on high
webanalyzer diff last.json today.json -f markdown
webanalyzer watch example.com --passive --interval 86400   # re-scan daily, notify (Slack/Telegram/webhook) on NEW findings only
```

Output as `text`, `json`, `jsonl`, **SARIF** (GitHub Code Scanning), `markdown` or a printable `html` report; exit code `1` when a finding reaches `--fail-on`, so a scan can gate a pipeline. There is also a [**GitHub Action**](https://github.com/marketplace/actions/webanalyzer-security-scan):

```yaml
- uses: frkndncr/WebAnalyzer@v3
  with:
    target: example.com
    upload-sarif: "true"     # findings appear in the repository's Security tab
    fail-on: high
```

See [docs/CI.md](docs/CI.md) for every option, exit codes and other CI systems.

### Bulk processing

For large jobs (100s–50K+ domains), WebAnalyzer ships a MySQL-backed queue with worker pools, retries and checkpoint recovery:

```bash
python domains-check.py --input domains.json --output validated.json   # pre-validate
python bulk_scan.py --load validated.json --job-name "Security Audit"   # create a job
python bulk_scan.py --job-id 1 --workers 10                             # run it
python bulk_scan.py --stats 1                                           # monitor
```

### Highlighted capabilities

- **Origin IP unmasking** — historical DNS records, subdomain leakage, and SSL SAN validation to find the real IP behind CloudFlare.
- **Secrets & JS analysis** — Shannon-entropy secret hunting with a 40+ pattern registry, plus taint tracking of `location.search`/`.hash` → `innerHTML`/`eval` DOM-XSS flows.
- **Findings you can act on** — every finding says what it means, how bad it really is (no "critical" for a missing header), how to fix it with an example, and where. Secrets are always masked.
- **Continuous monitoring** — `webanalyzer watch` re-scans on a schedule and notifies Slack/Telegram/webhooks only about *new* findings.
- **Heuristic API detection** — distinguishes real JSON/XML endpoints from HTML-in-404 noise via headers, server stack and response structure.
- **Evasion** — session/user-agent rotation, adaptive HTTP 429 backoff, and WAF-aware pacing. See [`docs/Features.md`](docs/Features.md).

---

## Architecture

```mermaid
graph LR
    subgraph Interfaces
      CLI[CLI - main.py]
      UI[React Dashboard]
    end
    API[FastAPI backend - api.py]
    ENG[Module engine + bulk processor]
    DB[(MySQL)]
    MODS[35 analysis modules]

    CLI --> ENG
    UI --> API --> ENG --> MODS
    ENG --> DB
    API --> DB
```

- **Backend:** Python 3.8+, FastAPI, a module execution framework, and an optional MySQL layer with connection pooling. Bulk mode processes 1K–50K+ domains via a job queue with retry and checkpoint recovery.
- **Frontend:** React 19 + Vite, a central API client, live polling, and hand-built SVG visualizations.
- **Storage:** MySQL is the durable source of truth; local JSON is a fallback cache.

Full details in [`docs/Architecture.md`](docs/Architecture.md).

---

## ⚖️ Legal & ethical use

WebAnalyzer includes modules capable of **active security testing** (vulnerability scanning, origin unmasking, authentication-bypass checks).

> **Only scan systems you own or are explicitly authorized to test.**

Respect rate limits and terms of service, follow responsible disclosure, and comply with the laws in your jurisdiction. Unauthorized security testing may be illegal. The authors are not liable for misuse. The public demo is provided for evaluation only — do not use it to test systems you don't own.

---

## Contributing

Contributions are welcome — issues, feature requests, and pull requests all help. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and the [issue templates](.github/ISSUE_TEMPLATE). Good places to start: a new analysis module (one file - see [Writing a module](docs/WRITING_A_MODULE.md)), dashboard improvements, or test coverage.

```bash
# Run the backend test suite
pip install pytest && pytest

# Lint the dashboard
cd dashboard && npm install && npm run lint
```

---

## Documentation

- [Architecture](docs/Architecture.md)
- [Features](docs/Features.md)
- [Modules](docs/Modules.md)
- [Advanced Content Scanner deep-dive](docs/detailed-documentation/advanced_content_scanner)
- [Changelog](CHANGELOG.md) · [Türkçe README](README.TR.md)

---

## License & author

Released under the [MIT License](LICENSE).

Built by **[Furkan Dinçer](https://github.com/frkndncr)** — [LinkedIn](https://www.linkedin.com/in/furkan-dincer/) · [Instagram](https://www.instagram.com/f3rrkan/) · hi@c4softwarestudio.com

<div align="center">

**If WebAnalyzer is useful to you, consider giving it a ⭐ — it genuinely helps.**

[![Star History Chart](https://api.star-history.com/svg?repos=frkndncr/WebAnalyzer&type=Date)](https://star-history.com/#frkndncr/WebAnalyzer&Date)

</div>
