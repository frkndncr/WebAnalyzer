from fastapi import FastAPI, BackgroundTasks, HTTPException, Request
from fastapi.responses import PlainTextResponse, JSONResponse, HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, field_validator
import ipaddress
import hmac
from starlette.middleware.base import BaseHTTPMiddleware
import time
import os
import json
import asyncio
import logging

from typing import Optional, Dict, List

# Suppress noisy WHOIS socket connection error logs in console
logging.getLogger("whois").setLevel(logging.CRITICAL)
logging.getLogger("whois.whois").setLevel(logging.CRITICAL)

import warnings
try:
    from bs4 import XMLParsedAsHTMLWarning
    warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)
except ImportError:
    pass

# WebAnalyzer dependencies
from utils.utils import save_results_to_json, validate_domain
from utils.module_wrapper import execute_modules_safely, ModuleExecutor
from utils.result_analysis import (
    summarize_security_result,
    new_vuln_stats,
    accumulate_vuln_stats,
    extract_alerts,
    sort_and_dedupe_alerts,
    domain_variants,
    latest_per_domain,
    average_score,
)
from utils import notify
from utils.version import VERSION
from utils.safety import classify_target, RateLimiter, demo_mode_enabled, normalize_target
from utils.ownership import active_modules, split_modules, is_verified
from utils.ownership import instructions as ownership_instructions

# Public-demo guardrails. Only enforced when DEMO_MODE is enabled, so
# self-hosted instances keep full capability (e.g. scanning internal networks).
_SCAN_RATE_LIMITER = RateLimiter(
    max_requests=int(os.getenv("DEMO_RATE_LIMIT", "10")),
    window_seconds=int(os.getenv("DEMO_RATE_WINDOW", "600")),
)


def _client_key(request: Request) -> str:
    """Best-effort client identifier for rate limiting (honours proxies)."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


# Who started each running scan. Kept apart from ACTIVE_SCANS, which /api/status returns to anyone.
SCAN_CLIENTS: Dict[str, dict] = {}


def client_info(request: Request) -> dict:
    """The few facts kept about who asked for a scan: IP, the proxy chain and the browser string."""
    def clean(value, limit):
        return "".join(ch for ch in (value or "") if ch.isprintable())[:limit]
    return {
        "ip": clean(_client_key(request), 64),
        "forwarded": clean(request.headers.get("x-forwarded-for"), 200),
        "agent": clean(request.headers.get("user-agent"), 120),
    }


def enforce_demo_guards(request: Request, domain: str):
    """Rate-limit and block internal scan targets when DEMO_MODE is on.

    No-op when DEMO_MODE is off.
    """
    if not demo_mode_enabled():
        return
    allowed, retry_after = _SCAN_RATE_LIMITER.check(_client_key(request))
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit reached — this is a public demo. Try again in {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )
    ok, reason = classify_target(domain)
    if not ok:
        raise HTTPException(status_code=403, detail=f"Target not allowed: {reason}")


_VERIFY_RATE_LIMITER = RateLimiter(max_requests=30, window_seconds=600)


def verification_required(domain: str, skipped=None) -> HTTPException:
    """403 telling the caller how to unlock the active modules for this domain."""
    return HTTPException(status_code=403, detail={
        "code": "verification_required",
        "message": "Active modules only run on domains whose ownership is verified.",
        "skipped": list(skipped or sorted(active_modules())),
        "verification": ownership_instructions(domain),
    })


async def plan_scan_modules(domain: str, requested):
    """Decide what a scan may run: ``(modules_to_run, skipped_active_modules)``.

    In DEMO_MODE the intrusive modules (modules registered with active=True) only run
    for a domain whose owner has published the verification TXT record; the
    passive ones are open to everyone. Outside DEMO_MODE nothing is restricted.
    Every path that starts a scan goes through here.
    """
    requested = list(requested)
    if not demo_mode_enabled():
        return requested, []
    passive, active = split_modules(requested)
    if not active:
        return requested, []
    if await asyncio.to_thread(is_verified, domain):
        return requested, []
    return passive, active


async def require_verified(domain: str):
    """Gate for endpoints that are entirely active (the content-scanner sections)."""
    if demo_mode_enabled() and not await asyncio.to_thread(is_verified, domain):
        raise verification_required(domain)

# Modules
from modules.advanced_content_scanner import AdvancedContentScanner
from modules.report_generator import generate_executive_report
from modules import registry
from modules import builtin as _builtin_modules  # noqa: F401 - registers the built-in modules
from modules.runner import run_modules

# Third-party / contributed modules (modules/plugins and WEBANALYZER_PLUGIN_DIRS).
PLUGIN_LOAD_RESULTS = registry.discover_plugins()
for _path, _error in PLUGIN_LOAD_RESULTS:
    if _error:
        logging.error("Plugin %s was not loaded: %s", os.path.basename(_path), _error)

app = FastAPI(title="WebAnalyzer API", description="FastAPI Backend for WebAnalyzer React Panel")

# Add CORS so React frontend can fetch
# --- Optional API-key authentication ---------------------------------------------
# API_KEYS: comma-separated keys. Unset = open API (self-hosted default, unchanged).
# When set, every /api/* request needs `X-API-Key: <key>` or `Authorization: Bearer <key>`.
# CORS preflight, "/" and the interactive docs stay open.
def _configured_api_keys() -> list:
    return [k.strip() for k in os.getenv("API_KEYS", "").split(",") if k.strip()]


def _key_is_valid(supplied: str, keys: list) -> bool:
    return any(hmac.compare_digest(supplied.encode(), k.encode()) for k in keys)


async def api_key_middleware(request: Request, call_next):
    keys = _configured_api_keys()
    if keys and request.method != "OPTIONS" and request.url.path.startswith("/api/"):
        supplied = request.headers.get("x-api-key", "")
        auth_header = request.headers.get("authorization", "")
        if not supplied and auth_header.lower().startswith("bearer "):
            supplied = auth_header[7:].strip()
        if not supplied or not _key_is_valid(supplied, keys):
            return JSONResponse(status_code=401, content={"detail": "Missing or invalid API key."},
                                headers={"WWW-Authenticate": "Bearer"})
    return await call_next(request)


# Added before CORS so CORS headers are also present on 401 responses.
app.add_middleware(BaseHTTPMiddleware, dispatch=api_key_middleware)

# CORS_ORIGINS: comma-separated allow-list; defaults to "*" (the API sets no cookies,
# so credentials are never enabled -- "*" together with credentials is invalid/unsafe).
_CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "*").split(",") if o.strip()] or ["*"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

# Global dictionary to track active scans
ACTIVE_SCANS = {}

# Resource limits: how many scans may run at once, and how long finished ones stay in memory.
FINISHED_SCAN_TTL = 3600


def _max_concurrent_scans() -> int:
    try:
        return max(1, int(os.getenv("MAX_CONCURRENT_SCANS", "3")))
    except ValueError:
        return 3


def _is_running(state: dict) -> bool:
    return state.get("current_module") != "Finished"


def prune_finished_scans(now: Optional[float] = None) -> None:
    """Drop finished scans that have been sitting in memory longer than FINISHED_SCAN_TTL."""
    now = now or time.time()
    for key, state in list(ACTIVE_SCANS.items()):
        if not _is_running(state) and now - state.get("finished_at", now) > FINISHED_SCAN_TTL:
            ACTIVE_SCANS.pop(key, None)


def enforce_scan_capacity(domain: str) -> None:
    """429 when the server is already running its maximum number of scans; 409 for a duplicate."""
    prune_finished_scans()
    current = ACTIVE_SCANS.get(domain)
    if current is not None and _is_running(current):
        raise HTTPException(status_code=409, detail=f"A scan of {domain} is already running.")
    running = sum(1 for st in ACTIVE_SCANS.values() if _is_running(st))
    if running >= _max_concurrent_scans():
        raise HTTPException(status_code=429, detail=f"Too many scans running ({running}). Try again shortly.",
                            headers={"Retry-After": "30"})

# Rate Limiting configuration: {ip: [timestamps]}
RATE_LIMIT_STORE = {}
RATE_LIMIT_MAX_REQUESTS = 60  # Max 60 requests per minute
RATE_LIMIT_WINDOW = 60  # 60 seconds

@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    
    if client_ip != "unknown":
        if client_ip not in RATE_LIMIT_STORE:
            RATE_LIMIT_STORE[client_ip] = []
        
        # Occasionally drop clients with no recent requests so the store can't grow forever
        if len(RATE_LIMIT_STORE) > 5000:
            for ip in [k for k, v in RATE_LIMIT_STORE.items() if not v or now - v[-1] >= RATE_LIMIT_WINDOW]:
                RATE_LIMIT_STORE.pop(ip, None)
        # Remove timestamps older than the window
        RATE_LIMIT_STORE[client_ip] = [t for t in RATE_LIMIT_STORE[client_ip] if now - t < RATE_LIMIT_WINDOW]
        
        if len(RATE_LIMIT_STORE[client_ip]) >= RATE_LIMIT_MAX_REQUESTS:
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many requests. Please slow down your requests."}
            )
        
        RATE_LIMIT_STORE[client_ip].append(now)
        
    response = await call_next(request)
    return response

def safe_domain(value: str) -> str:
    """Return ``value`` if it is a plain hostname / IP, else raise ValueError.

    Scan targets are used as directory names under ``logs/`` and as dictionary keys,
    so anything containing path separators or ``..`` must never get that far.
    """
    candidate = (value or "").strip().lower().rstrip(".")
    if validate_domain(candidate):
        return candidate
    try:
        ipaddress.ip_address(candidate)
        return candidate
    except ValueError:
        raise ValueError("Invalid domain: expected a bare hostname such as example.com")


def valid_domain_or_400(domain: str) -> str:
    try:
        return safe_domain(domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


class ScanRequest(BaseModel):
    domain: str
    modules: list[str]

    @field_validator("domain")
    @classmethod
    def _check_domain(cls, v):
        return safe_domain(v)

# Dictionary of modules manually replicated from main.py
def get_safe_wrapper(module_func):
    async def wrapper(domain):
        return module_func(domain)
    return wrapper

@app.get("/api/results/{domain}")
async def get_results(domain: str):
    """Retrieve saved JSON results for a domain (checking local disk first, then MySQL DB fallback)"""
    domain = valid_domain_or_400(domain)
    res = await asyncio.to_thread(load_results_from_file_or_db, domain)
    if res:
        return res
    raise HTTPException(status_code=404, detail="Results not found")

@app.get("/api/status/{domain}")
async def get_status(domain: str):
    """Retrieve realtime progression status of a scan (checking local disk first, then MySQL DB fallback)"""
    domain = valid_domain_or_400(domain)
    if domain in ACTIVE_SCANS:
        return ACTIVE_SCANS[domain]
    
    res = await asyncio.to_thread(load_results_from_file_or_db, domain)
    if res:
        completed_count = len([k for k, v in res.items() if isinstance(v, dict) and "error" not in v])
        return {
            "total": 16,
            "completed": completed_count or 16,
            "current_module": "Finished",
            "results": res
        }
        
    raise HTTPException(status_code=404, detail="Scan not found or not active")

@app.post("/api/scan")
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks, http_request: Request):
    """Starts a background scan and returns immediately"""
    enforce_demo_guards(http_request, request.domain)

    modules, skipped = await plan_scan_modules(request.domain, request.modules)
    if not modules:
        raise verification_required(request.domain, skipped)
    enforce_scan_capacity(request.domain)

    ACTIVE_SCANS[request.domain] = {
        "total": len(modules),
        "completed": 0,
        "current_module": "Initializing...",
        "results": {},
        "skipped": skipped,
    }
    SCAN_CLIENTS[request.domain] = client_info(http_request)
    notify.audit(request.domain, SCAN_CLIENTS[request.domain], modules)
    background_tasks.add_task(run_scan_background, request.domain, modules)

    return {
        "status": "Scan started via Background Task",
        "domain": request.domain,
        "modules": modules,
        "skipped": skipped,
        "verification": ownership_instructions(request.domain) if skipped else None,
    }


async def run_scan_background(domain: str, selected_modules: list[str], *_unused):
    """Run the selected modules in the background and persist the results."""
    executor = ModuleExecutor()
    state = ACTIVE_SCANS[domain]

    def started(name):
        state["current_module"] = name

    def finished(name, outcome):
        state["results"][name] = outcome
        state["completed"] += 1

    began = time.time()
    results = {}
    try:
        results = await run_modules(domain, selected_modules, on_start=started, on_done=finished)

        state["current_module"] = "Writing to disk & database..."
        # Save logic directly to logs/domain/results.json
        await asyncio.to_thread(save_results_to_json, domain, results)

        # Save logic directly to MySQL database as a permanent backup!
        await asyncio.to_thread(save_scan_results_to_db, domain, results)
    except Exception as exc:  # noqa: BLE001 - a crashed scan must still free its slot
        logging.exception("Scan of %s failed", domain)
        state["error"] = str(exc)
    finally:
        # Always mark the scan finished, or a crash would hold a concurrency slot forever.
        state["finished_at"] = time.time()
        state["current_module"] = "Finished"
        executor.cleanup()
    if notify.enabled():
        stats = accumulate_vuln_stats(results, new_vuln_stats())
        report = notify.scan_report(domain, SCAN_CLIENTS.pop(domain, {}), results, stats, time.time() - began)
        await asyncio.to_thread(notify.deliver, report)
    else:
        SCAN_CLIENTS.pop(domain, None)


def save_scan_results_to_db(domain: str, results: dict):
    """Saves all scan results, technologies, and vulnerabilities to the database as a backup"""
    try:
        from database.db_manager import db_manager
        
        # 1. Ensure the 'Dashboard Single Scans' job exists
        job_id = None
        jobs = db_manager.execute_query(
            "SELECT id FROM scan_jobs WHERE job_name = 'Dashboard Single Scans' LIMIT 1",
            commit=False
        )
        if jobs:
            job_id = jobs[0]['id']
        else:
            job_id = db_manager.create_scan_job("Dashboard Single Scans", 1)
            
        if not job_id:
            return
            
        # 2. Ensure the domain exists in domains table under this job
        domain_id = None
        doms = db_manager.execute_query(
            "SELECT id FROM domains WHERE job_id = %s AND domain = %s LIMIT 1",
            (job_id, domain),
            commit=False
        )
        if doms:
            domain_id = doms[0]['id']
        else:
            query = "INSERT INTO domains (job_id, domain, status, priority) VALUES (%s, %s, 'completed', 5)"
            domain_id = db_manager.execute_query(query, (job_id, domain))
            
        if not domain_id:
            return
            
        # Update domain status
        db_manager.update_domain_status(domain_id, 'completed')
        
        # 3. Save each module's result
        for module_name, module_data in results.items():
            if not module_data:
                continue
            if module_name == "scan_info":
                continue
                
            risk_level = 'low'
            score = 100
            
            if isinstance(module_data, dict):
                if "error" in module_data:
                    serialized_data = json.dumps(module_data, ensure_ascii=False)
                    query = """
                        INSERT INTO scan_results 
                        (domain_id, module_name, status, risk_level, score, execution_time, result_data, error_message, created_at)
                        VALUES (%s, %s, 'failed', 'low', 100, 1.0, %s, %s, NOW())
                        ON DUPLICATE KEY UPDATE status='failed', error_message=VALUES(error_message), updated_at=NOW()
                    """
                    db_manager.execute_query(query, (domain_id, module_name, serialized_data, str(module_data["error"])))
                    continue
                
                vulns = module_data.get("vulnerabilities", []) or module_data.get("vulnerable_subdomains", [])
                if vulns:
                    risk_level = 'high'
                    score = 40
                
                sec_score = module_data.get("security_score", None) or module_data.get("security_grade", None)
                if sec_score:
                    if isinstance(sec_score, dict) and "overall_score" in sec_score:
                        score = int(sec_score["overall_score"])
                    elif isinstance(sec_score, (int, float)):
                        score = int(sec_score)
            
            db_manager.save_scan_result(
                domain_id=domain_id,
                module_name=module_name,
                result_data=module_data,
                risk_level=risk_level,
                score=score,
                execution_time=1.5
            )
            
            try:
                db_manager.save_vulnerabilities_from_result(domain_id, module_name, module_data)
            except Exception as ve:
                logging.error(f"Error extracting vulnerabilities for DB: {ve}")
                
            if module_name == "Web Technologies" and isinstance(module_data, dict):
                try:
                    techs = []
                    for tech_cat, tech_val in module_data.items():
                        if tech_cat in ["vulnerabilities", "waf_detected", "cookies"]:
                            continue
                        if isinstance(tech_val, str) and tech_val != "Unknown":
                            techs.append({
                                'category': tech_cat,
                                'name': tech_val,
                                'version': None,
                                'confidence': 100
                            })
                    db_manager.save_technologies_bulk(domain_id, techs)
                except Exception as te:
                    logging.error(f"Error saving technologies for DB: {te}")
                    
        logging.info(f"Successfully backed up scan results for {domain} to MySQL database!")
        invalidate_db_cache()
    except Exception as e:
        logging.error(f"Database backup failed for domain {domain}: {e}")


def load_results_from_file_or_db(domain: str) -> Optional[dict]:
    """Loads results dictionary from local logs folder or falls back to MySQL database"""
    result_path = os.path.join("logs", domain, "results.json")
    if os.path.exists(result_path):
        try:
            with open(result_path, "r", encoding="utf-8") as f:
                raw_res = json.load(f)
            return raw_res.get('results', raw_res) if isinstance(raw_res, dict) else {}
        except Exception:
            pass
            
    try:
        from database.db_manager import db_manager
        variants = domain_variants(domain) or [domain]
        placeholders = ", ".join(["%s"] * len(variants))
        doms = db_manager.execute_query(
            f"SELECT id FROM domains WHERE domain IN ({placeholders}) ORDER BY id DESC LIMIT 1",
            tuple(variants),
            commit=False
        )
        if doms:
            domain_id = doms[0]['id']
            rows = db_manager.execute_query(
                "SELECT module_name, result_data FROM scan_results WHERE domain_id = %s",
                (domain_id,),
                commit=False
            )
            if rows:
                db_results = {}
                for row in rows:
                    try:
                        db_results[row['module_name']] = json.loads(row['result_data'])
                    except Exception:
                        pass
                if db_results:
                    return db_results
    except Exception as e:
        logging.error(f"Database fallback failed to load results for {domain}: {e}")
    return None


# Short-lived cache: the overview endpoints are polled and each call would
# otherwise re-read every domain's results from MySQL.
_DB_CACHE = {"ts": 0.0, "limit": 0, "rows": []}
_DB_CACHE_TTL = 30  # seconds


def invalidate_db_cache():
    """Drop cached DB rows (called after a scan is saved)."""
    _DB_CACHE["ts"] = 0.0


def load_all_results_from_db(limit_domains: int = 200):
    """Load every scanned domain's reconstructed results from the DB, newest first.

    Returns a list of (domain, scan_date_iso, results_dict), one per canonical
    host (``https://x.com/`` and ``x.com`` are the same domain; the most recent
    scan wins). Internal/private targets are hidden when DEMO_MODE is on. The DB
    is the durable source of truth; the local logs folder is ephemeral.
    """
    now = time.time()
    if (now - _DB_CACHE["ts"] < _DB_CACHE_TTL
            and _DB_CACHE["limit"] >= limit_domains):
        return list(_DB_CACHE["rows"][:limit_domains])

    out = []
    try:
        from database.db_manager import db_manager
        doms = db_manager.execute_query(
            """SELECT d.id, d.domain,
                      COALESCE(d.scanned_at, d.updated_at, d.created_at) AS scan_date
               FROM domains d
               ORDER BY COALESCE(d.scanned_at, d.updated_at, d.created_at) DESC""",
            commit=False
        )
        if not doms:
            return out
        hide_internal = demo_mode_enabled()
        for d in latest_per_domain(doms):
            name = d['name']
            if hide_internal and not classify_target(name, resolve=False)[0]:
                continue
            rows = db_manager.execute_query(
                "SELECT module_name, result_data FROM scan_results WHERE domain_id = %s",
                (d['id'],),
                commit=False
            )
            results = {}
            for row in (rows or []):
                try:
                    rd = row['result_data']
                    results[row['module_name']] = rd if isinstance(rd, (dict, list)) else json.loads(rd)
                except Exception:
                    pass
            scan_date = d.get('scan_date')
            scan_date_iso = scan_date.isoformat() if hasattr(scan_date, 'isoformat') else (str(scan_date) if scan_date else None)
            out.append((name, scan_date_iso, results))
            if len(out) >= limit_domains:
                break
        _DB_CACHE.update(ts=now, limit=limit_domains, rows=list(out))
    except Exception as e:
        logging.error(f"Failed to load all results from DB: {e}")
    return out


# ─── Advanced Content Scanner per-section scanning ───

class ACSSectionRequest(BaseModel):
    domain: str
    section: str

    @field_validator("domain")
    @classmethod
    def _check_domain(cls, v):
        return safe_domain(v)

class ACSAllRequest(BaseModel):
    domain: str

    @field_validator("domain")
    @classmethod
    def _check_domain(cls, v):
        return safe_domain(v)

ACS_SECTION_TASKS = {}

@app.post("/api/scan/section")
async def scan_acs_section(request: ACSSectionRequest, background_tasks: BackgroundTasks, http_request: Request):
    """Run a single ACS section for a domain"""
    enforce_demo_guards(http_request, request.domain)
    await require_verified(request.domain)
    task_key = f"{request.domain}::{request.section}"
    ACS_SECTION_TASKS[task_key] = {"status": "running", "result": None, "error": None}
    background_tasks.add_task(_run_acs_section, request.domain, request.section, task_key)
    return {"status": "started", "section": request.section}

@app.get("/api/scan/section/status")
async def acs_section_status(domain: str, section: str):
    """Check status of a single ACS section scan"""
    domain = valid_domain_or_400(domain)
    task_key = f"{domain}::{section}"
    if task_key in ACS_SECTION_TASKS:
        return ACS_SECTION_TASKS[task_key]
    raise HTTPException(status_code=404, detail="Section task not found")

@app.post("/api/scan/acs-all")
async def scan_acs_all(request: ACSAllRequest, background_tasks: BackgroundTasks, http_request: Request):
    """Run the full Advanced Content Scanner"""
    enforce_demo_guards(http_request, request.domain)
    await require_verified(request.domain)
    task_key = f"{request.domain}::acs_full"
    ACS_SECTION_TASKS[task_key] = {"status": "running", "result": None, "error": None}
    background_tasks.add_task(_run_acs_full, request.domain, task_key)
    return {"status": "started", "domain": request.domain}

@app.get("/api/scan/acs-all/status")
async def acs_all_status(domain: str):
    """Check full ACS scan status"""
    domain = valid_domain_or_400(domain)
    task_key = f"{domain}::acs_full"
    if task_key in ACS_SECTION_TASKS:
        return ACS_SECTION_TASKS[task_key]
    raise HTTPException(status_code=404, detail="ACS scan not found")

def _run_acs_section(domain: str, section: str, task_key: str):
    """Background: run a single ACS conceptual section"""
    try:
        scanner = AdvancedContentScanner(domain)
        # Map section IDs to scanner methods
        section_map = {
            "overview": lambda s: {"version": s.VERSION, "domain": s.domain, "status": "ready"},
            "data_classes": lambda s: {"classes": ["SecretFinding", "JSVulnFinding", "SSRFVulnFinding", "ActiveVulnFinding", "SecurityHeaderFinding", "ExposedEndpoint"], "status": "inspected"},
            "pattern_registry": lambda s: {"secret_patterns": len(s.patterns.SECRETS), "js_categories": len(s.patterns.JS_SECURITY), "ssrf_params": len(s.patterns.SSRF_PARAMS), "sensitive_paths": len(s.patterns.SENSITIVE_PATHS), "status": "loaded"},
            "crawl_engine": lambda s: _run_crawl(s),
            "secret_scanner": lambda s: {"secrets": s.findings.get("secrets", []), "total": len(s.findings.get("secrets", [])), "status": "scanned"},
            "js_analysis": lambda s: {"js_vulnerabilities": s.findings.get("js_vulnerabilities", []), "total": len(s.findings.get("js_vulnerabilities", [])), "status": "analyzed"},
            "ssrf_detection": lambda s: {"ssrf_vulnerabilities": s.findings.get("ssrf_vulnerabilities", []), "total": len(s.findings.get("ssrf_vulnerabilities", [])), "status": "probed"},
            "active_testing": lambda s: _run_active(s),
            "headless_browser": lambda s: _run_headless(s),
            "exploit_chains": lambda s: _run_chains(s),
            "waf_detection": lambda s: _run_waf(s),
            "utilities": lambda s: {"helpers": ["_entropy", "_mask", "_shash", "_fp_value", "_fp_context", "_sev_passes", "_is_new", "_next_id", "_risk_score"], "status": "ready"},
            "main_flow": lambda s: _run_full_flow(s),
        }
        
        if section in section_map:
            result = section_map[section](scanner)
            ACS_SECTION_TASKS[task_key] = {"status": "completed", "result": result, "error": None}
        else:
            ACS_SECTION_TASKS[task_key] = {"status": "error", "result": None, "error": f"Unknown section: {section}"}
    except Exception as e:
        ACS_SECTION_TASKS[task_key] = {"status": "error", "result": None, "error": str(e)}


def _run_crawl(scanner):
    duration = scanner.crawl_website()
    return {
        "urls_crawled": len(scanner.visited_urls),
        "js_files": len(scanner.js_files),
        "api_endpoints": len(scanner.api_endpoints),
        "secrets": len(scanner.findings.get("secrets", [])),
        "js_vulnerabilities": len(scanner.findings.get("js_vulnerabilities", [])),
        "security_headers": len(scanner.findings.get("security_headers", [])),
        "duration": duration,
        "status": "crawled",
    }

def _run_active(scanner):
    scanner.crawl_website()
    if hasattr(scanner, '_scan_sensitive_paths'):
        scanner._scan_sensitive_paths()
    if hasattr(scanner, '_test_cors'):
        scanner._test_cors()
    if hasattr(scanner, '_test_auth_bypass'):
        scanner._test_auth_bypass()
    return {
        "active_vulnerabilities": [f.__dict__ if hasattr(f, '__dict__') else f for f in scanner.findings.get("active_vulnerabilities", [])],
        "exposed_endpoints": [f.__dict__ if hasattr(f, '__dict__') else f for f in scanner.findings.get("exposed_endpoints", [])],
        "total_active": len(scanner.findings.get("active_vulnerabilities", [])),
        "total_exposed": len(scanner.findings.get("exposed_endpoints", [])),
        "status": "tested",
    }

def _run_headless(scanner):
    scanner.crawl_website()
    if hasattr(scanner, '_run_headless_scan'):
        scanner._run_headless_scan()
    return {
        "dynamic_routes": list(getattr(scanner, '_dynamic_routes', set())),
        "status": "scanned",
    }

def _run_chains(scanner):
    scanner.crawl_website()
    if hasattr(scanner, '_build_exploit_chains'):
        scanner._build_exploit_chains()
    return {
        "exploit_chains": scanner.findings.get("exploit_chains", []),
        "total": len(scanner.findings.get("exploit_chains", [])),
        "status": "built",
    }

def _run_waf(scanner):
    # Must crawl first — WAF headers are often only on internal pages, not the base URL
    scanner.crawl_website()
    waf = getattr(scanner, '_detected_waf', None)
    blocked = getattr(scanner, '_waf_triggered_count', 0) > 0
    return {
        "detected_waf": waf or "Not Detected",
        "is_blocked": blocked,
        "rate_limit": scanner.rate_limit,
        "pages_scanned": len(scanner.visited_urls),
        "status": "detected",
    }

def _run_full_flow(scanner):
    results = scanner.run()
    return results

def _run_acs_full(domain: str, task_key: str):
    """Background: run the entire ACS pipeline"""
    try:
        scanner = AdvancedContentScanner(domain)
        results = scanner.run()
        ACS_SECTION_TASKS[task_key] = {"status": "completed", "result": results, "error": None}
    except Exception as e:
        ACS_SECTION_TASKS[task_key] = {"status": "error", "result": None, "error": str(e)}

@app.get("/api/recent-scans")
async def get_recent_scans():
    """Retrieve recently scanned domains with their summary.

    Reads from the durable database first; only falls back to the (ephemeral)
    local logs folder when the DB has no data or is unreachable.
    """
    from datetime import datetime

    # ── Primary: database ──
    db_rows = await asyncio.to_thread(load_all_results_from_db, limit_domains=50)
    if db_rows:
        scans = []
        for domain, scan_date, res in db_rows:
            score, grade, vuln_count = summarize_security_result(res)
            scans.append({
                "domain": domain,
                "scan_date": scan_date,
                "score": score,
                "grade": grade,
                "vulnerabilities": vuln_count
            })
        return scans[:20]

    # ── Fallback: local logs (ephemeral) ──
    scans = []
    logs_dir = "logs"
    if os.path.exists(logs_dir):
        for domain in os.listdir(logs_dir):
            domain_path = os.path.join(logs_dir, domain)
            if os.path.isdir(domain_path):
                result_file = os.path.join(domain_path, "results.json")
                if os.path.exists(result_file):
                    try:
                        mtime = os.path.getmtime(result_file)
                        scan_date = datetime.fromtimestamp(mtime).isoformat()
                        
                        with open(result_file, "r", encoding="utf-8") as f:
                            raw_res = json.load(f)
                        res = raw_res.get("results", raw_res) if isinstance(raw_res, dict) else {}
                        score, grade, vuln_count = summarize_security_result(res)

                        scans.append({
                            "domain": domain,
                            "scan_date": scan_date,
                            "score": score,
                            "grade": grade,
                            "vulnerabilities": vuln_count
                        })
                    except Exception:
                        pass
    scans.sort(key=lambda x: x["scan_date"], reverse=True)
    return scans[:20]

@app.get("/api/stats")
async def get_global_stats():
    """Global statistics computed from the stored scans (DB first, logs fallback)."""
    try:
        from database.db_manager import db_manager
        # Raises (or returns nothing) when the database is offline.
        jobs = await asyncio.to_thread(db_manager.execute_query, "SELECT COUNT(*) AS c FROM scan_jobs", commit=False)
        if not jobs:
            raise RuntimeError("database unavailable")

        rows = await asyncio.to_thread(load_all_results_from_db, limit_domains=500)
        vuln = new_vuln_stats()
        scores = []
        for _domain, _date, res in rows:
            accumulate_vuln_stats(res, vuln)
            scores.append(summarize_security_result(res)[0])

        return {
            "source": "database",
            "total_jobs": jobs[0]["c"],
            "total_domains": len(rows),
            "total_vulnerabilities": vuln["total"],
            "average_score": average_score(scores),
            "status": "connected"
        }
    except Exception:
        total_scans = 0
        logs_dir = "logs"
        if os.path.exists(logs_dir):
            total_scans = len([d for d in os.listdir(logs_dir) if os.path.isdir(os.path.join(logs_dir, d))])
        return {
            "source": "logs",
            "total_jobs": 0,
            "total_domains": total_scans,
            "total_vulnerabilities": 0,
            "average_score": None,
            "status": "standalone",
            "note": "DB connection offline, showing local logs cache"
        }


@app.get('/api/threat-intel/{domain}')
async def get_threat_intel(domain: str, background_tasks: BackgroundTasks, http_request: Request,
        force: bool = False, scan: bool = False):
    """Extract comprehensive threat intelligence from all scan modules"""
    domain = valid_domain_or_400(domain)
    result_path = os.path.join('logs', domain, 'results.json')
    intel = {
        'domain': domain,
        'mitre_techniques': [],
        'iocs': [],
        'cves': [],
        'risk_score': 0,
        'security_grade': None,
        'attack_surface': 0,
        'vuln_density': 0,
        'exposure_level': 0,
        'scan_date': None,
        'has_data': False,
        'attack_path': {'graph': {'nodes': [], 'edges': []}, 'exploit_chains': []},
        'archive_secrets': [],
        'is_scanning': False,
        'scan_progress': None,
    }

    res = None
    if not force:
        res = await asyncio.to_thread(load_results_from_file_or_db, domain)

    should_trigger = not res

    if should_trigger:
        if domain in ACTIVE_SCANS:
            if ACTIVE_SCANS[domain].get('current_module') == 'Finished':
                ACTIVE_SCANS.pop(domain, None)
            else:
                intel['is_scanning'] = True
                intel['scan_progress'] = {
                    'total': ACTIVE_SCANS[domain].get('total', 16),
                    'completed': ACTIVE_SCANS[domain].get('completed', 0),
                    'current_module': ACTIVE_SCANS[domain].get('current_module', 'Initializing...')
                }
                return intel

        # Reading must never start a scan: that was a side effect of GET that
        # also bypassed the demo guards. Scans start via POST /api/scan, or
        # here only when the caller explicitly asks (?scan=true / ?force=true).
        if not (scan or force):
            return intel
        enforce_demo_guards(http_request, domain)
        if os.path.exists(result_path):
            try:
                os.remove(result_path)
            except Exception:
                pass

        if domain not in ACTIVE_SCANS:
            modules_list, skipped = await plan_scan_modules(domain, registry.names())
            ACTIVE_SCANS[domain] = {
                "total": len(modules_list),
                "completed": 0,
                "current_module": "Initializing Auto Scan...",
                "results": {},
                "skipped": skipped
            }
            background_tasks.add_task(run_scan_background, domain, modules_list)
            intel['is_scanning'] = True
            intel['scan_progress'] = {
                'total': len(modules_list),
                'completed': 0,
                'current_module': 'Initializing Auto Scan...'
            }
        return intel

    try:
        from datetime import datetime
        intel['scan_date'] = datetime.now().isoformat()
    except Exception:
        pass

    if not res:
        res = {}
    intel['has_data'] = True

    # ── Security Analysis → CVEs + risk score ──
    sec = res.get('Security Analysis', {})
    if isinstance(sec, dict):
        score_val = sec.get('security_score', 0)
        if isinstance(score_val, dict):
            intel['risk_score'] = score_val.get('overall_score', 0)
            intel['security_grade'] = score_val.get('grade', None)
        else:
            intel['risk_score'] = score_val
            intel['security_grade'] = sec.get('security_grade', None)
        vulns = sec.get('vulnerabilities', [])
        if isinstance(vulns, list):
            for v in vulns:
                if isinstance(v, dict):
                    sev = (v.get('severity', 'Medium') or 'Medium').upper()
                    intel['cves'].append({
                        'id': v.get('type', v.get('title', 'Unknown')),
                        'severity': sev,
                        'cvss': 9.5 if sev == 'CRITICAL' else 7.5 if sev == 'HIGH' else 5.0 if sev == 'MEDIUM' else 2.5,
                        'description': v.get('description', v.get('detail', '')),
                        'status': 'Detected',
                    })

    # ── Advanced Content Scan → more CVEs + IOCs ──
    acs = res.get('Advanced Content Scan', {})
    if isinstance(acs, dict):
        for key in ['secrets', 'js_vulnerabilities', 'active_vulnerabilities', 'ssrf_vulnerabilities']:
            findings = acs.get(key, [])
            if isinstance(findings, list):
                for f in findings:
                    if isinstance(f, dict):
                        sev = (f.get('severity', 'Medium') or 'Medium').upper()
                        intel['cves'].append({
                            'id': f.get('type', f.get('vuln_type', key.replace('_', ' ').title())),
                            'severity': sev,
                            'cvss': 9.5 if sev == 'CRITICAL' else 7.5 if sev == 'HIGH' else 5.0 if sev == 'MEDIUM' else 2.5,
                            'description': f.get('description', f.get('value', '')),
                            'status': 'Confirmed' if f.get('confirmed') else 'Detected',
                        })
                        # Extract IOCs from findings
                        url = f.get('source_url', f.get('url', ''))
                        if url:
                            intel['iocs'].append({
                                'type': 'URL',
                                'value': url[:80],
                                'confidence': 85 if sev in ('CRITICAL', 'HIGH') else 60,
                                'firstSeen': intel['scan_date'] or '',
                                'source': 'WebAnalyzer ACS',
                            })
        # Exposed endpoints as IOCs
        for ep in acs.get('exposed_endpoints', []):
            if isinstance(ep, dict):
                intel['iocs'].append({
                    'type': 'URL',
                    'value': ep.get('url', ep.get('path', ''))[:80],
                    'confidence': 90,
                    'firstSeen': intel['scan_date'] or '',
                    'source': 'Sensitive Path Scanner',
                })

    # ── Nmap → IOCs (open ports / IPs) ──
    nmap = res.get('Nmap Zero Day Scan', {})
    if isinstance(nmap, dict):
        for port_info in nmap.get('open_ports', nmap.get('ports', [])):
            if isinstance(port_info, dict):
                ip = port_info.get('ip', port_info.get('host', ''))
                if ip:
                    intel['iocs'].append({
                        'type': 'IP Address',
                        'value': f"{ip}:{port_info.get('port', '?')}",
                        'confidence': 95,
                        'firstSeen': intel['scan_date'] or '',
                        'source': 'Nmap Port Scanner',
                    })

    # ── Contact Spy → email IOCs ──
    contact = res.get('Contact Spy', {})
    if isinstance(contact, dict):
        for email in contact.get('emails', []):
            if isinstance(email, str):
                intel['iocs'].append({'type': 'Email', 'value': email, 'confidence': 70, 'firstSeen': intel['scan_date'] or '', 'source': 'Contact Spy'})

    # ── Subdomain Takeover → IOCs ──
    takeover = res.get('Subdomain Takeover', {})
    if isinstance(takeover, dict):
        for sub in takeover.get('vulnerable_subdomains', takeover.get('results', [])):
            if isinstance(sub, dict):
                intel['iocs'].append({
                    'type': 'Domain',
                    'value': sub.get('subdomain', sub.get('domain', '')),
                    'confidence': 95,
                    'firstSeen': intel['scan_date'] or '',
                    'source': 'Subdomain Takeover',
                })

    # ── Web Archive Spy → historical secrets ──
    archive = res.get('Web Archive Spy', {})
    if isinstance(archive, dict) and 'secrets' in archive:
        intel['archive_secrets'] = archive['secrets']
        # Also expose found secrets as CVEs / findings
        for sec_item in archive['secrets']:
            intel['cves'].append({
                'id': sec_item.get('type', 'Historical Leak'),
                'severity': sec_item.get('severity', 'High').upper(),
                'cvss': 8.5,
                'description': f"Exposed credentials found in archive of {sec_item.get('file_url', '')} (Value: {sec_item.get('value', '')})",
                'status': 'Historical Cache',
            })

    # ── Attack Path Planner → exploit graph and chains ──
    path_plan = res.get('Attack Path Planner', {})
    if isinstance(path_plan, dict):
        if 'graph' in path_plan:
            intel['attack_path']['graph'] = path_plan['graph']
        if 'exploit_chains' in path_plan:
            intel['attack_path']['exploit_chains'] = path_plan['exploit_chains']

    # ── MITRE ATT&CK Mapping ──
    mitre_map = {
        'TA0043': {'name': 'Reconnaissance', 'detected': 0},
        'TA0042': {'name': 'Resource Development', 'detected': 0},
        'TA0001': {'name': 'Initial Access', 'detected': 0},
        'TA0002': {'name': 'Execution', 'detected': 0},
        'TA0003': {'name': 'Persistence', 'detected': 0},
        'TA0004': {'name': 'Privilege Escalation', 'detected': 0},
        'TA0005': {'name': 'Defense Evasion', 'detected': 0},
        'TA0006': {'name': 'Credential Access', 'detected': 0},
        'TA0007': {'name': 'Discovery', 'detected': 0},
        'TA0008': {'name': 'Lateral Movement', 'detected': 0},
        'TA0009': {'name': 'Collection', 'detected': 0},
        'TA0010': {'name': 'Exfiltration', 'detected': 0},
        'TA0040': {'name': 'Impact', 'detected': 0},
    }
    # Map findings to MITRE
    for cve in intel['cves']:
        cid = (cve.get('id', '') or '').lower()
        if any(k in cid for k in ['xss', 'injection', 'rce', 'command']):
            mitre_map['TA0002']['detected'] += 1
        if any(k in cid for k in ['auth', 'bypass', 'credential', 'password', 'secret', 'api_key', 'token']):
            mitre_map['TA0006']['detected'] += 1
        if any(k in cid for k in ['ssrf', 'redirect', 'cors']):
            mitre_map['TA0001']['detected'] += 1
        if any(k in cid for k in ['header', 'csp', 'hsts', 'clickjack']):
            mitre_map['TA0005']['detected'] += 1
        if any(k in cid for k in ['disclosure', 'exposed', 'leak', 'information']):
            mitre_map['TA0009']['detected'] += 1
        if any(k in cid for k in ['sqli', 'sql']):
            mitre_map['TA0001']['detected'] += 1
            mitre_map['TA0009']['detected'] += 1

    # Discovery gets a count from recon modules
    if res.get('DNS Records'):
        mitre_map['TA0043']['detected'] += 1
    if res.get('Subdomain Discovery'):
        mitre_map['TA0043']['detected'] += 1
        mitre_map['TA0007']['detected'] += 1
    if res.get('Nmap Zero Day Scan'):
        mitre_map['TA0043']['detected'] += 1
        mitre_map['TA0007']['detected'] += 1
    if res.get('Web Technologies'):
        mitre_map['TA0043']['detected'] += 1

    intel['mitre_techniques'] = [{'id': k, **v} for k, v in mitre_map.items()]

    # ── Composite scores ──
    total_vulns = len(intel['cves'])
    intel['attack_surface'] = min(10, round(len(intel['iocs']) * 0.8, 1))
    intel['vuln_density'] = min(10, round(total_vulns * 1.2, 1))
    intel['exposure_level'] = min(10, round(intel['risk_score'] * 1.0, 1)) if intel['risk_score'] else 0

    # Deduplicate IOCs by value
    seen = set()
    unique_iocs = []
    for ioc in intel['iocs']:
        if ioc['value'] not in seen:
            seen.add(ioc['value'])
            unique_iocs.append(ioc)
    intel['iocs'] = unique_iocs[:50]  # limit to 50

    return intel


@app.get('/api/network-map/{domain}')
async def get_network_map(domain: str, background_tasks: BackgroundTasks, http_request: Request,
        force: bool = False, scan: bool = False):
    """Retrieve comprehensive network topology data for a domain"""
    domain = valid_domain_or_400(domain)
    result_path = os.path.join('logs', domain, 'results.json')
    network = {
        'domain': domain,
        'dns_records': {},
        'subdomains': [],
        'technologies': {},
        'ports': [],
        'domain_info': {},
        'ssl_info': {},
        'subdomain_takeover': [],
        'has_data': False,
        'phishing_domains': [],
        'associated_sans': [],
        'is_scanning': False,
        'scan_progress': None,
    }

    res = None
    if not force:
        res = await asyncio.to_thread(load_results_from_file_or_db, domain)

    should_trigger = not res

    if should_trigger:
        if domain in ACTIVE_SCANS:
            if ACTIVE_SCANS[domain].get('current_module') == 'Finished':
                ACTIVE_SCANS.pop(domain, None)
            else:
                network['is_scanning'] = True
                network['scan_progress'] = {
                    'total': ACTIVE_SCANS[domain].get('total', 16),
                    'completed': ACTIVE_SCANS[domain].get('completed', 0),
                    'current_module': ACTIVE_SCANS[domain].get('current_module', 'Initializing...')
                }
                return network

        # Reading must never start a scan: that was a side effect of GET that
        # also bypassed the demo guards. Scans start via POST /api/scan, or
        # here only when the caller explicitly asks (?scan=true / ?force=true).
        if not (scan or force):
            return network
        enforce_demo_guards(http_request, domain)
        if os.path.exists(result_path):
            try:
                os.remove(result_path)
            except Exception:
                pass

        if domain not in ACTIVE_SCANS:
            modules_list, skipped = await plan_scan_modules(domain, registry.names())
            ACTIVE_SCANS[domain] = {
                "total": len(modules_list),
                "completed": 0,
                "current_module": "Initializing Auto Scan...",
                "results": {},
                "skipped": skipped
            }
            background_tasks.add_task(run_scan_background, domain, modules_list)
            network['is_scanning'] = True
            network['scan_progress'] = {
                'total': len(modules_list),
                'completed': 0,
                'current_module': 'Initializing Auto Scan...'
            }
        return network

    if not res:
        res = {}
    network['has_data'] = True

    # ── DNS Records ──
    dns = res.get('DNS Records', {})
    if isinstance(dns, dict):
        network['dns_records'] = dns

    # ── Subdomains ──
    subs = res.get('Subdomain Discovery', [])
    if isinstance(subs, list):
        network['subdomains'] = [s if isinstance(s, str) else s.get('subdomain', s.get('domain', str(s))) for s in subs]
    elif isinstance(subs, dict):
        network['subdomains'] = subs.get('subdomains', subs.get('results', []))

    # ── Subdomain Takeover ──
    takeover = res.get('Subdomain Takeover', {})
    if isinstance(takeover, dict):
        network['subdomain_takeover'] = takeover.get('vulnerable_subdomains', takeover.get('results', []))
    elif isinstance(takeover, list):
        network['subdomain_takeover'] = takeover

    # ── Technologies (categorized) ──
    tech = res.get('Web Technologies', {})
    if isinstance(tech, dict):
        network['technologies'] = tech
    elif isinstance(tech, list):
        network['technologies'] = {'detected': tech}

    # ── Port Scan (Nmap) ──
    nmap = res.get('Nmap Zero Day Scan', {})
    if isinstance(nmap, dict):
        network['ports'] = nmap.get('open_ports', nmap.get('ports', nmap.get('results', [])))
        if not isinstance(network['ports'], list):
            network['ports'] = []

    # ── Domain Info ──
    dinfo = res.get('Domain Information', {})
    if isinstance(dinfo, dict):
        network['domain_info'] = dinfo

    # ── SSL / Security headers ──
    sec = res.get('Security Analysis', {})
    if isinstance(sec, dict):
        ssl_data = {}
        for v in sec.get('vulnerabilities', sec.get('findings', [])):
            if isinstance(v, dict):
                vtype = (v.get('type', '') or '').lower()
                if 'ssl' in vtype or 'tls' in vtype or 'certificate' in vtype or 'https' in vtype:
                    ssl_data['issues'] = ssl_data.get('issues', [])
                    ssl_data['issues'].append(v.get('description', v.get('detail', '')))
        network['ssl_info'] = ssl_data

    # ── Phishing Domain Protection → typosquatted domains ──
    phish = res.get('Phishing Domain Protection', {})
    if isinstance(phish, dict) and 'phishing_domains' in phish:
        network['phishing_domains'] = phish['phishing_domains']

    # ── SSL SAN Association → associated certificate hostnames ──
    ssl_assoc = res.get('SSL SAN Association', {})
    if isinstance(ssl_assoc, dict) and 'associated_domains' in ssl_assoc:
        network['associated_sans'] = ssl_assoc['associated_domains']

    return network


@app.get('/api/vulnerability-stats')
async def get_vulnerability_stats():
    """Aggregate vulnerability severity statistics across all scans.

    Reads from the durable database first, falling back to local logs.
    """
    stats = new_vuln_stats()

    # ── Primary: database ──
    db_rows = await asyncio.to_thread(load_all_results_from_db, limit_domains=200)
    if db_rows:
        for _domain, _scan_date, res in db_rows:
            accumulate_vuln_stats(res, stats)
        return stats

    # ── Fallback: local logs (ephemeral) ──
    logs_dir = 'logs'
    if os.path.exists(logs_dir):
        for domain in os.listdir(logs_dir):
            result_file = os.path.join(logs_dir, domain, 'results.json')
            if os.path.exists(result_file):
                try:
                    with open(result_file, 'r', encoding='utf-8') as f:
                        raw_res = json.load(f)
                    res = raw_res.get('results', raw_res) if isinstance(raw_res, dict) else {}
                    accumulate_vuln_stats(res, stats)
                except Exception:
                    pass
    return stats


@app.get('/api/active-scans')
async def get_active_scans():
    """Get detailed list of active scans"""
    res = []
    for domain, info in list(ACTIVE_SCANS.items()):
        current = info.get("current_module", "Scanning...")
        if current != "Finished":
            res.append({
                "domain": domain,
                "total": info.get("total", 16),
                "completed": info.get("completed", 0),
                "current_module": current
            })
    return res


@app.get('/api/recent-alerts')
async def get_recent_alerts():
    """Retrieve vulnerabilities parsed from all scanned targets.

    Reads from the durable database first, falling back to local logs.
    """
    alerts = []

    # ── Primary: database ──
    db_rows = await asyncio.to_thread(load_all_results_from_db, limit_domains=200)
    if db_rows:
        for domain, _scan_date, res in db_rows:
            alerts.extend(extract_alerts(domain, res))
    else:
        # ── Fallback: local logs (ephemeral) ──
        logs_dir = "logs"
        if os.path.exists(logs_dir):
            for domain in os.listdir(logs_dir):
                result_file = os.path.join(logs_dir, domain, "results.json")
                if os.path.exists(result_file):
                    try:
                        with open(result_file, "r", encoding="utf-8") as f:
                            raw_res = json.load(f)
                        res = raw_res.get("results", raw_res) if isinstance(raw_res, dict) else {}
                        alerts.extend(extract_alerts(domain, res))
                    except Exception:
                        pass

    return sort_and_dedupe_alerts(alerts, limit=15)


@app.get("/api/modules")
async def list_modules():
    """The analysis modules (built-in and plugins) and the scan presets."""
    from modules.builtin import PRESETS
    available = set(registry.names())
    presets = {key: [n for n in names if n in available] for key, names in PRESETS.items()}
    presets["full"] = list(registry.names())
    return {"modules": registry.catalogue(), "presets": presets}


@app.get("/api/verify/{domain}")
async def verify_domain(domain: str, http_request: Request):
    """Has the owner of ``domain`` published the verification TXT record?

    Also returns the record to publish. Only DNS is queried; nothing is fetched
    from the domain itself.
    """
    domain = valid_domain_or_400(domain)
    host = normalize_target(domain)
    if not host:
        raise HTTPException(status_code=400, detail="Enter a valid domain")
    if demo_mode_enabled():
        allowed, retry_after = _VERIFY_RATE_LIMITER.check(_client_key(http_request))
        if not allowed:
            raise HTTPException(status_code=429, detail=f"Too many checks — try again in {retry_after}s.",
                                headers={"Retry-After": str(retry_after)})
        ok, reason = classify_target(host, resolve=False)
        if not ok:
            raise HTTPException(status_code=403, detail=f"Target not allowed: {reason}")
    verified = await asyncio.to_thread(is_verified, host)
    return {
        **ownership_instructions(host),
        "verified": verified,
        "required": demo_mode_enabled(),
        "active_modules": sorted(active_modules()),
    }


@app.get('/api/system-health')
async def get_system_health():
    """Return current system health and runtime info"""
    import platform
    import sys
    try:
        from database.db_manager import db_manager
        database = await asyncio.to_thread(db_manager.status)
    except Exception:
        database = {'connected': False, 'error': 'unavailable', 'retry_in': 0}
    return {
        'api_status': 'online',
        'database': database,
        'demo_mode': demo_mode_enabled(),
        'python_version': sys.version.split()[0],
        'platform': platform.system(),
        'active_scans': len(ACTIVE_SCANS),
        'pending_tasks': len(ACS_SECTION_TASKS),
        'version': VERSION
    }


@app.get('/api/report/{domain}')
@app.get('/api/export/{domain}/{fmt}')
async def export_results(domain: str, fmt: str = 'html', client: str = '', author: str = '', title: str = ''):
    """Export scan results in JSON, CSV, or executive HTML/PDF report format with database fallback"""
    domain = valid_domain_or_400(domain)
    fmt_lower = fmt.lower()
    data = await asyncio.to_thread(load_results_from_file_or_db, domain)
    if not data:
        raise HTTPException(status_code=404, detail=f'No scan results found for {domain}')
        
    if fmt_lower == 'json':
        return data
    elif fmt_lower == 'csv':
        lines = ['Module,Status,Findings']
        for module, result in data.items():
            count = len(result) if isinstance(result, list) else (
                len(result.get('vulnerabilities', [])) if isinstance(result, dict) and 'vulnerabilities' in result else 1
            )
            lines.append(f'{module},completed,{count}')
        return PlainTextResponse(content='\n'.join(lines), media_type='text/csv')
    elif fmt_lower in ['html', 'pdf', 'report']:
        report_html = generate_executive_report(domain, data, client=client, author=author, title=title)
        return HTMLResponse(content=report_html, media_type='text/html')
    else:
        raise HTTPException(status_code=400, detail=f'Unsupported format: {fmt}. Supported: json, csv, html, pdf')


@app.get("/")
async def root():
    return {
        "status": "online",
        "name": "WebAnalyzer API",
        "version": VERSION,
        "docs_url": "/docs"
    }
