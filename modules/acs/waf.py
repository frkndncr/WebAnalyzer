"""WAF fingerprinting and block detection used to pace the Advanced Content Scanner."""
from __future__ import annotations

from typing import Dict, List, Optional

import requests


# ═══════════════════════════════════════════════════════════════════════════
#  WAF DETECTOR  (L5)
# ═══════════════════════════════════════════════════════════════════════════

class WAFDetector:
    """Detects WAF presence and adjusts scan strategy accordingly."""

    WAF_SIGNATURES: Dict[str, List[str]] = {
        "Cloudflare":   ["cf-ray", "cloudflare", "__cfduid", "cf_clearance"],
        "Akamai":       ["akamai", "akamaighost", "x-akamai"],
        "Imperva":      ["x-iinfo", "x-cdn", "incap_ses", "visid_incap"],
        "AWS WAF":      ["x-amzn-requestid", "x-amz-cf-id"],
        "Sucuri":       ["x-sucuri-id", "x-sucuri-cache"],
        "F5 BIG-IP":    ["bigipserver", "f5-bigip"],
        "Barracuda":    ["barra_counter_session"],
        "Fortinet":     ["fortigate", "fortiweb"],
        "ModSecurity":  ["mod_security", "modsecurity"],
    }

    def detect(self, resp: requests.Response) -> Optional[str]:
        if not resp:
            return None
        headers_str = str(resp.headers).lower()
        body_str    = resp.text[:2000].lower() if resp.text else ""
        combined    = headers_str + body_str
        for waf, sigs in self.WAF_SIGNATURES.items():
            if any(sig.lower() in combined for sig in sigs):
                return waf
        return None

    def is_blocked(self, resp: requests.Response) -> bool:
        if not resp:
            return True
        if resp.status_code in (403, 406, 429, 503):
            blocked_phrases = ["blocked", "forbidden", "access denied",
                               "security", "firewall", "rate limit"]
            body = resp.text[:1000].lower() if resp.text else ""
            return any(p in body for p in blocked_phrases)
        return False
