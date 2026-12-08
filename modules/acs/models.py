"""Finding records produced by the Advanced Content Scanner."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import List


# ═══════════════════════════════════════════════════════════════════════════
#  DATA CLASSES
# ═══════════════════════════════════════════════════════════════════════════

@dataclass
class SecretFinding:
    id: int
    type: str
    source_url: str
    line: int
    masked_value: str
    raw_length: int
    entropy: float
    context: str
    severity: str
    confidence: str
    risk_score: float
    recommendation: str
    hash: str = ""

    def __post_init__(self):
        if not self.hash:
            self.hash = hashlib.sha256(
                f"{self.type}:{self.source_url}:{self.masked_value}".encode()
            ).hexdigest()[:16]


@dataclass
class JSVulnFinding:
    id: int
    type: str
    source_url: str
    line: int
    matched_code: str
    code_context: str
    taint_chain: List[str]
    severity: str
    confidence: str
    risk_score: float
    description: str
    recommendation: str
    poc: str
    hash: str = ""

    def __post_init__(self):
        if not self.hash:
            self.hash = hashlib.sha256(
                f"{self.type}:{self.source_url}:{self.matched_code}".encode()
            ).hexdigest()[:16]


@dataclass
class SSRFVulnFinding:
    id: int
    type: str
    source_url: str
    vulnerable_parameters: List[str]
    form_action: str
    method: str
    confirmed: bool
    poc: str
    severity: str
    confidence: str
    risk_score: float
    description: str
    recommendation: str
    hash: str = ""

    def __post_init__(self):
        if not self.hash:
            self.hash = hashlib.sha256(
                f"{self.type}:{self.source_url}:{','.join(sorted(self.vulnerable_parameters))}".encode()
            ).hexdigest()[:16]


@dataclass
class ActiveVulnFinding:
    id: int
    type: str
    source_url: str
    parameter: str
    payload: str
    evidence: str
    severity: str
    confidence: str
    risk_score: float
    cvss_vector: str
    description: str
    recommendation: str
    poc: str
    hash: str = ""

    def __post_init__(self):
        if not self.hash:
            self.hash = hashlib.sha256(
                f"{self.type}:{self.source_url}:{self.parameter}:{self.payload}".encode()
            ).hexdigest()[:16]


@dataclass
class SecurityHeaderFinding:
    id: int
    type: str
    source_url: str
    header_name: str
    header_value: str
    severity: str
    recommendation: str


@dataclass
class ExposedEndpoint:
    id: int
    url: str
    status_code: int
    content_type: str
    endpoint_type: str
    severity: str
    evidence: str
    recommendation: str
