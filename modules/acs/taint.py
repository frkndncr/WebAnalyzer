"""Source-to-sink taint tracking for client-side JavaScript (heuristic, no AST)."""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Dict, List, Set


# ═══════════════════════════════════════════════════════════════════════════
#  TAINT FLOW TRACKER  (L3)
# ═══════════════════════════════════════════════════════════════════════════

class TaintFlowTracker:
    """
    Lightweight taint-flow analysis for JS.
    Tracks user-controlled sources to dangerous sinks through assignment chains.
    No full AST parser required — uses regex + heuristic line-by-line tracing.
    """

    SOURCES = [
        r'location\.(?:search|hash|href|pathname)',
        r'document\.(?:referrer|URL|documentURI|cookie)',
        r'window\.(?:name|location)',
        r'URLSearchParams\s*\([^)]*\)\.get\s*\(',
        r'(?:req|request)\.(?:query|body|params|headers)\[',
        r'getParam(?:eter)?\s*\(',
        r'(?:localStorage|sessionStorage)\.getItem\s*\(',
    ]

    SINKS = [
        r'\.innerHTML\s*[+]?=',
        r'\.outerHTML\s*[+]?=',
        r'document\.write\s*\(',
        r'eval\s*\(',
        r'new\s+Function\s*\(',
        r'location\s*(?:\.href)?\s*=',
        r'location\.(?:replace|assign)\s*\(',
        r'fetch\s*\(',
        r'XMLHttpRequest[^.]*\.open\s*\(',
        r'axios\.\w+\s*\(',
        r'dangerouslySetInnerHTML',
        r'bypassSecurityTrust',
    ]

    def find_taint_chains(self, content: str, source_url: str) -> List[Dict]:
        """
        Source-to-sink taint flow analysis for JS.

        Requirements to flag (all must be true):
        1. A variable is assigned FROM a user-controlled source (location.search, req.query, etc.)
        2. That SAME variable appears IN the sink expression on the same or nearby line
        3. The sink is a genuinely dangerous DOM/eval/fetch sink
        4. The variable name is not a single character (e/a/i/n etc — minified noise)
        5. The tainted variable is NOT just passed to a safe config assignment (Drupal.settings.*)

        This prevents the #1 FP: "location.search used somewhere in file" + "innerHTML somewhere else"
        being flagged as a chain even when they are completely unrelated.
        """
        chains = []
        lines  = content.splitlines()
        assignments: Dict[str, List[int]] = defaultdict(list)
        source_vars: Set[str] = set()

        # Dangerous DOM/execution sinks only — NOT location= (too many FP in nav code)
        DANGEROUS_SINKS = [
            r"\.(innerHTML|outerHTML)\s*[+]?=",
            r"document\.write\s*\(",
            r"(?<![A-Za-z])eval\s*\(",
            r"new\s+Function\s*\(",
            r"dangerouslySetInnerHTML",
            r"bypassSecurityTrust",
        ]

        # Safe sink patterns — these are NOT vulnerabilities even with tainted input
        SAFE_SINK_PATTERNS = [
            r"Drupal\.",
            r"angular\.",
            r"\.settings\.",
            r"console\.",
        ]

        for i, line in enumerate(lines, 1):
            for src_pat in self.SOURCES:
                if re.search(src_pat, line):
                    # Extract assigned variable — must be at least 2 chars to avoid minified noise
                    assign = re.search(r'(?:var|let|const)\s+([A-Za-z_][A-Za-z0-9_]{1,})\s*=', line)
                    if assign:
                        source_vars.add(assign.group(1))
                    assign2 = re.search(r'([A-Za-z_][A-Za-z0-9_]{1,})\s*=\s*' + src_pat, line)
                    if assign2:
                        source_vars.add(assign2.group(1))
            for var in list(source_vars):
                if re.search(r'\b' + re.escape(var) + r'\b', line):
                    assignments[var].append(i)

        # Find dangerous sinks where the tainted variable IS IN the sink expression
        for i, line in enumerate(lines, 1):
            # Skip safe assignments
            if any(re.search(sp, line) for sp in SAFE_SINK_PATTERNS):
                continue
            for sink_pat in DANGEROUS_SINKS:
                if not re.search(sink_pat, line, re.IGNORECASE):
                    continue
                for var in source_vars:
                    # Variable must appear on THE SAME LINE as the sink
                    if not re.search(r'\b' + re.escape(var) + r'\b', line):
                        continue
                    # Must have been assigned from a source within a reasonable proximity
                    src_lines = [l for l in assignments.get(var, []) if abs(l - i) <= 50]
                    if not src_lines:
                        continue
                    chains.append({
                        "sink_line": i,
                        "sink_pattern": sink_pat,
                        "tainted_variable": var,
                        "source_lines": src_lines,
                        "sink_code": line.strip()[:200],
                    })
        return chains
