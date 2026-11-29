"""Unified output contract across all secars domains.

Three historically separate data contracts are reconciled here without
replacing any of them:
- reconbot JSON report: fixed 12-key dict (core/report.py)
- vulnshot report: schema "vulnshot-report/1.0" skeleton + "vulnshot-ledger/1.0"
- sec-workflow ledger: LEDGER_SCHEMA "sec-ledger/1" (the de-facto truth source)

This module provides adapters/validators, NOT a new schema. Callers keep
their own schema field; secars only normalizes the envelope.
"""
from __future__ import annotations

from typing import Any

LEDGER_SCHEMA = "sec-ledger/1"
VULNSHOT_REPORT_SCHEMA = "vulnshot-report/1.0"
VULNSHOT_LEDGER_SCHEMA = "vulnshot-ledger/1.0"

# The 12 keys reconbot.core.report.generate_json_report always emits.
RECONBOT_REPORT_KEYS = (
    "meta", "stats", "subdomains", "high_value", "low_value",
    "related_domains", "waf_results", "vuln_pass", "test_coverage",
    "coverage_summary", "validation", "tools",
)


def normalize_report(report: dict[str, Any], schema: str | None = None) -> dict[str, Any]:
    """Attach a schema tag and standard envelope to a domain report.

    Adds `schema` only if absent; never rewrites domain payload keys.
    """
    out = dict(report)
    out.setdefault("schema", schema or LEDGER_SCHEMA)
    return out


def report_shape(report: dict[str, Any]) -> dict[str, Any]:
    """Describe which known contract a report follows (for cross-tool checks)."""
    schema = report.get("schema")
    keys = set(report)
    if schema == VULNSHOT_REPORT_SCHEMA:
        kind = "vulnshot-report"
    elif schema == VULNSHOT_LEDGER_SCHEMA:
        kind = "vulnshot-ledger"
    elif schema == LEDGER_SCHEMA:
        kind = "sec-ledger"
    elif keys.issuperset(RECONBOT_REPORT_KEYS[:6]):
        kind = "reconbot-report"
    else:
        kind = "unknown"
    return {"kind": kind, "schema": schema, "keys": sorted(keys)}


def to_ledger_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Map a VulnShot/SecBrowser finding dict onto sec-ledger/1 Finding shape.

    Best-effort: copies common fields (id/title/severity/url/evidence) and
    preserves extras under `raw` so nothing is lost. No validation here —
    sec-workflow/scripts/ledgerlib.py remains the validator.
    """
    mapping = {
        "id": ("id", "finding_id", "FindingId"),
        "title": ("title", "name", "Title"),
        "severity": ("severity", "level", "Severity"),
        "url": ("url", "uri", "Url"),
        "status": ("status", "state", "Status"),
    }
    out: dict[str, Any] = {}
    for target, sources in mapping.items():
        for src in sources:
            if src in finding:
                out[target] = finding[src]
                break
    extras = {k: v for k, v in finding.items() if k not in out and k not in
              {s for sources in mapping.values() for s in sources}}
    if extras:
        out["raw"] = extras
    return out


def validate_ledger_shape(ledger: dict[str, Any]) -> list[str]:
    """Return a list of structural problems for a sec-ledger/1 document.

    Lightweight structural check only; authoritative validation stays in
    sec-workflow/scripts/ledgerlib.py (validate_ledger / LEDGER_SCHEMA).
    """
    problems: list[str] = []
    if ledger.get("schema") != LEDGER_SCHEMA:
        problems.append(f"schema should be {LEDGER_SCHEMA}, got {ledger.get('schema')!r}")
    if "title" not in ledger:
        problems.append("missing title")
    if "assets" not in ledger or not isinstance(ledger.get("assets"), list):
        problems.append("assets should be a list")
    for i, finding in enumerate(ledger.get("findings", []) or []):
        if not isinstance(finding, dict):
            problems.append(f"findings[{i}] not an object")
            continue
        if "id" not in finding:
            problems.append(f"findings[{i}] missing id")
    return problems
