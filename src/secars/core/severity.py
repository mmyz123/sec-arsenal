"""Token-friendly severity / attention / summary contract for tool output."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any


def make_summary(status: str = "ok", output: str | None = None,
                 attention_required: bool = False, severity: str = "info",
                 **extra: object) -> dict[str, Any]:
    """Build a token-friendly summary dict.

    Args:
        status: "ok" | "error" | "blocked"
        output: output file path (if any)
        attention_required: bool - True if human must read details
        severity: "block" | "warn" | "info"
        **extra: additional fields (annotations_count, issues, warnings, etc.)

    Returns:
        dict with standard fields
    """
    summary = {
        "status": status,
        "attention_required": attention_required,
        "severity": severity,
    }
    if output:
        summary["output"] = output
    summary.update(extra)
    return summary
def compute_severity(ok: bool = True, issues: Sequence[Any] | None = None,
                     warnings: Sequence[Any] | None = None) -> str:
    """Compute severity level from results.

    Returns:
        "block" if any issues (ok=False)
        "warn" if any warnings
        "info" if all clear
    """
    if not ok or (issues and len(issues) > 0):
        return "block"
    if warnings and len(warnings) > 0:
        return "warn"
    return "info"
def needs_attention(ok: bool = True, issues: Sequence[Any] | None = None,
                    warnings: Sequence[Any] | None = None) -> bool:
    """Determine if human attention is required.

    Returns True if:
    - status is not ok (issues present)
    - there are warnings that should be reviewed
    """
    if not ok:
        return True
    return bool(issues)
