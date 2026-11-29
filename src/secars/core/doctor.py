"""Unified self-check framework.

Reconciles reconbot.core.tool_checker and vulnshot.doctor.run_all_checks
behind one registry; domain modules register their checks on import.
"""
from __future__ import annotations

import shutil
from typing import Any, Callable

CheckFn = Callable[[], dict[str, Any]]

_REGISTRY: dict[str, CheckFn] = {}


def register(name: str, fn: CheckFn) -> None:
    """Register a named check (idempotent: last registration wins)."""
    _REGISTRY[name] = fn


def registered() -> list[str]:
    return sorted(_REGISTRY)


def run_all_checks(domains: list[str] | None = None) -> dict[str, Any]:
    """Run all (or selected) checks; never raises — each failure is a result."""
    results: dict[str, Any] = {}
    for name, fn in sorted(_REGISTRY.items()):
        if domains and not any(name.startswith(d + ":") or name == d for d in domains):
            continue
        try:
            results[name] = fn()
        except Exception as e:
            results[name] = {"ok": False, "error": f"{type(e).__name__}: {e}"}
    ok = all(
        r.get("ok", r.get("status") in ("ok", "available"))
        for r in results.values() if isinstance(r, dict)
    )
    return {"ok": ok, "checks": results}


def tool_available(name: str) -> bool:
    """Whether an executable is on PATH."""
    return shutil.which(name) is not None


def format_json(results: dict[str, Any]) -> str:
    import json
    return json.dumps(results, ensure_ascii=False, indent=2)


# Register built-in path/tool checks that need no domain module.
register("core:python", lambda: {"ok": True, "detail": "interpreter running"})
