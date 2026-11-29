"""Reconnaissance domain facade (reconbot).

All reconbot APIs remain available under secars.recon.* via lazy re-export;
the original `python -m reconbot` entry point is untouched.
"""
from __future__ import annotations

from secars._bridge import load as _load

_MODULES = (
    "reconbot.cli", "reconbot.core.audit", "reconbot.core.config",
    "reconbot.core.constants", "reconbot.core.coverage", "reconbot.core.http",
    "reconbot.core.rate_limiter", "reconbot.core.report", "reconbot.core.scanner",
    "reconbot.core.tool_checker", "reconbot.core.tool_downloader", "reconbot.core.util",
    "reconbot.core.validator",
    "reconbot.modules.alive", "reconbot.modules.apk_parser", "reconbot.modules.cidr",
    "reconbot.modules.fingerprint", "reconbot.modules.intranet", "reconbot.modules.mobile",
    "reconbot.modules.portscan", "reconbot.modules.subdomain", "reconbot.modules.vulnpass",
    "reconbot.modules.waf",
)

_SHORT = {m.split(".", 1)[1]: m for m in _MODULES}
__all__ = sorted(_SHORT)


def __getattr__(name: str):
    if name in _SHORT:
        mod = _load("reconbot", _SHORT[name])
        globals()[name] = mod
        return mod
    # Fall back to importing a subpackage of the same name (e.g. core, modules).
    try:
        mod = _load("reconbot", "reconbot." + name)
        globals()[name] = mod
        return mod
    except ImportError:
        raise AttributeError(f"secars.recon has no attribute {name!r}") from None
