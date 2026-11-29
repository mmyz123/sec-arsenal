"""VulnShot logger (moved to secars.core.vulnshot_log).

Thin compatibility shim: the authoritative implementation lives in
`secars.core.vulnshot_log`. All original symbols stay importable from this path.
"""
from secars.core import vulnshot_log as _impl
from vulnshot.infra.paths import VAR as _VAR  # preserve original var/ location

_impl.VAR = _VAR
from secars.core.vulnshot_log import *  # noqa: F401,F403,E402


def __getattr__(name: str):
    """Forward private/legacy attributes to the shared implementation."""
    return getattr(_impl, name)


__all__ = getattr(_impl, "__all__", None) or [
    n for n in dir(_impl) if not n.startswith("_")
]
