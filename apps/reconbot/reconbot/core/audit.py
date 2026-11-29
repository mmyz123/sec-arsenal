"""ReconBot async audit logger (moved to secars.core.audit).

Thin compatibility shim: the authoritative implementation lives in
`secars.core.audit`. All original symbols stay importable from this path.
"""
from secars.core.audit import *  # noqa: F401,F403
from secars.core import audit as _impl


def __getattr__(name: str):
    """Forward private/legacy attributes to the shared implementation."""
    return getattr(_impl, name)


__all__ = getattr(_impl, "__all__", None) or [
    n for n in dir(_impl) if not n.startswith("_")
]
