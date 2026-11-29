"""ReconBot HTTP session (moved to secars.core.http).

Thin compatibility shim: the authoritative implementation lives in
`secars.core.http`. All original symbols stay importable from this path.
"""
from secars.core.http import *  # noqa: F401,F403
from secars.core import http as _impl


def __getattr__(name: str):
    """Forward private/legacy attributes to the shared implementation."""
    return getattr(_impl, name)


__all__ = getattr(_impl, "__all__", None) or [
    n for n in dir(_impl) if not n.startswith("_")
]
