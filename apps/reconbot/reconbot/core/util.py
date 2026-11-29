"""ReconBot shared utilities (moved to secars.core.util).

Thin compatibility shim: the authoritative implementation lives in
`secars.core.util`. All original symbols stay importable from this path.
"""
from secars.core.util import *  # noqa: F401,F403
from secars.core import util as _impl


def __getattr__(name: str):
    """Forward private/legacy attributes to the shared implementation."""
    return getattr(_impl, name)


__all__ = getattr(_impl, "__all__", None) or [
    n for n in dir(_impl) if not n.startswith("_")
]
