"""ReconBot HTTP session (moved to secars.core.http).

Thin compatibility shim: the authoritative implementation lives in
`secars.core.http`. All original symbols stay importable from this path.

`build_session` is wrapped so that legacy callers/tests can toggle this
module's `HAS_REQUESTS` flag without reaching into the shared implementation.
"""
from secars.core.http import *  # noqa: F401,F403
from secars.core import http as _impl


def build_session(*args, **kwargs):  # type: ignore[no-redef]
    """Delegate to the shared factory, honouring this module's HAS_REQUESTS."""
    previous = _impl.HAS_REQUESTS
    _impl.HAS_REQUESTS = HAS_REQUESTS
    try:
        return _impl.build_session(*args, **kwargs)
    finally:
        _impl.HAS_REQUESTS = previous


def __getattr__(name: str):
    """Forward private/legacy attributes to the shared implementation."""
    return getattr(_impl, name)


__all__ = getattr(_impl, "__all__", None) or [
    n for n in dir(_impl) if not n.startswith("_")
]
