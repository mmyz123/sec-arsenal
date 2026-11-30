"""VulnShot PII redaction (moved to secars.core.redact).

Thin compatibility shim: the authoritative implementation lives in
`secars.core.redact`. All original symbols stay importable from this path.

`_POLICY_CACHE` lives only in the shared implementation. The module class below
proxies writes to it so reset-by-assignment (tests do `redact._POLICY_CACHE =
None`) clears the cache the engine actually reads.
"""
import sys

from secars.core.redact import *  # noqa: F401,F403
from secars.core import redact as _impl


def __getattr__(name: str):
    """Forward private/legacy attributes to the shared implementation."""
    return getattr(_impl, name)


class _ShimModule(sys.modules[__name__].__class__):  # type: ignore[misc,name-defined]
    def __setattr__(self, name, value):
        if name == "_POLICY_CACHE":
            object.__setattr__(_impl, name, value)
        super().__setattr__(name, value)


sys.modules[__name__].__class__ = _ShimModule


__all__ = getattr(_impl, "__all__", None) or [
    n for n in dir(_impl) if not n.startswith("_")
]


if __name__ == "__main__":
    _impl.main()
