"""VulnShot PII redaction (moved to secars.core.redact).

Thin compatibility shim: the authoritative implementation lives in
`secars.core.redact`. All original symbols stay importable from this path.
"""
from secars.core.redact import *  # noqa: F401,F403
from secars.core import redact as _impl


def __getattr__(name: str):
    """Forward private/legacy attributes to the shared implementation."""
    return getattr(_impl, name)


__all__ = getattr(_impl, "__all__", None) or [
    n for n in dir(_impl) if not n.startswith("_")
]


if __name__ == "__main__":
    _impl.main()
