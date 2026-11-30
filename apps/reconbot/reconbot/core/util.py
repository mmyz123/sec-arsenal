"""ReconBot shared utilities (moved to secars.core.util).

Thin compatibility shim: the authoritative implementation lives in
`secars.core.util`. All original symbols stay importable from this path.

`run_cmd` is wrapped to restore the domain-specific default behaviour the core
deliberately dropped: auto-downloaded tools must be prepended to PATH.
"""
from collections.abc import Sequence

from secars.core.util import *  # noqa: F401,F403
from secars.core import util as _impl
from reconbot.core.config import get_tool_dir


def run_cmd(  # type: ignore[no-redef]
    cmd,
    timeout: int = 60,
    cwd: str | None = None,
    prepend_paths: Sequence[str] | None = None,
):
    """Run a command with the reconbot tool directory on PATH by default."""
    if prepend_paths is None:
        prepend_paths = (str(get_tool_dir()),)
    return _impl.run_cmd(cmd, timeout=timeout, cwd=cwd, prepend_paths=prepend_paths)


def __getattr__(name: str):
    """Forward private/legacy attributes to the shared implementation."""
    return getattr(_impl, name)


__all__ = getattr(_impl, "__all__", None) or [
    n for n in dir(_impl) if not n.startswith("_")
]
