"""Bootstrap tracker for VulnShot scripts (plan §2.5, P3).

Entry modules under ``src/vulnshot/`` are also executed directly
(``python src/vulnshot/probe.py …``) as well as via the root shims and
``python -m vulnshot.<name>``. When run directly the package is not importable
yet, so each module used to carry its own copy of the same 10-line ``sys.path``
walk. That logic now lives here, once.
"""


def ensure_src_on_path(module_file: str) -> None:
    """Put the checkout's ``src/`` on ``sys.path`` so ``import vulnshot`` works.

    Walks up from ``module_file`` until the directory holding ``pyproject.toml``
    is found, then prepends ``<root>/src`` if it is not already present. A no-op
    when the module was imported normally (``__package__`` already set).
    """
    import sys
    from pathlib import Path

    p = Path(module_file).resolve().parent
    while p != p.parent and not (p / "pyproject.toml").exists():
        p = p.parent
    src = str(p / "src")
    if src not in sys.path:
        sys.path.insert(0, src)
