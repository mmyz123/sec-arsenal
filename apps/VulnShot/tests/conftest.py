"""pytest configuration for VulnShot.

tests/manual/ contains INTERACTIVE capture harnesses that open real PowerShell windows
and overwrite _test_shots/*.png (which the golden baseline used to read as input).
They must never be imported by a plain `pytest` run. `pyproject.toml` already sets
`norecursedirs`; this is the belt-and-braces guard in case testpaths changes.
"""
import os

collect_ignore = [
    os.path.join(os.path.dirname(__file__), "manual"),
]
