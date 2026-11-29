"""VulnShot - vulnerability evidence screenshot + smart annotation toolkit."""

__version__ = "0.4.0"


def _ensure_secars_on_path():
    """Make the shared secars core importable from a source checkout."""
    import os as _os
    import sys as _sys
    _cur = _os.path.dirname(_os.path.abspath(__file__))
    for _ in range(8):
        _cand = _os.path.join(_cur, "src")
        if _os.path.isdir(_os.path.join(_cand, "secars")):
            if _cand not in _sys.path:
                _sys.path.insert(0, _cand)
            return
        _parent = _os.path.dirname(_cur)
        if _parent == _cur:
            break
        _cur = _parent


_ensure_secars_on_path()
