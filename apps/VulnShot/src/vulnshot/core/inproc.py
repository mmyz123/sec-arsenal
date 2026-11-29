"""In-process script runner (plan §2.5): same (rc, stdout, stderr) contract as
running the root entry script in a subprocess, minus the ~800ms interpreter spawn.
"""
from __future__ import annotations

import importlib.util
import io
import os
import runpy
import sys


def inproc_module_for(script_path: object) -> str | None:
    """If script_path is a VulnShot entry script runnable in-process, return its module name."""
    base = os.path.basename(str(script_path))
    if not base.endswith(".py"):
        return None
    name = base[:-3]
    if not name.isidentifier() or name.startswith("_"):
        return None
    try:
        spec = importlib.util.find_spec("vulnshot." + name)
    except (ImportError, ValueError):
        return None
    return name if spec is not None else None


def same_interpreter(cmd0: str) -> bool:
    try:
        return os.path.normcase(os.path.abspath(str(cmd0))) == \
            os.path.normcase(os.path.abspath(sys.executable))
    except OSError:
        return False


def run_module(module: str, argv: object) -> tuple[int, str, str]:
    """Run vulnshot.<module> as __main__ with argv; returns (rc, stdout, stderr)."""
    old_argv = sys.argv
    old_out, old_err = sys.stdout, sys.stderr
    out, err = io.StringIO(), io.StringIO()
    rc = 0
    sys.argv = [module] + [str(a) for a in argv]
    sys.stdout, sys.stderr = out, err
    try:
        runpy.run_module("vulnshot." + module, run_name="__main__", alter_sys=True)
    except SystemExit as e:
        code = e.code
        rc = code if isinstance(code, int) else (0 if code is None else 1)
    except BaseException:
        import traceback
        traceback.print_exc(file=err)
        rc = 1
    finally:
        sys.argv = old_argv
        sys.stdout, sys.stderr = old_out, old_err
    return rc, out.getvalue(), err.getvalue()
