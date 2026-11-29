# S1 src-layout entry shim. Real implementation: src\vulnshot\_entry.py
import sys as _sys
from pathlib import Path as _Path

_src = _Path(__file__).resolve().parent / "src"
# This shim is named `vulnshot`, exactly like the package it forwards to. Whenever
# this file's own dir (= project root) precedes src/ on sys.path, `import vulnshot`
# resolves back to THIS file and re-enters forever (RecursionError). So src/ must be
# *moved to the front*, not merely present. (Was: `if str(_src) not in _sys.path`,
# which skipped the insert whenever PYTHONPATH/callers had already added src/.)
while str(_src) in _sys.path:
    _sys.path.remove(str(_src))
_sys.path.insert(0, str(_src))

# Re-entrancy sentinel: if this shim is somehow entered again while it is still
# forwarding (i.e. `vulnshot` keeps resolving back to this file), fail loudly with a
# diagnosable error instead of blowing the stack with RecursionError.
if getattr(_sys, "_vulnshot_shim_active", False):
    raise ImportError(
        "vulnshot: shim recursion detected; %s must precede the project root on sys.path"
        % str(_src)
    )
_sys._vulnshot_shim_active = True
try:
    if __name__ == "__main__":
        import runpy as _runpy
        _runpy.run_module("vulnshot._entry", run_name="__main__", alter_sys=True)
    else:
        # legacy `import vulnshot` with project root on sys.path: resolve the real package from src/
        _sys.modules.pop("vulnshot", None)
        import importlib as _il
        _m = _il.import_module("vulnshot._entry")
        # full re-export incl. private names: legacy `import <n>` + whitebox tests
        globals().update({k: v for k, v in vars(_m).items() if k != "__builtins__"})
finally:
    _sys._vulnshot_shim_active = False
