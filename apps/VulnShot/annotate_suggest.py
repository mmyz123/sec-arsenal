# S1 src-layout entry shim. Real implementation: src\vulnshot\annotate_suggest.py
# Root path contract preserved (regression/gate/harness/skill docs call <root>\annotate_suggest.py).
import sys as _sys
from pathlib import Path as _Path

_src = _Path(__file__).resolve().parent / "src"
if str(_src) not in _sys.path:
    _sys.path.insert(0, str(_src))

if __name__ == "__main__":
    import runpy as _runpy
    _runpy.run_module("vulnshot.annotate_suggest", run_name="__main__", alter_sys=True)
else:
    import importlib as _il
    _m = _il.import_module("vulnshot.annotate_suggest")
    # full re-export incl. private names: legacy `import <n>` + whitebox tests
    globals().update({k: v for k, v in vars(_m).items() if k != "__builtins__"})
