# -*- coding: utf-8 -*-
"""【兼容入口】真实实现已迁 src/secdroid/cli/serve.py（M5-S9）。

用法不变：python start_server.py [--host H] [--port P]
"""
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(_ROOT))
sys.path.insert(0, str(_ROOT / "src"))

from secdroid.cli.serve import main  # noqa: E402

if __name__ == "__main__":
    main()
