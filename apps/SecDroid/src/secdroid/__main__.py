# -*- coding: utf-8 -*-
"""支持 `python -m secdroid`（等价于 console script `secdroid`）。"""
import sys

from .cli.main import main

if __name__ == "__main__":
    sys.exit(main())
