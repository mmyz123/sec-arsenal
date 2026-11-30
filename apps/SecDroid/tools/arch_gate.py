#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""架构红线门禁（import-linter）——稳健版，从机制上杜绝 `-m importlinter.cli` 假绿。

为什么要有这个脚本（坑的背景）：
  import-linter 的正确入口是 console 脚本 `lint-imports`
  （entry point: importlinter.cli:lint_imports_command）。
  而下面两种"想当然"的调用都会**静默 exit 0**，不分析任何契约却返回成功=假绿：
    * `python -m importlinter.cli lint-imports` —— `importlinter.cli` 模块没有
      `__main__` 分发，`-m` 只是 import 它然后什么都不做（连 `--help` 都无输出）；
    * `python -m importlinter` —— 包无 `__main__`，同样无法直接执行。
  于是"契约根本没跑却显示通过"，架构红线门禁形同虚设。

本脚本的对策：
  1. 定位并调用**正确入口**（优先用同解释器 Scripts 下的 lint-imports，PATH 无关）；
  2. 给子进程注入 `PYTHONPATH=src`，无需先 `pip install -e .` 也能分析；
  3. **断言输出里必须出现 `Contracts: N kept, M broken` 汇总**——一旦输出为空 /
     无汇总（假绿签名），直接判失败；分析到 0 个契约也判失败。
  即："契约没被真正分析到就是不过"，而非 silently 放过。

用法（仓库根）：
    py -3.14 tools/arch_gate.py         # 或 python tools/arch_gate.py
退出码： 0 = 全部 kept 且确已分析； 1 = 有 broken / 假绿 / 未运行 / 分析到 0 契约。
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# import-linter 成功跑完时的汇总行，例： "Contracts: 8 kept, 0 broken."
SUMMARY = re.compile(r"Contracts:\s*(\d+)\s*kept,\s*(\d+)\s*broken")


def _linter_cmd() -> list:
    """按优先级定位 import-linter 的正确调用方式（PATH 无关，最稳）。"""
    scripts = Path(sys.executable).parent
    for name in ("lint-imports", "lint-imports.exe"):
        cand = scripts / name
        if cand.exists():
            return [str(cand)]
    return ["lint-imports"]  # 退化：依赖 PATH


def main() -> int:
    cmd = _linter_cmd()
    env = dict(os.environ)
    src = str(ROOT / "src")
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    try:
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env)
    except OSError as e:
        # 门禁绝不能"因为工具没装"就崩掉或放过——一律判失败，暴露环境问题。
        print("[arch-gate] FAIL：无法执行 lint-imports（{}）。请先 pip install import-linter。".format(e))
        return 1
    out = (proc.stdout or "") + (proc.stderr or "")

    m = SUMMARY.search(out)
    if not m:
        # 假绿签名：正确入口都没产出契约汇总。绝不静默放过。
        print("[arch-gate] FAIL：未读到契约汇总，判定为假绿/门禁未真正运行。")
        print("[arch-gate] 调用：{}  rc={}".format(" ".join(cmd), proc.returncode))
        print("[arch-gate] 输出片段：\n" + (out[:800] or "(空)"))
        print("[arch-gate] 提示：务必用 console 入口 lint-imports；"
              "勿用 `python -m importlinter.cli`（静默 exit 0 假绿）。")
        return 1

    kept, broken = int(m.group(1)), int(m.group(2))
    for line in out.splitlines():
        u = line.upper()
        if "KEPT" not in u and ("BROKEN" in u or " broken" in line.lower()):
            print("[arch-gate] " + line.strip())
    print("[arch-gate] contracts: {} kept, {} broken  (rc={})".format(kept, broken, proc.returncode))

    if kept == 0 and broken == 0:
        print("[arch-gate] FAIL：分析到 0 个契约（包/config 未加载），拒绝通过。")
        return 1
    return 1 if (broken or proc.returncode != 0) else 0


if __name__ == "__main__":
    sys.exit(main())
