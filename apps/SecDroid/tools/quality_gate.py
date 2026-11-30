#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""统一质量门禁：ruff + mypy + pytest + 架构契约（arch-gate）。

为什么需要它：
  项目此前把 lint / 单测 / import-linter 三件事分散在 README 与 CI 脚本里，
  容易出现"本地只跑了一部分就宣称通过"。本脚本串行执行四道门禁，任一道失败
  即以非零码退出，并对 arch-gate 的输出做显式契约断言（防止假绿）。

用法（仓库根目录）：
    py tools/quality_gate.py                 # 全量：ruff + mypy + pytest + arch
    py tools/quality_gate.py --skip-tests    # 只跑静态门禁（快速自检）
    py tools/quality_gate.py --tests tests/unit -- -x   # 追加 pytest 参数需用 --

退出码：0 = 全部通过；1 = 任一环节失败。
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# 兼容两种写法：import-linter 原始输出 "Contracts: N kept, M broken" 与
# arch_gate 自带汇总 "[arch-gate] contracts: N kept, M broken"。
CONTRACT_SUMMARY = re.compile(r"contracts:\s*(\d+)\s*kept,\s*(\d+)\s*broken",
                              re.IGNORECASE)


def _run(name: str, cmd: list[str], env: dict | None = None) -> tuple[int, str]:
    print("[quality-gate] {}: {}".format(name, " ".join(cmd)))
    try:
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True,
                              text=True, encoding="utf-8", errors="replace",
                              env=env)
    except OSError as exc:
        print("[quality-gate] {}: 无法执行: {}".format(name, exc))
        return 1, ""
    out = (proc.stdout or "") + (proc.stderr or "")
    if out.strip():
        print(out.rstrip())
    return proc.returncode, out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SecDroid 统一质量门禁")
    parser.add_argument("--tests", default="tests/unit", help="pytest 目标（默认 tests/unit）")
    parser.add_argument("--skip-tests", action="store_true", help="跳过 pytest")
    parser.add_argument("--skip-arch", action="store_true", help="跳过架构契约门禁")
    parser.add_argument("--skip-mypy", action="store_true", help="跳过 mypy 类型检查")
    parser.add_argument("pytest_args", nargs="*", help="透传给 pytest 的参数")
    args = parser.parse_args(argv)

    env = dict(os.environ)
    src = str(ROOT / "src")
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")

    failures: list[str] = []

    rc, _ = _run("ruff", [sys.executable, "-m", "ruff", "check", "src", "tests"], env)
    if rc != 0:
        failures.append("ruff")

    if not args.skip_mypy:
        rc, _ = _run("mypy", [sys.executable, "-m", "mypy", "src"], env)
        if rc != 0:
            failures.append("mypy")

    if not args.skip_tests:
        cmd = [sys.executable, "-m", "pytest", args.tests, "-q", *args.pytest_args]
        rc, _ = _run("pytest", cmd, env)
        if rc != 0:
            failures.append("pytest")

    if not args.skip_arch:
        rc, out = _run("arch-gate", [sys.executable, str(ROOT / "tools" / "arch_gate.py")], env)
        match = CONTRACT_SUMMARY.search(out)
        if match is None:
            print("[quality-gate] arch-gate: 未读到 'Contracts: N kept, M broken' 汇总，判定为假绿")
            failures.append("arch-gate(no-summary)")
        elif int(match.group(2)) != 0:
            failures.append("arch-gate({} broken)".format(match.group(2)))
        elif rc != 0:
            failures.append("arch-gate")

    if failures:
        print("[quality-gate] FAIL: " + ", ".join(failures))
        return 1
    print("[quality-gate] PASS: ruff + mypy + pytest + arch 全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
