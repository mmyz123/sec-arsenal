#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""统一回归入口：顺序跑全部单元套件，各自独立子进程。

为什么顺序子进程：多个 spawn 子进程的 test_*.py 若在一条 shell 命令里串跑 / 加管道，
在 Windows 上会收到 SIGTERM；本脚本每个套件一次独立 subprocess、串行执行，规避该坑。
加 `--ledgers <sec_todo 父目录>` 可对每份真实台账加跑 verify_ledger + verify_parity。

用法：
  python scripts/run_all.py
  python scripts/run_all.py --ledgers <sec_todo 父目录>
  python scripts/run_all.py --only ledgerlib,consistency   # 仅跑文件名含这些子串的套件
  python scripts/run_all.py --timeout 300

退出码：0 = 全部通过；1 = 有任一失败（含台账 FAIL 或 parity 缺口）。
"""
import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = sys.executable


def _run(cmd, timeout):
    t0 = time.time()
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    try:
        p = subprocess.run(
            cmd, cwd=str(HERE), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout, env=env,
        )
        return p.returncode, (p.stdout or ""), (p.stderr or ""), time.time() - t0
    except subprocess.TimeoutExpired as e:
        out = e.stdout or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        return 124, out, "TIMEOUT", time.time() - t0


def _last_line(s):
    lines = [x.strip() for x in (s or "").splitlines() if x.strip()]
    return lines[-1][:110] if lines else ""


def main():
    ap = argparse.ArgumentParser(description="sec-workflow 统一回归入口")
    ap.add_argument("--ledgers", default=None,
                    help="sec_todo 父目录；给出则对每个含 ledger.json 的目录跑 verify_ledger + verify_parity")
    ap.add_argument("--only", default=None, help="逗号分隔，仅跑文件名含这些子串的套件")
    ap.add_argument("--timeout", type=int, default=300, help="单个套件超时秒数（默认 300）")
    args = ap.parse_args()

    suites = sorted(HERE.glob("test_*.py"))
    if args.only:
        pats = [x.strip() for x in args.only.split(",") if x.strip()]
        suites = [s for s in suites if any(p in s.name for p in pats)]

    failed = 0
    print(f"== 单元套件：{len(suites)} 个（解释器 {PY}）==")
    t_all = time.time()
    for s in suites:
        rc, out, err, dt = _run([PY, s.name], args.timeout)
        ok = rc == 0
        failed += 0 if ok else 1
        tail = _last_line(out) or _last_line(err)
        print(f"[{'PASS' if ok else 'FAIL'}] {s.name:34s} {dt:6.1f}s  {tail}")

    if args.ledgers:
        base = Path(args.ledgers)
        ledgers = sorted({p.parent for p in base.rglob("ledger.json")})
        print(f"\n== 真实台账：{len(ledgers)} 份 ==")
        for d in ledgers:
            rc, out, err, dt = _run([PY, "verify_ledger.py", str(d)], args.timeout)
            concl = next((l.strip() for l in out.splitlines() if "结论:" in l), _last_line(out))
            ok = rc == 0 and "FAIL 0" in out
            failed += 0 if ok else 1
            print(f"[{'PASS' if ok else 'FAIL'}] {d}")
            print(f"        {concl}")
            rc2, out2, err2, _ = _run([PY, "verify_parity.py", str(d)], args.timeout)
            ok2 = rc2 == 0
            failed += 0 if ok2 else 1
            print(f"        parity {'PASS' if ok2 else 'FAIL'}  {_last_line(out2)}")

    print(f"\n{'=' * 60}")
    print(f"总计耗时 {time.time() - t_all:.1f}s；失败项 {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
