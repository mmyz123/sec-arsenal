# -*- coding: utf-8 -*-
"""依赖固化与安装校验（不自动安装，仅检查并给出安装命令）。

用法:
    python tools/ensure_deps.py           # 检查全部关键依赖
    python tools/ensure_deps.py --strict  # 任一缺失即以非 0 退出（便于 CI）
"""

import argparse
import importlib
import sys

# 关键依赖（按需启用；缺失不应让程序崩溃，只给出提示）
CORE = ["fastapi", "uvicorn"]
DYNAMIC = ["frida", "frida_tools", "mitmproxy", "requests"]

# 第三方可执行（非 pip）：仅提示
EXTERNAL_BIN = {
    "adb": "Android platform-tools 或模拟器自带",
    "jadx": "https://github.com/skylot/jadx/releases (需 Java 17+)",
}


def _check(modules):
    missing = []
    for m in modules:
        try:
            importlib.import_module(m)
        except Exception:  # noqa: BLE001
            missing.append(m)
    return missing


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict", action="store_true", help="任一缺失即退出码 1")
    args = ap.parse_args()

    missing_core = _check(CORE)
    missing_dyn = _check(DYNAMIC)

    print("== SecDroid 依赖校验 ==")
    print("[核心] fastapi/uvicorn:", "OK" if not missing_core else "缺失 {}".format(missing_core))
    print("[动态] frida/mitmproxy/requests:", "OK" if not missing_dyn else "缺失 {}".format(missing_dyn))
    print("[外部可执行] 需另行安装: adb (platform-tools), jadx (Java17+)")

    if missing_core or missing_dyn:
        print("\n缺失依赖安装命令:")
        if missing_core:
            print("  pip install " + " ".join(missing_core))
        if missing_dyn:
            print("  pip install " + " ".join(missing_dyn))
        print("\n注意: 缺失动态依赖时，对应接口会返回明确 error，不会自动安装。")
        if args.strict:
            sys.exit(1)
    else:
        print("\n全部关键依赖就绪。")


if __name__ == "__main__":
    main()
