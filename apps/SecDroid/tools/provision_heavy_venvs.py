# -*- coding: utf-8 -*-
"""为重依赖创建独立 venv（P1-10 §5.4）：

  runtime/frida/venv   pip install frida frida-tools
  runtime/mitm/venv    pip install mitmproxy

主程序（打包后 exe ~60MB）运行时经 config.tools.resolve_python_for /
resolve_mitmdump_cmd 优先探测这些 venv，重依赖升级无需重打包。

用法：
  python tools/provision_heavy_venvs.py                  # 全部（已存在则跳过）
  python tools/provision_heavy_venvs.py --which mitm     # 只建 mitm
  python tools/provision_heavy_venvs.py --force          # 删除重建
  python tools/provision_heavy_venvs.py --check          # 只检查现状不创建
"""
import argparse
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_IS_WIN = os.name == "nt"
_VENV_SUB = os.path.join("Scripts", "python.exe") if _IS_WIN else os.path.join("bin", "python")

PACKAGES = {
    "frida": ["frida", "frida-tools"],
    "mitm": ["mitmproxy"],
}


def venv_dir(name: str) -> str:
    return os.path.join(ROOT, "runtime", name, "venv")


def venv_python(name: str) -> str:
    return os.path.join(venv_dir(name), _VENV_SUB)


def provision(name: str, force: bool = False) -> bool:
    py = venv_python(name)
    if os.path.isfile(py) and not force:
        print("[skip] {}: venv 已存在 -> {}".format(name, py))
        return True
    vd = venv_dir(name)
    if force and os.path.isdir(vd):
        shutil.rmtree(vd)
    os.makedirs(os.path.dirname(vd), exist_ok=True)
    print("[create] {} venv -> {}".format(name, vd))
    r = subprocess.run([sys.executable, "-m", "venv", vd])
    if r.returncode != 0:
        print("[error] venv 创建失败 code={}".format(r.returncode))
        return False
    print("[install] {} ...".format(", ".join(PACKAGES[name])))
    r = subprocess.run([py, "-m", "pip", "install", "--upgrade", "pip", *PACKAGES[name]])
    if r.returncode != 0:
        print("[error] pip install 失败 code={}".format(r.returncode))
        return False
    print("[ok] {} -> {}".format(name, py))
    return True


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="创建 frida/mitmproxy 独立 venv（P1-10）")
    ap.add_argument("--which", default=",".join(PACKAGES),
                    help="逗号分隔：frida,mitm（默认全部）")
    ap.add_argument("--force", action="store_true", help="删除已存在 venv 并重建")
    ap.add_argument("--check", action="store_true", help="只检查现状，不创建")
    args = ap.parse_args(argv)
    names = [x.strip() for x in args.which.split(",") if x.strip()]
    bad = [n for n in names if n not in PACKAGES]
    if bad:
        print("未知模块 {}（可选：{}）".format(bad, "/".join(PACKAGES)))
        return 2
    ok = True
    for name in names:
        if args.check:
            exists = os.path.isfile(venv_python(name))
            print("[check] {}: {}".format(name, "OK " + venv_python(name) if exists else "MISSING"))
            ok = ok and exists
        else:
            ok = provision(name, force=args.force) and ok
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
