#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
parallel_audit.py — 多应用「同时」测试的最小并行封装（Path A：多进程，零底座改动）
================================================================================

为什么需要它
------------
底座的设备 serial 是**进程级全局单例**：
  - config.ADB_SERIAL 在 import 时从环境变量 A2_SERIAL 读一次（config.py:86）；
  - core/adb.py 的 shell/exec_out/push/pull 全部经 _base_args() -> get_serial() 读这个全局，
    原语本身不接收 per-call serial（adb.py:246-333）；
  - orchestrator._apply_saved_serial() 是「改写全局 config.ADB_SERIAL」，不是透传（orchestrator.py:130-145）；
  - batch_audit 因此强制 workers=1（orchestrator.py:677-682）。

结论：单进程内无法真正并发测两个 App（两个并发调用会互踩全局变量，审计到错误设备）。

本脚本的策略（Path A：每个 App 一个独立子进程）
  - 每个子进程继承不同的 A2_SERIAL（指向不同模拟器）+ A2_MITM_PORT（避免抓包端口冲突）；
  - 子进程内独立 import secdroid —— 此时 config 已按本进程 env 固化 serial —— 对单个 App 跑 audit_apk；
  - 父进程用 ThreadPoolExecutor 收口，合并各 App 的 JSON 结果。

前提（需用户准备）
  - N 台模拟器/真机已 adb 可达，serial 各异（如 127.0.0.1:16384、127.0.0.1:16301）；
  - 静态审计无需设备；动态审计需每台设备已部署 frida-server，且本机 mitmproxy 在对应端口在跑
    （可用 tools/mumu_bootstrap.py --port <A2_MITM_PORT> 逐台补齐，或自行起 mitmdump）；
  - 注意：同一台设备同一时刻只能有一个前台 App + 一个代理 + 一个 frida session，
    所以「两个 App 同时测」本质上必须落在不同设备上，本封装只是把这件事并行化。

用法
----
  python tools/parallel_audit.py --spec spec.json

  spec.json 示例：
  [
    {"apk": "appA.apk", "serial": "127.0.0.1:16384", "mitm_port": 8080,
     "options": {"stages": ["static"]}},
    {"apk": "appB.apk", "serial": "127.0.0.1:16301", "mitm_port": 8081,
     "options": {"stages": ["static", "storage"], "pkg": "com.example.b"}}
  ]

结果合并写入 <SecDroid>/data/parallel_audit.json，并同时打印到 stdout。
"""
import argparse
import concurrent.futures as cf
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # SecDroid/
DEFAULT_OPTIONS = {"stages": ["static"]}


def _worker(apk, serial, mitm_port, options, out_json):
    """子进程内执行：固化 serial 后跑单个 App 的审计。结果写入 out_json。"""
    sys.path.insert(0, ROOT)
    sys.path.insert(0, os.path.join(ROOT, "src"))
    try:
        import secdroid  # 触发 config 从本进程 env 固化 ADB_SERIAL
        from secdroid.orchestration import audit_apk
    except Exception as e:  # noqa: BLE001
        _dump(out_json, {"apk": apk, "serial": serial,
                         "success": False, "error": "import failed: {}".format(e)})
        return
    try:
        opts = dict(options or {})
        if serial:
            opts["serial"] = serial
        r = audit_apk(apk, opts)
        result = {"apk": apk, "serial": serial, "success": True, "data": r}
    except Exception as e:  # noqa: BLE001
        result = {"apk": apk, "serial": serial, "success": False, "error": repr(e)}
    _dump(out_json, result)


def _dump(path, obj):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)
    except Exception:  # noqa: BLE001
        pass


def _run_one(item):
    apk = item["apk"]
    serial = str(item.get("serial", "") or "")
    mitm_port = int(item.get("mitm_port", 8080))
    options = item.get("options", DEFAULT_OPTIONS)
    fd, out_json = tempfile.mkstemp(suffix=".json", prefix="pa_")
    os.close(fd)

    env = dict(os.environ)
    env["A2_SERIAL"] = serial
    env["A2_MITM_PORT"] = str(mitm_port)
    env["PYTHONPATH"] = ROOT + os.pathsep + env.get("PYTHONPATH", "")

    proc = subprocess.run(
        [sys.executable, __file__, "--worker",
         "--apk", apk, "--serial", serial, "--mitm-port", str(mitm_port),
         "--options-json", json.dumps(options, ensure_ascii=False),
         "--out-json", out_json],
        env=env, capture_output=True, text=True, timeout=3600,
    )
    try:
        with open(out_json, encoding="utf-8") as f:
            return json.load(f)
    except Exception:  # noqa: BLE001
        return {"apk": apk, "serial": serial, "success": False,
                "error": "worker crashed: " + (proc.stderr or proc.stdout)[:2000]}


def main():
    ap = argparse.ArgumentParser(description="多应用同时测试并行封装（多进程）")
    ap.add_argument("--spec", required=True, help="JSON 规格文件：[{apk,serial,mitm_port,options}]")
    ap.add_argument("--worker", action="store_true", help="（内部）子进程工作模式")
    ap.add_argument("--apk")
    ap.add_argument("--serial", default="")
    ap.add_argument("--mitm-port", type=int, default=8080)
    ap.add_argument("--options-json", default="{}")
    ap.add_argument("--out-json")
    args = ap.parse_args()

    if args.worker:
        _worker(args.apk, args.serial, args.mitm_port,
                json.loads(args.options_json), args.out_json)
        return

    with open(args.spec, encoding="utf-8") as f:
        spec = json.load(f)

    with cf.ThreadPoolExecutor(max_workers=max(1, len(spec))) as ex:
        results = list(ex.map(_run_one, spec))

    merged = {
        "app_count": len(results),
        "ok": sum(1 for r in results if r.get("success")),
        "results": results,
    }
    out_path = os.path.join(ROOT, "data", "parallel_audit.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(merged, f, ensure_ascii=False, indent=2)
    print(json.dumps(merged, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
