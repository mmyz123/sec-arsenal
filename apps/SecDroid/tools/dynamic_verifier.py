#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""通用动态验证工具（frida 绕过 + MITM 抓包）
=========================================

功能：
  一条命令完成：确保 frida-server -> 设备代理 -> mitmproxy 监听 ->
  拉起目标 App -> 注入 frida 绕过脚本(ssl+proxy) [+ 可选自定义触发脚本] -> 保持抓包窗口。

用法：
  python -m tools.dynamic_verifier --pkg com.example.app
  python -m tools.dynamic_verifier --pkg com.example.app --trigger frida/my_trigger.js
  python -m tools.dynamic_verifier --pkg com.example.app --hold 60
  python -m tools.dynamic_verifier --pkg com.example.app --no-proxy  # 不自动设代理
  python -m tools.dynamic_verifier --pkg com.example.app --serial 127.0.0.1:16384

依赖：
  - frida / frida-tools（pip install frida frida-tools）
  - mitmproxy（pip install mitmproxy）
  - adb（Android SDK platform-tools 或模拟器自带）
"""

import argparse
import os
import shutil
import socket
import subprocess
import sys
import threading
import time

# ---------------------------------------------------------------------------
# 路径解析：优先使用 config 模块，缺失时自动探测
# ---------------------------------------------------------------------------
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

try:
    sys.path.insert(0, _PROJECT_ROOT)
    sys.path.insert(0, os.path.join(_PROJECT_ROOT, "src"))
    import secdroid.config as _cfg
    _ADB_PATH = _cfg.resolve_adb_path()
    _ADB_SERIAL = _cfg.ADB_SERIAL or ""
    _MITM_PORT = _cfg.MITM_LISTEN_PORT
    _DEVICE_PROXY_HOST = _cfg.DEVICE_PROXY_HOST or ""
    _DATA_DIR = str(_cfg.DATA_DIR)
    _FRIDA_SCRIPTS_DIR = os.path.join(_PROJECT_ROOT, "tools", "frida")
except ImportError:
    _ADB_PATH = ""
    _ADB_SERIAL = ""
    _MITM_PORT = 8080
    _DEVICE_PROXY_HOST = ""
    _DATA_DIR = os.path.join(_PROJECT_ROOT, "data")
    _FRIDA_SCRIPTS_DIR = os.path.join(_PROJECT_ROOT, "tools", "frida")

# frida / mitmdump 可执行文件自动探测
def _find_exe(name):
    """在 PATH / 同级 Scripts 目录查找可执行文件，返回路径或 ''。"""
    which = shutil.which(name)
    if which:
        return which
    # venv / 用户安装场景：与当前解释器同级
    exe_dir = os.path.dirname(sys.executable)
    for sub in ("Scripts", "bin", ""):
        cand = os.path.join(exe_dir, sub, name + (".exe" if sys.platform == "win32" else ""))
        if os.path.isfile(cand):
            return cand
    return ""

_FRIDA_EXE = _find_exe("frida")
_MITMDUMP_EXE = _find_exe("mitmdump")


# ---------------------------------------------------------------------------
# ADB 封装
# ---------------------------------------------------------------------------
class AdbError(Exception):
    """ADB 命令执行失败。"""


def _adb_cmd(args, serial=None):
    """构建 adb 命令列表。"""
    cmd = [_ADB_PATH] if _ADB_PATH else ["adb"]
    if serial or _ADB_SERIAL:
        cmd += ["-s", serial or _ADB_SERIAL]
    cmd += args
    return cmd


def adb_run(args, serial=None, timeout=30):
    """执行 adb 命令，返回 CompletedProcess。失败抛出 AdbError。"""
    cmd = _adb_cmd(args, serial)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except FileNotFoundError:
        raise AdbError("adb 未找到，请安装 Android SDK platform-tools 或设置 A2_ADB_PATH")
    except subprocess.TimeoutExpired:
        raise AdbError(f"adb 命令超时 ({timeout}s): {' '.join(cmd)}")
    if r.returncode != 0 and r.stderr.strip():
        raise AdbError(f"adb 错误: {r.stderr.strip()}")
    return r


def adb_shell(shell_cmd, serial=None, timeout=30):
    """执行 adb shell 命令，返回 stdout 字符串。"""
    r = adb_run(["shell"] + shell_cmd, serial, timeout)
    return r.stdout.strip()


# ---------------------------------------------------------------------------
# 工具检测
# ---------------------------------------------------------------------------
def port_listen(port, host="127.0.0.1"):
    """检查端口是否被监听。"""
    with socket.socket() as s:
        try:
            s.settimeout(2)
            s.connect((host, port))
            return True
        except OSError:
            return False


def frida_server_running():
    """检查设备上 frida-server 是否运行。"""
    try:
        pid = adb_shell(["pidof", "frida-server"], timeout=10)
        return bool(pid)
    except AdbError:
        return False


def ensure_frida_server():
    """确保 frida-server 在设备上运行。"""
    if frida_server_running():
        print("[*] frida-server 已在设备运行")
        return
    print("[*] frida-server 未运行，正在拉起...")
    adb_run(["root"], timeout=15)
    time.sleep(1)
    adb_shell(
        ["nohup", "setsid", "/data/local/tmp/frida-server",
         "</dev/null", ">/sdcard/frida.log", "2>&1", "&"],
        timeout=15,
    )
    for _ in range(20):
        if frida_server_running():
            print("[+] frida-server 已拉起")
            return
        time.sleep(0.5)
    print("[!] frida-server 拉起失败，请手动执行:")
    print('    adb root')
    print('    adb shell "nohup setsid /data/local/tmp/frida-server </dev/null >/sdcard/frida.log 2>&1 &"')
    sys.exit(2)


def ensure_mitmproxy(port=None):
    """确保 mitmproxy 在指定端口监听，返回 flows 文件路径（已运行则返回 None）。"""
    port = port or _MITM_PORT
    if port_listen(port):
        print(f"[*] mitmproxy 已在 :{port} 监听")
        return None
    if not _MITMDUMP_EXE:
        print("[!] mitmdump 未找到，请安装 mitmproxy 或设置 PATH")
        sys.exit(2)
    ts = time.strftime("%Y%m%d-%H%M%S")
    log_path = os.path.join(_DATA_DIR, "logs", f"mitm_{ts}.log")
    flows_path = os.path.join(_DATA_DIR, "traffic", f"mitm_{ts}.flows")
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    cmd = f'"{_MITMDUMP_EXE}" -p {port} --set flow_detail=4 -w "{flows_path}" > "{log_path}" 2>&1'
    creation_flags = subprocess.CREATE_NEW_CONSOLE if sys.platform == "win32" else 0
    subprocess.Popen(cmd, shell=True, creationflags=creation_flags)
    for _ in range(40):
        if port_listen(port):
            break
        time.sleep(0.5)
    print(f"[+] mitmproxy 已启动 -> {flows_path}")
    return flows_path


def set_device_proxy(host_port):
    """设置设备 HTTP 代理。"""
    adb_shell(["settings", "put", "global", "http_proxy", host_port])


def get_app_pid(pkg):
    """获取 App PID。"""
    try:
        out = adb_shell(["pidof", pkg])
        return out.split()[0] if out else None
    except AdbError:
        return None


def ensure_app_running(pkg):
    """确保 App 运行，返回 PID。"""
    pid = get_app_pid(pkg)
    if pid:
        return pid
    print(f"[*] {pkg} 未运行，正在拉起...")
    adb_shell(["monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1"], timeout=15)
    time.sleep(6)
    for _ in range(20):
        pid = get_app_pid(pkg)
        if pid:
            print(f"[+] {pkg} 已拉起 pid={pid}")
            return pid
        time.sleep(1)
    return None


# ---------------------------------------------------------------------------
# Frida 注入
# ---------------------------------------------------------------------------
def inject_frida(pid, scripts, trigger=None, hold=42):
    """注入 frida 脚本并保持会话。"""
    if not _FRIDA_EXE:
        print("[!] frida 未找到，请安装 frida-tools 或设置 PATH")
        sys.exit(2)
    cmd = [_FRIDA_EXE, "-U", "-p", pid]
    for s in scripts:
        cmd += ["-l", s]
    if trigger:
        trig = trigger if os.path.isabs(trigger) else os.path.join(_PROJECT_ROOT, trigger)
        cmd += ["-l", trig]
        print(f"    + 触发脚本: {trig}")
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, bufsize=1)

    def reader():
        try:
            for line in p.stdout:
                print(line, end="")
        except Exception:
            pass

    threading.Thread(target=reader, daemon=True).start()
    time.sleep(hold)
    if p.poll() is None:
        try:
            p.terminate()
        except Exception:
            pass
    try:
        p.wait(timeout=5)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------
def run(pkg, trigger=None, hold=42, no_proxy=False, serial=None, port=None):
    """执行完整动态验证流程。"""
    global _ADB_SERIAL
    if serial:
        _ADB_SERIAL = serial

    print(f"[1/5] 确保 frida-server")
    ensure_frida_server()

    if not no_proxy:
        proxy_host = _DEVICE_PROXY_HOST or "10.0.2.2"
        proxy = f"{proxy_host}:{port or _MITM_PORT}"
        print(f"[2/5] 设备代理 -> {proxy}")
        set_device_proxy(proxy)
    else:
        print("[2/5] 跳过代理设置（--no-proxy）")

    print(f"[3/5] 确保 mitmproxy")
    flows = ensure_mitmproxy(port)

    print(f"[4/5] 确保 {pkg} 运行")
    pid = ensure_app_running(pkg)
    if not pid:
        print(f"[!] 无法拉起 {pkg}，请手动打开 App 后再试")
        sys.exit(1)

    print(f"[5/5] 注入 frida 绕过脚本（保持 {hold}s）")
    scripts = [
        os.path.join(_FRIDA_SCRIPTS_DIR, "ssl_pinning_bypass.js"),
        os.path.join(_FRIDA_SCRIPTS_DIR, "okhttp_proxy_bypass.js"),
    ]
    inject_frida(pid, scripts, trigger, hold)

    print(f"\n[+] frida 绕过脚本已注入并驻留 {hold}s")
    print("    在 App 中操作以触发业务流量，查看 mitm 抓包中的请求：")
    if flows:
        print(f"    {flows}")
    else:
        print(f"    mitm_*.flows（已在 :{_MITM_PORT} 运行中的 mitmproxy）")


def main():
    ap = argparse.ArgumentParser(
        description="通用动态验证工具：自动拉起 frida + 设代理 + 起 mitmproxy + 拉起目标 App + 注入绕过脚本",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  %(prog)s --pkg com.example.app
  %(prog)s --pkg com.example.app --trigger frida/my_trigger.js --hold 60
  %(prog)s --pkg com.example.app --serial 127.0.0.1:16384 --port 8888
        """,
    )
    ap.add_argument("--pkg", required=True, help="目标 App 包名")
    ap.add_argument("--trigger", default=None, help="可选：自定义 frida 脚本路径")
    ap.add_argument("--hold", type=int, default=42, help="frida 会话保持秒数（默认 42）")
    ap.add_argument("--no-proxy", action="store_true", help="不自动设置设备代理")
    ap.add_argument("--serial", default=None, help="ADB 设备序列号（覆盖 config）")
    ap.add_argument("--port", type=int, default=None, help="mitmproxy 监听端口（覆盖 config）")
    args = ap.parse_args()
    run(args.pkg, args.trigger, args.hold, args.no_proxy, args.serial, args.port)


if __name__ == "__main__":
    main()
