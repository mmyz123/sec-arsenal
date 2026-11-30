#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""一键启动移动端动态测试环境（MuMu + mitmproxy + Frida）
==========================================================

自动检查并补齐：
  1. MuMu 模拟器已连接
  2. mitmproxy 在跑 + 设备代理已设置
  3. Frida server 在设备端运行

幂等可重入：缺什么补什么，已就绪的跳过。

用法：
  python tools/mumu_bootstrap.py                    # 完整补齐
  python tools/mumu_bootstrap.py --only-proxy       # 只补 mitmproxy
  python tools/mumu_bootstrap.py --only-frida       # 只补 Frida server
  python tools/mumu_bootstrap.py --port 16384       # 指定 adb 端口
"""

import argparse
import os
import shutil
import socket
import subprocess
import sys
import time

# 项目根目录
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

import secdroid.config as config
from secdroid.core import adb as cadb
from secdroid.core import emulator

# MuMu 路径候选
_MUMU_MANAGER_CANDIDATES = [
    r"C:\Program Files\Netease\MuMu\nx_main\MuMuManager.exe",
    r"D:\Program Files\Netease\MuMu\nx_main\MuMuManager.exe",
    r"C:\Program Files\Netease\MuMu Player 12\shell\MuMuManager.exe",
    r"C:\Program Files\Netease\MuMuPlayer-12.0\shell\MuMuManager.exe",
]

# frida-server 路径
FRIDA_SERVER_DEVICE = "/data/local/tmp/frida-server"


def _find_mumu_manager():
    """查找 MuMuManager.exe 路径。"""
    adb_path = config.resolve_adb_path()
    cands = []
    if adb_path:
        cands.append(os.path.join(os.path.dirname(adb_path), "MuMuManager.exe"))
    cands += _MUMU_MANAGER_CANDIDATES
    for c in cands:
        if os.path.isfile(c):
            return c
    return ""


def _find_frida_server_local():
    """查找本地 frida-server 二进制。"""
    # 常见路径
    candidates = [
        os.path.join(PROJECT_ROOT, "tools", "frida", "frida-server"),
        os.path.join(PROJECT_ROOT, "golden_env", "frida", "frida-server"),
        os.path.expanduser("~/.local/share/frida/frida-server"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    # 尝试 frida 命令查找
    try:
        result = subprocess.run(["frida", "--version"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
        if result.returncode == 0:
            # frida 版本已知，尝试常见路径
            pass
    except FileNotFoundError:
        pass
    return ""


def _port_in_use(port, host="127.0.0.1"):
    """检查端口是否被占用。"""
    with socket.socket() as s:
        try:
            s.settimeout(2)
            s.connect((host, port))
            return True
        except OSError:
            return False


def _get_proxy_host():
    """返回设备视角下运行 mitmproxy 的宿主地址。

    MuMu（标准 Android 模拟器网络）里设备位于 10.0.2.x/24 NAT，
    宿主机的 IP 在设备侧固定为 10.0.2.2，而不是宿主机的局域网 IP。
    用 192.168.x.x 等设备无法路由到 mitmproxy。
    """
    return "10.0.2.2"


# ---------------------------------------------------------------------------
# 步骤 a: 确保设备已连接
# ---------------------------------------------------------------------------
def ensure_device(port=16384):
    """确保 MuMu 模拟器已连接。返回 (connected:bool, serial:str, msg:str)。"""
    print("[1/4] 检查设备连接...")

    # 先检查是否已连接
    try:
        devices = cadb.device_list()
        online = [d for d in devices if d["state"] == "device" and str(port) in d["serial"]]
        if online:
            serial = online[0]["serial"]
            print(f"  [已就绪] 设备已连接: {serial}")
            return True, serial, "已就绪"
    except Exception:
        pass

    # 尝试连接
    print(f"  [补齐] 尝试连接 127.0.0.1:{port}...")
    result = cadb.connect_emulator(port=port)
    if result.get("connected"):
        serial = result["serial"]
        print(f"  [本次补齐] 设备已连接: {serial}")
        return True, serial, "本次补齐"

    # 检查 MuMu 是否在运行
    mgr = _find_mumu_manager()
    if mgr:
        print("  [补齐] MuMu 未运行，正在启动...")
        try:
            emulator.mumu_launch(vmindex=0)
            # 轮询等待
            for i in range(24):  # 最多 120 秒
                time.sleep(5)
                try:
                    devices = cadb.device_list()
                    online = [d for d in devices if d["state"] == "device"]
                    if online:
                        serial = online[0]["serial"]
                        print(f"  [本次补齐] MuMu 已启动并连接: {serial}")
                        return True, serial, "本次补齐"
                except Exception:
                    pass
                if i % 4 == 3:
                    print(f"  [等待] MuMu 启动中... ({(i+1)*5}s)")
        except Exception as e:
            print(f"  [失败] MuMu 启动失败: {e}")
    else:
        print("  [失败] 未找到 MuMuManager.exe")

    return False, "", "失败"


# ---------------------------------------------------------------------------
# 步骤 b: 确保 mitmproxy 在跑
# ---------------------------------------------------------------------------
def ensure_proxy(port=8080, skip=False):
    """确保 mitmproxy 在跑且设备代理已设置。返回 (success:bool, msg:str)。"""
    if skip:
        print("[2/4] 跳过 mitmproxy（--only-frida）")
        return True, "跳过"

    print("[2/4] 检查 mitmproxy...")

    # 检查端口是否已占用
    if _port_in_use(port):
        print(f"  [已就绪] 端口 {port} 已被占用（假设是 mitmproxy）")
        _set_device_proxy(port)
        return True, "已就绪"

    # 启动 mitmproxy
    mitmdump = shutil.which("mitmdump") or shutil.which("mitmproxy")
    if not mitmdump:
        # 尝试 Scripts 目录
        exe_dir = os.path.dirname(sys.executable)
        for sub in ("Scripts", "bin", ""):
            cand = os.path.join(exe_dir, sub, "mitmdump.exe" if sys.platform == "win32" else "mitmdump")
            if os.path.isfile(cand):
                mitmdump = cand
                break

    if not mitmdump:
        print("  [失败] 未找到 mitmdump/mitmproxy")
        return False, "未找到 mitmdump"

    print(f"  [补齐] 启动 mitmproxy on :{port}...")
    log_path = os.path.join(config.DATA_DIR, "logs")
    os.makedirs(log_path, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    log_file = os.path.join(log_path, f"mitm_{ts}.log")

    cmd = f'"{mitmdump}" -p {port} --set flow_detail=4 > "{log_file}" 2>&1'
    creation_flags = subprocess.CREATE_NEW_CONSOLE if sys.platform == "win32" else 0
    subprocess.Popen(cmd, shell=True, creationflags=creation_flags)

    # 等待启动
    for i in range(20):
        time.sleep(1)
        if _port_in_use(port):
            print(f"  [本次补齐] mitmproxy 已启动 on :{port}")
            _set_device_proxy(port)
            return True, "本次补齐"

    print(f"  [失败] mitmproxy 启动超时")
    return False, "启动超时"


def _set_device_proxy(mitm_port):
    """设置设备 HTTP 代理指向运行 mitmproxy 的宿主机（MuMu 模拟器网络中为 10.0.2.2）。"""
    host_ip = _get_proxy_host()
    proxy = f"{host_ip}:{mitm_port}"
    print(f"  [补齐] 设置设备代理 -> {proxy}")
    try:
        cadb.shell(f"settings put global http_proxy {proxy}", timeout=10)
    except Exception as e:
        print(f"  [警告] 代理设置失败: {e}")


# ---------------------------------------------------------------------------
# 步骤 c: 确保 Frida server 在设备端运行
# ---------------------------------------------------------------------------
def ensure_frida(skip=False):
    """确保 Frida server 在设备端运行。返回 (success:bool, msg:str)。"""
    if skip:
        print("[3/4] 跳过 Frida（--only-proxy）")
        return True, "跳过"

    print("[3/4] 检查 Frida server...")

    # 检查 frida-server 是否在运行
    try:
        code, out, err = cadb.shell("pidof frida-server", timeout=10)
        pid = out.strip() if code == 0 else ""
        if pid:
            print(f"  [已就绪] frida-server 已运行 (pid={pid})")
            return True, "已就绪"
    except Exception:
        pass

    # 推送 frida-server
    local_frida = _find_frida_server_local()
    if local_frida:
        print(f"  [补齐] 推送 frida-server 到设备...")
        try:
            cadb.push(local_frida, FRIDA_SERVER_DEVICE, timeout=60)
            cadb.shell(f"chmod 755 {FRIDA_SERVER_DEVICE}", timeout=10)
        except Exception as e:
            print(f"  [警告] 推送失败: {e}")
    else:
        print("  [警告] 未找到本地 frida-server，假设设备已有")

    # 启动 frida-server
    print("  [补齐] 启动 frida-server...")
    
    # 先尝试 root 模式启动
    try:
        cadb.shell(f"nohup {FRIDA_SERVER_DEVICE} > /dev/null 2>&1 &", timeout=10, root=True)
        time.sleep(2)
        code, out, err = cadb.shell("pidof frida-server", timeout=10)
        pid = out.strip() if code == 0 else ""
        if pid:
            print(f"  [本次补齐] frida-server 已启动 (pid={pid})")
            return True, "本次补齐"
    except Exception:
        pass
    
    # 尝试非 root 模式启动
    try:
        cadb.shell(f"nohup {FRIDA_SERVER_DEVICE} > /dev/null 2>&1 &", timeout=10)
        time.sleep(2)
        code, out, err = cadb.shell("pidof frida-server", timeout=10)
        pid = out.strip() if code == 0 else ""
        if pid:
            print(f"  [本次补齐] frida-server 已启动（非 root 模式，pid={pid}）")
            return True, "本次补齐"
    except Exception:
        pass

    print("  [失败] frida-server 启动失败")
    print("  [提示] 请在 MuMu 设置中开启 root，或手动启动 frida-server")
    return False, "启动失败"


# ---------------------------------------------------------------------------
# 步骤 d: 打印环境就绪摘要
# ---------------------------------------------------------------------------
def print_summary(port, device_ok, device_msg, proxy_ok, proxy_msg, frida_ok, frida_msg, serial):
    """打印环境就绪摘要。"""
    print()
    print("=" * 50)
    print("环境就绪摘要")
    print("=" * 50)
    print(f"  设备 serial:    {serial or 'N/A'}")
    print(f"  adb 端口:       {port}")
    print(f"  设备连接:       {device_msg}")
    print(f"  mitmproxy:      {proxy_msg}")
    print(f"  Frida server:   {frida_msg}")
    print("=" * 50)

    if device_ok and proxy_ok and frida_msg != "失败":
        print()
        print("环境已就绪！可以开始动态测试。")
        print()
        print("下一步：")
        print(f"  1. 在 App 中操作以触发流量")
        print(f"  2. 查看 mitmproxy 抓包: mitmproxy (端口 8080)")
        print(f"  3. 使用 Frida 注入脚本:")
        print(f"     frida -U -p <pid> -l tools/frida/ssl_pinning_bypass.js")
    else:
        print()
        print("部分组件未就绪，请检查上述错误信息。")


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description="一键启动移动端动态测试环境（MuMu + mitmproxy + Frida）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  %(prog)s                        # 完整补齐
  %(prog)s --only-proxy           # 只补 mitmproxy
  %(prog)s --only-frida           # 只补 Frida server
  %(prog)s --port 16384           # 指定 adb 端口
        """,
    )
    parser.add_argument("--port", type=int, default=16384, help="MuMu adb 端口（默认 16384）")
    parser.add_argument("--only-proxy", action="store_true", help="只补 mitmproxy")
    parser.add_argument("--only-frida", action="store_true", help="只补 Frida server")
    args = parser.parse_args()

    skip_device = args.only_proxy or args.only_frida
    skip_proxy = args.only_frida
    skip_frida = args.only_proxy

    print("=" * 50)
    print("SecDroid 动态测试环境自动补齐")
    print("=" * 50)
    print()

    # a. 确保设备已连接
    if skip_device:
        print("[1/4] 跳过设备连接（指定了 --only-proxy 或 --only-frida）")
        device_ok, serial, device_msg = True, "", "跳过"
    else:
        device_ok, serial, device_msg = ensure_device(args.port)

    # b. 确保 mitmproxy 在跑
    proxy_ok, proxy_msg = ensure_proxy(8080, skip=skip_proxy)

    # c. 确保 Frida server 在跑
    frida_ok, frida_msg = ensure_frida(skip=skip_frida)

    # d. 打印摘要
    print_summary(args.port, device_ok, device_msg, proxy_ok, proxy_msg, frida_ok, frida_msg, serial)

    # 返回状态码
    if not device_ok or not proxy_ok or not frida_ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
