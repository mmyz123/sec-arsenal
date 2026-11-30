# -*- coding: utf-8 -*-
r"""
Frida-server 一键部署助手（一次性工具，不属于 8 大运行时模块）
============================================================

本文件只做一件事：把"frida-server（android 版）二进制"推送到已 root 的模拟器
并后台启动、验证端口监听。它由国务院院外人工 / 上层 Agent 在"部署阶段"显式调用，
不属于运行时执行底座的 8 大接口（ frida_exec_script 只负责 attach/exec，
绝不自动部署 server —— 严格遵循"底座不自带智能、不自动兜底"的强制定位）。

前置（必须）：
  * 模拟器已 root 且 adb 可达（本工具通过 config.ADB_SERIAL 选择设备）；
  * 一份与本机 pip frida 版本一致的 android frida-server 二进制
    （例如 frida-server-17.17.0-android-x86_64）。

获取二进制（任选其一）：
  1) 已预置于 C:\Tools\frida\frida-server-17.17.0-android-x86_64（无需操作）；
  2) 联网机器：把 frida-server-<ver>-android-<arch> 放到桌面/下载目录，或指定 --frida-server 路径；
  2) 本工具带 best-effort 下载（auto_download=True 时尝试多个镜像，本沙箱网络受限会失败）；
  3) 注意：桌面上的 Florida-main 是 frida 源码仓库，离线无法编译，需提供编译好的二进制。

用法（命令行）：
  python tools/deploy_frida.py                       # 自动在 C:\Tools\frida / 桌面 / 下载目录搜索 frida-server 二进制
  python tools/deploy_frida.py --frida-server D:\frida-server-17.17.0-android-x86_64
  python tools/deploy_frida.py --download           # 联网时自动下载

用法（导入）：
  from tools.deploy_frida import deploy_frida
  r = deploy_frida()              # 返回 {"success":bool,"data":any,"error":"文本"}
"""

import os
import sys
import time

# 让本文件既能被 `python tools/deploy_frida.py` 直接运行，也能被 `from tools.deploy_frida import ...` 导入
_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.dirname(_THIS_DIR)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)
sys.path.insert(0, os.path.join(_PROJECT_ROOT, "src"))

import secdroid.config as config  # noqa: E402
from secdroid.core import adb  # noqa: E402
from secdroid.core.result import ok, fail  # noqa: E402

# ---------------------------------------------------------------------------
# 常量（与 pip frida 版本严格对应）
# ---------------------------------------------------------------------------
FRIDA_VERSION = "17.17.0"
FRIDA_ARCH = "android-x86_64"
DEVICE_PATH = "/data/local/tmp/frida-server"
DEVICE_LOG = "/data/local/tmp/frida.log"
DEVICE_PORT = 27042
# 27042 的 16 进制（/proc/net/tcp 端口字段用小端 16 进制表示）
_PORT_HEX = "{:04X}".format(DEVICE_PORT).lower()  # '698a'

# 自动搜索二进制的候选目录（仅本机常见落点，不递归全盘避免超时）
_SEARCH_DIRS = [
    r"C:\Tools\frida",  # 统一工具目录：frida-server 常驻位置（优先）
    os.path.join(os.path.expanduser("~"), "Desktop"),
    os.path.join(os.path.expanduser("~"), "Downloads"),
    os.path.join(os.path.expanduser("~"), "AppData", "Local", "Temp"),
    _PROJECT_ROOT,
]

_DOWNLOAD_MIRRORS = [
    "https://github.com/frida/frida/releases/download/{ver}/frida-server-{ver}-{arch}.xz",
    "http://gh.api.99988866.xyz/https://github.com/frida/frida/releases/download/{ver}/frida-server-{ver}-{arch}.xz",
    "https://gh-proxy.com/https://github.com/frida/frida/releases/download/{ver}/frida-server-{ver}-{arch}.xz",
    "https://ghfast.top/https://github.com/frida/frida/releases/download/{ver}/frida-server-{ver}-{arch}.xz",
    "https://mirror.ghproxy.com/https://github.com/frida/frida/releases/download/{ver}/frida-server-{ver}-{arch}.xz",
    "https://gh.llkk.cc/https://github.com/frida/frida/releases/download/{ver}/frida-server-{ver}-{arch}.xz",
]


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------
def _is_elf(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except Exception:
        return False


def _find_local_binary(explicit: str = ""):
    """按 显式路径 -> 候选目录文件名匹配(ELF) 机械定位二进制。找不到返回 ''。"""
    if explicit:
        if not os.path.isfile(explicit):
            return ""
        if not _is_elf(explicit):
            # 允许传入 .xz：交给调用方解压（这里仅返回路径，下载流程会处理）
            return explicit
        return explicit

    names = ("frida-server", "frida-server-" + FRIDA_VERSION + "-x86_64",
             "frida-server-" + FRIDA_VERSION + "-" + FRIDA_ARCH)
    for d in _SEARCH_DIRS:
        if not os.path.isdir(d):
            continue
        for entry in os.listdir(d):
            full = os.path.join(d, entry)
            if not os.path.isfile(full):
                continue
            if entry in names or entry.startswith("frida-server") and not entry.endswith((".xz", ".zip", ".gz")):
                if _is_elf(full):
                    return full
    return ""


def _decompress_xz(xz_path: str, out_path: str) -> str:
    import lzma
    with lzma.open(xz_path, "rb") as f:
        data = f.read()
    with open(out_path, "wb") as f:
        f.write(data)
    return out_path


def _download(version: str, arch: str, dest_xz: str) -> str:
    """best-effort 多镜像下载，成功返回解压后的二进制路径，否则抛异常。"""
    import urllib.request
    for tpl in _DOWNLOAD_MIRRORS:
        url = tpl.format(ver=version, arch=arch)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "curl/8.0"})
            with urllib.request.urlopen(req, timeout=300) as r:
                data = r.read()
            if len(data) < 1_000_000:
                continue
            with open(dest_xz, "wb") as f:
                f.write(data)
            out = dest_xz[:-3] if dest_xz.endswith(".xz") else (dest_xz + ".bin")
            return _decompress_xz(dest_xz, out)
        except Exception as e:  # noqa: BLE001
            last = e
    raise RuntimeError("所有镜像下载失败（本沙箱网络受限）。请手动下载 frida-server-{}-{}.xz 后传入 --frida-server 路径。最后错误: {}".format(version, arch, last))


def _port_listening() -> bool:
    """通过 /proc/net/tcp 机械检查设备端 27042 是否处于 LISTEN(0A) 状态。"""
    try:
        code, out, _ = adb.exec_out("cat /proc/net/tcp 2>/dev/null; cat /proc/net/tcp6 2>/dev/null",
                                     root=True)
        if code != 0:
            return False
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4:
                continue
            local = parts[1]            # 形如 00000000:698A
            state = parts[3]            # 0A = LISTEN
            if ":" in local and local.split(":")[1].lower() == _PORT_HEX and state.lower() == "0a":
                return True
    except Exception:
        return False
    return False


# ---------------------------------------------------------------------------
# 主入口（返回标准三字段信封）
# ---------------------------------------------------------------------------
def deploy_frida(frida_server_path: str = "", version: str = FRIDA_VERSION,
                 arch: str = FRIDA_ARCH, auto_download: bool = False,
                 start: bool = True) -> dict:
    """
    部署 frida-server 到模拟器。
    :param frida_server_path: 本地二进制（或 .xz）绝对路径；空=自动搜索/下载。
    :param version/arch:       期望的 frida 版本/架构（须与 pip frida 一致）。
    :param auto_download:      找不到本地二进制时是否 best-effort 联网下载。
    :param start:             推送后是否启动（False=只推送不启动）。
    """
    # 0. 基本环境
    adb_path = config.resolve_adb_path()
    if not adb_path:
        return fail("未找到 adb.exe，请设置 A2_ADB_PATH 或把 adb 放入 PATH。")
    try:
        serial = adb.get_serial()
    except Exception as e:  # noqa: BLE001
        return fail("确定设备序列号失败: {}".format(e))

    # 1. 定位/获取二进制
    local = _find_local_binary(frida_server_path)
    if not local:
        if auto_download:
            try:
                tmp_xz = os.path.join(config.DATA_DIR, "frida-server-{}-{}.xz".format(version, arch))
                config.ensure_dirs()
                local = _download(version, arch, tmp_xz)
            except Exception as e:  # noqa: BLE001
                return fail("自动下载失败: {}".format(e))
        else:
            return fail("未找到本地 frida-server 二进制。请把它放到桌面/下载目录，或用 "
                        "--frida-server 指定路径，或传 auto_download=True 联网下载。")

    # 若是 .xz 压缩包，先解压
    if local.endswith(".xz"):
        try:
            bin_path = os.path.join(config.DATA_DIR, "frida-server")
            config.ensure_dirs()
            local = _decompress_xz(local, bin_path)
        except Exception as e:  # noqa: BLE001
            return fail("xz 解压失败（文件可能不完整/损坏）: {}".format(e))

    if not _is_elf(local):
        return fail("指定的文件不是 ELF 可执行（不是 android frida-server 二进制）: {}".format(local))

    # 2. 推送
    code, out, err = adb.push(local, DEVICE_PATH, timeout=config.ADB_SLOW_TIMEOUT)
    if code != 0:
        return fail("adb push 失败(code={}): {}".format(code, (err or out).strip()))

    # 3. 赋可执行权限
    code, out, err = adb.shell("chmod 0755 {}".format(DEVICE_PATH), root=True)
    if code != 0:
        return fail("chmod 失败(code={}): {}".format(code, (err or out).strip()))

    if not start:
        return ok({"pushed": DEVICE_PATH, "started": False, "note": "已推送但未启动"})

    # 4. 先杀掉可能已存在的旧进程（按路径 kill，失败忽略）
    adb.shell("pkill -f {} 2>/dev/null; sleep 0.3".format(DEVICE_PATH), root=True)
    # 5. 后台启动（setsid 脱离 adb 会话，输出重定向到日志）
    #    必须带 -D 让 frida-server 在设备端监听 TCP 27042；再由 `adb forward` 把宿主
    #    27042 映射到设备 27042，frida 客户端才能经 TCP 通道完成 attach 注入。
    code, out, err = adb.shell(
        "setsid {} -D >{} 2>&1 </dev/null &".format(DEVICE_PATH, DEVICE_LOG), root=True)
    if code != 0:
        return fail("启动命令执行失败(code={}): {}".format(code, (err or out).strip()))

    # 6. 建立 adb 端口转发：宿主 27042 -> 设备 27042（frida 客户端 attach 走 TCP 通道必需）
    fwd_ok = None
    try:
        code, out, err = adb.host_cmd(["forward", "tcp:{}".format(DEVICE_PORT), "tcp:{}".format(DEVICE_PORT)])
        fwd_ok = (code == 0)
    except Exception as e:  # noqa: BLE001
        fwd_ok = "forward 失败: {}".format(e)

    # 7. 用 frida 客户端做一次真实握手：能枚举进程即证明连接/注入链路通畅
    frida_ok = None
    try:
        import frida  # noqa
        dev = frida.get_device(serial, timeout=10)
        procs = dev.enumerate_processes()
        frida_ok = {"device_id": dev.id, "process_count": len(procs)}
        listening = bool(procs)
    except Exception as e:  # noqa: BLE001
        listening = False
        frida_ok = "frida 握手失败: {}".format(e)

    if not listening:
        _, log_out, _ = adb.exec_out("cat {}".format(DEVICE_LOG), root=True)
        return fail("frida-server 启动后无法与客户端建立会话（enumerate_processes 失败）。设备日志:\n{}".format(log_out.strip()[:500]),
                    data={"device_log": log_out.strip()[:800]})

    return ok({
        "device": serial,
        "version": version,
        "arch": arch,
        "server_path_on_device": DEVICE_PATH,
        "listen_port": DEVICE_PORT,
        "listening": True,
        "adb_forward_set": fwd_ok,
        "frida_handshake": frida_ok,
        "note": "frida-server 以 -D 启动，并已 adb forward tcp:27042->27042；frida 客户端经 TCP 通道 attach",
        "device_log_tail": "",
    })


def stop_frida() -> dict:
    """停止设备端 frida-server（仅杀进程，不删二进制）。"""
    try:
        serial = adb.get_serial()
    except Exception as e:  # noqa: BLE001
        return fail("确定设备序列号失败: {}".format(e))
    code, out, err = adb.shell("pkill -f {} 2>/dev/null; echo done".format(DEVICE_PATH), root=True)
    return ok({"device": serial, "killed": True, "stdout": out.strip(), "stderr": err.strip()})


# ---------------------------------------------------------------------------
# 命令行入口
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="部署 frida-server 到已 root 模拟器")
    ap.add_argument("--frida-server", default="", help="本地 frida-server 二进制(.xz 亦可)路径")
    ap.add_argument("--download", action="store_true", help="找不到本地二进制时联网下载")
    ap.add_argument("--no-start", action="store_true", help="只推送不启动")
    ap.add_argument("--stop", action="store_true", help="仅停止设备端 frida-server")
    ap.add_argument("--version", default=FRIDA_VERSION)
    ap.add_argument("--arch", default=FRIDA_ARCH)
    args = ap.parse_args()

    if args.stop:
        print(stop_frida())
        sys.exit(0)

    r = deploy_frida(frida_server_path=args.frida_server, version=args.version,
                     arch=args.arch, auto_download=args.download, start=not args.no_start)
    print(r)
    sys.exit(0 if r["success"] else 1)
