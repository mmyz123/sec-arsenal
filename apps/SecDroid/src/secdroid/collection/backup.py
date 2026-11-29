# -*- coding: utf-8 -*-
"""allowBackup 实际利用：adb backup 提取 + ab 文件解析
==================================================

对外接口：
    backup_extract(pkg, timeout=90) -> 实际执行 adb backup（自动点击设备确认框）
                                       并解析 ab 文件成员（未加密时解出 tar 清单）。

边界：Android 12+ 对 adb backup 收紧（可能返回空备份），结果如实返回——
"提取到 0 个成员"本身就是 allowBackup 有效性的一次真实验证。
"""

import os
import re
import subprocess
import threading
import time
import zlib

from secdroid import config
from secdroid.core import adb, runner
from secdroid.core.result import SecResult, fail, ok, wrap_call


def _auto_confirm_dialog(serial: str, stop_event, timeout: float) -> int:
    """备份确认框自动点击：轮询 UI 树找"备份/BACK UP"按钮并点掉。返回点击次数。"""
    import secdroid.device.ui as m2
    clicks = 0
    deadline = time.time() + timeout
    texts = ("备份我的数据", "BACK UP MY DATA", "备份")
    while time.time() < deadline and not stop_event.is_set():
        r = m2.get_ui_tree()
        if r.get("success"):
            xml = (r.get("data") or {}).get("xml", "")
            for text in texts:
                idx = xml.find(text)
                if idx == -1:
                    continue
                seg = xml[max(0, idx - 600): idx + 200]
                bidx = seg.rfind("bounds=")
                if bidx == -1:
                    continue
                bounds = seg[bidx: bidx + 40]
                code, out, _e = adb.shell(
                    f"input tap {_bounds_center(bounds)}", timeout=15)
                if code == 0:
                    clicks += 1
                break
        time.sleep(1.0)
    return clicks


def _bounds_center(bounds_attr: str):
    m = re.search(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds_attr)
    if not m:
        return ""
    x1, y1, x2, y2 = map(int, m.groups())
    return f"{(x1 + x2) // 2},{(y1 + y2) // 2}"


_AB_MAGIC = b"ANDROID BACKUP"
_AB_HEADER_LINES = 4          # magic + version + compression + encryption
_AB_READLINE_LIMIT = 1 << 16  # 单行读取上限（头部行都很短，防异常文件撑爆内存）


class _ZlibStream:
    """tarfile stream 模式所需的只读 fileobj：增量解压，内部缓冲 <=2MB+一块。

    （原内嵌在 _parse_ab 函数体里，每次调用重建一次；无闭包依赖，提为模块级。）
    """
    __slots__ = ("_buf", "_dec", "_fh")

    def __init__(self, fh):
        self._dec = zlib.decompressobj()
        self._fh = fh
        self._buf = bytearray()

    def read(self, n=-1):
        while n < 0 or len(self._buf) < n:
            chunk = self._fh.read(1 << 20)
            if not chunk:
                break
            self._buf += self._dec.decompress(chunk)
        if n < 0 or n > len(self._buf):
            out = bytes(self._buf)
            self._buf.clear()
            return out
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out


def _read_ab_header(fh):
    """读取 .ab 头部 _AB_HEADER_LINES 行 -> (header: list[str] | None, err: dict | None)。

    header 为 [magic, version, compression, encryption]；err 为不可继续的错误信息。
    """
    first = fh.readline(_AB_READLINE_LIMIT)
    if not first.startswith(_AB_MAGIC):
        return None, {"valid": False, "note": "非 ab 格式（备份被设备拒绝或未生成）"}
    lines = [first]
    for _ in range(_AB_HEADER_LINES - 1):
        line = fh.readline(_AB_READLINE_LIMIT)
        if not line:
            break
        lines.append(line)
    if len(lines) < _AB_HEADER_LINES:
        return None, {"valid": False, "note": "ab 头不完整"}
    return [l.rstrip(b"\n").decode("ascii", "replace") for l in lines[:_AB_HEADER_LINES]], None


def _scan_ab_members(fh, header, max_members):
    """顺序扫描 tar 成员（stream 模式，不 seek）。

    返回 (info_update, note)：成功时 info_update 含
    members/member_count/total_size_bytes，note 为 None；
    失败时 info_update 为空 dict，note 为降级说明。
    """
    import tarfile
    try:
        stream = _ZlibStream(fh) if header[2] == "1" else fh
        with tarfile.open(fileobj=stream, mode="r|*") as tf:
            names, count, total = [], 0, 0
            for member in tf:
                count += 1
                total += member.size
                if len(names) < max_members:
                    names.append(member.name)
    except zlib.error as e:
        return {}, f"解压失败（可能是空备份/受限备份）: {e}"
    except (tarfile.TarError, EOFError, OSError) as e:
        return {}, f"tar 解析失败（可能是空备份）: {e}"
    return {"members": names, "member_count": count, "total_size_bytes": total}, None


def _parse_ab(ab_path: str, max_members: int = 200) -> dict:
    """流式解析 .ab：只读 _AB_HEADER_LINES 行头部 + tar 顺序扫描（stream 模式）。

    .ab 可达数百 MB——旧实现整体 f.read()+zlib.decompress 会双份拷贝进内存；
    现 zlib 增量解压 + tarfile "r|*" 顺序迭代，内存占用与文件大小无关。
    """
    try:
        fh = open(ab_path, "rb")
    except OSError as e:
        return {"valid": False, "note": f"备份文件不可读: {e}"}
    try:
        header, err = _read_ab_header(fh)
        if err is not None:
            return err
        info = {"valid": True, "magic": header[0], "version": header[1],
                "compression": header[2], "encryption": header[3],
                "members": [], "member_count": 0}
        if header[3] != "none":
            info["note"] = "备份已加密（用户设置了加密密码），本层不解密"
            return info
        update, note = _scan_ab_members(fh, header, max_members)
        info.update(update)
        if note is not None:
            info["note"] = note
        return info
    finally:
        fh.close()


def backup_extract(pkg: str, timeout: float = 90.0) -> SecResult:
    return wrap_call(_backup_extract, pkg, timeout)


def _backup_extract(pkg, timeout) -> SecResult:
    pkg = str(pkg or "").strip()
    if not pkg:
        return fail("pkg 不能为空")
    config.ensure_dirs()
    ab_path = os.path.join(str(config.DATA_DIR), "backups",
                           "{}_{}.ab".format(pkg, time.strftime("%Y%m%d_%H%M%S")))
    os.makedirs(os.path.dirname(ab_path), exist_ok=True)
    serial = adb.get_serial()
    adb_path = config.resolve_adb_path()
    args = [adb_path, "-s", serial, "backup", "-f", ab_path, "-noapk", pkg]
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            creationflags=runner.creation_flags())
    stop = threading.Event()

    confirm = {}
    t = threading.Thread(target=lambda: confirm.update(
        {"clicks": _auto_confirm_dialog(serial, stop, timeout)}), daemon=True)
    t.start()
    proc.wait(timeout=timeout + 30)
    stop.set()
    t.join(timeout=5)

    if not os.path.isfile(ab_path) or os.path.getsize(ab_path) == 0:
        return fail("adb backup 未生成备份文件（设备可能拒绝/超时未确认）",
                    data={"ab_path": ab_path, "confirm_clicks": confirm.get("clicks", 0)})
    parsed = _parse_ab(ab_path)
    return ok({
        "ab_path": ab_path,
        "confirm_clicks": confirm.get("clicks", 0),
        "parsed": parsed,
        "note": ("提取到备份 = allowBackup 真实可利用；"
                 "0 成员/被拒 = Android 12+ 收紧后该属性收效有限的实证"),
    })
