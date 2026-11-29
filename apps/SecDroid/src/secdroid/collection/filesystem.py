# -*- coding: utf-8 -*-
"""
应用文件系统采集（本地泄露攻击面）
==========================================

对外接口：
    list_app_files(package_name)   枚举应用私有目录全量文件清单
    read_file(file_path)           读取文件：文本直接返回内容，二进制返回本地落盘路径

设计要点：
  - 读取 /data/data/<pkg> 需要 root：按 config.ROOT_MODE（direct|su）机械拼接提权；
  - run-as 兜底（B3）：未 root 的设备上，debuggable（调试版）应用可用
    `run-as <pkg> ...` 以应用 uid 读自身私有目录。root/shell 通道失败（非 0 退出、
    权限拒绝或空清单）时自动降级到 run-as，data.access_mode 标注实际通道
    （root 模式名 / run-as / shell）；run-as 也不可用时返回明确 error，不静默返回空；
  - list 用 `ls -lR` 一次拉全量递归清单（覆盖 data/cache/databases/shared_prefs/
    files/code_cache 等全部子目录），同时返回【原始输出】与【机械解析出的文件
    路径列表】两份数据（解析只是格式化行，不是分析）；
  - read_file 的文本/二进制判定是机械规则：首 8KB 含 NUL 字节即二进制；
  - 超大文本（> config.MAX_TEXT_RETURN_BYTES，默认 2MB）不直接塞进返回值，
    而是落盘返回路径 —— 这是防内存炸裂的机械阈值，不是数据过滤；
  - 本层不判断"哪个文件是敏感泄露"，全部原样交上层 Agent。
"""

import hashlib
import os
import re

from secdroid import config
from secdroid.core import adb
from secdroid.core.result import SecResult, fail, ok, wrap_call


# ---------------------------------------------------------------------------
# 0. run-as 兜底通道（未 root 设备 + debuggable 应用）
# ---------------------------------------------------------------------------
def _run_as_available(pkg, serial: str | None = None) -> bool:
    """探测 run-as 是否可用（仅 debuggable 应用可用；机械探测，不判定漏洞）。
    部分 adb/设备 run-as 失败仍返回 0 退出码（如 "package not an application"），
    故同时校验输出含 uid= 才算可用。"""
    if not pkg:
        return False
    code, out, _err = adb.shell(f"run-as {pkg} id", serial=serial)
    return code == 0 and "uid=" in (out or "")


def _run_as_ls(pkg, target, serial: str | None = None) -> tuple:
    """run-as 通道递归列目录：adb shell run-as <pkg> ls -lR <target> -> (code, out, err)。"""
    return adb.shell(f"run-as {pkg} ls -lR {adb.shquote(target)}", serial=serial)


def _run_as_cat(pkg, file_path, serial: str | None = None):
    """run-as 通道读文件：exec-out 二进制安全，返回 (code, raw_bytes, err)。"""
    return adb.exec_out(f"run-as {pkg} cat {adb.shquote(file_path)}",
                        timeout=config.ADB_SLOW_TIMEOUT, binary=True, serial=serial)


def _pkg_of_data_path(file_path) -> str:
    """从 /data/data/<pkg>/... 路径机械提取包名，非该前缀返回 ""。"""
    if "/data/data/" not in (file_path or ""):
        return ""
    seg = file_path.split("/data/data/", 1)[1]
    return seg.split("/", 1)[0] if seg else ""


def _looks_denied(text) -> bool:
    """机械判定输出是否为权限/路径类失败文本。
    exec-out 不透传远端退出码的 adb 上，权限拒绝表现为 rc=0 + 错误文本混入输出流。"""
    blob = (text or "").lower()
    return "permission denied" in blob or "no such file or directory" in blob


# ---------------------------------------------------------------------------
# 1. list_app_files
# ---------------------------------------------------------------------------
def list_app_files(package_name: str, subdir: str = "", root: bool = True,
                   serial: str | None = None) -> SecResult:
    """
    枚举应用私有目录全量文件清单。

    :param package_name: 目标应用包名
    :param subdir:       可选；只枚举某个子目录（如 "databases"、"cache"）。
                         留空 = 从 /data/data/<pkg> 全量递归。
    :param root:         是否先走 root 通道（默认 True；失败自动降级 run-as）
    :return data: {"base_path","raw_output","files":[{"path","type","size","perms"}],
                   "count","access_mode"}；access_mode 标注实际通道（root 模式名/run-as/shell）
    """
    return wrap_call(_list_app_files, package_name, subdir, root, serial)


def _list_app_files(package_name, subdir, root, serial=None) -> SecResult:
    pkg = (package_name or "").strip()
    if not pkg:
        return fail("package_name 不能为空")
    if "/" in pkg or "\\" in pkg or ".." in pkg:
        return fail(f"package_name 非法（不应包含路径分隔符）: {pkg}")

    base = f"/data/data/{pkg}"
    target = "{}/{}".format(base, subdir.strip("/")) if subdir and subdir.strip() else base
    cmd = f"ls -lR {target}"
    code, out, err = adb.exec_out(cmd, timeout=config.ADB_SLOW_TIMEOUT, root=root, serial=serial)
    raw_output = out
    files = _parse_ls_lr(raw_output, target)
    access_mode = config.ROOT_MODE if root else "shell"

    # 主通道失败判定：非 0 退出 / 权限或路径错误文本（exec-out 不透传退出码时
    # 表现为 rc=0 + 错误文本混入输出）/ 空清单
    primary_failed = code != 0 or _looks_denied(raw_output) or _looks_denied(err)

    # root/shell 通道失败 -> run-as 兜底（B3）：未 root 设备上 debuggable 应用
    # 可用 run-as 以自身 uid 读私有目录
    if (primary_failed or not files) and _run_as_available(pkg, serial=serial):
        _c2, out2, _e2 = _run_as_ls(pkg, target, serial=serial)
        f2 = _parse_ls_lr(out2, target)
        if (out2.strip() and not _looks_denied(out2)
                and (f2 or "total " in out2)):
            raw_output, code = out2, 0
            files = f2
            access_mode = "run-as"
            primary_failed = False

    if primary_failed or code != 0:
        return fail(f"ls -lR 失败(code={code}): {(err.strip() or raw_output.strip())[:300]}（root={config.ROOT_MODE} 模式；私有目录需 root，"
                    "或 debuggable 应用的 run-as）"
                    ,
                    data={"base_path": base, "raw_output": raw_output,
                          "access_mode": access_mode})
    if not files and not raw_output.strip():
        # 无任何输出（可能权限被静默拒绝），同样如实报错
        return fail("ls -lR 无任何输出（可能权限不足）；私有目录读取需 root，"
                    "或 debuggable 应用的 run-as",
                    data={"base_path": base, "raw_output": raw_output,
                          "access_mode": access_mode})

    # Token 优化（B4）：成功路径不含 raw_output（与 files 列表重复且体积大）；
    # 失败路径仍保留 raw_output 供排查
    return ok({
        "base_path": base,
        "target": target,
        "files": files,
        "count": len(files),
        "root_mode": config.ROOT_MODE,
        "access_mode": access_mode,
    })


# ls -l 行结构：perms links owner group size <date/time...> name
# 日期时间可能为：ISO+时间(2024-01-01 10:00) / 月日时间(Jan 5 10:00) / 月日年(Jan 5 2024)
_LS_LINE_RE = re.compile(
    r'^(?P<perms>[-bcdlps][rwxstST-]{9})\s+'
    r'(?P<links>\d+)\s+(?P<owner>\S+)\s+(?P<group>\S+)\s+(?P<size>\d+)\s+'
    r'(?P<datetime>\d{4}-\d{2}-\d{2}\s+\d{1,2}:\d{2}'
    r'|[A-Za-z]{3}\s+\d{1,2}(?:\s+\d{1,2}:\d{2}|\s+\d{4})'
    r'|\d{1,2}:\d{2}|\d{4}-\d{2}-\d{2})\s+'
    r'(?P<name>\S.*)$'
)


def _parse_ls_lr(raw_output: str, base_target: str) -> list:
    """
    机械解析 toybox `ls -lR` 输出为文件清单（纯文本行格式化，非语义分析）。
    兼容 ISO 日期(2024-01-01 10:00)、月日时间(Jan 5 10:00)、月日年(Jan 5 2024) 三种格式，
    文件名可含空格。
    """
    files = []
    current_dir = base_target
    for line in raw_output.splitlines():
        line = line.rstrip()
        if not line:
            continue
        if line.endswith(":") and not line.startswith(("total ", "-")):
            current_dir = line[:-1]
            continue
        if line.startswith("total "):
            continue
        m = _LS_LINE_RE.match(line)
        if not m:
            continue
        perms = m.group("perms")
        ftype = ("dir" if perms.startswith("d")
                 else "link" if perms.startswith("l") else "file")
        try:
            size = int(m.group("size"))
        except ValueError:
            size = -1
        name = m.group("name").split(" -> ")[0]  # 软链接只保留自身路径
        files.append({
            "path": "{}/{}".format(current_dir.rstrip("/"), name),
            "type": ftype,
            "size": size,
            "perms": perms,
        })
    return files


# ---------------------------------------------------------------------------
# 2. read_file
# ---------------------------------------------------------------------------
def _is_binary(head: bytes) -> bool:
    """机械二进制判定：首块字节中含 NUL(\\x00) 即视为二进制（业界通用规则）。"""
    return b"\x00" in head[:8192]


def read_file(file_path: str, root: bool = True, serial: str | None = None) -> SecResult:
    """
    读取设备上一个文件（通常位于应用私有目录，也可读任意路径）。

    判定与返回规则（确定性）：
      - 文本且大小 <= config.MAX_TEXT_RETURN_BYTES -> data["content"] 直接返回原文；
      - 二进制 或 超大文本 -> 原始字节落盘到 data/binary_files/，
        data["local_path"] 返回绝对路径（二进制返回路径正是需求书要求）；
      - 同时返回 size / sha256 供上层比对，access_mode 标注实际读取通道；
      - root/shell 通道读 /data/data/<pkg>/... 失败时自动降级 run-as（debuggable 应用）。

    :param file_path: 设备上的绝对路径，如 /data/data/com.foo/databases/user.db
    :param root:      是否先走 root 通道
    """
    return wrap_call(_read_file, file_path, root, serial)


def _read_file(file_path, root, serial=None) -> SecResult:
    file_path = (file_path or "").strip()
    if not file_path.startswith("/"):
        return fail(f"file_path 必须是设备上的绝对路径，收到: {file_path}")

    code, raw, err = adb.exec_out(f"cat {adb.shquote(file_path)}",
                                  timeout=config.ADB_SLOW_TIMEOUT, root=root, binary=True,
                                  serial=serial)
    stderr_text = err.strip()
    access_mode = config.ROOT_MODE if root else "shell"

    # 主通道失败判定（exec-out 不透传远端退出码的 adb 上，权限拒绝表现为
    # rc=0 + 错误文本混入 stdout，故对输出文本一并机械判定）
    out_text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    denied = _looks_denied(out_text) or _looks_denied(stderr_text)
    failed = code != 0 or not raw or denied

    # run-as 兜底（B3）：对 /data/data/<pkg>/ 路径，未 root 设备上 debuggable
    # 应用可用 run-as 以自身 uid 读自身私有文件
    if failed and "/data/data/" in file_path:
        pkg_from_path = _pkg_of_data_path(file_path)
        if pkg_from_path and _run_as_available(pkg_from_path, serial=serial):
            _c2, raw2, err2 = _run_as_cat(pkg_from_path, file_path, serial=serial)
            t2 = raw2.decode("utf-8", errors="replace") if isinstance(raw2, (bytes, bytearray)) else str(raw2 or "")
            if raw2 and not _looks_denied(t2):
                raw, code, stderr_text = raw2, 0, (err2 or "").strip()
                access_mode = "run-as"
                denied = False

    if code != 0 or denied:
        # 区分"文件不存在"与"权限不足"仅靠原样透传 stderr/输出文本，本层不做解读
        return fail(f"cat 失败(code={code}): {(stderr_text or out_text).strip()[:200]}（私有文件需 root，或 debuggable 应用的 run-as）"
                    )

    size = len(raw)
    sha256 = hashlib.sha256(raw).hexdigest()

    if _is_binary(raw) or size > config.MAX_TEXT_RETURN_BYTES:
        config.ensure_dirs()
        safe_name = file_path.strip("/").replace("/", "__")
        local_path = os.path.join(str(config.BINARY_DUMP_DIR), safe_name)
        with open(local_path, "wb") as f:
            f.write(raw)
        return ok({
            "kind": "binary" if _is_binary(raw) else "text_oversize",
            "local_path": os.path.abspath(local_path),
            "size": size,
            "sha256": sha256,
            "device_path": file_path,
            "access_mode": access_mode,
            "note": "二进制或超大文件已原样落盘，未做任何解析",
        })

    from secdroid.core.runner import _decode
    return ok({
        "kind": "text",
        "content": _decode(raw),
        "size": size,
        "sha256": sha256,
        "device_path": file_path,
        "access_mode": access_mode,
    })


# ---------------------------------------------------------------------------
# SQLite 结构化提取：复用 read_file（run-as 兜底）取回后用本地 sqlite3 解析
# ---------------------------------------------------------------------------
def dump_sqlite(device_path: str, max_rows: int = 20, serial: str | None = None) -> SecResult:
    return wrap_call(_dump_sqlite, device_path, max_rows, serial)


def _dump_sqlite(device_path, max_rows, serial=None) -> SecResult:
    import sqlite3
    rf = _read_file(device_path, root=True, serial=serial)  # root 失败自动 run-as 兜底
    if not rf.get("success"):
        return fail("读取数据库文件失败: {}".format(rf.get("error")))
    rd = rf.get("data") or {}
    local = rd.get("local_path")
    if not local:
        if rd.get("kind") == "text" and rd.get("content") is not None:
            return fail("目标不是 SQLite 数据库（文本内容）: kind=text")
        return fail("未取得本地落盘文件（kind={}）".format(rd.get("kind")))
    try:
        conn = sqlite3.connect(local)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        tables = [r[0] for r in cur.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        out_tables = {}
        for t in tables:
            safe_t = t.replace('"', '""')
            cols = [c[1] for c in cur.execute(f'PRAGMA table_info("{safe_t}")')]
            rows = cur.execute(f'SELECT * FROM "{safe_t}" LIMIT {max(1, int(max_rows))}').fetchall()
            out_tables[t] = {
                "columns": cols,
                "rows": [dict(r) for r in rows],
                "row_sample": len(rows),
            }
        conn.close()
        return ok({
            "device_path": device_path,
            "local_path": local,
            "sha256": rd.get("sha256"),
            "access_mode": rd.get("access_mode"),
            "tables": out_tables,
            "table_count": len(out_tables),
        })
    except sqlite3.Error as e:
        return fail(f"SQLite 解析失败（文件可能加密/损坏/非 SQLite）: {e}")
