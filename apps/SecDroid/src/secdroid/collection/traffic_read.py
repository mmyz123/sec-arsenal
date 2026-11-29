# -*- coding: utf-8 -*-
"""流量读取 + 设备代理辅助 ——P10 拆分产物。

从 ``collection/traffic.py`` 原样迁出，函数体一字未改。职责边界：
  * ``get_traffic`` 家族：读 JSONL 流量文件，**原样返回原始报文**
    （不脱敏、不解析、不判断敏感）；截断只按调用方给的上限机械执行；
  * 设备代理 / CA 证书：机械执行 adb 命令（``settings put global
    http_proxy`` / ``adb push``），不做任何"是否抓到包"的判定。

依赖方向：traffic_read -> traffic_state（游标与槽状态）。

对外面（``collection.traffic`` 转发，既有调用方与测试零改动）：
    get_traffic / _get_traffic / _snapshot_reader_state / _save_reader_state
    _read_new_entries / _apply_flow_limits / _no_traffic_result
    set_device_proxy / clear_device_proxy / get_proxy_status / push_ca_cert
    （以及各自的私有实现）
"""

import json
import os

from secdroid import config
from secdroid.collection.traffic_state import _pools, _proc_lock, _slot_key
from secdroid.core import adb
from secdroid.core.logger import get_logger
from secdroid.core.result import SecResult, fail, ok, wrap_call

__all__ = [
    "_apply_flow_limits",
    "_clear_device_proxy",
    "_get_proxy_status",
    "_get_traffic",
    "_no_traffic_result",
    "_push_ca_cert",
    "_read_new_entries",
    "_save_reader_state",
    "_set_device_proxy",
    "_snapshot_reader_state",
    "clear_device_proxy",
    "get_proxy_status",
    "get_traffic",
    "push_ca_cert",
    "set_device_proxy",
]

_log = get_logger("collection.traffic")


def get_traffic(incremental: bool = True, max_body_chars: int | None = None,
                max_flows: int | None = None, serial: str | None = None) -> SecResult:
    """
    读取该 serial 槽 mitm 采集的原始流量记录（JSONL 每行一条 flow）。

    :param incremental: True=只返回上次调用之后新增的流量（增量游标）；
                        False=返回当前 session 文件中的全部流量。
    :param max_body_chars: 可选；req_body/resp_body 超过该长度截断并标
                        req_body_truncated/resp_body_truncated=true（默认不截断）。
                        推荐 2000。base64 二进制 body 不截断。
    :param max_flows: 可选；返回的 flow 条数上限（取最新 N 条，默认不限）。
                        推荐 200。
    :param serial: 目标设备 serial（None=默认槽）。
    :return data: {"count","entries":[{time,url,method,status,headers,req_body,resp_body,...}],
                   "traffic_file","truncated"}
    """
    return wrap_call(_get_traffic, incremental, max_body_chars, max_flows, serial)


def _snapshot_reader_state(serial=None):
    """取读侧游标（持锁）：返回 (path, offset, cache, running)。

    换了流量文件（path 与游标记录的不一致）时游标归零、缓存清空，
    保证新 session 从头读而不是读到旧偏移。

    注意：本函数内部不再调 _slot()——_slot() 自己也要拿 _proc_lock，
    而 _proc_lock 是非重入的 threading.Lock，嵌套会死锁。
    """
    with _proc_lock:
        st = _pools[_slot_key(serial)]
        path = st["traffic_file"]
        same = st["_read_path"] == path
        offset = st["_read_offset"] if same else 0
        cache = list(st["_entries_cache"]) if same else []
        st["_read_path"] = path
        running = st["process"] is not None and st["process"].poll() is None
    return path, offset, cache, running


def _save_reader_state(offset, cache, serial=None):
    """回写读侧游标与条目缓存（持锁）。"""
    with _proc_lock:
        st = _pools[_slot_key(serial)]
        st["_read_offset"] = offset
        st["_entries_cache"] = cache


def _read_new_entries(path, offset, cache):
    """只解析上次游标之后的新增行（增量与全量共用游标）。

    返回 (new_entries, new_offset, cache)。文件被截断/重建时自动从头重读。
    """
    new_entries = []
    with open(path, encoding="utf-8", errors="replace") as f:
        if os.path.getsize(path) < offset:
            offset, cache = 0, []  # 文件被截断/重建 -> 从头重读
        if offset:
            f.seek(offset)
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                new_entries.append(json.loads(line))
            except json.JSONDecodeError:
                # 未写完整的行（进程被杀瞬间可能发生）原样放入 error 字段，不丢弃
                new_entries.append({"_raw_broken_line": line})
    return new_entries, os.path.getsize(path), cache


def _apply_flow_limits(entries, max_flows, max_body_chars):
    """Token 优化（B1）：可选 body 截断 + 条数上限（默认不生效）。

    参数非法时按原行为降级：max_flows 非法 -> 不设上限；
    max_body_chars 非法 -> 不截断。均不中断查询。
    """
    if max_flows:
        try:
            entries = entries[-max(1, int(max_flows)):]
        except (TypeError, ValueError):
            _log.debug("max_flows 参数非法(%r)，保留全部流量条目", max_flows)
    if max_body_chars:
        try:
            limit = max(1, int(max_body_chars))
        except (TypeError, ValueError):
            limit = 0
        if limit:
            for flow in entries:
                if not isinstance(flow, dict):
                    continue
                for field in ("req_body", "resp_body"):
                    val = flow.get(field)
                    if isinstance(val, str) and len(val) > limit:
                        flow[field] = val[:limit]
                        flow[field + "_truncated"] = True
    return entries


def _no_traffic_result(path, running, serial_key):
    """文件缺失时的两种结局：mitm 在跑 -> 空态成功；没跑 -> 失败。"""
    if running:
        # mitm 在跑但一行流量都没抓到（尚无客户端接入）—— 这是正常的空态，不是故障
        return ok({"count": 0, "entries": [], "truncated": False, "traffic_file": path,
                   "running": True, "serial": serial_key,
                   "note": "尚无流量记录（模拟器代理未设置或 APP 未产生请求）"})
    return fail(f"流量文件不存在且 mitmdump 未在运行：{path}（请先 proxy_start）")


def _get_traffic(incremental, max_body_chars=None, max_flows=None, serial=None) -> SecResult:
    key = _slot_key(serial)
    path, offset, cache, running = _snapshot_reader_state(serial)

    if not path or not os.path.isfile(path):
        return _no_traffic_result(path, running, key)

    new_entries, new_offset, cache = _read_new_entries(path, offset, cache)

    cache = cache + new_entries
    cache_truncated = len(cache) > config.FRIDA_MAX_LOGS
    if cache_truncated:
        cache = cache[-config.FRIDA_MAX_LOGS:]

    _save_reader_state(new_offset, cache, serial)

    entries = cache if not incremental else new_entries
    truncated = len(entries) > config.FRIDA_MAX_LOGS

    entries = _apply_flow_limits(entries, max_flows, max_body_chars)

    return ok({"count": len(entries), "entries": entries[: config.FRIDA_MAX_LOGS],
               "truncated": truncated or cache_truncated, "traffic_file": path,
               "serial": key,
               "running": running})


# ---------------------------------------------------------------------------
# 设备代理辅助（机械 adb 命令，T4：serial 定向到对应设备）
# ---------------------------------------------------------------------------
def set_device_proxy(host: str | None = None, port: int | None = None, serial: str | None = None) -> SecResult:
    """
    给模拟器设置全局 HTTP 代理：`settings put global http_proxy <host>:<port>`。
    host 默认自动取宿主机局域网 IP（config.DEVICE_PROXY_HOST 可显式覆盖）；
    port 默认取该 serial 槽分配的 mitm 端口（与 proxy_start 一致）。
    """
    return wrap_call(_set_device_proxy, host, port, serial)


def _set_device_proxy(host, port, serial=None) -> SecResult:
    # mitm_port_for 经【模块引用】读取而不是在模块顶部做名字拷贝：
    # 调用方（含 tests/unit/test_dynamic_audit_split.py）用
    # patch("...traffic.mitm_port_for") 打桩，名字拷贝会让补丁打不到实现。
    # —— P10-6 同类教训（static 侧 read_text_limited 曾因此失效）。
    from secdroid.collection import traffic as traffic_ns

    port = int(port) if port else traffic_ns.mitm_port_for(serial)
    host = host or config.DEVICE_PROXY_HOST or config.auto_local_ip()
    proxy = f"{host}:{port}"
    cmd = f"settings put global http_proxy {adb.shquote(proxy)}"
    code, out, err = adb.shell(cmd, serial=serial)
    output = (out + ("\n" + err if err.strip() else "")).strip()
    if code != 0:
        return fail(f"settings put global http_proxy 失败(code={code}): {output}")
    return ok({"proxy": proxy, "command": cmd, "output": output, "serial": serial or ""})


def clear_device_proxy(serial: str | None = None) -> SecResult:
    """清除模拟器全局代理：`settings put global http_proxy :0`。"""
    return wrap_call(_clear_device_proxy, serial)


def _clear_device_proxy(serial=None) -> SecResult:
    cmd = "settings put global http_proxy :0"
    code, out, err = adb.shell(cmd, serial=serial)
    output = (out + ("\n" + err if err.strip() else "")).strip()
    if code != 0:
        return fail(f"清除代理失败(code={code}): {output}")
    return ok({"command": cmd, "output": output, "serial": serial or ""})


def get_proxy_status(serial: str | None = None) -> SecResult:
    """读取模拟器当前 http_proxy 设置：`settings get global http_proxy`。"""
    return wrap_call(_get_proxy_status, serial)


def _get_proxy_status(serial=None) -> SecResult:
    code, out, err = adb.shell("settings get global http_proxy", serial=serial)
    if code != 0:
        return fail(f"settings get 失败(code={code}): {err.strip()}")
    return ok({"http_proxy": out.strip(), "serial": serial or ""})


# ---------------------------------------------------------------------------
# CA 证书辅助
# ---------------------------------------------------------------------------
def push_ca_cert(serial: str | None = None) -> SecResult:
    """
    把 mitmproxy CA 证书推送到模拟器 /sdcard/Download/（供上层 Agent 引导用户
    在设置界面手动安装；系统级证书安装需要 root 重挂 /system，本层不代劳）。
    """
    return wrap_call(_push_ca_cert, serial)


def _push_ca_cert(serial=None) -> SecResult:
    home = os.path.expanduser("~")
    cert = os.path.join(home, ".mitmproxy", "mitmproxy-ca-cert.pem")
    if not os.path.isfile(cert):
        return fail(f"未找到 mitmproxy CA 证书: {cert}。请先运行一次 mitmdump 以生成证书（proxy_start 即可）。"
                    )
    device_path = "/sdcard/Download/mitmproxy-ca-cert.pem"
    code, out, err = adb.push(cert, device_path, timeout=config.ADB_SLOW_TIMEOUT, serial=serial)
    output = (out + ("\n" + err if err.strip() else "")).strip()
    if code != 0:
        return fail(f"adb push CA 证书失败(code={code}): {output}")
    return ok({"local_cert": cert, "device_path": device_path, "output": output,
               "serial": serial or "",
               "note": "证书仍需在模拟器设置中手动安装/信任，本层不自动安装"})
