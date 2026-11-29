# -*- coding: utf-8 -*-
"""mitmproxy 实例池状态层（T4：按 serial 分槽）——P10 拆分产物。

从 ``collection/traffic.py`` 原样迁出，函数体一字未改。

为什么单独成模块
----------------
本模块是**可变共享状态的唯一持有者**：``_proc_lock`` / ``_state`` /
``_pools`` / ``_port_offsets`` / ``_NEXT_OFFSET``。traffic.py 内有 10 处
函数要拿锁、6 处要取槽，把状态复制或分散到多个模块会让"同一把锁保护
同一份状态"这条不变式失效——故状态必须集中在单一模块，其余模块一律
通过本模块访问。

并发不变式（务必保持，改动前先读）
----------------------------------
``_proc_lock`` 是**非重入**的 ``threading.Lock``：
  * ``_slot()`` 自己会拿锁，因此**持锁期间绝不能再调 ``_slot()``**，
    否则死锁。需要槽时直接查 ``_pools[_slot_key(serial)]``
    （见 ``_snapshot_reader_state`` 的写法）。
  * 槽内操作都很快，持锁时间是微秒级。

对外面（``collection.traffic`` 全部转发，既有调用方与测试零改动）：
    _proc_lock / _state / _pools / _port_offsets / _NEXT_OFFSET
    _slot_key / _slot
"""

import threading

from secdroid import config

__all__ = [
    "_NEXT_OFFSET",
    "_pools",
    "_port_offsets",
    "_proc_lock",
    "_slot",
    "_slot_key",
    "_state",
    "mitm_port_for",
]

_proc_lock = threading.Lock()          # 保护 _pools 字典与各槽字段（槽内操作都很快）
_state: dict = {                       # 默认槽（serial=None 时使用，保持旧单设备语义）
    "key": "",                         # 槽位 serial
    "process": None,       # mitmdump 子进程
    "traffic_file": "",    # 当前 JSONL 绝对路径
    "log_file": "",        # mitmdump stdout/stderr 日志路径
    "port": 0,
    "host": "",
    "command": [],
    "rules_file": "",      # 当前改写规则 JSON 文件（proxy_rewrite_start 设置，A2）
    "_read_offset": 0,     # get_traffic 增量游标（字节偏移）
    "_read_path": "",      # 游标对应的文件（换 session 后自动归零）
    "_entries_cache": [],  # 已解析条目缓存（全量模式不再整文件重解析）
    "logf": None,
}
_pools = {"": _state}                  # serial -> 槽
_port_offsets = {"": 0}                # serial -> 端口偏移（默认槽恒 0，其它槽按首见顺序 +1）
_NEXT_OFFSET = [1]


def _slot_key(serial=None) -> str:
    """serial -> 槽位 key（显式 serial 才分槽；空/None 恒用默认槽 ""）。"""
    return str(serial).strip() if serial and str(serial).strip() else ""


# 注意：_slot 会拿 _proc_lock，故**调用方不得在持锁期间调用它**（锁非重入，
# 嵌套即死锁）。需要槽时直接查 _pools[_slot_key(serial)]。
def _slot(serial=None) -> dict:
    """取 serial 对应的 mitm 槽（显式 serial 才分槽；serial=None 恒用默认槽）。"""
    key = _slot_key(serial)
    with _proc_lock:
        st = _pools.get(key)
        if st is None:
            st = dict(_state)          # 复制默认槽模板（空闲字段一致）
            st["key"] = key
            st["process"] = None
            st["traffic_file"] = ""
            st["log_file"] = ""
            st["port"] = 0
            st["command"] = []
            st["rules_file"] = ""
            st["_read_offset"] = 0
            st["_read_path"] = ""
            st["_entries_cache"] = []
            st["logf"] = None
            _pools[key] = st
            if key not in _port_offsets:
                _port_offsets[key] = _NEXT_OFFSET[0]
                _NEXT_OFFSET[0] += 1
        return st


def mitm_port_for(serial=None) -> int:
    """该 serial 将使用的 mitm 监听端口（默认槽=config.MITM_LISTEN_PORT，
    其它槽=基础端口+稳定偏移）。首次调用会为该 serial 分配偏移（确定性首见顺序）。"""
    st = _slot(serial)   # 创建槽并分配端口偏移（默认槽恒 0）
    with _proc_lock:
        if st.get("port"):
            return int(st["port"])
        offset = _port_offsets.get(st["key"], 0)
    return int(config.MITM_LISTEN_PORT) + offset
