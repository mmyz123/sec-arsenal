# -*- coding: utf-8 -*-
"""
IPC 组件攻击接口（A2 核心攻击面）
==========================================

对外接口：
    send_intent(intent_config)   完全自由构造 Intent 并执行 `am start`
    build_am_args(intent_config) 纯函数：intent_config -> 设备端 am 参数列表
                                 （不接触设备，供上层 Agent 预检/测试用）

强制定位（与需求书逐字对应）：
  - 底层"仅执行 adb shell am start"，不校验、不修改、不判断 intent_config；
  - extras 以"原始参数片段"形式透传：Agent 想发什么类型就发什么类型
    （--es/--ei/--ez/--eb/--el/--ef/--eia/--esa/--esn/...），本层只做
    设备端 shell 的引号转义，不解读字段含义；
  - 不判断组件是否导出、不判断 Intent 是否可达、不重试、不兜底。

intent_config 支持的字段（全部可选，Agent 按需组合）：
    action       str    -> -a <action>
    data         str    -> -d <uri>
    mime_type    str    -> -t <mime>
    category     str    -> -c <category>（单个）
    categories   list   -> -c <c1> -c <c2> ...（多个）
    component    str    -> -n <pkg/.cls 或 pkg/全限定名>（am -n 必须带斜杠，裸全限定名报 Bad component name）
    flags        int/str-> -f <flags>（支持 "0x10200000" 十六进制字符串）
    extras       list   -> 原始参数片段列表，例如
                           ["--es","name","tom","--ei","count","5","--ez","vip","true"]
    user         int/str-> --user <id>（默认不加）
    extra_args   list   -> 其他任意 am 参数原样透传（如 "-W","--activity-clear-task"）
"""

from secdroid import config
from secdroid.core import adb
from secdroid.core.result import SecResult, fail, ok, wrap_call


# ---------------------------------------------------------------------------
# 纯函数：构造 am 参数（不接触设备）
# ---------------------------------------------------------------------------
def build_am_args(intent_config: dict) -> list:
    """
    intent_config -> 设备端参数 token 列表（不含 "am"/"start" 前缀）。
    机械映射，逐字段拼接；未知字段忽略；列表字段逐项展开。
    本函数是纯函数：不联网、不执行，可直接单测。
    """
    cfg = intent_config or {}
    args = []

    if cfg.get("action"):
        args += ["-a", str(cfg["action"])]
    if cfg.get("data"):
        args += ["-d", str(cfg["data"])]
    if cfg.get("mime_type"):
        args += ["-t", str(cfg["mime_type"])]

    cats = []
    if cfg.get("category"):
        cats.append(str(cfg["category"]))
    if cfg.get("categories"):
        cats += [str(c) for c in cfg["categories"]]
    for c in cats:
        args += ["-c", c]

    if cfg.get("component"):
        args += ["-n", str(cfg["component"])]

    if cfg.get("flags") is not None and cfg.get("flags") != "":
        args += ["-f", str(cfg["flags"])]

    # extras：原始片段逐个透传（字符串化但绝不改值）
    if cfg.get("extras"):
        args += [str(x) for x in cfg["extras"]]

    if cfg.get("user") is not None and cfg.get("user") != "":
        args += ["--user", str(cfg["user"])]

    if cfg.get("extra_args"):
        args += [str(x) for x in cfg["extra_args"]]

    return args


def build_am_command(intent_config: dict) -> str:
    """纯函数：直接生成设备端完整命令字符串（含设备端 shell 引号转义）。"""
    tokens = ["am", "start"] + build_am_args(intent_config)
    return " ".join(adb.shquote(t) for t in tokens)


# ---------------------------------------------------------------------------
# 执行接口
# ---------------------------------------------------------------------------
def send_intent(intent_config: dict, serial: str | None = None) -> SecResult:
    """
    执行 `adb shell am start ...` 发送任意构造的 Intent。

    :param intent_config: 见模块 docstring 的字段说明
    :return data: {"command": 实际执行的设备端命令, "output": am 原始输出,
                   "am_args": 参数 token 列表}
    失败（am 返回非 0，如 SecurityException / ActivityNotFound）时原样返回
    错误输出 —— 那正是上层 Agent 需要的攻击面反馈，本层不做任何解读。
    """
    return wrap_call(_send_intent, intent_config, serial)


def _send_intent(intent_config, serial=None) -> SecResult:
    if not isinstance(intent_config, dict):
        return fail(f"intent_config 必须是 dict，收到: {type(intent_config).__name__}")

    am_args = build_am_args(intent_config)
    if not am_args:
        return fail("intent_config 为空：至少需要 action/component/data 之一，否则 am start 无意义")
    if "-n" not in am_args and "-a" not in am_args and "-d" not in am_args:
        return fail("intent_config 缺少 action/component/data 之一，am start 无法执行")

    device_cmd = " ".join(adb.shquote(t) for t in ["am", "start"] + am_args)
    code, out, err = adb.shell(device_cmd, timeout=config.ADB_SLOW_TIMEOUT, serial=serial)
    output = (out + ("\n" + err if err.strip() else "")).strip()
    data = {"command": device_cmd, "am_args": am_args, "output": output, "returncode": code}
    if code != 0:
        return fail(f"am start 执行失败(code={code}): {output}", data=data)
    return ok(data)
