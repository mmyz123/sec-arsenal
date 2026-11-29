# -*- coding: utf-8 -*-
"""
网络流量抓包 / 改包 / 重放接口（mitmproxy）
==================================================

对外接口：
    proxy_start(...)          启动 mitmdump 采集进程（流量逐条写入 JSONL）
    proxy_rewrite_start(...)  启动带改写插件的 mitmdump（按 JSON 规则改写请求/响应，A2）
    set_rewrite_rules(rules)  热更新改写规则（写回 _state["rules_file"]，下一 flow 生效）
    get_rewrite_rules()       读取当前改写规则
    proxy_stop()              停止 mitmdump
    get_traffic(incremental)  增量/全量返回全部 HTTP/HTTPS 流量原始记录
    replay_request(...)       按 method/url/headers/body 重发请求（支持并发，B1）
    replay_flow(...)          从 get_traffic 的某条 entry 重放（可覆盖 header/body/param）
    set_device_proxy(...)     给模拟器设置全局 HTTP 代理（指向本机 mitm）
    clear_device_proxy()      清除模拟器全局代理
    push_ca_cert()            把 mitmproxy CA 证书推送到模拟器 /sdcard（安装仍需上层引导）
    get_proxy_status()        读取模拟器当前 http_proxy 设置

强制定位：
  - 每条流量返回 url/method/headers/req_body/resp_body/status/time 的原始报文，
    不脱敏、不解析、不判断敏感；
  - 改写插件（resources/mitm_rewrite.py）只在【规则命中】时机械改写，仅用于授权靶机
    的安全测试；规则 JSON 每个 flow 重新读取（热更新）；
  - 重放（replay_*）只返回响应与 diff，不自动判定漏洞（判定交给 ai_triage/人工）；
    重放带状态操作的请求（下单/领券）有副作用 —— 仅在授权靶机使用。

HTTPS 明文抓包/改包的前置条件（A3，本层不自动补齐）：
  1. 设备已安装并信任 mitmproxy CA 证书（push_ca_cert 推送后仍需在系统设置里手动安装；
     Android 7+ 用户证书仅对 debuggable 应用生效，系统级安装需 root 重挂 /system）；
  2. 目标 App 未做 SSL pinning —— 若有证书绑定，需先通过
     modules/explore.frida_ssl_pinning_bypass 解除（依赖 frida 与设备端 frida-server；
     当前环境未装 frida 时该前置无法满足，需用户自行补齐环境，本层不自动安装 frida）。

抓包链路（README 中有完整步骤）：
  模拟器 APP -> 设备全局代理(宿主IP:8080) -> mitmdump(本工具管理) -> JSONL -> get_traffic()
"""

import json
import os
import subprocess
import time

from secdroid import config
from secdroid.core import runner
from secdroid.core.logger import get_logger
from secdroid.core.result import SecResult, fail, ok, wrap_call

_log = get_logger("traffic")

# ---------------------------------------------------------------------------
# 模块级状态（T4：按 serial 分槽的 mitmproxy 实例池，多设备各起独立抓包互不干扰）
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# 状态层：实现见 collection/traffic_state.py（唯一持有者）
#
# 这些是**可变共享状态**，必须保持"同一把锁保护同一份 dict"：
#   traffic 内部 10 处拿 _proc_lock、6 处取 _slot，若状态被复制/分散，
#   该不变式会失效。故这里 import 的是【同一批对象】（Python 模块级导入
#   即同一引用，不是拷贝），traffic 与其它模块共用同一状态。
# 同时保留原名在 traffic 命名空间：tests 直接读写 traffic._state /
# traffic._pools / traffic._slot（test_offline 5 处、test_fix_verify 5 处、
# test_get_traffic 6 处、test_multi_device 4 处）。
# noqa: F401 = 仅供再导出与内部使用，ruff 看不到模块内多处引用时会误判。
# ---------------------------------------------------------------------------
from secdroid.collection.traffic_state import (  # noqa: E402,F401
    _NEXT_OFFSET,
    _pools,
    _port_offsets,
    _proc_lock,
    _slot,
    _slot_key,
    _state,
    mitm_port_for,
)

_ADDON_ENV = {"mitm_addon.py": "A2_MITM_ADDON", "mitm_rewrite.py": "A2_MITM_REWRITE_ADDON"}


def _resolve_addon(name: str) -> str:
    """M4-S8/P1-7：addon 解析顺序。

    1) 显式环境变量（frozen 下 runtime hook 预置，P1-7）；
    2) core.runtime.resource_path（frozen=_MEIPASS/resources，源码=仓库根 resources/）；
    3) PROJECT_ROOT/{resources,assets}（源码态 + 兼容目录）。
    """
    env = _ADDON_ENV.get(name, "")
    cand = os.environ.get(env, "").strip() if env else ""
    if cand and os.path.isfile(cand):
        return os.path.abspath(cand)
    from secdroid.core import runtime as _rt  # 惰性：避免 collection 顶层绑 core 状态
    p = str(_rt.resource_path(name))
    if os.path.isfile(p):
        return p
    for base in ("resources", "assets"):
        q = os.path.join(str(config.PROJECT_ROOT), base, name)
        if os.path.isfile(q):
            return q
    return p

ADDON_PATH = _resolve_addon("mitm_addon.py")
REWRITE_ADDON_PATH = _resolve_addon("mitm_rewrite.py")

# 重放 body 返回给上层时的截断上限（防超大响应撑爆内存；diff 比对仍用全量 body）
_REPLAY_BODY_SNIPPET_BYTES = 2000


# ---------------------------------------------------------------------------
# 1. proxy_start
# ---------------------------------------------------------------------------
def proxy_start(port: int | None = None, host: str | None = None, extra_args=None,
                serial: str | None = None) -> SecResult:
    """
    启动 mitmdump（T4：按 serial 起独立实例，槽内互不影响）。

    :param port: 监听端口（默认按槽分配：默认槽 config.MITM_LISTEN_PORT=8080，
                 其它槽 8080+稳定偏移）
    :param host: 监听地址（默认 0.0.0.0，保证模拟器可达）
    :param extra_args: 附加 mitmdump 原生参数 list（如 ["--set","ssl_insecure=true"]）
    :param serial: 目标设备 serial（None=默认槽；多设备并发时必传）
    :return data: {"port","host","pid","traffic_file","log_file","command","serial"}
    """
    return wrap_call(_proxy_start, port, host, extra_args, None, None, serial)


def _pids_listening_on_port(port: int) -> list:
    """机械列出正在监听 <port> 的进程 PID（Windows: netstat -ano；POSIX: lsof -ti）。
    探测失败抛异常由调用方降级处理。"""
    pids = []
    if os.name == "nt":
        _code, out, _err = runner.run_text(["netstat", "-ano", "-p", "tcp"], timeout=20)
        suffix = f":{port}"
        for line in (out or "").splitlines():
            parts = line.split()
            # 形如 TCP  0.0.0.0:8080  0.0.0.0:0  LISTENING  1234
            if len(parts) >= 5 and parts[3].upper() == "LISTENING" and parts[1].endswith(suffix):
                try:
                    pids.append(int(parts[4]))
                except ValueError:
                    # 端口字段残缺/解析失败，跳过该行（netstat 输出格式随系统变化）
                    continue
    else:
        _code, out, _err = runner.run_text(["lsof", "-ti", f":{port}"], timeout=20)
        for line in (out or "").splitlines():
            line = line.strip()
            if line.isdigit():
                pids.append(int(line))
    return sorted(set(pids))


def _kill_orphan_on_port(port: int, st: dict | None = None) -> str:
    """启动前清理同端口遗留监听进程（§4 实测坑：上次崩溃残留的 mitmdump 占着端口、
    持旧规则文件，导致新代理读不到热更新）。只清理【非本层管理的】外部进程；
    清理失败只返回 warning 文本，绝不阻断启动。"""
    st = st if st is not None else _state
    try:
        pids = _pids_listening_on_port(port)
    except Exception as e:
        return f"端口占用探测失败(不阻断): {type(e).__name__}: {e}"
    if not pids:
        return ""
    own_pid = os.getpid()
    tracked = st["process"].pid if st.get("process") else None
    warnings = []
    for pid in pids:
        if pid == own_pid or pid == tracked:
            continue  # 自己/本层管理的进程不杀（本层管理的由 proxy_stop 负责）
        try:
            if os.name == "nt":
                runner.run_text(["taskkill", "/PID", str(pid), "/F"], timeout=15)
            else:
                runner.run_text(["kill", "-9", str(pid)], timeout=15)
        except Exception as e:
            warnings.append(f"清理 pid {pid} 失败(不阻断): {e}")
    # 机械等待端口释放（最多 ~5s 轮询）
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            if not _pids_listening_on_port(port):
                break
        except Exception:
            break
        time.sleep(0.5)
    if warnings:
        return "; ".join(warnings)
    return f"已清理占用端口 {port} 的遗留进程: {pids}"


def _proxy_start(port, host, extra_args, extra_env=None, addons=None, serial=None) -> SecResult:
    st = _slot(serial)
    with _proc_lock:
        if st["process"] is not None and st["process"].poll() is None:
            return fail("mitmdump 已在运行(pid={}, port={})，请先调用 proxy_stop()。"
                        .format(st["process"].pid, st["port"]))

        base_cmd = config.resolve_mitmdump_cmd()
        # 探测 mitmdump 是否可用：`--version` 探测（机械探测，非业务判断）
        vcode, vout, verr = runner.run_text(base_cmd + ["--version"], timeout=30)
        if vcode != 0:
            return fail(f"mitmdump 不可用（pip install mitmproxy）。探测输出: {vout.strip()} {verr.strip()}"
                        )

        if port:
            port = int(port)
        else:
            # 未显式给端口：按槽分配（默认槽=基础端口，显式 serial 槽=基础+偏移）；
            # 此处已持有 _proc_lock，直接读
            offset = _port_offsets.get(st["key"], 0)
            port = int(config.MITM_LISTEN_PORT) + offset
        host = host or config.MITM_LISTEN_HOST
        config.ensure_dirs()

        # §4：启动前清理同端口遗留监听进程（残留 mitmdump 会持旧规则文件占死端口）
        orphan_note = _kill_orphan_on_port(port, st)

        suffix = "_{}".format(st["key"].replace(":", "_").replace(".", "_")) if st["key"] else ""
        traffic_file = os.path.join(str(config.TRAFFIC_DIR),
                                    "traffic_{}{}.jsonl".format(time.strftime("%Y%m%d_%H%M%S"), suffix))
        log_file = os.path.join(str(config.LOG_DIR),
                                "mitm_{}{}.log".format(time.strftime("%Y%m%d_%H%M%S"), suffix))

        cmd = base_cmd + [
            "--listen-host", host,
            "--listen-port", str(port),
            "--set", "block_global=false",   # 允许局域网/模拟器客户端接入（默认会拒绝）
            "--set", "flow_detail=0",
        ]
        # 插件按命令行顺序形成事件链：改写插件必须排在记录插件之前，
        # 这样 mitm_addon 落盘的就是改写后的报文
        for addon in (addons or (ADDON_PATH,)):
            cmd += ["-s", addon]
        if extra_args:
            cmd += [str(x) for x in extra_args]

        env = dict(os.environ)
        env["A2_TRAFFIC_FILE"] = traffic_file
        if extra_env:
            env.update({str(k): str(v) for k, v in extra_env.items()})

        logf = open(log_file, "ab")
        proc = subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT,
                                env=env, creationflags=runner.creation_flags())
        time.sleep(1.5)  # 机械等待：让 mitmdump 完成启动或自行崩溃
        if proc.poll() is not None:
            logf.close()                      # 启动失败路径必须关 FD, 否则句柄泄漏
            tail = _read_tail(log_file, 1500)
            _log.warning("mitmdump 启动即退出 code=%s port=%s 日志尾: %s",
                         proc.returncode, port, tail[:300])
            return fail(f"mitmdump 启动即退出(code={proc.returncode})。日志尾部: {tail}",
                        data={"log_file": log_file, "command": cmd})

        _log.info("mitmdump 已启动 pid=%s port=%s serial=%s", proc.pid, port, st["key"])

        st.update({"process": proc, "traffic_file": traffic_file, "log_file": log_file,
                   "port": port, "host": host, "command": cmd, "logf": logf,
                   "_read_offset": 0, "_read_path": "", "_entries_cache": []})
        return ok({"port": port, "host": host, "pid": proc.pid,
                   "traffic_file": traffic_file, "log_file": log_file,
                   "command": cmd, "serial": st["key"],
                   "orphan_cleanup": orphan_note,
                   "note": "HTTPS 明文抓取需在模拟器中安装并信任 mitmproxy CA 证书（见 README）"})


# ---------------------------------------------------------------------------
# 2. 改写代理（A2）：proxy_rewrite_start / set_rewrite_rules / get_rewrite_rules
# ---------------------------------------------------------------------------
def proxy_rewrite_start(rules=None, port: int | None = None, host: str | None = None, extra_args=None,
                        serial: str | None = None) -> SecResult:
    """
    启动带【改写插件】的 mitmdump（在普通抓包基础上叠加 -s mitm_rewrite.py）。

    :param rules: 规则 list（推荐）或 dict；会写成 JSON 文件并注入环境变量
                  A2_REWRITE_RULES 供插件读取（每个 flow 重读该文件，天然热更新）。
                  规则结构见 resources/mitm_rewrite.py 模块 docstring。
    :param port / host / extra_args: 语义同 proxy_start。
    :param serial: 目标设备 serial（T4：按槽起独立实例）。
    :return data: proxy_start 的全部字段 + {"rules_file", "rules_count"}
    合规：改写仅用于授权靶机测试；HTTPS 改写前置（CA + 无 pinning）见模块 docstring（A3）。
    """
    return wrap_call(_proxy_rewrite_start, rules, port, host, extra_args, serial)


def _proxy_rewrite_start(rules, port, host, extra_args, serial=None) -> SecResult:
    st = _slot(serial)
    rules_data = rules if isinstance(rules, (list, dict)) and rules else []
    config.ensure_dirs()
    rules_file = os.path.join(str(config.TRAFFIC_DIR),
                              "rewrite_rules_{}.json".format(time.strftime("%Y%m%d_%H%M%S")))
    try:
        with open(rules_file, "w", encoding="utf-8") as f:
            json.dump(rules_data, f, ensure_ascii=False, indent=2)
    except OSError as e:
        return fail(f"改写规则文件写入失败: {e}")

    args = [str(x) for x in (extra_args or [])]
    r = _proxy_start(port, host, args, extra_env={"A2_REWRITE_RULES": rules_file},
                     addons=(REWRITE_ADDON_PATH, ADDON_PATH), serial=serial)
    if not r["success"]:
        return r
    with _proc_lock:
        st["rules_file"] = rules_file
    r["data"]["rules_file"] = rules_file
    r["data"]["rules_count"] = len(rules_data) if isinstance(rules_data, list) else 1
    r["data"]["note"] = ("改写代理已启动（mitm_addon 记录 + mitm_rewrite 改写并存）；"
                         "HTTPS 明文改写前提：设备已信任 mitm CA 且 App 无 SSL pinning"
                         "（有绑定需先 frida_ssl_pinning_bypass，依赖 frida）")
    return r


def set_rewrite_rules(rules, serial: str | None = None) -> SecResult:
    """
    热更新改写规则：把 rules 重写进当前 rules_file（下一个 flow 即生效，无需重启代理）。
    未通过 proxy_rewrite_start 启动改写代理时明确 fail。
    """
    return wrap_call(_set_rewrite_rules, rules, serial)


def _set_rewrite_rules(rules, serial=None) -> SecResult:
    st = _slot(serial)
    with _proc_lock:
        rules_file = st["rules_file"]
    if not rules_file or not os.path.isfile(rules_file):
        return fail("改写规则文件不存在（请先 proxy_rewrite_start 启动改写代理）")
    rules_data = rules if isinstance(rules, (list, dict)) and rules else []
    try:
        with open(rules_file, "w", encoding="utf-8") as f:
            json.dump(rules_data, f, ensure_ascii=False, indent=2)
    except OSError as e:
        return fail(f"改写规则文件写入失败: {e}")
    return ok({"rules_file": rules_file,
               "rules_count": len(rules_data) if isinstance(rules_data, list) else 1})


def get_rewrite_rules(serial: str | None = None) -> SecResult:
    """读取当前改写规则（该 serial 槽 rules_file 指向的 JSON）。"""
    return wrap_call(_get_rewrite_rules, serial)


def _get_rewrite_rules(serial=None) -> SecResult:
    st = _slot(serial)
    with _proc_lock:
        rules_file = st["rules_file"]
    if not rules_file or not os.path.isfile(rules_file):
        return fail("改写规则文件不存在（请先 proxy_rewrite_start 启动改写代理）")
    try:
        with open(rules_file, encoding="utf-8") as f:
            rules = json.load(f)
    except (OSError, ValueError) as e:
        return fail(f"改写规则文件读取失败: {e}")
    return ok({"rules_file": rules_file, "rules": rules,
               "rules_count": len(rules) if isinstance(rules, list) else 1})


# ---------------------------------------------------------------------------
# 3. proxy_stop
# ---------------------------------------------------------------------------
def proxy_stop(serial: str | None = None) -> SecResult:
    """停止该 serial 槽的 mitmdump 进程。只终止进程，不删除流量文件。"""
    return wrap_call(_proxy_stop, serial)


def _proxy_stop(serial=None) -> SecResult:
    st = _slot(serial)
    with _proc_lock:
        proc = st["process"]
        if proc is None or proc.poll() is not None:
            st["process"] = None
            st["logf"] = None
            return ok({"stopped": False, "note": "当前无运行中的 mitmdump",
                       "serial": st["key"]})
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        # 进程已退出，关闭日志 FD，避免句柄泄漏
        logf = st.get("logf")
        if logf is not None:
            try:
                logf.close()
            except Exception as e:
                # 句柄关闭失败不阻断停止流程，但记录（可能泄漏 FD）
                _log.warning("mitmdump 日志句柄关闭失败: %s", e)
            st["logf"] = None
        result = {"stopped": True, "pid": proc.pid, "returncode": proc.returncode,
                  "traffic_file": st["traffic_file"], "serial": st["key"]}
        st["process"] = None
        _log.info("mitmdump 已停止 pid=%s rc=%s serial=%s", proc.pid, proc.returncode, st["key"])
        return ok(result)


def _read_tail(path: str, nbytes: int) -> str:
    """机械读取文件尾部 n 字节（用于错误信息附日志，非业务过滤）。"""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - nbytes))
            return runner.decode(f.read())
    except OSError:
        return "(日志文件不可读)"


# ---------------------------------------------------------------------------
# 4. 流量读取 / 5. 设备代理辅助 / 6. CA 证书辅助
# —— 实现见 collection/traffic_read.py（转发理由见文件头"模块组织"）。
# ---------------------------------------------------------------------------
from secdroid.collection.traffic_read import (  # noqa: E402,F401
    _apply_flow_limits,
    _clear_device_proxy,
    _get_proxy_status,
    _get_traffic,
    _no_traffic_result,
    _push_ca_cert,
    _read_new_entries,
    _save_reader_state,
    _set_device_proxy,
    _snapshot_reader_state,
    clear_device_proxy,
    get_proxy_status,
    get_traffic,
    push_ca_cert,
    set_device_proxy,
)

# ---------------------------------------------------------------------------
# 7. 请求重放（B1）：replay_request / replay_flow
# —— 实现见 collection/traffic_replay.py（转发理由见文件头"模块组织"）。
# ---------------------------------------------------------------------------
from secdroid.collection.traffic_replay import (  # noqa: E402,F401
    _REPLAY_BODY_SNIPPET_BYTES,
    _body_to_bytes,
    _default_replay_proxy,
    _replay_flow,
    _replay_request,
    replay_flow,
    replay_request,
)
