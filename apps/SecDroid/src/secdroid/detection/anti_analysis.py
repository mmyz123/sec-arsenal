# -*- coding: utf-8 -*-
"""反分析姿态检测（T1 · anti_analysis · 纯静态/离线）

对外接口（统一 {success,data,error} 三字段，findings 走 core.finding.make_finding）：
  detect_anti_analysis(sources_dir=None, files=None, manifest_text=None)
        -> 六大类机械检测（每类聚合一条 finding，severity 由类别表给出）：
           emulator_detection 模拟器特征（goldfish/ranchu/nox/genymotion/Build+弱字面量）
                              -> high     / MASVS-RESILIENCE-1
           root_detection     root 检测（su 路径/magisk/Superuser/test-keys/busybox）
                              -> medium   / MASVS-RESILIENCE-1
           anti_debug         反调试（TracerPid/ptrace/isDebuggerConnected/JDWP/kill -3）
                              -> high     / MASVS-RESILIENCE-2
           anti_frida         反 Frida/反注入（gum-js-loop/frida-server/Xposed/libsubstrate）
                              -> critical / MASVS-RESILIENCE-2
           integrity_check    完整性校验（classes.dex/META-INF*.RSA/GET_SIGNATURES/CRC）
                              -> medium   / MASVS-RESILIENCE-3
            timing_bomb        时序炸弹（≥5s sleep / 时间差值+分支+退出动作）
                               -> low      / MASVS-RESILIENCE-1

  collect_anti_signals(pkg, serial=None)
        -> T3【可选，需设备】设备侧只读交叉验证：pidof 取 pid、
           /proc/<pid>/status 的 TracerPid、/proc/<pid>/maps 中 frida/gum 残留计数、
           /proc/net/tcp{,6} 端口 27042 监听状态。
           纯采集：不注入、不修改设备状态、不自动绕过；字段不可读如实标 null
           并记入 errors（如 maps 受 SELinux/非 root 限制）。

finding 字段：type/severity/component(文件:行)/evidence(kind/count/locations/signals
含命中原文)/cwe/masvs_control/confidence/exploit_note/suggest_fix。

设计边界（铁律）：
  - 哑底座：只报“源码/manifest 内存在相应静态特征”的事实，不判实际生效、
    不自动绕过、不新增报告；exploit_note/suggest_fix 仅作提示，由上层决策；
  - 上下文降噪（防误报）：裸 Build.FINGERPRINT/MODEL（无模拟器字面量）、
    裸 getPackageInfo、裸 /proc/self/status、裸 /data/local/tmp、裸 CRC32、
    裸 android.os.Debug import 等一律不命中或需上下文；高噪单点
    （confidence=low）会把该类 severity 降到 low；
  - CWE：六大类均为“保护姿态存在”的事实，无精确对应 CWE，按 schema 约定
    填 ""（不硬凑不匹配的 CWE）；
  - 无任何输入时如实 fail，不伪造空 findings 当成功。
"""

import re

from secdroid.core import adb
from secdroid.core.finding import SEV_RANK, make_finding
from secdroid.core.result import fail, ok, wrap_call
from secdroid.detection.masvs_checks import (
    SRC_SUFFIXES,
    XML_SUFFIXES,
    _count_files,
    _iter_units,
)

CONF_RANK = {"high": 3, "medium": 2, "low": 1}
CONF_BY_RANK = {3: "high", 2: "medium", 1: "low"}

# 类别表：check 名 / severity / MASVS 控制 / 测试提示（exploit_note）/ 建议（suggest_fix）
# severity 依提示词：critical=反 Frida；high=反调试/模拟器；medium=root/完整性；
# low=时序炸弹与“高噪单点”（命中 confidence=low 时统一降到 low）。
_CATEGORIES = [
    ("emulator_detection", {
        "severity": "high",
        "control": "MASVS-RESILIENCE-1",
        "exploit_note": "环境分支：检测到模拟器可能走降级/假数据/拒绝路径，"
                        "在模拟器上的动态结论（fuzz/hook/流量）需真机复测",
        "suggest_fix": "关键分支在真实设备复测，避免模拟器专用逻辑漏测",
    }),
    ("root_detection", {
        "severity": "medium",
        "control": "MASVS-RESILIENCE-1",
        "exploit_note": "root 环境可能禁用功能或触发风控，root 与非 root 环境的"
                        "行为差异需人工核对，防环境性误判",
        "suggest_fix": "确认检测逻辑与目标环境（root/非 root）匹配后再取结论",
    }),
    ("anti_debug", {
        "severity": "high",
        "control": "MASVS-RESILIENCE-2",
        "exploit_note": "attach/调试器交互可能被拒绝或触发闪退/假路径，"
                        "jdb/IDE attach 与部分插桩场景受限",
        "suggest_fix": "调试前确认反调试是否生效，必要时由上层采用绕过剧本"
                       "（仅提示，本底座不自动执行）",
    }),
    ("anti_frida", {
        "severity": "critical",
        "control": "MASVS-RESILIENCE-2",
        "exploit_note": "会阻断/欺骗 Frida 与 Xposed 注入：attach、SSL bypass、"
                        "fuzz 监控等动态结果可能失真或被主动闪退，结果可能不可信",
        "suggest_fix": "动态测试（frida/fuzz/hook）结果可能不可信：需先做 frida "
                       "隐藏/绕过（参考 frida_root_bypass 等剧本）或改用其他验证路径"
                       "——本底座仅提示，由上层决策是否绕过",
    }),
    ("integrity_check", {
        "severity": "medium",
        "control": "MASVS-RESILIENCE-3",
        "exploit_note": "重打包/改签/patch 启动校验：改包产物可能被拒启动或上报"
                        "假数据，改包路径的测试结果不可信",
        "suggest_fix": "改包测试需预期被完整性校验拒绝，或改用非改包验证路径"
                       "（仅提示，本底座不自动 repack/绕过）",
    }),
    ("timing_bomb", {
        "severity": "low",
        "control": "MASVS-RESILIENCE-1",
        "exploit_note": "长等待后主动退出/失败：fuzz 与遍历需放宽超时，"
                        "避免把延时炸弹误判为正常慢速",
        "suggest_fix": "放宽超时并在延时路径上等待完整窗口后再判定",
    }),
]

# ---------------------------------------------------------------------------
# 规则表：dict(cat, conf, pat[, ctx, win, boost, boost_conf])
#   pat  必须命中当前行；ctx 须在 ±win 行窗口内命中（降噪上下文）；
#   boost 在窗口内命中则提升 confidence。窗口按行 join 为单行文本匹配。
# ---------------------------------------------------------------------------
_RULES = (
    # ---------------- emulator_detection ----------------
    dict(cat="emulator_detection", conf="high",
         pat=re.compile(r"(?i)goldfish|ranchu|vbox86|qemud|qemu_trace|ro\.kernel\.qemu"
                        r"|genymotion|bluestacks|noxplayer|ldplayer|droid4x|memuplay"
                        r"|dnplayer|雷电模拟器|google_sdk|generic_x86|sdk_x86")),
    dict(cat="emulator_detection", conf="medium", win=2,
         pat=re.compile(r"(?i)\bgeneric\b|\bvbox\d*\b|\bsdk\b|\bnox\b|emulator"),
         ctx=re.compile(r"Build\s*\.\s*(?:FINGERPRINT|MODEL|HARDWARE|PRODUCT|DEVICE|BOARD)"
                        r"|getprop|SystemProperties|ro\.(?:hardware|product|build|kernel)")),
    dict(cat="emulator_detection", conf="medium",
         pat=re.compile(r"(?<!\d)(?:15555215554|000000000000000|123456789012345)(?!\d)")),

    # ---------------- root_detection ----------------
    dict(cat="root_detection", conf="high",
         pat=re.compile(r"/system/xbin/su\b|/system/bin/su\b|/sbin/su\b|/su/bin/su\b"
                        r"|Superuser\.apk|/system/app/Superuser|com\.noshufou"
                        r"|eu\.chainfire\.superuser|com\.topjohnwu\.magisk|\bmagisk\b"
                        r"|/data/adb|test-keys")),
    dict(cat="root_detection", conf="medium",
         pat=re.compile(r"which\s+su\b|command\s+-v\s+su|[\"']su\b"
                        r"|\bro\.debuggable\b|\bro\.build\.tags\b|\bbusybox\b")),

    # ---------------- anti_debug ----------------
    dict(cat="anti_debug", conf="high",
         pat=re.compile(r"\bTracerPid\b|\bptrace\s*\(|\bPTRACE_[A-Z_]+\b|[\"']ptrace[\"']"
                        r"|isDebuggerConnected|waitingForDebugger")),
    dict(cat="anti_debug", conf="medium",
         pat=re.compile(r"\bJDWP\b|kill\s+-\s*3\b|[\"']android\.os\.Debug[\"']")),
    dict(cat="anti_debug", conf="low",
         pat=re.compile(r"\bandroid\.os\.Debug\b"),
         skip=re.compile(r"(?i)\bimport\b|MethodTracing")),  # 裸 import/性能追踪不算反调试
    dict(cat="anti_debug", conf="high", win=3,
         pat=re.compile(r"(?i)proc/self/status"),
         ctx=re.compile(r"TracerPid")),

    # ---------------- anti_frida ----------------
    dict(cat="anti_frida", conf="high",
         pat=re.compile(r"(?i)gum[-_]js[-_]loop|linjector|frida[-_.]?server|frida[-_.]?gadget"
                        r"|libfrida|frida_agent|frida\.gem|frida[-_]trace")),
    dict(cat="anti_frida", conf="medium",
         pat=re.compile(r"(?i)\bfrida\b")),
    dict(cat="anti_frida", conf="low",
         pat=re.compile(r"(?i)\bgadget\b")),
    dict(cat="anti_frida", conf="medium", win=3,
         pat=re.compile(r"\b27042\b"),
         ctx=re.compile(r"(?i)frida|\bport(?:s)?\b|socket|connect|scan|probe|\btcp\b")),
    dict(cat="anti_frida", conf="medium", win=3,
         pat=re.compile(r"(?i)proc/self/maps"),
         ctx=re.compile(r"(?i)frida|gum|gadget")),
    dict(cat="anti_frida", conf="medium", win=3,
         pat=re.compile(r"/data/local/tmp"),
         ctx=re.compile(r"(?i)frida|gadget|gum")),
    dict(cat="anti_frida", conf="high",
         pat=re.compile(r"(?i)xposed|libsubstrate")),

    # ---------------- integrity_check ----------------
    dict(cat="integrity_check", conf="medium", win=6,
         pat=re.compile(r"GET_SIGNATURES|GET_SIGNING_CERTIFICATES"),
         boost=re.compile(r"(?i)MessageDigest|sha-?1|sha-?256|\.equals\(|compareTo"),
         boost_conf="high"),
    dict(cat="integrity_check", conf="medium", win=4,
         pat=re.compile(r"classes\d*\.dex"),
         boost=re.compile(r"(?i)MessageDigest|CRC32|getCrc|\.equals\(|getEntry"),
         boost_conf="high"),
    dict(cat="integrity_check", conf="high",
         pat=re.compile(r"META-INF/[A-Za-z0-9_$-]+\.(?:RSA|DSA|EC|SF)\b|META-INF/MANIFEST\.MF")),
    dict(cat="integrity_check", conf="low",
         pat=re.compile(r"getInstallerPackageName")),
    dict(cat="integrity_check", conf="medium", win=4,
         pat=re.compile(r"\bgetCrc\s*\(|\bCRC32\b"),
         ctx=re.compile(r"(?i)classes|dex|apk")),
    dict(cat="integrity_check", conf="medium", win=3,
         pat=re.compile(r"\bgetComment\s*\("),
         ctx=re.compile(r"(?i)zip|entry|comment")),

    # ---------------- timing_bomb（时序规则见 _scan_timing） ----------------
)

# 时序炸弹：大字面量 sleep；或时间差值 + 比较 + 退出/延时动作
_SLEEP_RE = re.compile(r"(?:Thread|SystemClock)\s*\.\s*sleep\s*\(\s*(\d+)\s*\)")
_TIME_ANCHOR_RE = re.compile(r"(?:currentTimeMillis|elapsedRealtime)\s*\(\s*\)")
_TIME_CMP_RE = re.compile(r"<=|>=|==|!=|\bif\s*\(")
# 退出/超长等待动作（sleep 仅取字面量 ≥5000ms，短 sleep 是正常代码）
_TIME_KILL_RE = re.compile(
    r"(?:System\s*\.\s*exit|killProcess|abort\s*\("
    r"|(?:Thread|SystemClock)\s*\.\s*sleep\s*\(\s*(?:[5-9]\d{3}|\d{5,})\s*\))")


def _resolve_inputs(sources_dir, files, manifest_text):
    if not sources_dir and not files and not manifest_text:
        return False, "需提供 sources_dir（jadx 反编译目录）/ files（离线注入）/ manifest_text 之一"
    if sources_dir and not isinstance(sources_dir, str):
        return False, "sources_dir 必须是字符串"
    if files is not None and not isinstance(files, list):
        return False, "files 必须是 list"
    return True, ""


def _record(hits, cat, loc, text, conf):
    """同一 loc 多规则命中时保留最高 confidence（不丢并列证据）。"""
    bucket = hits.setdefault(cat, {})
    prev = bucket.get(loc)
    if prev is None or CONF_RANK[conf] > CONF_RANK[prev["conf"]]:
        bucket[loc] = {"loc": loc, "text": text, "conf": conf}


def _scan_lines(rel, lines, hits):
    for i, line in enumerate(lines):
        loc = f"{rel}:{i + 1}"
        snippet = line.strip()[:160]
        for rule in _RULES:
            if not rule["pat"].search(line):
                continue
            if rule.get("skip") is not None and rule["skip"].search(line):
                continue  # 明示排除的高噪形态（如 import android.os.Debug）
            need_window = rule.get("ctx") is not None or rule.get("boost") is not None
            window = None
            if need_window:
                w = rule.get("win", 3)
                window = " ".join(lines[max(0, i - w): i + w + 1])
            if rule.get("ctx") is not None and not rule["ctx"].search(window):
                continue  # 上下文不足：高噪裸特征不命中（防误报）
            conf = rule["conf"]
            if rule.get("boost") is not None and rule["boost"].search(window or ""):
                conf = rule.get("boost_conf", conf)
            _record(hits, rule["cat"], loc, snippet, conf)
        _scan_timing_line(i, lines, loc, snippet, hits)


def _scan_timing_line(i, lines, loc, snippet, hits):
    m = _SLEEP_RE.search(lines[i])
    if m and int(m.group(1)) >= 5000:
        _record(hits, "timing_bomb", loc, snippet, "low")
        return
    if not _TIME_ANCHOR_RE.search(lines[i]):
        return
    win = lines[max(0, i - 4): i + 5]
    anchors = sum(1 for x in win if _TIME_ANCHOR_RE.search(x))
    if anchors < 2 or not _TIME_CMP_RE.search(" ".join(win)):
        return
    ext = " ".join(lines[max(0, i - 8): i + 9])
    if _TIME_KILL_RE.search(ext):
        _record(hits, "timing_bomb", loc, snippet, "low")


def _aggregate(cat, bucket, spec):
    """同类别多处命中聚合为一条 finding（confidence=类别内最高）。"""
    locs = sorted(bucket)
    max_conf = CONF_BY_RANK[max(CONF_RANK[bucket[l]["conf"]] for l in locs)]
    sev = spec["severity"]
    if CONF_RANK[max_conf] < CONF_RANK["medium"] and SEV_RANK.get(sev, 0) > SEV_RANK["low"]:
        sev = "low"  # 高噪单点（仅低置信命中）降级，防把正常代码当反分析
    samples = [
        {"loc": bucket[l]["loc"], "text": bucket[l]["text"], "confidence": bucket[l]["conf"]}
        for l in locs[:10]
    ]
    return make_finding(
        check=cat,
        severity=sev,
        cwe="",
        masvs_control=spec["control"],
        evidence={"kind": cat, "count": len(locs), "locations": locs[:20],
                  "signals": samples},
        suggest_fix=spec["suggest_fix"],
        component=locs[0],
        confidence=max_conf,
        exploit_note=spec["exploit_note"],
    )


def detect_anti_analysis(sources_dir=None, files=None, manifest_text=None):
    return wrap_call(_detect_anti_analysis, sources_dir, files, manifest_text)


def _detect_anti_analysis(sources_dir, files, manifest_text):
    okv, err = _resolve_inputs(sources_dir, files, manifest_text)
    if not okv:
        return fail(err)
    suffixes = SRC_SUFFIXES + XML_SUFFIXES
    hits = {}
    # _iter_units 按行产出、_scan_lines 按整文件扫描：同一文件只扫一次（防 O(n²)）
    seen = set()
    for rel, _i, _line, lines, _idx in _iter_units(sources_dir, files, suffixes):
        if rel in seen:
            continue
        seen.add(rel)
        _scan_lines(rel, lines, hits)
    scanned = _count_files(sources_dir, files, suffixes)
    if manifest_text:
        _scan_lines("AndroidManifest.xml", str(manifest_text).splitlines(), hits)
        scanned += 1
    findings = []
    for cat, spec in _CATEGORIES:
        hit = _aggregate(cat, hits.get(cat) or {}, spec) if hits.get(cat) else None
        if hit:
            findings.append(hit)
    return ok({
        "findings": findings,
        "count": len(findings),
        "by_category": {cat: len(hits[cat]) for cat, _s in _CATEGORIES if cat in hits},
        "scanned_files": scanned,
        "note": "静态机械命中=App 内存在相应检测/对抗特征的事实，不代表已生效或"
                "可被绕过；是否生效需设备侧确认，动态测试结果可能受其影响",
    })


# ---------------------------------------------------------------------------
# T3【可选，需设备】设备侧只读交叉验证
#   纯采集：不注入、不改设备状态、不自动绕过；不可读字段如实 null + errors。
# ---------------------------------------------------------------------------

_TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "06": "TIME_WAIT",
               "07": "CLOSE", "08": "CLOSE_WAIT", "0A": "LISTEN"}


def collect_anti_signals(pkg, serial=None):
    """只读采集设备侧反分析信号（TracerPid / maps frida 残留 / 端口 27042）。"""
    return wrap_call(_collect_anti_signals, pkg, serial)


def _collect_anti_signals(pkg, serial):
    if not pkg or not isinstance(pkg, str):
        return fail("需提供 pkg（目标应用包名字符串）")
    errors = []
    code, out, err = adb.shell("pidof -s " + adb.shquote(pkg),
                               timeout=10, serial=serial)
    if code != 0 and not (out or "").strip() and (err or "").strip():
        return fail("设备采集不可用: {}".format((err or out or "").strip()))
    tokens = (out or "").strip().split()
    pid = next((t for t in tokens if t.isdigit()), None)
    data = {
        "pkg": pkg,
        "serial": serial,
        "running": pid is not None,
        "pid": pid,
        "tracer_pid": None,
        "traced": None,
        "maps_readable": False,
        "frida_map_hits": None,
        "port_27042": {"readable": False, "listening": None, "entries": []},
        "errors": errors,
        "note": "只读采集（TracerPid / /proc/<pid>/maps / 端口 27042）：不注入、"
                "不修改设备状态、不自动绕过；字段不可读时为 null 并记入 errors",
    }
    if pid is None:
        if (out or "").strip():
            errors.append("pidof 输出无有效 pid: {}".format((out or "").strip()[:120]))
        else:
            errors.append("目标进程未运行（pidof 无输出），无法采集 /proc/<pid>/*")
        return ok(data)

    # TracerPid（反调试交叉验证：非 0 = 有调试器附加）
    c2, o2, e2 = adb.shell(f"cat /proc/{pid}/status",
                           timeout=10, serial=serial)
    if c2 == 0:
        m = re.search(r"(?m)^TracerPid:\s*(\S+)", o2 or "")
        if m:
            data["tracer_pid"] = m.group(1)
            data["traced"] = m.group(1) != "0"
        else:
            errors.append(f"/proc/{pid}/status 中无 TracerPid 字段")
    else:
        errors.append("TracerPid 采集失败: {}".format((e2 or o2 or "").strip()))

    # maps 中 frida/gum 残留（非 root/SELinux 常不可读，如实标注不编造）
    c3, o3, e3 = adb.shell(f"cat /proc/{pid}/maps",
                           timeout=15, serial=serial)
    if c3 == 0:
        data["maps_readable"] = True
        data["frida_map_hits"] = sum(
            1 for ln in (o3 or "").splitlines()
            if re.search(r"(?i)frida|gum[-_]js|linjector", ln))
    else:
        errors.append("maps 采集失败（非 root/SELinux 受限属正常）: {}".format(
            (e3 or o3 or "").strip()))

    # 端口 27042（frida 默认端口；/proc/net/tcp* 通常可读）
    entries = []
    readable_any = False
    for fpath in ("/proc/net/tcp6", "/proc/net/tcp"):  # tcp6 先匹配（tcp 键是其前缀）
        c4, o4, e4 = adb.shell("cat " + fpath, timeout=10, serial=serial)
        if c4 != 0:
            errors.append("{} 采集失败: {}".format(fpath, (e4 or o4 or "").strip()))
            continue
        readable_any = True
        for line in (o4 or "").splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4:
                continue
            local, st = parts[1], parts[3]
            if local.rsplit(":", 1)[-1].upper() == "69A2":
                entries.append({"src": fpath, "local": local,
                                "state": _TCP_STATES.get(st, st)})
    listening = (True if any(e["state"] == "LISTEN" for e in entries)
                 else (False if readable_any else None))
    data["port_27042"] = {"readable": readable_any, "listening": listening,
                          "entries": entries}
    return ok(data)
