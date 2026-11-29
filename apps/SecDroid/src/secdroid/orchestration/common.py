# -*- coding: utf-8 -*-
"""orchestration.common — 编排层共享原语：severity/去重/组件归一/next-steps/anti 警告/串槽。

（S7 拆分自 modules/orchestrator.py；函数体原样迁移。）
"""
import re

from secdroid import config
from secdroid.intelligence import masvs_coverage as m_cov

SEVERITY = ("critical", "high", "medium", "low", "info")


_SRC_PKG_RE = re.compile(
    r"(?:^|/)(?:sources|java|kotlin)/((?:com|org|net|io|cn)(?:/[A-Za-z0-9_$]+)+)")


def _norm_component(c):
    """去重键归一化：同一事实因 component 写法差异（apk 绝对路径 vs 包名、大小写、
    路径分隔符）被拆成多条是漏去重的根因，比较前先做机械归一：
      1) .../java|sources|kotlin/com/x/y[/Cls.ext] 源码路径 -> 提取为 com.x.y[.cls]；
      2) *.apk 绝对/相对路径 -> 仅保留文件名；
      3) 其余统一转小写。
    仅用于去重键比较，finding 的原始 component 字段保持原样。
    """
    if c is None:
        return ""
    s = str(c).strip()
    if not s:
        return ""
    uni = s.replace("\\", "/")
    m = _SRC_PKG_RE.search(uni)
    if m:
        return m.group(1).replace("/", ".").lower()
    low = uni.lower()
    if low.endswith(".apk") and "/" in low:
        return low.rsplit("/", 1)[1]
    return low


_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _dedup(findings):
    """按 (type, 归一化 component) 去重并【合并证据】：重复发现不丢弃，
    evidence 逐条追加进 evidence_list，severity 取更高等级行
    （同一事实多源证据时按最严重呈现），其余字段保留首条。"""
    merged = {}
    order = []
    for f in findings:
        key = (f.get("type"), _norm_component(f.get("component")))
        if key not in merged:
            entry = dict(f)
            entry["evidence_list"] = [f.get("evidence")]
            merged[key] = entry
            order.append(key)
        else:
            entry = merged[key]
            entry["evidence_list"].append(f.get("evidence"))
            if _SEV_ORDER.get(f.get("severity"), 0) > _SEV_ORDER.get(entry.get("severity"), 0):
                entry["severity"] = f.get("severity")
    return [merged[k] for k in order]


def _derive_next_steps(findings):
    steps = []
    for f in findings:
        if f.get("type") == "attack_path":
            steps.append("优先验证同包利用链({}): 入口+{}".format(
                f.get("component"), "/".join(f.get("evidence", {}).get("sink_types", []))))
    for f in findings:
        if f.get("type") == "attack_path":
            continue
        if f.get("severity") in ("high", "critical"):
            steps.append("[{}] {} — {}".format(
                f.get("type"), f.get("component"), f.get("suggest_fix", "")))
    return steps[:10]


def _anti_critical_warnings(findings):
    """T2/T4：critical 反分析（反 Frida/反注入 = check "anti_frida"）命中时给出
    “动态测试结果可能不可信”警示。按 check 名点名（不用泛化的 severity==critical，
    其它 critical 不属于反注入语境）；只加警示，不阻断、不改 findings、不自动绕过。"""
    hits = sorted({str(f.get("check") or f.get("type") or "")
                   for f in findings
                   if str(f.get("check") or f.get("type") or "") == "anti_frida"
                   and f.get("severity") == "critical"})
    if not hits:
        return []
    return ["反 Frida/反注入命中（{}）：动态测试（frida/fuzz/hook）结果可能不可信，"
            "需先绕过或改用其他验证路径（见 exploit_note；绕过由上层决策，"
            "本底座不自动执行）".format("、".join(hits))]


def _finding(ftype, severity, component, evidence, suggest_fix, cwe="", masvs_control="", src=None):
    """构造编排层 finding；cwe/masvs_control 可显式给，或经 src 从底层模块
    finding（T2 统一 schema）透传，保证 MASVS 覆盖矩阵能对齐到控制域。"""
    if isinstance(src, dict):
        cwe = cwe or src.get("cwe") or ""
        masvs_control = masvs_control or src.get("masvs_control") or ""
    return {
        "type": ftype,
        "severity": severity if severity in SEVERITY else "info",
        "component": component,
        "evidence": evidence,
        "suggest_fix": suggest_fix,
        "cwe": cwe or "",
        "masvs_control": masvs_control or "",
    }


def _coverage_fields(findings):
    """T1：收尾时把 findings 对齐到 MASVS 覆盖矩阵。失败不阻断主流程，
    但如实返回 coverage_error（不静默吞、不伪造矩阵）。"""
    try:
        r = m_cov.build_coverage_matrix(findings)
    except Exception as e:
        return {"coverage_error": f"{type(e).__name__}: {e}"}
    if r["success"]:
        return {"coverage_matrix": r["data"]}
    return {"coverage_error": r.get("error", "")}


def _apply_saved_serial(explicit=None) -> str:
    """§2B：调用方未显式给 device/serial 且 A2_SERIAL 未配置时，用已授权目标配置
    （config.load_target_config 的 serial）兜底，并**返回给调用方显式透传**。
    T3：不再写 config.ADB_SERIAL 全局变量——多设备并发下全局可变状态会互相覆盖；
    返回的 serial 由各阶段以 serial=xxx 定向下发（None/"" = 走原默认解析）。
    纯非阻塞：配置缺失/损坏/无 serial 都返回 ""，绝不因配置报错。"""
    if explicit:
        return str(explicit)
    try:
        if config.ADB_SERIAL:
            return str(config.ADB_SERIAL)  # 调用方/环境已显式配置，只读不改
        cfg = config.load_target_config()
        serial = (cfg or {}).get("serial")
        if serial:
            return str(serial)
    except Exception:
        return ""
    return ""


def _register_authorized_target(pkg, serial=None) -> None:
    """§2B：动态审计成功结束后自动登记已授权目标（pkg+实际 serial），失败不阻断。"""
    try:
        from secdroid.core import adb as _adb
        config.set_authorized_target(pkg, _adb.get_serial(serial))
    except Exception:
        return
