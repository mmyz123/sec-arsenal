# -*- coding: utf-8 -*-
"""orchestration.dynamic_audit — 动态编排：audit_apk_dynamic（frida/traffic/logcat）+ 动态覆盖字段。

（S7 拆分自 modules/orchestrator.py；函数体原样迁移。）
"""
import re

import secdroid.detection.manifest as m9
import secdroid.detection.network as m12
import secdroid.detection.privacy as m14
import secdroid.intelligence.ai_triage as m16
import secdroid.intelligence.verify as m17
from secdroid.core.result import ok, wrap_call

from .common import _apply_saved_serial, _finding, _register_authorized_target


def audit_apk_dynamic(pkg, options=None):
    """端到端动态编排 glue（需设备 + frida-server + mitmproxy）：
    启动 app -> 设代理(本机) -> 起抓包 -> ui_crawl 触发流量 -> 取流量 -> 明文/隐私检测。
    各步失败明确 fail/info，不伪造结果。
    """
    return wrap_call(_audit_apk_dynamic, pkg, options)


def _audit_apk_dynamic(pkg, options=None):
    """动态编排主流程：设备准备 → 抓包 → 检测 → 研判/验证 → 覆盖率。

    各阶段拆为独立函数（见下方 ``_dyn_*``），共享 ``_DynCtx`` 状态；
    任一步失败按原语义降级为 warning / info，不伪造成功。
    """
    options = dict(options or {})
    ctx = _DynCtx(pkg=pkg, options=options,
                  serial=_apply_saved_serial(explicit=options.get("serial")))

    _dyn_resolve_proxy_port(ctx)
    _dyn_reset_logcat(ctx)

    # 1) 启动 app
    early = _dyn_start_app(ctx)
    if early is not None:
        return early

    _dyn_set_proxy_and_start_capture(ctx)     # 2) 设代理 + 3) 启动抓包
    _dyn_crawl_and_collect(ctx)               # 4) ui_crawl + 5) 取流量
    _dyn_detect(ctx)                          # 6) 明文传输 + 隐私外发
    _dyn_stop_proxy(ctx)                      # 7) 停抓包 / 清代理
    _dyn_tag_pkg(ctx)                         # 7b) 包名标注
    _dyn_ai_triage(ctx)                       # 8) AI 降噪
    _dyn_verify(ctx)                          # 9) 主动验证
    coverage = _dyn_coverage(ctx)             # 10) 动态覆盖率

    # §2B：动态审计成功结束后自动登记已授权目标（pkg + 实际 serial），失败不阻断
    _register_authorized_target(pkg, serial=ctx.serial or None)

    return ok({
        "findings": ctx.findings,
        "stages_done": ctx.stages_done,
        "serial": ctx.serial or None,
        "warnings": ctx.warnings,
        "summary": {"traffic_captured": len(ctx.traffic),
                    "findings_total": len(ctx.findings),
                    "coverage": coverage},
    })


class _DynCtx:
    """动态编排阶段间共享状态（避免长函数把十余个局部变量串成参数长链）。"""

    def __init__(self, pkg, options, serial):
        self.pkg = pkg
        self.options = options
        self.serial = serial
        self.findings = []
        self.stages_done = []
        self.warnings = []
        self.traffic = []
        self.proxy_port = None
        self.proxy_set = False
        self.proxy_started = False


def _dyn_resolve_proxy_port(ctx):
    """T3：每台设备独立 mitm 端口（serial->稳定偏移），无 serial 时用默认端口。"""
    import secdroid.collection.traffic as m6
    import secdroid.config as _cfg

    ctx.proxy_port = ctx.options.get("proxy_port")
    if not ctx.proxy_port:
        ctx.proxy_port = (m6.mitm_port_for(ctx.serial) if ctx.serial
                          else getattr(_cfg, "MITM_PORT", 8080))


def _dyn_reset_logcat(ctx):
    """C7：清空 logcat 作为覆盖率观测起点（失败只告警）。"""
    import secdroid.collection.logcat as m7

    lc0 = m7.get_logcat(clear=True, serial=ctx.serial or None)
    if not lc0["success"]:
        ctx.warnings.append(
            "logcat 清空失败（覆盖率观测可能不完整）: {}".format(lc0["error"]))


def _dyn_start_app(ctx):
    """启动 app；失败返回与旧实现一致的 info 结果（不抛错、不静默）。"""
    import secdroid.device.lifecycle as m1

    s = m1.start_app(ctx.pkg, serial=ctx.serial or None)
    if not s["success"]:
        return ok({"findings": [{"type": "info", "severity": "info", "component": ctx.pkg,
                                 "evidence": "start_app 失败: {}".format(s["error"]),
                                 "suggest_fix": "确认已安装且设备可达"}],
                    "stages_done": ctx.stages_done, "summary": {}})
    ctx.stages_done.append("start")
    return None


def _dyn_set_proxy_and_start_capture(ctx):
    """设设备代理指向本机 + 启动抓包。"""
    import secdroid.collection.traffic as m6
    import secdroid.config as _cfg

    sp = m6.set_device_proxy(host=_cfg.auto_local_ip(), port=ctx.proxy_port,
                             serial=ctx.serial or None)
    ctx.proxy_set = bool(sp["success"])
    if ctx.proxy_set:
        ctx.stages_done.append("set_proxy")

    ps = m6.proxy_start(port=ctx.proxy_port, serial=ctx.serial or None)
    ctx.proxy_started = bool(ps["success"])
    if ctx.proxy_started:
        ctx.stages_done.append("proxy_start")


def _dyn_crawl_and_collect(ctx):
    """自动遍历触发流量（settle 等界面/流量就绪）+ 拉取流量。"""
    import secdroid.collection.traffic as m6
    import secdroid.intelligence.explore as m15

    cr = m15.ui_crawl(ctx.pkg, max_steps=ctx.options.get("max_steps", 10),
                      settle_seconds=ctx.options.get("settle_seconds", 1.5),
                      serial=ctx.serial or None)
    if cr["success"]:
        ctx.stages_done.append("ui_crawl")

    tr = m6.get_traffic(serial=ctx.serial or None)
    if tr["success"] and isinstance(tr.get("data"), dict):
        ctx.traffic = tr["data"].get("entries", [])
    if tr["success"]:
        ctx.stages_done.append("get_traffic")


def _dyn_detect(ctx):
    """明文传输 + 隐私外发检测（基于已采集流量）。"""
    nt = m12.detect_cleartext(pkg=ctx.pkg, traffic=ctx.traffic)
    if nt["success"]:
        for n in nt["data"]["findings"]:
            ctx.findings.append(_finding("cleartext", n["severity"], n["component"],
                                         n["evidence"], n["suggest_fix"], src=n))
    pv = m14.detect_overprivilege(pkg=ctx.pkg, manifest_text=None, traffic=ctx.traffic)
    if pv["success"]:
        for p in pv["data"]["findings"]:
            ctx.findings.append(_finding("privacy", p["severity"], p["component"],
                                         p["evidence"], p["suggest_fix"], src=p))


def _dyn_stop_proxy(ctx):
    """收尾：仅当对应步骤成功才停抓包 / 清代理，并记录失败（不静默吞）。"""
    import secdroid.collection.traffic as m6

    if ctx.proxy_started:
        pstop = m6.proxy_stop(serial=ctx.serial or None)
        if not pstop["success"]:
            ctx.warnings.append("proxy_stop 失败: {}".format(pstop["error"]))
    if ctx.proxy_set:
        cdp = m6.clear_device_proxy(serial=ctx.serial or None)
        if not cdp["success"]:
            ctx.warnings.append("clear_device_proxy 失败: {}".format(cdp["error"]))


def _dyn_tag_pkg(ctx):
    """显式包名标注（与静态 10b 对齐），供同包聚合使用完整包名。"""
    for f in ctx.findings:
        f.setdefault("pkg", ctx.pkg)


def _dyn_ai_triage(ctx):
    """AI 降噪 / 可达性加权（无 LLM 走离线启发式兜底）。"""
    try:
        tri = m16.ai_triage(ctx.findings)
        if tri["success"]:
            ctx.findings = (tri["data"]["findings"]
                            + tri["data"].get("attack_paths", []))
            ctx.stages_done.append("ai_triage")
    except Exception as e:
        ctx.warnings.append(f"ai_triage 跳过: {e}")


def _dyn_verify(ctx):
    """主动验证闭环：对高/中置信入口真实下发并观测（无设备自动跳过，不伪造）。"""
    try:
        vres = m17.verify_findings(ctx.findings,
                                   {"serial": ctx.serial} if ctx.serial else None)
        if vres["success"]:
            ctx.findings = vres["data"]["findings"]
            if any(f.get("confirmed") is not None for f in ctx.findings):
                ctx.stages_done.append("verify")
    except Exception as e:
        ctx.warnings.append(f"verify 跳过: {e}")


def _dyn_coverage(ctx):
    """动态覆盖率（C7）：logcat 观测到的组件启动 vs manifest 导出组件总数。"""
    coverage = _dynamic_coverage(ctx.pkg, serial=ctx.serial or None)
    if "error" in coverage:
        ctx.warnings.append("覆盖率统计降级: {}".format(coverage["error"]))
    return coverage


def _dynamic_coverage(pkg, serial=None) -> dict:
    """统计动态阶段实际触达的组件（logcat 的 START ... cmp=<pkg>/Cls 记录）
    相对 manifest 导出组件总数的覆盖情况；任何一侧不可得都如实返回 error，不伪造。"""
    reached = set()
    try:
        lc = _m_logcat().get_logcat(incremental=False, serial=serial)
        if lc["success"]:
            for ln in lc["data"].get("lines", []):
                for m in re.finditer(r'cmp=([A-Za-z0-9._]+)/([A-Za-z0-9.$_]+)', ln):
                    lpkg, cls = m.group(1), m.group(2)
                    if lpkg != pkg:
                        continue
                    full = cls if cls.startswith(pkg) else (pkg + cls if cls.startswith(".") else pkg + "." + cls)
                    reached.add(full)
        else:
            return {"reached": None, "total": None, "missed": [],
                    "error": "logcat 读取失败: {}".format(lc["error"])}
    except Exception as e:
        return {"reached": None, "total": None, "missed": [],
                "error": f"logcat 覆盖率观测异常: {e}"}

    try:
        exp = m9.analyze_exported(pkg=pkg, serial=serial)
        if not exp["success"]:
            return {"reached": sorted(reached), "total": None, "missed": [],
                    "error": "导出组件清单获取失败: {}".format(exp["error"])}
        exported_entries = exp["data"].get("exported", [])
        exported = [c["name"] for c in exported_entries]
    except Exception as e:
        return {"reached": sorted(reached), "total": None, "missed": [],
                "error": f"导出组件清单异常: {e}"}

    hit = [n for n in exported if n in reached]
    missed = [n for n in exported if n not in reached]
    # 按组件类型分组统计（receiver/service 的触达在 logcat 里天然弱可观测，
    # 分开呈现便于判断"哪一类入口还没验证到"）
    by_type: dict[str, dict[str, int]] = {}
    for entry in exported_entries:
        slot = by_type.setdefault(entry.get("type", "unknown"),
                                  {"total": 0, "reached": 0})
        slot["total"] += 1
        if entry["name"] in reached:
            slot["reached"] += 1
    return {"reached": len(hit), "total": len(exported), "missed": missed,
            "by_type": by_type,
            "reached_components": hit,
            "observed_components": sorted(reached)}


def _m_logcat():
    import secdroid.collection.logcat as m7
    return m7
