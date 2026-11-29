# -*- coding: utf-8 -*-
"""orchestration.static_audit — 静态编排：plan_target（检测计划）+ audit_apk（静态全量审计）。

（S7 拆分自 modules/orchestrator.py；函数体原样迁移。）
"""
import os

import secdroid.detection.anti_analysis as m_anti
import secdroid.detection.crypto as m13
import secdroid.detection.manifest as m9
import secdroid.detection.network as m12
import secdroid.detection.privacy as m14
import secdroid.detection.static as m8
import secdroid.detection.storage as m10
import secdroid.detection.webview as m11
import secdroid.intelligence.ai_triage as m16
from secdroid.core.result import fail, ok, wrap_call

from .common import _anti_critical_warnings, _apply_saved_serial, _coverage_fields, _finding


def plan_target(apk_path, options=None, manifest_text=None, sources_dir=None, traffic=None):
    return wrap_call(_plan_target, apk_path, options, manifest_text, sources_dir, traffic)


def _plan_target(apk_path, options=None, manifest_text=None, sources_dir=None, traffic=None):
    """编排静态阶段（指纹 → 反编译 → 各检测模块 → AI 研判），返回 findings 聚合。

    纯编排：每个阶段是独立函数（见下方 ``_stage_*``），任一阶段失败都不中断
    整体，只记录到 stages_done / warnings。行为与原内联实现完全一致。
    """
    options = options or {}
    ctx = _PlanCtx(apk_path=apk_path, options=options,
                   manifest_text=manifest_text, sources_dir=sources_dir, traffic=traffic)

    framework = _stage_fingerprint(ctx)
    if not _stage_decompile(ctx):
        # 反编译失败：无法继续任何需要源码/Manifest 的阶段，提前返回
        return ctx.finalize_no_decompile(framework)

    _stage_anti_analysis(ctx)
    _stage_manifest_exposure(ctx)     # 组件暴露 / deeplink / provider 遍历
    _stage_storage(ctx)
    _stage_source_scans(ctx)          # API 面 / WebView / 加密误用
    _stage_network_privacy(ctx)       # 明文传输 / 权限隐私
    _stage_pkg_tagging(ctx)
    _stage_ai_triage(ctx)
    _stage_merge_anti(ctx)
    return ctx.finalize(framework)


class _PlanCtx:
    """_plan_target 阶段间共享的可变状态容器（避免长函数深层嵌套参数传递）。"""

    def __init__(self, apk_path, options, manifest_text, sources_dir, traffic):
        self.apk_path = apk_path
        self.options = options
        self.manifest_text = manifest_text
        self.sources_dir = sources_dir
        self.traffic = traffic
        self.findings = []
        self.stages_done = []
        self.warnings = []
        self.pkg_name = None
        self.app_comp = os.path.basename(apk_path)
        self.aa_findings = []
        self.exp = None
        self.deeplinks = []
        self.risky = []

    def finalize(self, framework):
        summary = {
            "framework": framework,
            "exported": self.exp["data"].get("count_exported") if self.exp
                       and self.exp.get("success") else None,
            "deeplinks": len(self.deeplinks),
            "risky_providers": len(self.risky),
            "findings_total": len(self.findings),
        }
        return ok({"findings": self.findings, "stages_done": self.stages_done,
                   "warnings": self.warnings, "summary": summary,
                   **_coverage_fields(self.findings)})

    def finalize_no_decompile(self, framework):
        self.findings.append(_finding(
            "info", "info", os.path.basename(self.apk_path),
            "未能反编译 APK: {}".format(self.options.get("_decompile_error", "")),
            "确认 jadx 可用或手动提供 manifest_text / sources_dir"))
        return ok({
            "findings": self.findings,
            "stages_done": self.stages_done,
            "warnings": self.warnings,
            "summary": {"framework": framework, "decompiled": False},
            **_coverage_fields(self.findings),
        })


def _stage_fingerprint(ctx):
    """L1 指纹：离线纯读 zip，不需要 jadx。"""
    fp = m8.fingerprint_apk(ctx.apk_path)
    framework = fp["data"].get("detected_frameworks", []) if fp["success"] else []
    ctx.stages_done.append("fingerprint")
    return framework


def _stage_decompile(ctx):
    """L2 反编译：优先用外部注入（测试/缓存），否则调 jadx。失败返回 False。

    注入判定沿用原逻辑：manifest_text 与 sources_dir 任一缺失都触发反编译。
    """
    if (ctx.manifest_text is not None) and (ctx.sources_dir is not None):
        # 外部已同时注入两者，跳过反编译
        ctx.pkg_name = m9.resolve_package_name(ctx.manifest_text or "",
                                               pkg=ctx.options.get("pkg"),
                                               sources_dir=ctx.sources_dir)
        ctx.app_comp = ctx.pkg_name or os.path.basename(ctx.apk_path)
        return True

    dec = m8.decompile_raw(ctx.apk_path,
                           scan_strings=(ctx.options.get("scan_strings", True)))
    if not dec["success"]:
        ctx.options["_decompile_error"] = dec["error"]
        return False
    ctx.manifest_text = ctx.manifest_text or dec["data"].get("manifest_xml", "")
    ctx.sources_dir = ctx.sources_dir or dec["data"].get("code_dir", "")
    ctx.stages_done.append("decompile")
    ctx.pkg_name = m9.resolve_package_name(ctx.manifest_text or "",
                                           pkg=ctx.options.get("pkg"),
                                           sources_dir=ctx.sources_dir)
    ctx.app_comp = ctx.pkg_name or os.path.basename(ctx.apk_path)
    return True


def _stage_anti_analysis(ctx):
    """L3 反分析姿态：早期静态阶段跑一次（哑底座只报事实），critical 仅追加 warning。"""
    if not (ctx.manifest_text or (ctx.sources_dir and os.path.isdir(ctx.sources_dir))):
        return
    aa = m_anti.detect_anti_analysis(
        sources_dir=ctx.sources_dir or None, manifest_text=ctx.manifest_text or None)
    if aa["success"]:
        ctx.aa_findings = aa["data"]["findings"]
        ctx.stages_done.append("anti_analysis")
        ctx.warnings.extend(_anti_critical_warnings(ctx.aa_findings))
    else:
        ctx.warnings.append("anti_analysis 跳过: {}".format(aa.get("error", "")))


def _stage_manifest_exposure(ctx):
    """组件暴露 / deeplink / provider 遍历：manifest 阶段三个子检测。"""
    m9_kwargs = dict(manifest_text=ctx.manifest_text, sources_dir=ctx.sources_dir,
                     pkg_name=ctx.pkg_name or None)

    # 4) 组件暴露（m9 已按包名把相对组件名补全为全限定名 com.x.Main）
    exp = m9.analyze_exported(**m9_kwargs)
    ctx.exp = exp
    if exp["success"]:
        for c in exp["data"]["exported"]:
            ctx.findings.append(_finding(
                "exported_component", "medium",
                "{}:{}".format(c["type"], c["name"]),
                "exported={} permission={}".format(c["exported"], c["permission"]),
                "若不需对外暴露，应显式设置 android:exported=false 或加权限保护",
                cwe="CWE-926", masvs_control="MASVS-PLATFORM-1"))
        ctx.stages_done.append("manifest_exported")

    # 5) deeplink
    dl = m9.list_deeplinks(**m9_kwargs)
    ctx.deeplinks = dl["data"]["deeplinks"] if dl["success"] else []
    if ctx.deeplinks:
        ctx.findings.append(_finding(
            "deeplink_surface", "info", ctx.app_comp,
            ctx.deeplinks, "核查 deeplink 是否做来源/签名校验，防钓鱼与参数注入",
            cwe="CWE-927", masvs_control="MASVS-PLATFORM-4"))
        ctx.stages_done.append("deeplink")

    # 6) provider 遍历风险
    pt = m9.find_provider_traversal(**m9_kwargs)
    ctx.risky = pt["data"]["risky_providers"] if pt["success"] else []
    for rp in ctx.risky:
        ctx.findings.append(_finding(
            "provider_traversal", "high", rp["name"],
            rp["reason"], "限制 exported provider 的读写权限与路径匹配规则",
            src=rp))
    if ctx.risky:
        ctx.stages_done.append("provider_traversal")


def _stage_storage(ctx):
    """5b) 不安全存储：需文件样本，离线用 options.storage_files 注入。"""
    storage_files = ctx.options.get("storage_files")
    if not storage_files:
        return
    st = m10.detect_insecure_storage(files=storage_files)
    if st["success"]:
        for s in st["data"]["findings"]:
            ctx.findings.append(_finding(
                "insecure_storage", s["severity"], s["component"],
                s["evidence"], s["suggest_fix"], src=s))
        ctx.stages_done.append("storage")


def _stage_source_scans(ctx):
    """6/7/8) 源码目录可用的三阶段：API 面 / WebView / 加密误用。"""
    if not (ctx.sources_dir and os.path.isdir(ctx.sources_dir)):
        return

    api = m8.extract_api_calls(ctx.sources_dir)
    if api["success"]:
        ctx.findings.append(_finding(
            "api_surface", "info", ctx.app_comp,
            api["data"].get("counts", {}),
            "结合抓包/日志核对敏感接口鉴权与数据外发"))
        ctx.stages_done.append("api_scan")

    wv = m11.detect_webview_issues(sources_dir=ctx.sources_dir)
    if wv["success"] and wv["data"]["findings"]:
        for w in wv["data"]["findings"]:
            ctx.findings.append(_finding(
                "webview_risk", w["severity"], w["component"],
                w["evidence"], w["suggest_fix"], src=w))
        ctx.stages_done.append("webview")

    cm = m13.detect_crypto_misuse(pkg=ctx.pkg_name or None, sources_dir=ctx.sources_dir)
    if cm["success"]:
        for c in cm["data"]["findings"]:
            ctx.findings.append(_finding(
                "crypto_misuse", c["severity"], c["component"],
                c["evidence"], c["suggest_fix"], src=c))
        if cm["data"]["findings"]:
            ctx.stages_done.append("crypto")


def _stage_network_privacy(ctx):
    """9/10) 明文传输 / 证书缺失 + 权限隐私合规。"""
    if ctx.traffic is not None or ctx.manifest_text or ctx.sources_dir:
        nt = m12.detect_cleartext(
            pkg=ctx.app_comp, traffic=ctx.traffic, sources_dir=ctx.sources_dir,
            manifest_text=ctx.manifest_text)
        if nt["success"]:
            for n in nt["data"]["findings"]:
                ctx.findings.append(_finding(
                    "cleartext", n["severity"], n["component"],
                    n["evidence"], n["suggest_fix"], src=n))
            if nt["data"]["findings"]:
                ctx.stages_done.append("network")

    if ctx.manifest_text is not None:
        pv = m14.detect_overprivilege(
            pkg=ctx.app_comp, manifest_text=ctx.manifest_text, traffic=ctx.traffic)
        if pv["success"]:
            for p in pv["data"]["findings"]:
                ctx.findings.append(_finding(
                    "privacy", p["severity"], p["component"],
                    p["evidence"], p["suggest_fix"], src=p))
            if pv["data"]["findings"]:
                ctx.stages_done.append("privacy")


def _stage_pkg_tagging(ctx):
    """10b) 显式包名标注：供 ai_triage 同包聚合使用完整包名（避免误聚子包）。"""
    if not ctx.pkg_name:
        return
    for f in ctx.findings:
        f.setdefault("pkg", ctx.pkg_name)


def _stage_ai_triage(ctx):
    """11) AI 推理/降噪：可达性研判 + 同组件 attack_path 聚合（无 LLM 走离线兜底）。"""
    try:
        tri = m16.ai_triage(ctx.findings, sources_dir=ctx.sources_dir)
        if tri["success"]:
            ctx.findings = tri["data"]["findings"] + tri["data"].get("attack_paths", [])
            ctx.stages_done.append("ai_triage")
    except Exception:
        # 研判层异常不阻断：保留原始 findings（与"不自动兜底/不静默"定位一致，仅此处为可选增强）
        ctx.warnings.append("ai_triage 跳过: 调用异常")


def _stage_merge_anti(ctx):
    """11b) 反分析姿态并入（研判后）：保留模块原 confidence/exploit_note，与可达性解耦。"""
    if ctx.pkg_name:
        for f in ctx.aa_findings:
            f.setdefault("pkg", ctx.pkg_name)
    ctx.findings.extend(ctx.aa_findings)


def audit_apk(apk_path, options=None):
    return wrap_call(_audit_apk, apk_path, options)


def _audit_apk(apk_path, options=None):
    options = dict(options or {})
    serial = _apply_saved_serial(explicit=options.get("serial"))
    if serial:
        options["serial"] = serial
    stages = options.get("stages", ["static"])  # 默认只跑静态
    findings = []
    stages_done = []
    # 应用级 finding 统一 component：优先 options 里的包名，否则 apk 文件名（B5，禁用绝对路径）
    app_comp = options.get("pkg") or os.path.basename(apk_path)

    # 静态阶段
    plan = _plan_target(apk_path, options)
    if not plan["success"]:
        return fail(plan["error"])
    findings.extend(plan["data"]["findings"])
    stages_done.extend(plan["data"]["stages_done"])
    # T2 警示透传：plan 阶段的 warnings（含反分析 critical）原样带出；
    # 这里再按最终 findings 兜底推导一次（去重，防 plan 未命中而静态链路命中的场景）
    warnings = list(plan["data"].get("warnings") or [])
    for w in _anti_critical_warnings(findings):
        if w not in warnings:
            warnings.append(w)
    if options.get("pkg"):
        for f in findings:
            f.setdefault("pkg", options["pkg"])

    # 技术栈指纹（六层 + CVE 映射，复用 plan 阶段已有的 sources_dir）
    try:
        from secdroid.detection import fingerprint_apk as _fp_mod
        _fp_src = plan["data"].get("sources_dir") or ""
        fp_full = _fp_mod.fingerprint_apk(apk_path, sources_dir=_fp_src or None,
                                          online=options.get("online", False))
        if fp_full.get("success"):
            tech_stack = fp_full["data"]
        else:
            tech_stack = {"error": fp_full.get("error", "")}
    except Exception:
        tech_stack = {"error": "fingerprint_apk import/call failed"}

    # 动态阶段（需要设备/代理，本底座只做调度占位，失败明确返回 info，不伪造 success）
    if "traffic" in stages and options.get("enable_traffic"):
        findings.append(_finding(
            "info", "info", app_comp,
            "traffic 阶段需在设备上开启代理抓包（set_device_proxy + get_traffic）",
            "由上层 agent 在真机/模拟器环境驱动抓包并回灌 traffic 做明文/外发判定"))
        stages_done.append("traffic(placeholder)")
    if "frida" in stages and options.get("enable_frida"):
        findings.append(_finding(
            "info", "info", app_comp,
            "frida 阶段需指定脚本模板（如 frida_ssl_pinning_bypass）并通过 m5.frida_exec_script 下发",
            "由上层 agent 构造 hook 脚本并核对密码学/存储调用"))
        stages_done.append("frida(placeholder)")
    if "storage" in stages and options.get("pkg"):
        st = m10.detect_insecure_storage(pkg=options["pkg"], serial=serial or None)
        if st["success"]:
            for s in st["data"]["findings"]:
                findings.append(_finding(
                    "insecure_storage", s["severity"], s["component"],
                    s["evidence"], s["suggest_fix"], src=s))
            stages_done.append("storage(device)")
        else:
            findings.append(_finding(
                "info", "info", app_comp, "storage 设备采集失败: {}".format(st["error"]),
                "确认 root 与包名正确"))
            stages_done.append("storage(device-failed)")

    summary = plan["data"]["summary"]
    summary["stages_requested"] = stages
    return ok({
        "findings": findings,
        "stages_done": stages_done,
        "warnings": warnings,
        "summary": summary,
        "tech_stack": tech_stack,
        "serial": serial or None,
        **_coverage_fields(findings),
    })
