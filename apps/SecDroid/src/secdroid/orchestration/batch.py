# -*- coding: utf-8 -*-
"""orchestration.batch — 批量/自动编排：batch_audit（多设备分槽）+ auto_audit（静+动串联）。

（S7 拆分自 modules/orchestrator.py；函数体原样迁移。）
"""
import os

import secdroid.detection.manifest as m9
from secdroid import config
from secdroid.core.result import fail, ok, wrap_call

from . import static_audit as _st
from .common import _apply_saved_serial, _dedup, _derive_next_steps, _finding, _norm_component
from .dynamic_audit import _audit_apk_dynamic
from .static_audit import _plan_target


def auto_audit(apk_path=None, manifest_text=None, sources_dir=None,
               storage_samples=None, traffic_samples=None, device=None, max_rounds=3):
    return wrap_call(_auto_audit, apk_path, manifest_text, sources_dir,
                     storage_samples, traffic_samples, device, max_rounds)


def _auto_audit(apk_path=None, manifest_text=None, sources_dir=None,
                storage_samples=None, traffic_samples=None, device=None, max_rounds=3):
    serial = _apply_saved_serial(explicit=device)
    findings = []
    # 静态阶段：有 apk 走完整静态编排；否则用注入的 manifest/sources 做静态规划
    if apk_path:
        static = _st._audit_apk(apk_path, {"stages": ["static"],
                                      "storage_files": storage_samples,
                                      "serial": serial or None})
        if not static["success"]:
            return fail(static["error"])
        findings += static["data"]["findings"]
    else:
        plan = _plan_target("offline.apk", {},
                            manifest_text=manifest_text, sources_dir=sources_dir,
                            traffic=traffic_samples)
        if not plan["success"]:
            return fail(plan["error"])
        findings += plan["data"]["findings"]

    rounds_done = 0
    # 动态闭环：仅当给出 device 时迭代；无设备直接跳过，绝不伪造动态结果
    if device:
        # 动态侧 component 统一用包名（B5）：从静态输入解析真实包名，
        # 避免把 device 串当包名下发（start_app(127.0.0.1:x) 必然失败）
        dyn_pkg = m9.resolve_package_name(manifest_text or "", sources_dir=sources_dir)
        for _ in range(max_rounds):
            if dyn_pkg:
                try:
                    dyn = _audit_apk_dynamic(dyn_pkg, {"storage_files": storage_samples,
                                                       "serial": serial or None})
                    if dyn["success"]:
                        findings += dyn["data"]["findings"]
                except Exception as e:
                    findings.append(_finding(
                        "info", "info", dyn_pkg,
                        f"auto_audit 动态阶段异常: {e}",
                        "检查设备可达性与 frida-server/mitmproxy 状态"))
            else:
                findings.append(_finding(
                    "info", "info", str(device),
                    "auto_audit 动态阶段跳过: 未能从 manifest/sources 解析出目标包名",
                    "提供含 package 属性的 manifest 或可解析到 build.gradle 的 sources_dir"))
            rounds_done += 1
            # 再规划：若本轮没有新增发现则停止，避免无限循环
            before = len(findings)
            re_plan = _plan_target("offline.apk", {},
                                   manifest_text=manifest_text, sources_dir=sources_dir,
                                   traffic=traffic_samples)
            if re_plan["success"]:
                seen = {(x.get("type"), _norm_component(x.get("component"))) for x in findings}
                for f in re_plan["data"]["findings"]:
                    if (f.get("type"), _norm_component(f.get("component"))) not in seen:
                        findings.append(f)
            if len(findings) == before:
                break

    deduped = _dedup(findings)
    return ok({
        "findings": deduped,
        "next_steps": _derive_next_steps(deduped),
        "device_used": bool(device),
        "serial": serial or None,
        "rounds": rounds_done,
        "findings_total": len(deduped),
    })


def batch_audit(apk_dir, options=None):
    return wrap_call(_batch_audit, apk_dir, options)


def _batch_audit(apk_dir, options=None):
    """批量编排：收集 APK → 可选分诊 → 多设备分槽并发审计 → 汇总 + CI 判定。"""
    options = options or {}
    if not apk_dir or not os.path.isdir(str(apk_dir)):
        return fail(f"apk_dir 不是有效目录: {apk_dir}")
    recursive = bool(options.get("recursive", False))

    apks = _collect_apks(apk_dir, recursive)
    if not apks:
        return fail("目录内未发现 .apk{}: {}".format("（含子目录）" if recursive else "", apk_dir))

    triage_data, triage_error = _run_triage(apk_dir, recursive, options)
    workers, entry_serials = _resolve_workers(options, apks)
    results = _run_audits(apks, entry_serials, options, workers)

    threshold = int(options.get("max_high", 0))  # CI 高危(含 critical)数量阈值
    data = _build_batch_summary(results, threshold, options,
                               triage_data, triage_error)
    return ok(data)


def _collect_apks(apk_dir, recursive):
    """收集目录（可选递归）下的 .apk 绝对路径，按字典序稳定排序。"""
    return sorted({
        os.path.join(dp, f)
        for dp, _dirs, files in os.walk(str(apk_dir))
        if recursive or os.path.abspath(dp) == os.path.abspath(str(apk_dir))
        for f in files if f.lower().endswith(".apk")
    })


def _run_triage(apk_dir, recursive, options):
    """T4 前置分诊：先出风险排序清单再逐个审计；失败不阻断，如实记 triage_error。"""
    if not options.get("triage"):
        return None, ""
    from secdroid.intelligence import batch_triage as _bt

    tr = _bt.scan_directory(apk_dir, {"recursive": recursive})
    if tr["success"]:
        return tr["data"], ""
    return None, tr.get("error", "")


def _resolve_workers(options, apks):
    """解析并发度与每 APK 的 serial；动态审计无唯一 serial 时强制串行。

    静态审计恒允许并发；动态审计（adb/代理/抓包等设备步骤）仅当每个 APK 都拿到
    互不相同的显式 serial 才允许并发——同设备并发会互相干扰（清 logcat/抢代理/
    抢 mitm 端口），无 serial 或重复 serial 时强制串行。
    """
    workers = max(1, int(options.get("workers", 1)))
    devices = list(options.get("devices") or [])
    serial_map = dict(options.get("serial_map") or {})
    base_serial = options.get("serial") or config.ADB_SERIAL
    dynamic = bool(options.get("dynamic", False)) or bool(options.get("stages"))

    def _serial_for(apk, idx):
        s = serial_map.get(os.path.basename(apk)) or serial_map.get(apk)
        if s:
            return str(s)
        if devices:
            return str(devices[idx % len(devices)])
        return base_serial or None

    entry_serials = [_serial_for(a, i) for i, a in enumerate(apks)]
    if dynamic and workers > 1:
        explicit = [s for s in entry_serials if s]
        if not (len(explicit) == len(entry_serials)
                and len(set(explicit)) == len(explicit)):
            workers = 1
    return workers, entry_serials


def _audit_one(apk, per_serial, options):
    """审计单个 APK，返回批量结果条目（失败也保留条目，不中断整体）。"""
    apk_options = dict(options)
    if per_serial:
        apk_options["serial"] = per_serial
    r = _st._audit_apk(apk, apk_options)
    entry = {"apk": os.path.basename(apk), "apk_path": apk, "serial": per_serial}
    if r["success"]:
        fs = r["data"].get("findings", [])
        entry.update({
            "success": True,
            "findings_total": len(fs),
            "high": sum(1 for f in fs if f.get("severity") == "high"),
            "critical": sum(1 for f in fs if f.get("severity") == "critical"),
            "summary": r["data"].get("summary", {}),
        })
    else:
        entry.update({"success": False, "findings_total": 0, "high": 0,
                      "critical": 0, "error": r.get("error", "")})
    return entry


def _run_audits(apks, entry_serials, options, workers):
    """按并发度执行批量审计（workers>1 且多 APK 时走线程池）。"""
    if workers > 1 and len(apks) > 1:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=min(workers, len(apks))) as ex:
            return list(ex.map(lambda ia: _audit_one(ia[1], entry_serials[ia[0]], options),
                               list(enumerate(apks))))
    return [_audit_one(a, entry_serials[i], options) for i, a in enumerate(apks)]


def _build_batch_summary(results, threshold, options, triage_data, triage_error):
    """汇总结果 + CI 判定（只输出 pass/exit_code，本层不 os.exit）。"""
    total_high = sum(x["high"] + x["critical"] for x in results)
    summary = {
        "apk_count": len(results),
        "ok": sum(1 for x in results if x["success"]),
        "failed": sum(1 for x in results if not x["success"]),
        "total_high": total_high,
        "by_apk": {x["apk"]: {"high": x["high"], "critical": x["critical"],
                              "findings_total": x["findings_total"]} for x in results},
    }
    ci_pass = total_high <= threshold
    data = {
        "results": results,
        "summary": summary,
        "ci": {"enabled": bool(options.get("ci", False)), "threshold": threshold,
               "high_found": total_high, "pass": ci_pass,
               "exit_code": 0 if ci_pass else 1,
               "note": "CI 调用方应按 exit_code 退出（高危(含 critical)数超阈值时非零）"},
    }
    if options.get("triage"):
        data["triage"] = triage_data
        if triage_error:
            data["triage_error"] = triage_error
    return data
