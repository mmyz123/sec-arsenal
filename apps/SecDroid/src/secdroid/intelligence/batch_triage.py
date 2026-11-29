# -*- coding: utf-8 -*-
"""目录批量 triage 聚合风险分（T4 · 智能层）

对外接口（统一 {success,data,error} 三字段）：
  scan_directory(apk_dir, options=None)
        -> 遍历目录内 *.apk（options.recursive=True 含子目录），对每个跑
           fingerprint_apk + manifest_baseline + analyze_exported，聚合出
           {pkg, apk_sha256, framework, risk_score, hits:[{control,severity}],
            worst_severity, errors}，按 risk_score 降序返回。
  risk_score = Σ(SEV_RANK[severity] × severity_weight)，
               severity_weight 取自 data/masvs_controls.yaml。

边界：
  - 只做"分诊排序"，不判定漏洞、不伪造分数；
  - manifest 解析依赖外部反编译工具（jadx/apktool），缺失时该 APK 记入 errors
    并以 risk_score=0 如实降级，不因单个 APK 失败中断整批；
  - 每个 APK 只反编译一次（manifest 文本复用给 baseline 与 exported 两个检查）。
"""

import os

import secdroid.detection.manifest as m9
from secdroid.core.finding import SEV_RANK
from secdroid.core.result import fail, ok, wrap_call
from secdroid.detection.fingerprint_apk import fingerprint_apk as _fingerprint_apk
from secdroid.detection.fingerprint_compat import to_legacy
from secdroid.intelligence.masvs_coverage import load_control_weights

# 未标注控制/未知 severity 时的兜底权重（仍按 SEV_RANK 计分，不白给分）
_DEFAULT_WEIGHT = 1


def scan_directory(apk_dir, options=None):
    return wrap_call(_scan_directory, apk_dir, options)


def _scan_directory(apk_dir, options=None):
    options = options or {}
    if not apk_dir or not os.path.isdir(str(apk_dir)):
        return fail(f"apk_dir 不是有效目录: {apk_dir}")
    recursive = bool(options.get("recursive", False))
    apks = sorted({
        os.path.join(dp, f)
        for dp, _dirs, files in os.walk(str(apk_dir))
        if recursive or os.path.abspath(dp) == os.path.abspath(str(apk_dir))
        for f in files if f.lower().endswith(".apk")
    })
    if not apks:
        return fail("目录内未发现 .apk{}: {}".format("（含子目录）" if recursive else "", apk_dir))

    weights, werr = load_control_weights()
    if werr:
        return fail(werr)

    entries = [_triage_one(apk, weights) for apk in apks]
    entries.sort(key=lambda e: e.get("risk_score", 0), reverse=True)
    return ok({
        "results": entries,
        "count": len(entries),
        "sorted_by": "risk_score desc",
    })


def risk_score(hits, weights=None):
    """纯函数：Σ(SEV_RANK[severity] × severity_weight)。供聚合与单测复用。"""
    weights = weights or {}
    total = 0
    for h in hits or []:
        if not isinstance(h, dict):
            continue
        sev_rank = SEV_RANK.get(h.get("severity"), 0)
        weight = weights.get(h.get("control"), _DEFAULT_WEIGHT)
        try:
            weight = int(weight)
        except (TypeError, ValueError):
            weight = _DEFAULT_WEIGHT
        total += sev_rank * max(1, min(3, weight))
    return total


def _triage_one(apk, weights):
    entry = {
        "apk": os.path.basename(apk),
        "apk_path": apk,
        "pkg": "",
        "apk_md5": "",
        "apk_sha256": "",
        "apk_size": 0,
        "framework": [],
        "risk_score": 0,
        "hits": [],
        "worst_severity": "info",
        "errors": [],
    }

    # 1) 完整性哈希（T3 证据链）
    try:
        from secdroid import config
        h = config.file_hashes(apk)
        entry.update({"apk_md5": h["md5"], "apk_sha256": h["sha256"], "apk_size": h["size"]})
    except OSError as e:
        entry["errors"].append(f"file_hashes: {e}")

    # 2) 指纹（纯读 zip，不需要反编译工具；scan_strings=False 跳过 DEX 扫描提速）
    fp = _fingerprint_apk(apk, scan_strings=False)
    if fp["success"]:
        fdata = fp.get("data") or {}
        # 兼容壳已投影 framework；新版走 layers 投影（to_legacy 容错缺字段）
        fw = fdata.get("framework")
        if not isinstance(fw, dict):
            fw = to_legacy(fdata).get("framework") or {}
        entry["framework"] = sorted(k for k, v in fw.items() if v)
    else:
        entry["errors"].append("fingerprint_apk: {}".format(fp.get("error", "")))

    # 3) manifest（一次反编译，文本复用给 baseline 与 exported）
    manifest_text = ""
    gm = m9.get_manifest(pkg=apk)
    if gm["success"]:
        manifest_text = gm["data"].get("manifest_text", "")
    else:
        entry["errors"].append("get_manifest: {}".format(gm.get("error", "")))

    hits = []
    if manifest_text:
        bl = m9.manifest_baseline(manifest_text=manifest_text)
        if bl["success"]:
            entry["pkg"] = bl["data"].get("pkg", "")
            for c in bl["data"].get("checks", []):
                hits.append({"control": c.get("masvs_control", ""),
                             "severity": c.get("severity", "info"),
                             "check": c.get("check", "")})
        else:
            entry["errors"].append("manifest_baseline: {}".format(bl.get("error", "")))

        ex = m9.analyze_exported(manifest_text=manifest_text)
        if ex["success"]:
            if not entry["pkg"]:
                # analyze_exported 不返回 pkg，借 components 首个全限定名兜底不可靠；
                # 用 manifest package 属性机械解析（与 m9 同一降级链）
                entry["pkg"] = m9.resolve_package_name(manifest_text) or entry["pkg"]
            for f in ex["data"].get("findings", []):
                hits.append({"control": f.get("masvs_control", ""),
                             "severity": f.get("severity", "info"),
                             "check": f.get("check", f.get("type", ""))})
        else:
            entry["errors"].append("analyze_exported: {}".format(ex.get("error", "")))

    entry["hits"] = hits
    entry["risk_score"] = risk_score(hits, weights)
    if hits:
        entry["worst_severity"] = max(
            (h.get("severity", "info") for h in hits),
            key=lambda s: SEV_RANK.get(s, 0))
    return entry
