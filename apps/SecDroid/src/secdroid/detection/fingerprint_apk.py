# -*- coding: utf-8 -*-
"""APK 技术栈指纹识别（六层结构化指纹 + CVE 映射）

对外接口：
    fingerprint_apk(apk_path, sources_dir=None, online=False) -> dict

六层指纹：
  1. framework   — 跨平台框架（Flutter/RN/Ionic-Cordova/Xamarin/Unity）
  2. native_lib  — Native 底层库及版本（OpenSSL/SQLite/zlib/libpng 等）
  3. webview_h5  — WebView H5 前端框架（jQuery/Vue/React/Bootstrap）+ WebView 风险 API
  4. sdk         — 第三方 SDK（okhttp/Firebase/GMS/友盟 等，包名前缀匹配）
  5. application — 应用代码层语言判定（kotlin/java/mixed）
  6. hardening   — 加固/混淆识别（APKiD 子进程 + 静态特征兜底）
  7. sdk_level   — Android SDK 基线（targetSdk/minSdk/compileSdk）

收尾：把指纹转为 (framework, version) 列表调 cve_match.match_cve() 做已知漏洞映射。

工程约束：
   - 零/少第三方依赖；APKiD 作为外部子进程（缺失即降级）。
   - 返回用 core.result.ok/fail 包裹。
   - 单层异常记录但不中断整体。

模块边界（P6 拆分）：
   本文件只保留**编排层**：开包/降级决策 -> 逐层调度 -> CVE 映射 -> 收尾。
   检测实现按职责拆到同包模块，本文件保留原私有名作为兼容别名：

     - fingerprint_layers    错误层构造（_err_layer / _ERR_CONFIDENCE）
     - fingerprint_dex       dexdump 轻量抽取（_find_dexdump / _extract_dex_dexdump）
     - fingerprint_sdk       L4 第三方 SDK + L7 SDK 基线（_detect_sdks 等）
     - fingerprint_hardening L6 加固/混淆（_detect_hardening / _run_apkid）

   这样 `import secdroid.detection.fingerprint_apk` 的既有调用方（含测试里
   reload/直接调 `_detect_sdks` 之类）行为完全不变。
"""

import os
import re
import shutil
import zipfile

from secdroid import config
from secdroid.core.logger import get_logger
from secdroid.core.result import SecResult, fail, ok, wrap_call
from secdroid.core.scan_skips import ScanSkips
from secdroid.detection import fingerprint_frameworks as _fw
from secdroid.detection import fingerprint_hardening as _hardening
from secdroid.detection import fingerprint_sdk as _sdk
from secdroid.detection.fingerprint_dex import extract_dex_dexdump, find_dexdump
from secdroid.detection.fingerprint_layers import ERR_CONFIDENCE, err_layer

_log = get_logger("detection.fingerprint_apk")

# ---------------------------------------------------------------------------
# 兼容别名：原私有名 -> 新模块实现（P6 拆分的零行为变化保证）
#
# 既有调用方（含 tests/unit/test_fingerprint_*.py 里 `M._detect_sdks(...)` /
# `M._H5_FRAMEWORK_PATTERNS` / `M._find_dexdump = ...` 的 reload+patch 惯用法）
# 通过模块属性就能拿到同一对象，无需改一行测试。
#
# 注意：这些是**公开再导出**（不是"导入了不用"），由 __all__ 统一声明，
# 故对 ruff 的 F401 显式豁免。
# ---------------------------------------------------------------------------
_find_dexdump = find_dexdump
_extract_dex_dexdump = extract_dexdump = extract_dex_dexdump
_err_layer = err_layer
_ERR_CONFIDENCE = ERR_CONFIDENCE

# 结构类检测（L1/L2/L3/L5）：函数 + 特征表一并挂到本模块
_detect_frameworks = detect_frameworks = _fw.detect_frameworks
_detect_native_libs = detect_native_libs = _fw.detect_native_libs
_detect_h5_frameworks = detect_h5_frameworks = _fw.detect_h5_frameworks
_detect_webview_weaknesses = detect_webview_weaknesses = _fw.detect_webview_weaknesses
_detect_language = detect_language = _fw.detect_language
_extract_rn_version = extract_rn_version = _fw.extract_rn_version
_extract_lib_version = extract_lib_version = _fw.extract_lib_version

_FLUTTER_SIGS = _fw.FLUTTER_SIGS
_RN_SIGS = _fw.RN_SIGS
_IONIC_STRONG = _fw.IONIC_STRONG
_IONIC_WEAK = _fw.IONIC_WEAK
_XAMARIN_SIGS = _fw.XAMARIN_SIGS
_UNITY_SIGS = _fw.UNITY_SIGS
_NATIVE_LIB_VERSIONS = _fw.NATIVE_LIB_VERSIONS
_H5_FRAMEWORK_PATTERNS = _fw.H5_FRAMEWORK_PATTERNS
_RN_VERSION_PATTERNS = _fw.RN_VERSION_PATTERNS

# SDK 类检测（L4 第三方 SDK + L7 SDK 基线）
_detect_sdks = detect_sdks = _sdk.detect_sdks
_detect_sdk_level = detect_sdk_level = _sdk.detect_sdk_level
_extract_sdk_version = extract_sdk_version = _sdk.extract_sdk_version
_scan_sdks_from_sources = scan_sdks_from_sources = _sdk.scan_sdks_from_sources
SDK_RULES = _sdk.SDK_RULES
_SDK_VERSION_HINTS = _sdk.SDK_VERSION_HINTS
_ANDROID_SDK_VERSIONS = _sdk.ANDROID_SDK_VERSIONS

# 加固/混淆（L6）
_detect_hardening = detect_hardening = _hardening.detect_hardening
_run_apkid = run_apkid = _hardening.run_apkid
_PACKER_STATIC_SIGS = _hardening.PACKER_STATIC_SIGS

# 兼容再导出的完整清单（ruff 据此判定上面的赋值不是"未使用"）
__all__ = [
    "fingerprint_apk",
    "SDK_RULES",
    # 函数（新旧名成对导出）
    "detect_frameworks", "_detect_frameworks",
    "detect_native_libs", "_detect_native_libs",
    "detect_h5_frameworks", "_detect_h5_frameworks",
    "detect_webview_weaknesses", "_detect_webview_weaknesses",
    "detect_language", "_detect_language",
    "detect_sdks", "_detect_sdks",
    "detect_sdk_level", "_detect_sdk_level",
    "detect_hardening", "_detect_hardening",
    "run_apkid", "_run_apkid",
    "extract_dex_dexdump", "_extract_dex_dexdump",
    "extract_rn_version", "_extract_rn_version",
    "extract_lib_version", "_extract_lib_version",
    "extract_sdk_version", "_extract_sdk_version",
    "scan_sdks_from_sources", "_scan_sdks_from_sources",
    "find_dexdump", "_find_dexdump",
    "err_layer", "_err_layer",
    # 特征表
    "_FLUTTER_SIGS", "_RN_SIGS", "_IONIC_STRONG", "_IONIC_WEAK",
    "_XAMARIN_SIGS", "_UNITY_SIGS", "_NATIVE_LIB_VERSIONS",
    "_H5_FRAMEWORK_PATTERNS", "_RN_VERSION_PATTERNS",
    "_SDK_VERSION_HINTS", "_ANDROID_SDK_VERSIONS", "_PACKER_STATIC_SIGS",
    "_ERR_CONFIDENCE",
]


def _note_degraded(degraded, message):
    """向调用方提供的 degraded 列表追加说明（None 时仅记录日志）。"""
    if degraded is not None:
        degraded.append(message)


def _downgrade_obfuscated_sdks(layers):
    """混淆检测后，将 SDK 层的 high confidence 降级为 medium。"""
    for l in layers:
        if l["type"] == "sdk" and l.get("confidence") == "high":
            l["confidence"] = "medium"
            l.setdefault("evidence", []).append("obfuscation_detected")


def _try_decompile(apk_path, degraded):
    """尝试反编译，失败则降级。"""
    try:
        from secdroid.detection import static as _static_mod
        decompile_result = _static_mod.decompile_raw(apk_path)
        if decompile_result.get("success"):
            ddata = decompile_result.get("data") or {}
            src = ddata.get("code_dir") or ddata.get("output_dir") or ""
            if src and os.path.isdir(src):
                return src
    except Exception as e:
        degraded.append(f"反编译异常: {type(e).__name__}: {e}")
        _log.warning("反编译异常，降级为无源码扫描", exc_info=True)
        return None
    degraded.append("反编译不可用，跳过 WebView 风险API与源码SDK扫描")
    return None


# ---------------------------------------------------------------------------
# 主接口
# ---------------------------------------------------------------------------

def fingerprint_apk(apk_path: str, sources_dir: str | None = None,
                    online: bool = False, light: bool = False,
                    scan_strings: bool = True) -> SecResult:
    """APK 七层技术栈指纹识别 + CVE 映射。

    :param apk_path:    APK 绝对路径
    :param sources_dir: 反编译源码目录（留空则自动调 static.decompile_raw）
    :param online:      CVE 映射时是否走 OSV API（惰性 import，缺失降级离线）
    :param light:       轻量模式（dexdump 流式抽取，内存安全降级路径）
    :param scan_strings: False = 跳过 DEX 字符串扫描（批量 triage 提速；SDK/混淆
        识别精度下降，仅保留 zip 结构特征）
    :return:            见模块 docstring
    """
    return wrap_call(_fingerprint_apk, apk_path, sources_dir, online, light, scan_strings)


def _fingerprint_apk(apk_path, sources_dir, online, light, scan_strings=True) -> SecResult:
    """内部核心：执行六层扫描 + CVE 映射。纯编排，细节见各检测模块。"""
    config.ensure_dirs()
    apk_path = os.path.abspath(apk_path)
    if not os.path.isfile(apk_path):
        return fail(f"APK 文件不存在: {apk_path}")

    scan = _prepare_scan(apk_path, sources_dir, light, scan_strings)
    if scan is None:
        return fail(f"无法读取 APK(zip): {apk_path}")
    zf, names, sources_dir, use_light, degraded, dex_extra, shared_dex_strs = scan

    layers, obfuscated, sdk_degraded = _run_layers(
        zf, names, sources_dir, dex_extra, shared_dex_strs, scan_strings)
    degraded.extend(sdk_degraded)

    # --- CVE 映射 ---
    cves = _map_cves(layers, online, degraded=degraded)

    # --- kb_advisory：版本 unknown 但 KB 已知的组件 ---
    _append_kb_advisories(layers, cves, degraded=degraded)

    # --- 混淆反哺置信度 ---
    if obfuscated:
        _downgrade_obfuscated_sdks(layers)

    return _finalize_fingerprint(apk_path, sources_dir, degraded, obfuscated,
                                layers, cves, use_light, dex_extra)


def _prepare_scan(apk_path, sources_dir, light, scan_strings):
    """打开 zip、判定 light 模式、必要时反编译、扫描共享 dex 字符串。

    返回 (zf, names, sources_dir, use_light, degraded, dex_extra, shared_dex_strs)；
    无法打开 zip 时返回 None。
    """
    try:
        zf = zipfile.ZipFile(apk_path)
        names = zf.namelist()
    except Exception:
        return None

    # --- light 模式判定：显式 light，或大文件且 jadx 不可用（规避 OOM）---
    use_light = light
    apk_size = 0
    try:
        apk_size = os.path.getsize(apk_path)
    except OSError as e:
        # 拿不到大小就不做 light 降级（按原尺寸处理）；如实记录，便于解释"大包没降级"
        _log.warning("stat APK 失败，跳过 light 体积判定: %s", e)
    if not use_light and apk_size > 120 * 1024 * 1024 and not sources_dir:
        use_light = True

    degraded = []
    dex_extra = None
    if use_light:
        import tempfile as _tempfile
        _tmp = _tempfile.mkdtemp(prefix="dex_")
        try:
            dex_extra = extract_dex_dexdump(zf, names, _tmp)
        finally:
            shutil.rmtree(_tmp, ignore_errors=True)
        degraded.append(
            "light_dexdump: 未跑 jadx（内存安全），WebView 风险API 仅检测存在性、无源码行号"
        )
        sources_dir = None
    elif not sources_dir:
        sources_dir = _try_decompile(apk_path, degraded)

    # --- 共享 dex 字符串扫描（v6：避免 _detect_sdks 与 _detect_hardening 各扫一遍）---
    shared_dex_strs = None
    skips = ScanSkips(degraded, label="fingerprint:dex_read")
    if not use_light and scan_strings:
        shared_dex_strs = set()
        for n in names:
            if not re.match(r'classes\d*\.dex$', n):
                continue
            try:
                data = zf.read(n)
            except Exception as e:
                skips.skip(n, e)
                continue
            for m in re.finditer(rb'[\x20-\x7e]{6,200}', data):
                shared_dex_strs.add(m.group().decode("ascii", "ignore"))
            if len(shared_dex_strs) > 200000:
                break
    skips.flush()

    return zf, names, sources_dir, use_light, degraded, dex_extra, shared_dex_strs


def _run_layers(zf, names, sources_dir, dex_extra, shared_dex_strs, scan_strings):
    """逐层扫描（单层异常不中断整体）。

    返回 (layers, obfuscated, sdk_degraded)；sdk_degraded 由主函数并入总 degraded。
    每层只负责"调对应检测模块 + 把异常转成错误层"，不含检测逻辑本身。
    """
    layers = []
    obfuscated = False
    sdk_degraded = []

    # L1: 跨平台框架
    try:
        layers.extend(detect_frameworks(zf, names))
    except Exception as e:
        layers.append(err_layer("framework", e))

    # L2: Native 底层库
    try:
        layers.extend(detect_native_libs(zf, names))
    except Exception as e:
        layers.append(err_layer("native_lib", e))

    # L3: WebView H5 前端框架 + WebView 风险 API
    try:
        layers.extend(detect_h5_frameworks(zf, names))
    except Exception as e:
        layers.append(err_layer("webview_h5", e))
    try:
        if sources_dir:
            layers.extend(detect_webview_weaknesses(sources_dir))
        elif dex_extra and dex_extra.get("webview_api_hits"):
            classes_map = dex_extra.get("webview_api_classes") or {}
            for api, cnt in dex_extra["webview_api_hits"].items():
                classes = sorted(classes_map.get(api, []))[:3]
                layers.append({
                    "type": "webview_h5",
                    "name": "webview_risk_" + api,
                    "version": "",
                    "confidence": "medium",
                    "evidence": [f"class:L{c}" for c in classes]
                               or [f"dexdump:api_exists(count={cnt})"],
                    "weakness_hints": [
                        f"WebView 风险API 存在（light 模式无源码行号，建议人工复核调用点: "
                        f"{','.join('L' + c for c in classes) or '未知类'}"
                    ],
                })
    except Exception as e:
        layers.append({"type": "webview_h5", "name": "_error_webview_api",
                       "version": "", "confidence": ERR_CONFIDENCE,
                       "evidence": [str(e)]})

    # L4: 第三方 SDK（light 模式用 dexdump 抽出的更结构化字符串增强）
    try:
        layers.extend(detect_sdks(zf, names, sources_dir,
                                   extra_dex_strs=(dex_extra or {}).get("dex_strings")
                                                    or shared_dex_strs,
                                   scan_dex=scan_strings))
    except Exception as e:
        layers.append(err_layer("sdk", e))

    # L5: 应用代码层（Kotlin/Java 判定）
    try:
        layers.extend(detect_language(zf, names))
    except Exception as e:
        layers.append(err_layer("application", e))

    # L6: 加固/混淆（APKiD 子进程 + 静态特征兜底）
    try:
        h_layers, obfuscated = detect_hardening(zf.filename, zf, names,
                                                 dex_strs=shared_dex_strs,
                                                 scan_dex=scan_strings)
        layers.extend(h_layers)
    except Exception as e:
        layers.append(err_layer("hardening", e))

    # L7: Android SDK 基线（targetSdk / minSdk）
    try:
        sdk_level_layers, sdk_degraded = detect_sdk_level(zf.filename)
        layers.extend(sdk_level_layers)
    except Exception as e:
        layers.append(err_layer("sdk_level", e))

    return layers, obfuscated, sdk_degraded


def _finalize_fingerprint(apk_path, sources_dir, degraded, obfuscated,
                          layers, cves, use_light, dex_extra):
    """收尾：risk_summary + 标准返回结构。"""
    risk_summary = _build_risk_summary(cves, layers, obfuscated, degraded)

    return ok({
        "apk": os.path.basename(apk_path),
        "sources_dir": sources_dir,
        "degraded": degraded,
        "obfuscated": obfuscated,
        "layers": layers,
        "cves": cves,
        "risk_summary": risk_summary,
        # P1-3b: 回传 light 模式 dexdump 抽出的 WebView 风险面（调用方/cve_match 可读）
        "webview_api_hits": ((dex_extra or {}).get("webview_api_hits", {})
                             if use_light else {}),
        "webview_api_classes": ({k: sorted(v)
                                  for k, v in (dex_extra or {}).get("webview_api_classes", {}).items()}
                                 if use_light else {}),
    })


# ---------------------------------------------------------------------------
# CVE 映射 / 知识库补全 / 汇总
# ---------------------------------------------------------------------------

# 允许参与 CVE 映射 / kb_advisory 的 layer 类型
_CVE_LAYER_TYPES = ("framework", "native_lib", "sdk", "hardening", "webview_h5")

# 常量：严重度等级映射
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "unknown": -1}


def _map_cves(layers, online, degraded=None):
    """从 layers 中提取组件列表，调 cve_match 做 CVE 映射。

    :param degraded: 可选列表；映射异常时追加说明，避免"无 CVE"与"映射失败"混淆。
    """
    cves = []
    try:
        frameworks_for_cve = [
            {"name": l["name"], "version": l["version"]}
            for l in layers
            if l.get("version") and l["version"] != "unknown"
            and l["type"] in _CVE_LAYER_TYPES
        ]
        if frameworks_for_cve:
            from secdroid.intelligence import cve_match
            cve_result = cve_match.match_cve(frameworks=frameworks_for_cve, online=online)
            if cve_result.get("success"):
                cves = cve_result.get("data") or []
                if isinstance(cves, dict):
                    cves = cves.get("matches", [])
            else:
                _note_degraded(degraded, "cve_match 返回失败: {}".format(
                    cve_result.get("error", "")))
    except Exception as e:
        _note_degraded(degraded, f"cve_match 异常: {type(e).__name__}: {e}")
        _log.warning("CVE 映射异常", exc_info=True)
    return cves


def _append_kb_advisories(layers, cves, degraded=None):
    """为版本 unknown 但 KB 已知的组件追加 advisory 条目。"""
    try:
        from secdroid.intelligence import cve_match
        kb_names = {e["framework"] for e in cve_match._CVE_KB}
        cve_names = {c.get("framework") for c in cves if isinstance(c, dict)}
        for l in layers:
            if (l.get("version") == "unknown"
                    and l["name"] not in cve_names
                    and l["name"] in kb_names
                    and l["type"] in _CVE_LAYER_TYPES):
                cves.append({
                    "framework": l["name"], "matched_version": "unknown",
                    "cve": "", "severity": "info", "source": "kb_advisory",
                    "desc": "{} 在 CVE 知识库中有条目，但版本未知无法确认是否受影响"
                            "（建议在线查询或人工复核版本）".format(l["name"]),
                    "confirmed": False,
                })
    except Exception as e:
        _note_degraded(degraded, f"kb_advisory 生成异常: {type(e).__name__}: {e}")
        _log.warning("kb_advisory 生成异常", exc_info=True)


def _build_risk_summary(cves, layers, obfuscated, degraded):
    """构建 risk_summary 统计信息。"""
    by_severity = {}
    by_source = {}
    confirmed_count = 0
    suspected_count = 0
    cve_count = 0
    max_sev = "unknown"

    for c in cves:
        if not isinstance(c, dict):
            continue
        sev = (c.get("severity") or "unknown").lower()
        by_severity[sev] = by_severity.get(sev, 0) + 1
        src = (c.get("source") or "unknown").lower()
        by_source[src] = by_source.get(src, 0) + 1
        if _SEV_RANK.get(sev, -1) > _SEV_RANK.get(max_sev, -1):
            max_sev = sev
        if c.get("source") in ("real", "osv") and c.get("cve"):
            confirmed_count += 1
        if c.get("cve"):
            cve_count += 1
        if c.get("confirmed") is False:
            suspected_count += 1

    sdk_baseline = [
        hint
        for l in layers
        if l.get("type") == "sdk_level"
        for hint in (l.get("weakness_hints") or [])
    ]

    reliability = "obfuscated" if obfuscated else ("degraded" if degraded else "full")

    return {
        "total": len(cves),
        "cve_count": cve_count,
        "by_severity": by_severity,
        "by_source": by_source,
        "max_severity": max_sev,
        "confirmed": confirmed_count,
        "suspected": suspected_count,
        "sdk_baseline": sdk_baseline,
        "reliability": reliability,
    }
