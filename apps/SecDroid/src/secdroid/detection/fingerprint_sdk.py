# -*- coding: utf-8 -*-
"""SDK 识别（P6 拆分产物）：第三方 SDK 指纹 + Android SDK 基线。

两件事共用 "SDK" 这个名字，都从"版本号"出发：
  1. 第三方 SDK（L4）：DEX 字符串 / 反编译源码目录 -> 包名前缀匹配 -> layer；
  2. Android SDK 基线（L7）：aapt/apkanalyzer -> targetSdk/minSdk/compileSdk -> layer。

特征表集中在本模块（SDK_RULES / SDK_VERSION_HINTS / ANDROID_SDK_VERSIONS），
便于单独维护与测试。

对外接口：
    detect_sdks(zf, names, sources_dir, extra_dex_strs=None, scan_dex=True) -> list[layer]
    extract_sdk_version(sdk_name, dex_strs) -> (version, all_versions)
    scan_sdks_from_sources(sources_dir, layers, seen_sdks) -> None（就地 append）
    detect_sdk_level(apk_path) -> (layers, degraded)

兼容：`detection.fingerprint_apk` 保留 `_detect_sdks` / `_extract_sdk_version` /
`_scan_sdks_from_sources` / `_detect_sdk_level` 别名并转发到本模块
（既有测试与调用方零改动）。
"""

import os
import re
import shutil
import subprocess

from secdroid.core.logger import get_logger
from secdroid.detection.fingerprint_layers import err_layer

__all__ = ["detect_sdks", "extract_sdk_version", "scan_sdks_from_sources",
           "detect_sdk_level", "SDK_RULES", "SDK_VERSION_HINTS",
           "ANDROID_SDK_VERSIONS"]

_log = get_logger("detection.fingerprint_sdk")

# ---------------------------------------------------------------------------
# L4: 第三方 SDK 识别
# ---------------------------------------------------------------------------

# 常量：SDK 包名前缀表
SDK_RULES = {
    # 网络 / HTTP
    "okhttp3":                "okhttp",
    "com.squareup.okhttp3":   "okhttp",
    "com.squareup.retrofit2": "retrofit",
    "com.squareup.okio":      "okio",
    "com.squareup.wire":      "wire",
    "io.ktor":                "ktor",
    "org.apache.http":        "apache-http",
    "com.android.volley":     "volley",
    # 序列化 / DI
    "com.google.gson":        "gson",
    "com.fasterxml.jackson":  "jackson",
    "com.squareup.moshi":     "moshi",
    "dagger":                 "dagger",
    "dagger.hilt":            "hilt",
    "org.koin":               "koin",
    # Google / Firebase
    "com.google.firebase":    "firebase",
    "com.google.android.gms": "gms",
    # 图片加载
    "com.bumptech.glide":     "glide",
    "com.squareup.picasso":   "picasso",
    # 国内 SDK
    "com.tencent.mm.opensdk": "wechat-sdk",
    "com.tencent.open":       "tencent-open",
    "com.tencent.bugly":      "bugly",
    "com.alipay":             "alipay",
    "com.umeng":              "umeng",
    "cn.jpush":               "jpush",
    "cn.jiguang":             "jiguang",
    "com.baidu.location":     "baidu-location",
    "com.baidu.mobads":       "baidu-ads",
    "com.sina.weibo":         "weibo-sdk",
    # 海外
    "com.facebook":           "facebook",
    "com.facebook.ads":       "facebook-ads",
    "com.adjust.sdk":         "adjust",
    "io.branch":              "branch",
    "com.appsflyer":          "appsflyer",
    "io.sentry":              "sentry",
    "com.datadog":            "datadog",
    "com.stripe":             "stripe",
    "com.braintreepayments":  "braintree",
    "com.twilio":             "twilio",
    "org.apache.logging.log4j": "log4j",
    "org.springframework":      "spring_framework",
}

# 常量：SDK 版本提取正则
SDK_VERSION_HINTS = {
    "okhttp":   re.compile(r'okhttp/(\d+\.\d+\.\d+)'),
    "okio":     re.compile(r'okio[ /-]?(\d+\.\d+\.\d+)'),
    "gson":     re.compile(r'gson[ /-]?(\d+\.\d+\.\d+)'),
    "retrofit": re.compile(r'retrofit[ /-]?(\d+\.\d+\.\d+)'),
    "glide":    re.compile(r'glide[ /-]?(\d+\.\d+\.\d+)'),
    "jackson":  re.compile(r'jackson[ -]?(\d+\.\d+\.\d+)'),
    "firebase": re.compile(r'firebase[ -]?(\d+\.\d+\.\d+)'),
    "log4j":          re.compile(r'log4j[ -]?(\d+\.\d+\.\d+)'),
    "spring_framework": re.compile(r'org\.springframework[.\w-]*?(\d+\.\d+\.\d+)'),
}


def detect_sdks(zf, names, sources_dir, extra_dex_strs=None, scan_dex=True):
    """从 DEX 字符串和反编译源码目录匹配 SDK 包名前缀。"""
    layers = []
    seen_sdks = set()

    # 从 DEX 中提取 ASCII 字符串（v6：已传共享字符串则不再自读，避免双扫）
    dex_strs = set(extra_dex_strs) if extra_dex_strs else set()
    if scan_dex and not extra_dex_strs:
        for n in names:
            if not re.match(r'classes\d*\.dex$', n):
                continue
            try:
                data = zf.read(n)
            except Exception as e:
                _log.debug("读取 dex 条目失败 %s: %s", n, e)
                continue
            for m in re.finditer(rb'[\x20-\x7e]{6,200}', data):
                dex_strs.add(m.group().decode("ascii", "ignore"))
            if len(dex_strs) > 200000:
                break

    # 包名前缀匹配
    for prefix, sdk_name in SDK_RULES.items():
        if sdk_name in seen_sdks:
            continue
        if any(prefix in s for s in dex_strs):
            version, all_v = extract_sdk_version(sdk_name, dex_strs)
            ev = [f"dex_string:{prefix}"]
            if len(all_v) > 1:
                ev.append("multi_version:{}".format(",".join(all_v)))
            layers.append({"type": "sdk", "name": sdk_name, "version": version,
                           "confidence": "high" if version != "unknown" else "medium",
                           "evidence": ev})
            seen_sdks.add(sdk_name)

    # 从反编译源码目录扫描
    if sources_dir and os.path.isdir(sources_dir):
        scan_sdks_from_sources(sources_dir, layers, seen_sdks)

    return layers


def extract_sdk_version(sdk_name, dex_strs):
    """从 DEX 字符串中提取 SDK 版本（跨 DEX 聚合，取最高版本 + 记录所有版本）。"""
    rex = SDK_VERSION_HINTS.get(sdk_name)
    if not rex:
        return "unknown", []
    vs = []
    for s in dex_strs:
        for m in rex.finditer(s):
            vs.append(m.group(1))
    if not vs:
        return "unknown", []
    def _kt(v):
        return tuple(int(x) if x.isdigit() else x for x in re.split(r"[.\-+]", v))
    vs_sorted = sorted(set(vs), key=_kt)
    return vs_sorted[-1], vs_sorted


def scan_sdks_from_sources(sources_dir, layers, seen_sdks):
    """从反编译源码目录扫描 SDK 包名目录结构。"""
    try:
        entries = set()
        for root, _dirs, _files in os.walk(sources_dir):
            rel = os.path.relpath(root, sources_dir).replace("\\", "/")
            entries.add(rel)
            if len(entries) > 50000:
                break
        for prefix, sdk_name in SDK_RULES.items():
            if sdk_name in seen_sdks:
                continue
            prefix_dir = prefix.replace(".", "/")
            if any(prefix_dir in e for e in entries):
                layers.append({"type": "sdk", "name": sdk_name, "version": "unknown",
                               "confidence": "medium",
                               "evidence": [f"source_dir:{prefix_dir}"]})
                seen_sdks.add(sdk_name)
    except Exception as e:
        # 源码目录扫描是增强项：失败不中断 L4，但显式记录，避免与"确实没有 SDK"混淆
        layers.append(err_layer("sdk_source", e))
        _log.warning("源码目录 SDK 扫描异常", exc_info=True)


# ---------------------------------------------------------------------------
# L7: Android SDK 基线（targetSdk / minSdk）
# ---------------------------------------------------------------------------

# 常量：Android SDK API 级别 -> 版本名
ANDROID_SDK_VERSIONS = {
    1: "1.0", 2: "1.1", 3: "1.5", 4: "1.6", 5: "2.0", 6: "2.0.1", 7: "2.1",
    8: "2.2", 9: "2.3", 10: "2.3.3", 11: "3.0", 12: "3.1", 13: "3.2",
    14: "4.0", 15: "4.0.3", 16: "4.1", 17: "4.2", 18: "4.3", 19: "4.4",
    20: "5.0", 21: "5.0", 22: "5.1", 23: "6.0", 24: "7.0", 25: "7.1",
    26: "8.0", 27: "8.1", 28: "9.0", 29: "10", 30: "11", 31: "12",
    32: "12L", 33: "13", 34: "14", 35: "15",
}

# aapt badging 输出字段 -> layer 字段名
_BADGING_FIELDS = {
    "sdkVersion": "min_sdk",
    "targetSdkVersion": "target_sdk",
    "compileSdkVersion": "compile_sdk",
}

# apkanalyzer 子命令 -> layer 字段名（apkanalyzer 不报 compileSdk）
_APKANALYZER_FIELDS = {
    "min-sdk-version": "min_sdk",
    "target-sdk-version": "target_sdk",
}

# 基线风险提示：(layer 字段名, 阈值, 文案)。按表顺序产出，顺序即优先级。
_SDK_BASELINE_HINTS = (
    ("target_sdk", 23, "targetSdk < 23: 运行时权限模型缺失，敏感权限安装即授予"),
    ("target_sdk", 28, "targetSdk < 28: 默认允许明文(http)流量"),
    ("min_sdk", 18, "minSdk < 18: WebView/TLS 老实现，历史 CVE 基线偏高"),
)

# version 字段拼接：(layer 字段名, 前缀)
_SDK_VERSION_PARTS = (("min_sdk", "min"), ("target_sdk", "target"), ("compile_sdk", "compile"))

# 需要补出 Android 版本名的字段：(layer 字段名, 输出字段名)
_SDK_ANDROID_FIELDS = (("target_sdk", "target_android"), ("min_sdk", "min_android"))

# SDK 基线提取失败时的占位层与降级说明
_SDK_LEVEL_UNAVAILABLE = (
    [{"type": "sdk_level", "name": "none_detected", "version": "",
      "confidence": "low",
      "evidence": ["aapt/apkanalyzer 不可用，无法提取 SDK 版本"]}],
    ["SDK 基线不可用（aapt/apkanalyzer 缺失）"],
)


def _run_tool(args, timeout=30):
    """跑一次外部工具，返回 stdout；任何异常都吞掉并返回 None（走下一条链路）。"""
    try:
        r = subprocess.run(args, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
    except Exception as e:
        _log.debug("SDK 基线工具失败 %s: %s: %s", args[0], type(e).__name__, e)
        return None
    return r.stdout if r.returncode == 0 else None


def _extract_badging_values(stdout):
    """从 aapt dump badging 输出里抓 {layer 字段名: int}（抓不到的字段不出现在结果里）。"""
    vals = {}
    for field, attr in _BADGING_FIELDS.items():
        m = re.search(field + r":'(\d+)'", stdout)
        if m:
            vals[attr] = int(m.group(1))
    return vals


def _run_aapt_badging(apk_path):
    """aapt2 -> aapt 依次尝试，返回第一个**跑通**的工具的解析结果。

    返回 None 表示"没有任何 aapt 可用"（此时才轮到 apkanalyzer）；
    返回 dict 表示某工具跑通了——即使字典为空（输出里没有 SDK 字段）也算这条链路走完，
    不再降级（与原实现 `if r.returncode == 0: ... break` 一致）。
    """
    for tool in ("aapt2", "aapt"):
        which = shutil.which(tool)
        if not which:
            continue
        stdout = _run_tool([which, "dump", "badging", apk_path])
        if stdout is not None:
            return _extract_badging_values(stdout)
    return None


def _run_apkanalyzer(apk_path):
    """降级链路：apkanalyzer -> apkanalyzer.bat，只取 min/target（它不报 compileSdk）。

    与原实现一致：第一个"存在"的工具跑完就结束，不再试下一个候选。
    """
    for tool in ("apkanalyzer", "apkanalyzer.bat"):
        which = shutil.which(tool)
        if not which:
            continue
        vals = {}
        for sub, attr in _APKANALYZER_FIELDS.items():
            stdout = _run_tool([which, "manifest", sub, apk_path])
            if stdout and stdout.strip().isdigit():
                vals[attr] = int(stdout.strip())
        return vals
    return {}


def _build_sdk_level_layer(vals):
    """把 {min_sdk/target_sdk/compile_sdk} 组装成 L7 layer（风险提示按表生成）。"""
    hints = [msg for attr, threshold, msg in _SDK_BASELINE_HINTS
             if vals.get(attr) and vals.get(attr) < threshold]

    version_parts = [f"{prefix}={vals[attr]}" for attr, prefix in _SDK_VERSION_PARTS
                     if vals.get(attr) is not None]

    layer = {
        "type": "sdk_level",
        "name": "android_sdk",
        "version": " ".join(version_parts),
        "confidence": "high",
        "evidence": [f"minSdk={vals.get('min_sdk')}", f"targetSdk={vals.get('target_sdk')}"],
        "weakness_hints": hints,
        "min_sdk": vals.get("min_sdk"),
        "target_sdk": vals.get("target_sdk"),
        "compile_sdk": vals.get("compile_sdk"),
    }
    for attr, out in _SDK_ANDROID_FIELDS:
        if vals.get(attr) and vals[attr] in ANDROID_SDK_VERSIONS:
            layer[out] = ANDROID_SDK_VERSIONS[vals[attr]]
    return layer


def detect_sdk_level(apk_path):
    """用 aapt/apkanalyzer 提取 targetSdkVersion/minSdkVersion。

    链路：aapt2 -> aapt -> apkanalyzer。三条都拿不到 min/target 时返回占位层 + degraded。
    返回 (layers, degraded)。
    """
    # 链路：aapt2 -> aapt（跑通即止）；两条都没给出 min/target 时再降级 apkanalyzer。
    # 注意降级条件是"没拿到基线"而非"没有 aapt"：aapt 跑通但输出里没有 SDK 字段时
    # 同样要走 apkanalyzer（与原实现 `if min_sdk is None and target_sdk is None` 一致）。
    aapt_vals = _run_aapt_badging(apk_path)
    vals = {} if aapt_vals is None else dict(aapt_vals)
    if vals.get("min_sdk") is None and vals.get("target_sdk") is None:
        # aapt 可能已给出 compile_sdk，故合并而非替换
        vals.update(_run_apkanalyzer(apk_path))
    if vals.get("min_sdk") is None and vals.get("target_sdk") is None:
        return _SDK_LEVEL_UNAVAILABLE
    return [_build_sdk_level_layer(vals)], []
