# -*- coding: utf-8 -*-
"""结构类指纹识别（P6 拆分产物）：框架 / Native 库 / H5 / 应用语言。

这些检测的共性是"只看 zip 条目名与条目内容，不需要外部工具"，归为一个模块：
  L1 framework   — 跨平台框架（Flutter/RN/Ionic-Cordova/Xamarin/Unity）
  L2 native_lib  — Native 底层库及版本（OpenSSL/SQLite/zlib/libpng 等）
  L3 webview_h5  — WebView H5 前端框架 + WebView 风险 API（源码侧）
  L5 application — 应用代码层语言判定（kotlin/java/mixed）

对外接口：
    detect_frameworks(zf, names) -> list[layer]
    detect_native_libs(zf, names) -> list[layer]
    detect_h5_frameworks(zf, names) -> list[layer]
    detect_webview_weaknesses(sources_dir) -> list[layer]
    detect_language(zf, names) -> list[layer]
    extract_rn_version(zf, names) -> str
    extract_lib_version(zf, so_path, rex) -> (version|None, evidence)

兼容：`detection.fingerprint_apk` 保留 `_detect_frameworks` 等原私有名作别名
（既有测试与调用方零改动）。
"""

import os
import re

from secdroid.core.logger import get_logger

__all__ = [
    "detect_frameworks", "detect_native_libs", "detect_h5_frameworks",
    "detect_webview_weaknesses", "detect_language", "extract_rn_version",
    "extract_lib_version",
    "FLUTTER_SIGS", "RN_SIGS", "IONIC_STRONG", "IONIC_WEAK",
    "XAMARIN_SIGS", "UNITY_SIGS", "NATIVE_LIB_VERSIONS",
    "H5_FRAMEWORK_PATTERNS", "RN_VERSION_PATTERNS",
]

_log = get_logger("detection.fingerprint_frameworks")

# ---------------------------------------------------------------------------
# 常量：框架特征签名
# ---------------------------------------------------------------------------
FLUTTER_SIGS = ("libflutter.so", "libapp.so", "assets/flutter_assets/",
                "vm_snapshot_data", "isolate_snapshot_data")
RN_SIGS = ("libreactnativejni.so", "libhermes.so", "assets/index.android.bundle",
           "libreactnativejni-cpp.so", "libjsc.so")
IONIC_STRONG = ("cordova.js", "cordova_plugins.js", "assets/www/cordova.js",
                "plugins/cordova-plugin-")
IONIC_WEAK = ("assets/www/", "res/xml/config.xml", "config.xml")
XAMARIN_SIGS = ("libmonodroid.so", "libmono-native.so", "assemblies/")
UNITY_SIGS = ("libunity.so", "libil2cpp.so", "assets/bin/Data/")

# ---------------------------------------------------------------------------
# 常量：Native 库版本正则
# ---------------------------------------------------------------------------
NATIVE_LIB_VERSIONS = {
    "libssl.so": (
        ("openssl", re.compile(r'OpenSSL\s+(\d+\.\d+\.\d+[a-z]?)')),
    ),
    "libcrypto.so": (
        ("openssl", re.compile(r'OpenSSL\s+(\d+\.\d+\.\d+[a-z]?)')),
    ),
    "libsqlite.so": (
        ("sqlite", re.compile(r'(\d+\.\d+\.\d+(?:\.\d+)?)')),
    ),
    "libz.so": (
        ("zlib", re.compile(r'zlib\s+(\d+\.\d+\.\d+)')),
    ),
    "libpng.so": (
        ("libpng", re.compile(r'libpng version (\d+\.\d+\.\d+)')),
    ),
    "libwebp.so": (
        ("libwebp", re.compile(r'(?:libwebp[ /])?(\d+\.\d+\.\d+)')),
    ),
    "libfreetype.so": (
        ("freetype", re.compile(r'FreeType\s+(\d+\.\d+\.\d+)')),
    ),
    "libexpat.so": (
        ("expat", re.compile(r'expat[ _]?(\d+\.\d+\.\d+)')),
    ),
    # 新增（v6）：常见网络/XML 原生库，真实 CVE 见 cve_match._CVE_KB
    "libcurl.so": (
        ("libcurl", re.compile(r'libcurl/(\d+\.\d+\.\d+)')),
    ),
    "libxml2.so": (
        ("libxml2", re.compile(r'LIBXML2_(\d+\.\d+\.\d+)')),
    ),
}

# ---------------------------------------------------------------------------
# 常量：H5 前端框架文件名模式
# ---------------------------------------------------------------------------
H5_FRAMEWORK_PATTERNS = [
    ("jquery",  re.compile(r'jquery[.-](\d+\.\d+\.\d+)', re.I)),
    ("vue",     re.compile(r'vue[.@-](\d+\.\d+\.\d+)', re.I)),
    ("react",   re.compile(r'react[.@-](\d+\.\d+\.\d+)', re.I)),
    ("angular", re.compile(r'angular[.@-](\d+\.\d+\.\d+)', re.I)),
    ("bootstrap", re.compile(r'bootstrap[.-](\d+\.\d+\.\d+)', re.I)),
    ("react-native", re.compile(r'react-native["\s:]+v?(\d+\.\d+\.\d+)', re.I)),
]

# RN 版本抽取正则（扫 assets bundle / dex 字节）
RN_VERSION_PATTERNS = [
    re.compile(r'react-native["\s:]+v?(\d+\.\d+\.\d+)', re.I),
    re.compile(r'react-native@(\d+\.\d+\.\d+)', re.I),
]


def extract_rn_version(zf, names):
    """从 assets bundle（index.android.bundle 等）抽 RN 版本；缺失时回退扫 dex 字节。
    返回 'x.y.z' 或 'unknown'。"""
    # 优先 assets/*.bundle / *.js（最快、最准）
    bundle_cands = [n for n in names
                    if re.search(r'\.(bundle|js)$', n, re.I) or 'index.android' in n]
    for n in bundle_cands:
        try:
            data = zf.read(n)
        except Exception as e:
            _log.debug("读取 bundle 条目失败 %s: %s", n, e)
            continue
        text = data.decode("utf-8", "replace")
        for pat in RN_VERSION_PATTERNS:
            m = pat.search(text)
            if m:
                return m.group(1)
    # 回退：扫 dex 字节（仅当 bundle 无版本串；一次一个 dex）
    for n in sorted(x for x in names if re.match(r'classes\d*\.dex$', x)):
        try:
            data = zf.read(n)
        except Exception as e:
            _log.debug("读取 dex 条目失败 %s: %s", n, e)
            continue
        text = data.decode("latin-1", "replace")
        for pat in RN_VERSION_PATTERNS:
            m = pat.search(text)
            if m:
                return m.group(1)
    return "unknown"


# ---------------------------------------------------------------------------
# L1: 跨平台框架识别
# ---------------------------------------------------------------------------

def detect_frameworks(zf, names):
    """检测跨平台框架签名。"""
    layers = []

    # Flutter
    flutter_hits = [s for s in FLUTTER_SIGS if any(s in n for n in names)]
    if flutter_hits:
        layers.append({"type": "framework", "name": "flutter", "version": "unknown",
                       "confidence": "high", "evidence": flutter_hits[:5]})

    # React Native
    rn_hits = [s for s in RN_SIGS if any(s in n for n in names)]
    if rn_hits:
        rn_version = extract_rn_version(zf, names)
        layers.append({"type": "framework", "name": "react_native", "version": rn_version,
                       "confidence": "high", "evidence": rn_hits[:5]})

    # Ionic / Cordova（强/弱信号分离）
    ionic_strong = [s for s in IONIC_STRONG if any(s in n for n in names)]
    ionic_weak = [s for s in IONIC_WEAK if any(s in n for n in names)]
    if ionic_strong:
        layers.append({"type": "framework", "name": "ionic_cordova", "version": "unknown",
                       "confidence": "high", "evidence": ionic_strong[:5]})
    elif ionic_weak:
        layers.append({"type": "framework", "name": "ionic_cordova_likely",
                       "version": "unknown", "confidence": "low", "evidence": ionic_weak[:5]})

    # Xamarin
    xam_hits = [s for s in XAMARIN_SIGS if any(s in n for n in names)]
    if xam_hits:
        layers.append({"type": "framework", "name": "xamarin", "version": "unknown",
                       "confidence": "high", "evidence": xam_hits[:5]})

    # Unity
    unity_hits = [s for s in UNITY_SIGS if any(s in n for n in names)]
    if unity_hits:
        layers.append({"type": "framework", "name": "unity", "version": "unknown",
                       "confidence": "high", "evidence": unity_hits[:5]})

    # 都没有 -> 原生 Android
    if not layers:
        layers.append({"type": "framework", "name": "native_android", "version": "",
                       "confidence": "high",
                       "evidence": ["no cross-platform framework signatures detected"]})

    return layers


# ---------------------------------------------------------------------------
# L2: Native 底层库识别
# ---------------------------------------------------------------------------

def detect_native_libs(zf, names):
    """从 .so 文件中提取已知 Native 库及版本。"""
    layers = []
    so_files = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
    so_basenames = {os.path.basename(n): n for n in so_files}

    seen_libs = set()
    consumed_so = set()
    for so_name, so_path in so_basenames.items():
        if so_name not in NATIVE_LIB_VERSIONS:
            continue
        for lib_name, rex in NATIVE_LIB_VERSIONS[so_name]:
            if lib_name in seen_libs:
                consumed_so.add(so_name)
                break
            version, evidence = extract_lib_version(zf, so_path, rex)
            layers.append({"type": "native_lib", "name": lib_name,
                           "version": version or "unknown",
                           "confidence": "high" if version else "medium",
                           "evidence": [so_path]})
            seen_libs.add(lib_name)
            consumed_so.add(so_name)
            break

    # 未识别的 .so
    for so_name in sorted(set(so_basenames) - consumed_so):
        layers.append({"type": "native_lib", "name": so_name, "version": "unknown",
                       "confidence": "medium",
                       "evidence": [so_basenames.get(so_name, so_name)]})

    return layers


def extract_lib_version(zf, so_path, rex):
    """从 .so 文件中用 strings 级正则提取版本。"""
    try:
        data = zf.read(so_path)
    except Exception:
        return None, []
    ascii_frags = re.findall(rb'[\x20-\x7e]{8,200}', data)
    for frag in ascii_frags:
        m = rex.search(frag.decode("ascii", "ignore"))
        if m:
            return m.group(1), [so_path]
    return None, []


# ---------------------------------------------------------------------------
# L3: WebView H5 前端框架识别
# ---------------------------------------------------------------------------

def detect_h5_frameworks(zf, names):
    """识别 WebView 中的 H5 前端框架。"""
    layers = []
    www_files = [n for n in names if n.startswith("assets/www/") and n.endswith(".js")]

    # 文件名匹配
    for pattern_name, rex in H5_FRAMEWORK_PATTERNS:
        for f in www_files:
            m = rex.search(os.path.basename(f))
            if m:
                version = m.group(1) if m.lastindex else "unknown"
                layers.append({"type": "webview_h5", "name": pattern_name,
                               "version": version, "confidence": "high", "evidence": [f]})
                break

    # RN 打包的 H5 bundle 内嵌版本
    for n in names:
        if "index.android.bundle" not in n and "index.bundle" not in n:
            continue
        try:
            data = zf.read(n)
        except Exception as e:
            _log.debug("读取 H5 bundle 失败 %s: %s", n, e)
            continue
        ascii_frags = re.findall(rb'[\x20-\x7e]{10,300}', data)
        for frag in ascii_frags:
            text = frag.decode("ascii", "ignore")
            for pattern_name, rex in H5_FRAMEWORK_PATTERNS:
                m = rex.search(text)
                if m:
                    version = m.group(1) if m.lastindex else "unknown"
                    layers.append({"type": "webview_h5", "name": pattern_name,
                                   "version": version, "confidence": "medium",
                                   "evidence": [n]})
                    break

    return layers


def detect_webview_weaknesses(sources_dir):
    """调用 webview.detect_webview_issues，把命中并入 layers。"""
    if not sources_dir or not os.path.isdir(sources_dir):
        return []
    try:
        from secdroid.detection import webview
        result = webview.detect_webview_issues(sources_dir=sources_dir)
    except Exception:
        return []
    if not result.get("success"):
        return []

    findings = (result.get("data") or {}).get("findings") or []
    return [
        {
            "type": "webview_h5",
            "name": "webview_risk_" + f.get("evidence", {}).get("api", "unknown"),
            "version": "",
            "confidence": "high",
            "evidence": [f.get("evidence", {}).get("locations", [""])[0]],
            "weakness_hints": [f.get("component", "")],
        }
        for f in findings
    ]


# ---------------------------------------------------------------------------
# L5: 应用代码层语言判定
# ---------------------------------------------------------------------------

def detect_language(zf, names):
    """判定应用代码层语言（kotlin/java/mixed）。"""
    has_kotlin = (any(n.endswith(".kotlin_module") for n in names)
                  or any("META-INF" in n and "kotlin" in n.lower() for n in names))
    has_java = (any(n.endswith(".class") for n in names)
                or any("classes" in os.path.basename(n) and n.endswith(".dex") for n in names))

    if has_kotlin and has_java:
        lang = "mixed"
    elif has_kotlin:
        lang = "kotlin"
    elif has_java:
        lang = "java"
    else:
        lang = "unknown"

    evidence = []
    if has_kotlin:
        evidence.append("kotlin_module files found")
    if has_java:
        evidence.append("classes.dex / .class files found")

    return [{"type": "application", "name": lang, "version": "",
             "confidence": "high" if lang != "unknown" else "low",
             "evidence": evidence or ["no language indicators found"]}]
