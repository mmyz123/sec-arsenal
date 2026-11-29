# -*- coding: utf-8 -*-
"""DEX 抽取基础设施（P6 拆分产物）。

`detection.fingerprint_apk` 的"轻量模式"内存安全路径：把 classes*.dex
逐个从 zip 取出、落临时文件、跑 dexdump 子进程，只把文本流经内存。
整包不进内存，故可在 jadx 不可用/内存受限时仍拿到 DEX 字符串与
WebView 风险 API 存在性。

对外只提供两个函数：
  - find_dexdump()      定位 dexdump 可执行文件（A2_DEXDUMP_PATH > build-tools 探测）
  - extract_dex_dexdump(zf, names, tmp) -> dict
        {"dex_strings": set, "webview_api_hits": dict, "webview_api_classes": dict}

兼容：`detection.fingerprint_apk` 保留 `_find_dexdump` / `_extract_dex_dexdump`
别名并转发到本模块（既有测试与调用方零改动）。
"""

import os
import re
import subprocess

from secdroid.core.logger import get_logger

__all__ = ["find_dexdump", "extract_dex_dexdump", "WEBVIEW_APIS"]

_log = get_logger("detection.fingerprint_dex")

# dexdump 文本里需要登记的 WebView 风险 API（light 模式的存在性判定用）
WEBVIEW_APIS = [
    "addJavascriptInterface", "setAllowFileAccess",
    "setAllowFileAccessFromFileURLs", "setJavaScriptEnabled",
    "evaluateJavascript", "loadUrl", "loadDataWithBaseURL",
    "setAllowUniversalAccessFromFileURLs",
]


def find_dexdump() -> str:
    """定位 dexdump 可执行文件，优先 A2_DEXDUMP_PATH，否则探测 build-tools。"""
    env = os.environ.get("A2_DEXDUMP_PATH")
    if env and os.path.isfile(env):
        return env
    candidates = []
    bt = os.environ.get("A2_BUILD_TOOLS")
    if bt:
        candidates.append(os.path.join(bt, "dexdump.exe"))
    # Standard Android SDK locations (portable; override via A2_BUILD_TOOLS).
    sdk_roots = (
        os.environ.get("ANDROID_HOME", ""),
        os.environ.get("ANDROID_SDK_ROOT", ""),
        os.path.join(os.path.expanduser("~"), "Android", "Sdk"),
    )
    for sdk in sdk_roots:
        base = os.path.join(sdk, "build-tools") if sdk else ""
        if base and os.path.isdir(base):
            for d in sorted(os.listdir(base), reverse=True):
                candidates.append(os.path.join(base, d, "dexdump.exe"))
    for c in candidates:
        if os.path.isfile(c):
            return c
    return ""


def extract_dex_dexdump(zf, names, tmp) -> dict:
    """逐个 classes*.dex 跑 dexdump，聚合 DEX 字符串 + WebView API 命中 + 调用类。
    内存安全：单 DEX 写临时文件 -> dexdump -> 读 stdout -> 删，不整包驻留。
    返回 {"dex_strings": set, "webview_api_hits": dict, "webview_api_classes": dict}。"""
    dex_strings: set[str] = set()
    webview_api_hits: dict[str, int] = {}
    webview_api_classes: dict[str, set] = {}
    dexdump = find_dexdump()
    if not dexdump:
        return {"dex_strings": dex_strings, "webview_api_hits": webview_api_hits,
                "webview_api_classes": webview_api_classes}
    dex_list = sorted(
        [n for n in names if re.match(r'classes\d*\.dex$', os.path.basename(n))],
        key=lambda x: (len(x), x),
    )
    cur_class = ""
    for dn in dex_list:
        p = os.path.join(tmp, os.path.basename(dn))
        raw = b""
        try:
            raw = zf.read(dn)
            with open(p, "wb") as f:
                f.write(raw)
            out = subprocess.run(
                [dexdump, p], capture_output=True, text=True,
                errors="replace", timeout=180,
            ).stdout
        except Exception as e:
            # 单个 dex 的 dexdump 失败（子进程超时/损坏条目）只跳过该 dex，
            # 但记日志：若全部失败，webview 存在性判定会退化为"未检出"，需可定位
            _log.warning("dexdump 处理 %s 失败: %s: %s", dn, type(e).__name__, e)
            out = ""
        finally:
            try:
                os.remove(p)
            except OSError:
                # 临时 dex 落盘失败/已被清理：不影响 dexdump 结果，纯清理型异常
                pass

        for m in re.finditer(r'[\x20-\x7e]{4,300}', out):
            dex_strings.add(m.group())
        for line in out.splitlines():
            mcd = re.search(r"Class descriptor\s*:\s*'L([^']+)'", line)
            if mcd:
                cur_class = mcd.group(1)
                continue
            for api in WEBVIEW_APIS:
                if api in line and "name" in line and cur_class:
                    webview_api_classes.setdefault(api, set()).add(cur_class)
        # P1-3a: 存在性判定改扫 dex 原始字节串池（dexdump 文本不输出调用点/常量，恒空）
        # 仅记存在性；调用类关联需 jadx 默认模式（light 模式拿不到）
        for api in WEBVIEW_APIS:
            if api.encode("ascii") in raw:
                webview_api_hits[api] = webview_api_hits.get(api, 0) + 1
    return {"dex_strings": dex_strings, "webview_api_hits": webview_api_hits,
            "webview_api_classes": webview_api_classes}
