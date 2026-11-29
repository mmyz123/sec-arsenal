# -*- coding: utf-8 -*-
"""API 调用点扫描 + 指纹兼容壳——P10 拆分产物。

从 ``detection/static.py`` 原样迁出，函数体一字未改。职责边界：
  * ``extract_api_calls``：扫描源码里的 API 调用点，**只记录原始命中**
    （文件/行号/片段），不做归类与报告；
  * ``fingerprint_apk``：[兼容壳] 委托到 ``detection.fingerprint_apk`` 的
    唯一实现，再用 ``fingerprint_compat.to_legacy`` 投影出旧字段。

对外面（``detection.static`` 全部转发，既有调用方与测试零改动）：
    _API_PATTERNS / fingerprint_apk / _meta_inf_libs
    extract_api_calls / _extract_api_calls
"""

import os
import re

from secdroid import config
from secdroid.core.logger import get_logger
from secdroid.core.result import SecResult, fail, ok, wrap_call
from secdroid.core.scan_skips import ScanSkips

__all__ = [
    "_API_PATTERNS",
    "_extract_api_calls",
    "_meta_inf_libs",
    "extract_api_calls",
    "fingerprint_apk",
]

_log = get_logger("detection.static")

# 反编译源码中扫描 API 调用点的正则（仅做"命中即记录原始行"，不做归类/报告）
_API_PATTERNS = {
    # Retrofit：注解式接口方法
    "retrofit": re.compile(r'@(?:GET|POST|PUT|DELETE|HEAD|PATCH|HTTP)\s*\(\s*(?:value\s*=\s*)?["\']([^"\']*)'),
    # OkHttp：客户端构建 / 请求 / URL
    "okhttp": re.compile(r'(?:OkHttpClient|newCall|\.url\s*\(\s*["\']|Request\.Builder)'),
    # Volley
    "volley": re.compile(r'(?:Volley\.newRequestQueue|RequestQueue|StringRequest|JsonObjectRequest|JsonArrayRequest)'),
    # Ktor 客户端
    "ktor": re.compile(r'(?:io\.ktor|HttpClient\s*\(|client\.(?:get|post|put|delete)\s*\(\s*["\'])'),
    # Apollo / GraphQL
    "apollo": re.compile(r'(?:ApolloClient|ApolloQuery|ApolloMutation|apolloClient\.query|\.query\s*\(\s*[:]?[\w.]+Query)'),
    # Koin DI
    "koin": re.compile(r'(?:module\s*\{|single\s*\{|factory\s*\{|get\s*<\w+>\s*\(\s*\))'),
    # 硬编码 URL
    "urls": re.compile(r'["\'](https?://[^"\'\s]+)["\']'),
    # 鉴权 / 签名相关字面量
    "auth": re.compile(r'(?i)(authorization|bearer|access[_-]?token|refresh[_-]?token|client[_-]?secret|api[_-]?key|hmac|sign(?:ature)?|oauth|jwt)'),
}


def fingerprint_apk(apk_path: str, scan_strings: bool = True) -> SecResult:
    """[兼容壳] APK 指纹识别，委托到 ``detection.fingerprint_apk``（唯一实现）。

    :param apk_path: APK 绝对路径
    :param scan_strings: 旧参数，仅为调用方兼容保留；新版扫描策略不再使用
    :return data: 新版 layers/cves/risk_summary + 旧版兼容字段（见
        ``detection.fingerprint_compat.to_legacy``）

    旧版实现已删除，避免两套 SDK 特征库漂移；新代码请直接 import
    ``secdroid.detection.fingerprint_apk``。
    """
    from secdroid.detection import fingerprint_compat
    from secdroid.detection.fingerprint_apk import fingerprint_apk as _fp_call

    result = _fp_call(apk_path, scan_strings=scan_strings)
    if result.get("success") and isinstance(result.get("data"), dict):
        meta_libs = _meta_inf_libs(apk_path)
        result["data"] = fingerprint_compat.to_legacy(result["data"], meta_inf_libs=meta_libs)
    return result


def _meta_inf_libs(apk_path: str) -> list[dict]:
    """从 APK 的 META-INF/*_version 标记文件抽取库名+版本（旧版指纹兼容能力）。"""
    import zipfile

    out = []
    try:
        with zipfile.ZipFile(apk_path) as zf:
            for n in zf.namelist():
                base = os.path.basename(n)
                if n.startswith("META-INF/") and base.endswith("_version"):
                    try:
                        content = zf.read(n).decode("utf-8", "replace").strip()[:40]
                    except Exception as e:
                        _log.debug("读取 META-INF 版本文件失败 %s: %s", n, e)
                        continue
                    if re.match(r"^\d+(\.\d+)+$", content):
                        lib_name = base[:-len("_version")]
                        if lib_name:
                            out.append({"name": lib_name, "version": content,
                                        "source": "meta_inf"})
    except Exception as e:
        # 读取失败不阻断主指纹，但记录日志（meta_inf 仅是辅助来源）
        _log.warning("扫描 META-INF 版本文件失败 %s: %s", apk_path, e)
    return out


def extract_api_calls(sources_dir: str, categories: list | None = None) -> SecResult:
    """
    扫描反编译源码（.java/.kt）中的 API 调用点，按类别返回**原始命中**（文件/行号/片段）。
    不生成端点文档、不做 Tier1/2 结构化报告——那是上层 Agent 的职责。

    :param sources_dir: decompile_raw 返回的 code_dir
    :param categories: 类别子集，缺省=全部。可选：
        retrofit / okhttp / volley / ktor / apollo / koin / urls / auth
    :return data: { categories, counts, matches:{类别: [{file,line,snippet}]} }
    """
    return wrap_call(_extract_api_calls, sources_dir, categories)


def _extract_api_calls(sources_dir, categories) -> SecResult:
    config.ensure_dirs()
    sources_dir = os.path.abspath(sources_dir)
    if not os.path.isdir(sources_dir):
        return fail(f"源码目录不存在: {sources_dir}")
    cats = list(categories) if categories else list(_API_PATTERNS.keys())
    unknown = [c for c in cats if c not in _API_PATTERNS]
    if unknown:
        return fail(f"未知类别: {unknown}（支持: {list(_API_PATTERNS.keys())}）")
    cap = config.MAX_STRING_LITERALS
    results: dict[str, list] = {c: [] for c in cats}
    counts = {c: 0 for c in cats}
    degraded: list[str] = []
    skips = ScanSkips(degraded, label="extract_api_calls")
    for root, _dirs, files in os.walk(sources_dir):
        for fn in files:
            if not (fn.endswith(".java") or fn.endswith(".kt")):
                continue
            path = os.path.join(root, fn)
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
            except OSError as e:
                skips.skip(path, e)
                continue
            for i, line in enumerate(lines, 1):
                for c in cats:
                    if _API_PATTERNS[c].search(line):
                        counts[c] += 1
                        if len(results[c]) < cap:
                            results[c].append({"file": path, "line": i, "snippet": line.strip()[:300]})
    skips.flush()
    for c in cats:
        results[c] = results[c][:cap]
    return ok({"sources_dir": sources_dir, "categories": cats, "counts": counts,
               "matches": results, "degraded": degraded})
