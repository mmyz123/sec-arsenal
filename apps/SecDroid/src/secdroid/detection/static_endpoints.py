# -*- coding: utf-8 -*-
"""API 端点清单汇总——P10 拆分产物。

从 ``detection/static.py`` 原样迁出，函数体一字未改。职责边界：
URL/域名 + Retrofit 注解路径去重后汇总为"待测入口清单"，测试优先级
由上层排定，本模块不排序、不分级。

对外面（``detection.static`` 全部转发，既有调用方与测试零改动）：
    _URL_SKIP / _extract_urls_from_text / collect_endpoints / _collect_endpoints
"""

import os

# read_text_limited 用【模块引用】调用，理由同 static_strings.py（可 patch）。
from secdroid.core import io as core_io
from secdroid.core.result import SecResult, fail, ok, wrap_call
from secdroid.core.scan_skips import ScanSkips

__all__ = [
    "_URL_SKIP",
    "_collect_endpoints",
    "_extract_urls_from_text",
    "collect_endpoints",
]

_URL_SKIP = ("schemas.android.com", "www.w3.org", "apache.org", "github.com",
             "purl.org", "ns.adobe.com", "example.com", "android.com")


def _extract_urls_from_text(text):
    urls = []
    for scheme in ("https://", "http://"):
        idx = text.find(scheme)
        while idx != -1:
            j = idx
            while j < len(text) and text[j] not in "\"' <>{}()":
                j += 1
            url = text[idx:j].rstrip(".,;")
            if url.endswith(("://", "://.")) or any(k in url for k in _URL_SKIP):
                idx = text.find(scheme, j)
                continue
            if url not in urls:
                urls.append(url)
            idx = text.find(scheme, j)
    return urls


def collect_endpoints(sources_dir: str) -> SecResult:
    return wrap_call(_collect_endpoints, sources_dir)


def _collect_endpoints(sources_dir) -> SecResult:
    if not sources_dir or not os.path.isdir(sources_dir):
        return fail(f"sources_dir 不是有效目录: {sources_dir}")
    endpoints: dict[str, dict] = {}
    retrofit_paths: list[dict] = []
    degraded: list[str] = []
    skips = ScanSkips(degraded, label="collect_endpoints")
    for root, _dirs, files in os.walk(sources_dir):
        for fn in files:
            if not fn.endswith((".java", ".kt", ".xml", ".properties", ".json")):
                continue
            path = os.path.join(root, fn)
            try:
                text = core_io.read_text_limited(path, 16 * 1024 * 1024)
            except OSError as e:
                skips.skip(path, e)
                continue
            rel = os.path.relpath(path, sources_dir)
            for url in _extract_urls_from_text(text):
                key = url.lower()
                if key not in endpoints:
                    endpoints[key] = {"url": url, "kind": "url", "locations": []}
                endpoints[key]["locations"].append(rel)
            # Retrofit 注解路径：@GET("x") / @POST("x") / @PUT / @DELETE
            for ann in ("@GET(", "@POST(", "@PUT(", "@DELETE(", "@PATCH("):
                idx = text.find(ann)
                while idx != -1:
                    start = text.find('"', idx)
                    if start != -1:
                        end = text.find('"', start + 1)
                        if end != -1:
                            path_part = text[start + 1:end]
                            if path_part and not path_part.startswith("http"):
                                retrofit_paths.append({"method": ann[1:-1], "path": path_part,
                                                       "file": rel})
                    idx = text.find(ann, idx + 1)
    skips.flush()
    url_list = sorted(endpoints.values(), key=lambda e: e["url"])
    return ok({
        "urls": url_list,
        "url_count": len(url_list),
        "retrofit_paths": retrofit_paths,
        "degraded": degraded,
        "note": "端点清单为待测入口汇总（去重），测试优先级由上层排定",
    })
