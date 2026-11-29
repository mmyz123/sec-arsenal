# -*- coding: utf-8 -*-
"""fingerprint_compat — 旧版指纹字段的兼容投影。

`detection.fingerprint_apk` 是唯一实现（layers/cves/risk_summary 结构）。
历史调用方（顶层 `secdroid.fingerprint_apk`、`/static/fingerprint_apk`、
`batch_triage`、`static_audit`）还依赖旧版字段：

    framework / detected_frameworks / libraries / http_stack /
    di_serialization / notable_sdks / native_libs / obfuscation_hint

本模块只做**机械投影**，不重新扫描、不改变新字段。等所有调用方迁移到
layers 后，可直接删除本文件与 `static.fingerprint_apk` 兼容壳。
"""
from typing import Any

# 与旧版 static.py 的 http_stack / di_serialization 分类保持一致
_HTTP_SDKS = {"okhttp", "retrofit", "okio", "wire", "ktor", "apache-http", "volley"}
_DI_SDKS = {"gson", "jackson", "moshi", "dagger", "hilt", "koin"}

_FRAMEWORK_ALIASES = {
    "ionic_cordova": "cordova",
    "ionic_cordova_likely": "cordova",
}


def _layers(data: dict[str, Any]) -> list[dict[str, Any]]:
    return [x for x in (data.get("layers") or []) if isinstance(x, dict)]


def _layer_names(layers: list[dict[str, Any]], layer_type: str) -> list[str]:
    return [str(x.get("name", "")) for x in layers if x.get("type") == layer_type]


def _framework_flags(layers: list[dict[str, Any]]) -> dict[str, bool]:
    """把 framework/application 层映射回旧版 framework 布尔字典。"""
    framework = set()
    for x in layers:
        if x.get("type") != "framework":
            continue
        name = str(x.get("name", "")).lower()
        framework.add(_FRAMEWORK_ALIASES.get(name, name))

    application = set(_layer_names(layers, "application"))
    return {
        "flutter": "flutter" in framework,
        "react_native": "react_native" in framework,
        "cordova": "cordova" in framework,
        "xamarin": "xamarin" in framework,
        # 旧版 native_kotlin 只看 kotlin_module；新版 application 层给 kotlin/mixed
        "native_kotlin": bool(application & {"kotlin", "mixed"}),
    }


def to_legacy(data: dict[str, Any], meta_inf_libs: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """在 data 上原地补齐旧版字段，并返回同一 dict。

    :param meta_inf_libs: 兼容壳从 APK 的 META-INF/*_version 标记文件抽取的库条目
        （旧版 static.fingerprint_apk 的专属能力，新版 layers 未覆盖），形如
        ``[{"name","version","source"}]``。投影时并入 libraries，避免委托后丢失该来源。
    :return: 同一 dict（原地修改）

    不覆盖任何已存在的新版字段；`schema_version=2` 标记输出来源。
    """
    layers = _layers(data)

    # 兼容：调用方已自带 framework 字典（旧版结构或单测 mock），且无可投影的
    # layers 时，保留原值而不是被全 False 覆盖。
    if not layers and isinstance(data.get("framework"), dict):
        _merge_meta_inf(data, meta_inf_libs)
        data.setdefault("schema_version", 2)
        return data

    sdk_names = _layer_names(layers, "sdk")
    native_names = _layer_names(layers, "native_lib")

    libraries = [
        {
            "name": str(x.get("name", "")),
            "version": str(x.get("version", "") or ""),
            "source": "layer",
        }
        for x in layers
        if x.get("type") in ("framework", "native_lib", "sdk")
    ]
    _merge_meta_inf(data, meta_inf_libs, libraries)

    data["schema_version"] = 2
    data["framework"] = _framework_flags(layers)
    data["detected_frameworks"] = [
        {"name": str(x.get("name", "")), "version": str(x.get("version", "") or "")}
        for x in layers
        if x.get("type") in ("framework", "sdk")
    ]
    data["libraries"] = libraries
    data["http_stack"] = [n for n in sdk_names if n in _HTTP_SDKS]
    data["di_serialization"] = [n for n in sdk_names if n in _DI_SDKS]
    data["notable_sdks"] = [n for n in sdk_names if n not in _HTTP_SDKS | _DI_SDKS]
    data["native_libs"] = native_names
    data["obfuscation_hint"] = (
        "likely_obfuscated" if data.get("obfuscated")
        else "likely_not_obfuscated_or_light"
    )
    return data


def _merge_meta_inf(data, meta_inf_libs, libraries=None):
    """把 META-INF 来源库并入 libraries（去重名称，优先保留已有版本/来源）。"""
    if not meta_inf_libs:
        return
    existing = {x["name"]: x for x in (libraries if libraries is not None else
                                       data.get("libraries", []))}
    for lib in meta_inf_libs:
        name = str(lib.get("name", ""))
        if not name:
            continue
        if name in existing:
            # 仅在已有条目无版本时补 meta_inf 版本，保留更具体的来源
            if not existing[name].get("version"):
                existing[name]["version"] = str(lib.get("version", ""))
                existing[name]["source"] = lib.get("source", "meta_inf")
        else:
            entry = {"name": name, "version": str(lib.get("version", "")),
                     "source": lib.get("source", "meta_inf")}
            if libraries is not None:
                libraries.append(entry)
            else:
                data.setdefault("libraries", []).append(entry)
