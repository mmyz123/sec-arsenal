# -*- coding: utf-8 -*-
"""Manifest 结构抽取（纯 XML 格式化，无判断）——P10 拆分产物。

从 ``detection/static.py`` 原样迁出，函数体一字未改。职责边界：
把 AndroidManifest 的 XML 属性逐条搬进 JSON，不做任何"哪个组件有风险"
之类的判定——判定全部留给上层 Agent。

对外面（``detection.static`` 全部转发，既有调用方与测试零改动）：
    NS_ANDROID / COMPONENT_TAGS
    _el_attrs / _android_name / _local_tag / _parse_intent_filter
    _extract_permissions / _extract_components / _extract_manifest_structs
"""

import xml.etree.ElementTree as ET

__all__ = [
    "COMPONENT_TAGS",
    "NS_ANDROID",
    "_DECLARED_PERMISSION_TAG",
    "_INTENT_FILTER_CHILDREN",
    "_PERMISSION_TAGS",
    "_el_attrs",
    "_android_name",
    "_extract_components",
    "_extract_manifest_structs",
    "_extract_permissions",
    "_local_tag",
    "_parse_intent_filter",
]

# Android 命名空间（Manifest 解析用）
NS_ANDROID = "{http://schemas.android.com/apk/res/android}"
COMPONENT_TAGS = ("application/activity", "application/activity-alias", "application/service",
                  "application/receiver", "application/provider")

# 申请型权限的标签后缀（全部等价处理，只记 tag + name）
_PERMISSION_TAGS = ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m")
# 应用自定义声明的权限（要带完整属性）
_DECLARED_PERMISSION_TAG = "permission"

# intent-filter 子元素 -> (输出字段名, 取法)。取法 True = 只取 android:name，False = 取全部属性
_INTENT_FILTER_CHILDREN = (
    ("action", "actions", True),
    ("category", "categories", True),
    ("data", "data", False),
)


def _el_attrs(el):
    """把元素属性机械转为 {去掉命名空间前缀的k: v}，保留全部原始键值。"""
    return {k.replace(NS_ANDROID, "android:"): v for k, v in el.attrib.items()}


def _android_name(el):
    return el.attrib.get(NS_ANDROID + "name", "")


def _local_tag(tag):
    """去掉 XML 命名空间前缀：{ns}uses-permission -> uses-permission。"""
    return tag.split("}")[-1]


def _parse_intent_filter(child):
    """把 <intent-filter> 机械转为结构化 dict（原始属性 + 三类子元素）。"""
    f = {"attrs": _el_attrs(child), "actions": [], "categories": [], "data": []}
    for sub in child:
        tag = sub.tag
        for suffix, key, name_only in _INTENT_FILTER_CHILDREN:
            if tag.endswith(suffix):
                f[key].append(_android_name(sub) if name_only else _el_attrs(sub))
    return f


def _extract_permissions(root):
    """申请的权限 + 自定义声明的权限，全都要。"""
    permissions = []
    for el in root.iter():
        tag = el.tag
        if any(tag.endswith(t) for t in _PERMISSION_TAGS):
            name = _android_name(el)
            if name:
                permissions.append({"tag": _local_tag(tag), "name": name})
        elif tag.endswith(_DECLARED_PERMISSION_TAG):
            name = _android_name(el)
            if name:
                permissions.append({"tag": "permission(declared)", "name": name,
                                    "attrs": _el_attrs(el)})
    return permissions


def _extract_components(root):
    """四类组件：原始属性 + intent-filter 原始内容 + meta-data。"""
    components = []
    for path in COMPONENT_TAGS:
        parent, child_tag = path.split("/", 1)
        for app in root.findall(parent):
            for el in app.findall(child_tag):
                comp = {"tag": child_tag, "attrs": _el_attrs(el), "intent_filters": []}
                for child in el:
                    if child.tag.endswith("intent-filter"):
                        comp["intent_filters"].append(_parse_intent_filter(child))
                    elif child.tag.endswith("meta-data"):
                        comp.setdefault("meta_data", []).append(_el_attrs(child))
                components.append(comp)
    return components


def _extract_manifest_structs(manifest_xml: str):
    """返回 (permissions, components, parse_error)。解析失败时 error 原样带回。"""
    try:
        root = ET.fromstring(manifest_xml)
    except ET.ParseError as e:
        return [], [], f"Manifest XML 解析失败: {e}（原文已在 manifest_xml 字段完整返回）"
    return _extract_permissions(root), _extract_components(root), ""
