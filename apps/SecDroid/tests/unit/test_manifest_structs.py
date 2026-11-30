# -*- coding: utf-8 -*-
"""P7-4：_extract_manifest_structs 拆分为阶段函数的回归测试。

重构前是单函数 19 分支（C901=19）：属性转换、权限抽取、组件抽取、intent-filter
解析、meta-data 收集全挤在一个函数里（还内嵌了两个闭包）。现在拆成：

  _el_attrs()              属性 -> {去命名空间前缀的k: v}（模块级，原为内嵌闭包）
  _android_name()          取 android:name
  _local_tag()             去掉 XML 命名空间前缀
  _parse_intent_filter()   intent-filter -> 结构化 dict
  _extract_permissions()   申请型 + 声明型权限
  _extract_components()    四类组件 + intent-filter + meta-data

并把判定数据化成表：
  _PERMISSION_TAGS          申请型权限标签后缀
  _INTENT_FILTER_CHILDREN   (标签后缀, 输出字段, 是否只取 name)

TestManifestStructsMatchesLegacy 内联复刻重构前实现作为等价性锚点，
覆盖 18 组 manifest（含非法 XML、嵌套结构、多 application 等边界）。
"""
import unittest
import xml.etree.ElementTree as ET

from secdroid.detection import static as st

NS = st.NS_ANDROID
HDR = ('<?xml version="1.0" encoding="utf-8"?>\n'
       '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
       'package="com.x">\n')

MANIFESTS = {
    "空manifest": HDR + "</manifest>",
    "仅权限": HDR + '<uses-permission android:name="android.permission.INTERNET"/>'
    '<uses-permission-sdk-23 android:name="android.permission.CAMERA"/>'
    '<uses-permission-sdk-m android:name="android.permission.READ_SMS"/>'
    "</manifest>",
    "无name的权限": HDR + "<uses-permission/></manifest>",
    "自定义permission": HDR + '<permission android:name="com.x.PERM" '
    'android:protectionLevel="signature"/></manifest>',
    "四类组件": HDR + "<application>"
    '<activity android:name=".A"/><activity-alias android:name=".AA"/>'
    '<service android:name=".S"/><receiver android:name=".R"/>'
    '<provider android:name=".P"/></application></manifest>',
    "组件带intent-filter": HDR + "<application><activity android:name=\".A\">"
    '<intent-filter><action android:name="android.intent.action.MAIN"/>'
    '<category android:name="android.intent.category.LAUNCHER"/>'
    '<data android:scheme="http" android:host="x.com"/>'
    "</intent-filter></activity></application></manifest>",
    "组件带meta-data": HDR + "<application><activity android:name=\".A\">"
    '<meta-data android:name="k" android:value="v"/>'
    "</activity></application></manifest>",
    "多intent-filter": HDR + "<application><service android:name=\".S\">"
    '<intent-filter><action android:name="A1"/></intent-filter>'
    '<intent-filter><action android:name="A2"/><data android:scheme="s"/></intent-filter>'
    "</service></application></manifest>",
    "嵌套非组件元素": HDR + "<application><activity android:name=\".A\">"
    '<layout android:width="1"/><unknown-tag/>'
    "</activity></application></manifest>",
    "无application": HDR + '<activity android:name=".A"/></manifest>',
    "多个application": HDR + '<application><activity android:name=".A"/></application>'
    '<application><service android:name=".S"/></application></manifest>',
    "非命名空间属性": HDR + '<application><activity android:name=".A" foo="bar"/>'
    "</application></manifest>",
    "权限在application内": HDR + '<application><uses-permission android:name="P1"/>'
    "</application></manifest>",
    "组件嵌套组件": HDR + '<application><service android:name=".S">'
    '<activity android:name=".Inner"/></service></application></manifest>',
    "data多属性": HDR + '<application><receiver android:name=".R"><intent-filter>'
    '<data android:scheme="s" android:pathPrefix="/p" android:mimeType="m/z"/>'
    "</intent-filter></receiver></application></manifest>",
    "解析失败": "<manifest><unclosed>",
    "空字符串": "",
    "非法XML": "not xml at all",
}


class TestManifestStructsMatchesLegacy(unittest.TestCase):
    def legacy_extract(self, manifest_xml):
        """HEAD 版 _extract_manifest_structs 的逐字复刻。"""
        permissions, components, err = [], [], ""
        try:
            root = ET.fromstring(manifest_xml)
        except ET.ParseError as e:
            return permissions, components, (
                f"Manifest XML 解析失败: {e}（原文已在 manifest_xml 字段完整返回）")

        def _attrs(el):
            out = {}
            for k, v in el.attrib.items():
                out[k.replace(NS, "android:")] = v
            return out

        for el in root.iter():
            tag = el.tag
            if (tag.endswith("uses-permission") or tag.endswith("uses-permission-sdk-23")
                    or tag.endswith("uses-permission-sdk-m")):
                name = el.attrib.get(NS + "name", "")
                if name:
                    permissions.append({"tag": tag.split("}")[-1], "name": name})
            elif tag.endswith("permission"):
                name = el.attrib.get(NS + "name", "")
                if name:
                    permissions.append({"tag": "permission(declared)", "name": name,
                                        "attrs": _attrs(el)})

        for path in st.COMPONENT_TAGS:
            parts = path.split("/")
            for app in root.findall(parts[0]):
                for el in app.findall(parts[1]):
                    comp = {"tag": parts[1], "attrs": _attrs(el), "intent_filters": []}
                    for child in el:
                        if child.tag.endswith("intent-filter"):
                            f = {"attrs": _attrs(child), "actions": [],
                                 "categories": [], "data": []}
                            for sub in child:
                                if sub.tag.endswith("action"):
                                    f["actions"].append(sub.attrib.get(NS + "name", ""))
                                elif sub.tag.endswith("category"):
                                    f["categories"].append(sub.attrib.get(NS + "name", ""))
                                elif sub.tag.endswith("data"):
                                    f["data"].append(_attrs(sub))
                            comp["intent_filters"].append(f)
                        elif child.tag.endswith("meta-data"):
                            comp.setdefault("meta_data", []).append(_attrs(child))
                    components.append(comp)
        return permissions, components, err

    def test_equivalent_to_legacy(self):
        for label, xml in MANIFESTS.items():
            with self.subTest(manifest=label):
                self.assertEqual(st._extract_manifest_structs(xml),
                                 self.legacy_extract(xml))


class TestManifestStructsBehaviour(unittest.TestCase):
    def test_parse_error_returns_empty_and_message(self):
        perms, comps, err = st._extract_manifest_structs("<manifest><unclosed>")
        self.assertEqual(perms, [])
        self.assertEqual(comps, [])
        self.assertIn("Manifest XML 解析失败", err)
        self.assertIn("manifest_xml", err)

    def test_permission_variants(self):
        xml = (HDR + '<uses-permission android:name="P1"/>'
               '<uses-permission-sdk-23 android:name="P2"/>'
               '<permission android:name="P3" android:protectionLevel="dangerous"/>'
               "</manifest>")
        perms, _c, err = st._extract_manifest_structs(xml)
        self.assertEqual(err, "")
        self.assertEqual([p["name"] for p in perms], ["P1", "P2", "P3"])
        self.assertEqual(perms[0]["tag"], "uses-permission")
        self.assertEqual(perms[1]["tag"], "uses-permission-sdk-23")
        self.assertEqual(perms[2]["tag"], "permission(declared)")
        self.assertEqual(perms[2]["attrs"]["android:protectionLevel"], "dangerous")

    def test_intent_filter_structure(self):
        xml = (HDR + "<application><activity android:name=\".A\"><intent-filter>"
               '<action android:name="A"/><category android:name="C"/>'
               '<data android:scheme="http"/></intent-filter>'
               "</activity></application></manifest>")
        _p, comps, _e = st._extract_manifest_structs(xml)
        f = comps[0]["intent_filters"][0]
        self.assertEqual(f["actions"], ["A"])
        self.assertEqual(f["categories"], ["C"])
        self.assertEqual(f["data"], [{"android:scheme": "http"}])

    def test_meta_data(self):
        xml = (HDR + "<application><activity android:name=\".A\">"
               '<meta-data android:name="k" android:value="v"/></activity>'
               "</application></manifest>")
        _p, comps, _e = st._extract_manifest_structs(xml)
        self.assertEqual(comps[0]["meta_data"], [{"android:name": "k", "android:value": "v"}])

    def test_namespace_prefix_stripped(self):
        el = ET.fromstring('<x xmlns:android="http://schemas.android.com/apk/res/android" '
                           'android:name="N" plain="1"/>')
        self.assertEqual(st._el_attrs(el), {"android:name": "N", "plain": "1"})

    def test_local_tag(self):
        self.assertEqual(st._local_tag("{ns}uses-permission"), "uses-permission")
        self.assertEqual(st._local_tag("plain"), "plain")

    def test_all_component_tags_covered(self):
        xml = (HDR + "<application>"
               '<activity android:name=".A"/><activity-alias android:name=".AA"/>'
               '<service android:name=".S"/><receiver android:name=".R"/>'
               '<provider android:name=".P"/></application></manifest>')
        _p, comps, _e = st._extract_manifest_structs(xml)
        self.assertEqual([c["tag"] for c in comps],
                         ["activity", "activity-alias", "service", "receiver", "provider"])


if __name__ == "__main__":
    unittest.main()
