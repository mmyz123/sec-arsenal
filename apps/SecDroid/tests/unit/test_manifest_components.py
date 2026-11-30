# -*- coding: utf-8 -*-
"""P8-4：detection/manifest._parse_manifest 拆阶段函数的回归测试。

重构前 _parse_manifest 是单函数 17 分支（C901=17）：组件遍历、属性机械转换、
相对名补全、exported 三态判定、intent-filter 三类子元素抽取全在一个三重循环里。
现在拆成：

  _el_attrs(el)                    属性 -> {去命名空间前缀的 k: v}
  _qualify_component_name(name, pkg)  相对名 -> 全限定名（Android 补全规则）
  _exported_state(el, attrs)       -> (exported, explicit) 三态判定
  _parse_intent_filters(el)        抽取全部 <intent-filter>
  _parse_component(el, pkg_name)   单个组件 -> component dict
  _iter_component_elements(root)   遍历 COMPONENT_TAGS 声明的组件

常量化：_INTENT_FILTER_FIELDS（子标签 -> 输出字段名）。

TestParseManifestMatchesLegacy 内联复刻重构前实现作为等价性锚点。
"""
import unittest
import xml.etree.ElementTree as ET

from secdroid.detection import manifest as mf

NS = mf.NS
HDR = ('<?xml version="1.0" encoding="utf-8"?>\n'
       '<manifest xmlns:android="http://schemas.android.com/apk/res/android"\n'
       '    package="com.example.app">\n')


class _LegacyParseManifest:
    """重构前 _parse_manifest 的逐字复刻（C901=17 的原形态）。"""

    def legacy_parse(self, manifest_text, pkg_name=""):
        components = []
        if not manifest_text or not manifest_text.strip():
            return components, "manifest 文本为空"
        try:
            root = ET.fromstring(manifest_text)
        except ET.ParseError as e:
            return components, f"Manifest 解析失败: {e}"
        for path in mf.COMPONENT_TAGS:
            parts = path.split("/")
            for app in root.findall(parts[0]):
                for el in app.findall(parts[1]):
                    tag = mf._strip_ns(el.tag)
                    attrs = {k.replace(NS, "android:"): v for k, v in el.attrib.items()}
                    name = attrs.get("android:name", "")
                    if name and pkg_name and not name.startswith(pkg_name):
                        if name.startswith("."):
                            name = pkg_name + name
                        elif "." not in name.split(".")[0]:
                            name = pkg_name + "." + name
                    exported_attr = attrs.get("android:exported")
                    if exported_attr == "true":
                        exported = True
                    elif exported_attr == "false":
                        exported = False
                    else:
                        exported = any(mf._strip_ns(c.tag) == "intent-filter" for c in el)
                    intent_filters = []
                    for child in el:
                        if mf._strip_ns(child.tag) == "intent-filter":
                            f = {"actions": [], "categories": [], "data": []}
                            for sub in child:
                                st = mf._strip_ns(sub.tag)
                                if st == "action":
                                    f["actions"].append(sub.attrib.get(NS + "name", ""))
                                elif st == "category":
                                    f["categories"].append(sub.attrib.get(NS + "name", ""))
                                elif st == "data":
                                    d = {k.replace(NS, "android:"): v for k, v in sub.attrib.items()}
                                    f["data"].append(d)
                            intent_filters.append(f)
                    components.append({
                        "type": tag,
                        "name": name,
                        "exported": bool(exported),
                        "exported_explicit": exported_attr is not None,
                        "permission": attrs.get("android:permission"),
                        "read_permission": attrs.get("android:readPermission"),
                        "write_permission": attrs.get("android:writePermission"),
                        "intent_filters": intent_filters,
                    })
        return components, ""


# ---------------------------------------------------------------------------
# manifest 样本：覆盖四类组件、导出三态、相对名写法、intent-filter 三类子元素
# ---------------------------------------------------------------------------
_MANIFESTS = {
    "空串": "",
    "纯空白": "   \n\t ",
    "无application": HDR + "</manifest>",
    "空application": HDR + "<application></application></manifest>",
    "仅activity无name": HDR + "<application><activity/></application></manifest>",
    "四类组件": HDR + "<application>"
    '<activity android:name=".MainActivity"/>'
    '<service android:name="com.example.app.SyncService"/>'
    '<receiver android:name="Receiver"/>'
    '<provider android:name=".provider.P"/>'
    "</application></manifest>",
    "activity-alias": HDR + "<application>"
    '<activity-alias android:name=".Alias" android:targetActivity=".MainActivity"/>'
    "</application></manifest>",
    "exported=true": HDR + "<application>"
    '<activity android:name=".A" android:exported="true"/></application></manifest>',
    "exported=false带filter": HDR + "<application>"
    '<activity android:name=".A" android:exported="false">'
    '<intent-filter><action android:name="X"/></intent-filter></activity>'
    "</application></manifest>",
    "exported未声明带filter": HDR + "<application>"
    '<activity android:name=".A">'
    '<intent-filter><action android:name="X"/></intent-filter></activity>'
    "</application></manifest>",
    "exported未声明无filter": HDR + "<application>"
    '<activity android:name=".A"/></application></manifest>',
    "exported非法值": HDR + "<application>"
    '<activity android:name=".A" android:exported="maybe"/>'
    "</application></manifest>",
    "exported=true但无filter": HDR + "<application>"
    '<service android:name=".S" android:exported="true"/>'
    "</application></manifest>",
    "filter三类子元素": HDR + "<application>"
    '<receiver android:name=".R"><intent-filter>'
    '<action android:name="android.intent.action.BOOT_COMPLETED"/>'
    '<category android:name="android.intent.category.DEFAULT"/>'
    '<data android:scheme="https" android:host="x.com"/>'
    "</intent-filter></receiver></application></manifest>",
    "filter未知子元素": HDR + "<application>"
    '<receiver android:name=".R"><intent-filter>'
    '<action android:name="A"/><unknown android:name="U"/>'
    "</intent-filter></receiver></application></manifest>",
    "多个filter": HDR + "<application>"
    '<service android:name=".S">'
    '<intent-filter><action android:name="A1"/></intent-filter>'
    '<intent-filter><action android:name="A2"/><data android:scheme="s"/></intent-filter>'
    "</service></application></manifest>",
    "权限三类": HDR + "<application>"
    '<provider android:name=".P" android:permission="p1"'
    ' android:readPermission="rp" android:writePermission="wp"/>'
    "</application></manifest>",
    "多application": HDR + '<application><activity android:name=".A1"/></application>'
    '<application><service android:name=".S1"/></application></manifest>',
    "application外的组件": HDR + '<activity android:name=".A"/>' + "</manifest>",
    "嵌套组件": HDR + "<application>"
    '<service android:name=".Outer"><activity android:name=".Inner"/></service>'
    "</application></manifest>",
    "非android命名空间属性": HDR + "<application>"
    '<activity android:name=".A" app:foo="1" plain="2"/></application></manifest>',
    "无NS的intent-filter": HDR + "<application>"
    '<receiver android:name=".R"><intent-filter>'
    '<action android:name="plain"/>'
    "</intent-filter></receiver></application></manifest>",
    "非法XML": "<manifest><unclosed>",
    "非XML": "just text",
    "嵌套很深": HDR + "<application>" * 3 + '<activity android:name=".A"/>'
    + "</application>" * 3 + "</manifest>",
}

PKG_NAMES = ["", "com.example.app", "com.other", "org"]


class TestParseManifestMatchesLegacy(_LegacyParseManifest, unittest.TestCase):
    """以重构前实现为基准的逐例等价性。"""

    def test_equivalent_to_legacy(self):
        for label, xml in _MANIFESTS.items():
            for pkg in PKG_NAMES:
                with self.subTest(manifest=label, pkg=pkg):
                    self.assertEqual(mf._parse_manifest(xml, pkg),
                                     self.legacy_parse(xml, pkg))


class TestQualifyComponentName(unittest.TestCase):
    def test_table(self):
        cases = [
            # (name, pkg, expected)
            ("", "", ""),
            ("", "com.x", ""),
            (".Main", "", ".Main"),                    # 无 pkg -> 原样
            (".Main", "com.x", "com.x.Main"),          # 相对名补前缀
            ("com.x.Main", "com.x", "com.x.Main"),     # 以 pkg 开头 -> 原样
            ("Main", "com.x", "com.x.Main"),           # 只写末段类名 -> 补前缀
            ("..Main", "com.x", "com.x..Main"),        # 双点：仍走 "." 开头分支
            (".Main", "com.x.", "com.x..Main"),        # pkg 带尾点也不管（只做拼接）
        ]
        for name, pkg, want in cases:
            with self.subTest(name=name, pkg=pkg):
                self.assertEqual(mf._qualify_component_name(name, pkg), want)

    def test_any_name_not_under_pkg_gets_prefixed(self):
        """补全规则是"不以 pkg 开头就加前缀"，不校验 name 是否本就是全限定名。

        startswith 是裸字符串前缀匹配（不按包段对齐），所以 "com.xy.Main" 对
        pkg="com.x" 也算"以 pkg 开头"而保持原样——这是重构前的既有行为，此处仅锁定。
        """
        cases = [
            ("com.other.Main", "com.x", "com.x.com.other.Main"),
            ("a.b.C", "com.x", "com.x.a.b.C"),
            ("com.x", "com.x", "com.x"),          # 恰好等于 pkg -> 以 pkg 开头，不动
            ("com.xy.Main", "com.x", "com.xy.Main"),   # 裸前缀匹配，非包段匹配
        ]
        for name, pkg, want in cases:
            with self.subTest(name=name, pkg=pkg):
                self.assertEqual(mf._qualify_component_name(name, pkg), want)

    def test_relative_name_uses_manifest_pkg_as_prefix(self):
        xml = HDR + '<application><activity android:name=".Main"/></application></manifest>'
        comps, err = mf._parse_manifest(xml, "com.injected.pkg")
        self.assertEqual(err, "")
        self.assertEqual(comps[0]["name"], "com.injected.pkg.Main")

    def test_manifest_package_attr_does_not_qualify_by_itself(self):
        """pkg_name 形参才是注入来源；manifest 的 package 属性不参与补全。"""
        xml = HDR + '<application><activity android:name=".Main"/></application></manifest>'
        comps, _err = mf._parse_manifest(xml)
        self.assertEqual(comps[0]["name"], ".Main")


class TestExportedState(unittest.TestCase):
    def _el(self, inner=""):
        return ET.fromstring(
            f'<activity xmlns:android="http://schemas.android.com/apk/res/android" '
            f'android:name=".A" {inner}>{""}</activity>')

    def test_table(self):
        cases = [
            ('android:exported="true"', (True, True)),
            ('android:exported="false"', (False, True)),
            ('', (False, False)),                          # 无 filter 且未声明 -> 未导出
            ('android:exported="maybe"', (False, True)),   # 非法值 -> 回落规则，但记为显式
        ]
        for attrs, want in cases:
            with self.subTest(attrs=attrs):
                el = self._el(attrs)
                self.assertEqual(mf._exported_state(el, mf._el_attrs(el)), want)
        # 有 filter 且未声明 -> 视为导出（Android 12+ 规则）
        el = ET.fromstring(
            '<activity xmlns:android="http://schemas.android.com/apk/res/android">'
            '<intent-filter/></activity>')
        self.assertEqual(mf._exported_state(el, {}), (True, False))
        # false 显式压过 filter
        el = ET.fromstring(
            '<activity xmlns:android="http://schemas.android.com/apk/res/android" '
            'android:exported="false"><intent-filter/></activity>')
        self.assertEqual(mf._exported_state(el, mf._el_attrs(el)), (False, True))
        # 非法值 + 有 filter -> exported 回落为 True，explicit 仍为 True
        el = ET.fromstring(
            '<activity xmlns:android="http://schemas.android.com/apk/res/android" '
            'android:exported="maybe"><intent-filter/></activity>')
        self.assertEqual(mf._exported_state(el, mf._el_attrs(el)), (True, True))


class TestParseIntentFilters(unittest.TestCase):
    def test_table(self):
        cases = [
            ("", []),
            ('<intent-filter/>', [{"actions": [], "categories": [], "data": []}]),
            ('<intent-filter><action android:name="A"/></intent-filter>',
             [{"actions": ["A"], "categories": [], "data": []}]),
            ('<intent-filter><category android:name="C"/></intent-filter>',
             [{"actions": [], "categories": ["C"], "data": []}]),
            ('<intent-filter><data android:scheme="s"/></intent-filter>',
             [{"actions": [], "categories": [], "data": [{"android:scheme": "s"}]}]),
            ('<intent-filter><action/><junk android:name="J"/></intent-filter>',
             [{"actions": [""], "categories": [], "data": []}]),
            ('<intent-filter><action android:name="A1"/></intent-filter>'
             '<intent-filter><action android:name="A2"/></intent-filter>',
             [{"actions": ["A1"], "categories": [], "data": []},
              {"actions": ["A2"], "categories": [], "data": []}]),
        ]
        for inner, want in cases:
            with self.subTest(inner=inner[:40]):
                el = ET.fromstring(
                    f'<activity xmlns:android="http://schemas.android.com/apk/res/android">'
                    f'{inner}</activity>')
                self.assertEqual(mf._parse_intent_filters(el), want)

    def test_constants(self):
        self.assertEqual(mf._INTENT_FILTER_FIELDS,
                         {"action": "actions", "category": "categories", "data": "data"})


class TestParseManifestBehaviour(unittest.TestCase):
    def test_empty_text(self):
        self.assertEqual(mf._parse_manifest(""), ([], "manifest 文本为空"))
        self.assertEqual(mf._parse_manifest("  \n"), ([], "manifest 文本为空"))

    def test_parse_error(self):
        comps, err = mf._parse_manifest("<manifest><unclosed>")
        self.assertEqual(comps, [])
        self.assertIn("Manifest 解析失败", err)

    def test_no_application(self):
        comps, err = mf._parse_manifest(HDR + "</manifest>")
        self.assertEqual((comps, err), ([], ""))

    def test_component_fields(self):
        xml = HDR + "<application>" '<activity android:name=".A" android:exported="false"/>' \
              "</application></manifest>"
        comps, _err = mf._parse_manifest(xml)
        self.assertEqual(set(comps[0]), {"type", "name", "exported", "exported_explicit",
                                         "permission", "read_permission",
                                         "write_permission", "intent_filters"})
        self.assertEqual(comps[0]["type"], "activity")
        self.assertTrue(comps[0]["exported_explicit"])
        self.assertIsNone(comps[0]["permission"])

    def test_component_order_follows_component_tags(self):
        xml = HDR + "<application>" '<service android:name=".S"/>' '<activity android:name=".A"/>' \
              "</application></manifest>"
        comps, _err = mf._parse_manifest(xml)
        self.assertEqual([c["type"] for c in comps], ["activity", "service"])

    def test_iter_component_elements(self):
        root = ET.fromstring(HDR + "<application>" '<service android:name=".S"/>' \
                             '<activity android:name=".A"/>' "</application></manifest>")
        self.assertEqual([mf._strip_ns(e.tag) for e in mf._iter_component_elements(root)],
                         ["activity", "service"])

    def test_el_attrs(self):
        el = ET.fromstring('<x xmlns:android="http://schemas.android.com/apk/res/android" '
                           'android:name="N" plain="1"/>')
        self.assertEqual(mf._el_attrs(el), {"android:name": "N", "plain": "1"})


if __name__ == "__main__":
    unittest.main()
