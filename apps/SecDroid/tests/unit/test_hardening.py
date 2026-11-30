# -*- coding: utf-8 -*-
"""P7-3：detect_hardening 拆分为阶段函数 + 阈值常量化的回归测试。

重构前 detect_hardening 是单函数 20 分支（C901=20）：APKiD 链路、dex 扫描、
短包名统计、厂商签名匹配、混淆判定、none_detected 收尾全挤在一起，
且"自读 dex"与"共享 dex_strs"两条路径各写了一遍短包名统计。现在拆成：

  _apkid_layers_and_obfuscated()  APKiD 链路（命中即返回，否则 None 走兜底）
  _static_haystack()              统一构造搜索空间（条目名 + dex 字符串）
  _collect_dex_fragments()        从 dex 抽 ASCII 片段
  _count_short_pkgs()             短包名统计（两条路径共用，消除重复）
  _packer_layers()                厂商签名表匹配
  _obfuscation_layers()           混淆三信号判定

并把魔数常量化：
  SHORT_PKG_OBFUSCATION_THRESHOLD / _SHORT_PKG_RE / _DEX_NAME_RE / _EVIDENCE_LIMIT

TestHardeningMatchesLegacy 内联复刻重构前实现作为等价性锚点，
穷举"apk 布局 x (自读dex/共享字符串/不扫描) x (apkid 可用/缺失)"共 49 组。
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import zipfile

from secdroid.detection import fingerprint_hardening as hd

SHORT_60 = b"".join(b"a.b.cd\n" for _ in range(60))
SHORT_49 = b"".join(b"a.b.cd\n" for _ in range(49))
SHORT_51 = b"".join(b"a.b.cd\n" for _ in range(51))

APK_ENTRIES = {
    "普通应用": [("classes.dex", b"normal app")],
    "360加固": [("lib/armeabi-v7a/libjiagu.so", b"\x00"), ("classes.dex", b"com.stub.StubApp")],
    "腾讯乐固": [("classes.dex", b"libshellx-2.0 com.tencent.StubShell")],
    "多厂商": [("classes.dex", b"libjiagu libnesec libmobisec libbaiduprotect")],
    "短包名60": [("classes.dex", SHORT_60)],
    "短包名49阈值下": [("classes.dex", SHORT_49)],
    "短包名51阈值上": [("classes.dex", SHORT_51)],
    "proguard的META-INF": [("classes.dex", b"x"), ("META-INF/proguard/rules.pro", b"")],
    "mapping.txt": [("classes.dex", b"x"), ("mapping.txt", b"")],
    "子目录mapping.txt": [("classes.dex", b"x"), ("app/mapping.txt", b"")],
    "全信号": [("classes.dex", b"libjiagu " + SHORT_60), ("META-INF/proguard/x", b""),
             ("mapping.txt", b"")],
    "无dex": [("AndroidManifest.xml", b"x")],
    "多dex": [("classes.dex", b"libjiagu"), ("classes2.dex", b"libnesec")],
    "空apk": [],
    "非dex后缀含签名": [("readme.txt", b"libjiagu")],
}


def _make_apk(tmp, entries):
    apk = os.path.join(tmp, "t.apk")
    with zipfile.ZipFile(apk, "w") as z:
        for name, data in entries:
            z.writestr(name, data)
    return apk


class _BoomZipFile:
    """zf.read 一律抛异常，模拟 dex 读取失败。"""

    def __init__(self, names):
        self._names = names

    def read(self, n):
        raise OSError("boom")


class _ToolFixture:
    """打桩 shutil.which / subprocess.run 控制 APKiD 可用性。"""

    def __init__(self, apkid_path=None, stdout=None, rc=0):
        self.apkid_path = apkid_path
        self.stdout = stdout
        self.rc = rc
        self._saved = None

    def __enter__(self):
        self._saved = (shutil.which, subprocess.run)

        def which(name):
            return self.apkid_path if name == "apkid" else None

        def run(args, **kw):
            class R:
                pass
            r = R()
            r.stdout = self.stdout if self.stdout is not None else ""
            r.returncode = self.rc
            return r

        shutil.which = which
        subprocess.run = run
        return self

    def __exit__(self, *exc):
        shutil.which, subprocess.run = self._saved
        return False


class TestHardeningMatchesLegacy(unittest.TestCase):
    def legacy_detect_hardening(self, apk_path, zf, names, dex_strs=None, scan_dex=True):
        """HEAD 版 detect_hardening 的逐字复刻。"""
        layers = []
        obfuscated = False

        apkid_result = hd.run_apkid(apk_path)
        if apkid_result:
            layers.extend(apkid_result)
            for l in apkid_result:
                if l.get("type") == "hardening" and "obfuscator" in l.get("evidence", [""])[0]:
                    obfuscated = True
            return layers, obfuscated

        haystack = list(names)
        short_pkg_count = 0
        if dex_strs is not None:
            decoded = [s for s in dex_strs if isinstance(s, str)]
            haystack.extend(decoded)
            for frag in decoded:
                if re.match(r'^(?:L)?[a-z]{1,2}[./]', frag):
                    short_pkg_count += 1
        elif scan_dex:
            try:
                for n in names:
                    if re.match(r'classes\d*\.dex$', n):
                        data = zf.read(n)
                        ascii_frags = re.findall(rb'[\x20-\x7e]{6,100}', data)
                        decoded = [f.decode("ascii", "ignore") for f in ascii_frags]
                        haystack.extend(decoded)
                        for frag in decoded:
                            if re.match(r'^(?:L)?[a-z]{1,2}[./]', frag):
                                short_pkg_count += 1
            except Exception as e:
                layers.append(hd.err_layer("hardening_dex_scan", e))
                hd._log.warning("加固静态 dex 扫描异常", exc_info=True)

        for packer, sigs in hd.PACKER_STATIC_SIGS.items():
            hits = [sig for sig in sigs if any(sig in h for h in haystack)]
            if hits:
                layers.append({"type": "hardening", "name": packer, "version": "",
                               "confidence": "high", "evidence": hits[:3]})

        proguard_hints = []
        if short_pkg_count > 50:
            proguard_hints.append(f"short_pkg_hits:{short_pkg_count}")
            obfuscated = True
        if any("META-INF" in n and "proguard" in n.lower() for n in names):
            proguard_hints.append("META-INF/proguard found")
            obfuscated = True
        if any(n == "mapping.txt" or n.endswith("/mapping.txt") for n in names):
            proguard_hints.append("mapping.txt found")
            obfuscated = True

        if proguard_hints:
            layers.append({"type": "hardening", "name": "r8_proguard_static", "version": "",
                           "confidence": "medium", "evidence": proguard_hints[:3]})

        if not layers:
            layers.append({"type": "hardening", "name": "none_detected", "version": "",
                           "confidence": "medium",
                           "evidence": ["no packer signatures found (static scan)"]})
        return layers, obfuscated

    def _compare_all_variants(self, apk, names):
        """对 (自读dex / 共享字符串 / 不扫描dex) 三种调用形态逐一比对。"""
        shared = ["libjiagu", "a.b.cd", "com.stub.StubApp"]
        variants = [
            ("scan_dex", {},),
            ("dex_strs", {"dex_strs": shared}),
            ("no_scan", {"scan_dex": False}),
        ]
        for label, kwargs in variants:
            with self.subTest(variant=label):
                with zipfile.ZipFile(apk) as zf:
                    want = self.legacy_detect_hardening(apk, zf, names, **kwargs)
                with zipfile.ZipFile(apk) as zf:
                    got = hd.detect_hardening(apk, zf, names, **kwargs)
                self.assertEqual(got, want)

    def test_equivalent_to_legacy_no_apkid(self):
        with tempfile.TemporaryDirectory() as tmp, _ToolFixture():
            for label, entries in APK_ENTRIES.items():
                with self.subTest(apk=label):
                    apk = _make_apk(tmp, entries)
                    with zipfile.ZipFile(apk) as zf:
                        names = zf.namelist()
                    self._compare_all_variants(apk, names)

    def test_equivalent_to_legacy_with_apkid(self):
        apkid_out = ('[{"results": {"packer": [{"name": "jiagu", "version": "1.0"}], '
                     '"obfuscator": ["proguard"]}}]')
        with tempfile.TemporaryDirectory() as tmp, _ToolFixture("/fake/apkid", apkid_out):
            for label, entries in APK_ENTRIES.items():
                with self.subTest(apk=label):
                    apk = _make_apk(tmp, entries)
                    with zipfile.ZipFile(apk) as zf:
                        names = zf.namelist()
                        want = self.legacy_detect_hardening(apk, zf, names)
                    with zipfile.ZipFile(apk) as zf:
                        got = hd.detect_hardening(apk, zf, names)
                    self.assertEqual(got, want)

    def test_equivalent_on_dex_read_failure(self):
        names = ["classes.dex", "META-INF/proguard/x"]
        with _ToolFixture():
            want = self.legacy_detect_hardening("x.apk", _BoomZipFile(names), names)
            got = hd.detect_hardening("x.apk", _BoomZipFile(names), names)
        self.assertEqual(got, want)
        self.assertTrue(any(l.get("name") == "hardening_dex_scan_error"
                            or "hardening_dex_scan" in str(l) for l in got[0]),
                        "dex 读取失败应留下降级层")


class TestHardeningBehaviour(unittest.TestCase):
    """可读行为断言（不依赖 legacy 复刻）。"""

    def _detect(self, entries, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            apk = _make_apk(tmp, entries)
            with zipfile.ZipFile(apk) as zf:
                return hd.detect_hardening(apk, zf, zf.namelist(), **kwargs)

    def test_no_packer(self):
        layers, obf = self._detect([("classes.dex", b"normal app")])
        self.assertFalse(obf)
        self.assertEqual([l["name"] for l in layers], ["none_detected"])

    def test_packer_signature(self):
        layers, _obf = self._detect([("lib/x/libjiagu.so", b"\x00"),
                                     ("classes.dex", b"com.stub.StubApp")])
        self.assertIn("jiagu_360", [l["name"] for l in layers])
        self.assertEqual(layers[0]["confidence"], "high")

    def test_short_pkg_threshold_is_exclusive(self):
        _l, obf49 = self._detect([("classes.dex", SHORT_49)])
        self.assertFalse(obf49, "49 个短包名未过阈值")
        _l, obf51 = self._detect([("classes.dex", SHORT_51)])
        self.assertTrue(obf51, "51 个短包名应判定混淆")

    def test_proguard_meta_inf(self):
        layers, obf = self._detect([("classes.dex", b"x"),
                                    ("META-INF/proguard/rules.pro", b"")])
        self.assertTrue(obf)
        self.assertIn("META-INF/proguard found",
                      layers[0]["evidence"])

    def test_mapping_txt(self):
        layers, obf = self._detect([("classes.dex", b"x"), ("app/mapping.txt", b"")])
        self.assertTrue(obf)
        self.assertIn("mapping.txt found", layers[0]["evidence"])

    def test_evidence_capped_at_three(self):
        """厂商签名证据最多保留 _EVIDENCE_LIMIT 条。"""
        haystack = ["libDexHelper", "libSecShell", "com.secneo.apkwrapper", "other"]
        layers = hd._packer_layers(haystack)
        bangcle = [l for l in layers if l["name"] == "bangcle"]
        self.assertTrue(bangcle)
        self.assertEqual(len(bangcle[0]["evidence"]), hd._EVIDENCE_LIMIT)

    def test_obfuscation_hints_also_capped(self):
        """混淆提示同样受 _EVIDENCE_LIMIT 约束。"""
        with tempfile.TemporaryDirectory() as tmp:
            apk = _make_apk(tmp, [("classes.dex", SHORT_60), ("mapping.txt", b""),
                                  ("META-INF/proguard/a", b"")])
            with zipfile.ZipFile(apk) as zf:
                layers, _obf = hd.detect_hardening(apk, zf, zf.namelist())
        r8 = [l for l in layers if l["name"] == "r8_proguard_static"]
        self.assertTrue(r8)
        self.assertLessEqual(len(r8[0]["evidence"]), hd._EVIDENCE_LIMIT)

    def test_shared_dex_strs_skips_reading(self):
        """共享 dex_strs 时不应读 dex（避免二次全量扫描）。"""
        calls = []

        class SpyZipFile:
            def __init__(self):
                self._names = ["classes.dex", "lib/x/libjiagu.so"]

            def read(self, n):
                calls.append(n)
                raise AssertionError("共享 dex_strs 时不应读 dex")

        layers, _obf = hd.detect_hardening("x.apk", SpyZipFile(),
                                           ["classes.dex", "lib/x/libjiagu.so"],
                                           dex_strs=["libjiagu"])
        self.assertEqual(calls, [])

    def test_scan_dex_false_skips_reading(self):
        class SpyZipFile:
            def read(self, n):
                raise AssertionError("scan_dex=False 时不应读 dex")

        layers, _obf = hd.detect_hardening("x.apk", SpyZipFile(),
                                           ["classes.dex"], scan_dex=False)
        self.assertEqual([l["name"] for l in layers], ["none_detected"])

    def test_apkid_hit_short_circuits_static(self):
        apkid_out = '[{"results": {"packer": [{"name": "jiagu", "version": "1.0"}]}}]'
        with _ToolFixture("/fake/apkid", apkid_out):
            layers, obf = hd.detect_hardening("x.apk", None, ["classes.dex"])
        self.assertEqual([l["name"] for l in layers], ["jiagu"])
        self.assertFalse(obf, "无 obfuscator 结果时不应判混淆")

    def test_apkid_obfuscator_sets_flag(self):
        apkid_out = ('[{"results": {"packer": [{"name": "jiagu"}], '
                     '"obfuscator": ["proguard"]}}]')
        with _ToolFixture("/fake/apkid", apkid_out):
            layers, obf = hd.detect_hardening("x.apk", None, ["classes.dex"])
        self.assertTrue(obf)


class TestCountShortPkgs(unittest.TestCase):
    def test_table(self):
        cases = [
            ([], 0),
            (["a.b.cd"], 1),
            (["abc.def"], 0),               # 首段 3 字母，不算
            (["La/b"], 1),                  # L 前缀形式
            (["Lx.y"], 1),
            (["a.b", "c.d", "e/f", "zzz.qqq"], 3),
            (["A.b"], 0),                   # 大写不算
            (["a"], 0),                     # 无分隔符不算
        ]
        for frags, want in cases:
            with self.subTest(frags=frags):
                self.assertEqual(hd._count_short_pkgs(frags), want)


class TestObfuscationLayers(unittest.TestCase):
    def test_table(self):
        cases = [
            ([], 0, False),
            (["mapping.txt"], 0, True),
            (["app/mapping.txt"], 0, True),
            (["META-INF/proguard/x"], 0, True),
            (["META-INF/PROGUARD/x"], 0, True),      # 大小写不敏感
            (["META-INF/other"], 0, False),
            (["mapping.txt2"], 0, False),
            ([], 51, True),
            ([], 50, False),
            (["mapping.txt", "META-INF/proguard/a"], 60, True),
        ]
        for names, count, want_obf in cases:
            with self.subTest(names=names, count=count):
                hints, obf = hd._obfuscation_layers(names, count)
                self.assertEqual(obf, want_obf)
                self.assertEqual(bool(hints), want_obf)


if __name__ == "__main__":
    unittest.main()
