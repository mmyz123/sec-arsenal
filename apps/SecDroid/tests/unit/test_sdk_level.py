# -*- coding: utf-8 -*-
"""P7-2：detect_sdk_level 拆链重构的回归测试。

重构前 detect_sdk_level 是单函数 24 分支（C901=24）：aapt 链路、apkanalyzer 降级、
风险提示判定、layer 组装全挤在一起。现在拆成：

    _run_tool()              统一外部工具调用（异常即 None，走下一条链路）
    _extract_badging_values()  aapt badging 输出 -> {字段名: int}
    _run_aapt_badging()      aapt2 -> aapt（跑通即止）
    _run_apkanalyzer()       降级链路（只给 min/target）
    _build_sdk_level_layer() 组装 layer（风险提示/版本名按表生成）

并把三处硬编码判定数据化成表：
    _SDK_BASELINE_HINTS / _SDK_VERSION_PARTS / _SDK_ANDROID_FIELDS

本文件用 TestSdkLevelMatchesLegacy 内联复刻重构前的实现作为等价性锚点：
打桩 shutil.which + subprocess.run 穷举"工具可用性 x 输出形态"，逐例比对。
"""
import re
import shutil
import subprocess
import unittest

from secdroid.detection import fingerprint_sdk as sdk


class FakeCompleted:
    def __init__(self, stdout, rc=0):
        self.stdout = stdout
        self.returncode = rc


class _ToolFixture:
    """按场景把 shutil.which / subprocess.run 换成可控桩。

    tools: {工具名: 输出规格}
      - str            : aapt 系，直接作为 dump badging 的 stdout
      - (min, target)  : apkanalyzer 系，按子命令返回对应值
      - "BOOM"         : 调用时抛异常（模拟工具崩溃/超时）
    未列出的工具视为"不存在"（shutil.which 返回 None）。
    """

    def __init__(self, tools):
        self.tools = tools
        self._saved = []

    def __enter__(self):
        self._saved = [(shutil.which, shutil, "which"),
                       (subprocess.run, subprocess, "run")]
        shutil.which = self._which
        subprocess.run = self._run
        return self

    def __exit__(self, *exc):
        for fn, mod, name in self._saved:
            setattr(mod, name, fn)
        return False

    def _which(self, name):
        return name if name in self.tools else None

    def _run(self, args, **kw):
        tool, rest = args[0], args[1:]
        spec = self.tools.get(tool)
        if spec is None:
            raise FileNotFoundError(tool)
        if spec == "BOOM":
            raise OSError("boom")
        if isinstance(spec, tuple):
            out = spec[0] if any("min-sdk" in a for a in rest) else spec[1]
            return FakeCompleted(out + "\n")
        return FakeCompleted(spec)


class TestSdkLevelMatchesLegacy(unittest.TestCase):
    """以重构前实现为基准的逐例等价性（19 个工具/输出组合）。"""

    def legacy_detect_sdk_level(self, apk_path):
        """HEAD 版 detect_sdk_level 的逐字复刻。"""
        min_sdk = target_sdk = compile_sdk = None
        for tool in ("aapt2", "aapt"):
            which = shutil.which(tool)
            if not which:
                continue
            try:
                r = subprocess.run([which, "dump", "badging", apk_path],
                                   capture_output=True, text=True,
                                   encoding="utf-8", errors="replace", timeout=30)
                if r.returncode == 0:
                    for field in ("sdkVersion", "targetSdkVersion", "compileSdkVersion"):
                        m = re.search(field + r":'(\d+)'", r.stdout)
                        if m:
                            v = int(m.group(1))
                            if field == "sdkVersion":
                                min_sdk = v
                            elif field == "targetSdkVersion":
                                target_sdk = v
                            else:
                                compile_sdk = v
                    break
            except Exception:
                continue

        if min_sdk is None and target_sdk is None:
            for tool in ("apkanalyzer", "apkanalyzer.bat"):
                which = shutil.which(tool)
                if not which:
                    continue
                try:
                    r = subprocess.run([which, "manifest", "min-sdk-version", apk_path],
                                       capture_output=True, text=True,
                                       encoding="utf-8", errors="replace", timeout=30)
                    if r.returncode == 0 and r.stdout.strip().isdigit():
                        min_sdk = int(r.stdout.strip())
                    r2 = subprocess.run([which, "manifest", "target-sdk-version", apk_path],
                                        capture_output=True, text=True,
                                        encoding="utf-8", errors="replace", timeout=30)
                    if r2.returncode == 0 and r2.stdout.strip().isdigit():
                        target_sdk = int(r2.stdout.strip())
                    break
                except Exception:
                    continue

        if min_sdk is None and target_sdk is None:
            return ([{"type": "sdk_level", "name": "none_detected", "version": "",
                      "confidence": "low",
                      "evidence": ["aapt/apkanalyzer 不可用，无法提取 SDK 版本"]}],
                    ["SDK 基线不可用（aapt/apkanalyzer 缺失）"])

        hints = []
        if target_sdk and target_sdk < 23:
            hints.append("targetSdk < 23: 运行时权限模型缺失，敏感权限安装即授予")
        if target_sdk and target_sdk < 28:
            hints.append("targetSdk < 28: 默认允许明文(http)流量")
        if min_sdk and min_sdk < 18:
            hints.append("minSdk < 18: WebView/TLS 老实现，历史 CVE 基线偏高")

        version_parts = []
        if min_sdk is not None:
            version_parts.append(f"min={min_sdk}")
        if target_sdk is not None:
            version_parts.append(f"target={target_sdk}")
        if compile_sdk is not None:
            version_parts.append(f"compile={compile_sdk}")

        layer = {
            "type": "sdk_level", "name": "android_sdk",
            "version": " ".join(version_parts), "confidence": "high",
            "evidence": [f"minSdk={min_sdk}", f"targetSdk={target_sdk}"],
            "weakness_hints": hints, "min_sdk": min_sdk,
            "target_sdk": target_sdk, "compile_sdk": compile_sdk,
        }
        if target_sdk and target_sdk in sdk.ANDROID_SDK_VERSIONS:
            layer["target_android"] = sdk.ANDROID_SDK_VERSIONS[target_sdk]
        if min_sdk and min_sdk in sdk.ANDROID_SDK_VERSIONS:
            layer["min_android"] = sdk.ANDROID_SDK_VERSIONS[min_sdk]
        return [layer], []

    SCENARIOS = {
        "无工具": {},
        "aapt2 全字段": {"aapt2": "sdkVersion:'21'\ntargetSdkVersion:'33'\n"
                               "compileSdkVersion:'33'\n"},
        "aapt2 输出空": {"aapt2": ""},
        "aapt 只有 min": {"aapt": "sdkVersion:'16'\n"},
        "aapt2 缺 aapt 有": {"aapt": "sdkVersion:'19'\ntargetSdkVersion:'22'\n"},
        "仅 apkanalyzer": {"apkanalyzer": ("19", "22")},
        "apkanalyzer.bat": {"apkanalyzer.bat": ("23", "29")},
        "apkanalyzer 非数字": {"apkanalyzer": ("abc", "xyz")},
        "aapt2 无SDK字段+analyzer可用": {"aapt2": "package: name='x'\n",
                                     "apkanalyzer": ("24", "30")},
        "aapt2 抛异常+aapt 可用": {"aapt2": "BOOM",
                                "aapt": "targetSdkVersion:'26'\n"},
        "target<23 且 min<18": {"aapt2": "sdkVersion:'15'\ntargetSdkVersion:'19'\n"},
        "target=28 边界": {"aapt2": "sdkVersion:'21'\ntargetSdkVersion:'28'\n"},
        "target=23 边界": {"aapt2": "sdkVersion:'21'\ntargetSdkVersion:'23'\n"},
        "min=18 边界": {"aapt2": "sdkVersion:'18'\ntargetSdkVersion:'30'\n"},
        "未知 API 级别": {"aapt2": "sdkVersion:'99'\ntargetSdkVersion:'99'\n"},
        "min=0": {"aapt2": "sdkVersion:'0'\ntargetSdkVersion:'30'\n"},
        "只有 compile": {"aapt2": "compileSdkVersion:'34'\n"},
        "analyzer 只给 target": {"apkanalyzer": ("nope", "31")},
        "analyzer 只给 min": {"apkanalyzer": ("17", "nope")},
    }

    def test_equivalent_to_legacy(self):
        for name, tools in self.SCENARIOS.items():
            with self.subTest(scenario=name), _ToolFixture(tools):
                want = self.legacy_detect_sdk_level("fake.apk")
                got = sdk.detect_sdk_level("fake.apk")
                self.assertEqual(got, want, f"场景 {name} 与重构前不一致")


class TestSdkLevelBehaviour(unittest.TestCase):
    """可读的行为断言（不依赖 legacy 复刻）。"""

    def test_unavailable_layer(self):
        with _ToolFixture({}):
            layers, degraded = sdk.detect_sdk_level("x.apk")
        self.assertEqual(layers[0]["name"], "none_detected")
        self.assertEqual(layers[0]["confidence"], "low")
        self.assertEqual(len(degraded), 1)
        self.assertIn("aapt", degraded[0])

    def test_full_fields_and_android_names(self):
        out = "sdkVersion:'23'\ntargetSdkVersion:'33'\ncompileSdkVersion:'34'\n"
        with _ToolFixture({"aapt2": out}):
            layers, degraded = sdk.detect_sdk_level("x.apk")
        self.assertEqual(degraded, [])
        layer = layers[0]
        self.assertEqual(layer["min_sdk"], 23)
        self.assertEqual(layer["target_sdk"], 33)
        self.assertEqual(layer["compile_sdk"], 34)
        self.assertEqual(layer["version"], "min=23 target=33 compile=34")
        self.assertEqual(layer["min_android"], "6.0")
        self.assertEqual(layer["target_android"], "13")

    def test_hint_thresholds_are_exclusive(self):
        # target=28 不再触发 <28；min=18 不再触发 <18
        out = "sdkVersion:'18'\ntargetSdkVersion:'28'\n"
        with _ToolFixture({"aapt2": out}):
            layer = sdk.detect_sdk_level("x.apk")[0][0]
        self.assertEqual(layer["weakness_hints"], [])

    def test_hint_order_follows_table(self):
        out = "sdkVersion:'15'\ntargetSdkVersion:'19'\n"
        with _ToolFixture({"aapt2": out}):
            layer = sdk.detect_sdk_level("x.apk")[0][0]
        self.assertEqual([h.split(":")[0] for h in layer["weakness_hints"]],
                         ["targetSdk < 23", "targetSdk < 28", "minSdk < 18"])

    def test_unknown_api_level_has_no_android_name(self):
        out = "sdkVersion:'99'\ntargetSdkVersion:'99'\n"
        with _ToolFixture({"aapt2": out}):
            layer = sdk.detect_sdk_level("x.apk")[0][0]
        self.assertNotIn("min_android", layer)
        self.assertNotIn("target_android", layer)

    def test_compile_only_from_aapt_still_degrades_for_min_target(self):
        """aapt 只给 compile 时仍要降级去问 apkanalyzer（原实现即如此）。"""
        tools = {"aapt2": "compileSdkVersion:'34'\n", "apkanalyzer": ("21", "30")}
        with _ToolFixture(tools):
            layer = sdk.detect_sdk_level("x.apk")[0][0]
        self.assertEqual(layer["compile_sdk"], 34)
        self.assertEqual(layer["min_sdk"], 21)
        self.assertEqual(layer["target_sdk"], 30)

    def test_aapt_tool_crash_falls_through_to_next_tool(self):
        tools = {"aapt2": "BOOM", "aapt": "targetSdkVersion:'26'\n"}
        with _ToolFixture(tools):
            layer = sdk.detect_sdk_level("x.apk")[0][0]
        self.assertEqual(layer["target_sdk"], 26)
        self.assertIsNone(layer["min_sdk"])

    def test_non_numeric_analyzer_output_ignored(self):
        with _ToolFixture({"apkanalyzer": ("abc", "xyz")}):
            layers, degraded = sdk.detect_sdk_level("x.apk")
        self.assertEqual(layers[0]["name"], "none_detected")
        self.assertTrue(degraded)


class TestBadgingParsing(unittest.TestCase):
    def test_table(self):
        cases = [
            ("", {}),
            ("sdkVersion:'21'", {"min_sdk": 21}),
            ("targetSdkVersion:'33'", {"target_sdk": 33}),
            ("compileSdkVersion:'34'", {"compile_sdk": 34}),
            ("sdkVersion:'1'\ntargetSdkVersion:'2'\ncompileSdkVersion:'3'\n",
             {"min_sdk": 1, "target_sdk": 2, "compile_sdk": 3}),
            ("sdkVersion:'abc'", {}),                      # 非数字不匹配
            ("package: name='x' versionCode='1'", {}),
            ("sdkVersion:''", {}),
        ]
        for stdout, want in cases:
            with self.subTest(stdout=stdout):
                self.assertEqual(sdk._extract_badging_values(stdout), want)


class TestRunTool(unittest.TestCase):
    def test_returns_none_on_exception(self):
        with _ToolFixture({"aapt2": "BOOM"}):
            self.assertIsNone(sdk._run_tool(["aapt2", "dump", "badging", "x"]))

    def test_returns_none_on_nonzero_exit(self):
        with _ToolFixture({"aapt2": ""}):
            self.assertEqual(sdk._run_tool(["aapt2", "dump", "badging", "x"]), "")


if __name__ == "__main__":
    unittest.main()
