# -*- coding: utf-8 -*-
"""反分析姿态检测单测（anti_analysis · T5 · 无设备/无外网）
运行： python -m unittest tests.test_anti_analysis -v  或  python tests/test_anti_analysis.py
覆盖：
  - T1 六大类命中 + severity/control 正确 + finding 字段齐全（confidence/exploit_note）
  - 降噪铁律：干净样本零误报；裸特征不命中；高噪单点降级 low
  - 输入契约：无输入如实 fail；manifest-only 可用
  - T2 路由 /detect/anti_analysis 三字段 + 注册
  - T2 编排集成：plan_target warnings（非阻断）、audit_apk 透传、coverage 覆盖 RESILIENCE-2/3
  - T4 绕过提示：suggest_fix/exploit_note 带 frida_root_bypass 提示（仅提示，不自动绕过）
  - T3 设备侧只读采集 collect_anti_signals（mock adb，TracerPid/maps/端口27042 诚实契约）
"""
import os
import tempfile
import unittest
from unittest import mock

import secdroid.orchestration as orch  # noqa: E402
from secdroid.detection import anti_analysis as m_aa  # noqa: E402
from secdroid.intelligence import masvs_coverage as m_cov  # noqa: E402
from secdroid.server import app as server_app  # noqa: E402

MANIFEST = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.aa.t">'
            '<application android:label="A"><activity android:name=".Main" android:exported="true"/>'
            '</application></manifest>')

# 提示词约定：critical=反Frida；high=反调试/模拟器；medium=root/完整性；low=时序
SEVERITY_BY_CAT = {
    "emulator_detection": "high",
    "root_detection": "medium",
    "anti_debug": "high",
    "anti_frida": "critical",
    "integrity_check": "medium",
    "timing_bomb": "low",
}
CONTROL_BY_CAT = {
    "emulator_detection": "MASVS-RESILIENCE-1",
    "root_detection": "MASVS-RESILIENCE-1",
    "anti_debug": "MASVS-RESILIENCE-2",
    "anti_frida": "MASVS-RESILIENCE-2",
    "integrity_check": "MASVS-RESILIENCE-3",
    "timing_bomb": "MASVS-RESILIENCE-1",
}
SNIPPETS = {
    "emulator_detection": 'boolean e = Build.FINGERPRINT.contains("goldfish");\n',
    "root_detection": 'Runtime.getRuntime().exec(new String[]{"/system/xbin/su"});\n',
    "anti_debug": 'if (line.startsWith("TracerPid:")) { die(); }\n',
    "anti_frida": 'if (readMaps().contains("frida")) { System.exit(1); }\n',
    "integrity_check": ('PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES);\n'
                        'MessageDigest md = MessageDigest.getInstance("SHA-256");\n'
                        'md.update(pi.signatures[0].toByteArray());\n'),
    "timing_bomb": "Thread.sleep(6000);\n",
}
CLEAN_SRC = (
    "String fp = Build.FINGERPRINT;\n"
    "String model = Build.MODEL;\n"
    "PackageInfo pi = pm.getPackageInfo(pkg, 0);\n"
    'new File("/data/local/tmp/out.txt");\n'
    'BufferedReader r = new BufferedReader(new FileReader("/proc/self/status"));\n'
    "Thread.sleep(300);\n"
    "long t0 = System.currentTimeMillis();\n"
    "long t1 = System.currentTimeMillis();\n"
    "List<String> x = new ArrayList<>();\n"
    "if (a < b) { log(t1 - t0); }\n"
    "int crc = entry.getCrc();\n"
    "boolean y = md5.equals(sig);\n"
    'Log.d("TAG", "ok");\n')


def _files(*texts):
    return [{"path": f"F{i + 1}.java", "content": t}
            for i, t in enumerate(texts)]


def _by_check(findings):
    return {f.get("check"): f for f in findings}


def _mk_sources(payload):
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "Main.java"), "w", encoding="utf-8") as fh:
        fh.write(payload)
    return d


class TestSixCategories(unittest.TestCase):
    """T1：六大类均命中，severity/control 按提示词表，字段齐全。"""

    @classmethod
    def setUpClass(cls):
        cls.r = m_aa.detect_anti_analysis(
            files=_files(*[SNIPPETS[c] for c in SEVERITY_BY_CAT]))
        cls.hits = _by_check(cls.r["data"]["findings"]) if cls.r["success"] else {}

    def test_six_categories_all_hit(self):
        self.assertTrue(self.r["success"], self.r.get("error"))
        self.assertEqual(set(self.hits), set(SEVERITY_BY_CAT),
                         f"六大类须各出一条: {sorted(self.hits)}")

    def test_severity_and_control_match_spec(self):
        for cat, sev in SEVERITY_BY_CAT.items():
            f = self.hits[cat]
            self.assertEqual(f["severity"], sev, cat)
            self.assertEqual(f["masvs_control"], CONTROL_BY_CAT[cat], cat)

    def test_finding_fields_complete(self):
        for cat, f in self.hits.items():
            self.assertIn(f["type"], SEVERITY_BY_CAT, cat)          # type 与 check 同值
            self.assertIn(":", f["component"], f"{cat} 缺 文件:行 定位")
            self.assertIn("cwe", f, cat)                            # schema 必带（值可为 ""）
            self.assertIsInstance(f["cwe"], str)
            ev = f["evidence"]
            self.assertEqual(ev["kind"], cat)
            self.assertGreaterEqual(ev["count"], 1)
            self.assertTrue(ev["locations"], cat)
            sig = ev["signals"][0]
            self.assertIn("loc", sig)
            self.assertTrue(sig["text"], "evidence 须带命中原文")
            self.assertIn(sig["confidence"], ("high", "medium", "low"))
            self.assertIn(f["confidence"], ("high", "medium", "low"))
            self.assertTrue(f["exploit_note"], f"{cat} 缺 exploit_note")

    def test_anti_frida_is_critical_with_bypass_hint(self):
        f = self.hits["anti_frida"]
        self.assertEqual(f["severity"], "critical")
        self.assertIn("frida_root_bypass", f["suggest_fix"])
        self.assertIn("不可信", f["suggest_fix"])

    def test_manifest_text_input_scanned(self):
        r = m_aa.detect_anti_analysis(
            manifest_text='<meta-data android:name="x" android:value="frida-server"/>')
        self.assertTrue(r["success"], r.get("error"))
        hits = _by_check(r["data"]["findings"])
        self.assertIn("anti_frida", hits)
        self.assertEqual(hits["anti_frida"]["severity"], "critical")

    def test_sources_dir_input_scanned(self):
        r = m_aa.detect_anti_analysis(sources_dir=_mk_sources(SNIPPETS["anti_debug"]))
        self.assertTrue(r["success"], r.get("error"))
        self.assertIn("anti_debug", _by_check(r["data"]["findings"]))


class TestNoiseReduction(unittest.TestCase):
    """降噪铁律：干净样本零误报；裸特征不命中；高噪单点降级。"""

    def test_clean_sample_zero_findings(self):
        r = m_aa.detect_anti_analysis(files=_files(CLEAN_SRC))
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(r["data"]["count"], 0,
                         "干净样本不应命中: {}".format(
                             [f["check"] for f in r["data"]["findings"]]))

    def test_bare_noise_patterns_not_hit(self):
        r = m_aa.detect_anti_analysis(files=_files(
            "String fp = Build.FINGERPRINT;\n"           # 裸 fingerprint（无模拟器字面量）
            "boolean b = Build.MODEL != null;\n"          # 裸 MODEL
            "int p = 27042;\n"                            # 裸端口号（无 port/frida 上下文）
            'File f = new File("/data/local/tmp");\n'     # 裸 tmp 路径
            "int crc = 1;\n"                              # 裸 CRC
            "import android.os.Debug;\n"))                # 裸 Debug import（非引号串）
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(r["data"]["count"], 0,
                         [f["check"] for f in r["data"]["findings"]])

    def test_fingerprint_with_emulator_literal_hits(self):
        r = m_aa.detect_anti_analysis(
            files=_files('boolean e = Build.FINGERPRINT.startsWith("generic");\n'))
        hits = _by_check(r["data"]["findings"])
        self.assertIn("emulator_detection", hits)

    def test_port_context_activates_27042(self):
        r = m_aa.detect_anti_analysis(files=_files("if (scanPort(27042)) { die(); }\n"))
        self.assertIn("anti_frida", _by_check(r["data"]["findings"]))

    def test_low_confidence_single_signal_downgrades_severity(self):
        r = m_aa.detect_anti_analysis(
            files=_files('String inst = pm.getInstallerPackageName(pkg);\n'))
        hits = _by_check(r["data"]["findings"])
        self.assertIn("integrity_check", hits)      # 提示词签名之一，仍报事实
        f = hits["integrity_check"]
        self.assertEqual(f["confidence"], "low")
        self.assertEqual(f["severity"], "low")      # 高噪单点 -> low（防误报当反分析）

    def test_aggregation_single_finding_per_category(self):
        r = m_aa.detect_anti_analysis(files=_files(
            'if (a.contains("frida")) { }\n', 'if (b.contains("frida")) { }\n',
            'String s = "gum-js-loop";\n'))
        self.assertTrue(r["success"])
        frida = [f for f in r["data"]["findings"] if f["check"] == "anti_frida"]
        self.assertEqual(len(frida), 1, "同类多处命中须聚合为一条")
        self.assertEqual(frida[0]["evidence"]["count"], 3)
        self.assertEqual(frida[0]["confidence"], "high", "取类别内最高置信度")


class TestSignatureGapFixes(unittest.TestCase):
    """提示词签名表缺口修补：nox / 裸 android.os.Debug / gadget / getComment。"""

    def test_nox_build_context_hits_emulator(self):
        r = m_aa.detect_anti_analysis(
            files=_files('boolean n = Build.HARDWARE.contains("nox");\n'))
        f = _by_check(r["data"]["findings"]).get("emulator_detection")
        self.assertIsNotNone(f, "Build.HARDWARE('nox') 须命中模拟器类")
        self.assertEqual(f["confidence"], "medium")
        self.assertEqual(f["severity"], "high")   # medium 置信不降级

    def test_android_debug_fqn_usage_hits_import_skipped(self):
        r = m_aa.detect_anti_analysis(files=_files(
            "import android.os.Debug;\n"
            "long heap = android.os.Debug.getNativeHeapAllocatedSize();\n"))
        self.assertTrue(r["success"], r.get("error"))
        f = _by_check(r["data"]["findings"]).get("anti_debug")
        self.assertIsNotNone(f, "裸 FQN 用法须命中反调试（import 行已 skip）")
        self.assertEqual(f["confidence"], "low")
        self.assertEqual(f["severity"], "low")    # 唯一低置信 -> 降级
        self.assertEqual(f["evidence"]["count"], 1, "import 行不应计入")

    def test_gadget_keyword_hits_anti_frida_low(self):
        r = m_aa.detect_anti_analysis(files=_files('String g = "gadget";\n'))
        f = _by_check(r["data"]["findings"]).get("anti_frida")
        self.assertIsNotNone(f, "裸 gadget 关键字须命中反注入类")
        self.assertEqual(f["confidence"], "low")
        self.assertEqual(f["severity"], "low")    # 降噪降级，防把普通词当反注入

    def test_zip_entry_get_comment_hits_integrity(self):
        r = m_aa.detect_anti_analysis(files=_files("String c = entry.getComment();\n"))
        f = _by_check(r["data"]["findings"]).get("integrity_check")
        self.assertIsNotNone(f, "ZipEntry.getComment() 须命中完整性类")
        self.assertEqual(f["confidence"], "medium")
        self.assertEqual(f["severity"], "medium")  # medium 置信不降级


class TestInputContract(unittest.TestCase):
    def test_no_inputs_fails_honestly(self):
        r = m_aa.detect_anti_analysis()
        self.assertFalse(r["success"])
        self.assertIn("sources_dir", r["error"])

    def test_bad_sources_type_fails(self):
        r = m_aa.detect_anti_analysis(sources_dir=123)
        self.assertFalse(r["success"])
        self.assertIn("字符串", r["error"])


class TestRoute(unittest.TestCase):
    """T2：POST /detect/anti_analysis 注册 + 统一三字段。"""

    def test_route_registered(self):
        paths = {getattr(x, "path", "") for x in server_app.app.routes}
        for _x in server_app.app.routes:  # S5: FastAPI>=0.139 _IncludedRouter
            paths |= {getattr(_y, "path", "") for _y in
                      getattr(getattr(_x, "original_router", None), "routes", []) or []}
        self.assertIn("/detect/anti_analysis", paths)

    def test_route_three_field_success(self):
        out = server_app.anti_analysis(
            {"files": [{"path": "A.java", "content": 'String s = "gum-js-loop";\n'}]})
        self.assertLessEqual({"success", "data", "error"}, set(out))
        self.assertTrue(out["success"], out)
        self.assertIn("anti_frida", _by_check(out["data"]["findings"]))

    def test_route_three_field_failure(self):
        out = server_app.anti_analysis({})
        self.assertLessEqual({"success", "data", "error"}, set(out))
        self.assertFalse(out["success"])
        self.assertTrue(out["error"])


class TestOrchestratorIntegration(unittest.TestCase):
    """T2/T4：plan_target 早期集成 + warnings 非阻断 + T4 提示透传。"""

    def test_plan_target_critical_warning_and_fields(self):
        src = ('String maps = read("/proc/self/maps");\n'
               'if (maps.contains("frida")) { System.exit(1); }\n')
        r = orch.plan_target("nonexistent.apk", manifest_text=MANIFEST,
                             sources_dir=_mk_sources(src))
        self.assertTrue(r["success"], r.get("error"))
        d = r["data"]
        self.assertIn("anti_analysis", d["stages_done"], "早期静态阶段应跑反分析")
        self.assertEqual(len(d["warnings"]), 1, d["warnings"])
        self.assertIn("动态测试", d["warnings"][0])
        self.assertIn("反 Frida/反注入", d["warnings"][0])
        anti = [f for f in d["findings"] if f.get("check") == "anti_frida"]
        self.assertEqual(len(anti), 1)
        f = anti[0]
        self.assertEqual(f["severity"], "critical")
        self.assertIn(f["confidence"], ("high", "medium"),
                      "ai_triage 不得把模块置信度覆写为 low")
        self.assertTrue(f["exploit_note"], "exploit_note 须保留（T4）")
        self.assertIn("frida_root_bypass", f["suggest_fix"])
        self.assertEqual(f.get("pkg"), "com.aa.t")

    def test_plan_target_clean_has_no_warnings(self):
        r = orch.plan_target("nonexistent.apk", manifest_text=MANIFEST,
                             sources_dir=_mk_sources('Log.d("T", "ok");\n'))
        self.assertTrue(r["success"])
        self.assertEqual(r["data"]["warnings"], [])

    def test_audit_apk_early_return_has_warnings_key(self):
        r = orch.audit_apk(os.path.join(tempfile.mkdtemp(), "missing.apk"))
        self.assertTrue(r["success"], r.get("error"))
        self.assertIn("warnings", r["data"])
        self.assertEqual(r["data"]["warnings"], [])

    def test_coverage_matrix_covers_resilience_controls(self):
        src = SNIPPETS["anti_frida"] + SNIPPETS["integrity_check"]
        r = orch.plan_target("nonexistent.apk", manifest_text=MANIFEST,
                             sources_dir=_mk_sources(src))
        v8 = r["data"]["coverage_matrix"]["V8"]
        self.assertTrue(v8["MASVS-RESILIENCE-2"]["covered"], "anti_frida 应覆盖 RESILIENCE-2")
        self.assertTrue(v8["MASVS-RESILIENCE-3"]["covered"], "integrity 应覆盖 RESILIENCE-3")
        self.assertIn("detect_anti_analysis",
                      v8["MASVS-RESILIENCE-2"]["base_functions"])

    def test_next_steps_carries_bypass_hint(self):
        src = 'if (readMaps().contains("frida")) { System.exit(1); }\n'
        r = orch.plan_target("nonexistent.apk", manifest_text=MANIFEST,
                             sources_dir=_mk_sources(src))
        steps = orch._derive_next_steps(r["data"]["findings"])
        joined = "\n".join(steps)
        self.assertIn("[anti_frida]", joined)
        self.assertIn("frida_root_bypass", joined)

    def test_critical_warning_keyed_on_check_not_generic_severity(self):
        # 非反注入语境的 critical（如其它类型）不应触发动态不可信警示
        out = orch._anti_critical_warnings(
            [{"check": "other_thing", "type": "other_thing", "severity": "critical"}])
        self.assertEqual(out, [])
        out = orch._anti_critical_warnings(
            [{"check": "anti_frida", "type": "anti_frida", "severity": "critical"}])
        self.assertEqual(len(out), 1)
        out = orch._anti_critical_warnings(
            [{"check": "anti_frida", "type": "anti_frida", "severity": "low"}])
        self.assertEqual(out, [])


class TestDeviceCrossVerify(unittest.TestCase):
    """T3【可选，需设备】只读采集：mock adb.shell，验证采集逻辑与诚实失败契约。"""

    @staticmethod
    def _shell(mapping):
        def fake(cmd, timeout=None, root=False, serial=None):
            for key, resp in mapping.items():
                if key in cmd:
                    return resp
            raise AssertionError(f"unexpected adb shell: {cmd}")
        return fake

    def test_running_traced_full(self):
        mapping = {
            "pidof -s com.x": (0, "4321\n", ""),
            "/proc/4321/status": (0, "Name:\tapp\nTracerPid:\t5678\n", ""),
            "/proc/4321/maps": (0, "1000-2000 r-xp /data/app/x/frida-agent.so\n"
                                   "2000-3000 r-xp /system/lib64/libc.so\n", ""),
            "/proc/net/tcp6": (0, "  sl  local_address\n", ""),
            "/proc/net/tcp": (0, "  sl  local_address rem_address   st\n"
                                 "   0: 0100007F:69A2 00000000:0000 0A 00:00000000\n", ""),
        }
        with mock.patch.object(m_aa.adb, "shell", side_effect=self._shell(mapping)):
            r = m_aa.collect_anti_signals("com.x", serial="emulator-5554")
        self.assertTrue(r["success"], r.get("error"))
        d = r["data"]
        self.assertTrue(d["running"])
        self.assertEqual(d["pid"], "4321")
        self.assertEqual(d["serial"], "emulator-5554")
        self.assertEqual(d["tracer_pid"], "5678")
        self.assertTrue(d["traced"])
        self.assertTrue(d["maps_readable"])
        self.assertEqual(d["frida_map_hits"], 1)
        p = d["port_27042"]
        self.assertTrue(p["readable"])
        self.assertTrue(p["listening"], "0x69A2+LISTEN 须识别为 27042 监听")
        self.assertEqual(len(p["entries"]), 1)
        self.assertEqual(p["entries"][0]["state"], "LISTEN")
        self.assertEqual(d["errors"], [])
        self.assertIn("不自动绕过", d["note"])

    def test_not_running_ok_with_honest_error(self):
        mapping = {"pidof -s com.x": (1, "", "")}  # pidof 正常语义：无进程=退出码1无输出
        with mock.patch.object(m_aa.adb, "shell", side_effect=self._shell(mapping)):
            r = m_aa.collect_anti_signals("com.x")
        self.assertTrue(r["success"], "进程未运行是事实不是错误")
        d = r["data"]
        self.assertFalse(d["running"])
        self.assertIsNone(d["pid"])
        self.assertIsNone(d["tracer_pid"])
        self.assertIsNone(d["frida_map_hits"])
        self.assertTrue(any("未运行" in e for e in d["errors"]))

    def test_tracer_zero_maps_denied_reported(self):
        mapping = {
            "pidof -s com.x": (0, "4321\n", ""),
            "/proc/4321/status": (0, "TracerPid:\t0\n", ""),
            "/proc/4321/maps": (1, "", "cat: /proc/4321/maps: Permission denied"),
            "/proc/net/tcp6": (0, "  sl\n", ""),
            "/proc/net/tcp": (0, "  sl\n", ""),
        }
        with mock.patch.object(m_aa.adb, "shell", side_effect=self._shell(mapping)):
            r = m_aa.collect_anti_signals("com.x")
        self.assertTrue(r["success"], "部分字段不可读不算整体失败")
        d = r["data"]
        self.assertFalse(d["traced"])
        self.assertFalse(d["maps_readable"])
        self.assertIsNone(d["frida_map_hits"])
        self.assertTrue(any("maps" in e for e in d["errors"]))
        self.assertTrue(d["port_27042"]["readable"])
        self.assertFalse(d["port_27042"]["listening"], "tcp 可读且无 27042 条目 -> False")

    def test_device_unavailable_fails_honestly(self):
        mapping = {"pidof -s com.x": (1, "", "adb: device 'X' not found")}
        with mock.patch.object(m_aa.adb, "shell", side_effect=self._shell(mapping)):
            r = m_aa.collect_anti_signals("com.x")
        self.assertFalse(r["success"])
        self.assertIn("device", r["error"].lower())

    def test_no_pkg_fails(self):
        r = m_aa.collect_anti_signals("")
        self.assertFalse(r["success"])
        self.assertIn("pkg", r["error"])

    def test_device_route_registered_and_three_fields(self):
        paths = {getattr(x, "path", "") for x in server_app.app.routes}
        for _x in server_app.app.routes:  # S5: FastAPI>=0.139 _IncludedRouter
            paths |= {getattr(_y, "path", "") for _y in
                      getattr(getattr(_x, "original_router", None), "routes", []) or []}
        self.assertIn("/detect/anti_analysis_device", paths)
        with mock.patch.object(m_aa.adb, "shell",
                               side_effect=self._shell({"pidof -s com.x": (1, "", "")})):
            out = server_app.anti_analysis_device({"pkg": "com.x"})
        self.assertLessEqual({"success", "data", "error"}, set(out))
        self.assertTrue(out["success"], out)
        out2 = server_app.anti_analysis_device({})
        self.assertFalse(out2["success"])
        self.assertTrue(out2["error"])


class TestControlsYaml(unittest.TestCase):
    """T1：控制清单新增 RESILIENCE-2/-3 并挂 detect_anti_analysis。"""

    @classmethod
    def setUpClass(cls):
        controls, err = m_cov.load_controls()
        assert not err, err
        cls.by_id = {c["id"]: c for c in controls}

    def test_resilience_controls_exist(self):
        for cid in ("MASVS-RESILIENCE-1", "MASVS-RESILIENCE-2", "MASVS-RESILIENCE-3"):
            self.assertIn(cid, self.by_id)
            c = self.by_id[cid]
            self.assertEqual(c["category"], "V8")
            self.assertFalse(c["agent_owned"])
            self.assertIn(int(c["severity_weight"]), (1, 2, 3))
            self.assertIn("detect_anti_analysis", c["base_functions"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
