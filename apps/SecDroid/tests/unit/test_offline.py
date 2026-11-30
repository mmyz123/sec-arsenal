# -*- coding: utf-8 -*-
"""SecDroid 离线单测集（无设备/无外网依赖）——检测器/解析/编排纯函数全覆盖。
运行： pytest tests/test_offline.py -q   或   python tests/test_offline.py
"""
import hashlib
import json
import os
import tempfile
import unittest

import secdroid as A  # noqa: E402
import secdroid.config as config  # noqa: E402
import secdroid.orchestration as orch  # noqa: E402
from secdroid.collection import backup as m_backup  # noqa: E402
from secdroid.core.finding import SEV_RANK, make_finding  # noqa: E402
from secdroid.detection import manifest as m9  # noqa: E402
from secdroid.detection import masvs_checks as m_chk  # noqa: E402
from secdroid.detection import patterns as m_pat  # noqa: E402
from secdroid.detection import secrets as m_sec  # noqa: E402
from secdroid.detection import static as m8  # noqa: E402
from secdroid.intelligence import batch_triage as m_bt  # noqa: E402
from secdroid.intelligence import custom_rules as m_cr  # noqa: E402
from secdroid.intelligence import masvs_coverage as m_cov  # noqa: E402
from secdroid.intelligence.ai_triage import _pkg_key, _pkg_of  # noqa: E402
from secdroid.intelligence.verify import _gen_payloads  # noqa: E402
from secdroid.orchestration import _dedup, _norm_component  # noqa: E402
from secdroid.server import app as server_app  # noqa: E402

MANIFEST = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.t">'
            '<application android:allowBackup="true">'
            '<activity android:name=".Main" android:exported="true">'
            '<intent-filter><action android:name="android.intent.action.VIEW"/>'
            '<category android:name="android.intent.category.DEFAULT"/>'
            '<data android:scheme="s" android:host="h"/></intent-filter></activity>'
            '<provider android:name=".P" android:exported="true" android:authorities="a"/>'
            '</application></manifest>')


class TestPackageKey(unittest.TestCase):
    def test_full_package_from_fqn(self):
        self.assertEqual(_pkg_key("activity:com.secdroid.testvuln.ExportedActivity"),
                         "com.secdroid.testvuln")

    def test_webview_colon_form(self):
        self.assertEqual(_pkg_key("com.secdroid.testvuln:Cls.addJavascriptInterface"),
                         "com.secdroid.testvuln")

    def test_plain_package(self):
        self.assertEqual(_pkg_key("com.secdroid.testvuln"), "com.secdroid.testvuln")

    def test_old_slash_form(self):
        self.assertEqual(_pkg_key("com.x/.Main"), "com.x")

    def test_pkg_of_prefers_explicit(self):
        f = {"component": "activity:com.a.b.Main", "pkg": "com.a.b"}
        self.assertEqual(_pkg_of(f), "com.a.b")

    def test_two_apps_do_not_merge(self):
        fa = [{"type": "exported_component", "component": "activity:com.secdroid.a.Main",
               "pkg": "com.secdroid.a"},
              {"type": "crypto_misuse", "component": "com.secdroid.a", "pkg": "com.secdroid.a"}]
        fb = [{"type": "exported_component", "component": "activity:com.secdroid.b.Main",
               "pkg": "com.secdroid.b"},
              {"type": "crypto_misuse", "component": "com.secdroid.b", "pkg": "com.secdroid.b"}]
        tri = A.ai_triage(fa + fb)
        comps = sorted(p["component"] for p in tri["data"]["attack_paths"])
        self.assertEqual(comps, ["com.secdroid.a", "com.secdroid.b"])


class TestDedupMerge(unittest.TestCase):
    def test_evidence_merged_and_severity_max(self):
        out = _dedup([
            {"type": "crypto_misuse", "severity": "medium", "component": "com.x", "evidence": "a"},
            {"type": "crypto_misuse", "severity": "high", "component": "COM.X", "evidence": "b"},
        ])
        self.assertEqual(len(out), 1)
        self.assertEqual(len(out[0]["evidence_list"]), 2)
        self.assertEqual(out[0]["severity"], "high")

    def test_norm_component_apk_path(self):
        self.assertEqual(_norm_component("C:/x/y/app.apk"), "app.apk")


class TestVerifyPayloads(unittest.TestCase):
    def test_qualified_component_am_form(self):
        ps = _gen_payloads({"type": "exported_component",
                            "component": "activity:com.secdroid.testvuln.ExportedActivity"})
        self.assertTrue(ps)
        for _k, cfg in ps:
            self.assertIn("/", cfg.get("component", ""))
            self.assertNotIn("activity:", cfg.get("component", ""))


class TestServerCallWrap(unittest.TestCase):
    def test_bare_value_wrapped(self):
        r = server_app._call(lambda **_: {"pkg": "x"}, {})
        self.assertEqual(r, {"success": True, "data": {"pkg": "x"}, "error": ""})

    def test_three_field_passthrough(self):
        r = server_app._call(lambda **_: {"success": False, "data": None, "error": "boom"}, {})
        self.assertFalse(r["success"])


class TestManifestBaseline(unittest.TestCase):
    def test_allow_backup_flagged(self):
        r = A.manifest_baseline(manifest_text=MANIFEST)
        d = r["data"]
        checks = {c["check"]: c["severity"] for c in d["checks"]}
        self.assertIn("allow_backup", checks)
        self.assertEqual(d["worst_severity"], "medium")


class TestPatterns(unittest.TestCase):
    def test_intent_redirection_detected(self):
        import tempfile
        td = tempfile.mkdtemp()
        with open(os.path.join(td, "A.java"), "w") as f:
            f.write("class A {\n"
                    "  void go(Intent i){\n"
                    "    Intent inner = (Intent) i.getParcelableExtra(\"x\");\n"
                    "    startActivity(inner);\n"
                    "  }\n"
                    "}\n")
        r = m_pat.scan_vuln_patterns(td)
        kinds = {f["kind"] for f in r["data"]["findings"]}
        self.assertIn("intent_redirection", kinds)

    def test_trust_manager_empty_detected(self):
        import tempfile
        td = tempfile.mkdtemp()
        with open(os.path.join(td, "T.java"), "w") as f:
            f.write("class T implements X509TrustManager {\n"
                    "  public void checkServerTrusted(X509Certificate[] c, String a) {\n"
                    "  }\n"
                    "}\n")
        r = m_pat.scan_vuln_patterns(td)
        kinds = {f["kind"] for f in r["data"]["findings"]}
        self.assertIn("trust_manager_bypass", kinds)

    def test_sql_concat_detected(self):
        import tempfile
        td = tempfile.mkdtemp()
        with open(os.path.join(td, "D.java"), "w") as f:
            f.write("class D {\n"
                    "  Cursor q(String sel){\n"
                    "    String sql = \"SELECT * FROM t WHERE a=\" + sel;\n"
                    "    return db.rawQuery(sql, null);\n"
                    "  }\n"
                    "}\n")
        r = m_pat.scan_vuln_patterns(td)
        kinds = {f["kind"] for f in r["data"]["findings"]}
        self.assertIn("sql_injection", kinds)


class TestSecretsEntropy(unittest.TestCase):
    def test_low_entropy_filtered(self):
        import tempfile
        td = tempfile.mkdtemp()
        with open(os.path.join(td, "S.java"), "w") as f:
            f.write('String secret = "aaaaaaaa";\nString secret2 = "Kx9mQ2vLp7Rw3ZtE";\n')
        r = m_sec.detect_hardcoded_secrets(td)
        vals = [f["value"] for f in r["data"]["findings"]]
        self.assertNotIn("aaaaaaaa", vals)
        self.assertIn("Kx9mQ2vLp7Rw3ZtE", vals)


class TestProviderRows(unittest.TestCase):
    def test_row_parse(self):
        rows = m_probe_module()._parse_rows(
            "Row: 0 id=1, username=admin, password=p\nRow: 1 id=2, username=b, password=q")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["username"], "admin")


def m_probe_module():
    from secdroid.collection import provider_probe
    return provider_probe


class TestFingerprintVersion(unittest.TestCase):
    def test_meta_inf_version_source_recognized(self):
        import tempfile
        import zipfile
        apk = os.path.join(tempfile.mkdtemp(), "t.apk")
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", "<manifest/>")
            zf.writestr("META-INF/com.google.android.material_version", "1.2.0")
        r = m8.fingerprint_apk(apk, scan_strings=False)
        libs = r["data"]["libraries"]
        self.assertTrue(any(l["name"] == "com.google.android.material" and l["version"] == "1.2.0"
                            and l["source"] == "meta_inf" for l in libs), libs)


class TestAbParse(unittest.TestCase):
    def test_unencrypted_ab_parsed(self):
        import io
        import tarfile
        import tempfile
        import zlib
        ab = os.path.join(tempfile.mkdtemp(), "t.ab")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            data = b"hello"
            ti = tarfile.TarInfo("apps/com.t/_data/x.txt")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        payload = zlib.compress(buf.getvalue())
        with open(ab, "wb") as f:
            f.write(b"ANDROID BACKUP\n1\n1\nnone\n" + payload)
        parsed = m_backup._parse_ab(ab)
        self.assertTrue(parsed["valid"])
        self.assertIn("apps/com.t/_data/x.txt", parsed["members"])


class TestTrafficCache(unittest.TestCase):
    def test_incremental_then_full_consistent(self):
        import tempfile

        from secdroid.collection import traffic as t
        path = os.path.join(tempfile.mkdtemp(), "t.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            f.write('{"a":1}\n{"a":2}\n')
        old_path, old_off, old_cache = t._state["_read_path"], t._state["_read_offset"], t._state["_entries_cache"]
        t._state.update({"traffic_file": path, "_read_path": path,
                         "_read_offset": 0, "_entries_cache": []})
        try:
            r1 = t._get_traffic(incremental=True)
            with open(path, "a", encoding="utf-8") as f:
                f.write('{"a":3}\n')
            r2 = t._get_traffic(incremental=True)
            r3 = t._get_traffic(incremental=False)
            self.assertEqual(r1["data"]["count"], 2)
            self.assertEqual(r2["data"]["count"], 1)
            self.assertEqual(r3["data"]["count"], 3)
        finally:
            t._state.update({"_read_path": old_path, "_read_offset": old_off,
                             "_entries_cache": old_cache})


# ===========================================================================
# MASVS 覆盖脊柱（OPTIMIZE_PROMPT_masvs_coverage：T1–T4）
# ===========================================================================
class TestFindingSchemaT2(unittest.TestCase):
    """T2：core/finding.py 统一构造器与 SEV_RANK。"""

    def test_make_finding_fields(self):
        f = make_finding(check="cleartext", severity="high", cwe="CWE-319",
                         masvs_control="MASVS-NETWORK-1", evidence="http://x",
                         suggest_fix="启用 TLS", pkg="com.a", component="c1", name="extra")
        self.assertEqual(f["type"], "cleartext")      # 兼容 orchestrator._dedup 旧去重键
        self.assertEqual(f["check"], "cleartext")
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["cwe"], "CWE-319")
        self.assertEqual(f["masvs_control"], "MASVS-NETWORK-1")
        self.assertEqual(f["component"], "c1")
        self.assertEqual(f["name"], "extra")          # extra 键原样并入
        self.assertEqual(f["pkg"], "com.a")

    def test_invalid_severity_degrades_info(self):
        f = make_finding(check="x", severity="urgent", cwe="", masvs_control="", evidence="e")
        self.assertEqual(f["severity"], "info")

    def test_sev_rank_order(self):
        order = sorted(["low", "critical", "info", "high", "medium"], key=SEV_RANK.get)
        self.assertEqual(order, ["info", "low", "medium", "high", "critical"])


class TestMasvsCoverageT1(unittest.TestCase):
    """T1：data/masvs_controls.yaml + masvs_coverage 矩阵/汇总。"""

    def test_load_controls_schema(self):
        controls, err = m_cov.load_controls()
        self.assertEqual(err, "")
        self.assertGreaterEqual(len(controls), 15)
        for c in controls:
            self.assertTrue(str(c.get("id", "")).startswith("MASVS-"))
            for key in ("title", "category", "base_functions", "severity_weight", "agent_owned"):
                self.assertIn(key, c)
            self.assertIn(int(c["severity_weight"]), (1, 2, 3))
            # T5 落地后：非 agent_owned 控制必须给出 base_functions（无占位空项）
            self.assertTrue(c["agent_owned"] or c["base_functions"],
                            "非 agent_owned 控制必须给出 base_functions: {}".format(c["id"]))

    def test_coverage_matrix_covered_and_uncovered(self):
        r = m_cov.build_coverage_matrix(findings=[
            {"severity": "high", "cwe": "CWE-319",
             "masvs_control": "MASVS-NETWORK-1", "type": "cleartext"},
        ])
        self.assertTrue(r["success"], r.get("error"))
        m = r["data"]
        self.assertTrue(m["V5"]["MASVS-NETWORK-1"]["covered"])
        self.assertEqual(len(m["V5"]["MASVS-NETWORK-1"]["findings"]), 1)
        self.assertIn("MASVS-STORAGE-1", m["uncovered"])
        self.assertTrue(all(str(x).startswith("MASVS-") for x in m["uncovered"]))

    def test_coverage_summary(self):
        r = m_cov.build_coverage_matrix(
            findings=[{"severity": "high", "masvs_control": "MASVS-NETWORK-1"}])
        self.assertTrue(r["success"])
        s = m_cov.coverage_summary(r["data"])
        self.assertTrue(s["success"], s.get("error"))
        self.assertGreater(s["data"]["coverage_rate"], 0)
        self.assertLessEqual(s["data"]["coverage_rate"], 1)
        self.assertEqual(s["data"]["agent_owned_pending"], ["MASVS-ARCHITECTURE-1"])
        self.assertNotIn("MASVS-ARCHITECTURE-1", s["data"]["uncovered"])
        self.assertEqual(s["data"]["control_total"],
                         s["data"]["covered_total"] + len(s["data"]["uncovered"])
                         + len(s["data"]["agent_owned_pending"]))

    def test_missing_args_honest_fail(self):
        r = m_cov.build_coverage_matrix()
        self.assertFalse(r["success"])
        self.assertTrue(r["error"])

    def test_pkg_filter(self):
        fs = [{"masvs_control": "MASVS-NETWORK-1", "pkg": "com.a"},
              {"masvs_control": "MASVS-CRYPTO-1", "pkg": "com.b"}]
        r = m_cov.build_coverage_matrix(findings=fs, pkg="com.a")
        self.assertTrue(r["success"], r.get("error"))
        self.assertTrue(r["data"]["V5"]["MASVS-NETWORK-1"]["covered"])
        self.assertFalse(r["data"]["V3"]["MASVS-CRYPTO-1"]["covered"])
        r2 = m_cov.build_coverage_matrix(findings=fs, pkg="com.none")
        self.assertFalse(r2["success"])
        self.assertIn("com.none", r2["error"])

    def test_top_level_exports(self):
        for fn in (A.build_coverage_matrix, A.coverage_summary,
                   A.scan_directory, A.load_control_weights):
            self.assertTrue(callable(fn))


class TestDetectFindingsT2(unittest.TestCase):
    """T2 验收：各检测模块 finding 统一带 severity/cwe/masvs_control。"""

    _REQUIRED = ("severity", "cwe", "masvs_control")

    def _assert_schema(self, findings, allow_empty=False):
        if not allow_empty:
            self.assertTrue(findings, "应产出至少一条 finding")
        for f in findings:
            for key in self._REQUIRED:
                self.assertIn(key, f, f"finding 缺少 {key}: {f}")
            self.assertIn(f["severity"], SEV_RANK)

    def test_storage_findings(self):
        from secdroid.detection import storage as m10
        r = m10.detect_insecure_storage(files=[{
            "path": "shared_prefs/prefs.xml",
            "content": '<string name="password">hunter2</string>'}])
        self.assertTrue(r["success"], r.get("error"))
        self._assert_schema(r["data"]["findings"])
        for f in r["data"]["findings"]:
            self.assertTrue(f["masvs_control"].startswith("MASVS-STORAGE-"))

    def test_crypto_findings(self):
        import tempfile

        from secdroid.detection import crypto as m13
        src = tempfile.mkdtemp()
        with open(os.path.join(src, "Crypto.java"), "w", encoding="utf-8") as fh:
            fh.write('Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
                     'SecretKeySpec k = new SecretKeySpec("0123456789abcdef".getBytes(), "AES");\n'
                     'MessageDigest md = MessageDigest.getInstance("MD5");\n')
        r = m13.detect_crypto_misuse(sources_dir=src)
        self.assertTrue(r["success"], r.get("error"))
        self._assert_schema(r["data"]["findings"])
        controls = {f["masvs_control"] for f in r["data"]["findings"]}
        self.assertTrue(controls & {"MASVS-CRYPTO-1", "MASVS-CRYPTO-2"})

    def test_cleartext_findings(self):
        from secdroid.detection import network as m12
        mf = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="c.c">'
              '<application android:usesCleartextTraffic="true"/></manifest>')
        r = m12.detect_cleartext(manifest_text=mf)
        self.assertTrue(r["success"], r.get("error"))
        self._assert_schema(r["data"]["findings"])
        for f in r["data"]["findings"]:
            self.assertEqual(f["masvs_control"], "MASVS-NETWORK-1")

    def test_webview_findings(self):
        import tempfile

        from secdroid.detection import webview as m11
        src = tempfile.mkdtemp()
        with open(os.path.join(src, "Main.java"), "w", encoding="utf-8") as fh:
            fh.write("webView.addJavascriptInterface(new Obj(), \"bridge\");\n"
                     "webView.getSettings().setJavaScriptEnabled(true);\n")
        r = m11.detect_webview_issues(sources_dir=src)
        self.assertTrue(r["success"], r.get("error"))
        self._assert_schema(r["data"]["findings"])
        for f in r["data"]["findings"]:
            self.assertEqual(f["masvs_control"], "MASVS-PLATFORM-3")

    def test_webview_deep_audit_ssl_entries_annotated(self):
        import tempfile

        from secdroid.detection import webview as m11
        src = tempfile.mkdtemp()
        with open(os.path.join(src, "SSL.java"), "w", encoding="utf-8") as fh:
            fh.write("public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) {\n"
                     "    h.proceed();\n"
                     "}\n")
        r = m11.webview_deep_audit(sources_dir=src, gen_poc=False)
        self.assertTrue(r["success"], r.get("error"))
        hits = r["data"]["ssl_error_proceed"]
        self.assertTrue(hits, "应命中 onReceivedSslError+proceed")
        for h in hits:
            self._assert_schema([h])
            self.assertEqual(h["masvs_control"], "MASVS-NETWORK-2")
            self.assertIn("file", h)      # 旧键不破坏
            self.assertIn("snippet", h)

    def test_overprivilege_findings(self):
        from secdroid.detection import privacy as m14
        mf = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="p.p">'
              '<uses-permission android:name="android.permission.READ_SMS"/>'
              '<uses-permission android:name="android.permission.CAMERA"/>'
              '<uses-permission android:name="android.permission.RECORD_AUDIO"/>'
              '<application/></manifest>')
        r = m14.detect_overprivilege(manifest_text=mf)
        self.assertTrue(r["success"], r.get("error"))
        self._assert_schema(r["data"]["findings"])
        for f in r["data"]["findings"]:
            self.assertEqual(f["masvs_control"], "MASVS-CODE-2")

    def test_manifest_findings_schema(self):
        r = m9.analyze_exported(manifest_text=MANIFEST)
        self.assertTrue(r["success"], r.get("error"))
        self._assert_schema(r["data"]["findings"])
        self.assertTrue(r["data"]["exported"])
        for f in r["data"]["findings"]:
            self.assertIn(f["masvs_control"], ("MASVS-PLATFORM-1", "MASVS-PLATFORM-2"))
            self.assertIn("name", f)      # 旧键保留

    def test_manifest_baseline_checks_annotated(self):
        r = m9.manifest_baseline(manifest_text=MANIFEST)
        self.assertTrue(r["success"], r.get("error"))
        checks = {c["check"]: c for c in r["data"]["checks"]}
        self.assertIn("allow_backup", checks)
        self.assertEqual(checks["allow_backup"]["masvs_control"], "MASVS-STORAGE-2")
        self.assertTrue(checks["allow_backup"]["cwe"])
        self.assertIn("network_security_config", checks)
        self.assertTrue(checks["network_security_config"]["cwe"])

    def test_broadcast_and_provider_findings_schema(self):
        mf = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="b.b">'
              '<application>'
              '<receiver android:name=".R" android:exported="true"/>'
              '<provider android:name=".P" android:exported="true" android:authorities="b.b.p"/>'
              '</application></manifest>')
        br = m9.find_broadcast_risk(manifest_text=mf)
        self.assertTrue(br["success"], br.get("error"))
        self._assert_schema(br["data"]["broadcast_exposed"])
        for f in br["data"]["broadcast_exposed"]:
            self.assertEqual(f["masvs_control"], "MASVS-PLATFORM-1")
            self.assertIn("name", f)
        pt = m9.find_provider_traversal(manifest_text=mf)
        self.assertTrue(pt["success"], pt.get("error"))
        for rp in pt["data"]["risky_providers"]:
            self._assert_schema([rp])
            self.assertEqual(rp["masvs_control"], "MASVS-PLATFORM-2")


class TestIntegrityHashesT3(unittest.TestCase):
    """T3：config.file_hashes + install_apk / decompile_raw 自动附证。"""

    def test_file_hashes_matches_hashlib(self):
        import hashlib
        import tempfile
        d = tempfile.mkdtemp()
        p = os.path.join(d, "sample.bin")
        blob = b"secdroid-t3-sample-bytes"
        with open(p, "wb") as f:
            f.write(blob)
        h = config.file_hashes(p)
        self.assertEqual(h["md5"], hashlib.md5(blob).hexdigest())
        self.assertEqual(h["sha256"], hashlib.sha256(blob).hexdigest())
        self.assertEqual(h["size"], len(blob))

    def test_file_hashes_missing_file_raises(self):
        with self.assertRaises(OSError):
            config.file_hashes(os.path.join(os.getcwd(), "__missing__.apk"))

    def test_decompile_raw_attaches_hashes(self):
        import tempfile
        d = tempfile.mkdtemp()
        apk = os.path.join(d, "fake.apk")
        blob = b"not-a-real-zip-but-a-file"
        with open(apk, "wb") as f:
            f.write(blob)
        # 锚点说明：_decompile_raw 的实现在 detection/static_decompile.py，
        # 它调用的是该模块自己的 _decompile_single。原实现在同文件，故替换
        # `static._decompile_single` 有效；拆分后须替换到实现所在模块。
        from secdroid.detection import static_decompile

        orig = static_decompile._decompile_single
        static_decompile._decompile_single = lambda *a, **k: {
            "success": True, "data": {"manifest_xml": MANIFEST, "code_dir": d}, "error": ""}
        try:
            r = m8.decompile_raw(apk, output_dir=os.path.join(d, "out"))
        finally:
            static_decompile._decompile_single = orig
        self.assertTrue(r["success"], r.get("error"))
        data = r["data"]
        self.assertEqual(data["apk_sha256"], hashlib.sha256(blob).hexdigest())
        self.assertEqual(data["apk_md5"], hashlib.md5(blob).hexdigest())
        self.assertEqual(data["apk_size"], len(blob))

    def test_install_apk_attaches_hashes(self):
        import tempfile

        import secdroid.device.lifecycle as m1
        d = tempfile.mkdtemp()
        apk = os.path.join(d, "fake.apk")
        blob = b"PK\x03\x04fake-installed-apk"
        with open(apk, "wb") as f:
            f.write(blob)
        state = {"pm_calls": 0}

        def fake_shell(cmd, *args, **kwargs):
            if str(cmd).startswith("pm list packages"):
                state["pm_calls"] += 1
                out = "" if state["pm_calls"] == 1 else "package:com.fake.app\n"
                return 0, out, ""
            if "resolve-activity" in str(cmd):
                return 0, "com.fake.app/.MainActivity\n", ""
            return 0, "", ""

        def fake_host_cmd(args, timeout=None, serial=None):
            return 0, "Success", ""

        orig_shell, orig_host = m1.adb.shell, m1.adb.host_cmd
        m1.adb.shell, m1.adb.host_cmd = fake_shell, fake_host_cmd
        try:
            r = m1.install_apk(apk_path=apk, package_name="", grant_permissions=False,
                               reset_data=False, timeout=5)
        finally:
            m1.adb.shell, m1.adb.host_cmd = orig_shell, orig_host
        self.assertTrue(r["success"], r.get("error"))
        data = r["data"]
        self.assertEqual(data["package_name"], "com.fake.app")
        self.assertEqual(data["apk_md5"], hashlib.md5(blob).hexdigest())
        self.assertEqual(data["apk_sha256"], hashlib.sha256(blob).hexdigest())
        self.assertEqual(data["apk_size"], len(blob))


# T4 批量分诊用的两份对照 manifest：高危包(高+中) vs 低危包(仅低)，权重>=1 时分数必分先后
MANIFEST_HI = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.hi">'
               '<application android:allowBackup="true" android:debuggable="true">'
               '<activity android:name=".Main" android:exported="true"/>'
               '</application></manifest>')
MANIFEST_LO = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.lo">'
               '<application>'
               '<activity android:name=".Main" android:exported="false"/>'
               '</application></manifest>')


class TestBatchTriageT4(unittest.TestCase):
    """T4：batch_triage.scan_directory 聚合与 risk_score 降序。"""

    @staticmethod
    def _make_apks():
        import zipfile
        d = tempfile.mkdtemp()
        for name in ("high.apk", "low.apk"):
            with zipfile.ZipFile(os.path.join(d, name), "w") as zf:
                zf.writestr("AndroidManifest.xml", "<x/>")
        return d

    @staticmethod
    def _patch(fakes):
        orig = {}
        for mod, attr, fn in fakes:
            orig[(mod, attr)] = getattr(mod, attr)
            setattr(mod, attr, fn)
        return orig

    @staticmethod
    def _restore(orig):
        for (mod, attr), fn in orig.items():
            setattr(mod, attr, fn)

    def test_invalid_dir_honest_fail(self):
        r = m_bt.scan_directory(os.path.join(tempfile.mkdtemp(), "nope"))
        self.assertFalse(r["success"])
        self.assertTrue(r["error"])

    def test_dir_without_apks_fail(self):
        r = m_bt.scan_directory(tempfile.mkdtemp())
        self.assertFalse(r["success"])

    def test_risk_score_formula(self):
        weights = {"MASVS-AUTH-1": 2}
        hits = [{"control": "MASVS-AUTH-1", "severity": "high"},
                {"control": "MASVS-AUTH-1", "severity": "info"},
                {"control": "MASVS-AUTH-1", "severity": "bogus"}]
        # 3*2 + 0*2 + 0*2（非法 severity 按 info=0 计，不白给分）
        self.assertEqual(m_bt.risk_score(hits, weights), 6)

    def test_scan_directory_sorted_high_first(self):
        d = self._make_apks()

        def fake_fp(apk_path, scan_strings=True, **_kw):
            fw = {"flutter": True} if "high" in os.path.basename(apk_path) else {}
            return {"success": True, "data": {"framework": fw}, "error": ""}

        def fake_gm(pkg=None):
            txt = MANIFEST_HI if "high" in os.path.basename(pkg or "") else MANIFEST_LO
            return {"success": True, "data": {"manifest_text": txt, "source": "test"}, "error": ""}

        orig = self._patch([(m_bt, "_fingerprint_apk", fake_fp), (m9, "get_manifest", fake_gm)])
        try:
            r = m_bt.scan_directory(d)
        finally:
            self._restore(orig)
        self.assertTrue(r["success"], r.get("error"))
        data = r["data"]
        self.assertEqual(data["count"], 2)
        results = data["results"]
        scores = [e["risk_score"] for e in results]
        self.assertEqual(scores, sorted(scores, reverse=True), "必须按 risk_score 降序")
        top = results[0]
        self.assertEqual(top["apk"], "high.apk")
        self.assertEqual(top["pkg"], "com.hi")
        self.assertEqual(top["worst_severity"], "high")
        self.assertEqual(top["framework"], ["flutter"])
        self.assertEqual(len(top["apk_sha256"]), 64)
        self.assertGreater(top["apk_size"], 0)
        self.assertEqual(results[1]["apk"], "low.apk")
        self.assertEqual(results[1]["worst_severity"], "low")
        self.assertEqual(results[1]["pkg"], "com.lo")
        for entry in results:
            for hit in entry["hits"]:
                self.assertIn("control", hit)
                self.assertIn("severity", hit)


class TestCoverageIntegrationT1(unittest.TestCase):
    """T1 集成验收：plan_target / audit_apk 返回体含 coverage_matrix。"""

    @staticmethod
    def _sources_dir():
        src = tempfile.mkdtemp()
        with open(os.path.join(src, "Main.java"), "w", encoding="utf-8") as fh:
            fh.write("webView.addJavascriptInterface(new Obj(), \"bridge\");\n"
                     "Cipher c = Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n"
                     "vc.setHostnameVerifier((h, s) -> true);\n")
        return src

    def test_plan_target_returns_coverage_matrix(self):
        r = orch.plan_target("nonexistent.apk", manifest_text=MANIFEST,
                             sources_dir=self._sources_dir())
        self.assertTrue(r["success"], r.get("error"))
        data = r["data"]
        self.assertIn("coverage_matrix", data)
        matrix = data["coverage_matrix"]
        self.assertIn("uncovered", matrix)
        self.assertTrue(matrix["V6"]["MASVS-PLATFORM-1"]["covered"], "导出组件应覆盖 PLATFORM-1")
        self.assertTrue(matrix["V6"]["MASVS-PLATFORM-4"]["covered"], "deeplink 应覆盖 PLATFORM-4")
        self.assertTrue(matrix["V6"]["MASVS-PLATFORM-3"]["covered"], "WebView 应覆盖 PLATFORM-3")
        self.assertTrue(any(n["covered"] for n in matrix["V3"].values()), "弱算法应覆盖 V3")
        for f in data["findings"]:
            if f.get("type") == "attack_path":
                continue  # ai_triage 攻击链聚合产物（非检测模块 finding，T2 不覆盖）
            self.assertIn("cwe", f, f"orchestrator finding 缺 cwe: {f}")
            self.assertIn("masvs_control", f)

    def test_audit_apk_returns_coverage_matrix(self):
        r = orch.audit_apk(os.path.join(tempfile.mkdtemp(), "missing.apk"))
        self.assertTrue(r["success"], r.get("error"))
        self.assertIn("coverage_matrix", r["data"])
        self.assertIn("uncovered", r["data"]["coverage_matrix"])


class TestBatchAuditTriageIntegrationT4(unittest.TestCase):
    """T4 集成：batch_audit options.triage=True 前置分诊；默认不改变返回形状。"""

    def test_triage_option_additive(self):
        d = TestBatchTriageT4._make_apks()

        def fake_fp(apk_path, scan_strings=True, **_kw):
            fw = {"flutter": True} if "high" in os.path.basename(apk_path) else {}
            return {"success": True, "data": {"framework": fw}, "error": ""}

        def fake_gm(pkg=None):
            txt = MANIFEST_HI if "high" in os.path.basename(pkg or "") else MANIFEST_LO
            return {"success": True, "data": {"manifest_text": txt, "source": "test"}, "error": ""}

        def fake_dec(*_a, **_k):
            return {"success": False, "data": None, "error": "decompile disabled in test"}

        orig = TestBatchTriageT4._patch([
            (m_bt, "_fingerprint_apk", fake_fp),
            (m9, "get_manifest", fake_gm),
            (m8, "decompile_raw", fake_dec),
        ])
        try:
            r1 = orch.batch_audit(d, {"triage": True})
            r2 = orch.batch_audit(d)
        finally:
            TestBatchTriageT4._restore(orig)
        self.assertTrue(r1["success"], r1.get("error"))
        self.assertIn("triage", r1["data"])
        triage = r1["data"]["triage"]
        self.assertEqual(triage["count"], 2)
        self.assertEqual(triage["results"][0]["apk"], "high.apk")
        self.assertNotIn("triage_error", r1["data"])
        self.assertTrue(r2["success"], r2.get("error"))
        self.assertNotIn("triage", r2["data"], "默认调用不得改变返回形状")


class TestIntelligenceRoutes(unittest.TestCase):
    """§4：新能力同时暴露在 server 路由（三字段齐全）。"""

    def test_routes_registered(self):
        paths = {getattr(route, "path", "") for route in server_app.app.routes}
        for _x in server_app.app.routes:  # S5: FastAPI>=0.139 _IncludedRouter
            paths |= {getattr(_y, "path", "") for _y in
                      getattr(getattr(_x, "original_router", None), "routes", []) or []}
        self.assertIn("/intelligence/coverage", paths)
        self.assertIn("/intelligence/batch_triage", paths)

    def test_coverage_route(self):
        out = server_app.coverage({"findings": [
            {"severity": "high", "masvs_control": "MASVS-NETWORK-1"}]})
        self.assertTrue(out["success"], out.get("error"))
        self.assertIn("V5", out["data"])

    def test_coverage_route_missing_params(self):
        out = server_app.coverage({})
        self.assertFalse(out["success"])
        self.assertTrue(out["error"])
        self.assertEqual(set(out.keys()), {"success", "data", "error"})

    def test_batch_triage_route(self):
        out = server_app.batch_triage({"apk_dir": os.path.join(tempfile.mkdtemp(), "__no_such_dir__")})
        self.assertFalse(out["success"])
        self.assertEqual(set(out.keys()), {"success", "data", "error"})


# ---------------------------------------------------------------------------
# T5：MASVS 补齐检查 + 自定义规则引擎
# ---------------------------------------------------------------------------
class TestMasvsChecksT5(unittest.TestCase):
    """T5：masvs_checks 四类补齐检查（机械命中 + 证据 file:line + 控制映射）。"""

    def _kinds(self, data):
        return {f["evidence"]["kind"] for f in data["findings"]}

    def test_ui_privacy_sources_dir(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "Main.java"), "w", encoding="utf-8") as fh:
            fh.write("public class Main extends Activity {\n"
                     "  void m() { setContentView(R.layout.x); }\n"
                     "}\n")
        with open(os.path.join(d, "AidService.java"), "w", encoding="utf-8") as fh:
            fh.write("public class AidService extends Service {\n"
                     "  void x() { ClipboardManager cm = getCm(); cm.setPrimaryClip(c); }\n"
                     "}\n")
        with open(os.path.join(d, "layout.xml"), "w", encoding="utf-8") as fh:
            fh.write('<EditText android:inputType="textAutoComplete"/>\n')
        r = m_chk.detect_ui_privacy(sources_dir=d)
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(self._kinds(r["data"]),
                         {"flag_secure_missing", "clipboard_usage", "keyboard_cache_inputtype"})
        by_kind = {f["evidence"]["kind"]: f for f in r["data"]["findings"]}
        self.assertEqual(by_kind["clipboard_usage"]["masvs_control"], "MASVS-STORAGE-4")
        self.assertEqual(by_kind["flag_secure_missing"]["masvs_control"], "MASVS-STORAGE-5")
        self.assertEqual(by_kind["keyboard_cache_inputtype"]["masvs_control"], "MASVS-STORAGE-5")
        self.assertIn("Main.java", " ".join(by_kind["flag_secure_missing"]["evidence"]["locations"]))
        # 带 FLAG_SECURE 的界面文件不告警
        with open(os.path.join(d, "Safe.java"), "w", encoding="utf-8") as fh:
            fh.write("class Safe extends Activity {\n"
                     "  void m() { setContentView(1); getWindow().setFlags(FLAG_SECURE, FLAG_SECURE); }\n"
                     "}\n")
        r2 = m_chk.detect_ui_privacy(sources_dir=d)
        self.assertNotIn("Safe.java", " ".join(
            next(f for f in r2["data"]["findings"]
                 if f["evidence"]["kind"] == "flag_secure_missing")["evidence"]["locations"]))

    def test_ui_privacy_files_injection(self):
        r = m_chk.detect_ui_privacy(files=[
            {"path": "A.java", "content": "void f(){ ClipboardManager c; c.setPrimaryClip(x); }"},
        ])
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(r["data"]["count"], 1)
        self.assertEqual(r["data"]["findings"][0]["evidence"]["kind"], "clipboard_usage")

    def test_ui_privacy_missing_params(self):
        r = m_chk.detect_ui_privacy()
        self.assertFalse(r["success"])
        self.assertEqual(set(r.keys()), {"success", "data", "error"})

    def test_log_leaks_sensitive_vs_noise(self):
        r = m_chk.detect_log_leaks(files=[
            {"path": "A.java", "content": "void f() {\n  Log.d(TAG, \"token=\" + token);\n}\n"},
            {"path": "B.java", "content": "void g() {\n  Log.d(TAG, \"hello\");\n}\n"},
        ])
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(r["data"]["count"], 1)
        f = r["data"]["findings"][0]
        self.assertEqual(f["evidence"]["kind"], "sensitive_log")
        self.assertEqual(f["evidence"]["locations"], ["A.java:2"])
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["cwe"], "CWE-532")
        self.assertEqual(f["masvs_control"], "MASVS-STORAGE-3")

    def test_log_leaks_system_out_with_secret(self):
        r = m_chk.detect_log_leaks(files=[
            {"path": "C.java", "content": "System.out.println(\"password=\" + password);"},
        ])
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(r["data"]["count"], 1)

    def test_code_injection_kinds_and_controls(self):
        r = m_chk.detect_code_injection(files=[
            {"path": "R.java", "content": "void f() {\n  Runtime.getRuntime().exec(cmd);\n}\n"},
            {"path": "W.java", "content": "wv.evaluateJavascript(js, null);\n"
                                           "wv.loadUrl(\"javascript:alert(1)\");\n"},
            {"path": "P.java", "content": "public class P extends PreferenceActivity {}\n"},
            {"path": "I.java", "content": "void go() { startActivity(new Intent(this, Target.class)); }\n"},
            {"path": "J.java", "content": "sendBroadcast(new Intent(\"act\"));\n"},
        ])
        self.assertTrue(r["success"], r.get("error"))
        by_kind = {f["evidence"]["kind"]: f for f in r["data"]["findings"]}
        self.assertEqual(set(by_kind),
                         {"runtime_exec", "js_dynamic_eval", "fragment_injection", "implicit_intent"})
        self.assertEqual(by_kind["runtime_exec"]["severity"], "high")
        self.assertEqual(by_kind["runtime_exec"]["cwe"], "CWE-78")
        self.assertEqual(by_kind["runtime_exec"]["masvs_control"], "MASVS-CODE-1")
        self.assertEqual(by_kind["js_dynamic_eval"]["masvs_control"], "MASVS-CODE-1")
        self.assertEqual(by_kind["fragment_injection"]["masvs_control"], "MASVS-CODE-1")
        self.assertEqual(by_kind["implicit_intent"]["severity"], "medium")
        self.assertEqual(by_kind["implicit_intent"]["cwe"], "CWE-927")
        self.assertEqual(by_kind["implicit_intent"]["masvs_control"], "MASVS-PLATFORM-4")
        self.assertEqual(by_kind["implicit_intent"]["evidence"]["locations"], ["J.java:1"])
        self.assertNotIn("I.java:1", by_kind["implicit_intent"]["evidence"]["locations"],
                         "显式 Intent(new Intent(a, X.class)) 不应误报隐式发送")

    def test_network_security_all_kinds(self):
        r = m_chk.detect_network_security(files=[
            {"path": "N.java", "content": "SSLCertificateSocketFactory.getInsecure(ctx, 0);"},
            {"path": "H.java", "content": "verifier = HttpsURLConnection.getDefaultHostnameVerifier();"
                                           " // ALLOW_ALL_HOSTNAME_VERIFIER"},
            {"path": "S.java", "content": "public void onReceivedSslError(WebView v, SslErrorHandler h,"
                                           " SslError e) {\n  h.proceed();\n}\n"},
            {"path": "C.java", "content": "SSLContext ctx = SSLContext.getInstance(\"TLS\");\n"},
        ])
        self.assertTrue(r["success"], r.get("error"))
        by_kind = {f["evidence"]["kind"]: f for f in r["data"]["findings"]}
        self.assertEqual(set(by_kind),
                         {"ssl_get_insecure", "hostname_verifier_open",
                          "ssl_error_proceed", "provider_installer_absent"})
        self.assertEqual(by_kind["ssl_get_insecure"]["masvs_control"], "MASVS-NETWORK-2")
        self.assertEqual(by_kind["ssl_error_proceed"]["severity"], "high")
        self.assertEqual(by_kind["provider_installer_absent"]["severity"], "info")
        self.assertEqual(by_kind["provider_installer_absent"]["masvs_control"], "MASVS-NETWORK-1")

    def test_network_security_provider_present_no_info(self):
        r = m_chk.detect_network_security(files=[
            {"path": "C.java", "content": "SSLContext.getInstance(\"TLS\");\n"
                                           "ProviderInstaller.installIfNeeded(ctx);\n"},
        ])
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(r["data"]["count"], 0)

    def test_checks_top_level_exports(self):
        for name in ("detect_ui_privacy", "detect_log_leaks",
                     "detect_code_injection", "detect_network_security", "run_custom_rules"):
            self.assertTrue(callable(getattr(A, name)), "secdroid 顶层缺少导出: " + name)


class TestCustomRulesT5(unittest.TestCase):
    """T5：CustomRuleEngine + run_custom_rules（规则校验 / 命中 / 三字段纪律）。"""

    def _dir_with(self, content, name="T.java"):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
            fh.write(content)
        return d

    def test_inline_rule_hit(self):
        d = self._dir_with("class T {\n  void f() { eval(x); }\n}\n")
        r = m_cr.run_custom_rules(
            rules=[{"id": "R1", "pattern": r"eval\s*\(", "severity": "high",
                    "masvs_control": "MASVS-CODE-1", "cwe": "CWE-95"}],
            sources_dir=d)
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(r["data"]["count"], 1)
        self.assertEqual(r["data"]["rules_loaded"], 1)
        f = r["data"]["findings"][0]
        self.assertEqual(f["type"], "custom_rule")
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["cwe"], "CWE-95")
        self.assertEqual(f["masvs_control"], "MASVS-CODE-1")
        self.assertEqual(f["evidence"]["rule"], "R1")
        self.assertEqual(f["evidence"]["locations"], ["T.java:2"])
        self.assertIn("eval", f["evidence"]["matched"])

    def test_rules_file_and_glob(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "a.java"), "w", encoding="utf-8") as fh:
            fh.write("evilCall();\n")
        with open(os.path.join(d, "a.js"), "w", encoding="utf-8") as fh:
            fh.write("evilCall();\n")
        rf = os.path.join(d, "rules.json")
        with open(rf, "w", encoding="utf-8") as fh:
            json.dump([{"id": "G1", "pattern": "evilCall", "severity": "medium",
                        "file_glob": "*.java", "masvs_control": "MASVS-CODE-1"}], fh)
        r = m_cr.run_custom_rules(rules_file=rf, sources_dir=d)
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(r["data"]["count"], 1)
        self.assertEqual(r["data"]["findings"][0]["evidence"]["locations"], ["a.java:1"])

    def test_scan_directory_recursive_flag(self):
        d = tempfile.mkdtemp()
        sub = os.path.join(d, "sub")
        os.makedirs(sub)
        with open(os.path.join(sub, "b.java"), "w", encoding="utf-8") as fh:
            fh.write("evilCall();\n")
        rules = [{"id": "R", "pattern": "evilCall", "severity": "low"}]
        r1 = m_cr.run_custom_rules(rules=rules, sources_dir=d, recursive=False)
        r2 = m_cr.run_custom_rules(rules=rules, sources_dir=d, recursive=True)
        self.assertTrue(r1["success"] and r2["success"])
        self.assertEqual(r1["data"]["count"], 0)
        self.assertEqual(r2["data"]["count"], 1)

    def test_invalid_rules_fail_fast(self):
        d = self._dir_with("x")
        cases = [
            {},                                        # 无规则
            {"rules": [{"id": "A", "pattern": "x"}]},  # 缺 severity
            {"rules": [{"id": "A", "pattern": "x", "severity": "very-high"}]},  # 非法 severity
            {"rules": [{"id": "A", "pattern": "(", "severity": "high"}]},       # 非法正则
            {"rules": "not-a-list"},                    # 非列表
        ]
        for kw in cases:
            r = m_cr.run_custom_rules(sources_dir=d, **kw)
            self.assertFalse(r["success"], f"应 fail: {kw}")
            self.assertTrue(r["error"])
            self.assertEqual(set(r.keys()), {"success", "data", "error"})

    def test_missing_sources_dir_fails(self):
        r = m_cr.run_custom_rules(rules=[{"id": "A", "pattern": "x", "severity": "low"}])
        self.assertFalse(r["success"])
        self.assertIn("sources_dir", r["error"])

    def test_bad_rules_file_fails(self):
        d = tempfile.mkdtemp()
        miss = os.path.join(d, "nope.json")
        r = m_cr.run_custom_rules(rules_file=miss, sources_dir=d)
        self.assertFalse(r["success"])
        self.assertIn("不存在", r["error"])
        bad = os.path.join(d, "bad.json")
        with open(bad, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        r2 = m_cr.run_custom_rules(rules_file=bad, sources_dir=d)
        self.assertFalse(r2["success"])
        self.assertIn("JSON", r2["error"])

    def test_engine_reuse_scan_file(self):
        engine = m_cr.CustomRuleEngine.from_rules(
            [{"id": "E1", "pattern": "pwn", "severity": "critical"}])
        f = os.path.join(tempfile.mkdtemp(), "x.smali")
        with open(f, "w", encoding="utf-8") as fh:
            fh.write("invoke pwn\n")
        hits = engine.scan_file(f)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "critical")
        self.assertEqual(hits[0]["evidence"]["rule"], "E1")


class TestT5Routes(unittest.TestCase):
    """T5：server 路由注册 + 调用（三字段）。"""

    def test_routes_registered(self):
        paths = {getattr(route, "path", "") for route in server_app.app.routes}
        for _x in server_app.app.routes:  # S5: FastAPI>=0.139 _IncludedRouter
            paths |= {getattr(_y, "path", "") for _y in
                      getattr(getattr(_x, "original_router", None), "routes", []) or []}
        for p in ("/detect/ui_privacy", "/detect/log_leaks",
                  "/detect/code_injection", "/detect/network_security",
                  "/intelligence/custom_rules"):
            self.assertIn(p, paths)

    def test_ui_privacy_route(self):
        out = server_app.ui_privacy({"files": [{"path": "A.java",
                                                "content": "ClipboardManager c; c.setPrimaryClip(x);"}]})
        self.assertTrue(out["success"], out.get("error"))
        self.assertEqual(out["data"]["count"], 1)

    def test_custom_rules_route_missing_rules(self):
        out = server_app.custom_rules({"sources_dir": tempfile.mkdtemp()})
        self.assertFalse(out["success"])
        self.assertTrue(out["error"])
        self.assertEqual(set(out.keys()), {"success", "data", "error"})


class TestT5CoverageIntegration(unittest.TestCase):
    """T5 检查产物能被 T1 覆盖矩阵正确对齐。"""

    def test_t5_findings_cover_controls(self):
        r = m_chk.detect_log_leaks(files=[{"path": "A.java",
                                           "content": "Log.d(TAG, \"password=\" + password);"}])
        self.assertTrue(r["success"], r.get("error"))
        cov = m_cov.build_coverage_matrix(findings=r["data"]["findings"])
        self.assertTrue(cov["success"], cov.get("error"))
        m = cov["data"]
        self.assertTrue(m["V2"]["MASVS-STORAGE-3"]["covered"])
        self.assertTrue(m["V2"]["MASVS-STORAGE-3"]["findings"],
                        "覆盖要带真实命中，不能只是标记")


if __name__ == "__main__":
    unittest.main(verbosity=2)
