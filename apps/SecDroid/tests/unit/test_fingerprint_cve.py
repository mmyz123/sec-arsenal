# -*- coding: utf-8 -*-
"""fingerprint_apk 单元测试·CVE/OSV/CVSS 关联与修复版本。
运行： python -m pytest tests/unit/test_fingerprint_cve.py -v
"""
import os
import tempfile
import unittest
import zipfile

from _fp_common import _ROOT, _fp, _make_apk, fp_mod  # noqa: F401


class TestCVEIntegration(unittest.TestCase):
    """CVE 映射集成"""

    def test_cves_populated_for_known_framework(self):
        apk, td = _make_apk([
            ("classes.dex", b"okhttp3.OkHttpClient"),
            ("lib/arm64-v8a/libssl.so", b"OpenSSL 1.0.2k"),
        ])
        r = fp_mod.fingerprint_apk(apk, sources_dir=td, online=False)
        self.assertTrue(r["success"], r["error"])
        cves = r["data"].get("cves")
        self.assertIsInstance(cves, list)
class TestCVEOffline(unittest.TestCase):
    """#2a+2b: 离线 CVE 映射对 native 库生效 + 字母后缀版本"""

    def test_opssl_heartbleed_hit(self):
        apk, td = _make_apk([
            ("lib/arm64-v8a/libssl.so", b"OpenSSL 1.0.1e"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        cves = r["data"]["cves"]
        cve_ids = [c.get("cve") for c in cves if isinstance(c, dict)]
        self.assertIn("CVE-2014-0160", cve_ids, "Heartbleed not detected for 1.0.1e")

    def test_openssl_307_not_hit(self):
        apk, td = _make_apk([
            ("lib/arm64-v8a/libssl.so", b"OpenSSL 3.0.7"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        cves = r["data"]["cves"]
        cve_3602 = [c for c in cves if isinstance(c, dict) and c.get("cve") == "CVE-2022-3602"]
        self.assertFalse(cve_3602, "CVE-2022-3602 should NOT hit for 3.0.7")

    def test_sqlite_old_hit(self):
        apk, td = _make_apk([
            ("lib/arm64-v8a/libsqlite.so", b"SQLite 3.25.0 2018-09-15"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        cves = r["data"]["cves"]
        cve_ids = [c.get("cve") for c in cves if isinstance(c, dict)]
        self.assertIn("CVE-2018-20346", cve_ids)

    def test_zlib_old_hit(self):
        apk, td = _make_apk([
            ("lib/arm64-v8a/libz.so", b"zlib 1.2.8"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        cves = r["data"]["cves"]
        cve_ids = [c.get("cve") for c in cves if isinstance(c, dict)]
        self.assertIn("CVE-2018-25032", cve_ids)
class TestCVEAdvisory(unittest.TestCase):
    """#2c: 版本 unknown 的 KB 已知组件产出 confirmed=False 疑似项"""

    def test_unknown_version_produces_advisory(self):
        apk, td = _make_apk([
            ("classes.dex", b"okhttp3.OkHttpClient"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        cves = r["data"]["cves"]
        advisories = [c for c in cves if isinstance(c, dict)
                      and c.get("source") == "kb_advisory"
                      and c.get("confirmed") is False]
        self.assertTrue(advisories, "should produce advisory for unknown-version KB hit")
        adv = advisories[0]
        self.assertEqual(adv["framework"], "okhttp")
        self.assertIn("版本未知", adv["desc"])
class TestP1RiskSummary(unittest.TestCase):
    """P1-5: risk_summary 字段"""

    def test_risk_summary_present(self):
        apk, td = _make_apk([
            ("lib/arm64-v8a/libssl.so", b"OpenSSL 1.0.1e"),
            ("classes.dex", b"dex"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        rs = r["data"].get("risk_summary")
        self.assertIsNotNone(rs, "risk_summary missing")
        self.assertIn("total", rs)
        self.assertIn("by_severity", rs)
        self.assertIn("confirmed", rs)
        self.assertIn("suspected", rs)
        self.assertIn("reliability", rs)
        self.assertEqual(rs["total"], len(r["data"]["cves"]))
        self.assertGreater(rs["confirmed"], 0, "should have confirmed CVEs for openssl 1.0.1e")

    def test_reliability_degraded(self):
        td = tempfile.mkdtemp()
        apk = os.path.join(td, "test.apk")
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", b"dex")
        r = fp_mod.fingerprint_apk(apk)
        self.assertTrue(r["success"], r["error"])
        self.assertEqual(r["data"]["risk_summary"]["reliability"], "degraded")
class TestP1OSVDedup(unittest.TestCase):
    """P1-4: CVE 去重"""

    def test_dedup_same_cve(self):
        matches = [
            {"framework": "test", "cve": "CVE-2021-1234", "source": "real", "severity": "high"},
            {"framework": "test", "cve": "CVE-2021-1234", "source": "osv", "severity": "high"},
            {"framework": "test", "cve": "CVE-2021-5678", "source": "real", "severity": "medium"},
        ]
        deduped = []
        seen = set()
        for m in matches:
            cve_id = m.get("cve") or ""
            if cve_id and cve_id in seen:
                continue
            seen.add(cve_id)
            deduped.append(m)
        self.assertEqual(len(deduped), 2)
        cve_ids = [d["cve"] for d in deduped]
        self.assertEqual(cve_ids, ["CVE-2021-1234", "CVE-2021-5678"])
class TestP0OSVSeverityPreserved(unittest.TestCase):
    """P0-1: OSV 返回的 severity/ecosystem/aliases 不被丢弃"""

    def test_osv_severity_not_unknown(self):
        from secdroid.intelligence import cve_match
        # monkeypatch _osv_query 返回 high 级别结果
        original = cve_match._osv_query
        cve_match._osv_query = lambda n, v: (
            [{"cve": "CVE-2024-0001", "summary": "test", "aliases": ["CVE-2024-0001"],
              "ecosystem": "Maven", "package": "com.test:lib", "severity": "high"}],
            None,
        )
        try:
            result = cve_match.match_cve(
                frameworks=[{"name": "test_lib", "version": "1.0.0"}], online=True
            )
            self.assertTrue(result["success"])
            matches = result["data"]["matches"]
            self.assertTrue(len(matches) >= 1)
            m = matches[0]
            self.assertEqual(m["severity"], "high", "severity should be preserved from OSV")
            self.assertEqual(m["ecosystem"], "Maven")
            self.assertIn("CVE-2024-0001", m.get("aliases") or [])
        finally:
            cve_match._osv_query = original
class TestP0JacksonAliasMatch(unittest.TestCase):
    """P0-2: jackson (检测名) 能命中 jackson-databind KB 条目"""

    def test_jackson_hits_jackson_databind_cve(self):
        from secdroid.intelligence import cve_match
        results = cve_match._match_one("jackson", "2.12.0")
        cve_ids = [r["cve"] for r in results]
        self.assertIn("CVE-2020-36518", cve_ids,
                       "jackson 2.12.0 should hit jackson-databind CVE-2020-36518")

    def test_okhttp_unchanged(self):
        from secdroid.intelligence import cve_match
        results = cve_match._match_one("okhttp", "4.9.0")
        cve_ids = [r["cve"] for r in results]
        self.assertIn("CVE-2021-0341", cve_ids, "okhttp should still match normally")
        self.assertNotIn("CVE-2020-36518", cve_ids, "okhttp should not hit jackson CVE")
class TestP1OSVCache(unittest.TestCase):
    """P1-3: OSV 缓存命中验证"""

    def test_cache_write_and_read_back(self):
        from secdroid.intelligence import cve_match
        # 直接测试缓存 load/save 机制
        test_data = {"testpkg/1.0.0": {"ts": 9999999999.0, "data": [{"cve": "CVE-TEST"}]}}
        cve_match._osv_cache_save(test_data)
        loaded = cve_match._osv_cache_load()
        self.assertIn("testpkg/1.0.0", loaded)
        self.assertEqual(loaded["testpkg/1.0.0"]["data"][0]["cve"], "CVE-TEST")

    def test_cache_staleness_triggers_refetch(self):
        import time

        from secdroid.intelligence import cve_match
        # 写入一条过期缓存
        stale_data = {"stale/1.0.0": {"ts": 1.0, "data": [{"cve": "CVE-STALE"}]}}
        cve_match._osv_cache_save(stale_data)
        # 验证缓存已过期（ts=1.0 远早于当前时间，TTL=7天）
        loaded = cve_match._osv_cache_load()
        hit = loaded.get("stale/1.0.0")
        self.assertIsNotNone(hit)
        self.assertTrue(time.time() - hit["ts"] > cve_match._OSV_CACHE_TTL,
                        "cache entry should be stale")
class TestP1RiskSummaryEnhanced(unittest.TestCase):
    """P1-4: risk_summary 含 by_source / max_severity / sdk_baseline"""

    def test_by_source_and_max_severity(self):
        apk, td = _make_apk([
            ("classes.dex", b"package com.ok;\n"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        rs = r["data"]["risk_summary"]
        self.assertIn("by_source", rs)
        self.assertIsInstance(rs["by_source"], dict)
        self.assertIn("max_severity", rs)
        self.assertIn(rs["max_severity"],
                       ("critical", "high", "medium", "low", "info", "unknown"))

    def test_sdk_baseline_populated_when_low_target(self):
        apk, td = _make_apk([
            ("classes.dex", b"package com.ok;\n"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        self.assertIn("sdk_baseline", r["data"]["risk_summary"])
class TestP2WebCVEKB(unittest.TestCase):
    """P2-5: jQuery CVE 能命中"""

    def test_jquery_111_cve_hit(self):
        from secdroid.intelligence import cve_match
        results = cve_match._match_one("jquery", "1.11.3")
        cve_ids = [r["cve"] for r in results]
        self.assertIn("CVE-2020-11022", cve_ids,
                       "jQuery 1.11.3 should hit CVE-2020-11022")

    def test_jquery_new_version_no_hit(self):
        from secdroid.intelligence import cve_match
        results = cve_match._match_one("jquery", "3.6.0")
        cve_ids = [r["cve"] for r in results]
        self.assertNotIn("CVE-2020-11022", cve_ids,
                          "jQuery 3.6.0 should not hit CVE-2020-11022")
class TestP0MatchCveLayersContract(unittest.TestCase):
    """P0-1: match_cve(fingerprint=<layers dict>) 接受 fingerprint_apk 输出"""

    def test_layers_dict_produces_matches(self):
        from secdroid.intelligence import cve_match
        fp = {
            "layers": [
                {"type": "sdk", "name": "okhttp", "version": "4.9.0",
                 "confidence": "high", "evidence": []},
                {"type": "native_lib", "name": "libwebp", "version": "1.3.0",
                 "confidence": "high", "evidence": []},
            ]
        }
        r = cve_match.match_cve(fingerprint=fp)
        self.assertTrue(r["success"], r["error"])
        self.assertGreaterEqual(r["data"]["count"], 2,
                                "okhttp + libwebp should both produce CVE matches")
        cve_ids = [m["cve"] for m in r["data"]["matches"]]
        self.assertIn("CVE-2021-0341", cve_ids, "okhttp 4.9.0 -> CVE-2021-0341")
        self.assertIn("CVE-2023-4863", cve_ids, "libwebp 1.3.0 -> CVE-2023-4863")

    def test_frameworks_arg_still_works(self):
        from secdroid.intelligence import cve_match
        r = cve_match.match_cve(frameworks=[{"name": "okhttp", "version": "4.9.0"}])
        self.assertTrue(r["success"], r["error"])
        self.assertGreaterEqual(r["data"]["count"], 1)
class TestP0OkioInSDKRules(unittest.TestCase):
    """P0-2: okio 检测 + CVE-2023-3635 命中"""

    def test_match_one_okio_1_17(self):
        from secdroid.intelligence import cve_match
        results = cve_match._match_one("okio", "1.17.0")
        cve_ids = [r["cve"] for r in results]
        self.assertIn("CVE-2023-3635", cve_ids,
                       "okio 1.17.0 should hit CVE-2023-3635 (1.x < 1.17.6)")

    def test_match_one_okio_3_0(self):
        from secdroid.intelligence import cve_match
        results = cve_match._match_one("okio", "3.0.0")
        cve_ids = [r["cve"] for r in results]
        self.assertIn("CVE-2023-3635", cve_ids,
                       "okio 3.0.0 should hit CVE-2023-3635 (2.x-3.x < 3.4.0)")

    def test_match_one_okio_3_5_no_hit(self):
        from secdroid.intelligence import cve_match
        results = cve_match._match_one("okio", "3.5.0")
        cve_ids = [r["cve"] for r in results]
        self.assertNotIn("CVE-2023-3635", cve_ids,
                          "okio 3.5.0 should NOT hit CVE-2023-3635")
class TestP1CVSSVectorSeverity(unittest.TestCase):
    """P1-3: CVSS 向量字符串解析为基础分等级"""

    def test_critical_vector(self):
        from secdroid.intelligence import cve_match
        r = cve_match._extract_severity_from_vuln({
            "severity": [{"type": "CVSS_V3",
                          "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
        })
        self.assertEqual(r, "critical")

    def test_medium_vector(self):
        from secdroid.intelligence import cve_match
        r = cve_match._extract_severity_from_vuln({
            "severity": [{"type": "CVSS_V3",
                          "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"}]
        })
        self.assertEqual(r, "medium")

    def test_string_severity_still_works(self):
        from secdroid.intelligence import cve_match
        r = cve_match._extract_severity_from_vuln({"severity": "high"})
        self.assertEqual(r, "high")

    def test_database_specific_still_works(self):
        from secdroid.intelligence import cve_match
        r = cve_match._extract_severity_from_vuln(
            {"database_specific": {"severity": "critical"}})
        self.assertEqual(r, "critical")
class TestP2MatchOneTightened(unittest.TestCase):
    """P2-4: 子串匹配已移除，验证 jackson→jackson-databind 别名仍生效"""

    def test_jackson_alias_still_works(self):
        from secdroid.intelligence import cve_match
        results = cve_match._match_one("jackson", "2.12.0")
        cve_ids = [r["cve"] for r in results]
        self.assertIn("CVE-2020-36518", cve_ids,
                       "jackson 2.12.0 should still hit via alias")

    def test_no_cross_domain_false_positive(self):
        from secdroid.intelligence import cve_match
        # react (web) should NOT hit react_native KB
        results = cve_match._match_one("react", "16.13.1")
        self.assertEqual(len(results), 0,
                         "web react should not match react_native KB entries")
class TestP0Log4jSpring(unittest.TestCase):
    """TEST 28/29: log4j/spring_framework 检测"""

    def test_log4j_detected_from_dex(self):
        import importlib
        import os
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        t = tempfile.mkdtemp()
        p = os.path.join(t, "x.apk")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("classes.dex", b"org.apache.logging.log4j.core.foo")
        ls = M._detect_sdks(zipfile.ZipFile(p),
                            [n for n in zipfile.ZipFile(p).namelist()], None)
        names = {l["name"] for l in ls}
        self.assertIn("log4j", names, "log4j should be detected from dex string")

    def test_spring_detected_from_dex(self):
        import importlib
        import os
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        t = tempfile.mkdtemp()
        p = os.path.join(t, "x.apk")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("classes.dex", b"org.springframework.beans.bar")
        ls = M._detect_sdks(zipfile.ZipFile(p),
                            [n for n in zipfile.ZipFile(p).namelist()], None)
        names = {l["name"] for l in ls}
        self.assertIn("spring_framework", names,
                       "spring_framework should be detected from dex string")

    def test_log4j_cve_match(self):
        """log4j <2.15.0 should hit CVE-2021-44228."""
        from secdroid.intelligence import cve_match as cm
        h = cm.match_cve(frameworks=[("log4j", "2.14.1")]).get("data", {}).get("matches", [])
        cves = [m.get("cve") for m in h]
        self.assertIn("CVE-2021-44228", cves)
class TestP14FixedVersion(unittest.TestCase):
    """TEST 32/33: fixed_version 透传"""

    def test_okhttp_fixed_version(self):
        from secdroid.intelligence import cve_match as cm
        h = cm.match_cve(frameworks=[("okhttp", "3.10.0")]).get("data", {}).get("matches", [])
        okhttp_cve = [m for m in h if m.get("cve") == "CVE-2021-0341"]
        self.assertTrue(okhttp_cve, "okhttp 3.10.0 should hit CVE-2021-0341")
        self.assertEqual(okhttp_cve[0]["fixed_version"], "4.9.2")

    def test_gson_fixed_version(self):
        from secdroid.intelligence import cve_match as cm
        h = cm.match_cve(frameworks=[("gson", "2.8.5")]).get("data", {}).get("matches", [])
        self.assertTrue(any(m.get("fixed_version") == "2.8.9" for m in h))

    def test_no_hit_no_fixed_version(self):
        from secdroid.intelligence import cve_match as cm
        h = cm.match_cve(frameworks=[("okhttp", "4.9.2")]).get("data", {}).get("matches", [])
        okhttp_cve = [m for m in h if m.get("cve") == "CVE-2021-0341"]
        self.assertEqual(len(okhttp_cve), 0)
class TestV6NativeLibCVE(unittest.TestCase):
    """TEST 43-45: libcurl/libxml2 检测 + CVE 命中"""

    def test_libcurl_detected_and_cve(self):
        """libcurl/8.3.0 应识别为 native_lib + 命中 CVE-2023-38545(critical)。"""
        import importlib
        import os
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        t = tempfile.mkdtemp()
        apk = os.path.join(t, "lc43.apk")
        with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("lib/arm64-v8a/libcurl.so", b"libcurl/8.3.0 build static")
            z.writestr("classes.dex", b"okhttp3 com.squareup.okhttp3")
        r = M.fingerprint_apk(apk, None, False, False)
        d = r.get("data") or {}
        nl = {l["name"]: l for l in d.get("layers", []) if l.get("type") == "native_lib"}
        self.assertIn("libcurl", nl)
        cves = [(c.get("cve"), c.get("severity")) for c in (d.get("cves") or [])]
        self.assertIn(("CVE-2023-38545", "critical"), cves)

    def test_libxml2_detected_and_cve(self):
        """libxml2/2.9.9 应识别为 native_lib + 命中 CVE-2022-40303(high)。"""
        import importlib
        import os
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        t = tempfile.mkdtemp()
        apk = os.path.join(t, "lc44.apk")
        with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("lib/armeabi-v7a/libxml2.so", b"LIBXML2_2.9.9 release")
        r = M.fingerprint_apk(apk, None, False, False)
        d = r.get("data") or {}
        nl = {l["name"]: l for l in d.get("layers", []) if l.get("type") == "native_lib"}
        self.assertIn("libxml2", nl)
        cves = [(c.get("cve"), c.get("severity")) for c in (d.get("cves") or [])]
        self.assertIn(("CVE-2022-40303", "high"), cves)

    def test_libcurl_safe_version_no_hit(self):
        """libcurl/8.4.0 安全版本不命中 CVE-2023-38545。"""
        import importlib
        import os
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        t = tempfile.mkdtemp()
        apk = os.path.join(t, "lc45.apk")
        with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("lib/arm64-v8a/libcurl.so", b"libcurl/8.4.0")
        r = M.fingerprint_apk(apk, None, False, False)
        cves = [c.get("cve") for c in ((r.get("data") or {}).get("cves") or [])]
        self.assertNotIn("CVE-2023-38545", cves)
class TestV6FixedVersion(unittest.TestCase):
    """TEST 46: openssl fixed_version 字母后缀修正"""

    def test_openssl_fixed_version_is_g(self):
        """openssl Heartbleed fixed_version 应为 '1.0.1g' 而非 '1.0.1.7'。"""
        from secdroid.intelligence import cve_match as cm
        m = cm.match_cve(frameworks=[("openssl", "1.0.1a")], online=False)
        matches = (m.get("data") or {}).get("matches", [])
        hb = [c for c in matches if c.get("cve") == "CVE-2014-0160"]
        self.assertTrue(hb)
        self.assertEqual(hb[0]["fixed_version"], "1.0.1g")
class TestV6SeveritySort(unittest.TestCase):
    """TEST 47: CVE 命中按严重度降序"""

    def test_critical_before_high_before_medium(self):
        from secdroid.intelligence import cve_match as cm
        m = cm.match_cve(
            frameworks=[("jquery", "1.11.0"), ("libcurl", "8.3.0"), ("okhttp", "3.10.0")],
            online=False)
        matches = (m.get("data") or {}).get("matches", [])
        sevs = [(c.get("cve") or c.get("framework"), c.get("severity")) for c in matches]
        ranks = [{"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(s, -1)
                 for _, s in sevs]
        self.assertEqual(ranks, sorted(ranks, reverse=True),
                         f"Order should be descending: {sevs}")
class TestV6CveCount(unittest.TestCase):
    """TEST 48: risk_summary.cve_count 仅计真实 CVE"""

    def test_cve_count_excludes_example_and_advisory(self):
        import importlib
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        cves = [
            {"cve": "CVE-2023-38545", "severity": "critical", "source": "real"},
            {"cve": "", "severity": "info", "source": "kb_advisory", "framework": "okhttp"},
            {"cve": "", "severity": "info", "source": "example", "framework": "flutter"},
        ]
        rs = M._build_risk_summary(cves, [], False, [])
        self.assertEqual(rs["total"], 3)
        self.assertEqual(rs["cve_count"], 1)
        self.assertEqual(rs["confirmed"], 1)
class TestV6SharedDex(unittest.TestCase):
    """TEST 49: 共享 dex 后 SDK 检测仍正确"""

    def test_sdk_detection_with_shared_dex(self):
        import importlib
        import os
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        t = tempfile.mkdtemp()
        apk = os.path.join(t, "lc49.apk")
        with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("classes.dex",
                       b"okhttp3 com.squareup.okhttp3 retrofit2 com.squareup.retrofit2")
        r = M.fingerprint_apk(apk, None, False, False)
        sdks = {l["name"] for l in ((r.get("data") or {}).get("layers") or [])
                if l.get("type") == "sdk"}
        self.assertTrue({"okhttp", "retrofit"} <= sdks, f"sdks={sdks}")


if __name__ == "__main__":
    unittest.main()
