# -*- coding: utf-8 -*-
"""P8-1：patterns._scan_one 拆为四个独立扫描器的回归测试。

重构前 _scan_one 是单函数 16 分支（C901=16）：一次遍历里串做 Intent 重定向、
PendingIntent 可变、TrustManager 空实现、SQL 拼接四件事，四段循环互相并列却无法
单独复用/测试。现在拆成四个纯扫描器 + 一张顺序规则表：

    _scan_intent_redirection(path, lines)  不可信来源行后 _WINDOW 行内转发调用
    _scan_pending_intent(path, lines)      构造后 _WINDOW 行内无 FLAG_IMMUTABLE
    _scan_trust_manager(path, lines)       checkServerTrusted 空实现
    _scan_sql_injection(path, lines)       sink ±4 行内 SQL 关键字拼接
    _SCAN_RULES                            顺序即输出顺序

finding 结构体原为四处同构内联字面量，收成 _finding() + _FINDING_SEVERITY 表。

TestScanOneMatchesLegacy 内联复刻重构前实现作为等价性锚点。
"""
import os
import tempfile
import unittest

from secdroid.detection import patterns as pg


class _LegacyScanOne:
    """重构前 _scan_one 的逐字复刻（C901=16 的原形态）。"""

    def legacy_scan_one(self, path):
        findings = []
        text = pg._load(path)
        if not text:
            return findings
        lines = text.splitlines()

        # 1) Intent 重定向
        for i, ln in enumerate(lines):
            if pg._UNTRUSTED_GET.search(ln):
                window = lines[i + 1: i + 1 + pg._WINDOW]
                for j, w in enumerate(window):
                    if pg._START_CALL.search(w):
                        findings.append({
                            "kind": "intent_redirection", "severity": "high",
                            "file": path, "line": i + j + 2,
                            "snippet": w.strip()[:200],
                            "detail": f"getParcelableExtra 之后 {j + 1} 行内出现转发调用"
                                      f"（疑似不可信 Intent 重定向）",
                        })
                        break

        # 2) PendingIntent 可变
        for i, ln in enumerate(lines):
            if pg._PENDING_RE.search(ln):
                window = lines[i: i + 1 + pg._WINDOW]
                if not any(pg._IMMUTABLE_RE.search(w) for w in window):
                    findings.append({
                        "kind": "pending_intent_mutable", "severity": "medium",
                        "file": path, "line": i + 1,
                        "snippet": ln.strip()[:200],
                        "detail": "PendingIntent 构造附近未发现 FLAG_IMMUTABLE（可被劫持/修改）",
                    })

        # 3) TrustManager 空实现
        for i, ln in enumerate(lines):
            if not pg._TRUSTMGR_RE.search(ln):
                continue
            body = lines[i + 1: i + 8]
            joined = chr(10).join(body)
            empty_like = (("{" in ln or "{" in joined) and "}" in joined
                          and not pg._THROW_RE.search(joined)
                          and not pg._VALIDATE_HINT_RE.search(joined))
            if empty_like:
                findings.append({
                    "kind": "trust_manager_bypass", "severity": "high",
                    "file": path, "line": i + 1,
                    "snippet": "; ".join(x.strip() for x in body if x.strip())[:200],
                    "detail": "checkServerTrusted 疑似空实现（信任所有证书）——需人工确认",
                })

        # 4) SQL 拼接
        for i, ln in enumerate(lines):
            if not pg._SQL_SINK_RE.search(ln):
                continue
            window = lines[max(0, i - 4): i + 5]
            for w in window:
                if pg._SQL_CONCAT_RE.search(w):
                    findings.append({
                        "kind": "sql_injection", "severity": "high",
                        "file": path, "line": i + 1,
                        "snippet": ln.strip()[:200],
                        "detail": "rawQuery/execSQL 附近存在 SQL 字符串拼接（非 provider 场景）",
                    })
                    break
        return findings


# ---------------------------------------------------------------------------
# 源码布局样本：既覆盖各类别命中/不命中，也覆盖窗口边界与跨类别叠加
# ---------------------------------------------------------------------------
_SOURCES = {
    "空文件": "",
    "只有注释": "// nothing\n/* still nothing */\n",
    "intent 紧邻": (
        "Object o = getIntent().getParcelableExtra(\"x\");\n"
        "startActivity((Intent) o);\n"),
    "intent 超窗": (
        "Object o = getIntent().getParcelableExtra(\"x\");\n"
        + "\n" * 12 + "startActivity((Intent) o);\n"),
    "intent 窗口末行": (
        "Object o = getIntent().getParcelableExtra(\"x\");\n"
        + "\n" * 11 + "startActivity((Intent) o);\n"),
    "pending 可变": "PendingIntent p = PendingIntent.getActivity(ctx, 0, i, 0);\n",
    "pending 不可变": (
        "PendingIntent p = PendingIntent.getActivity(ctx, 0, i,\n"
        "        PendingIntent.FLAG_IMMUTABLE);\n"),
    "pending 第12行后有 FLAG": (
        "PendingIntent p = PendingIntent.getActivity(ctx, 0, i, 0);\n"
        + "\n" * 11 + "p.send(); // FLAG_IMMUTABLE\n"),
    "trust 空实现": (
        "public void checkServerTrusted(X509Certificate[] c, String a) {\n"
        "  }\n"),
    "trust 带 throw": (
        "public void checkServerTrusted(X509Certificate[] c, String a) {\n"
        "  throw new CertificateException();\n  }\n"),
    "trust 带校验": (
        "public void checkServerTrusted(X509Certificate[] c, String a) {\n"
        "  verify(c, a);\n  }\n"),
    "trust 无右括号": "void checkServerTrusted(X509Certificate[] c, String a) {\n",
    "sql 拼接": (
        'String q = "SELECT * FROM t WHERE id=" + id;\n'
        "db.rawQuery(q, null);\n"),
    "sql 无拼接": "db.rawQuery(new String[]{}, null);\n",
    "sql 上方4行内拼接": (
        'String q = "SELECT * FROM t WHERE id=" + id;\n'
        + "\n" * 3 + "db.execSQL(\"delete from t\");\n"),
    "sql 上方5行外拼接": (
        'String q = "SELECT * FROM t WHERE id=" + id;\n'
        + "\n" * 4 + "db.execSQL(\"delete from t\");\n"),
    "全部叠加": (
        "Object o = getIntent().getParcelableExtra(\"x\");\n"
        "startActivity((Intent) o);\n"
        "PendingIntent p = PendingIntent.getBroadcast(ctx, 0, i, 0);\n"
        "public void checkServerTrusted(X509Certificate[] c, String a) {\n"
        "  }\n"
        'String q = "SELECT * FROM t WHERE id=" + id;\n'
        "db.rawQuery(q, null);\n"),
    "intent 但无转发": 'Object o = getIntent().getParcelableExtra("x");\nint y = 1;\n',
    "多个 intent 源": (
        "Object a = getIntent().getParcelableExtra(\"a\");\n"
        "startService((Intent) a);\n"
        "Object b = getIntent().getParcelableExtra(\"b\");\n"
        "sendBroadcast((Intent) b);\n"),
    "kt 风格": (
        "val o = intent.getParcelableExtra<X>(\"x\")\n"
        "startActivity(o)\n"),
}


def _write(tmp, body, name="A.java"):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(body)
    return path


class TestScanOneMatchesLegacy(_LegacyScanOne, unittest.TestCase):
    """以重构前实现为基准的逐例等价性。"""

    def test_equivalent_to_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            for label, body in _SOURCES.items():
                with self.subTest(layout=label):
                    path = _write(tmp, body)
                    self.assertEqual(pg._scan_one(path),
                                     self.legacy_scan_one(path))


class TestScanOneBehaviour(unittest.TestCase):
    """可读行为断言（不依赖 legacy 复刻）。"""

    def _scan(self, body, name="A.java"):
        with tempfile.TemporaryDirectory() as tmp:
            return pg._scan_one(_write(tmp, body, name))

    def test_empty_file(self):
        self.assertEqual(self._scan(""), [])

    def test_nonexistent_file(self):
        self.assertEqual(pg._scan_one(os.path.join(os.getcwd(), "nope", "x.java")), [])

    def test_intent_redirection_fields(self):
        hits = self._scan('Object o = getIntent().getParcelableExtra("x");\n'
                          "startActivity((Intent) o);\n")
        self.assertEqual([f["kind"] for f in hits], ["intent_redirection"])
        f = hits[0]
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["line"], 2)          # 报转发调用所在行，不是来源行
        self.assertEqual(f["detail"],
                         "getParcelableExtra 之后 1 行内出现转发调用（疑似不可信 Intent 重定向）")

    def test_pending_intent_reports_source_line(self):
        hits = self._scan("PendingIntent p = PendingIntent.getActivity(ctx, 0, i, 0);\n")
        self.assertEqual([f["kind"] for f in hits], ["pending_intent_mutable"])
        self.assertEqual(hits[0]["line"], 1)
        self.assertEqual(hits[0]["severity"], "medium")

    def test_trust_manager_snippet_joins_body(self):
        """snippet 是方法体各行 strip 后用 '; ' 连接（含收尾大括号行）。"""
        hits = self._scan("public void checkServerTrusted(X509Certificate[] c, String a) {\n"
                          "    // nothing\n  }\n")
        self.assertEqual([f["kind"] for f in hits], ["trust_manager_bypass"])
        self.assertEqual(hits[0]["snippet"], "// nothing; }")

    def test_trust_manager_snippet_drops_blank_lines(self):
        hits = self._scan("public void checkServerTrusted(X509Certificate[] c, String a) {\n"
                          "    verify(c);\n"          # 命中校验词 -> 不应有 finding
                          "  }\n")
        self.assertEqual(hits, [])
        hits = self._scan("public void checkServerTrusted(X509Certificate[] c, String a) {\n"
                          "\n"
                          "  }\n")
        self.assertEqual(hits[0]["snippet"], "}")

    def test_sql_injection_reports_sink_line(self):
        """拼接行须落在 sink 行 ±_SQL_WINDOW_RADIUS 内才命中。"""
        hits = self._scan('String q = "SELECT * FROM t WHERE id=" + id;\n'
                          + "\n" * 3 + 'db.execSQL("delete from t");\n')
        self.assertEqual([f["kind"] for f in hits], ["sql_injection"])
        self.assertEqual(hits[0]["line"], 5)
        self.assertEqual(hits[0]["snippet"], 'db.execSQL("delete from t");')

    def test_sql_injection_window_radius(self):
        """拼接行在 sink 行上方 4 行内命中，5 行外不命中。"""
        sink = 'db.execSQL("delete from t");\n'
        concat = 'String q = "SELECT * FROM t WHERE id=" + id;\n'
        for blanks, expect in ((3, 1), (4, 0)):
            with self.subTest(blank_lines=blanks):
                hits = self._scan(concat + "\n" * blanks + sink)
                self.assertEqual(len(hits), expect)

    def test_rule_order_is_stable(self):
        """四类同时命中时输出顺序固定为规则表顺序。"""
        hits = self._scan(_SOURCES["全部叠加"])
        self.assertEqual([f["kind"] for f in hits],
                         ["intent_redirection", "pending_intent_mutable",
                          "trust_manager_bypass", "sql_injection"])

    def test_snippet_truncated_at_200(self):
        long_tail = "x" * 300
        hits = self._scan("PendingIntent p = PendingIntent.getActivity(ctx, 0, i, 0);"
                          + long_tail + "\n")
        self.assertEqual(len(hits[0]["snippet"]), 200)


class TestScanRules(unittest.TestCase):
    def test_rules_table_order(self):
        self.assertEqual(tuple(pg._SCAN_RULES),
                         (pg._scan_intent_redirection, pg._scan_pending_intent,
                          pg._scan_trust_manager, pg._scan_sql_injection))

    def test_each_scanner_is_independent(self):
        """单个扫描器只产出自己那一类 finding。"""
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, _SOURCES["全部叠加"])
            lines = pg._load(path).splitlines()
            cases = [
                (pg._scan_intent_redirection, "intent_redirection"),
                (pg._scan_pending_intent, "pending_intent_mutable"),
                (pg._scan_trust_manager, "trust_manager_bypass"),
                (pg._scan_sql_injection, "sql_injection"),
            ]
            for scan, kind in cases:
                with self.subTest(scan=kind):
                    got = scan(path, lines)
                    self.assertTrue(got)
                    self.assertTrue(all(f["kind"] == kind for f in got))


class TestFindingShape(unittest.TestCase):
    def test_meta_covers_every_kind(self):
        kinds = ["intent_redirection", "pending_intent_mutable",
                 "trust_manager_bypass", "sql_injection"]
        for kind in kinds:
            with self.subTest(kind=kind):
                self.assertIn(kind, pg._FINDING_SEVERITY)
        self.assertEqual(len(pg._FINDING_SEVERITY), 4)

    def test_fields(self):
        f = pg._finding("a.java", 3, "snip", "sql_injection", "det")
        self.assertEqual(set(f), {"kind", "severity", "file", "line", "snippet", "detail"})
        self.assertEqual(f["severity"], "high")


class TestScanVulnPatterns(unittest.TestCase):
    def test_invalid_dir(self):
        r = pg.scan_vuln_patterns("")
        self.assertFalse(r["success"])
        self.assertIn("sources_dir", r["error"])
        r = pg.scan_vuln_patterns(None)
        self.assertFalse(r["success"])

    def test_walks_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "sub"))
            _write(tmp, _SOURCES["intent 紧邻"])
            _write(tmp, _SOURCES["pending 可变"], name="B.kt")
            _write(tmp, _SOURCES["intent 紧邻"], name="C.txt")   # 非源码后缀
            r = pg.scan_vuln_patterns(tmp)
        self.assertTrue(r["success"], r.get("error"))
        data = r["data"]
        self.assertEqual(data["scanned_files"], 2)
        self.assertEqual(data["count"], 2)
        self.assertEqual(sorted(data["by_kind"]),
                         ["intent_redirection", "pending_intent_mutable"])


if __name__ == "__main__":
    unittest.main()
