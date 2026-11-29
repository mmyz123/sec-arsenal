"""移动端资产报告段单测：MD/JSON 同源、图例/分级/完整性声明齐全"""
from __future__ import annotations

import json
import pathlib

from reconbot.core.report import generate_json_report, generate_md_report


def _mobile(**over):
    base = {
        "apk": "x.apk",
        "package_info": {"package": "com.example.vuln", "version_name": "1.0",
                         "version_code": "1", "min_sdk": "21", "target_sdk": "34"},
        "components": [
            {"type": "activity", "name": "com.example.vuln.Main", "exported": True,
             "permission": "", "entry": True,
             "deeplinks": [{"scheme": "https", "host": "a.example.com", "path": "/x",
                            "url": "https://a.example.com/x"}],
             "high_value": True, "risk": ["导出且无权限限制"]},
            {"type": "service", "name": "com.example.vuln.Sync", "exported": False,
             "permission": "", "entry": False, "deeplinks": [],
             "high_value": False, "risk": []},
            {"type": "activity", "name": "com.example.vuln.Unknown", "exported": None,
             "permission": "", "entry": False, "deeplinks": [],
             "high_value": False, "risk": []},
        ],
        "deeplinks": [{"scheme": "https", "host": "a.example.com", "path": "/x",
                       "url": "https://a.example.com/x",
                       "component": "com.example.vuln.Main", "component_type": "activity"}],
        "providers": [
            {"type": "provider", "name": "com.example.vuln.Data", "exported": True,
             "permission": "", "entry": False, "deeplinks": [], "high_value": True,
             "risk": ["Provider 读/写无权限→路径遍历/SQL注入嫌疑"]},
            {"type": "provider", "name": "com.example.vuln.Safe", "exported": False,
             "permission": "com.x.R", "entry": False, "deeplinks": [],
             "high_value": False, "risk": []},
        ],
        "webview": [{"kind": "JS桥", "matched": "addJavascriptInterface", "snippet": "w.add(x)"}],
        "libraries": [
            {"name": "OkHttp", "ecosystem": "Maven", "marker": "okhttp3"},
            {"name": "gson", "ecosystem": "Maven", "marker": "com.google.gson"},
        ],
        "cves": [{"library": "OkHttp", "ecosystem": "Maven",
                  "vulnerabilities": ["CVE-1", "CVE-2"], "count": 2}],
        "endpoints": [{"kind": "url", "value": "https://a.example.com/x", "host": "a.example.com"}],
        "levels": {"manifest": "apkanalyzer", "source": "jadx", "osv": "OSV API"},
        "degraded": ["aapt badging 不可用，包信息改由 manifest 解析"],
    }
    base.update(over)
    return base


def _data(mobile):
    return {"mobile_assets": mobile, "quick_mode": False, "source_count": 2}


def test_md_has_mobile_section_and_legend(tmp_path):
    path = generate_md_report(_data(_mobile()), ["com.example.vuln"], 1.0, str(tmp_path))
    text = pathlib.Path(path).read_text(encoding="utf-8")
    assert "## 移动端资产 (APK 攻击面)" in text
    assert "图例：`[ ]`待测试 | `[x]`已测试(测透) | `[~]`未深入(需回访) | `[!]`跳过(附原因)" in text
    assert "### 高价值资产（置顶）" in text
    assert "- 移动端高价值资产:" in text


def test_md_high_value_items_precede_low(tmp_path):
    path = generate_md_report(_data(_mobile()), ["com.example.vuln"], 1.0, str(tmp_path))
    text = pathlib.Path(path).read_text(encoding="utf-8")
    high_at = text.index("### 高价值资产（置顶）")
    comp_at = text.index("### 组件暴露面")
    assert high_at < comp_at
    high_block = text[high_at:comp_at]
    assert "com.example.vuln.Main" in high_block
    assert "com.example.vuln.Sync" not in high_block


def test_md_covers_components_deeplink_webview(tmp_path):
    """验收 4: 组件导出、deeplink、WebView 三类各有可解释输出"""
    path = generate_md_report(_data(_mobile()), ["com.example.vuln"], 1.0, str(tmp_path))
    text = pathlib.Path(path).read_text(encoding="utf-8")
    assert "com.example.vuln.Main | com.example.vuln | activity | 导出" in text
    assert "https://a.example.com/x | com.example.vuln | deeplink" in text
    assert "addJavascriptInterface | com.example.vuln | WebView | 危险配置" in text


def test_md_renders_unknown_exported_and_locked_provider(tmp_path):
    path = generate_md_report(_data(_mobile()), ["com.example.vuln"], 1.0, str(tmp_path))
    text = pathlib.Path(path).read_text(encoding="utf-8")
    assert "未注明" in text        # exported 缺省
    assert "com.example.vuln.Safe | com.example.vuln | provider | 未导出" in text


def test_md_library_cve_and_clean_library(tmp_path):
    path = generate_md_report(_data(_mobile()), ["com.example.vuln"], 1.0, str(tmp_path))
    text = pathlib.Path(path).read_text(encoding="utf-8")
    assert "OkHttp | com.example.vuln | 库 | 已知 2 条 CVE" in text
    assert "gson | com.example.vuln | 库 | 未命中 OSV" in text


def test_md_truncates_endpoints(tmp_path):
    eps = [{"kind": "url", "value": f"https://h{i}.example.com", "host": f"h{i}.example.com"}
           for i in range(60)]
    path = generate_md_report(_data(_mobile(endpoints=eps)), ["x"], 1.0, str(tmp_path))
    text = pathlib.Path(path).read_text(encoding="utf-8")
    assert "其余 10 条见 JSON 报告" in text


def test_md_empty_mobile_subsections(tmp_path):
    """组件/deeplink/provider/WebView/库/端点全空 → 每节都要给出 [!] 原因"""
    empty = _mobile(components=[], deeplinks=[], providers=[], webview=[],
                    libraries=[], cves=[], endpoints=[])
    path = generate_md_report(_data(empty), ["x"], 1.0, str(tmp_path))
    text = pathlib.Path(path).read_text(encoding="utf-8")
    assert "未解析到组件" in text
    assert "未发现 action=VIEW" in text
    assert "未声明 Content Provider" in text
    assert "未命中 addJavascriptInterface" in text
    assert "未识别到可查询的第三方库" in text
    assert "未提取到 URL" in text
    assert "结论 `不完整（见降级原因）`" in text


def test_md_integrity_complete_when_components_and_deeplinks(tmp_path):
    path = generate_md_report(_data(_mobile()), ["x"], 1.0, str(tmp_path))
    text = pathlib.Path(path).read_text(encoding="utf-8")
    assert "结论 `基本完整`" in text
    assert "降级: aapt badging 不可用" in text
    assert "manifest: 实际使用 `apkanalyzer`" in text


def test_json_includes_mobile_assets_key(tmp_path):
    path = generate_json_report(_data(_mobile()), ["com.example.vuln"], 1.0, str(tmp_path))
    j = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    assert "mobile_assets" in j
    assert j["mobile_assets"]["package_info"]["package"] == "com.example.vuln"
    assert j["stats"]["mobile_high_value"] >= 1


def test_web_report_has_no_mobile_key_or_section(tmp_path):
    """Web 枚举不受影响: 不产出移动端段，JSON 仍 12 键"""
    data = {"subdomains": [], "alive_hosts": [], "high_value": [], "low_value": [],
            "vuln_pass": [], "test_coverage": [], "coverage_summary": {},
            "validation": {}, "tools": {}}
    md = generate_md_report(data, ["example.com"], 1.0, str(tmp_path))
    assert "移动端资产" not in pathlib.Path(md).read_text(encoding="utf-8")
    js = generate_json_report(data, ["example.com"], 1.0, str(tmp_path))
    parsed = json.loads(pathlib.Path(js).read_text(encoding="utf-8"))
    assert len(parsed) == 12
    assert "mobile_assets" not in parsed
    assert "mobile_high_value" not in parsed["stats"]


# ---------- _section helper 边界语义 ----------

def test_section_absent_when_empty_and_no_empty_text():
    """empty=None 表示整段不出现（高价值置顶用这条）"""
    from reconbot.core.report import _section

    lines: list[str] = []
    _section(lines, "高价值资产（置顶）", [], None)
    assert lines == []


def test_section_renders_empty_state_when_given():
    from reconbot.core.report import _section

    lines: list[str] = []
    _section(lines, "入口面 (deeplink)", [], "- `[!]` 无 deeplink")
    assert lines == [
        "### 入口面 (deeplink)", "", "- `[!]` 无 deeplink", "",
    ]


def test_section_renders_rows_and_trailing_blank():
    from reconbot.core.report import _section

    lines: list[str] = []
    _section(lines, "端点线索", ["- a", "- b"], "- 空")
    assert lines == ["### 端点线索", "", "- a", "- b", ""]


def test_exposure_three_states():
    """exported 三态渲染：True=导出 / None=未注明 / False=未导出"""
    from reconbot.core.report import _exposure

    assert _exposure(True) == "导出"
    assert _exposure(None) == "未注明"
    assert _exposure(False) == "未导出"
