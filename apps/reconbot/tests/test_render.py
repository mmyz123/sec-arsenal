"""report.py 渲染测试：用合成 coverage 验证 MD逐资产段/TSV16列/JSON字段（不发请求）"""
import json

from reconbot.core.coverage import build_coverage_summary, build_test_coverage
from reconbot.core.report import generate_json_report, generate_md_report, generate_tsv_report

TESTED_CLS = {"CORS", "open-redirect", "reflected-xss", "sensitive-file", "stack-trace"}


def _host(h, url="https://x/"):
    return {
        "host": h, "url": url, "waf": "None", "blocked": False,
        "ip": "1.1.1.1", "scheme": "https", "status_code": 200,
        "title": "t", "tech": [], "ports": [],
    }


A_vp = {
    "host": "a.example.com", "probed_classes": list(TESTED_CLS),
    "cors": "CORS_REFLECT_ACAC", "open_redirect": False, "xss": False,
    "sensitive": [".git/HEAD"], "leak": False, "catch_all": False, "redirect_detail": "",
}


def _data(tmp_path):
    alive = [_host("a.example.com"), _host("b.example.com")]
    cov = build_test_coverage(alive, [A_vp])
    summ = build_coverage_summary(cov)
    return {
        "subdomains": ["a.example.com", "b.example.com"],
        "alive_hosts": alive,
        "high_value": [], "low_value": alive,
        "vuln_pass": [A_vp], "test_coverage": cov, "coverage_summary": summ,
        "validation": {"passed": True, "checks": []},
        "tools": {}, "quick_mode": True, "source_count": 2,
    }


def test_md_report_sections(tmp_path):
    out = str(tmp_path)
    md_path = generate_md_report(_data(tmp_path), ["example.com"], 1.0, out)
    with open(md_path, encoding="utf-8") as f:
        content = f.read()
    assert "## 逐资产测试覆盖" in content
    assert "## 全局未测类汇总" in content
    assert "未测 ≠ 安全" in content
    assert "### a.example.com" in content
    assert "CORS_REFLECT_ACAC" in content
    assert "**已测**" in content
    assert "**未测**" in content
    assert "**成果**" in content


def test_tsv_report_16_columns(tmp_path):
    out = str(tmp_path)
    tsv_path = generate_tsv_report(_data(tmp_path), ["example.com"], out)
    with open(tsv_path, encoding="utf-8") as f:
        tsv_text = f.read()
    lines = [line for line in tsv_text.splitlines() if line.strip()]
    cols = {len(line.split("\t")) for line in lines}
    assert cols == {16}, f"cols={cols}"
    assert "CORS,open-redirect" in tsv_text
    assert ":redline_readonly" in tsv_text


def test_json_report_fields(tmp_path):
    out = str(tmp_path)
    js_path = generate_json_report(_data(tmp_path), ["example.com"], 1.0, out)
    with open(js_path, encoding="utf-8") as f:
        j = json.load(f)
    assert len(j["test_coverage"]) == 2
    assert len(j["coverage_summary"]["by_class"]) == 20
    # 枚举结果必须进入机器可读报告
    assert j["subdomains"] == ["a.example.com", "b.example.com"]


def test_tsv_handles_none_status_and_tech(tmp_path):
    """status_code / tech 为 None 时应渲染为 '-'，不能出现 'None' 或 join 崩溃"""
    d = _data(tmp_path)
    d["alive_hosts"][0]["status_code"] = None
    d["alive_hosts"][0]["tech"] = None
    tsv_path = generate_tsv_report(d, ["example.com"], str(tmp_path))
    with open(tsv_path, encoding="utf-8") as f:
        lines = [line for line in f.read().splitlines() if line.strip()]
    cols = lines[1].split("\t")
    assert len(cols) == 16
    assert cols[3] == "-"   # status
    assert cols[5] == "-"   # tech
    assert "None" not in cols[3]


def test_md_report_high_value_section(tmp_path):
    """high_value 非空时应渲染高价值段（含端口/技术栈/标题/WAF）"""
    d = _data(tmp_path)
    hv = dict(_host("admin.example.com"), tech=["nginx"], title="Admin Console",
              ports=[8080, 443], waf="Cloudflare")
    d["high_value"] = [hv]
    md_path = generate_md_report(d, ["example.com"], 1.0, str(tmp_path))
    with open(md_path, encoding="utf-8") as f:
        text = f.read()
    assert "## 高价值目标" in text
    assert "admin.example.com" in text
    assert "Cloudflare" in text
    assert "8080" in text


def test_json_report_format_preserved(tmp_path):
    """优化后 JSON 输出格式必须与 indent=2 完全一致（缩进/键序/14 键不变）"""
    path = generate_json_report(_data(tmp_path), ["example.com"], 1.0, str(tmp_path))
    with open(path, encoding="utf-8") as f:
        text = f.read()
    assert text.startswith('{\n  "meta"')
    assert json.dumps(json.loads(text), ensure_ascii=False, indent=2) == text


def test_json_report_large_uses_streaming_path(tmp_path, monkeypatch):
    """超过阈值时走流式 dump 分支，输出仍可解析且 12 键"""
    import reconbot.core.report as rep
    monkeypatch.setattr(rep, "JSON_INLINE_MAX_HOSTS", 1)
    path = generate_json_report(_data(tmp_path), ["example.com"], 1.0, str(tmp_path))
    with open(path, encoding="utf-8") as f:
        parsed = json.load(f)
    assert len(parsed) == 12


# ============================================================
# _build_related_domains: 归类与超长截断（纯函数，无 I/O）
# ============================================================

def test_related_domains_cdn_oss_and_api_gateway():
    from reconbot.core.report import _build_related_domains

    alive = [
        {"host": "cdn.example.com"},      # prefix "cdn" ∈ CDN_OSS_PREFIXES
        {"host": "cdn.example.com"},      # 重复 host 不再追加
        {"host": "api.example.com"},      # prefix 含 "api" 关键词
        {"host": "www.example.com"},      # 都不命中
    ]
    out = _build_related_domains([], alive, ["example.com"])
    assert out["cdn_oss"] == ["cdn.example.com"]
    assert out["api_gateway"] == ["api.example.com"]
    assert out["same_brand_tld"] == []


def test_related_domains_same_brand_tld_and_truncation():
    """同 TLD 多子域聚合；entry 超 200 字符时截断加省略号"""
    from reconbot.core.report import _build_related_domains

    # 2 个子域 → 进入聚合分支
    out = _build_related_domains(["a.example.com", "b.example.com"], [], [])
    assert out["same_brand_tld"] == ["example.com (2 个): a.example.com, b.example.com"]

    # 20 个长子域 → entry 超 200 → 截断
    long_subs = [f"subdomain-with-a-very-long-name-{i:02d}.example.com" for i in range(20)]
    out2 = _build_related_domains(long_subs, [], [])
    assert len(out2["same_brand_tld"]) == 1
    entry = out2["same_brand_tld"][0]
    assert entry.endswith("...")
    assert len(entry) == 203  # 200 + "..."


# ============================================================
# MD 漏洞阳性段: 各类标签分支
# ============================================================

def test_md_report_positives_labels_all_branches(tmp_path):
    from reconbot.core.report import generate_md_report

    rich = {
        "host": "rich.example.com",
        "probed_classes": [],
        "cors": "CORS_REFLECT_NO_CREDENTIALS",
        "open_redirect": True,
        "redirect_detail": "next=https://evil.example.net",
        "xss": True,
        "sensitive": [".git/HEAD"],
        "leak": True,
        "catch_all": False,
    }
    no_detail = dict(rich, host="nodetail.example.com", redirect_detail="")

    data = {
        "subdomains": [], "alive_hosts": [], "high_value": [], "low_value": [],
        "vuln_pass": [rich, no_detail], "test_coverage": [],
        "coverage_summary": {}, "validation": {"passed": True, "checks": []},
        "tools": {}, "quick_mode": True, "source_count": 0,
    }
    md = generate_md_report(data, ["example.com"], 1.0, str(tmp_path))
    with open(md, encoding="utf-8") as f:
        content = f.read()

    assert "CORS_REFLECT_NO_CREDENTIALS（反射任意源，无凭据）" in content
    # 有 redirect_detail → 拼进标签；无 → 只留"开放重定向"
    assert "开放重定向 next=https://evil.example.net" in content
    nodetail_line = next(ln for ln in content.splitlines() if "nodetail.example.com**" in ln)
    assert "开放重定向;" in nodetail_line
    assert "next=" not in nodetail_line
    assert "反射型XSS" in content
    assert "敏感文件: .git/HEAD" in content
    assert "栈帧泄露" in content


def test_md_report_no_positive_items(tmp_path):
    """无阳性项时输出占位行，不留空段"""
    from reconbot.core.report import generate_md_report

    clean = {
        "host": "clean.example.com", "probed_classes": [],
        "cors": "CLEAN", "open_redirect": False, "xss": False,
        "sensitive": [], "leak": False, "catch_all": False, "redirect_detail": "",
    }
    data = {
        "subdomains": [], "alive_hosts": [], "high_value": [], "low_value": [],
        "vuln_pass": [clean], "test_coverage": [],
        "coverage_summary": {}, "validation": {"passed": True, "checks": []},
        "tools": {}, "quick_mode": True, "source_count": 0,
    }
    md = generate_md_report(data, ["example.com"], 1.0, str(tmp_path))
    with open(md, encoding="utf-8") as f:
        assert "- 无阳性项" in f.read()


# ============================================================
# 全局未测类汇总: 全部已测时主要原因落 "-"（未测数为 0 的分支）
# ============================================================

def test_md_report_summary_all_tested_shows_dash(tmp_path):
    from reconbot.core.report import generate_md_report

    data = {
        "subdomains": [], "alive_hosts": [], "high_value": [], "low_value": [],
        "vuln_pass": [], "test_coverage": [],
        "coverage_summary": {"by_class": {"CORS": {"tested": 3, "not_tested": 0, "reasons": {}}}},
        "validation": {"passed": True, "checks": []},
        "tools": {}, "quick_mode": True, "source_count": 0,
    }
    md = generate_md_report(data, ["example.com"], 1.0, str(tmp_path))
    with open(md, encoding="utf-8") as f:
        content = f.read()
    assert "| CORS | 3 | 0 | - |" in content


# ============================================================
# TSV: 主机不在 test_coverage 中 → cov 为 None → 三列均落 "-"
# ============================================================

def test_tsv_row_without_coverage_entry_uses_dash(tmp_path):
    from reconbot.core.report import generate_tsv_report

    alive = [{"host": "nocov.example.com", "ip": "2.2.2.2", "scheme": "https",
              "status_code": 200, "title": "t", "tech": [], "waf": "None"}]
    data = {
        "subdomains": [], "alive_hosts": alive, "high_value": [], "low_value": alive,
        "vuln_pass": [], "test_coverage": [],
        "coverage_summary": {}, "validation": {"passed": True, "checks": []},
        "tools": {}, "quick_mode": True, "source_count": 0,
    }
    tsv = generate_tsv_report(data, ["example.com"], str(tmp_path))
    with open(tsv, encoding="utf-8") as f:
        lines = f.read().splitlines()
    row = lines[1].split("\t")
    # 后三列: tested_classes / not_tested_reasons / result_ref
    assert row[13] == "-" and row[14] == "-" and row[15] == "-"
