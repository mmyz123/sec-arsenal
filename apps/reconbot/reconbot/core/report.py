"""
报告生成模块
支持 Markdown 和 JSON 两种格式输出
文件名自动清洗，防止 Windows 非法字符
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from reconbot.core.config import get_output_dir
from reconbot.core.constants import (
    API_GATEWAY_KEYWORDS,
    CDN_OSS_PREFIXES,
    REPORT_DATE_FORMAT,
    REPORT_DATETIME_FORMAT,
    REPORT_ENCODING,
)
from reconbot.core.util import safe_filename, sep_line

# JSON 一次性序列化（快）与流式 dump（省内存）的主机数分界
JSON_INLINE_MAX_HOSTS = 10000


def _safe_name(domain: str) -> str:
    """清洗域名用于文件名"""
    return str(safe_filename(domain.replace("*", "").replace(".", "_")))


def _build_meta(
    auth_scope: list[str], elapsed: float, quick_mode: bool, source_count: int
) -> dict[str, Any]:
    """构建 meta 字典"""
    return {
        "auth_scope": auth_scope,
        "scan_time": datetime.now().strftime(REPORT_DATETIME_FORMAT),
        "elapsed_time": elapsed,
        "quick_mode": quick_mode,
        "source_count": source_count,
    }


def _build_stats(data: dict[str, Any]) -> dict[str, int]:
    """构建 stats 字典"""
    stats = {
        "subdomains": len(data.get("subdomains", [])),
        "alive_hosts": len(data.get("alive_hosts", [])),
        "open_ports": sum(len(h.get("ports", [])) for h in data.get("alive_hosts", [])),
        "high_value": len(data.get("high_value", [])),
        "low_value": len(data.get("low_value", [])),
    }
    # APK 攻击面走独立分流，不产生子域名/存活主机，概览需另给计数
    mobile = data.get("mobile_assets")
    if mobile:
        stats["mobile_high_value"] = _mobile_high_count(mobile)
    return stats


# ============================================================
# 移动端资产（APK 攻击面）报告段
# ============================================================

MOBILE_LEGEND = (
    "图例：`[ ]`待测试 | `[x]`已测试(测透) | `[~]`未深入(需回访) | `[!]`跳过(附原因)\n"
    "> 资产行字段：`[状态][价值] 资产 | 包名 | 类型 | 暴露态 | 备注`；"
    "**未测 ≠ 安全**，本段只做发现与指纹，漏洞验证/利用移交 sec-workflow 阶段 B/C。"
)


def _mobile_high_items(mobile: dict[str, Any]) -> list[dict[str, Any]]:
    """高价值项：导出无权限组件 / Provider 无权限 / WebView 危险配置 / 已知 CVE"""
    items: list[dict[str, Any]] = []
    for c in mobile.get("components", []):
        if c.get("high_value"):
            items.append({
                "kind": "component",
                "value": c.get("name", ""),
                "type": c.get("type", ""),
                "exposure": "导出" if c.get("exported") else ("未确认" if c.get("exported") is None else "未导出"),
                "note": "；".join(c.get("risk", [])) or "高风险组件",
            })
    for w in mobile.get("webview", []):
        items.append({
            "kind": "webview",
            "value": w.get("matched", ""),
            "type": "WebView",
            "exposure": "危险配置",
            "note": w.get("snippet", ""),
        })
    for cve in mobile.get("cves", []):
        items.append({
            "kind": "cve",
            "value": cve.get("library", ""),
            "type": "库CVE",
            "exposure": f"已知 {cve.get('count', 0)} 条",
            "note": ", ".join(cve.get("vulnerabilities", [])[:5]),
        })
    return items


def _mobile_high_count(mobile: dict[str, Any]) -> int:
    return len(_mobile_high_items(mobile))


def _section(
    lines: list[str],
    title: str,
    rows: list[str],
    empty: str | None = None,
) -> None:
    """统一渲染一个 `###` 小节：标题 / 空行 / 内容行 / 空行

    :param rows: 已渲染好的行（调用方负责套 format）
    :param empty: rows 为空时补的一行；None 表示"无内容就整段不出现"（如置顶段）
    """
    if not rows and empty is None:
        return
    lines.append(f"### {title}")
    lines.append("")
    if rows:
        lines.extend(rows)
    else:
        lines.append(empty or "")
    lines.append("")


def _exposure(exported: bool | None) -> str:
    """把 exported 三态渲染成中文（None = manifest 未声明）"""
    if exported:
        return "导出"
    return "未注明" if exported is None else "未导出"


def _mobile_assets_block(data: dict[str, Any]) -> list[str]:
    """Markdown「移动端资产 (APK 攻击面)」段。无 mobile_assets 时返回空列表。"""
    mobile = data.get("mobile_assets")
    if not mobile:
        return []

    info = mobile.get("package_info", {}) or {}
    pkg = info.get("package", "") or "-"
    lines: list[str] = []
    lines.append("## 移动端资产 (APK 攻击面)")
    lines.append("")
    lines.append(MOBILE_LEGEND)
    lines.append("")
    lines.append(f"**包名**: {pkg}")
    lines.append(f"**版本**: {info.get('version_name', '-')} (code {info.get('version_code', '-')})")
    lines.append(f"**SDK**: min {info.get('min_sdk', '-')} / target {info.get('target_sdk', '-')}")
    lines.append(f"**APK**: {mobile.get('apk', '-')}")
    lines.append("")

    components = mobile.get("components", [])
    deeplinks = mobile.get("deeplinks", [])
    providers = mobile.get("providers", [])
    libraries = mobile.get("libraries", [])
    cves = mobile.get("cves", [])
    endpoints = mobile.get("endpoints", [])

    # ---- 高价值置顶（无内容则整段不出现） ----
    _section(lines, "高价值资产（置顶）", [
        f"- `[ ][高]` {item['value']} | {pkg} | {item['type']} | "
        f"{item['exposure']} | {item['note']}"
        for item in _mobile_high_items(mobile)
    ])

    # ---- 组件暴露面 ----
    _section(
        lines,
        "组件暴露面",
        [
            f"- `[{' ' if c.get('high_value') else '~'}][{'高' if c.get('high_value') else '低'}]` "
            f"{c.get('name', '')} | {pkg} | {c.get('type', '')} | "
            f"{_exposure(c.get('exported'))} (权限: {c.get('permission', '') or '-'}) | "
            f"{'；'.join(c.get('risk', [])) or '无已知暴露特征'}"
            for c in components
        ],
        "- `[!]` 未解析到组件（工具降级到字符串提取仍无证据）",
    )

    # ---- 入口面：deeplink ----
    _section(
        lines,
        "入口面 (deeplink)",
        [
            f"- `[ ][高]` {d.get('url', '')} | {pkg} | deeplink | "
            f"{d.get('scheme', '')} | 组件: {d.get('component', '')}"
            for d in deeplinks
        ],
        "- `[!]` 未发现 action=VIEW 且 scheme=http/https 的 deeplink",
    )

    # ---- 数据面：Provider ----
    _section(
        lines,
        "数据面 (Content Provider)",
        [
            f"- `[ ][{'高' if p.get('high_value') else '低'}]` {p.get('name', '')} | {pkg} | "
            f"provider | {_exposure(p.get('exported'))} | "
            f"{'；'.join(p.get('risk', [])) or '读写权限齐备'}"
            for p in providers
        ],
        "- `[!]` 未声明 Content Provider",
    )

    # ---- WebView 面 ----
    _section(
        lines,
        "WebView 面",
        [
            f"- `[ ][高]` {w.get('matched', '')} | {pkg} | WebView | 危险配置 | "
            f"{w.get('snippet', '')}"
            for w in mobile.get("webview", [])
        ],
        "- `[!]` 未命中 addJavascriptInterface / setAllowFileAccess(true) 等危险配置",
    )

    # ---- 库指纹 / CVE ----
    cve_map = {c.get("library", ""): c for c in cves}
    lib_rows: list[str] = []
    for lib in libraries:
        hit = cve_map.get(lib.get("name", ""))
        if hit:
            lib_rows.append(
                f"- `[ ][高]` {lib['name']} | {pkg} | 库 | 已知 {hit['count']} 条 CVE | "
                f"{', '.join(hit['vulnerabilities'][:5])}"
            )
        else:
            lib_rows.append(
                f"- `[~][低]` {lib['name']} | {pkg} | 库 | 未命中 OSV | "
                f"生态 {lib.get('ecosystem', '-')}"
            )
    _section(lines, "库指纹 / 已知 CVE", lib_rows,
             "- `[!]` 未识别到可查询的第三方库，OSV 未查询")

    # ---- 端点线索（超 50 条折叠） ----
    ep_rows = [
        f"- `[ ][低]` {ep.get('value', '')} | {pkg} | 端点 | - | 来源: {ep.get('kind', '')}"
        for ep in endpoints[:50]
    ]
    if len(endpoints) > 50:
        ep_rows.append(f"- （其余 {len(endpoints) - 50} 条见 JSON 报告）")
    _section(lines, "端点线索", ep_rows, "- `[!]` 未提取到 URL / api host 线索")

    # ---- 完整性声明 + 工具降级摘要 ----
    lines.append("### 完整性声明与工具降级")
    lines.append("")
    levels = mobile.get("levels", {}) or {}
    for key, level in levels.items():
        lines.append(f"- {key}: 实际使用 `{level}`")
    for msg in mobile.get("degraded", []) or []:
        lines.append(f"- 降级: {msg}")
    complete = bool(components) and bool(deeplinks)
    lines.append(
        f"- 完整性: 组件{'已解析' if components else '缺失'}，"
        f"deeplink{'已枚举' if deeplinks else '未发现'}，"
        f"结论 `{'基本完整' if complete else '不完整（见降级原因）'}`"
    )
    lines.append("")
    return lines



def _build_related_domains(
    subdomains: list[str], alive_hosts: list[dict[str, Any]], auth_scope: list[str]
) -> dict[str, list[str]]:
    """构建关联域名归属表"""
    related: dict[str, list[str]] = {
        "cdn_oss": [],
        "api_gateway": [],
        "same_brand_tld": [],
    }

    for host_info in alive_hosts:
        host = host_info.get("host", "")
        prefix = host.split(".")[0] if host else ""

        if prefix in CDN_OSS_PREFIXES and host not in related["cdn_oss"]:
            related["cdn_oss"].append(host)

        for kw in API_GATEWAY_KEYWORDS:
            if kw in prefix:
                if host not in related["api_gateway"]:
                    related["api_gateway"].append(host)
                break

    tld_groups: dict[str, list[str]] = {}
    for sub in subdomains:
        parts = sub.split(".")
        if len(parts) >= 2:
            base = ".".join(parts[-2:])
            tld_groups.setdefault(base, []).append(sub)
    for base, subs in tld_groups.items():
        if len(subs) > 1:
            sorted_subs = sorted(subs)[:20]
            entry = f"{base} ({len(subs)} 个): {', '.join(sorted_subs)}"
            if len(entry) > 200:
                entry = entry[:200] + "..."
            related["same_brand_tld"].append(entry)

    return related


def generate_md_report(
    data: dict[str, Any],
    auth_scope: list[str],
    elapsed: float,
    output_dir: str | None = None,
    meta: dict[str, Any] | None = None,
    stats: dict[str, int] | None = None,
) -> str:
    """生成 Markdown 格式报告"""
    out: Path = Path(output_dir) if output_dir else get_output_dir()
    out.mkdir(parents=True, exist_ok=True)

    date_str = datetime.now().strftime(REPORT_DATE_FORMAT)
    scope_str = "_".join(_safe_name(s) for s in auth_scope[:3])
    filename = f"资产待办清单_{scope_str}_{date_str}.md"
    filepath = out / filename

    # O5: meta/stats 由调用方（Phase 8）一次性构建后传入，避免 md/json 各算一遍
    if meta is None:
        meta = _build_meta(auth_scope, elapsed, data.get("quick_mode", False), data.get("source_count", 0))
    if stats is None:
        stats = _build_stats(data)
    lines = []

    lines.append("# 资产待办清单")
    lines.append("")
    lines.append(f"**授权范围**: {', '.join(auth_scope)}")
    lines.append(f"**扫描时间**: {meta['scan_time']}")
    lines.append(f"**耗时**: {elapsed:.1f}s")
    lines.append("")

    lines.append("## 统计概览")
    lines.append(f"- 子域名总数: {stats['subdomains']}")
    lines.append(f"- 存活主机: {stats['alive_hosts']}")
    lines.append(f"- 开放端口: {stats['open_ports']}")
    lines.append(f"- 高价值目标: {stats['high_value']}")
    lines.append(f"- 低价值目标: {stats['low_value']}")
    if data.get("mobile_assets"):
        lines.append(f"- 移动端高价值资产: {_mobile_high_count(data['mobile_assets'])}")
    lines.append("")

    high_value = data.get("high_value", [])
    if high_value:
        lines.append("## 高价值目标")
        lines.append("")
        for item in high_value:
            host = item.get("host", "")
            ip = item.get("ip", "")
            ports = item.get("ports", [])
            tech = item.get("tech", [])
            title = item.get("title", "")
            waf = item.get("waf", "None")
            lines.append(f"### {host}")
            lines.append(f"- IP: {ip}")
            lines.append(f"- 端口: {', '.join(str(p) for p in sorted(ports)) if ports else '无'}")
            if tech:
                lines.append(f"- 技术栈: {', '.join(tech)}")
            if title:
                lines.append(f"- 标题: {title}")
            lines.append(f"- WAF: {waf}")
            lines.append("")

    # 移动端资产段（--apk 分流时才有数据，Web 枚举时整段不输出）
    lines.extend(_mobile_assets_block(data))

    low_value = data.get("low_value", [])
    if low_value:
        lines.append("## 低价值目标")
        lines.append("")
        for item in low_value:
            host = item.get("host", "")
            ip = item.get("ip", "")
            ports = item.get("ports", [])
            lines.append(f"- {host} ({ip}) - 端口: {ports}")
        lines.append("")

    validation = data.get("validation", {})
    if validation:
        lines.append("## 验证结果")
        passed = validation.get("passed", False)
        lines.append(f"**整体**: {'通过' if passed else '未通过'}")
        for check in validation.get("checks", []):
            name = check.get("name", "")
            msg = check.get("message", "")
            cp = check.get("passed", False)
            lines.append(f"- [{'OK' if cp else 'FAIL'}] {name}: {msg}")
        lines.append("")

    lines.append("## Phase 7 覆盖结果")
    vuln_pass = data.get("vuln_pass", [])
    positive = [r for r in vuln_pass if (
        r.get("cors") in ("CORS_REFLECT_ACAC", "CORS_REFLECT_NO_CREDENTIALS")
        or r.get("open_redirect")
        or r.get("xss")
        or r.get("sensitive")
        or r.get("leak")
    )]
    if positive:
        lines.append("")
        for r in positive:
            host = r.get("host", "")
            items = []
            if r.get("cors") == "CORS_REFLECT_ACAC":
                items.append("CORS_REFLECT_ACAC")
            elif r.get("cors") == "CORS_REFLECT_NO_CREDENTIALS":
                items.append("CORS_REFLECT_NO_CREDENTIALS（反射任意源，无凭据）")
            if r.get("open_redirect"):
                detail = r.get("redirect_detail", "")
                items.append(f"开放重定向 {detail}" if detail else "开放重定向")
            if r.get("xss"):
                items.append("反射型XSS")
            if r.get("sensitive"):
                items.append(f"敏感文件: {', '.join(r['sensitive'])}")
            if r.get("leak"):
                items.append("栈帧泄露")
            if items:
                lines.append(f"- **{host}**: {'; '.join(items)}")
    else:
        lines.append("- 无阳性项")
    lines.append("")

    # ---- 逐资产测试覆盖 ----
    test_coverage = data.get("test_coverage", [])
    if test_coverage:
        lines.append("## 逐资产测试覆盖")
        lines.append("")
        for cov in test_coverage:
            host = cov.get("host", "")
            lines.append(f"### {host}")
            tested = cov.get("tested", [])
            not_tested = cov.get("not_tested", [])
            if tested:
                lines.append("- **已测**：")
                for t in tested:
                    lines.append(
                        f"  - {t['class']} → {t['playbook']} → {t['result']}"
                        f"（{t['detail']}）"
                    )
            else:
                lines.append("- **已测**：无（主机不可达/WAF拦截）")
            if not_tested:
                lines.append("- **未测**：")
                for nt in not_tested:
                    lines.append(
                        f"  - {nt['class']} → {nt['playbook']} → "
                        f"[{nt['reason']}] {nt['detail']}"
                    )
            ref = cov.get("results", "")
            lines.append(f"- **成果**：{ref}")
            lines.append("")

    # ---- 全局未测类汇总 ----
    coverage_summary = data.get("coverage_summary", {})
    by_class = coverage_summary.get("by_class", {})
    if by_class:
        lines.append("## 全局未测类汇总")
        lines.append("")
        lines.append("| 类 | 已测数 | 未测数 | 主要原因 |")
        lines.append("|---|---|---|---|")
        for cls, info in by_class.items():
            tested_n = info.get("tested", 0)
            not_tested_n = info.get("not_tested", 0)
            if not_tested_n > 0:
                reasons = info.get("reasons", {})
                main_reason = max(reasons.items(), key=lambda x: x[1])[0] if reasons else "-"
            else:
                main_reason = "-"
            lines.append(f"| {cls} | {tested_n} | {not_tested_n} | {main_reason} |")
        lines.append("")
        lines.append(
            "> 说明：**未测 ≠ 安全**，仅表示本次红线/自动化范围未覆盖；"
            "红线外类需扩大授权后用对应 playbook 验证。"
        )
        lines.append("")

    lines.append(sep_line())
    lines.append("*由 ReconBot v2.0 生成*")

    # O4: 逐行写盘，避免先 "\n".join 拼出整份大字符串再一次性 write
    # （内容仍先收集在 lines 中，并非边生成边写）
    with open(filepath, "w", encoding=REPORT_ENCODING) as f:
        for line in lines:
            f.write(line)
            f.write("\n")
    return str(filepath)


def generate_json_report(
    data: dict[str, Any],
    auth_scope: list[str],
    elapsed: float,
    output_dir: str | None = None,
    meta: dict[str, Any] | None = None,
    stats: dict[str, int] | None = None,
) -> str:
    """生成 JSON 格式报告"""
    out: Path = Path(output_dir) if output_dir else get_output_dir()
    out.mkdir(parents=True, exist_ok=True)

    date_str = datetime.now().strftime(REPORT_DATE_FORMAT)
    scope_str = "_".join(_safe_name(s) for s in auth_scope[:3])
    filename = f"资产待办清单_{scope_str}_{date_str}.json"
    filepath = out / filename

    # O5: meta/stats 由调用方（Phase 8）一次性构建后传入
    if meta is None:
        meta = _build_meta(auth_scope, elapsed, data.get("quick_mode", False), data.get("source_count", 0))
    if stats is None:
        stats = _build_stats(data)
    # Phase 8 会在校验前回写；单独调用本函数时再按需计算，避免重复计算
    related = data.get("related_domains") or _build_related_domains(
        data.get("subdomains", []),
        data.get("alive_hosts", []),
        auth_scope,
    )
    validation = data.get("validation", {})
    tools_info = data.get("tools", {})

    report = {
        "meta": meta,
        "stats": stats,
        # 枚举结果必须进入机器可读报告：非存活子域此前只贡献了 stats 里的一个数字
        "subdomains": data.get("subdomains", []),
        "high_value": data.get("high_value", []),
        "low_value": data.get("low_value", []),
        "related_domains": related,
        "waf_results": data.get("waf_results", []),
        "vuln_pass": data.get("vuln_pass", []),
        "test_coverage": data.get("test_coverage", []),
        "coverage_summary": data.get("coverage_summary", {}),
        "validation": validation,
        "tools": tools_info,
    }
    # 移动端资产与 MD 同源：只有 --apk 分流才输出该键，Web 报告保持 12 键
    if data.get("mobile_assets"):
        report["mobile_assets"] = data["mobile_assets"]

    # json.dump 会按 token 逐段 write，TextIOWrapper 上成千上万次小写极慢
    # （实测 5000 主机：dump 3371ms vs dumps 一次写 456ms，7.4x，输出逐字节一致）。
    # 超大结果（>1 万主机，约 40MB 字符串）退回流式 dump，避免峰值内存过高。
    with open(filepath, "w", encoding=REPORT_ENCODING) as f:
        if len(data.get("alive_hosts", [])) <= JSON_INLINE_MAX_HOSTS:
            f.write(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            json.dump(report, f, ensure_ascii=False, indent=2)
    return str(filepath)


TSV_HEADER = (
    "host\tip\tscheme\tstatus\ttitle\ttech\twaf\tvalue\t"
    "cors\tor\txss\tsens\tleak\t"
    "tested_classes\tnot_tested_reasons\tresult_ref"
)


def _coverage_map(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """建立 host -> coverage 索引"""
    return {c.get("host", ""): c for c in data.get("test_coverage", [])}


def _tsv_tested_classes(cov: dict[str, Any] | None) -> str:
    """coverage -> tested_classes 紧凑串"""
    if not cov:
        return "-"
    classes = [t["class"] for t in cov.get("tested", [])]
    return ",".join(classes) if classes else "-"


def _tsv_not_tested_reasons(cov: dict[str, Any] | None) -> str:
    """coverage -> not_tested_reasons 紧凑串 (class:reason,...)"""
    if not cov:
        return "-"
    parts = [f"{nt['class']}:{nt['reason']}" for nt in cov.get("not_tested", [])
             if nt.get("reason")]
    return ",".join(parts) if parts else "-"


def _tsv_result_ref(cov: dict[str, Any] | None) -> str:
    """coverage -> result_ref"""
    if not cov:
        return "-"
    ref = cov.get("results", "") or "-"
    return ref.replace("\t", " ").replace("\n", " ")


def generate_tsv_report(
    data: dict[str, Any], auth_scope: list[str], output_dir: str | None = None
) -> str:
    """
    生成固定列 TSV（16列）: 每行列数恒定，空值写 -，多值写 ,
    """
    out: Path = Path(output_dir) if output_dir else get_output_dir()
    out.mkdir(parents=True, exist_ok=True)

    date_str = datetime.now().strftime(REPORT_DATE_FORMAT)
    scope_str = "_".join(_safe_name(s) for s in auth_scope[:3])
    filename = f"资产待办清单_{scope_str}_{date_str}.hosts.tsv"
    filepath = out / filename

    # 建立 vuln_pass 索引: host -> result
    vuln_map = {}
    for r in data.get("vuln_pass", []):
        vuln_map[r.get("host", "")] = r

    # 建立 coverage 索引
    cov_map = _coverage_map(data)

    # 建立 high/low value 索引
    high_hosts = {h.get("host", "") for h in data.get("high_value", [])}

    # D3 流式写盘: 逐行写入 TSV，避免全量列表驻留内存
    with open(filepath, "w", encoding=REPORT_ENCODING) as f:
        f.write(TSV_HEADER + "\n")
        for h in data.get("alive_hosts", []):
            host = h.get("host", "-") or "-"
            ip = h.get("ip", "-") or "-"
            scheme = h.get("scheme", "-") or "-"
            raw_status = h.get("status_code")
            status = "-" if raw_status is None else str(raw_status)
            title = (h.get("title", "-") or "-").replace("\t", " ").replace("\n", " ")
            tech = ",".join(h.get("tech") or []) or "-"
            waf = h.get("waf", "-") or "-"
            value = "high" if host in high_hosts else "low"

            v = vuln_map.get(host, {})
            cors = v.get("cors", "-") or "-"
            or_val = "Y" if v.get("open_redirect") else "-"
            xss = "Y" if v.get("xss") else "-"
            sens = ",".join(v.get("sensitive") or []) or "-"
            leak = "Y" if v.get("leak") else "-"

            cov = cov_map.get(host)
            tested_classes = _tsv_tested_classes(cov)
            not_tested_reasons = _tsv_not_tested_reasons(cov)
            result_ref = _tsv_result_ref(cov)

            f.write("\t".join([
                host, ip, scheme, status, title, tech, waf, value,
                cors, or_val, xss, sens, leak,
                tested_classes, not_tested_reasons, result_ref,
            ]) + "\n")
    return str(filepath)
