"""
扫描完整性校验模块
确保各阶段输出数据符合预期
"""
from __future__ import annotations

from typing import Any


def validate_scan_results(data: dict[str, Any], tools_info: dict[str, Any] | None = None) -> dict[str, Any]:
    """
    校验扫描结果的完整性
    返回: dict {passed, checks, errors, warnings}
    """
    checks: list[dict] = []
    errors: list[str] = []
    warnings: list[str] = []
    all_passed = True

    subdomains = data.get("subdomains", [])
    alive_hosts = data.get("alive_hosts", [])

    subdomain_sources = data.get("subdomain_sources", {})
    active_sources = [s for s, domains in subdomain_sources.items() if domains]
    source_check = {
        "name": "全局枚举源数量",
        "passed": len(active_sources) >= 2,
        "message": f"全局有效枚举源: {len(active_sources)} ({', '.join(active_sources[:10])}) {'[OK]' if len(active_sources) >= 2 else '[WARN] 源数量不足'}",
    }
    if not source_check["passed"]:
        all_passed = False
        warnings.append(str(source_check["message"]))
    checks.append(source_check)

    per_domain_sources = data.get("per_domain_sources", {})
    domain_coverage_issues = []
    for domain, sources in per_domain_sources.items():
        active = [s for s, domains in sources.items() if domains]
        if len(active) < 2:
            domain_coverage_issues.append(f"{domain}({len(active)}源)")
    domain_check = {
        "name": "每域名源数量",
        "passed": len(domain_coverage_issues) == 0,
        "message": f"所有 {len(per_domain_sources)} 个域名均有 >=2 源有效输出 {'[OK]' if not domain_coverage_issues else '[WARN] ' + str(domain_coverage_issues)}",
    }
    if not domain_check["passed"]:
        all_passed = False
        warnings.append(str(domain_check["message"]))
    checks.append(domain_check)

    alive_check = {
        "name": "存活校验完成",
        "passed": len(alive_hosts) > 0 or len(subdomains) == 0,
        "message": f"存活校验: {len(alive_hosts)}/{len(subdomains)} 存活",
    }
    if not alive_check["passed"]:
        warnings.append(str(alive_check["message"]))
    checks.append(alive_check)

    related = data.get("related_domains", {})
    related_check = {
        "name": "关联域名归属表",
        "passed": bool(related),
        "message": f"关联域名归属表: {'已生成' if related else '未生成'} {'[OK]' if related else '[WARN]'}",
    }
    if not related_check["passed"]:
        warnings.append(str(related_check["message"]))
    checks.append(related_check)

    return {
        "passed": all_passed,
        "checks": checks,
        "errors": errors,
        "warnings": warnings,
    }
