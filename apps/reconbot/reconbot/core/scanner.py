"""
扫描编排器
协调各模块执行顺序: Phase 0-8
- Phase 0: 工具检查
- Phase 1: 子域名枚举
- Phase 2: 存活检测
- Phase 3: WAF 检测
- Phase 4: 指纹识别
- Phase 5: 端口扫描
- Phase 6: 价值分类
- Phase 7: 漏洞类覆盖 pass（可跳过）
- Phase 8: 报告生成
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any

from reconbot.core.audit import log_phase, setup_logger
from reconbot.core.constants import HIGH_VALUE_KEYWORDS
from reconbot.core.coverage import build_coverage_summary, build_test_coverage
from reconbot.core.rate_limiter import AdaptiveRateLimiter, WafBlockDetector
from reconbot.core.report import (
    _build_meta,
    _build_related_domains,
    _build_stats,
    generate_json_report,
    generate_md_report,
    generate_tsv_report,
)
from reconbot.core.tool_checker import check_tools_print
from reconbot.core.validator import validate_scan_results
from reconbot.modules.alive import check_alive
from reconbot.modules.fingerprint import Fingerprinter
from reconbot.modules.portscan import PortScanner
from reconbot.modules.subdomain import SubdomainEnumerator
from reconbot.modules.vulnpass import VulnPass
from reconbot.modules.waf import WafDetector


class Scanner:
    """ReconBot 扫描编排器"""

    def __init__(
        self,
        auth_scope: list[str],
        output_dir: str | None = None,
        quick: bool = False,
        skip_fingerprint: bool = False,
        skip_portscan: bool = False,
        skip_waf: bool = False,
        json_output: bool = True,
        md_output: bool = True,
        skip_vulnpass: bool = False,
        smoke: int = 0,
        tsv_output: bool = True,
        logger: Any = None,
        parallel_phases: bool = False,
        vulnpass_concurrency: int = 1,
    ):
        self.auth_scope = auth_scope
        self.output_dir = output_dir
        self.quick = quick
        self.skip_fingerprint = skip_fingerprint
        self.skip_portscan = skip_portscan
        self.skip_waf = skip_waf
        self.skip_vulnpass = skip_vulnpass
        self.smoke = smoke
        self.tsv_output = tsv_output
        self.json_output = json_output
        self.md_output = md_output
        self.logger = logger or setup_logger()
        # O6: opt-in 的 Phase 4/5 并行。Phase 3(WAF) 始终串行，见 _phases_4_5_parallel
        self.parallel_phases = parallel_phases
        # Phase 7 默认串行；并发只重叠 RTT，请求发起间隔仍受全局限速约束
        self.vulnpass_concurrency = max(1, vulnpass_concurrency)

        self.rate_limiter = AdaptiveRateLimiter()
        self.block_detector = WafBlockDetector()

        self.data: dict[str, Any] = {
            "subdomains": [],
            "subdomain_sources": {},
            "per_domain_sources": {},
            "alive_hosts": [],
            "high_value": [],
            "low_value": [],
            "waf_results": [],
            "validation": {},
            "tools": {},
            "related_domains": {},
            "source_count": 0,
            "quick_mode": quick,
            "vuln_pass": [],
            "test_coverage": [],
            "coverage_summary": {},
        }
        self.tools_info: dict[str, Any] = {}
        self._resumed_hosts: set[str] = set()
        # 断点续跑：run() 入口固化，中断收尾时仍能沿用同一份跳过集合
        self._resume_completed: set[str] = set()
        # Phase 7 已探测主机（含前次运行已完成的主机），逐台记录，
        # 保证中断后再次进入只补测剩余主机，不重复发包
        self._vuln_probed: set[str] = set()
        # 收尾阶段完成标记: 中断收尾只补跑未完成阶段，避免重跑导致
        # 价值列表翻倍 / 重复向目标发探测请求 / 校验误报
        self._phase6_done: bool = False
        self._phase7_done: bool = False
        self._phase8_done: bool = False

    def run(self, resume_completed: set[str] | None = None) -> dict[str, Any]:
        """
        执行完整扫描流程
        :param resume_completed: 断点续跑，已完成主机集合（host 字符串）
        """
        start_time = time.time()
        self._resume_completed = set(resume_completed or ())

        self._phase_0_tools()
        self._phase_1_subdomains()
        self._phase_2_alive()
        if not self.skip_waf:
            self._phase_3_waf()
        if self.parallel_phases and not (self.skip_fingerprint or self.skip_portscan):
            self._phases_4_5_parallel()
        else:
            if not self.skip_fingerprint:
                self._phase_4_fingerprint()
            if not self.skip_portscan:
                self._phase_5_portscan()
        self._phase_6_classify()
        if not self.skip_vulnpass:
            self._phase_7_vulnpass(resume_completed)
        elapsed = time.time() - start_time
        self._phase_8_report(elapsed)

        self.logger.info(f"扫描完成，总耗时: {elapsed:.1f}s")

        return self.data

    def _phase_0_tools(self) -> None:
        """Phase 0: 工具可用性检查"""
        log_phase(self.logger, 0, "工具检查")
        self.tools_info = check_tools_print(self.logger)
        self.data["tools"] = self.tools_info

    def _phase_1_subdomains(self) -> None:
        """Phase 1: 子域名枚举"""
        log_phase(self.logger, 1, "子域名枚举")
        all_subdomains: set[str] = set()
        source_results: dict[str, set[str]] = {}
        per_domain: dict[str, dict[str, list[str]]] = {}

        for domain in self.auth_scope:
            clean_domain = domain.removeprefix("*.")
            self.logger.info(f"  枚举域名: {clean_domain}")

            enumerator = SubdomainEnumerator(
                clean_domain, self.tools_info, self.logger, self.quick
            )
            subdomains = enumerator.enumerate()
            all_subdomains.update(subdomains)

            domain_sources = enumerator.get_source_results()
            per_domain[clean_domain] = domain_sources

            for source, domains in domain_sources.items():
                source_results.setdefault(source, set()).update(domains)

        self.data["subdomains"] = sorted(all_subdomains)
        self.data["subdomain_sources"] = {
            s: list(d) for s, d in source_results.items()
        }
        self.data["per_domain_sources"] = per_domain
        self.data["source_count"] = len([s for s, d in source_results.items() if d])

        self.logger.info(f"  子域名枚举完成: {len(all_subdomains)} 个，{self.data['source_count']} 个有效源")

    def _phase_2_alive(self) -> None:
        """Phase 2: 存活检测"""
        log_phase(self.logger, 2, "存活检测")
        subdomains = self.data["subdomains"]
        if not subdomains:
            self.logger.info("  无子域名，跳过存活检测")
            return

        # 开启指纹时由 Phase 4 用已下载正文回填 title，这里省掉每台一次 GET
        alive_hosts = check_alive(
            subdomains, self.logger, self.quick,
            fetch_title=self.skip_fingerprint,
        )

        # P0 附加: 补 scheme 与 checked_at（下游需知存活判定口径与时点）
        now_iso = datetime.now().isoformat(timespec="seconds")
        for h in alive_hosts:
            url = h.get("url", "")
            h.setdefault("scheme", url.split("://")[0] if "://" in url else "")
            h.setdefault("checked_at", now_iso)

        # smoke 模式: 只取前 N 台跑全 Phase
        if self.smoke > 0 and len(alive_hosts) > self.smoke:
            self.logger.info(f"  smoke 模式: 取前 {self.smoke}/{len(alive_hosts)} 台")
            alive_hosts = alive_hosts[:self.smoke]

        self.data["alive_hosts"] = alive_hosts

    def _phase_3_waf(self) -> None:
        """Phase 3: WAF 检测"""
        log_phase(self.logger, 3, "WAF 检测")
        alive_hosts = self.data["alive_hosts"]
        if not alive_hosts:
            return

        detector = WafDetector(self.rate_limiter, self.block_detector)
        waf_results = detector.detect_all(alive_hosts, self.logger)
        self.data["waf_results"] = waf_results

        waf_map = {r["host"]: r for r in waf_results}
        for host_info in alive_hosts:
            host = host_info.get("host", "")
            waf_info = waf_map.get(host, {})
            host_info["waf"] = waf_info.get("waf", "None")
            if self.rate_limiter.current_rate < 10:
                host_info["recommended_rate"] = self.rate_limiter.current_rate

    def _phase_4_fingerprint(self) -> None:
        """Phase 4: 指纹识别"""
        log_phase(self.logger, 4, "指纹识别")
        alive_hosts = self.data["alive_hosts"]
        if not alive_hosts:
            return

        # O3 原地扩展: fingerprint_all 已就地修改每个 host_info 的 tech 字段
        # 且返回的仍是同一批 dict 对象，故保留原 list、不再整体替换（避免新旧两份瞬态共存）
        fingerprinter = Fingerprinter()
        fingerprinter.fingerprint_all(alive_hosts, self.logger)

    def _phase_5_portscan(self) -> None:
        """Phase 5: 端口扫描"""
        log_phase(self.logger, 5, "端口扫描")
        alive_hosts = self.data["alive_hosts"]
        if not alive_hosts:
            return

        scanner = PortScanner(self.tools_info, self.logger)
        # O3 原地扩展: scan_all 已就地写入 ports 并返回同一 list 对象
        scanner.scan_all(alive_hosts)

    def _phases_4_5_parallel(self) -> None:
        """
        O6: Phase 4(指纹) 与 Phase 5(端口) 并行 —— 仅 opt-in（--parallel-phases）

        为什么 Phase 3(WAF) 不参与并行:
        WafDetector 是唯一消费共享 rate_limiter / block_detector 的阶段。把它与
        其他阶段并发会放大瞬时请求速率，使自适应限速与封锁退避的语义失真 —— 这会
        削弱合规能力，故保持串行在前。

        安全兜底: 进入并行前若已检测到 WAF 封锁，退回串行，遵循既有退避行为。
        """
        log_phase(self.logger, 4, "指纹识别 + 端口扫描（并行）")
        alive_hosts = self.data["alive_hosts"]
        if not alive_hosts:
            return

        if self.block_detector.is_blocked():
            self.logger.info("  检测到 WAF 封锁冷却中，退回串行执行以遵循退避策略")
            self._phase_4_fingerprint()
            self._phase_5_portscan()
            return

        fingerprinter = Fingerprinter()
        scanner = PortScanner(self.tools_info, self.logger)

        # 两阶段写入同一批 dict 的不同键（tech / ports），互不影响
        with ThreadPoolExecutor(max_workers=2, thread_name_prefix="phase45") as executor:
            futures = {
                executor.submit(
                    fingerprinter.fingerprint_all, alive_hosts, self.logger
                ): "指纹识别",
                executor.submit(scanner.scan_all, alive_hosts): "端口扫描",
            }
            for future in as_completed(futures):
                name = futures[future]
                exc = future.exception()
                if exc is not None:
                    self.logger.warning(f"  [{name}] 并行任务异常: {exc}")

    def _phase_6_classify(self) -> None:
        """Phase 6: 价值分类（幂等: 重复调用不会重复累积）"""
        log_phase(self.logger, 6, "价值分类")

        # 幂等保护: 清空上一轮结果，避免中断收尾重跑时同一主机被重复收录
        self.data["high_value"] = []
        self.data["low_value"] = []

        alive_hosts = self.data["alive_hosts"]
        for host_info in alive_hosts:
            host = host_info.get("host", "")
            ports = host_info.get("ports", [])
            tech = host_info.get("tech", [])
            title = host_info.get("title", "")

            clues = []
            combined = f"{host} {' '.join(tech)} {title}".lower()

            for kw in HIGH_VALUE_KEYWORDS:
                if kw in combined:
                    clues.append(kw)

            if ports:
                interesting_ports = [p for p in ports if p not in (80, 443)]
                if interesting_ports:
                    clues.append(f"非标端口: {interesting_ports}")

            if clues:
                host_info["high_value_clues"] = clues
                self.data["high_value"].append(host_info)
            else:
                host_info["value_reason"] = ""
                self.data["low_value"].append(host_info)

        self.logger.info(
            f"  价值分类: 高价值 {len(self.data['high_value'])}，"
            f"低价值 {len(self.data['low_value'])}"
        )
        self._phase6_done = True

    def _record_vuln_result(self, result: dict[str, Any]) -> None:
        """Phase 7 单台结果即时落盘（on_result 回调）。

        中断时已测结果不丢失；再次进入 Phase 7 时按 host 去重，不会重复发包。
        """
        host = result.get("host", "")
        if host and host in self._vuln_probed:
            return
        if host:
            self._vuln_probed.add(host)
        self.data["vuln_pass"].append(result)

    def _phase_7_vulnpass(self, resume_completed: set[str] | None = None) -> None:
        """Phase 7: 漏洞类覆盖 pass（只读探测）

        结果逐台写入 data["vuln_pass"]，因此中断后再次调用只会补测尚未探测的
        主机，已探测过的目标不会被重复请求。
        """
        log_phase(self.logger, 7, "漏洞类覆盖 pass")
        alive_hosts = self.data["alive_hosts"]
        if not alive_hosts:
            self._phase7_done = True
            return

        # 断点续跑集合 = run() 入口固化值 ∪ 本次显式传入值 ∪ 本轮已探测主机
        skip_hosts = set(self._resume_completed)
        if resume_completed:
            skip_hosts |= set(resume_completed)
        self._resumed_hosts |= {
            h.get("host", "") for h in alive_hosts if h.get("host", "") in skip_hosts
        }
        self._vuln_probed |= self._resumed_hosts

        targets = [h for h in alive_hosts if h.get("host", "") not in self._vuln_probed]
        skipped = len(alive_hosts) - len(targets)
        if skipped:
            self.logger.info(f"  断点续跑: 跳过已完成/已探测 {skipped} 台")

        vuln_pass = VulnPass(
            auth_scope=self.auth_scope,
            rate_limiter=self.rate_limiter,
            block_detector=self.block_detector,
            logger=self.logger,
            concurrency=self.vulnpass_concurrency,
        )
        vuln_pass.run(targets, on_result=self._record_vuln_result)

        # 并发完成顺序不确定，落盘后排序保证报告可复现
        self.data["vuln_pass"].sort(key=lambda r: r.get("host", ""))
        results = self.data["vuln_pass"]
        positive = [r for r in results if (
            r.get("cors") in ("CORS_REFLECT_ACAC", "CORS_REFLECT_NO_CREDENTIALS")
            or r.get("open_redirect")
            or r.get("xss")
            or r.get("sensitive")
            or r.get("leak")
        )]
        self.logger.info(f"  Phase 7 阳性项: {len(positive)}")
        self._phase7_done = True

    def finish_partial_report(self, elapsed: float = 0.0) -> None:
        """
        中断收尾: 只补跑尚未完成的收尾阶段，已完成的绝不重跑。

        注意: 这里**不会**补跑 Phase 7。Phase 7 是网络探测阶段，用户按下
        Ctrl-C 就代表停止发包；已测结果由 _record_vuln_result 逐台落盘，
        报告直接使用这部分数据。

        重跑另外两个阶段的后果:
        - Phase 6 重跑 → high_value/low_value 同一主机被收录两次
        - Phase 8 重跑 → subdomain_sources 已被裁掉，完整性校验会误报"源数量不足"
        """
        if not self._phase6_done:
            self._phase_6_classify()
        if not self._phase8_done:
            self._phase_8_report(elapsed)

    def _phase_8_report(self, elapsed: float = 0.0) -> None:
        """Phase 8: 报告生成（含逐资产测试覆盖标注）"""
        log_phase(self.logger, 8, "报告生成")

        # 关联域名归属表必须在 validator 之前写回 data，否则校验项
        # "关联域名归属表"会永远显示未生成（此前 report 只算局部变量，未回写）
        self.data["related_domains"] = _build_related_domains(
            self.data.get("subdomains", []),
            self.data.get("alive_hosts", []),
            self.auth_scope,
        )

        # 复用已算出的校验结果: 若上次 Phase 8 在裁掉 sources 后被打断，
        # 重跑时不能拿残缺 data 重新校验（会误报源数量不足）
        validation = self.data.get("validation") or validate_scan_results(
            self.data, self.tools_info
        )
        self.data["validation"] = validation

        # O2: 中间态释放。subdomain_sources / per_domain_sources 仅 Phase 0/1 与
        # validator 使用，validator 已跑完，Phase 8 报告与 coverage 均不再依赖，
        # 此处显式裁掉，避免巨型 dict 全生命周期驻留。
        self.data.pop("subdomain_sources", None)
        self.data.pop("per_domain_sources", None)

        # 构建逐资产测试覆盖（不发起新请求，仅基于已采集数据标注）
        # Phase 8 被 --no-vulnpass 跳过时，已测类应标 not_automated 而非探测失败
        vulnpass_skipped = self.skip_vulnpass
        self.data["test_coverage"] = build_test_coverage(
            self.data.get("alive_hosts", []),
            self.data.get("vuln_pass", []),
            tested_hosts=self._resumed_hosts,
            vulnpass_skipped=vulnpass_skipped,
        )
        self.data["coverage_summary"] = build_coverage_summary(self.data["test_coverage"])
        cov = self.data["coverage_summary"]
        self.logger.info(
            f"  覆盖标注: {cov.get('hosts_total', 0)} 台, "
            f"全类已测 {cov.get('hosts_with_full_test', 0)} 台"
        )

        # O5: meta/stats 一次性构建，md 与 json 共用，避免重复计算
        meta = _build_meta(
            self.auth_scope, elapsed, self.data.get("quick_mode", False),
            self.data.get("source_count", 0),
        )
        stats = _build_stats(self.data)

        if self.md_output:
            md_path = generate_md_report(
                self.data, self.auth_scope, elapsed, self.output_dir,
                meta=meta, stats=stats,
            )
            self.logger.info(f"  Markdown 报告: {md_path}")

        if self.json_output:
            json_path = generate_json_report(
                self.data, self.auth_scope, elapsed, self.output_dir,
                meta=meta, stats=stats,
            )
            self.logger.info(f"  JSON 报告: {json_path}")

        if self.tsv_output:
            tsv_path = generate_tsv_report(self.data, self.auth_scope, self.output_dir)
            self.logger.info(f"  TSV 报告: {tsv_path}")

        self._phase8_done = True
