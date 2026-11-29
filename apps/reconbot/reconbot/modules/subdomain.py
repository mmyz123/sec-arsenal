"""
多源子域名枚举模块
支持: subfinder, assetfinder, crt.sh, openssl SAN, theHarvester, katana, amass
三级降级策略，全部通过 run_cmd 统一编码
"""
from __future__ import annotations

import json
import re
import socket
import ssl
import subprocess
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from urllib.parse import urlparse

from reconbot.core.constants import (
    AMASS_TIMEOUT,
    ASSETFINDER_TIMEOUT,
    CURL_TIMEOUT,
    HARVESTER_TIMEOUT,
    KATANA_TIMEOUT,
    OPENSSL_TIMEOUT,
    SUBFINDER_TIMEOUT,
)
from reconbot.core.util import run_cmd


class SubdomainEnumerator:
    """多源子域名枚举器"""

    def __init__(
        self,
        target_domain: str,
        tools_info: dict[str, Any],
        logger: Any = None,
        quick: bool = False,
    ) -> None:
        self.target_domain = target_domain
        self.tools = tools_info
        self.logger = logger
        self.quick = quick
        self._results: dict[str, list[str]] = {}
        self._log = logger

    def enumerate(self) -> list[str]:
        """执行所有可用源的子域名枚举"""
        sources = self._build_source_list()
        if not sources:
            # 无可用源时直接返回，避免 ThreadPoolExecutor(max_workers=0) 抛错
            return []
        all_subdomains = set()

        with ThreadPoolExecutor(max_workers=min(len(sources), 5)) as executor:
            futures = {}
            for source_name, func, args in sources:
                future = executor.submit(func, *args)
                futures[future] = source_name

            for future in as_completed(futures):
                source_name = futures[future]
                try:
                    domains = future.result()
                    if domains:
                        all_subdomains.update(domains)
                        self._results[source_name] = list(domains)
                        if self.logger:
                            self.logger.info(f"  [{source_name}] -> {len(domains)} 条")
                except Exception as e:
                    if self.logger:
                        self.logger.warning(f"  [{source_name}] 失败: {e}")

        return sorted(all_subdomains)

    def get_source_results(self) -> dict[str, list[str]]:
        """返回每个源的枚举结果"""
        return dict(self._results)

    def _installed(self, name: str) -> bool:
        """外部命令是否真的可执行。

        check_tool 的 available 语义是"有降级方案即算可用"，level=script 时
        cmd 为空——这类源没有 Python 兜底，必须跳过，否则每轮都在空跑。
        """
        return bool(self.tools.get(name, {}).get("cmd"))

    def _build_source_list(self) -> list[tuple[str, Callable[..., Any], list[str]]]:
        """根据工具可用性构建源列表"""
        sources = []
        if self._installed("subfinder"):
            sources.append(("subfinder", self._run_subfinder, [self.target_domain]))
        if self._installed("assetfinder"):
            sources.append(("assetfinder", self._run_assetfinder, [self.target_domain]))
        if self._installed("crtsh"):
            sources.append(("crt.sh", self._query_crtsh, [self.target_domain]))
        # openssl SAN 有纯 Python ssl 兜底，available 即可
        if self.tools.get("openssl", {}).get("available"):
            sources.append(("openssl SAN", self._query_openssl_san, [self.target_domain]))
        if self._installed("katana") and not self.quick:
            sources.append(("katana", self._run_katana, [self.target_domain]))
        if self._installed("theHarvester") and not self.quick:
            sources.append(("theHarvester", self._run_harvester, [self.target_domain]))
        if self._installed("amass") and not self.quick:
            sources.append(("amass", self._run_amass, [self.target_domain]))
        return sources

    def _run_subfinder(self, domain: str) -> set[str]:
        """执行 subfinder 子域名枚举"""
        result = run_cmd(
            ["subfinder", "-d", domain, "-silent", "-all"],
            timeout=SUBFINDER_TIMEOUT,
        )
        return self._filter_scope(self._parse_lines(result.stdout), domain)

    def _run_assetfinder(self, domain: str) -> set[str]:
        """执行 assetfinder 子域名枚举"""
        result = run_cmd(
            ["assetfinder", "--subs-only", domain],
            timeout=ASSETFINDER_TIMEOUT,
        )
        return self._filter_scope(self._parse_lines(result.stdout), domain)

    def _query_crtsh(self, domain: str) -> set[str]:
        """通过 crt.sh 证书透明度日志查询"""
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        result = run_cmd(
            # 不加 -k：TLS 校验必须保留
            ["curl", "-sL", "--max-time", str(CURL_TIMEOUT), url],
            timeout=CURL_TIMEOUT + 5,
        )
        domains: set[str] = set()
        try:
            entries = json.loads(result.stdout)
            for entry in entries:
                name = entry.get("name_value", "")
                for line in name.split("\n"):
                    line = line.strip().lower()
                    if (line.endswith(f".{domain}") or line == domain) and not line.startswith("*"):
                        domains.add(line)
        except (json.JSONDecodeError, TypeError):
            pass
        return domains

    def _query_openssl_san(self, domain: str) -> set[str]:
        """通过 OpenSSL 查询 SAN 字段"""
        domains: set[str] = set()
        try:
            result = run_cmd(
                ["openssl", "s_client", "-connect", f"{domain}:443",
                 "-showcerts"],
                timeout=OPENSSL_TIMEOUT,
            )
            output = (result.stdout or "") + (result.stderr or "")
            san_match = re.search(r"Subject Alternative Name:.*?DNS:([^\n]+)", output)
            if san_match:
                san_str = san_match.group(1)
                for part in san_str.split(","):
                    part = part.strip()
                    if part.startswith("DNS:"):
                        part = part[4:]
                    part = part.strip().lower()
                    if (part.endswith(f".{domain}") or part == domain) and not part.startswith("*"):
                        domains.add(part)
        except Exception as e:
            if self._log:
                self._log.warning(f"[openssl SAN] 查询失败 {domain}: {e}")
        if not domains:
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with (
                    socket.create_connection((domain, 443), timeout=5) as sock,
                    ctx.wrap_socket(sock, server_hostname=domain) as ssock,
                ):
                    cert = ssock.getpeercert(binary_form=True)
                    if cert:
                        proc = subprocess.run(
                            ["openssl", "x509", "-inform", "DER", "-noout", "-text"],
                            input=cert, capture_output=True, timeout=10,
                        )
                        text = proc.stdout.decode("utf-8", errors="replace")
                        san_match = re.search(r"Subject Alternative Name:.*?DNS:([^\n]+)", text)
                        if san_match:
                            for part in san_match.group(1).split(","):
                                part = part.strip()
                                if part.startswith("DNS:"):
                                    part = part[4:]
                                part = part.strip().lower()
                                if (part.endswith(f".{domain}") or part == domain) and not part.startswith("*"):
                                    domains.add(part)
            except Exception as e:
                if self._log:
                    self._log.warning(f"[openssl SAN] 备用查询失败 {domain}: {e}")
        return domains

    def _run_katana(self, domain: str) -> set[str]:
        """执行 katana 爬虫发现子域名"""
        result = run_cmd(
            ["katana", "-u", f"https://{domain}", "-d", "2", "-silent",
             "-jc", "-ef", "css,png,jpg,gif,svg,woff,ico"],
            timeout=KATANA_TIMEOUT,
        )
        domains: set[str] = set()
        # katana 输出是 URL，不能走 _parse_lines（它会过滤 http 开头的行）
        for raw in (result.stdout or "").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            try:
                parsed = urlparse(line)
                host = parsed.hostname
                if host and (host.endswith(f".{domain}") or host == domain) and not host.startswith("www."):
                    domains.add(host)
            except Exception as e:
                if self._log:
                    self._log.debug(f"[katana] URL 解析失败 {line}: {e}")
        return domains

    def _run_harvester(self, domain: str) -> set[str]:
        """执行 theHarvester 子域名枚举"""
        result = run_cmd(
            ["theHarvester", "-d", domain, "-b", "all"],
            timeout=HARVESTER_TIMEOUT,
        )
        domains: set[str] = set()
        for line in self._parse_lines(result.stdout):
            if line.endswith(f".{domain}") or line == domain:
                domains.add(line.lower())
        return domains

    def _run_amass(self, domain: str) -> set[str]:
        """执行 amass 子域名枚举"""
        result = run_cmd(
            ["amass", "enum", "-passive", "-d", domain],
            timeout=AMASS_TIMEOUT,
        )
        return self._filter_scope(self._parse_lines(result.stdout), domain)

    def _filter_scope(self, names: set[str], domain: str) -> set[str]:
        """只保留属于目标域的条目。

        subfinder -all / assetfinder / amass 都可能吐出无关域名（历史证书、
        关联公司等）。不过滤就会把域外主机带进存活检测、端口扫描和 Phase 7，
        变成越权扫描——这是本项目的合规红线。
        """
        base = domain.strip().lower().rstrip(".")
        if not base:
            return set()
        kept = {n for n in names if n == base or n.endswith("." + base)}
        dropped = len(names) - len(kept)
        if dropped and self._log:
            self._log.debug(f"  [scope] 丢弃域外结果 {dropped} 条 (domain={base})")
        return kept

    def _parse_lines(self, text: str) -> set[str]:
        """解析命令输出为子域名集合"""
        domains: set[str] = set()
        if not text:
            return domains
        for line in text.splitlines():
            line = line.strip().lower()
            if not line or line.startswith("#") or line.startswith("["):
                continue
            if " " in line:
                parts = line.split()
                line = parts[0]
            if "." in line and not line.startswith(".") and not line.startswith("http"):
                line = line.rstrip("/")
                if ":" in line:
                    line = line.split(":")[0]
                if re.match(r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)*\.[a-z]{2,}$", line):
                    domains.add(line)
        return domains
