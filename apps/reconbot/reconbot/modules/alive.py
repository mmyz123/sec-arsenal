"""
存活检测模块
HEAD-first 优先探测，DNS 缓存解析，线程池并发
"""
from __future__ import annotations

import logging
import random
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

try:
    import requests

    HAS_REQUESTS = True
except ImportError:  # pragma: no cover - 依赖缺失时的兜底
    HAS_REQUESTS = False

from reconbot.core.constants import (
    ALIVE_POOL_SIZE,
    ALIVE_RETRY,
    ALIVE_STATUS_CODES,
    ALIVE_TIMEOUT,
    DNS_CACHE_TTL,
    REQUEST_HEADERS,
    USER_AGENTS,
)
from reconbot.core.http import build_session


class DnsCache:
    """线程安全 DNS 缓存"""

    def __init__(self, ttl: float | None = None) -> None:
        self._cache: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()
        self._ttl = ttl or DNS_CACHE_TTL

    def resolve(self, hostname: str) -> str | None:
        """解析域名并缓存结果"""
        now = time.time()
        with self._lock:
            if hostname in self._cache:
                ip, ts = self._cache[hostname]
                if now - ts < self._ttl:
                    return ip
        try:
            ip = socket.gethostbyname(hostname)
            with self._lock:
                self._cache[hostname] = (ip, now)
            return ip
        except socket.gaierror:
            return None

_dns_cache = DnsCache()


def cached_dns_resolve(hostname: str) -> str | None:
    """带缓存的 DNS 解析"""
    return _dns_cache.resolve(hostname)


def _build_session() -> Any:
    """构建 requests Session"""
    if not HAS_REQUESTS:
        return None
    return build_session(
        pool_size=ALIVE_POOL_SIZE,
        retries=ALIVE_RETRY,
        backoff=0.3,
        status_forcelist=[500, 502, 503, 504],
    )


def check_alive(
    hosts: list[str],
    logger: logging.Logger | None = None,
    quick: bool = False,
    fetch_title: bool = True,
    session: Any = None,
) -> list[dict[str, Any]]:
    """
    批量存活检测

    :param hosts: 子域名列表
    :param logger: 日志实例
    :param quick: 快速模式（跳过部分检测）
    :param fetch_title: 是否额外发 GET 抓 title。指纹阶段会自行下载正文并回填
        title，因此开启指纹时传 False 可省掉每台一次完整 GET
    :param session: 复用已有 Session（不传则新建）
    :return: 存活主机列表 [{host, ip, url, status_code, title, ...}]
    """
    if not hosts:
        return []

    alive_results = []
    session = session or _build_session()
    log = logger or logging.getLogger("reconbot")
    if session is None:
        # requests 不可用时应整体跳过，而不是对每台主机抛 AttributeError
        if logger:
            logger.warning("  requests 不可用，跳过存活检测")
        return []

    def probe_host(host: str) -> dict[str, Any] | None:
        ip = cached_dns_resolve(host)
        if not ip:
            return None

        for scheme in ["https", "http"]:
            url = f"{scheme}://{host}"
            try:
                headers = dict(REQUEST_HEADERS)
                headers["User-Agent"] = random.choice(USER_AGENTS)

                resp = session.head(
                    url,
                    timeout=ALIVE_TIMEOUT,
                    allow_redirects=True,
                    verify=False,
                    headers=headers,
                )

                status = resp.status_code
                title = ""
                if fetch_title and status in ALIVE_STATUS_CODES:
                    try:
                        get_resp = session.get(
                            url,
                            timeout=ALIVE_TIMEOUT,
                            allow_redirects=True,
                            verify=False,
                            headers=headers,
                            stream=True,
                        )
                        raw = next(get_resp.iter_content(51200), b"")
                        content = raw.decode("utf-8", errors="replace")
                        get_resp.close()
                        title_match = re.search(r"<title[^>]*>(.*?)</title>", content, re.IGNORECASE | re.DOTALL)
                        if title_match:
                            title = title_match.group(1).strip()[:200]
                    except Exception as e:
                        log.debug(f"title 抓取失败 {url}: {e}")

                return {
                    "host": host,
                    "ip": ip,
                    "url": url,
                    "status_code": status,
                    "title": title,
                    "tech": [],
                    "waf": "None",
                }
            except (TimeoutError, requests.RequestException, ConnectionError):
                continue
            except Exception as e:
                log.warning(f"存活探测异常 {host}: {e}")
                continue
        return None

    total = len(hosts)
    completed = 0

    with ThreadPoolExecutor(max_workers=ALIVE_POOL_SIZE) as executor:
        futures = {executor.submit(probe_host, host): host for host in hosts}
        for future in as_completed(futures):
            completed += 1
            if logger and completed % 20 == 0:
                logger.info(f"  存活检测进度: {completed}/{total}")
            try:
                result = future.result()
                if result:
                    alive_results.append(result)
            except Exception as e:
                log.warning(f"存活检测任务异常: {e}")

    # 结果按 host 排序：as_completed 的完成顺序取决于网络时序，不排序会导致
    # 报告行序、--smoke 选中的主机、端口扫描截断对象每次运行都不同
    alive_results.sort(key=lambda h: h.get("host", ""))

    if logger:
        logger.info(f"  存活检测完成: {len(alive_results)}/{total} 存活")

    return alive_results
