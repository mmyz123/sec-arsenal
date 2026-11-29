"""
内网探测模块
并发存活探测，socket 并发扫描常用端口
50 workers + 26 ports 快速模式
"""
from __future__ import annotations

import logging
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from reconbot.core.constants import INTRANET_CONCURRENCY, INTRANET_PORTS, INTRANET_TIMEOUT
from reconbot.modules.alive import cached_dns_resolve
from reconbot.modules.cidr import is_private_ip


def detect_intranet(hosts: list[dict[str, Any]], logger: logging.Logger | None = None) -> list[dict[str, Any]]:
    """
    检测内网资产
    :param hosts: [{host, ip, ports, ...}]
    :return: 内网资产列表
    """
    intranet_hosts = []

    for host_info in hosts:
        ip = host_info.get("ip", "")
        if ip and is_private_ip(ip):
            host_info["intranet"] = True
            intranet_hosts.append(host_info)
            continue

        host = host_info.get("host", "")
        resolved_ip = cached_dns_resolve(host)
        if resolved_ip and is_private_ip(resolved_ip):
            host_info["ip"] = resolved_ip
            host_info["intranet"] = True
            intranet_hosts.append(host_info)

    if logger:
        logger.info(f"  内网探测完成: {len(intranet_hosts)}/{len(hosts)} 为内网资产")

    return intranet_hosts


def fallback_alive(hosts: list[dict[str, Any]], logger: logging.Logger | None = None) -> list[dict[str, Any]]:
    """
    回退存活探测 - 并发 TCP 连接检测
    使用 50 workers + 26 常用端口
    """
    results = []
    ports = INTRANET_PORTS[:26]

    def probe(host: str, port: int) -> bool:
        try:
            with socket.create_connection((host, port), timeout=INTRANET_TIMEOUT):
                return True
        except (TimeoutError, ConnectionRefusedError, OSError):
            return False

    def check_host(host_info: dict[str, Any]) -> dict[str, Any] | None:
        host = host_info.get("host", "")
        ip = host_info.get("ip") or cached_dns_resolve(host) or host
        for port in ports:
            if probe(ip, port):
                return host_info
        return None

    with ThreadPoolExecutor(max_workers=INTRANET_CONCURRENCY) as executor:
        futures = {executor.submit(check_host, h): h for h in hosts}
        for future in as_completed(futures):
            try:
                result = future.result()
                if result:
                    results.append(result)
            except Exception as e:
                if logger:
                    logger.warning(f"回退存活探测任务异常: {e}")

    if logger:
        logger.info(f"  回退存活探测: {len(results)}/{len(hosts)} 存活")

    return results
