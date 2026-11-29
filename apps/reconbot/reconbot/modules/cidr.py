"""
CIDR 展开模块
/24 边界对齐展开，超过 MAX_CIDR_HOSTS 截断并告警
"""
from __future__ import annotations

import ipaddress
import logging
from itertools import islice

from reconbot.core.constants import CIDR_WARN_THRESHOLD, MAX_CIDR_HOSTS


def expand_cidr(cidr: str, logger: logging.Logger | None = None) -> list[str]:
    """
    展开 CIDR 为 IP 列表
    :param cidr: CIDR 字符串，如 "192.168.1.0/24"
    :param logger: 日志实例
    :return: IP 字符串列表
    """
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError as e:
        if logger:
            logger.warning(f"  无效 CIDR: {cidr} ({e})")
        return []

    total_hosts = network.num_addresses

    if total_hosts > MAX_CIDR_HOSTS:
        if logger:
            logger.warning(
                f"  CIDR {cidr} 包含 {total_hosts} 个主机，"
                f"超过上限 {MAX_CIDR_HOSTS}，仅展开前 {MAX_CIDR_HOSTS} 个"
            )
        # 必须用 islice 惰性截断：list(network.hosts())[:N] 会先把整个网段
        # 物化成字符串列表再切片，/8 会瞬间吃掉上 GB 内存
        return [str(ip) for ip in islice(network.hosts(), MAX_CIDR_HOSTS)]

    if total_hosts > CIDR_WARN_THRESHOLD and logger:
        logger.info(f"  CIDR {cidr}: 展开 {total_hosts} 个主机")

    return [str(ip) for ip in network.hosts()]


def is_private_ip(ip_str: str) -> bool:
    """判断 IP 是否为内网地址"""
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_reserved or ip.is_loopback
    except ValueError:
        return False
