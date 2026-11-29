"""
端口扫描模块
三级降级: naabu -> nmap -> socket
>500 主机截断（其余走 socket）并告警
"""
from __future__ import annotations

import os
import socket
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from reconbot.core.constants import (
    DEFAULT_PORTS,
    MAX_PORTSCAN_HOSTS,
    NAABU_EXTRA_PORTS,
    NAABU_TIMEOUT,
    NMAP_TIMEOUT,
    SOCKET_CONCURRENCY,
    SOCKET_TIMEOUT,
)
from reconbot.core.util import run_cmd


class PortScanner:
    """端口扫描器，三级降级"""

    def __init__(self, tools_info: dict[str, Any], logger: Any = None) -> None:
        self.tools = tools_info
        self.logger = logger
        self._all_ports = sorted(set(DEFAULT_PORTS + NAABU_EXTRA_PORTS))
        self._log = logger

    def _resolve_ports(
        self, hosts_with_ports: list[dict[str, Any]] | None = None
    ) -> list[int]:
        """动态构建端口列表"""
        if not hosts_with_ports:
            return self._all_ports
        port_freq: dict[int, int] = {}
        for host_info in hosts_with_ports:
            for port in host_info.get("ports", []):
                port_freq[port] = port_freq.get(port, 0) + 1
        if not port_freq:
            return self._all_ports
        dynamic_ports = [p for p, _ in sorted(port_freq.items(), key=lambda x: -x[1])[:36]]
        return sorted(set(dynamic_ports + DEFAULT_PORTS[:10]))

    def scan_all(self, alive_hosts: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """
        对所有存活主机进行端口扫描
        :param alive_hosts: [{host, ip, url, ...}]
        :return: 更新后的列表 (ports 字段)
        """
        if not alive_hosts:
            return alive_hosts

        if len(alive_hosts) > MAX_PORTSCAN_HOSTS and self.logger:
            self.logger.warning(
                f"  存活主机 {len(alive_hosts)} > {MAX_PORTSCAN_HOSTS}，"
                f"仅扫描前 {MAX_PORTSCAN_HOSTS} 个，其余使用 socket 探测"
            )

        primary_hosts = alive_hosts[:MAX_PORTSCAN_HOSTS]
        extra_hosts = alive_hosts[MAX_PORTSCAN_HOSTS:]

        primary_tool = self._get_primary_tool()
        if primary_tool == "naabu":
            self._scan_naabu(primary_hosts)
        elif primary_tool == "nmap":
            self._scan_nmap(primary_hosts)
        else:
            self._scan_socket(primary_hosts)

        if extra_hosts:
            self._scan_socket(extra_hosts)

        return alive_hosts

    def _get_primary_tool(self) -> str:
        """按真实可执行文件选择: level=script 时 cmd 为空，只能走 socket"""
        naabu = self.tools.get("naabu", {})
        nmap = self.tools.get("nmap", {})
        # naabu 的 cmd 与其 primary 同名；若降级到 nmap，cmd 会是 "nmap"
        if naabu.get("cmd") == "naabu":
            return "naabu"
        if nmap.get("cmd") == "nmap" or naabu.get("cmd") == "nmap":
            return "nmap"
        return "socket"

    def _scan_naabu(self, hosts: list[dict[str, Any]]) -> None:
        """使用 naabu 进行端口扫描"""
        hosts_file = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)  # noqa: SIM115
        try:
            for h in hosts:
                hosts_file.write(f"{h['host']}\n")
            hosts_file.close()

            ports_str = ",".join(str(p) for p in self._all_ports)
            result = run_cmd(
                ["naabu", "-list", hosts_file.name, "-ports", ports_str,
                 "-silent", "-c", "50"],
                timeout=NAABU_TIMEOUT,
            )
            if result.returncode != 0:
                # 旧实现只在抛异常时降级；工具返回非 0（如未授权、参数不兼容）
                # 会静默得到空端口表，主机被误判为"无开放端口"
                raise RuntimeError(
                    f"naabu 退出码 {result.returncode}: {(result.stderr or '').strip()[:200]}"
                )

            port_map: dict[str, list[int]] = {}
            for line in result.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                parts = line.split(":")
                if len(parts) >= 2:
                    host = parts[0]
                    try:
                        port = int(parts[1])
                        port_map.setdefault(host, []).append(port)
                    except ValueError:
                        continue

            for h in hosts:
                h["ports"] = sorted(port_map.get(h["host"], []))

        except Exception as e:
            if self.logger:
                self.logger.warning(f"  naabu 扫描失败，降级到 socket: {e}")
            self._scan_socket(hosts)
        finally:
            try:
                os.unlink(hosts_file.name)
            except OSError as e:
                if self._log:
                    self._log.debug(f"清理临时文件失败: {e}")

    def _scan_nmap(self, hosts: list[dict[str, Any]]) -> None:
        """使用 nmap 进行端口扫描"""
        hosts_file = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)  # noqa: SIM115
        try:
            for h in hosts:
                hosts_file.write(f"{h['host']}\n")
            hosts_file.close()

            ports_str = ",".join(str(p) for p in self._all_ports)
            result = run_cmd(
                ["nmap", "-iL", hosts_file.name, "-p", ports_str,
                 "-T4", "--open", "-n"],
                timeout=NMAP_TIMEOUT,
            )
            if result.returncode != 0:
                raise RuntimeError(
                    f"nmap 退出码 {result.returncode}: {(result.stderr or '').strip()[:200]}"
                )

            current_host = None
            port_map: dict[str, list[int]] = {}
            for line in result.stdout.splitlines():
                line = line.strip()
                if line.startswith("Nmap scan report for"):
                    parts = line.split()
                    current_host = parts[-1].strip("()")
                elif line and current_host and "/open/" in line:
                    try:
                        port = int(line.split("/")[0])
                        port_map.setdefault(current_host, []).append(port)
                    except ValueError:
                        continue

            for h in hosts:
                # nmap 用 -n（禁 DNS）时输出只含 IP，故需按 host 与 ip 双键回退，
                # 否则域名主机永远拿不到端口
                h["ports"] = sorted(
                    port_map.get(h["host"], []) or port_map.get(h.get("ip", ""), [])
                )

        except Exception as e:
            if self.logger:
                self.logger.warning(f"  nmap 扫描失败，降级到 socket: {e}")
            self._scan_socket(hosts)
        finally:
            try:
                os.unlink(hosts_file.name)
            except OSError as e:
                if self._log:
                    self._log.debug(f"清理临时文件失败: {e}")

    def _scan_socket(self, hosts: list[dict[str, Any]]) -> None:
        """使用 socket 进行端口扫描（单线程池 + 优先用已解析 IP）"""
        if not hosts:
            return

        def probe_port(target: str, port: int) -> int | None:
            try:
                with socket.create_connection((target, port), timeout=SOCKET_TIMEOUT):
                    return port
            except OSError:
                return None

        # 用段内已解析的 IP：create_connection 每次调用都会做一次解析，
        # 每台主机 N 个端口就是 N 次 DNS 查询
        def target_of(h: dict[str, Any]) -> str:
            return str(h.get("ip") or h.get("host") or "")

        # 单一线程池覆盖所有 (主机, 端口)，不再为每台主机新建池。
        # 并发上限与旧实现一致: 每主机 30 × 同时 20 台主机
        workers = max(1, min(len(hosts), 20) * min(SOCKET_CONCURRENCY, 30))
        open_ports: dict[int, list[int]] = {id(h): [] for h in hosts}

        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures: dict[Any, dict[str, Any]] = {}
            for host_info in hosts:
                target = target_of(host_info)
                if not target:
                    continue
                for port in self._all_ports:
                    futures[executor.submit(probe_port, target, port)] = host_info

            for future in as_completed(futures):
                port = future.result()
                if port is not None:
                    open_ports[id(futures[future])].append(port)

        for host_info in hosts:
            host_info["ports"] = sorted(open_ports[id(host_info)])

        if self.logger:
            total_ports = sum(len(h.get("ports", [])) for h in hosts)
            self.logger.info(f"  Socket 端口扫描完成: {total_ports} 个开放端口")
