# -*- coding: utf-8 -*-
"""网络与服务配置（S4 拆分自 config.py §6/§10）。"""
import os
import socket

__all__ = [
    "API_TOKEN",
    "DEVICE_PROXY_HOST",
    "MITM_LISTEN_HOST",
    "MITM_LISTEN_PORT",
    "SERVER_HOST",
    "SERVER_PORT",
    "auto_local_ip",
]

# ---------------------------------------------------------------------------
# mitmproxy 抓包
# ---------------------------------------------------------------------------
MITM_LISTEN_HOST = os.environ.get("A2_MITM_HOST", "0.0.0.0")
MITM_LISTEN_PORT = int(os.environ.get("A2_MITM_PORT", "8080"))
# 模拟器访问宿主机抓包端口时使用的宿主 IP（set_device_proxy 默认值；
# 留空 = 自动取本机局域网 IP）。部分模拟器 NAT 网段可用 10.0.2.2。
DEVICE_PROXY_HOST = os.environ.get("A2_DEVICE_PROXY_HOST", "")

# ---------------------------------------------------------------------------
# FastAPI 服务
# ---------------------------------------------------------------------------
SERVER_HOST = os.environ.get("A2_SERVER_HOST", "127.0.0.1")
SERVER_PORT = int(os.environ.get("A2_SERVER_PORT", "8765"))
# 服务访问令牌（Bearer 鉴权，P0）。为空 = 不鉴权（仅本机开发，start_server 会打印警告）。
API_TOKEN = os.environ.get("A2_API_TOKEN", "").strip()


def auto_local_ip() -> str:
    """机械获取本机局域网 IP（供模拟器设置代理指向宿主机用）。失败返回 127.0.0.1。"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"
