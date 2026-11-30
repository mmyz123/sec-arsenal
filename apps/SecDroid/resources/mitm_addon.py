# -*- coding: utf-8 -*-
"""
mitmproxy 流量采集插件（由 mitmdump 通过 -s 参数加载）
======================================================

职责（且仅有）：
  - 把每一个 HTTP/HTTPS flow 的【原始请求/响应】按行追加写入 JSONL 文件；
  - 一行一个 flow，字段：time / url / method / status / headers / req_body /
    resp_body / content_type / client_conn / server_conn；
  - 不脱敏、不解析、不判断敏感、不过滤 —— 原样记录（需求书强制要求）；
  - 输出文件路径由环境变量 A2_TRAFFIC_FILE 传入（traffic.proxy_start 设置）。

body 编码规则（机械规则，保证无损）：
  - 能按 utf-8/gbk 解码 -> 以文本字符串写入；
  - 否则 -> {"_base64": "..."} 以 base64 无损写入。
"""

import base64
import json
import os
import time

try:
    from mitmproxy import http  # noqa: F401  类型提示用
except ImportError:  # pragma: no cover
    http = None

OUT_PATH = os.environ.get("A2_TRAFFIC_FILE", "")
_lock = __import__("threading").Lock()


def _body_to_raw(body: bytes):
    """机械 body 编码：可解码为文本则返回字符串，否则 base64 无损包装。"""
    if body is None:
        return ""
    for enc in ("utf-8", "gbk"):
        try:
            return body.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return {"_base64": base64.b64encode(body).decode("ascii")}


def _headers_to_raw(headers) -> dict:
    """原始 header 转普通 dict（重复 key 保留最后一个 —— mitmproxy multidict 行为）。"""
    try:
        return dict(headers.items())
    except Exception:  # noqa: BLE001
        return {}


def response(flow) -> None:
    """mitmproxy 钩子：收到完整响应后写一条 JSONL（请求+响应合并为一条记录）。"""
    if not OUT_PATH:
        return
    try:
        record = {
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "ts": time.time(),
            "url": flow.request.pretty_url,
            "method": flow.request.method,
            "status": flow.response.status_code,
            "req_headers": _headers_to_raw(flow.request.headers),
            "resp_headers": _headers_to_raw(flow.response.headers),
            "req_body": _body_to_raw(flow.request.raw_content or b""),
            "resp_body": _body_to_raw(flow.response.raw_content or b""),
            "content_type": flow.response.headers.get("content-type", ""),
            "client_conn": f"{flow.client_conn.peername[0]}:{flow.client_conn.peername[1]}"
            if flow.client_conn and flow.client_conn.peername else "",
        }
    except Exception as e:  # noqa: BLE001
        # 记录失败也要留痕（例如流式响应），把异常原样写进错误行
        record = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "ts": time.time(),
                  "url": getattr(getattr(flow, "request", None), "pretty_url", ""),
                  "method": getattr(getattr(flow, "request", None), "method", ""),
                  "status": None, "error": f"{type(e).__name__}: {e}"}

    line = json.dumps(record, ensure_ascii=False)
    with _lock:
        try:
            os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
            with open(OUT_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass  # 磁盘异常不中断抓包进程本身；文件缺失由 get_traffic 侧如实报错


def request(flow) -> None:
    """mitmproxy 钩子：不需要处理（记录统一在 response 完成，保证 req/resp 成对）。"""
    return None
