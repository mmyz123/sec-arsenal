"""
HTTP Session 构建与响应体读取统一入口

alive / fingerprint / vulnpass 三个探测模块此前各自复制一份 Session 构建代码，
重试与连接池参数容易漂移。统一到本模块，并允许调用方注入既有 Session 以复用
连接池；requests 不可用时统一返回 None，调用方按"跳过探测"处理。

响应体读取（`read_body`）同理：fingerprint / waf / vulnpass 曾各有一份几乎相同的
iter_content 流式截取，逻辑等价但 close 语义有别，合并到此处。
"""
from __future__ import annotations

import contextlib
import logging
from typing import Any

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry

    HAS_REQUESTS = True
except ImportError:  # pragma: no cover - 依赖缺失时的兜底，环境正常不会走到
    HAS_REQUESTS = False

_READ_BODY_CHUNK = 8192


def read_body(
    resp: Any,
    limit: int,
    *,
    close: bool = False,
    logger: logging.Logger | None = None,
    context: str = "",
) -> str:
    """
    流式读取响应体，最多 limit 字节

    `resp.text` 会先把整个 body 下载并解码完再切片，对超大页面既费带宽
    又费内存。优先 iter_content；mock 响应没有该方法时退回 .text。

    :param limit: 截断字节上限（不依赖单个 chunk 大小，跨 chunk 累计）
    :param close: 读完是否关闭响应。**调用方若还要复用 resp（如 vulnpass 读完
        根 body 后仍要拿同一 resp 做 CORS 复核），必须传 False**，否则后续
        访问拿到的是已关闭的连接
    :param logger: 中断日志的归属；缺省用 "reconbot"
    :param context: 日志前缀（如 "WAF"/"Phase 7"），便于定位是哪个探测阶段
    :return: 解码后的正文；中途失败时保留已读部分而不是整段丢弃
    """
    chunks: list[bytes] = []
    total = 0
    try:
        if hasattr(resp, "iter_content"):
            for chunk in resp.iter_content(_READ_BODY_CHUNK):
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total >= limit:
                    break
        else:
            text = getattr(resp, "text", "") or ""
            chunks.append(text.encode("utf-8", errors="replace"))
    except Exception as e:
        # 读到一半失败时保留已读部分（已读到的内容往往足以做关键词判定）
        tag = f"{context} " if context else ""
        (logger or logging.getLogger("reconbot")).debug(
            f"{tag}响应体流式读取中断，保留已读部分: {e}"
        )
    if close:
        with contextlib.suppress(Exception):
            resp.close()
    return b"".join(chunks)[:limit].decode("utf-8", errors="replace")


def build_session(
    pool_size: int = 20,
    retries: int = 0,
    backoff: float = 0.0,
    status_forcelist: list[int] | None = None,
) -> Any:
    """
    构建带连接池与重试策略的 requests.Session

    :param pool_size: 连接池大小（同时限制 pool_connections / pool_maxsize）
    :param retries: urllib3 重试次数
    :param backoff: 重试退避因子
    :param status_forcelist: 触发重试的 HTTP 状态码
    :return: requests.Session 或 None（requests 不可用）
    """
    if not HAS_REQUESTS:
        return None
    session = requests.Session()
    retry = Retry(
        total=retries,
        backoff_factor=backoff,
        status_forcelist=list(status_forcelist or []),
    )
    adapter = HTTPAdapter(
        max_retries=retry,
        pool_connections=pool_size,
        pool_maxsize=pool_size,
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session
