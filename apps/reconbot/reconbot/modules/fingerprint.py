"""
指纹识别模块
基于 HTTP 响应头、正文内容、HTML meta 标签的技术栈识别
复用 alive.py 的 cached_dns_resolve 进行 DNS 解析
"""
from __future__ import annotations

import logging
import random
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

try:
    import requests  # noqa: F401  # 仅用于探测可用性

    HAS_REQUESTS = True
except ImportError:  # pragma: no cover - 依赖缺失时的兜底
    HAS_REQUESTS = False

from reconbot.core.constants import (
    FINGERPRINT_CONCURRENCY,
    FINGERPRINT_KEYWORDS,
    FINGERPRINT_MAX_RESPONSE_SIZE,
    FINGERPRINT_TIMEOUT,
    REQUEST_HEADERS,
    TECH_BODY_PATTERNS,
    USER_AGENTS,
)
from reconbot.core.http import build_session, read_body


class Fingerprinter:
    """技术栈指纹识别器"""

    def __init__(self, session: Any = None) -> None:
        self._session = session or self._build_session()

    def _build_session(self) -> Any:
        if not HAS_REQUESTS:
            return None
        return build_session(pool_size=20, retries=1, backoff=0.3)

    def fingerprint_host(self, host_info: dict[str, Any]) -> dict[str, Any]:
        """
        对单个主机进行指纹识别
        :param host_info: dict {host, ip, url, ...}
        :return: 更新后的 host_info (tech 字段)
        """
        host = host_info.get("host", "")
        url = host_info.get("url", f"https://{host}")

        if "tech" not in host_info:
            host_info["tech"] = []

        if not self._session or not HAS_REQUESTS:
            return host_info

        tech = set()

        try:
            headers = dict(REQUEST_HEADERS)
            headers["User-Agent"] = random.choice(USER_AGENTS)

            resp = self._session.get(
                url,
                timeout=FINGERPRINT_TIMEOUT,
                verify=False,
                headers=headers,
                allow_redirects=True,
                stream=True,
            )

            server = resp.headers.get("server", "").lower()
            powered_by = resp.headers.get("x-powered-by", "").lower()
            generator = resp.headers.get("x-generator", "").lower()

            for name, keywords in FINGERPRINT_KEYWORDS.items():
                for kw in keywords:
                    if kw in server or kw in powered_by:
                        tech.add(name)
                        break

            body = read_body(resp, FINGERPRINT_MAX_RESPONSE_SIZE, close=True)
            body_lower = body.lower()

            # 存活阶段在开启指纹时会跳过 title GET，由这里用已下载的正文回填
            if body and not host_info.get("title"):
                m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                if m:
                    host_info["title"] = m.group(1).strip()[:200]

            for name, patterns in TECH_BODY_PATTERNS.items():
                for pattern in patterns:
                    if re.search(pattern, body_lower):
                        tech.add(name)
                        break

            if generator:
                # x-generator 常见值为 CMS 名（如 "WordPress 6.4"），
                # 故同时比对服务端软件关键词与正文特征表的 CMS 名
                for name, keywords in FINGERPRINT_KEYWORDS.items():
                    if any(kw in generator for kw in keywords):
                        tech.add(name)
                for name in TECH_BODY_PATTERNS:
                    if name.lower() in generator:
                        tech.add(name)

            host_info["tech"] = sorted(tech)

        except requests.RequestException as e:
            logging.getLogger("reconbot").debug(f"指纹识别请求失败 {url}: {e}")
            host_info["tech"] = sorted(tech)
        except Exception as e:
            logging.getLogger("reconbot").warning(f"指纹识别异常 {url}: {e}")
            host_info["tech"] = sorted(tech)

        return host_info

    def fingerprint_all(self, alive_hosts: list[dict[str, Any]], logger: logging.Logger | None = None) -> list[dict[str, Any]]:
        """批量指纹识别"""
        if not alive_hosts:
            return alive_hosts

        total = len(alive_hosts)
        completed = 0
        results = []

        with ThreadPoolExecutor(max_workers=FINGERPRINT_CONCURRENCY) as executor:
            futures = {
                executor.submit(self.fingerprint_host, host): host
                for host in alive_hosts
            }
            for future in as_completed(futures):
                completed += 1
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    host = futures[future]
                    logging.getLogger("reconbot").warning(f"指纹识别任务异常 {host.get('host', '')}: {e}")
                    results.append(host)

        if logger:
            tech_count = sum(1 for h in results if h.get("tech"))
            logger.info(f"  指纹识别完成: {tech_count}/{total} 识别到技术栈")

        return results
