"""
WAF 检测模块
静态指纹检测，不发送攻击载荷
统一 WafDetector 类，支持 WAF 继承（子域继承父域 WAF 结果）
"""
from __future__ import annotations

import random
import time
from typing import Any

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

from reconbot.core.constants import (
    REQUEST_HEADERS,
    USER_AGENTS,
    WAF_BLOCK_STATUS_CODES,
    WAF_CHALLENGE_PATTERNS,
    WAF_CONFIDENCE_HIGH,
    WAF_CONFIDENCE_INHERITED,
    WAF_CONFIDENCE_LOW,
    WAF_CONFIDENCE_MEDIUM,
    WAF_CONNECT_TIMEOUT,
    WAF_DETECTION_TIMEOUT,
    WAF_HEADER_KEYWORDS,
    WAF_MAX_RETRIES,
    WAF_POOL_CONNECTIONS,
    WAF_POOL_MAXSIZE,
    WAF_SIGNATURES,
)
from reconbot.core.http import read_body


class WafDetector:
    """统一 WAF 检测器"""

    def __init__(self, rate_limiter: Any = None, block_detector: Any = None) -> None:
        self._rate_limiter = rate_limiter
        self._block_detector = block_detector
        self._session = self._build_session()
        self._parent_waf_cache: dict[str, dict[str, Any]] = {}

    def _build_session(self) -> Any:
        if not HAS_REQUESTS:
            return None
        session = requests.Session()
        retry = Retry(total=WAF_MAX_RETRIES, backoff_factor=0.5,
                      status_forcelist=[502, 503, 504])
        adapter = HTTPAdapter(
            max_retries=retry,
            pool_connections=WAF_POOL_CONNECTIONS,
            pool_maxsize=WAF_POOL_MAXSIZE,
        )
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        return session

    def detect_waf(self, url: str, host: str | None = None) -> dict[str, Any]:
        """
        检测目标 URL 的 WAF
        返回: dict {url, host, waf, confidence, details, blocked, waf_headers, recommended_rate}
        """
        result: dict[str, Any] = {
            "url": url,
            "host": host or "",
            "waf": "None",
            "confidence": 0,
            "details": [],
            "blocked": False,
            "waf_headers": {},
            "recommended_rate": 50,
        }

        if not self._session or not HAS_REQUESTS:
            return result

        if self._block_detector and self._block_detector.is_blocked():
            result["blocked"] = True
            result["waf"] = "Blocked"
            result["confidence"] = 100
            result["details"].append("处于 WAF 封锁冷却期")
            return result

        try:
            headers = dict(REQUEST_HEADERS)
            headers["User-Agent"] = random.choice(USER_AGENTS)

            resp = self._session.get(
                url,
                timeout=(WAF_CONNECT_TIMEOUT, WAF_DETECTION_TIMEOUT),
                allow_redirects=True,
                verify=False,
                headers=headers,
                stream=True,
            )

            response_headers = {k.lower(): v for k, v in resp.headers.items()}
            body = read_body(resp, 51200, close=True, context="WAF")
            status = resp.status_code

            for waf_name, signatures in WAF_SIGNATURES.items():
                matched_details = []
                confidence = 0
                for sig in signatures:
                    header_name = sig["header"].lower()
                    pattern = sig["pattern"]
                    header_value = response_headers.get(header_name, "")
                    if header_value and (not pattern or pattern.lower() in header_value.lower()):
                        matched_details.append(f"{header_name}: {header_value[:80]}")
                        confidence += WAF_CONFIDENCE_MEDIUM
                if matched_details:
                    result["waf"] = waf_name
                    result["confidence"] = min(confidence, WAF_CONFIDENCE_HIGH)
                    result["details"] = matched_details
                    result["waf_headers"] = {
                        k: v for k, v in response_headers.items()
                        if k in WAF_HEADER_KEYWORDS
                    }
                    break

            if result["waf"] == "None" and body:
                body_lower = body.lower()
                for pattern in WAF_CHALLENGE_PATTERNS:
                    if pattern.lower() in body_lower:
                        result["waf"] = "Unknown WAF"
                        result["confidence"] = WAF_CONFIDENCE_LOW
                        result["details"].append(f"检测到挑战页面关键词: {pattern}")
                        break

            if status in WAF_BLOCK_STATUS_CODES:
                result["blocked"] = True
                if result["waf"] == "None":
                    result["waf"] = "Possible WAF"
                    result["confidence"] = WAF_CONFIDENCE_LOW
                result["details"].append(f"HTTP {status} 响应")
                if self._block_detector:
                    self._block_detector.record_block()
                if self._rate_limiter:
                    self._rate_limiter.on_waf_detected()

            if result["waf"] == "None":
                if self._rate_limiter:
                    self._rate_limiter.on_clear()
                result["recommended_rate"] = 50

        except requests.RequestException as e:
            result["details"].append(f"请求失败: {str(e)[:60]}")
        except Exception as e:
            result["details"].append(f"检测异常: {str(e)[:60]}")

        return result

    def detect_parent_waf(self, domain: str) -> dict[str, Any]:
        """
        检测父域 WAF 并缓存，子域可继承
        """
        parts = domain.split(".")
        if len(parts) < 2:
            return {"waf": "None", "confidence": 0, "details": []}

        parent = ".".join(parts[-2:])

        if parent in self._parent_waf_cache:
            cached = self._parent_waf_cache[parent]
            return {
                "waf": cached["waf"],
                "confidence": WAF_CONFIDENCE_INHERITED,
                "details": [f"继承父域 {parent} WAF: {cached['waf']}"],
            }

        result = self.detect_waf(f"https://{parent}", host=parent)
        self._parent_waf_cache[parent] = result
        return result

    def detect_all(
        self, alive_hosts: list[dict[str, Any]], logger: Any = None
    ) -> list[dict[str, Any]]:
        """
        批量检测所有存活主机的 WAF
        先检测各域名父域，子域继承
        """
        results: list[dict[str, Any]] = []
        parent_results: dict[str, dict[str, Any]] = {}

        parent_domains = set()
        for host_info in alive_hosts:
            host = host_info.get("host", "")
            parts = host.split(".")
            if len(parts) >= 2:
                parent = ".".join(parts[-2:])
                parent_domains.add(parent)

        if logger:
            logger.info(f"  WAF 检测: 先检测 {len(parent_domains)} 个父域...")

        for parent in parent_domains:
            url = f"https://{parent}"
            result = self.detect_waf(url, host=parent)
            parent_results[parent] = result
            if result["waf"] != "None" and logger:
                logger.info(f"    [WAF] {parent}: {result['waf']} (置信度: {result['confidence']})")
            time.sleep(0.2)

        for host_info in alive_hosts:
            host = host_info.get("host", "")
            url = host_info.get("url", f"https://{host}")
            parent = ".".join(host.split(".")[-2:]) if host else ""

            if parent in parent_results:
                parent_result = parent_results[parent]
                if parent_result["waf"] != "None":
                    results.append({
                        "host": host,
                        "waf": parent_result["waf"],
                        "confidence": WAF_CONFIDENCE_INHERITED,
                        # 该分支只在父域 waf != "None" 时进入，"无WAF"文案不可达
                        "details": [f"继承父域 {parent} WAF: {parent_result['waf']}"],
                        "blocked": parent_result["blocked"],
                        "waf_headers": parent_result["waf_headers"],
                        "recommended_rate": parent_result["recommended_rate"],
                    })
                    continue

            result = self.detect_waf(url, host=host)
            results.append(result)

        if logger:
            waf_count = sum(1 for r in results if r["waf"] not in ("None", "Blocked", "Possible WAF"))
            logger.info(f"  WAF 检测完成: {waf_count}/{len(results)} 检测到 WAF")

        return results
