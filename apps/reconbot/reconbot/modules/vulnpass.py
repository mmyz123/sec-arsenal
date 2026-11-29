"""
Phase 7 漏洞类覆盖 pass
只读探测: CORS误配 / 开放重定向 / 反射XSS / 敏感文件 / 错误栈帧泄露
每类判定均含假阳性排除，不发送攻击载荷，仅 GET/HEAD
"""
from __future__ import annotations

import hashlib
import logging
import random
import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

try:
    import requests  # noqa: F401  # 仅用于探测可用性

    HAS_REQUESTS = True
except ImportError:  # pragma: no cover - 依赖缺失时的兜底
    HAS_REQUESTS = False

from reconbot.core.constants import (
    CORS_EVIL_ORIGIN,
    CORS_EXTRA_PATHS,
    LEAK_PATTERNS,
    OPEN_REDIRECT_TEST_URL,
    REDIRECT_PARAM_NAMES,
    REQUEST_HEADERS,
    SENSITIVE_FILE_SIGNATURES,
    USER_AGENTS,
    VULNPASS_BACKOFF_MAX,
    VULNPASS_FAILURE_THRESHOLD,
    VULNPASS_MAX_BODY,
    VULNPASS_MIN_INTERVAL,
    VULNPASS_TIMEOUT,
    XSS_TEST_PAYLOAD,
)
from reconbot.core.http import build_session, read_body


def _build_session() -> Any:
    if not HAS_REQUESTS:
        return None
    return build_session(pool_size=20, retries=0)


def _hash_body(body: str) -> str:
    """计算响应体哈希，用于 catch-all 排除"""
    return hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()


class VulnPass:
    """Phase 7 漏洞类覆盖探测器"""

    def __init__(
        self,
        auth_scope: list[str],
        rate_limiter: Any = None,
        block_detector: Any = None,
        logger: logging.Logger | None = None,
        concurrency: int = 1,
        session: Any = None,
    ) -> None:
        self.auth_scope = auth_scope
        self.rate_limiter = rate_limiter
        self.block_detector = block_detector
        self.logger = logger or logging.getLogger("reconbot")
        self._session = session or _build_session()
        self.concurrency = max(1, concurrency)
        self._last_request = 0.0
        self._consecutive_failures = 0
        self._current_backoff = 0.0
        # 限速锁保证"请求发起时刻"之间仍满足最小间隔；网络等待在锁外发生，
        # 因此并发只是重叠 RTT，不会放大瞬时请求速率
        self._throttle_lock = threading.Lock()
        self._stats_lock = threading.Lock()

    def _throttle(self) -> None:
        """限速: 每请求间隔 >= VULNPASS_MIN_INTERVAL，失败退避上限 VULNPASS_BACKOFF_MAX"""
        with self._throttle_lock:
            now = time.time()
            wait = VULNPASS_MIN_INTERVAL - (now - self._last_request)
            if wait > 0:
                time.sleep(wait)
            if self._current_backoff > 0:
                time.sleep(min(self._current_backoff, VULNPASS_BACKOFF_MAX))
            self._last_request = time.time()

    def _on_success(self) -> None:
        with self._stats_lock:
            self._consecutive_failures = 0
            self._current_backoff = 0.0

    def _on_failure(self) -> None:
        with self._stats_lock:
            self._consecutive_failures += 1
            if self._consecutive_failures >= VULNPASS_FAILURE_THRESHOLD:
                self._current_backoff = min(self._current_backoff + 0.5, VULNPASS_BACKOFF_MAX)

    def _get(self, url: str, headers: dict[str, str] | None = None, allow_redirects: bool = True) -> Any:
        """限速 GET 请求，返回 resp 或 None"""
        if not self._session:
            return None
        if self.block_detector and self.block_detector.is_blocked():
            return None
        self._throttle()
        if self.rate_limiter:
            self.rate_limiter.wait_if_needed()
        hdrs = dict(REQUEST_HEADERS)
        hdrs["User-Agent"] = random.choice(USER_AGENTS)
        if headers:
            hdrs.update(headers)
        try:
            resp = self._session.get(
                url,
                timeout=VULNPASS_TIMEOUT,
                allow_redirects=allow_redirects,
                verify=False,
                headers=hdrs,
            )
            self._on_success()
            return resp
        except Exception as e:
            self._on_failure()
            self.logger.debug(f"Phase 7 请求失败 {url}: {e}")
            return None

    def run(
        self,
        alive_hosts: list[dict[str, Any]],
        on_result: Callable[[dict[str, Any]], None] | None = None,
    ) -> list[dict[str, Any]]:
        """
        对每个可达且非 WAF 拦截的存活主机执行 Phase 7 探测
        :param alive_hosts: [{host, ip, url, status_code, waf, ...}]
        :param on_result: 每完成一台立即回调；中断时调用方可保留已测结果
        :return: [{host, url, cors, open_redirect, xss, sensitive, leak, ...}]
        """
        if not self._session:
            return []

        results: list[dict[str, Any]] = []
        skipped_unreachable = 0
        skipped_blocked = 0
        targets: list[tuple[str, str, dict[str, Any]]] = []

        for host_info in alive_hosts:
            host = host_info.get("host", "")
            url = host_info.get("url", "")
            waf = host_info.get("waf", "None")

            # 不可达主机跳过（无 url 说明探测失败）
            if not url:
                skipped_unreachable += 1
                continue
            # WAF 拦截的主机跳过全部探测
            if waf in ("Blocked",) or (host_info.get("blocked")):
                skipped_blocked += 1
                continue
            targets.append((host, url, host_info))

        def work(item: tuple[str, str, dict[str, Any]]) -> None:
            host, url, host_info = item
            result = self._probe_host(host, url, host_info)
            if result:
                results.append(result)
                if on_result:
                    on_result(result)

        if self.concurrency > 1 and len(targets) > 1:
            self.logger.info(
                f"  Phase 7 并发: {self.concurrency}（请求发起间隔仍受 "
                f"{VULNPASS_MIN_INTERVAL}s 限速约束）"
            )
            with ThreadPoolExecutor(max_workers=self.concurrency) as executor:
                list(executor.map(work, targets))
        else:
            for idx, item in enumerate(targets):
                if (idx + 1) % 50 == 0:
                    self.logger.info(
                        f"  Phase 7 进度: {idx + 1}/{len(targets)} "
                        f"(跳过不可达 {skipped_unreachable}, WAF拦截 {skipped_blocked})"
                    )
                work(item)

        # 并发完成顺序不确定；排序保证报告可复现
        results.sort(key=lambda r: r.get("host", ""))

        self.logger.info(
            f"  Phase 7 完成: {len(results)} 台探测, "
            f"跳过不可达 {skipped_unreachable}, WAF拦截 {skipped_blocked}"
        )
        return results

    def _probe_host(self, host: str, url: str, host_info: dict[str, Any]) -> dict[str, Any]:
        """单主机完整 Phase 7 探测，记录 probed_classes"""
        result: dict[str, Any] = {
            "host": host,
            "url": url,
            "cors": "CLEAN",
            "open_redirect": False,
            "redirect_detail": "",
            "xss": False,
            "sensitive": [],
            "leak": False,
            "catch_all": False,
            "probed_classes": [],
        }

        # ---- 根请求: 一次拿到 status/server/根 body/CORS 根判定/泄露标记 ----
        resp = self._get(url)
        if resp is None:
            # 根请求失败 → 无任何类实际探测，coverage 标 skipped_unreachable
            return result

        probed: list[str] = result["probed_classes"]
        # close=False: 该 resp 随后还要传给 _verify_cors_multi_path 做 CORS 复核，
        # 关掉会让后续请求拿到已关闭的连接
        root_body = read_body(
            resp, VULNPASS_MAX_BODY, close=False,
            logger=self.logger, context="Phase 7",
        )
        root_hash = _hash_body(root_body)
        cors_root = self._classify_cors(resp, url, CORS_EVIL_ORIGIN)
        leak_root = self._match_leak(root_body)

        # ---- 3.5 错误栈帧/信息泄露 (先过 catch-all 排除) ----
        # 根响应已采集，stack-trace 判定可做
        probed.append("stack-trace")
        result["leak"] = leak_root and root_body != ""
        # leak 判定先做，后续若 catch_all 会重新修正

        # ---- 3.1 CORS 误配 (双源法) ----
        # 根判定为反射的主机才继续多路径复核
        probed.append("CORS")
        if cors_root in ("CORS_REFLECT_ACAC", "CORS_WHITELIST_OK", "CORS_WILDCARD_ACAC", "CORS_ACAC_ONLY"):
            cors_final = self._verify_cors_multi_path(url, cors_root, resp)
            result["cors"] = cors_final
        else:
            result["cors"] = cors_root

        # ---- 3.4 敏感文件 ----
        # probed_classes 只记录"实际发出并拿到响应"的类：该类所有请求都超时/
        # 失败时不能标注为已测，否则报告会把未覆盖说成 CLEAN（未测 ≠ 安全）
        sensitive_hits, catch_all, sens_tested = self._check_sensitive_files(
            url, root_body, root_hash
        )
        if sens_tested:
            probed.append("sensitive-file")
        result["sensitive"] = sensitive_hits
        result["catch_all"] = catch_all
        if catch_all:
            # catch-all 时泄露判定也无效（同为兜底页面）
            result["leak"] = False

        # ---- 3.2 开放重定向 ----
        open_redir, detail, or_tested = self._check_open_redirect(url)
        if or_tested:
            probed.append("open-redirect")
        result["open_redirect"] = open_redir
        result["redirect_detail"] = detail

        # ---- 3.3 反射型 XSS ----
        xss, xss_tested = self._check_reflected_xss(url)
        if xss_tested:
            probed.append("reflected-xss")
        result["xss"] = xss

        return result

    # =========================================================
    # 3.1 CORS 误配
    # =========================================================
    def _classify_cors(self, resp: Any, url: str, origin: str) -> str:
        """
        对单个响应做 CORS 分级判定
        返回: CORS_REFLECT_ACAC / CORS_REFLECT_NO_CREDENTIALS / CORS_ACAC_ONLY /
              CORS_WILDCARD_ACAC / CORS_WHITELIST_OK / CLEAN
        """
        acao = resp.headers.get("access-control-allow-origin", "")
        acac = resp.headers.get("access-control-allow-credentials", "").lower()

        if not acao:
            return "CLEAN"

        if acao == origin:
            if acac == "true":
                return "CORS_REFLECT_ACAC"
            # 反射任意 Origin 但不允许携带凭据：仍是配置错误，
            # 不能归入"固定白名单"（那会掩盖问题）
            return "CORS_REFLECT_NO_CREDENTIALS"

        if acao == "*":
            if acac == "true":
                return "CORS_WILDCARD_ACAC"
            return "CORS_WHITELIST_OK"

        # 走到这里 acao 必然非空（上面已排除），即"固定白名单"：
        # 非请求 Origin、非 *
        if acac == "true":
            # 有 ACAC 但不反射请求 Origin → 可能白名单，也可能不反射
            # 标记为 ACAC_ONLY（不可利用）
            return "CORS_ACAC_ONLY"
        return "CORS_WHITELIST_OK"

    def _verify_cors_multi_path(self, base_url: str, root_verdict: str, root_resp: Any) -> str:
        """
        双源+多路径复核: 只有根和额外路径都反射才允许标 CORS_REFLECT_ACAC
        历史教训: 只测根路径会把不反射主机误标为反射
        """
        if root_verdict != "CORS_REFLECT_ACAC":
            return root_verdict

        # 带 Origin 再请求根，确认确实反射
        recheck = self._get(base_url, headers={"Origin": CORS_EVIL_ORIGIN})
        if recheck is None:
            return "CLEAN"
        acao = recheck.headers.get("access-control-allow-origin", "")
        acac = recheck.headers.get("access-control-allow-credentials", "").lower()
        if acao != CORS_EVIL_ORIGIN or acac != "true":
            # 根路径实际不反射 → 非误报
            return "CORS_ACAC_ONLY"

        # 多路径复核
        reflected_paths = 1  # 根已确认
        tested = 1
        for path in CORS_EXTRA_PATHS:
            test_url = base_url.rstrip("/") + path
            extra = self._get(test_url, headers={"Origin": CORS_EVIL_ORIGIN})
            if extra is None:
                continue
            tested += 1
            ea = extra.headers.get("access-control-allow-origin", "")
            ec = extra.headers.get("access-control-allow-credentials", "").lower()
            if ea == CORS_EVIL_ORIGIN and ec == "true":
                reflected_paths += 1

        # 至少 2 个路径（含根）确认反射才允许标 REFLECT_ACAC
        if reflected_paths >= 2:
            return "CORS_REFLECT_ACAC"
        # 仅根反射，额外路径不反射 → 可能是动态 CORS，保守标 ACAC_ONLY
        return "CORS_ACAC_ONLY"

    # =========================================================
    # 3.2 开放重定向
    # =========================================================
    def _check_open_redirect(self, base_url: str) -> tuple[bool, str, bool]:
        """
        测试常见重定向参数，3xx 且 Location 净域不在授权域内 → 开放重定向

        :return: (是否命中, 详情, 是否至少成功发出一次请求)
        """
        evil = OPEN_REDIRECT_TEST_URL
        evil_host = self._extract_host(evil)
        authorized = {d.removeprefix("*.").lower() for d in self.auth_scope}
        tested = False

        for param in REDIRECT_PARAM_NAMES:
            test_url = f"{base_url.rstrip('/')}/?{param}={evil}"
            resp = self._get(test_url, allow_redirects=False)
            if resp is None:
                continue
            tested = True
            if 300 <= resp.status_code < 400:
                location = resp.headers.get("location", "")
                if location:
                    loc_host = self._extract_host(location)
                    # 只有 Location 真正指向注入的测试域名，才能证明
                    # 参数可控；否则只是站点自身的固定跳转（如 IdP 登录），
                    # 属于误报
                    if not loc_host or loc_host != evil_host:
                        continue
                    # 判断是否在授权域内
                    in_scope = False
                    for auth in authorized:
                        if loc_host == auth or loc_host.endswith("." + auth):
                            in_scope = True
                            break
                    if not in_scope:
                        return True, f"{param} -> {location[:200]}", True
        return False, "", tested

    @staticmethod
    def _extract_host(url: str) -> str:
        """从 URL 中提取主机名"""
        url = url.strip()
        if not url:
            return ""
        # 去掉 scheme
        for sep in ("://",):
            if sep in url:
                url = url.split(sep, 1)[1]
        # 去掉 path/query
        for sep in ("/", "?", "#"):
            if sep in url:
                url = url.split(sep, 1)[0]
        # 去掉端口
        if ":" in url:
            url = url.split(":", 1)[0]
        return url.lower()

    # =========================================================
    # 3.3 反射型 XSS
    # =========================================================
    def _check_reflected_xss(self, base_url: str) -> tuple[bool, bool]:
        """
        反射型 XSS: 响应体含原样 payload 且 Content-Type 含 html

        :return: (是否命中, 是否至少成功发出一次请求)
        """
        payload = XSS_TEST_PAYLOAD
        test_url = f"{base_url.rstrip('/')}/?q={payload}"
        resp = self._get(test_url)
        if resp is None:
            return False, False
        content_type = resp.headers.get("content-type", "").lower()
        if "html" not in content_type:
            return False, True
        # close=False: 判定后仍要读 resp.headers（content_type），不能提前关连接
        body = read_body(
            resp, 100000, close=False,
            logger=self.logger, context="Phase 7",
        )
        # 原样反射（未编码）才判定
        return payload in body, True

    # =========================================================
    # 3.4 敏感文件（强签名 + catch-all 排除）
    # =========================================================
    def _check_sensitive_files(
        self, base_url: str, root_body: str, root_hash: str
    ) -> tuple[list[str], bool, bool]:
        """
        探测敏感文件路径，内容级签名匹配
        假阳性排除: 敏感路径 body 哈希 == 根 body 哈希 → CATCH_ALL_FALLBACK
        :return: (hits: [path,...], catch_all: bool, tested: 是否至少成功请求一次)
        """
        hits = []
        catch_all = False
        tested = 0

        for path, checker in SENSITIVE_FILE_SIGNATURES.items():
            test_url = base_url.rstrip("/") + path
            resp = self._get(test_url)
            if resp is None:
                continue
            tested += 1

            # close=False: 读完还要取 resp.headers 判 content-type
            body = read_body(
                resp, VULNPASS_MAX_BODY, close=False,
                logger=self.logger, context="Phase 7",
            )
            content_type = resp.headers.get("content-type", "").lower()

            # catch-all 排除: 与根路径返回完全相同的内容
            if body and _hash_body(body) == root_hash:
                catch_all = True
                continue

            # 404 或空 body 不算
            if resp.status_code == 404 or not body:
                continue

            # 签名匹配
            if checker(body, content_type, resp.status_code):
                hits.append(path)

        return hits, catch_all, tested > 0

    # =========================================================
    # 3.5 错误栈帧/信息泄露
    # =========================================================
    @staticmethod
    def _match_leak(body: str) -> bool:
        """正则匹配错误栈帧/信息泄露特征"""
        if not body:
            return False
        body_lower = body.lower()
        return any(re.search(pattern, body_lower) for pattern in LEAK_PATTERNS)
