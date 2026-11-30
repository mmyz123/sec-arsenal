# -*- coding: utf-8 -*-
"""
mitmproxy 请求/响应改写插件（由 mitmdump 通过 -s 参数加载）
============================================================

用途声明（合规边界）：
  本插件只用于【已授权靶机】的安全测试（改包/重放验证）；
  不脱敏、不判断敏感、只在规则命中时机械改写；请勿对未授权目标使用。

规则来源与热更新：
  环境变量 A2_REWRITE_RULES 指向一个 JSON 文件（traffic.proxy_rewrite_start 设置）。
  【每个 flow 都重新读取该文件】—— 小文件 open+json.load 开销极小，天然支持热更新；
  不做模块级缓存（文件被 set_rewrite_rules 重写后下一个 flow 立即生效）。

规则 JSON 结构（数组，每条一个规则）：
  [
    {
      "match": {"url_contains": "api/order", "method": "POST"},
      "request": {
        "set_headers": {"X-Forwarded-For": "127.0.0.1"},
        "set_params": {"id": "10086", "price": "0.01"},
        "body_replace": [{"find": "\\\\"amount\\\\":\\\\d+", "replace": "\\\\"amount\\\\":1"}]
      },
      "response": {
        "set_headers": {"X-Test": "rewritten"},
        "body_replace": [{"find": "\\\\"code\\\\":\\\\d+", "replace": "\\\\"code\\\\":0"}]
      }
    }
  ]

匹配语义（机械）：
  - url_contains：url 子串匹配（str in url）；缺省 = 匹配所有 url；
  - method：不区分大小写的整串比较；缺省 = 不限方法；
  - 两条规则同时命中时按数组顺序依次应用。
改写语义（机械）：
  - set_headers：逐个覆盖请求/响应头（不存在则新增）；
  - set_params：覆盖 query 参数（不存在则新增；仅 request 阶段）；
  - body_replace：body 按 utf-8/gbk 解码后 re.sub(find -> replace, flags=0) 再编码回字节；
    二进制 body（无法解码）不做改写；非法正则该条跳过（不中断抓包）。

与 assets/mitm_addon.py 的关系：两者都通过 -s 加载、互不干扰 ——
  mitm_addon 只负责【原样记录】（response 写 JSONL），本插件只负责【按规则改写】。
"""

import json
import logging
import os
import re

try:
    from mitmproxy import http  # noqa: F401  类型提示用
except ImportError:  # pragma: no cover - 仅在非 mitm 环境（单测）下发生
    http = None

log = logging.getLogger("mitm_rewrite")


def load_rules():
    """每个 flow 重新读取规则文件（热更新；读失败返回 [] 并留日志，不缓存）。"""
    path = os.environ.get("A2_REWRITE_RULES", "")
    if not path:
        return []
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        log.warning("[mitm_rewrite] 规则文件读取失败(%s): %s", path, e)
        return []
    return data if isinstance(data, list) else []


def _rule_matched(rule, url, method) -> bool:
    m = rule.get("match") if isinstance(rule, dict) else None
    if not isinstance(m, dict):
        return True  # 无 match 字段 = 无条件命中
    sub = m.get("url_contains")
    if sub and str(sub) not in (url or ""):
        return False
    meth = m.get("method")
    if meth and str(meth).upper() != str(method or "").upper():
        return False
    return True


def _set_headers(headers, kv) -> None:
    if not isinstance(kv, dict) or headers is None:
        return
    for k, v in kv.items():
        try:
            headers[str(k)] = str(v)
        except Exception:  # noqa: BLE001 —— 单条 header 非法不拖垮整个 flow
            continue


def _set_params(query, params) -> None:
    """覆盖/新增 query 参数（mitmproxy multidict 与 dict 都支持 setitem）。"""
    if not isinstance(params, dict) or query is None:
        return
    for k, v in params.items():
        try:
            query[str(k)] = str(v)
        except Exception:  # noqa: BLE001
            continue


def _apply_body_replaces(content, replaces):
    """对 body 字节做 re.sub；二进制（不可解码）原样返回；非法正则逐条跳过。"""
    if content is None or not isinstance(replaces, list) or not replaces:
        return content
    for enc in ("utf-8", "gbk"):
        try:
            text = content.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
        for r in replaces:
            if not isinstance(r, dict):
                continue
            pat = r.get("find")
            rep = r.get("replace", "")
            if pat is None:
                continue
            try:
                text = re.sub(str(pat), str(rep), text)
            except re.error as e:
                log.warning("[mitm_rewrite] 非法正则跳过(%r): %s", pat, e)
        return text.encode(enc)
    return content  # 二进制 body 不改写


def _apply_rules(flow, rules, phase) -> None:
    """按 phase("request"/"response") 应用规则（纯函数，便于单测 duck-typing 注入）。
    两个 phase 各只应用对应侧的动作，避免 body_replace 被重复应用。"""
    if not isinstance(rules, list) or flow is None:
        return
    req = getattr(flow, "request", None)
    if req is None:
        return
    url = getattr(req, "pretty_url", None) or getattr(req, "url", "") or ""
    method = getattr(req, "method", "") or ""
    for rule in rules:
        if not isinstance(rule, dict) or not _rule_matched(rule, url, method):
            continue
        try:
            if phase == "request":
                actions = rule.get("request") or {}
                if not isinstance(actions, dict):
                    continue
                _set_headers(req.headers, actions.get("set_headers"))
                _set_params(getattr(req, "query", None), actions.get("set_params"))
                new_body = _apply_body_replaces(req.raw_content, actions.get("body_replace"))
                if new_body is not None and new_body != req.raw_content:
                    req.content = new_body
            else:
                actions = rule.get("response") or {}
                if not isinstance(actions, dict):
                    continue
                resp = getattr(flow, "response", None)
                if resp is None:
                    continue
                _set_headers(resp.headers, actions.get("set_headers"))
                new_body = _apply_body_replaces(resp.raw_content, actions.get("body_replace"))
                if new_body is not None and new_body != resp.raw_content:
                    resp.content = new_body
        except Exception as e:  # noqa: BLE001 —— 单条规则失败降级为跳过，不中断抓包
            log.warning("[mitm_rewrite] 规则应用失败(%s 阶段): %s: %s", phase, type(e).__name__, e)


def request(flow) -> None:
    """mitmproxy 钩子：请求阶段改写（响应尚未到达，response 侧规则此时不应用）。"""
    rules = load_rules()
    if rules:
        _apply_rules(flow, rules, "request")


def response(flow) -> None:
    """mitmproxy 钩子：响应阶段改写（请求已在 request 钩子改写完毕）。"""
    rules = load_rules()
    if rules:
        _apply_rules(flow, rules, "response")
