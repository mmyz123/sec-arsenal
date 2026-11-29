#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""evidence_recheck.py — 证据漂移复核（sec-workflow §5.1 证据门禁的跨轮对账工具）。

背景：E4/E10 只在本轮校验"是否带了指纹"，但**带了的指纹是否仍然成立**无人复核——
工具/浏览器重放后响应变了、或指纹是手编的（违反铁律 #3 真实为准）、或引用了不存在的
req#，都会让台账"带指纹却失真"。本工具把 coverage.md（及预判文件）里引用的全部证据
指纹，与 secbrowser `evidence.export` 的真实导出做交叉比对，抓出三类漂移：

  D0 形态异常：指纹格式不合契约（SAFE/VIOLATED 行缺 req#N+hash 或 curl 块；
       裸 req#N 不可验内容、裸 hash 无 req# 不可追溯——与 verify_ledger E4 同口径）
  D1 孤儿指纹：台账引用了导出里不存在的 req#（可能手编、可能已被浏览器回收）
  D2 hash 漂移：同一 req# 的 sha256 与导出不一致（响应内容变了，结论应回退重测；
       导出哈希按 respSha256 → sha256 → reqHash 优先级取，响应哈希优先）
  D3 张冠李戴：引用 req#N 的台账行自带 URL 且与导出 fpLine 的 URL 不符
  D4 导出内部不自印：json 导出的 reqId 与 fpLine 的 req#/哈希互不相印——
       疑似手编数据（E13 白名单只认命名/结构，手编的合规命名+结构照样进；
       本项在导出内部找矛盾，是「双方皆假双双过」盲区的防线）
  D5 空转与重复写：同一导出内「同一请求原样重发」（reqHash 相同）——
       POST/PATCH ≥2 次 = 第二次真实状态变更（重复下单/重复评论，**FAIL**）；
       PUT/DELETE ≥2 次、只读 ≥3 次 = 原地空转（WARN）；同 path ≥3 个不同 reqHash
       而响应逐字节相同且全 2xx = 参数不参与响应（WARN）。**仅结构化 json 导出
       可用**（txt/fpLine 无 method/status），不可用时显式报「判据未执行」
  D1 跨导出撞号：同一 req# 在两个导出文件里 hash 不同——两轮会话 req# 各自
       从 1 重编导致串台（旧结论挂到新包上）；evidence.export 的 sessionId
       参数即治此问题

用法：
  # 仅形态自检（无需导出，离线可用）
  python evidence_recheck.py <sec_todo>

  # 与 secbrowser 导出交叉比对（推荐复测/交付前跑）
  python evidence_recheck.py <sec_todo> --evidence evidence_export.json
  python evidence_recheck.py <sec_todo> --evidence evidence_fp.txt   # 也支持 fpLine 文本
  # 目录模式：叠加目录内全部证据导出，并检测跨导出撞号
  python evidence_recheck.py <sec_todo> --evidence <sec_todo 目录>
  # 通用 JSON 亦支持（数组 / evidences / records；键名宽松匹配，不锁死 secbrowser 字段）
  python evidence_recheck.py <sec_todo> --evidence generic_export.json

退出码：0 = 无 FAIL；1 = 有 FAIL；2 = 用法错误。WARN 不影响退出码。
"""
import json
import re
import sys
from pathlib import Path

REQ_RE = re.compile(r"req#(\d+)")
HASH_RE = re.compile(r"(?:sha256|reqhash):([0-9a-fA-F]{6,})")
# D5 方法分档：同一请求原样重发时，**非幂等写＝重复真实变更**（订单/评论/转账），
# 幂等写与只读重发只是空转。分档而非一刀切，是因为 PUT/DELETE 重发的后果
# （第二次 404/正常返回）与 POST 重发（第二条记录）量级完全不同。
_NON_IDEMPOTENT_WRITE = {"POST", "PATCH"}
_IDEMPOTENT_WRITE = {"PUT", "DELETE"}
_READ_METHODS = {"GET", "HEAD", "OPTIONS"}
# 证据导出文件名白名单（与 verify_ledger E13 同口径）：命名含 evidence/export/证据
EVIDENCE_NAME_RE = re.compile(r"(evidence|export|证据)", re.I)
SAFE_LIKE = ("SAFE", "VIOLATED")


def norm_fp_text(t):
    """指纹文本归一化：全角冒号/井号 → ASCII（全角标点的合法 hash 曾被误判无指纹）。"""
    return (t or "").replace("：", ":").replace("＃", "#")


# curl 块判定（与 verify_ledger E4 逐字对齐，第九轮统一）：`\bcurl\b` 任意出现
# 曾被「curl 复测过」这类散文绕过——可重放的 curl 必须是命令块（curl "URL /
# curl -X…）。两处实现必须同口径，否则同一引用两工具判定相反。
CURL_BLOCK_RE = re.compile(r"curl\s+[\"']|curl\s+-")


def _row_is_finding(line):
    """行级 finding 判定：某格以 SAFE/VIOLATED 状态词开头（容忍 ** 加粗）。

    原实现用行内包含 SAFE_LIKE 关键词——对象名里含 "SAFE" 字样
    （如 `/api/SAFE-config`）会使整行所有指纹被当 finding 检查，误报方向。
    第九轮补齐口径分歧：与 verify_ledger cell_state 取同一算法（首 token
    切分 + startswith），「SAFE：全角冒号」与小写 safe 在 E4 是 finding、
    旧实现这里完全跳过——v1.5 声称统一的口径仍有漏。
    """
    for c in line.split("|"):
        cs = c.strip().replace("**", "").lstrip(">-•*# ").strip()
        if not cs:
            continue
        head = re.split(r"[|｜\s]", cs, maxsplit=1)[0].strip()
        hu = head.upper()
        if hu.startswith("SAFE") or hu.startswith("VIOLATED"):
            return True
    return False


CURL_ANY_RE = re.compile(r"\bcurl\b")


def looks_like_evidence(p):
    """证据导出文件判定（命名 or 内容结构）——E13 与 D1 共用的**单一实现**。

    原两处各写各的：verify_ledger E13 用严格判定（命名/结构/多数行），
    evidence_recheck D1 用宽松 `"req#" in t`——任意含 req# 的 txt/json
    （API 转储/JS 快照/探针日志）都能喂饱 D1 孤儿校验，与 E13 判若两器
    （「禁止手编指纹」的铁律因此无机器防线）。现统一为严格判定。
    """
    if EVIDENCE_NAME_RE.search(p.name):
        return True
    try:
        raw = p.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return False
    if p.suffix.lower() == ".json":
        try:
            data = json.loads(norm_fp_text(raw))
        except Exception:
            return "fpLine" in raw
        if isinstance(data, dict):
            return bool(_unwrap_export(data)[0]) or "fpLine" in raw
        return bool(data)
    lines = [l for l in raw.splitlines() if l.strip()]
    if not lines:
        return False
    hit = sum(1 for l in lines if REQ_RE.search(l) or CURL_ANY_RE.search(l))
    return hit * 2 >= len(lines)


def has_strict_fp(blob):
    """严格指纹判定（与 verify_ledger E4 同口径）：req#N 与 hash 同现，或含 curl 命令块。
    裸 req#N 无 hash 不可验内容；裸 hash 无 req# 不可追溯（手编假指纹曾穿全链）。"""
    t = norm_fp_text(blob)
    if CURL_BLOCK_RE.search(t):
        return True
    if re.search(r"req#\d+", t) and re.search(r"(?:sha256|reqhash):[0-9a-fA-F]{6,}", t):
        return True
    return False


def extract_fps(blob):
    """抽全部 (req#, hash) 对 + 纯 curl 标记，按 req# 聚合。

    配对规则：每个 req#N 后紧跟的 sha256:xxxx 视为该请求的指纹（避免一行多 req# 时
    把第一个 hash 错配给所有 req#）。第九轮修复配对脆弱：原正则只认
    `req#N + 单空格 + sha256:`——`req#12、sha256:x`（中文顿号）/`req#12, sha256:x`
    永不配对，D2 漂移核对对该行静默失效。现允许常见分隔符（空格/顿号/逗号/
    分号/斜杠）与全角变体。
    req#N-M 区间写法展开为 N..M 逐号（原实现只抽首数，区间内req#永不校验）。
    line 保留全文（截断会让 D0 的完整指纹判定漏掉行尾 curl/hash）。
    """
    fps = {}
    for line in blob.splitlines():
        # ① 带 hash 的配对（优先）：req#N <分隔符> sha256:/reqhash:xxxx
        for m in re.finditer(
                r"req#(\d+)\s*[、,，;；/]?\s*(?:sha256|reqhash):([0-9a-fA-F]{6,})", line):
            rid, h = m.group(1), m.group(2)
            if rid not in fps:
                fps[rid] = {"hash": h, "curl": bool(CURL_BLOCK_RE.search(line)),
                            "line": line.strip()}
        # ② 无 hash 的 req# 仍记一条（供 D1 孤儿判定；不覆盖①已配对的 hash）
        for m in re.finditer(r"req#(\d+)", line):
            rid = m.group(1)
            if rid not in fps:
                fps[rid] = {"hash": None, "curl": bool(CURL_BLOCK_RE.search(line)),
                            "line": line.strip()}
        for m in re.finditer(r"req#(\d+)\s*[-~－]\s*(\d+)", line):
            lo, hi = int(m.group(1)), int(m.group(2))
            if 0 <= lo <= hi <= lo + 500:
                for rid in range(lo, hi + 1):
                    fps.setdefault(str(rid), {"hash": None,
                                              "curl": bool(CURL_BLOCK_RE.search(line)),
                                              "line": line.strip()})
        # 无 req# 但含 sha256/curl 的行也算证据（如纯 curl 块 / 自由文本 hash）
        for h in HASH_RE.findall(line):
            fps.setdefault("~" + h[:8], {"hash": h, "curl": bool(CURL_BLOCK_RE.search(line)),
                                        "line": line.strip()})
        if CURL_BLOCK_RE.search(line) and not REQ_RE.search(line):
            fps.setdefault("curl:" + str(len(fps)), {"hash": None, "curl": True,
                                                    "line": line.strip()})
    return fps


def _unwrap_export(data):
    """解包证据导出信封——**薄壳，真相源在 `ledgerlib.unwrap_evidence`**。

    原实现只找顶层 items/evidences/records → 对 secbrowser 的 JSON-RPC 真导出
    （`{jsonrpc, id, result: {items: [...]}}`）静默跳过（D4 白装）。该解包逻辑与
    `ledgerlib.find_evidence_items` 共用，避免「同一判定两处各写一遍」。
    """
    try:
        import ledgerlib as _L                                   # noqa: PLC0415
        return _L.unwrap_evidence(data)
    except Exception:                                            # noqa: BLE001
        # 独立运行（ledgerlib 不在 sys.path）时的降级实现
        if isinstance(data, dict) and isinstance(data.get("result"), (dict, list)):
            inner = data["result"]
            if isinstance(inner, dict):
                for k in ("items", "evidences", "records", "packets"):
                    if isinstance(inner.get(k), list) and inner[k]:
                        return inner[k], inner
                return None, inner
            return (inner if isinstance(inner, list) else None), inner
        if isinstance(data, dict):
            for k in ("items", "evidences", "records", "packets"):
                v = data.get(k)
                if isinstance(v, list) and v:
                    return v, data
            return None, data
        return (data if isinstance(data, list) else None), data


def load_evidence(path):
    """读取证据导出，返回 {(req#, hash)}。

    **格式解耦（P0-③）**：不锁死 secbrowser 单一导出形态，支持以下任意来源——
      - secbrowser `evidence.export` 结构化 JSON：{items:[{reqId, reqHash, respSha256, fpLine}|...]}
        （#20 json 导出实装；哈希基准取 **fpLine 内自述的 hash**——台账引用照抄的
        就是它；respSha256→reqHash 作兜底。第九轮实证：src6 台账通篇引 reqhash
        形态，以 respSha256 为基准会把合规引用全判漂移，假 FAIL 4 条）
        （返回值：(hash 表, meta 表)——meta[rid] 记录 resp/req 双哈希，供 main
        做「请求级引用对响应级漂移不可见」的提示）
      - 通用 JSON 数组 / `evidences` / `records` 数组：每行字典，键名宽松匹配
        （reqId/requestId/req_id/id/req/number + respSha256/sha256/reqHash/hash/responseHash/fingerprint；
        哈希键按 respSha256 → sha256 → reqHash 顺序取——响应哈希优先于请求哈希，
        否则「响应变了但请求没变」的漂移被漏判）
      - JSON 内嵌 fpLine 文本：`req#N sha256:xxxx`
      - 纯文本（.txt/.md）：逐行抽 fpLine
    只要导出里能解析出 req# +（可选）sha256，即可参与 D1/D2 比对，不再强依赖 secbrowser 字段名。
    """
    p = Path(path)
    text = norm_fp_text(p.read_text(encoding="utf-8-sig", errors="replace"))
    out, meta = {}, {}
    try:
        data = json.loads(text)
        # 通用 JSON：顶层 list，或 dict 含 items/evidences/records 数组
        # （secbrowser 真导出是 JSON-RPC 信封，_unwrap_export 负责解包）
        items, _inner = _unwrap_export(data)
        if items:
            for it in items:
                if not isinstance(it, dict):
                    continue
                rid = (it.get("reqId") or it.get("requestId") or it.get("req_id")
                       or it.get("id") or it.get("req") or it.get("number"))
                fp = str(it.get("fpLine") or "")
                if rid is None:
                    mm = REQ_RE.search(fp)
                    rid = mm.group(1) if mm else None
                # 哈希基准优先级（第九轮实证修正）：**fpLine 内自述的 hash 优先**。
                # 原设计 respSha256 → reqHash（防「响应变了请求没变」漏判），但 src6
                # 实测：台账照抄的就是 fpLine 里的 `reqhash:…`（请求级）——以 respSha256
                # 为基准会把每条合规引用判成漂移（实测 4 条假 FAIL）。fpLine 是导出
                # 自述的规范可重放指纹，台账引用本来就该抄它，基准必须对齐被引用的那个。
                # 「响应级漂移对请求级引用不可见」的担忧改由 main 的 D2 提示承载（WARN）。
                hm = HASH_RE.search(fp)
                h = ((hm.group(1) if hm else None)
                     or it.get("respSha256") or it.get("sha256") or it.get("reqHash")
                     or it.get("hash") or it.get("responseHash") or it.get("fingerprint"))
                if rid is not None:
                    out[str(rid)] = h
                    meta[str(rid)] = {"resp": it.get("respSha256") or it.get("sha256"),
                                      "req": it.get("reqHash") or it.get("hash")}
    except Exception:
        pass
    # 文本 / JSON 字符串内嵌：按 fpLine 形态抽 req# + sha256（分隔符放宽与
    # extract_fps 一致：`req#12、sha256:x` 中文顿号形态不再漏配）
    for rid, h in re.findall(
            r"req#(\d+)\s*[、,，;；/]?\s*(?:sha256|reqhash):([0-9a-fA-F]{6,})", text):
        out.setdefault(rid, h)
    for rid in re.findall(r"req#(\d+)", text):
        out.setdefault(rid, None)
    return out, meta


def _hash_match(a, b):
    """哈希相等判定（前缀容错）：台账常抄 fpLine 里的 16 位截断 hash，导出字段是
    64 位完整值——严格相等会把同一哈希判成不符（第九轮实证）。"""
    a, b = str(a or "").lower(), str(b or "").lower()
    return bool(a) and bool(b) and (a.startswith(b) or b.startswith(a))


def check_export_selfconsistency(ev_path, rep):
    """D4：证据导出**内部自洽**校验（第九轮审计 #4——E13 白名单的根本盲区）。

    E13 白名单按「命名含 evidence/export/证据 **或**内容结构像导出」判定——
    手编一个命名合规、每行带 req#N 的假 txt 或结构齐全的假 json 照样进白名单；
    D2 漂移核对的是「台账 hash vs 导出 hash」，**双方皆假时双双过**。整条证据链
    最终锚在「导出文件真是 evidence.export 产出的」这个无校验的信任假设上。

    本项校验导出的**内部互印**（手编数据最容易在这里露馅）：
      - json items[].reqId 与 fpLine 里的 `req#N` 必须同号
      - fpLine 里的 `reqhash:/sha256:` 必须与 reqHash/respSha256 对得上（前 16 位）
      - 缺 reqId 又缺 fpLine 的条目无法锚定 → WARN（不可验真伪）
      - 四件套（reqId/reqHash/respSha256/fpLine）全缺 → 判定非真导出形态
    """
    p = Path(ev_path)
    if p.suffix.lower() != ".json":
        return
    try:
        data = json.loads(norm_fp_text(p.read_text(encoding="utf-8-sig", errors="replace")))
    except Exception:
        return
    items, _inner = _unwrap_export(data)
    if not isinstance(items, list) or not items:
        return
    bad_id, bad_hash, anchorless = 0, 0, 0
    for it in items:
        if not isinstance(it, dict):
            continue
        rid = it.get("reqId") or it.get("requestId") or it.get("req_id")
        fp = str(it.get("fpLine") or "")
        m = REQ_RE.search(fp)
        h = it.get("reqHash") or it.get("respSha256") or it.get("sha256")
        hm = HASH_RE.search(fp)
        if rid is None and not m:
            anchorless += 1
            continue
        if rid is not None and m and str(rid) != m.group(1):
            bad_id += 1
        if hm and h and not str(h).lower().startswith(hm.group(1).lower()[:16]):
            bad_hash += 1
    if bad_id:
        rep.fail("D4", f"证据导出 {p.name} 有 {bad_id} 条 reqId 与 fpLine 的 req# 不符——"
                       f"导出内部不自印，疑似手编数据（真导出由 evidence.export 生成，"
                       f"四件套必然互印）")
    if bad_hash:
        rep.fail("D4", f"证据导出 {p.name} 有 {bad_hash} 条 fpLine 哈希与 reqHash/respSha256 "
                       f"不符——导出内部不自印，疑似手编数据")
    if anchorless:
        rep.warn("D4", f"证据导出 {p.name} 有 {anchorless} 条缺 reqId 且无 fpLine——无法锚定"
                       f"真伪，请核对 api.md evidence.export 输出形态（应含四件套："
                       f"reqId/reqHash/respSha256/fpLine）")
    if not (bad_id or bad_hash or anchorless):
        rep.ok("D4", f"证据导出 {p.name} 四件套互印自洽（{len(items)} 条）")


def _export_items(path):
    """取**结构化**导出里的流水条目（D5 专用）。txt/fpLine 导出返回空集。

    与 `load_evidence` 分工不同，不重复解析：那个把每条压成 `{(req#, hash)}` 供
    D1/D2 对账；本函数保留 `method/url/status` 供 D5 判「同一请求有没有被原样重发」。
    解析入口仍走 `_unwrap_export`（→ `ledgerlib.unwrap_evidence`），**不另写解包逻辑**。
    """
    p = Path(path)
    if p.suffix.lower() != ".json":
        return []
    try:
        data = json.loads(norm_fp_text(p.read_text(encoding="utf-8-sig", errors="replace")))
    except Exception:                                            # noqa: BLE001
        return []
    items, _inner = _unwrap_export(data)
    if not isinstance(items, list):
        return []
    out = []
    for it in items:
        if not isinstance(it, dict):
            continue
        fp = str(it.get("fpLine") or "")
        rid = (it.get("reqId") or it.get("requestId") or it.get("req_id")
               or it.get("id"))
        if rid is None:
            mm = REQ_RE.search(fp)
            rid = mm.group(1) if mm else None
        url = str(it.get("url") or it.get("uri") or "")
        if not url:
            # 结构化导出不一定带 url 字段，fpLine 的 curl 段是保底形态
            mm = re.search(r'curl\s+"([^"]+)"', fp)
            url = mm.group(1) if mm else ""
        st = it.get("status")
        out.append({
            "reqId": str(rid) if rid is not None else "",
            "method": str(it.get("method") or "").upper(),
            "url": url,
            "status": "" if st is None else str(st),
            "reqHash": str(it.get("reqHash") or it.get("hash") or ""),
            "resp": str(it.get("respSha256") or it.get("sha256") or ""),
        })
    return out


def _path_of(url):
    """URL → path（去 scheme/host/query/fragment），D5② 的归并键。"""
    u = re.sub(r"^[a-z][a-z0-9+.-]*://[^/]*", "", str(url or ""), flags=re.I)
    return (u.split("#")[0].split("?")[0]) or "/"


def check_stall(ev_path, rep):
    """D5 空转与重复写（**仅结构化导出**可用；txt/fpLine 无 method/status 字段）。

    治两种只有「回头数自己做了什么」才发现的失败：

      ① **同一请求原样重发**（`reqHash` 相同——方法+URL+body 逐字节一致）
         - `POST`/`PATCH` ≥2 次 → **FAIL**：非幂等方法重发＝第二次真实状态变更
           （重复下单/重复评论/重复扣款）。这不是"确认写结果"，确认请读原响应，
           或改错参对象探测（`id=0/-1` 观察归属校验顺序，零真实变更）
         - `PUT`/`DELETE` ≥2 次 → WARN：幂等，无重复变更，但同请求重发不产生新信息
         - `GET`/`HEAD`/`OPTIONS` ≥3 次 → WARN：逐字节同一请求连发＝空转
         （只读 2 次是正常刷新，不报——门禁的第一要务是不刺眼）
      ② **同端点变体轰炸但响应不变**：同一 path 上 ≥3 个**不同** `reqHash`、而
         `respSha256` **逐字节相同**且状态码全 2xx → WARN「这些参数不参与响应，
         继续换 payload 无产出，该换通道或判 `not_tested` 并给归因」。
         守卫：非 2xx 不报——404/catch-all 上"响应相同"说明的是端点不存在，
         不是参数无效，混在一起会把「该换通道」误讲成「该换参数」。

    统计**限定在单个导出文件内**：跨文件的同 `reqHash` 是复测（正常动作），
    不是空转；把两轮会话混算会把每一轮复测都误判成打转。

    返回 (条目数, 带 method 字段的条目数)，供调用方判「D5 是否可用」。
    """
    items = _export_items(ev_path)
    if not items:
        return 0, 0
    p = Path(ev_path)
    n_method = sum(1 for i in items if i["method"])
    # PASS 只针对**本次调用**判：目录模式下多个导出共用一个 rep，
    # 按 `rep.items` 里有没有非 PASS 的 D5 来判会把上一个文件的告警算到本文件头上
    _before = len(rep.items)

    def _key(it):
        return (0, int(it["reqId"])) if it["reqId"].isdigit() else (1, 0)
    items.sort(key=_key)

    by_hash = {}
    for it in items:
        if it["reqHash"]:
            by_hash.setdefault(it["reqHash"], []).append(it)

    for _h, group in by_hash.items():
        ids = "、".join(f"#{i['reqId']}" for i in group if i["reqId"]) or "（无 req#）"
        methods = {i["method"] for i in group if i["method"]}
        n = len(group)
        if methods & _NON_IDEMPOTENT_WRITE and n >= 2:
            rep.fail("D5", f"{p.name}：{'/'.join(sorted(methods & _NON_IDEMPOTENT_WRITE))} 请求 "
                           f"{ids} 是**同一请求原样重发**（reqHash 相同，{n} 次）——非幂等方法"
                           f"重发＝第二次真实状态变更（重复下单/重复评论/重复扣款）。"
                           f"确认写结果请读原响应，或改用错参对象探测（`id=0/-1` 观察归属"
                           f"校验顺序，零真实变更）；重放须显式 opt-in 并记录")
        elif methods & _IDEMPOTENT_WRITE and n >= 2:
            rep.warn("D5", f"{p.name}：{'/'.join(sorted(methods & _IDEMPOTENT_WRITE))} 请求 {ids} "
                           f"原样重发 {n} 次（reqHash 相同）——幂等无重复变更，但同请求重发"
                           f"不产生新信息，检查是否在原地空转")
        elif methods and methods <= _READ_METHODS and n >= 3:
            rep.warn("D5", f"{p.name}：只读请求 {ids} 原样重发 {n} 次（reqHash 相同）——"
                           f"逐字节同一请求连发不产生新信息，属空转；要新结论须改参数/换通道"
                           f"并用新 reqHash 取证")

    by_path = {}
    for it in items:
        if not it["resp"] or not it["url"] or not it["status"].isdigit():
            continue
        if not (200 <= int(it["status"]) < 300):
            continue
        by_path.setdefault(_path_of(it["url"]), []).append(it)
    for path, group in by_path.items():
        hashes = {i["reqHash"] for i in group if i["reqHash"]}
        resps = {i["resp"] for i in group}
        if len(hashes) >= 3 and len(resps) == 1:
            rep.warn("D5", f"{p.name}：`{path[:60]}` 上 {len(hashes)} 个不同请求得到**逐字节"
                           f"相同**的响应（respSha256 一致）——这些参数不参与响应，"
                           f"继续换 payload 无产出，该换通道或判 `not_tested`（须给归因）")

    if all(i["level"] == "PASS" for i in rep.items[_before:]):
        rep.ok("D5", f"{p.name}：{len(items)} 条流水无原样重发、无变体空转")
    return len(items), n_method


class Report:
    def __init__(self):
        self.items = []

    def fail(self, d, m):
        self.items.append({"id": d, "level": "FAIL", "msg": m})

    def warn(self, d, m):
        self.items.append({"id": d, "level": "WARN", "msg": m})

    def ok(self, d, m):
        self.items.append({"id": d, "level": "PASS", "msg": m})

    def worst(self):
        for lv in ("FAIL", "WARN", "PASS"):
            if any(i["level"] == lv for i in self.items):
                return lv
        return "PASS"


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    d = Path(sys.argv[1])
    if not d.is_dir():
        print(f"[FATAL] 不是目录: {d}", file=sys.stderr)
        sys.exit(2)
    ev_path = None
    for i, a in enumerate(sys.argv):
        if a == "--evidence" and i + 1 < len(sys.argv):
            ev_path = sys.argv[i + 1]

    rep = Report()
    # 汇总台账引用的全部指纹
    cited = {}
    for f in ("coverage.md", "逻辑漏洞预判.md", "移动端漏洞预判.md"):
        fp = d / f
        if fp.exists():
            for r, rec in extract_fps(fp.read_text(encoding="utf-8")).items():
                cited.setdefault(r, rec)

    if not cited:
        rep.warn("D0", "未检出任何引用的证据指纹（coverage.md/预判文件均无 req#/sha256/curl）")
    else:
        rep.ok("D0", f"台账引用证据指纹 {len(cited)} 处")

    # D0 形态异常：SAFE/VIOLATED 行引用的指纹不完整（缺 req#+hash 或 curl）。
    # 口径与 verify_ledger E4 一致：req#N 与 hash 同现，或含 curl 命令块；
    # 裸 req#N 无 hash 不可验内容、裸 hash 无 req# 不可追溯（手编假指纹）。
    # 两轮扫描：① cited 里有条目但形态不完整；② **完全无指纹引用**的 finding 行
    # （extract_fps 抽不到任何标记时根本进不了 cited——「SAFE｜curl 复测过」
    # 这类词绕过就是这样从 D0 嘴边溜走的，第九轮补第二轮扫描）。
    reported = set()

    def _report_line(line, rid=None):
        key = line.strip()[:80]
        if key in reported:
            return
        reported.add(key)
        tag = f"证据 `{rid}` " if rid else ""
        rep.fail("D0", f"{tag}标 SAFE/VIOLATED 但无完整可重放指纹"
                       f"（须含 `req#N + sha256/reqhash:<≥6hex>` 或 curl 命令块；"
                       f"裸 req#N 无 hash 不可验内容、裸 hash 无 req# 不可追溯，视同未测）")

    for r, rec in cited.items():
        line = rec["line"]
        if _row_is_finding(line) and not has_strict_fp(line):
            _report_line(line, r)
    for fname in ("coverage.md", "逻辑漏洞预判.md", "移动端漏洞预判.md"):
        fp = d / fname
        if not fp.exists():
            continue
        for line in fp.read_text(encoding="utf-8").splitlines():
            if _row_is_finding(line) and not has_strict_fp(line):
                _report_line(line)

    # D1/D2 与导出交叉比对（--evidence 可给文件或目录；目录模式叠加全部导出，
    # 并检测跨导出撞号——第九轮 #7：carry_forward 继承旧导出 + 新会话 req# 从 1
    # 重编 → 同目录两个导出撞号，E13/D1/D2/D3 全链误判。evidence.export 的
    # sessionId 参数（api.md P2-d 防串轮）即治此问题）
    if ev_path:
        evp = Path(ev_path)
        ev_files = []
        if evp.is_dir():
            for f in sorted(list(evp.glob("*.txt")) + list(evp.glob("*.json"))):
                # 证据源判定与 verify_ledger E13 共用 looks_like_evidence（单一实现，
                # 防两器口径漂移：原 D1 用宽松 `"req#" in t` 会收下任意含 req# 的文件）
                if looks_like_evidence(f):
                    ev_files.append(f)
        elif evp.exists():
            ev_files = [evp]
        ev, src = {}, {}
        ev_meta = {}
        stall_items = stall_method = 0
        for f in ev_files:
            f_ev, f_meta = load_evidence(f)
            for rid, h in f_ev.items():
                if rid in ev and ev[rid] and h and not _hash_match(ev[rid], h):
                    rep.fail("D1", f"跨导出撞号 req#{rid}：`{src[rid]}` 与 `{f.name}` 对同一 "
                                   f"req# 给出不同 hash——两轮会话 req# 各自从 1 重编导致串台"
                                   f"（旧结论会被挂到新请求包上）；evidence.export 的 "
                                   f"sessionId 参数即治此问题，须按会话隔离导出文件")
                if rid not in ev or (ev[rid] is None and h):
                    ev[rid] = h
                    src[rid] = f.name
                    if rid in f_meta:
                        ev_meta[rid] = f_meta[rid]
            check_export_selfconsistency(f, rep)
            _si, _sm = check_stall(f, rep)
            stall_items += _si
            stall_method += _sm
        # D5 可用性：**不能静默跳过**——判据没跑与判据跑过是两件事，前者会被
        # 读成「没有空转」（同一类错误在 S 段曾让整段门禁静默不生效）。
        if ev_files and not stall_items:
            rep.warn("D5", f"证据导出 {ev_path} 无结构化流水（缺 reqHash/method 字段，"
                           f"当前为 fpLine/文本形态）——**D5 空转与重复写判据未执行**，"
                           f"不等于没发生；请每轮用 `evidence.export {{format:\"json\"}}` 落盘")
        elif stall_items and not stall_method:
            rep.warn("D5", f"证据导出 {stall_items} 条流水缺 `method` 字段——D5① 重复写判据"
                           f"无法执行（分不清读/写）；请用 evidence.export 的 json 形态落盘")
        if not ev:
            rep.warn("D1", f"证据导出 {ev_path} 未解析出任何 req#/sha256（格式可能不匹配，请核对 api.md evidence.export 输出形态）")
        else:
            rep.ok("D1", f"证据导出解析 req# {len(ev)} 条"
                         + (f"（{len(ev_files)} 个文件）" if len(ev_files) > 1 else ""))
            for r, rec in cited.items():
                if not r.isdigit():
                    continue  # 纯 curl/sha256 行不进 req# 比对
                if r not in ev:
                    rep.fail("D1", f"孤儿指纹 req#{r}：台账引用但导出里不存在（可能手编/已被浏览器回收）→ 须重测取证")
                elif rec["hash"]:
                    # D2 双基准（第十轮修复）：台账 hash 命中导出的 **fpLine 哈希**、
                    # respSha256 或 reqHash **任一** 即 PASS。原实现只比 fpLine 自述
                    # hash（= reqHash 请求级），而本工具 D2 报文又建议"关键结论引用
                    # respSha256 形态"——照建议做必 FAIL（请求哈希 ≠ 响应哈希），
                    # 同一工具既建议又因此判漂移。真漂移的定义是「请求级与响应级
                    # 都不符」；任一命中即该引用成立，响应级差异降为提示。
                    mm = ev_meta.get(r) or {}
                    cands = [c for c in (ev.get(r), mm.get("resp"), mm.get("req")) if c]
                    if cands and not any(_hash_match(rec["hash"], c) for c in cands):
                        rep.fail("D2", f"hash 漂移 req#{r}：台账 {rec['hash'][:16]} 既不命中导出"
                                       f" fpLine 哈希、也不命中 respSha256/reqHash"
                                       f"（{'/'.join(sorted(c[:16] for c in cands))}）"
                                       f"——请求级与响应级均不符（响应已变，结论应回退重测）")
                    elif cands:
                        rep.ok("D2", f"req#{r} hash 一致")
            # curl 块形态无 hash 可比对——响应漂移对该形态永久失效（第九轮 #9）
            curl_only = [r for r, rec in cited.items()
                         if r.isdigit() and rec["curl"] and not rec["hash"] and r in ev]
            if curl_only:
                rep.warn("D2", f"{len(curl_only)} 个 req# 为 curl 块形态、无 hash 可比对"
                               f"（{', '.join('#' + r for r in curl_only[:5])}"
                               f"{'…' if len(curl_only) > 5 else ''}）——响应漂移发现不了，"
                               f"建议指纹改写为 `req#N reqhash:xxxx` 形态（D2 才能覆盖）")
            # 请求级引用可见性提示（第九轮实证）：台账引用的 hash 与导出的 reqHash 相等
            # 而 respSha256 不同 = 引用的是请求级指纹——响应内容变了该行发现不了。
            # 不 FAIL（合规形态，src6 通篇如此），提示把关键结论升级为 respSha256 引用。
            req_form = [r for r, rec in cited.items()
                        if r.isdigit() and rec["hash"] and r in ev_meta
                        and ev_meta[r].get("req") and ev_meta[r].get("resp")
                        and _hash_match(rec["hash"], ev_meta[r]["req"])
                        and not _hash_match(ev_meta[r]["req"], ev_meta[r]["resp"])]
            if req_form:
                rep.warn("D2", f"{len(req_form)} 个 req# 引用的是请求级哈希（reqHash 形态，"
                               f"如 #{req_form[0]}）——响应内容变化（respSha256 变）对该形态"
                               f"不可见；D2 双基准已容忍此形态（命中 reqHash 即 PASS），"
                               f"若要能发现纯响应漂移，关键结论可改引 respSha256 形态"
                               f"（两种形态现都被 D2 接受，不再是二选一）")
            # 反向：导出有但台账没引用的（信息，不 FAIL）
            orphan_export = [r for r in ev if r not in cited]
            if orphan_export:
                rep.warn("D1", f"导出有 {len(orphoid := orphan_export)} 条 req# 未被台账引用（可选：补回证据或忽略）")
            # D3 张冠李戴：导出 fpLine 的 URL vs 台账引用行的 URL（E13 在无结构化导出
            # 时按原始文本做同样核对；此处有解析后的导出，口径一致）。
            # 目录模式下拼接全部导出文本（ev_path 可能是目录，不能直接 read_text）。
            ev_text = norm_fp_text("\n".join(
                f.read_text(encoding="utf-8-sig", errors="replace") for f in ev_files))
            exp_urls = {}
            for m in re.finditer(r'curl\s+"([^"]+)"[^\n]*?req#(\d+)', ev_text):
                exp_urls.setdefault(m.group(2), set()).add(m.group(1))
            for m in re.finditer(r'req#(\d+)[^\n]*?curl\s+"([^"]+)"', ev_text):
                exp_urls.setdefault(m.group(1), set()).add(m.group(2))
            if exp_urls:
                mism = []
                for r, rec in cited.items():
                    if not r.isdigit() or r not in exp_urls:
                        continue
                    row_urls = set(re.findall(r'https?://[^\s"\']+', rec["line"]))
                    if row_urls and not (row_urls & exp_urls[r]):
                        mism.append((r, sorted(row_urls)[0], sorted(exp_urls[r])[0]))
                if mism:
                    r, got, exp = mism[0]
                    rep.fail("D3", f"张冠李戴 req#{r}：台账行 URL `{got[:60]}` 与导出 fpLine "
                                   f"URL `{exp[:60]}` 不符（共 {len(mism)} 处）——A 端点的指纹"
                                   f"写到 B 端点行，只验存在性发现不了，须改正引用或重测")
    else:
        rep.warn("D1", "未提供 --evidence 导出，仅做了形态自检；交付/复测前请补跑 `--evidence` 交叉比对")

    out = rep.items
    cur = None
    for it in out:
        if it["id"] != cur:
            cur = it["id"]
            print(f"\n[{cur}]")
        print(f"  {it['level']:4s} {it['msg']}")
    f = sum(1 for i in out if i["level"] == "FAIL")
    w = sum(1 for i in out if i["level"] == "WARN")
    print(f"\n{'='*60}\n结论: {'FAIL' if f else ('WARN' if w else 'PASS')}  (FAIL {f} / WARN {w})")
    return 1 if f else 0


if __name__ == "__main__":
    sys.exit(main())
