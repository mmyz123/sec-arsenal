#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""vbreport.py - vulbox 报告「本地编辑 → 脚本填充」CLI（init / lint / fill / replace-img）

把报告写作与填表解耦：本地 report.md 是唯一真相源，一条 fill 把整份报告
（字段 + 两个富文本栏 + 全部证据图）填充到 vulbox 草稿并预存。**终点=预存+复核，永不提交**
——任何子命令都不触达「提交漏洞」按钮。

用法（与 vb.py 同一 venv：<USERPROFILE>/.workbuddy/binaries/python/envs/default/Scripts/python.exe）:
  python vbreport.py init  --case <目录>              # 生成 report.md 骨架 + images/
  python vbreport.py lint  --case <目录> [--require-page]
                                                      # 填充前强制门控（只读，不写浏览器）
  python vbreport.py fill  --case <目录> [--draft-url URL]
        1) lint（不过不填）→ 2) 进提交页（--draft-url 或 §0.5 draftBox 流程）+ 级联真实选项复检
        3) vb.py field 逐字段填 task/title/domain/bug_type/level（每字段回读校验，失败即停）
        4) vb.py write 写两栏占位版 HTML → 5) vb.py bake --map manifest 上传回填
        6) vb.py save 预存 → vb.py draftbox 复核（断言卡片 title）→ vb.py reload-check（张数+禁占位）
        7) 打印回执（字段=回读对照表 / PH_N→CDN src 图清单 / 草稿卡片 / level_basis）
        任一步失败即中止并报告进度；可重跑（每次都完整走 lint→fill→save→复核，幂等更新同一条草稿）。
  python vbreport.py replace-img --label 复现 (--index N | --oldsrc 子串) --file <新图.png>
        [--no-save] [--reload --url URL]
        单张换图：直接委托 vb.replace_img（与 vb.py 同一实现，--case 非必需）；默认预存、不提交。
        --no-save 与 --reload 互斥（exit 2，由 vb.replace_img 前置校验）。

硬约束（实现口径）：
  - RPC/编辑器定位/预存/回读一律复用 vb.py（import vb），本文件不内联 rpc/ev/EDITOR_BOX；
  - 富文本样式串取 references/form_mechanics.md §6.2 实测值（h2/pre 为本草稿实测产物、
    ol/ul/li/table/td 逐字取 §6.2b），禁止自创样式；
  - 字段 selector 取 §1/§1.1 实测值；bug_type 必须与页面真实级联选项树比对（只读勘探，不猜）；
  - 中文参数走进程内传递 + RPC 层 json 转义（照 vb.py 现有做法），控制台输出先切 UTF-8。
"""
import argparse
import contextlib
import io
import json
import os
import re
import sys
import time

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import vb  # RPC/编辑器/预存等唯一实现——禁止在本文件内联绕过

# ------------------------------------------------------------------ 常量
REPORT_MD = "report.md"
IMG_DIR = "images"
BUILD_DIR = "_build"
MANIFEST_JSON = "manifest.json"
REQUIRED_FIELDS = ("task", "title", "domain", "bug_type", "level", "level_basis")
# ISRC（乐橙等）页专属可选字段：不在 REQUIRED 内，lint 不强制；SRC-F等无此字段则 fill 自动跳过
OPTIONAL_FIELDS = ("bug_paper", "bug_url", "bug_poc")
SECTIONS = (("复现步骤", "复现"), ("修复建议", "修复"))  # (report.md 的 H2 标题, 编辑器 label)
LEVEL_OK = ("1", "2", "3")  # 4=严重 disabled 不可选（form_mechanics §5）
VAGUE_TITLE = ("网站有漏洞", "后台存在安全问题", "存在安全问题", "有安全问题")
TITLE_RE = re.compile(r"^【([^】]{1,20})】\s*(\S.*)$")
IMG_MD_RE = re.compile(r"!\[([^\]]*)\]\(([^)]+)\)")
IMG_LINE_RE = re.compile(r"^!\[[^\]]*\]\([^)]+\)$")

# ------------------------------------------------------------------ 富文本样式串
# 来源约束（form_mechanics §6.2 / §6.2b，禁止自创）：
#   H2/PRE = 2026-09-26 乐橙草稿实测产物（经 save+reload-check 服务端清洗后存活的内联样式）
#   OL/UL/LI/TABLE/TD = §6.2b 逐项实测样式串（站点 CSS 会压掉列表序号/表格宽度，必须内联补）
H2_STYLE = ("font-size:18px;font-weight:bold;color:#1f2329;"
            "margin:16px 0 8px 0;padding-bottom:4px;border-bottom:1px solid #e5e6eb;")
PRE_STYLE = ("background:#f5f7fa;border:1px solid #e5e6eb;padding:8px 10px;"
             "font-family:Consolas, Monaco, monospace;font-size:13px;line-height:1.5;"
             "white-space:pre-wrap;margin:8px 0;")
OL_STYLE = "list-style-type:decimal;padding-left:22px;margin:0 0 10px 0"
UL_STYLE = "list-style-type:disc;padding-left:22px;margin:0 0 10px 0"
TABLE_STYLE = "border-collapse:collapse;width:100%"
TD_STYLE = "border:1px solid #cccccc;padding:4px 8px"

# vb.py READBACKS 的取键（回读 JS 一律来自实测值，不在此重写 JS）
READBACK_KEYS = {
    "task": "select#register_task_id",
    "title": "text#register_bug_title",
    "domain": "text#register_domain",
    "bug_type": "cascader#register_bug_type",
    "level": 'radio#register_bug_level input[value="2"]',  # JS 读的是“被选中项”，与等级值无关
}

# 只读勘探 #register_bug_type 的真实级联选项树（ant-design-vue ACascader 组件 props）
OPTION_PROBE_JS = (
    "(function(){var el=document.getElementById('register_bug_type');"
    "if(!el)return JSON.stringify({err:'NO_EL'});"
    "var n=el.closest('.ant-cascader-picker');var c=n&&n.__vue__;var h=0;"
    "while(c&&h<15){var o=c.$props&&c.$props.options;"
    "if(Array.isArray(o)&&o.length)return JSON.stringify({options:o});"
    "c=c.$parent;h++;}"
    "return JSON.stringify({err:'NO_OPTIONS'});})()"
)

TEMPLATE = """---
task: # select #register_task_id（项目名称，如 乐橙安全应急响应中心（ISRC））
title: # text #register_bug_title（格式：【漏洞类型】资产信息 - 漏洞简述）
domain: # text #register_domain（域名/IP/Android 包名）
bug_type: # cascader，整条路径用 " / " 分隔（叶子内的 / 不加空格），如：移动客户端漏洞 / 组件暴露/权限漏洞
level: # radio #register_bug_level input[value=N]；1=低危 2=中危 3=高危（4=严重 disabled 不可选）
level_basis: # 定级依据（引用具体条款）；只进本地留档与回报，不填表
# ↓↓↓ ISRC（乐橙等）页专属可选字段：SRC-F等无此字段 → fill 时自动跳过，不填 ↓↓↓
bug_paper: # 【仅 ISRC】漏洞简述（纯文字概述，禁填 URL/Payload）
bug_url: # 【仅 ISRC】漏洞 url/功能点（如 oauth.imou.com/authorize）
bug_poc: # 【仅 ISRC】漏洞 PoC 请求包（如实写探测请求，勿夸大复现链）
---

## 复现步骤

（编号分步写复现过程，每步就近配图；图片须独立成行：![说明](images/xxx.png)）

## 修复建议

（分条写落地可执行的修复建议）
"""


class Abort(Exception):
    pass


STEP = {"cur": "-"}


def mark(n, total, title):
    STEP["cur"] = "%d/%d %s" % (n, total, title)
    print("== [%d/%d] %s ==" % (n, total, title), flush=True)


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# ------------------------------------------------------------------ report.md 解析
def _clean_fm_value(raw):
    v = (raw or "").strip()
    if not v:
        return ""
    if v[0] in "\"'":
        q = v[0]
        end = v.find(q, 1)
        return v[1:end] if end > 0 else v[1:]
    if v.startswith("#"):
        return ""
    return re.split(r"\s+#", v, maxsplit=1)[0].strip()


def parse_frontmatter(text):
    """→ (fields, unknown, missing, empty, errors, body)"""
    if not text.lstrip("﻿").startswith("---"):
        return {}, [], [], [], ["report.md 缺少 frontmatter（首行须为 ---）"], text
    lines = text.lstrip("﻿").splitlines()
    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() in ("---", "..."):
            end = i
            break
    if end is None:
        return {}, [], [], [], ["frontmatter 未闭合（缺少结尾 ---）"], text
    fields, errors = {}, []
    for ln in lines[1:end]:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$", s)
        if not m:
            errors.append("frontmatter 无法解析: %s" % s[:60])
            continue
        fields[m.group(1)] = _clean_fm_value(m.group(2))
    unknown = [k for k in fields if k not in REQUIRED_FIELDS and k not in OPTIONAL_FIELDS]
    missing = [k for k in REQUIRED_FIELDS if k not in fields]
    empty = [k for k in REQUIRED_FIELDS if k in fields and not fields[k].strip()]
    return fields, unknown, missing, empty, errors, "\n".join(lines[end + 1:])


def split_sections(body):
    """把正文按 '## 复现步骤' / '## 修复建议' 切成两段；其余 H2 属于正文内容。"""
    lines = body.splitlines()
    pos = {}
    for i, ln in enumerate(lines):
        t = ln.strip()
        for h2, _ in SECTIONS:
            if t == "## " + h2:
                pos.setdefault(h2, []).append(i)
    errors = []
    for h2, _ in SECTIONS:
        n = len(pos.get(h2, []))
        if n == 0:
            errors.append("缺少栏目 H2：## %s" % h2)
        elif n > 1:
            errors.append("栏目 H2 重复定义：## %s（%d 处）" % (h2, n))
    if not errors:
        a, b = pos["复现步骤"][0], pos["修复建议"][0]
        if a >= b:
            errors.append("栏目顺序错误：## 修复建议 必须排在 ## 复现步骤 之后")
            return None, errors
        return {"复现": "\n".join(lines[a + 1:b]),
                "修复": "\n".join(lines[b + 1:])}, []
    return None, errors


def handle_image(alt, ref, st):
    """登记一张证据图 → 返回 '<p>PH_N</p>' 占位（§6.3.1 src 回填法要求的精确形态）。"""
    st["counter"] += 1
    ph = "PH_%d" % st["counter"]
    ref_norm = (ref or "").replace("\\", "/").strip()
    if ref_norm.startswith("./"):
        ref_norm = ref_norm[2:]
    ok, fpath = True, None
    bad = (os.path.isabs(ref_norm) or re.match(r"^[A-Za-z]:", ref_norm) or
           not ref_norm.startswith(IMG_DIR + "/") or ".." in ref_norm.split("/"))
    if bad:
        st["errors"].append("图片引用必须是 %s/ 下的相对路径: %s" % (IMG_DIR, ref))
        ok = False
    else:
        fpath = os.path.join(st["case"], *ref_norm.split("/"))
        if not os.path.isfile(fpath):
            st["errors"].append("图片文件不存在: %s" % ref_norm)
            ok = False
        else:
            fpath = os.path.abspath(fpath)
    st["images"].append({"ph": ph, "section": st["label"], "ref": ref_norm,
                         "file": fpath, "ok": ok, "alt": alt})
    return "<p>%s</p>" % ph


def render_inline(s, st, allow_img=True):
    sentinels = []

    def _img(m):
        if not allow_img:
            st["errors"].append("图片引用必须独立成段（不能放进标题）: %s" % m.group(0)[:60])
            return ""
        tok = "\x00%d\x00" % len(sentinels)
        sentinels.append(handle_image(m.group(1), m.group(2).strip(), st))
        return tok

    s = IMG_MD_RE.sub(_img, s)
    s = esc(s)
    s = re.sub(r"`([^`]+)`", lambda m: "<code>%s</code>" % m.group(1), s)
    s = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)",
               lambda m: '<a href="%s">%s</a>' % (m.group(2), m.group(1)), s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"(?<![*\w])\*([^*\n]+)\*(?!\*)", r"<i>\1</i>", s)
    for i, rep in enumerate(sentinels):
        s = s.replace("\x00%d\x00" % i, rep)
    return s


def _is_block_start(t):
    return bool(t.startswith("```") or re.match(r"^#{1,6}\s", t) or
                re.match(r"^[-*]\s", t) or re.match(r"^\d+\.\s", t) or
                t.startswith(">") or t in ("---", "***", "___") or t.startswith("|"))


def _render_para(seg_lines, st):
    segs = [l.strip() for l in seg_lines if l.strip()]
    if not segs:
        return ""
    if all(IMG_LINE_RE.match(x) for x in segs):
        return "".join(render_inline(x, st) for x in segs)
    if any(IMG_MD_RE.search(x) for x in segs):
        st["errors"].append("图片引用必须独立成段（不能与文字同行）: %s" %
                            next(x for x in segs if IMG_MD_RE.search(x))[:60])
        segs = [IMG_MD_RE.sub("", x).strip() for x in segs]
        segs = [x for x in segs if x and not IMG_LINE_RE.match(x)]
        if not segs:
            return ""
    return "<p>" + "<br>".join(render_inline(x, st) for x in segs) + "</p>"


def md_to_html(md, st):
    """Markdown → §6.2 兼容的内联样式 HTML（样式串全部取实测值）。"""
    lines = md.splitlines()
    out = []
    i = 0
    while i < len(lines):
        t = lines[i].strip()
        if not t:
            i += 1
            continue
        if t.startswith("```"):
            buf = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1  # 跳过收尾 ```
            out.append('<pre style="%s">%s</pre>' % (PRE_STYLE, esc("\n".join(buf))))
            continue
        m = re.match(r"^(#{1,6})\s+(.*)$", t)
        if m:
            lv, content = len(m.group(1)), m.group(2).strip()
            if lv == 2:
                out.append('<h2 style="%s">%s</h2>' % (H2_STYLE,
                                                       render_inline(content, st, allow_img=False)))
            else:
                out.append("<h%d>%s</h%d>" % (lv, render_inline(content, st, allow_img=False), lv))
            i += 1
            continue
        if t in ("---", "***", "___"):
            out.append("<hr>")
            i += 1
            continue
        if t.startswith("|") and i + 1 < len(lines) and re.match(r"^\|[\s:|-]+\|", lines[i + 1].strip()):
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            body = [r for j, r in enumerate(rows) if j != 1]
            trs = "".join(
                "<tr>" + "".join('<td style="%s">%s</td>' % (TD_STYLE, render_inline(c, st))
                                 for c in r) + "</tr>"
                for r in body)
            out.append('<table style="%s"><tbody>%s</tbody></table>' % (TABLE_STYLE, trs))
            continue
        if re.match(r"^[-*]\s", t):
            # 方案 C（2026-09-27）：无序列表降级为带 • 的纯段落。
            # 实证：Chromium 下走 set_html 写入 <ul> 会被 wangEditor 吞掉/拆分
            # （实测 UL_COUNT=0），故不写列表标签，改项目符文本，显示稳定。
            while i < len(lines):
                mm = re.match(r"^[-*]\s+(.*)$", lines[i].strip())
                if not mm:
                    break
                out.append('<p>• %s</p>' % render_inline(mm.group(1), st))
                i += 1
            continue
        if re.match(r"^\d+\.\s", t):
            # 方案 C（2026-09-27）：有序列表降级为带序号纯段落，保留原文编号（不重编号）。
            # 实证：图片/空行会打断连续性，若块内重编号会导致后续步骤又从 1 开始（全 1）；
            # 原文数字即真相源，如实呈现，连续性与否由 report.md 作者保证。
            while i < len(lines):
                mm = re.match(r"^(\d+\.\s+)(.*)$", lines[i].strip())
                if not mm:
                    break
                out.append('<p>%s%s</p>' % (mm.group(1), render_inline(mm.group(2), st)))
                i += 1
            continue
        if t.startswith(">"):
            buf = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                buf.append(lines[i].strip().lstrip(">").strip())
                i += 1
            out.append("<blockquote>%s</blockquote>" % _render_para(buf, st))
            continue
        buf = []
        while i < len(lines):
            s = lines[i].strip()
            if not s or _is_block_start(s):
                break
            buf.append(s)
            i += 1
        out.append(_render_para(buf, st))
    return "".join(out)


def parse_case(case):
    parsed = {"case": case, "fm": {}, "fm_errors": [], "fm_missing": [], "fm_empty": [],
              "unknown": [], "section_errors": [], "sections": {}, "images": [],
              "image_errors": [], "bug_type_segs": None, "no_report": False}
    path = os.path.join(case, REPORT_MD)
    if not os.path.isfile(path):
        parsed["no_report"] = True
        parsed["fm_errors"] = ["缺少 %s（先跑 init 生成骨架）" % REPORT_MD]
        return parsed
    with open(path, encoding="utf-8-sig") as f:
        text = f.read()
    fm, unknown, missing, empty, errors, body = parse_frontmatter(text)
    parsed.update(fm=fm, unknown=unknown, fm_missing=missing, fm_empty=empty,
                  fm_errors=errors)
    secs, serrs = split_sections(body)
    parsed["section_errors"] = serrs
    st = {"case": case, "counter": 0, "images": [], "errors": [], "label": None}
    if secs:
        for _h2, label in SECTIONS:
            st["label"] = label
            parsed["sections"][label] = md_to_html(secs[label], st)
    parsed["images"] = st["images"]
    parsed["image_errors"] = st["errors"]
    return parsed


# ------------------------------------------------------------------ 级联选项勘探（只读）
def probe_options():
    r = vb.ev(OPTION_PROBE_JS)
    if isinstance(r, str) and r.startswith("{"):
        try:
            return json.loads(r)
        except Exception:
            return {"err": "PARSE"}
    return {"err": "EVAL", "raw": str(r)[:100]}


def resolve_bug_path(options, raw):
    """把原始 bug_type 字符串按真实选项树解析成路径段（容忍 ' / ' 与裸 / 两种写法）。"""
    raw = (raw or "").strip()
    if not raw or not isinstance(options, list):
        return None
    for n in options:
        if isinstance(n, dict) and str(n.get("title", "")).strip() == raw:
            return [raw]
    nodes = [x for x in options if isinstance(x, dict)]
    nodes.sort(key=lambda x: -len(str(x.get("title", ""))))
    for n in nodes:
        t = str(n.get("title", "")).strip()
        if t and raw.startswith(t):
            rest = raw[len(t):]
            m = re.match(r"^\s*/\s*", rest)
            if m and isinstance(n.get("children"), list) and n["children"]:
                sub = resolve_bug_path(n["children"], rest[m.end():])
                if sub:
                    return [t] + sub
    return None


# ------------------------------------------------------------------ lint
def _has_text(seg_text):
    lines = [l.strip() for l in seg_text.splitlines() if l.strip()]
    lines = [l for l in lines if not IMG_LINE_RE.match(l)]
    return any(lines)


def _check_verify_gate(case):
    d = os.path.join(case, IMG_DIR)
    if not os.path.isdir(d):
        return False, "%s/ 目录不存在" % IMG_DIR
    pngs = sorted(f for f in os.listdir(d) if f.lower().endswith(".png"))
    if not pngs:
        return False, "%s/ 内没有证据图" % IMG_DIR
    bad = []
    for f in pngs:
        vj = os.path.join(d, f[:-4] + ".verify.json")
        if not os.path.isfile(vj):
            bad.append("%s（缺 .verify.json）" % f)
            continue
        try:
            with open(vj, encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            bad.append("%s（verify.json 无法解析）" % f)
            continue
        if data.get("ok") is not True:
            bad.append("%s（ok!=true）" % f)
    if bad:
        return False, ("门控未过: %s（先跑 vb.py annotate / VulnShot verify.py）" % ", ".join(bad))
    return True, "%d 张证据图 .verify.json 全部 ok=true" % len(pngs)


def run_lint(case, require_page=False):
    """逐项 PASS/FAIL/SKIP；返回 (是否全过, parsed)。只读——绝不写浏览器。"""
    checks = []

    def add(name, status, detail=""):
        checks.append((len(checks) + 1, name, status, detail))

    parsed = parse_case(case)
    if parsed["no_report"]:
        add("report.md 存在", False, "; ".join(parsed["fm_errors"]))
        _print_checks(checks)
        return False, parsed

    add("report.md / frontmatter 解析", not parsed["fm_errors"],
        "; ".join(parsed["fm_errors"]) or "frontmatter 结构正常")
    miss = parsed["fm_missing"] + parsed["fm_empty"]
    add("frontmatter 必填字段齐全", not miss,
        ("缺失/为空: " + ", ".join(miss)) if miss else "6 项必填字段齐全")
    add("frontmatter 未知字段", not parsed["unknown"],
        ("未知字段: " + ", ".join(parsed["unknown"])) if parsed["unknown"] else "无未知字段")

    fm = parsed["fm"]
    t = fm.get("title", "")
    m = TITLE_RE.match(t) if t else None
    if not t:
        add("title 格式（§0.8【类型】前缀）", False, "title 为空")
    elif not m:
        add("title 格式（§0.8【类型】前缀）", False,
            "缺【类型】前缀（§0.8 格式：【漏洞类型】资产信息 - 漏洞简述）")
    elif len(t) < 12:
        add("title 格式（§0.8【类型】前缀）", False, "标题过短，缺资产信息/漏洞简述")
    elif next((b for b in VAGUE_TITLE if b in t), None):
        add("title 格式（§0.8【类型】前缀）", False, "命中模糊标题禁忌：%s" %
            next(b for b in VAGUE_TITLE if b in t))
    else:
        note = ""
        leaf = _bug_leaf(fm.get("bug_type", ""))
        if leaf and m.group(1) != leaf:
            note = "（注意：【%s】与 bug_type 叶子「%s」不一致）" % (m.group(1), leaf)
        add("title 格式（§0.8【类型】前缀）", True, "前缀【%s】%s" % (m.group(1), note))

    lv = str(fm.get("level", "")).strip()
    if lv in LEVEL_OK:
        add("level 取值（1/2/3）", True, "level=%s" % lv)
    elif lv == "4":
        add("level 取值（1/2/3）", False, "level=4（严重）为 disabled，不可选")
    else:
        add("level 取值（1/2/3）", False, "level=%r 不合法（须 1/2/3）" % lv)

    raw_bt = fm.get("bug_type", "")
    segs0 = [s.strip() for s in re.split(r"\s+/\s+", raw_bt) if s.strip()] if raw_bt else []
    add("bug_type 路径结构", bool(raw_bt) and 1 <= len(segs0) <= 4,
        "解析段=%s" % segs0 if raw_bt else "bug_type 为空")

    sec_ok = not parsed["section_errors"]
    if sec_ok:
        empt = [h2 for h2, lab in SECTIONS if not _has_text(parsed["sections"].get(lab, ""))]
        sec_ok = not empt
        detail = "两栏均有正文" if sec_ok else "栏目缺正文: " + ", ".join(empt)
    else:
        detail = "; ".join(parsed["section_errors"])
    add("栏目 ## 复现步骤 / ## 修复建议", sec_ok, detail)

    n_img = len(parsed["images"])
    add("图片引用（images/ 内且文件存在）", not parsed["image_errors"],
        ("; ".join(parsed["image_errors"])) if parsed["image_errors"]
        else "%d 张图片引用全部合法" % n_img)

    g_ok, g_detail = _check_verify_gate(case)
    add("图片门控 .verify.json（ok=true）", g_ok, g_detail)

    # ---- 页面勘探（只读）：前面全过才探，避免无谓 RPC；require_page 模式下 SKIP 即 FAIL
    if any(c[2] is False for c in checks):
        add("bug_type 与页面真实选项比对", "SKIP", "前置本地检查未过，未发起页面勘探")
    else:
        res = probe_options()
        if "options" in res:
            segs = resolve_bug_path(res["options"], fm.get("bug_type", ""))
            if segs:
                parsed["bug_type_segs"] = segs
                add("bug_type 与页面真实选项比对", True,
                    "真实选项树解析为 %d 级路径: %s" % (len(segs), " / ".join(segs)))
            else:
                add("bug_type 与页面真实选项比对", False,
                    "无法在真实选项树中匹配 %r（层级用 ' / ' 分隔，叶子内的 / 不加空格）" % raw_bt)
        else:
            reason = { "NO_EL": "当前页非提交页（无 #register_bug_type），",
                       "NO_OPTIONS": "页面级联组件未就绪，"}.get(res.get("err"), "")
            reason += "agent 不可达" if res.get("err") == "EVAL" else ""
            reason = reason or ("勘探失败: %s" % res)
            reason += "；fill 会在进页后强制复检" if not require_page else ""
            add("bug_type 与页面真实选项比对", "SKIP" if not require_page else False, reason)

    if require_page:
        checks = [(n, nm, False if st == "SKIP" else st, d) for n, nm, st, d in checks]
    _print_checks(checks)
    failed = [c for c in checks if c[2] is False]
    return (not failed), parsed


def _bug_leaf(bug_type):
    segs = [s.strip() for s in re.split(r"\s+/\s+", bug_type or "") if s.strip()]
    return segs[-1] if segs else ""


def _print_checks(checks):
    for no, name, st, detail in checks:
        tag = {True: "PASS", False: "FAIL"}.get(st, "SKIP")
        print("[%02d][%s] %s%s" % (no, tag, name, ("：" + detail) if detail else ""), flush=True)
    npass = sum(1 for c in checks if c[2] is True)
    nfail = sum(1 for c in checks if c[2] is False)
    nskip = sum(1 for c in checks if c[2] == "SKIP")
    print("LINT %s（PASS %d / FAIL %d / SKIP %d，共 %d 项）" %
          ("PASS" if nfail == 0 else "FAIL", npass, nfail, nskip, len(checks)), flush=True)


# ------------------------------------------------------------------ vb.py 复用封装
def run_vb(*args, capture=False):
    """进程内调用 vb.main()（不走子进程，中文参数零编码损耗）。→ (rc, captured_text)"""
    old = sys.argv
    sys.argv = ["vb.py"] + [str(x) for x in args]
    buf = io.StringIO()
    rc = 0
    try:
        if capture:
            with contextlib.redirect_stdout(buf):
                vb.main()
        else:
            vb.main()
    except SystemExit as e:
        code = e.code
        rc = 0 if code is None else (code if isinstance(code, int) else 1)
        if code is not None and not isinstance(code, int) and not capture:
            print(code)
    except Exception as e:
        print("VB_ERR: %s" % e)
        rc = 1
    finally:
        sys.argv = old
    return rc, buf.getvalue()


def pick_line(out, prefix):
    for line in out.splitlines():
        if line.startswith(prefix):
            return line[len(prefix):].strip()
    return None


def parse_json_blob(text):
    i = text.find("{")
    if i < 0:
        raise ValueError("无 JSON 输出")
    obj, _ = json.JSONDecoder().raw_decode(text[i:])
    return obj


def _norm_val(kind, v):
    s = "" if v is None else str(v)
    if kind == "cascader":
        # 期望侧按 'a,b' 传给 agent，回读侧是 'a / b'：统一分隔符再比（叶子内裸 / 不受影响）
        return re.sub(r"\s*[,/]\s*", "/", s).strip()
    return s.strip()


# ------------------------------------------------------------------ 进入提交页
def goto_edit(url, tries=3):
    """navigate + 轮询编辑器就绪；防『SPA 路由吞掉 query 落回 draftBox』（pitfall §8-42）。"""
    for _ in range(tries):
        vb.rpc("browser.navigate", {"url": url})
        if vb.wait_editor() and vb.ev("!!document.getElementById('register_bug_title')") is True:
            time.sleep(0.5)
            return True
        time.sleep(2)
    return False


def vendor_keyword(task):
    s = task.split("（")[0].split("(")[0].strip()
    for suf in ("安全应急响应中心", "应急响应中心", "安全应急中心", "安全响应中心"):
        if s.endswith(suf) and len(s) - len(suf) >= 2:
            s = s[:-len(suf)]
            break
    if len(s) > 6:
        s = s[:6]
    return s if len(s) >= 2 else task[:2]


def enter_via_draftbox(task):
    """§0.5 主流程：draftBox → 提交新漏洞 → 选厂商（含登录中止点与 SRC 暂停判定）。"""
    vb.rpc("browser.navigate", {"url": "https://user.vulbox.com/management/draftBox"})
    # A2（2026-09-27）：登录预检——导航后立查是否落在公开首页/登录页，立即中止，
    # 避免等到 20 次轮询结束才暴露登录失效（不代填代点）。
    time.sleep(1.0)
    href0 = str(vb.ev("location.href") or "")
    if href0.startswith("https://www.vulbox.com") or "login" in href0.lower() or "passport" in href0.lower():
        raise Abort("登录态失效（落在 %s）——请在 SecBrowser 完成登录后回复『继续』重跑（不代填代点）" % href0)
    ready = False
    for _ in range(20):
        if vb.ev("!!document.querySelector('.sub-add-view')") is True:
            ready = True
            break
        href = str(vb.ev("location.href") or "")
        low = href.lower()
        if "login" in low or "passport" in low:
            raise Abort("落在登录页（%s）——请在 SecBrowser 完成登录后回复『继续』再重跑（不代填代点）" % href)
        time.sleep(1.5)
    if not ready:
        href = str(vb.ev("location.href") or "")
        if href.startswith("https://www.vulbox.com"):
            raise Abort("draftBox 被重定向到公开首页（登录态过期）：%s——请重新登录后重跑" % href)
        raise Abort("draftBox 未加载出「提交新漏洞」入口（.sub-add-view）")

    r = vb.rpc("browser.click", {"selector": ".sub-add-view"})
    if not (isinstance(r, dict) and r.get("ok") is True):
        raise Abort("点击「提交新漏洞」(.sub-add-view) 失败: %s" % json.dumps(r, ensure_ascii=False)[:200])
    opened = False
    for _ in range(15):
        if vb.ev("!!document.querySelector('.ant-modal-content')") is True:
            opened = True
            break
        time.sleep(1)
    if not opened:
        # 2026-09-27 实测：CDP 真实鼠标对 .sub-add-view 派发成功但 React 处理器不响应
        # （effect 全 false、模态框不出），JS 合成点击反而有效——回退 mode:"js" 重试一轮。
        vb.rpc("browser.click", {"selector": ".sub-add-view", "mode": "js"})
        for _ in range(10):
            if vb.ev("!!document.querySelector('.ant-modal-content')") is True:
                opened = True
                break
            time.sleep(1)
    if not opened:
        raise Abort("「项目选择」模态框未出现")

    kw = vendor_keyword(task)
    # 远程搜索型 AntSelect（厂商/项目选择）：browser.select 输入关键字即触发异步远程搜索，
    # 其返回的 OPTION_NOT_FOUND 是「读取选项早于远程搜索返回」的时序假错，忽略即可；
    # 随后轮询下拉直到出现候选项再点选（secbrowser-agent 文档推荐用法）。
    r = vb.rpc("browser.select", {"selector": ".ant-modal-content .ant-select-search__field", "value": kw})
    print("  [vendor] browser.select(%r) -> %s" % (kw, json.dumps(r, ensure_ascii=False)[:120]))
    # 轮询直到出现匹配关键字的候选项（远程搜索型 AntSelect：先有空占位项，搜索返回后才有真选项；
    # 空 text 占位项不算命中，继续等）
    opts, idx, txt = [], None, ""
    for _ in range(15):
        raw = vb.ev("JSON.stringify([].map.call("
                     "document.querySelectorAll('.ant-select-dropdown:not(.ant-select-dropdown-hidden) "
                     ".ant-select-dropdown-menu-item'),"
                     "function(x){return {t:(x.textContent||'').trim(),"
                     "d:(x.className||'').indexOf('disabled')>=0};}))")
        try:
            opts = json.loads(raw)
        except Exception:
            opts = []
        hits = [(i, o) for i, o in enumerate(opts)
                if o.get("t") and (task in o["t"] or o["t"] in task)]
        if hits:
            idx, hit = hits[0]
            txt = hit.get("t", "")
            break
        time.sleep(1)
    if idx is None:
        raise Abort("下拉中未找到项目「%s」（关键字 %r），候选=%s" %
                    (task, kw, [o.get("t") for o in opts][:8]))
    if hit.get("d") or any(k in txt for k in ("暂停", "停止接收", "已关闭")):
        raise Abort("该项目 SRC 已暂停/disabled（%s）——中止，不点选项、不点确定" % txt)

    js = ("(function(){var xs=document.querySelectorAll("
          "'.ant-select-dropdown:not(.ant-select-dropdown-hidden) .ant-select-dropdown-menu-item');"
          "var x=xs[%d];if(!x)return 'NO_ITEM';x.scrollIntoView({block:'center'});"
          "var r=x.getBoundingClientRect();"
          "var o={bubbles:true,cancelable:true,clientX:r.left+5,clientY:r.top+5,view:window};"
          "x.dispatchEvent(new MouseEvent('mousedown',o));"
          "x.dispatchEvent(new MouseEvent('mouseup',o));"
          "x.dispatchEvent(new MouseEvent('click',o));return 'CLICKED';})()" % idx)
    if vb.ev(js) != "CLICKED":
        raise Abort("点击项目选项失败")
    time.sleep(1.0)
    js_ok = ("(function(){var b=null;"
             "document.querySelectorAll('.ant-modal-content button').forEach(function(x){"
             "if((x.innerText||'').replace(/\\s+/g,'')==='确定')b=x;});"
             "if(!b)return 'NO_BTN';b.click();return 'CLICKED';})()")
    if vb.ev(js_ok) != "CLICKED":
        raise Abort("点击模态框「确定」失败")
    # 点「确定」后模态框就地关闭、表单显该厂商，**不重新 navigate**（否则会丢失刚选的厂商）。
    editor_ready = False
    for _ in range(15):
        if vb.ev("!!document.getElementById('register_bug_title')") is True:
            editor_ready = True
            break
        time.sleep(1)
    if not editor_ready:
        raise Abort("选完厂商后提交页未就绪（#register_bug_title 未出现）")
    # 校验厂商真正生效（取 antd 可见文本，避开原生 select 的 antd 虚拟渲染坑；渲染有延迟，轮询等待）
    vendor_now = ""
    for _ in range(10):
        vendor_now = str(vb.ev(
            "(function(){var s=document.querySelector('#register_task_id');if(!s)return '';"
            "var w=s.closest('.ant-select');if(!w)return '';"
            "var r=w.querySelector('.ant-select-selection__rendered');"
            "return r?r.innerText.trim():'';})()") or "")
        if kw in vendor_now:
            break
        time.sleep(1)
    if kw not in vendor_now:
        raise Abort("厂商选择未生效（期望含 %r，实际可见=%r）——请检查模态框交互" % (kw, vendor_now))


# ------------------------------------------------------------------ ISRC（乐橙等）页专属可选字段（2026-09-27，A1）
# SRC-F等页无这些 textarea → fill 时探测不到 selector 自动跳过，不报错。
ISRC_OPTIONAL_FIELDS = (
    ("bug_paper", "#register_bug_paper", "漏洞简述"),
    ("bug_url", "#register_bug_url", "漏洞url/功能点"),
    ("bug_poc", "#register_bug_poc", "漏洞PoC请求包"),
)


def _fill_optional_isrc_fields(fm):
    for key, sel, disp in ISRC_OPTIONAL_FIELDS:
        val = (fm.get(key) or "").strip()
        if not val:
            continue
        if vb.ev("!!document.querySelector(%r)" % sel) is not True:
            print("  [SKIP] %s 不在当前页（非 ISRC 页），跳过" % disp, flush=True)
            continue
        rb = "document.querySelector(%r).value" % sel
        rc, out = run_vb("field", "--kind", "text", "--selector", sel,
                         "--value", val, "--readback", rb, capture=True)
        print(out, end="")
        if rc != 0:
            raise Abort("ISRC 可选字段 %s 填写失败（rpc ok=false 或无回读）" % disp)
        print("  [OK] ISRC 字段 %s 已填" % disp, flush=True)


# ------------------------------------------------------------------ fill
def build_field_plan(fm, segs):
    lvl = str(fm.get("level", "")).strip()
    # 注意：task（厂商/项目名称 #register_task_id）是【模态框驱动】字段，绝不纳入逐字段计划——
    # enter_via_draftbox 第 2 步经「项目选择」模态框设值（触发 React onChange 才能持久化），
    # --draft-url 直编路径下草稿创建时即已带厂商。任何 browser.select 覆盖都会因下拉 0 选项
    # （NOINP）把厂商清空且无法持久化（2026-09-28 实测：43092 厂商被误清）。故此处只填其余字段。
    return [
        ("title", "text", "#register_bug_title", fm.get("title", "")),
        ("domain", "text", "#register_domain", fm.get("domain", "")),
        ("bug_type", "cascader", "#register_bug_type", ",".join(segs)),
        ("level", "radio", '#register_bug_level input[value="%s"]' % lvl, lvl),
    ]


def write_manifest(case, parsed):
    sections = {label: {} for _, label in SECTIONS}
    images = []
    for im in parsed["images"]:
        if not im["ok"] or not im["file"]:
            raise Abort("manifest 含非法图片引用（lint 本应拦下）: %s" % im["ref"])
        sections[im["section"]][im["ph"]] = im["file"]
        images.append({"ph": im["ph"], "section": im["section"], "file": im["file"]})
    path = os.path.join(case, MANIFEST_JSON)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"case": case, "report": os.path.join(case, REPORT_MD),
                   "sections": sections, "images": images},
                  f, ensure_ascii=False, indent=1)
    return path


def reload_check(label, expect, url):
    for _ in range(3):
        rc, out = run_vb("reload-check", "--url", url, "--label", label,
                         "--expect-imgs", str(expect), "--forbid", "PH_", capture=True)
        print(out, end="")
        if rc == 0:
            return True
        time.sleep(2)
    return False


def img_srcs(label):
    h = vb.get_html(label)
    return re.findall(r'<img[^>]*?\ssrc="([^"]+)"', h), h


def count_section_images(parsed, label):
    """parsed['images'] 中属于该栏目的图数（bake 张数校验/回执等 4 处共用）。"""
    return sum(1 for im in parsed["images"] if im["section"] == label)


def _fill_fields(fm, segs):
    """步骤3：逐字段填写 + 回读校验（任一失败即 Abort，浏览器写入即停）。"""
    for name, kind, selector, value in build_field_plan(fm, segs):
        rb = vb.READBACKS[READBACK_KEYS[name]]
        rc, out = run_vb("field", "--kind", kind, "--selector", selector,
                         "--value", value, "--readback", rb, capture=True)
        print(out, end="")
        if rc != 0:
            raise Abort("字段 %s 填写失败（rpc ok=false 或无回读）" % name)
        actual = pick_line(out, "readback: ")
        if actual is None:
            raise Abort("字段 %s 未取得回读值" % name)
        if _norm_val(kind, actual) != _norm_val(kind, value):
            raise Abort("字段 %s 回读不一致：期望=%r 回读=%r" % (name, value, actual))
        print("  [OK] %s 回读一致 = %s" % (name, actual), flush=True)


def _write_sections(parsed, build):
    """步骤4：两栏占位版 HTML 落盘 build/ + vb.py write 写入对应编辑器。"""
    os.makedirs(build, exist_ok=True)
    for _h2, label in SECTIONS:
        f = os.path.join(build, label + ".html")
        with open(f, "w", encoding="utf-8") as fh:
            fh.write(parsed["sections"].get(label, ""))
        rc, out = run_vb("write", "--label", label, "--file", f, capture=True)
        print(out, end="")
        if rc != 0:
            raise Abort("write 编辑器[%s]失败" % label)


def _bake_sections(parsed, manifest, build):
    """步骤5：vb.py bake 上传回填 + 张数/占位校验（任一不符即 Abort）。"""
    for _h2, label in SECTIONS:
        n = count_section_images(parsed, label)
        if not n:
            continue
        rc, out = run_vb("bake", "--label", label, "--map", manifest,
                         "--out", os.path.join(build, label + "_baked.html"), capture=True)
        print(out, end="")
        if rc != 0:
            raise Abort("bake 编辑器[%s]失败（图 %d 张）" % (label, n))
    for _h2, label in SECTIONS:
        n = count_section_images(parsed, label)
        html = vb.get_html(label)
        if html.count("<img") != n:
            raise Abort("bake 后 [%s] 张数不符：实际 %d != 期望 %d" % (label, html.count("<img"), n))
        if "PH_" in html:
            raise Abort("bake 后 [%s] 仍残留 PH_ 占位" % label)
        print("  [OK] bake[%s] imgs=%d, 0 占位" % (label, n), flush=True)


def _save_and_verify(draft_url, fm, parsed):
    """步骤6：save 预存 → draftbox 卡片复核 → 幂等 id 校验 → 分栏 reload-check。返回命中的草稿卡片。"""
    edit_url = str(vb.ev("location.href") or "")
    if not edit_url.startswith("http"):
        raise Abort("读取当前页 URL 失败: %r" % edit_url)
    expect_id = None
    m = re.search(r"[?&]id=(\d+)", draft_url or "")
    if m:
        expect_id = int(m.group(1))
    rc, out = run_vb("save", capture=True)
    print(out, end="")
    if rc != 0:
        raise Abort("预存失败（无「漏洞信息保存成功」toast 或有必填红字）")
    rc, out = run_vb("draftbox", capture=True)
    print(out, end="")
    if rc != 0:
        raise Abort("draftbox 复核失败（无草稿卡片）")
    try:
        d = parse_json_blob(out)
        cards = d.get("drafts") or []
    except Exception:
        raise Abort("draftbox 输出无法解析: %s" % out[:200])
    hit = [c for c in cards if c.get("title") == fm.get("title")]
    if not hit:
        raise Abort("草稿卡片标题与 frontmatter 不一致（期望 %r）" % fm.get("title"))
    if expect_id is not None and not any(c.get("id") == expect_id for c in hit):
        raise Abort("幂等性校验失败：草稿 id=%s 未出现（实际 %s）" %
                    (expect_id, [c.get("id") for c in hit]))
    print("  [OK] draftbox 卡片匹配：%s" % json.dumps(hit[0], ensure_ascii=False), flush=True)

    # 2026-09-28 修复：enter_via_draftbox 路径下，save 前捕获的 edit_url 是裸提交页
    # （如 .../submit/3873，无 ?id=），reload-check 重载该 URL 会得到空白新表单→误报 imgs=0。
    # 按草稿卡片 id 重拼带 ?id= 的编辑 URL；--draft-url 直编路径 expect_id 已设，保持原样。
    if expect_id is None:
        new_id = hit[0].get("id")
        if new_id:
            edit_url = edit_url.split("?")[0] + "?id=" + str(new_id)

    for _h2, label in SECTIONS:
        n = count_section_images(parsed, label)
        if not reload_check(label, n, edit_url):
            raise Abort("reload-check[%s] 失败（服务端重载张数/占位校验未过）" % label)
    return hit[0]


def _print_receipt(fm, parsed, card):
    """步骤7：字段对照 / 图片清单 / 草稿卡片回执（仅本地打印；发现不一致即 Abort；不提交）。"""
    rc, out = run_vb("fields", capture=True)
    print(out, end="")
    try:
        fields = parse_json_blob(out)
    except Exception:
        fields = {}

    print("\n-------- 回执（已预存草稿，**未提交**，等用户决定） --------")
    print("字段 = 回读值对照（frontmatter → 服务端回读）：")
    rows = [("项目名称 task", "task", "text"),
            ("漏洞标题 title", "title", "text"),
            ("漏洞域名 domain", "domain", "text"),
            ("漏洞类型 bug_type", "bug_type", "cascader"),
            ("漏洞等级 level", "level", "radio")]
    for disp, key, kind in rows:
        exp = str(fm.get(key, ""))
        act = str(fields.get(key, ""))
        same = _norm_val(kind, exp) == _norm_val(kind, act)
        print("  %-18s %s\n    期望: %s\n    回读: %s" %
              (disp, "[OK]" if same else "[不一致]", exp, act))
        if not same:
            raise Abort("回执阶段发现字段不一致: %s" % key)
    print("\n图片清单（PH_N → CDN src）：")
    total = 0
    for _h2, label in SECTIONS:
        n = count_section_images(parsed, label)
        if not n:
            continue
        srcs, html = img_srcs(label)
        phs = [im["ph"] for im in parsed["images"] if im["section"] == label]
        if "PH_" in html:
            raise Abort("回执读取 [%s] 仍见占位" % label)
        for ph, src in zip(phs, srcs):
            print("  %-6s [%s] -> %s" % (ph, label, src))
            total += 1
        if len(srcs) != n:
            print("  （注意：[%s] 图数 %d != 占位数 %d）" % (label, len(srcs), n))
    print("  合计 %d 张（expect-imgs=%d 已过 reload-check）" % (total, len(parsed["images"])))
    print("\n草稿卡片：%s" % json.dumps(card, ensure_ascii=False))
    print("定级依据 level_basis（仅本地留档，未填表）：%s" % fm.get("level_basis", ""))
    print("状态：已「预存」入草稿箱并复核（toast + 卡片 + reload-check），**未提交**。")


def do_fill(case, draft_url):
    """主流程编排：7 步依次调用上述子函数；任何一步失败即 Abort，不再继续写浏览器。"""
    try:
        vb.rpc("agent.setEconomy", {"enabled": True, "maxBodyLen": 512, "stripBase64": True}, 10)
    except Exception:
        pass

    mark(1, 7, "lint（本地门控，不过不填）")
    ok, parsed = run_lint(case, require_page=False)
    if not ok:
        raise Abort("lint 未通过——未发生任何浏览器写入")
    fm = parsed["fm"]

    mark(2, 7, "进入提交页 + 级联真实选项复检（只读）")
    if draft_url:
        if not goto_edit(draft_url):
            raise Abort("进入提交页失败：编辑器未就绪或路由吞掉 query（已重试 %d 次）" % 3)
    else:
        enter_via_draftbox(fm.get("task", ""))
    ok, parsed = run_lint(case, require_page=True)
    if not ok:
        raise Abort("进页后强制 lint 未过——未写任何字段")
    fm = parsed["fm"]
    segs = parsed["bug_type_segs"] or [s.strip() for s in re.split(r"\s+/\s+", fm["bug_type"]) if s.strip()]
    if not segs:
        raise Abort("bug_type 无法解析为路径段")

    mark(3, 7, "逐字段填写 + 回读校验（失败即停）")
    _fill_fields(fm, segs)

    # A1（2026-09-27）：ISRC 页专属可选字段（paper/url/poc）；非 ISRC 页自动跳过
    _fill_optional_isrc_fields(fm)

    mark(4, 7, "vb.py write 写两栏（占位版 HTML）")
    build = os.path.join(case, BUILD_DIR)
    _write_sections(parsed, build)

    mark(5, 7, "vb.py bake --map manifest 上传回填")
    manifest = write_manifest(case, parsed)
    _bake_sections(parsed, manifest, build)

    mark(6, 7, "save 预存 → draftbox 复核 → reload-check")
    card = _save_and_verify(draft_url, fm, parsed)

    mark(7, 7, "回执（未提交）")
    _print_receipt(fm, parsed, card)


def cmd_fill(a):
    case = os.path.abspath(a.case)
    try:
        do_fill(case, a.draft_url)
    except Abort as e:
        sys.stdout.flush()
        print("FILL ABORT：%s" % e, file=sys.stderr)
        print("进度：%s（可修复后整条重跑，幂等更新同一条草稿）" % STEP["cur"], file=sys.stderr)
        sys.exit(1)
    except SystemExit as e:
        sys.stdout.flush()
        code = e.code if isinstance(e.code, int) else 1
        if code:
            print("FILL ABORT：vb.py 子命令失败退出 rc=%s" % code, file=sys.stderr)
            print("进度：%s" % STEP["cur"], file=sys.stderr)
        sys.exit(code or 0)
    sys.exit(0)


# ------------------------------------------------------------------ init / lint 入口
def cmd_init(a):
    case = os.path.abspath(a.case)
    os.makedirs(os.path.join(case, IMG_DIR), exist_ok=True)
    rp = os.path.join(case, REPORT_MD)
    if os.path.isfile(rp):
        print("[SKIP] 已存在，不覆盖: %s" % rp)
    else:
        with open(rp, "w", encoding="utf-8", newline="\n") as f:
            f.write(TEMPLATE)
        print("[OK] 生成 %s" % rp)
    print("[OK] 证据图目录 %s（把 PNG + 同名 .verify.json 放这里）" % os.path.join(case, IMG_DIR))
    print("下一步：补全 frontmatter 与两栏正文 → python vbreport.py lint --case %s" % case)


def cmd_lint(a):
    ok, _ = run_lint(os.path.abspath(a.case), require_page=a.require_page)
    sys.exit(0 if ok else 1)


def cmd_replace_img(a):
    # 委托 vb.py 单一实现来源（RPC/编辑器/预存/去重均复用），行为一致。
    vb.replace_img(a.label, a.file, index=a.index, oldsrc=a.oldsrc,
                   do_save=not a.no_save, do_reload=a.reload, url=a.url)


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    p = argparse.ArgumentParser(description="vulbox report local-fill CLI (init/lint/fill/replace-img)")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("init", "lint", "fill", "replace-img"):
        sp = sub.add_parser(name)
        sp.add_argument("--case", required=(name != "replace-img"),
                        help="案例目录（内含 report.md 与 images/）；replace-img 不依赖此参数")
        if name == "lint":
            sp.add_argument("--require-page", action="store_true",
                            help="当前必须是提交页且级联选项勘探必须通过（SKIP 视为 FAIL）")
        if name == "fill":
            sp.add_argument("--draft-url", help="直接进入该草稿编辑页；缺省走 §0.5 draftBox 流程")
        if name == "replace-img":
            sp.add_argument("--label", default="复现")
            sp.add_argument("--file", required=True)
            g = sp.add_mutually_exclusive_group(required=True)
            g.add_argument("--index", type=int)
            g.add_argument("--oldsrc")
            sp.add_argument("--no-save", action="store_true",
                            help="本次不预存；与 --reload 互斥（委托 vb.replace_img 校验）")
            sp.add_argument("--reload", action="store_true",
                            help="换图后整页重载并校验（需同时给 --url；不接受 --no-save）")
            sp.add_argument("--url")
    a = p.parse_args()
    {"init": cmd_init, "lint": cmd_lint, "fill": cmd_fill,
     "replace-img": cmd_replace_img}[a.cmd](a)


if __name__ == "__main__":
    main()
