#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""vb.py - vulbox 草稿操作 CLI（固化 2026-09-26 实战加固逻辑，替代每次手写 RPC 脚本）

用法（python 需带 rapidocr 的 venv：<USERPROFILE>/.workbuddy/binaries/python/envs/default/Scripts/python.exe）:
  python vb.py status                                   # 当前页/编辑器/图片/占位/预存按钮一览
  python vb.py dump  --label 复现 --out body.html        # 导出编辑器 innerHTML
  python vb.py write --label 复现 --file body.html       # 写回 innerHTML（报 imgs 张数）
  python vb.py save                                     # 精确匹配「预存」点击 + 轮询 toast（rc=0 即成功）
  python vb.py reload-check --url <草稿URL> --expect-imgs 10 --forbid PH_ --contains "Select-Object"
  python vb.py bake  --label 复现 --map "PH_2=a.png;PH_3=b.png"   # 加固版多图烘焙（未知src过滤+张数校验）
  python vb.py bake  --label 复现 --map manifest.json              # --map 也接受 manifest 文件路径
                                                        # （vbreport.py 产物：{"sections":{"复现":{PH:abs}}...}，按 --label 取段）
  python vb.py annotate --img shot.png --spec spec.json --out-ann ann.json --out-img out.png
                                                        # OCR行坐标→窄框标注JSON→annotate+verify
  python vb.py replace-img --label 复现 --index 5 --file new.png [--reload --url <草稿URL>]
  python vb.py replace-img --label 复现 --oldsrc <旧图src子串> --file new.png [--no-save]
                                                        # 单张换图：定位→占位PH_R1→复用bake→默认预存（不提交）
                                                        # 摘要打新src文件名片段；--no-save 与 --reload 互斥（exit 2）
spec.json: {"boxes":[{"contains":"BROWSABLE"},{"startswith":"ResumedActivity"}],
            "notes":[{"y":975,"text":"红框：..."},{"y":1010,"text":"命令：...","color":"#FFD400"}]}
"""
import argparse, json, os, re, subprocess, sys, time, types, urllib.request

RPC = os.environ.get("VB_RPC", "http://127.0.0.1:8890/")
VULNSHOT = os.environ.get("VB_VULNSHOT", r"<USERPROFILE>\Desktop\VulnShot")
PY = sys.executable
FILE_INPUT_SELECTOR = 'input[type=file][accept*="image"]'


def rpc(method, params=None, timeout=30):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
    req = urllib.request.Request(RPC, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        resp = json.loads(r.read().decode())
    # 标准 JSON-RPC 信封：载荷在 result 内（browser.* 载荷含 ok/result/actual 等），
    # 统一解包返回，调用方直接 r.get("ok")；出错（error 或缺 result）时原样返回便于诊断。
    if isinstance(resp, dict) and "result" in resp and "error" not in resp:
        return resp["result"]
    return resp


def ev(script, timeout=30):
    try:
        r = rpc("browser.eval", {"script": script}, timeout)
        res = r.get("result") if isinstance(r, dict) else None
        if isinstance(res, dict) and "result" in res:
            res = res["result"]
        if isinstance(res, str):
            # agent 对 browser.eval 的 result 走 Python str()：true→"True"、null→"None"
            if res.startswith('"') and res.endswith('"'):
                res = json.loads(res)
            elif res in ("true", "True"):
                res = True
            elif res in ("false", "False"):
                res = False
            elif res in ("null", "None"):
                res = None
        return res
    except Exception as e:
        return f"EVAL_ERR: {e}"


def _rpc_ok(r):
    """rpc() 解包结果的统一成功判定：dict 且 ok 严格为 True（原 4 处内联表达式）。"""
    return isinstance(r, dict) and r.get("ok") is True


EDITOR_BOX = ("(function(){var box=null;"
              "document.querySelectorAll('.w-e-text-container').forEach(function(b){"
              "var f=b.closest('.ant-form-item');"
              "var l=f?f.querySelector('.ant-form-item-label'):null;"
              "if(l&&l.textContent.trim().indexOf('%s')>=0)box=b;});"
              "return box;})()")


def wait_editor(timeout=50):
    for _ in range(int(timeout // 2.5)):
        if ev("!!document.querySelector('.w-e-text')") is True:
            time.sleep(1.5)
            return True
        time.sleep(2.5)
    return False


def goto(url):
    rpc("browser.navigate", {"url": url})
    if not wait_editor():
        print("FAIL editor not ready"); sys.exit(1)


def get_html(label):
    h = ev("var b=" + EDITOR_BOX % label + ";b?b.querySelector('.w-e-text').innerHTML:'NO_BOX'")
    if not isinstance(h, str) or "NO_BOX" in h:
        print(f"FAIL 读编辑器[{label}]: {h}"); sys.exit(1)
    return h


def set_html(label, html):
    """写编辑器 innerHTML。

    2026-09-27 修复：原 `t.innerHTML=html` 绕过 wangEditor，其 input 归一化会把
    单个 <ol><li>×N 拆成 N 个独立 <ol>（复现步骤序号全变 1）。改为先清空再走
    contenteditable 原生 `document.execCommand('insertHTML')`，Chromium 会把
    `<ol><li>…×N` 原生合并为单个 <ol>，序号正常 1.2.3.（方案 A，根治）。
    """
    script = ("(function(){var b=" + EDITOR_BOX % label + ";if(!b)return 'NO_BOX';"
              "var t=b.querySelector('.w-e-text');"
              "t.focus();"
              "var h=" + json.dumps(html, ensure_ascii=False) + ";"
              "t.innerHTML='';"
              "if(!document.execCommand('insertHTML', false, h)){t.innerHTML=h;}"  # 失败兜底，防清空丢内容
              "t.dispatchEvent(new Event('input',{bubbles:true}));"
              "return 'OK imgs='+t.querySelectorAll('img').length;})()")
    return ev(script)


def srcs_in(html):
    return set(re.findall(r'src="(https://vefile\.3001\.net[^"]+\.png[^"]*)"', html))


def cmd_status(_):
    print(json.dumps({
        "url": str(ev("location.href")),
        "title": str(ev("document.title"))[:50],
        "editors": ev("document.querySelectorAll('.w-e-text-container').length"),
        "imgs_repro": ev("var b=" + EDITOR_BOX % "复现" + ";b?b.querySelectorAll('.w-e-text img').length:-1"),
        "yucun_btn": ev("(function(){var n=0;document.querySelectorAll('button').forEach(function(b){"
                        "if(b.textContent.replace(/\\s+/g,'')==='预存')n++;});return n;})()"),
        "note": "本地标签页视图（可能被页面内操作弄脏）；权威判定用 reload-check（服务端重载）",
    }, ensure_ascii=False, indent=1))


def cmd_dump(a):
    h = get_html(a.label)
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(h)
    print(f"dumped -> {a.out} | len={len(h)} imgs={h.count('<img')} ph={h.count('PH_')}")


def cmd_write(a):
    with open(a.file, encoding="utf-8") as f:
        html = f.read()
    print("write:", set_html(a.label, html))


def _do_save():
    """精确匹配「预存」点击 + 轮询 toast；返回是否成功（不退出进程，供程序内复用）。"""
    script = ("(function(){var btn=null;"
              "document.querySelectorAll('button').forEach(function(b){"
              "if(b.textContent.replace(/\\s+/g,'')==='预存')btn=b;});"
              "if(!btn)return 'NO_BTN';"
              "btn.scrollIntoView({block:'center'});"
              "var r=btn.getBoundingClientRect();"
              "var o={bubbles:true,cancelable:true,clientX:r.left+10,clientY:r.top+10,view:window};"
              "btn.dispatchEvent(new MouseEvent('mousedown',o));"
              "btn.dispatchEvent(new MouseEvent('mouseup',o));"
              "btn.dispatchEvent(new MouseEvent('click',o));return 'CLICKED';})()")
    print("click:", ev(script))
    for i in range(30):
        r = ev("(function(){var m=[].map.call(document.querySelectorAll('.ant-message-notice'),"
               "function(x){return x.textContent.trim();});"
               "var e=[].map.call(document.querySelectorAll('.ant-form-item-explain-error'),"
               "function(x){return x.textContent.trim();});"
               "return JSON.stringify({m:m,e:e});})()")
        try:
            info = json.loads(r)
        except Exception:
            info = {}
        href = str(ev("location.href") or "")
        if "draftBox" in href or href.rstrip("/").endswith("/management"):
            # 保存成功 → 页面跳回草稿箱列表；即便 toast 偶发未捕获也视为成功（C1 修复）
            print("toast: 页面已跳回草稿箱 | 成功: True"); return True
        if info.get("m") or info.get("e"):
            ok = (not info.get("e")) and any("漏洞信息保存成功" in t for t in info["m"])
            print("toast:", info["m"], "| 红字:", info["e"], "| 成功:", ok)
            return ok
        time.sleep(0.4)
    print("FAIL 12s 内无 toast/红字"); return False


def cmd_save(_):
    sys.exit(0 if _do_save() else 1)


def _do_reload_check(a):
    """导航(给 url 时) + 张数/禁词/必须词断言；返回是否通过（不退出进程，供程序内复用）。

    竞态修复（2026-09-27，C2）：goto 走 SPA 重载后 .w-e-text 已挂载但 innerHTML 可能未刷新，
    直接 get_html 会 NO_BOX 误判失败。改为 goto 后轮询读取编辑器真正可读（最多 6 次 ~9s），
    仍 NO_BOX 才判失败（return False，不 exit，交由调用方重试/上报）。"""
    if a.url:
        goto(a.url)
        h, ready = "NO_BOX", False
        for _ in range(6):
            h = ev("var b=" + EDITOR_BOX % a.label +
                   ";b?b.querySelector('.w-e-text').innerHTML:'NO_BOX'")
            if isinstance(h, str) and h != "NO_BOX":
                ready = True
                break
            time.sleep(1.5)
        if not ready:
            print("FAIL 编辑器重载后未就绪（NO_BOX 竞态，已重试）"); return False
    else:
        h = get_html(a.label)
    ok = True
    if a.expect_imgs is not None and h.count("<img") != a.expect_imgs:
        print(f"FAIL imgs={h.count('<img')} != {a.expect_imgs}"); ok = False
    if a.forbid and a.forbid in h:
        print(f"FAIL 含禁止内容: {a.forbid}"); ok = False
    for kw in (a.contains or []):
        if kw not in h:
            print(f"FAIL 缺少内容: {kw}"); ok = False
    print("src 序:", re.findall(r'/([a-z0-9]{6})[a-z0-9]*\.png', h)[:12])
    print("PASS" if ok else "CHECK_FAILED")
    return ok


def cmd_reload_check(a):
    sys.exit(0 if _do_reload_check(a) else 1)


CLICK_IMG_BTN = ("(function(){var b=" + EDITOR_BOX % "{label}" + ";if(!b)return 'NO_BOX';"
                 "var ed=b.querySelector('.w-e-text');ed.focus();"
                 "var tb=b.previousElementSibling;if(!tb)return 'NO_TB';"
                 "var btn=null;tb.querySelectorAll('.w-e-menu').forEach(function(m){"
                 "if(m.querySelector('.w-e-icon-image'))btn=m;});"
                 "if(!btn)return 'NO_BTN';"
                 "var rr=btn.getBoundingClientRect();"
                 "var o={bubbles:true,cancelable:true,clientX:rr.left+6,clientY:rr.top+6,view:window};"
                 "btn.dispatchEvent(new MouseEvent('mousedown',o));"
                 "btn.dispatchEvent(new MouseEvent('mouseup',o));"
                 "btn.dispatchEvent(new MouseEvent('click',o));return 'CLICKED';})()")

PROBE_FRESH = ("(function(){var b=" + EDITOR_BOX % "{label}" + ";if(!b)return '[]';"
               "var out=[];b.querySelectorAll('.w-e-text img').forEach(function(im){"
               "if(!im.getAttribute('data-baked')&&im.naturalWidth>0)"
               "out.push(im.getAttribute('src'));});return JSON.stringify(out);})()")


def resolve_map(maparg, label):
    """--map 二义解析：manifest 文件路径 → 按 --label 取段；否则按 'PH=path;PH=path' 内联。
    manifest 结构（vbreport.py 产物）: {"sections":{"复现":{PH:abs_path},"修复":{...}}, ...}
    也接受扁平 {"PH_1": "/abs/a.png"}。返回 [(ph, path), ...]。"""
    if os.path.isfile(maparg):
        with open(maparg, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("sections"), dict):
            data = data["sections"].get(label)
        if not isinstance(data, dict) or not data:
            print(f"FAIL manifest 缺少本栏映射(sections.{label}): {maparg}"); sys.exit(1)
        return [(k, v) for k, v in data.items() if isinstance(k, str) and isinstance(v, str)]
    return [tuple(x.split("=", 1)) for x in maparg.split(";") if "=" in x]


def cmd_bake(a):
    mapping = resolve_map(a.map, a.label)
    if not mapping:
        print("FAIL --map 映射为空"); sys.exit(1)
    for ph, path in mapping:
        if not os.path.isfile(path):
            print(f"FAIL 文件不存在: {path}"); sys.exit(1)
    html = get_html(a.label)
    for ph, _ in mapping:
        if f"<p>{ph}</p>" not in html and ph not in html:
            print(f"FAIL 占位缺失: {ph}"); sys.exit(1)
    res = set_html(a.label, html)
    print("写回:", res)

    for ph, path in mapping:
        known = {s.split("?")[0] for s in srcs_in(get_html(a.label))}
        c = ev(CLICK_IMG_BTN.replace("{label}", a.label))
        if c != "CLICKED":
            print(f"FAIL {ph} 点图按钮: {c}"); sys.exit(1)
        time.sleep(1.5)
        rpc("browser.uploadFile", {"selector": FILE_INPUT_SELECTOR, "filePath": path})
        src = None
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                arr = json.loads(ev(PROBE_FRESH.replace("{label}", a.label)))
            except Exception:
                arr = []
            fresh = [s for s in arr if s.split("?")[0] not in known]
            if fresh:
                src = fresh[0]; break
            time.sleep(1.5)
        if not src:
            print(f"FAIL {ph} 无新 CDN src"); sys.exit(1)
        html = html.replace(f"<p>{ph}</p>",
            '<p><img data-baked="1" src="' + src + '" style="max-width:100%;height:auto;"/></p>')
        # 张数校验：每烘焙一张 imgs 应 +1；多余按 seen-src 去重
        before = html.count("<img")
        seen = set(); drop = []
        for m in re.finditer(r"<p><img[^>]*?</p>", html):
            k = (re.findall(r'src="([^"?]+)', m.group(0)) or ["?"])[0]
            if k in seen: drop.append(m)
            seen.add(k)
        for m in reversed(drop):
            html = html[:m.start()] + html[m.end():]
        if len(drop):
            print(f"  清理重复插入 {len(drop)} 张")
        res = set_html(a.label, html)
        print(f"  [{ph}] -> {src[:58]} | {res}")

    final = get_html(a.label)
    print(f"FINAL imgs={final.count('<img')} ph_left={final.count('PH_')}")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(final)


def _find_img_paras(html):
    """返回编辑器内所有 '<p>...<img ...>...</p>' 段落，每项 (start, end, src)。"""
    paras = []
    for m in re.finditer(r'<p>\s*<img\b[^>]*>\s*</p>', html, re.S):
        src = (re.findall(r'src="([^"]*)"', m.group(0)) or [""])[0]
        paras.append((m.start(), m.end(), src))
    if not paras:  # 回退：img 不在干净 <p> 内时，向外扩到最近 <p>...</p>
        for m in re.finditer(r'<p>.*?<img\b[^>]*>.*?</p>', html, re.S):
            src = (re.findall(r'src="([^"]*)"', m.group(0)) or [""])[0]
            paras.append((m.start(), m.end(), src))
    return paras


def replace_img(label, filepath, index=None, oldsrc=None,
                do_save=True, do_reload=False, url=None):
    """把编辑器里一张已烘焙完成的图换成新 PNG（复用 cmd_bake 上传+去重）。"""
    if not os.path.isfile(filepath):
        print(f"FAIL file not found: {filepath}"); sys.exit(2)
    if (index is None) == (oldsrc is None):
        print("FAIL 必须且只能给 --index / --oldsrc 之一"); sys.exit(2)
    if do_reload and not url:
        print("FAIL --reload 需要同时给 --url <草稿URL>"); sys.exit(2)
    if do_reload and not do_save:
        print("FAIL --no-save 与 --reload 互斥：未预存的换图会在重载时丢弃，校验无意义"); sys.exit(2)
    if url and not do_reload:
        print("提示：给了 --url 但未开 --reload，本次不做服务端重载校验")
    html = get_html(label)
    if "PH_" in html:  # 上次 bake 中途失败会留占位，先在脏状态上二次破坏
        print(f"FAIL 编辑器[{label}]残留 PH_ 占位——先 vb.py dump/write 恢复或 vbreport.py fill 重填")
        sys.exit(2)
    paras = _find_img_paras(html)
    if not paras:
        print(f"FAIL 编辑器[{label}]内无 <img> 段落"); sys.exit(2)
    total = len(paras)
    if index is not None:
        if not (1 <= index <= total):
            print(f"FAIL index out of range: {index} (共 {total} 张)"); sys.exit(2)
        start, end, old_src = paras[index - 1]
        loc = f"index={index}"
    else:
        hit = [p for p in paras if oldsrc in p[2]]
        if not hit:
            print(f"FAIL no matching img for oldsrc: {oldsrc}"); sys.exit(2)
        start, end, old_src = hit[0]
        index = paras.index(hit[0]) + 1
        loc = f"index={index} (oldsrc={oldsrc})"
    html = html[:start] + "<p>PH_R1</p>" + html[end:]
    print("write:", set_html(label, html))
    ns = types.SimpleNamespace(map=f"PH_R1={filepath}", label=label, out=None)
    try:
        cmd_bake(ns)
    except SystemExit as e:
        if e.code:  # bake 中途失败：占位仍留在标签页（尚未 save，服务端草稿无损）
            print(f"提示：编辑器[{label}]残留 <p>PH_R1</p>——先 dump/write 恢复或 vbreport.py fill 重填",
                  file=sys.stderr)
        raise
    if do_save and not _do_save():
        print("提示：换图已写入标签页但预存失败（服务端草稿未更新）", file=sys.stderr)
        sys.exit(1)
    paras2 = _find_img_paras(get_html(label))
    new_src = paras2[index - 1][2] if len(paras2) >= index else ""
    reload_ok = True
    if do_reload:
        reload_ok = _do_reload_check(types.SimpleNamespace(
            url=url, label=label, expect_imgs=total,
            forbid=oldsrc or old_src.split("?")[0], contains=None))
    final = get_html(label)
    paras_f = _find_img_paras(final)
    if len(paras_f) >= index:  # 以重载后的服务端内容为准，避开 save 后 DOM 回读竞态
        new_src = paras_f[index - 1][2]
    frag = (new_src.split("?")[0].rsplit("/", 1)[-1][:8]) or new_src[:8] or "?"
    line = (f"replaced: {loc} -> {frag} | "
            f"imgs={final.count('<img')}(原 {total})")
    if do_reload:
        line += f" | reload={'PASS' if reload_ok else 'FAIL'}"
    print(line)
    if not reload_ok:
        sys.exit(1)


def cmd_replace_img(a):
    replace_img(a.label, a.file, index=a.index, oldsrc=a.oldsrc,
                do_save=not a.no_save, do_reload=a.reload, url=a.url)


def cmd_annotate(a):
    from rapidocr_onnxruntime import RapidOCR
    with open(a.spec, encoding="utf-8") as f:
        spec = json.load(f)
    r, _ = RapidOCR()(a.img)
    rows = sorted((int(min(q[1] for q in box)), int(min(q[0] for q in box)),
                   int(max(q[0] for q in box)), int(max(q[1] for q in box)), text)
                  for box, text, s in (r or []))
    anns = []
    for b in spec.get("boxes", []):
        hits = [t for t in rows if
                ("contains" in b and b["contains"].lower() in t[4].lower()) or
                ("startswith" in b and t[4].startswith(b["startswith"]))]
        if b.get("last"): hits = hits[-1:]
        if not hits: print(f"FAIL 未匹配到框目标: {b}"); sys.exit(1)
        for (y0, x0, x1, _y1, _t) in (hits if b.get("all") else hits[:1]):
            anns.append({"type": "rect", "locate": "coord",
                         "bbox": [x0 - 3, y0 + 4, x1 + 3, y0 + 21], "stroke": 2})  # 窄框（用户固化）
    for n in spec.get("notes", []):
        anns.append({"type": "text", "locate": "coord", "point": [20, n["y"]],
                     "content": n["text"], "font_size": 22,
                     "color": n.get("color", "#FF0000")})
    with open(a.out_ann, "w", encoding="utf-8") as f:
        json.dump({"schema": "1.0", "annotations": anns}, f, ensure_ascii=False, indent=1)
    rc1 = subprocess.run([PY, os.path.join(VULNSHOT, "annotate.py"), a.img, a.out_ann, a.out_img],
                         capture_output=True, text=True)
    ok = rc1.returncode == 0 and os.path.isfile(a.out_img)
    print("annotate_rc:", rc1.returncode)
    if ok:
        vout = a.out_img.rsplit(".", 1)[0] + ".verify.json"
        rc2 = subprocess.run([PY, os.path.join(VULNSHOT, "verify.py"), a.out_img, a.out_ann, "--out", vout],
                             capture_output=True, text=True)
        with open(vout, encoding="utf-8") as f:
            vj = json.load(f)
        print("verify:", {"rc": rc2.returncode, "ok": vj.get("ok"),
                          "issues": len(vj.get("issues", [])), "warnings": len(vj.get("warnings", []))})
        sys.exit(0 if (rc2.returncode == 0 and vj.get("ok") and not vj.get("issues")) else 1)
    sys.exit(1)


def cmd_fields(_):
    """一次性回读提交页全部已知字段（vulbox 通用提交页 §1）。"""
    js = ("(function(){function v(id){var e=document.getElementById(id);return e?e.value:null;}"
          "function cas(id){var e=document.getElementById(id);if(!e)return null;"
          "var p=e.closest('.ant-cascader-picker');return p?(p.querySelector('.ant-cascader-picker-label')||{}).textContent||'':'';}"
          "function sel(id){var s=document.getElementById(id);if(!s)return null;"
          "var p=s.closest('.ant-select');"
          "var r=p?p.querySelector('.ant-select-selection__rendered'):null;"
          "if(r&&r.innerText.trim())return r.innerText.trim();"
          "var v=s.querySelector('.ant-select-selection-selected-value');return v?v.textContent.trim():'';}"
          "function radio(id){var g=document.getElementById(id);if(!g)return null;"
          "return Array.from(g.querySelectorAll('input[type=radio]')).filter(function(e){return e.checked;})"
          ".map(function(e){return e.value;}).join(',');}"
          "return JSON.stringify({"
          "title:v('register_bug_title'),domain:v('register_domain'),"
          "bug_type:cas('register_bug_type'),area:cas('register_area'),"
          "firm:sel('register_bug_firm_name'),task:sel('register_task_id'),"
          "category:radio('register_bug_category'),level:radio('register_bug_level')});})()")
    try:
        print(json.dumps(json.loads(ev(js)), ensure_ascii=False, indent=1))
    except Exception:
        print("FAIL fields:", ev(js))


def _cascader_js_fill(selector, segs, timeout=20):
    """CDP 真实鼠标在本站失效时的 JS 派发级联回退（2026-09-27 实测固化）。
    症状：DPI 125% 下 agent 的 CDP 鼠标点而无效（effect 全 false），级联子列不展开，
    browser.fill 报 CASCADER_COLUMN_NOT_MATCHED；JS 合成点击反而全部生效。
    流程：开面板 → 逐列等可见菜单 → 精确文本匹配项临时打标 data-vbjs → JS 点击 → 等下一列。"""
    VISIBLE = ".ant-cascader-menus:not(.ant-cascader-menus-hidden) .ant-cascader-menu"

    def visible_menus():
        try:
            return int(ev("document.querySelectorAll('" + VISIBLE + "').length") or 0)
        except Exception:
            return 0

    if visible_menus() == 0:
        r = rpc("browser.click", {"selector": selector, "mode": "js"})
        if not _rpc_ok(r):
            return False, "open-panel fail: %s" % json.dumps(r, ensure_ascii=False)[:120]
    deadline = time.time() + timeout
    while visible_menus() < 1 and time.time() < deadline:
        time.sleep(0.5)
    if visible_menus() < 1:
        return False, "panel not visible"
    for i, seg in enumerate(segs):
        deadline = time.time() + timeout
        while visible_menus() < i + 1 and time.time() < deadline:
            time.sleep(0.5)
        n = visible_menus()
        if n < i + 1:
            return False, "column %d not visible (have %d)" % (i + 1, n)
        mark = ("(function(){var ms=document.querySelectorAll('" + VISIBLE + "');"
                "var m=ms[ms.length-1];var its=m.querySelectorAll('.ant-cascader-menu-item');"
                "var t='" + seg.replace("\\", "\\\\").replace("'", "\\'") + "';var hit=null;"
                "[].forEach.call(its,function(x){if((x.textContent||'').trim()===t&&!hit)hit=x;});"
                "if(!hit)return 'NOT_FOUND:n='+(its.length);"
                "hit.setAttribute('data-vbjs','1');return 'MARKED';})()")
        res = ev(mark)
        if res != "MARKED":
            return False, "seg %r: %s" % (seg, res)
        r = rpc("browser.click", {"selector": "[data-vbjs='1']", "mode": "js"})
        ev("var x=document.querySelector(\"[data-vbjs='1']\");if(x)x.removeAttribute('data-vbjs');")
        if not _rpc_ok(r):
            return False, "click seg %r fail" % seg
        time.sleep(0.6)
    return True, "OK"


def cmd_field(a):
    """按类型填字段并回读校验。kind: text|cascader|select|radio|check"""
    if a.kind == "text":
        r = rpc("browser.fill", {"selector": a.selector, "value": a.value})
    elif a.kind == "cascader":
        r = rpc("browser.fill", {"selector": a.selector, "value": a.value.split(",")})
        if not _rpc_ok(r):
            ok_js, msg = _cascader_js_fill(a.selector, a.value.split(","))
            print("  js-fallback:", msg)
            if ok_js:
                r = {"ok": True, "result": "FILLED_VIA_JS"}
    elif a.kind == "select":
        r = rpc("browser.select", {"selector": a.selector, "value": a.value})
    elif a.kind == "radio":
        r = rpc("browser.radio", {"selector": a.selector, "value": a.value})
    elif a.kind == "check":
        r = rpc("browser.check", {"selector": a.selector, "checked": a.value == "true"})
    else:
        print("FAIL 未知类型:", a.kind); sys.exit(2)
    print("set:", json.dumps(r, ensure_ascii=False)[:200])
    ok_flag = _rpc_ok(r)
    if a.readback:
        time.sleep(0.5)
        print("readback:", ev(a.readback))
    sys.exit(0 if ok_flag else 1)


READBACKS = {
    "text#register_bug_title": "document.getElementById('register_bug_title').value",
    "text#register_domain": "document.getElementById('register_domain').value",
    "cascader#register_bug_type":
        "(function(){var e=document.getElementById('register_bug_type');"
        "var p=e.closest('.ant-cascader-picker');return p.querySelector('.ant-cascader-picker-label').textContent.trim();})()",
    "cascader#register_area":
        "(function(){var e=document.getElementById('register_area');"
        "var p=e.closest('.ant-cascader-picker');return p.querySelector('.ant-cascader-picker-label').textContent.trim();})()",
    "select#register_bug_firm_name input":
        "(function(){var s=document.getElementById('register_bug_firm_name');"
        "return s.querySelector('.ant-select-selection-selected-value').textContent.trim();})()",
    "select#register_task_id":
        "(function(){var s=document.getElementById('register_task_id');"
        "return s.querySelector('.ant-select-selection-selected-value').textContent.trim();})()",
    "radio#register_bug_level input[value=\"2\"]":
        "(function(){var g=document.getElementById('register_bug_level');"
        "return Array.from(g.querySelectorAll('input[type=radio]')).filter(function(e){return e.checked;})"
        ".map(function(e){return e.value;}).join(',');})()",
}


def cmd_draftbox(_):
    """读草稿箱 API 复核草稿卡片（同步 XHR 走页面会话）。"""
    r = ev("(function(){var x=new XMLHttpRequest();"
           "x.open('GET','/api/hacker/bugs/draft?page=1&per_page=11',false);x.send();"
           "return x.responseText;})()")
    try:
        d = json.loads(r)
        data = d.get("data") or {}
        items = data.get("data") if isinstance(data, dict) else data
        if isinstance(items, dict):
            items = items.get("data") or items.get("list") or []
        out = [{"id": it.get("id"), "title": it.get("bug_title"),
                "level": it.get("bug_level"),
                "date": it.get("update_time") or it.get("add_time")}
               for it in (items or [])][:11]
        print(json.dumps({"raw_code": d.get("code"), "count": len(out), "drafts": out},
                         ensure_ascii=False, indent=1))
        sys.exit(0 if out else 1)
    except Exception:
        print("FAIL 解析 draft API:", str(r)[:300]); sys.exit(1)


def main():
    p = argparse.ArgumentParser(description="vulbox draft CLI")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    d = sub.add_parser("dump");  d.add_argument("--label", default="复现"); d.add_argument("--out", required=True)
    w = sub.add_parser("write"); w.add_argument("--label", default="复现"); w.add_argument("--file", required=True)
    sub.add_parser("save")
    r = sub.add_parser("reload-check")
    r.add_argument("--url"); r.add_argument("--label", default="复现")
    r.add_argument("--expect-imgs", type=int); r.add_argument("--forbid")
    r.add_argument("--contains", nargs="*")
    b = sub.add_parser("bake")
    b.add_argument("--label", default="复现"); b.add_argument("--map", required=True)
    b.add_argument("--out", help="完成后落盘最终 HTML")
    an = sub.add_parser("annotate")
    an.add_argument("--img", required=True); an.add_argument("--spec", required=True)
    an.add_argument("--out-ann", required=True); an.add_argument("--out-img", required=True)
    ri = sub.add_parser("replace-img")
    ri.add_argument("--label", default="复现")
    ri.add_argument("--file", required=True)
    g = ri.add_mutually_exclusive_group(required=True)
    g.add_argument("--index", type=int)
    g.add_argument("--oldsrc")
    ri.add_argument("--no-save", action="store_true",
                    help="本次不预存（多张连改时最后统一 vb.py save）；与 --reload 互斥")
    ri.add_argument("--reload", action="store_true",
                    help="换图后整页重载并校验（需同时给 --url；不接受 --no-save）")
    ri.add_argument("--url")
    sub.add_parser("fields")
    f = sub.add_parser("field")
    f.add_argument("--kind", required=True, choices=["text", "cascader", "select", "radio", "check"])
    f.add_argument("--selector", required=True); f.add_argument("--value", required=True)
    f.add_argument("--readback", help="回读 JS（常用组合可从 READBACKS 查）")
    sub.add_parser("draftbox")
    a = p.parse_args()
    {"status": cmd_status, "dump": cmd_dump, "write": cmd_write, "save": cmd_save,
     "reload-check": cmd_reload_check, "bake": cmd_bake, "annotate": cmd_annotate,
     "replace-img": cmd_replace_img,
     "fields": cmd_fields, "field": cmd_field, "draftbox": cmd_draftbox}[a.cmd](a)


if __name__ == "__main__":
    main()
