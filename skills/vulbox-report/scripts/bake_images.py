#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bake_images.py —— vulbox 富文本「多图上传 + src 回填」批处理。

背景：vulbox 富文本（wangEditor v4）的图片走「点图片按钮 → 弹出 file input →
上传到自家 CDN → 回填 img src」的流程，图片**不能**用 base64 内联。
单张手工操作要 4 次 RPC，多图（10 张）时既慢又容易漏。

本脚本把整个循环放在**一个 Python 进程**里直连 SecBrowser RPC 完成：
  - 不再经 PowerShell 包一层（规避 PS 5.x 的引号 / heredoc 吞参问题）
  - 用**轮询**等待 CDN 回填，替代固定 sleep（更快且更可靠）
  - 按占位段落的出现顺序逐张烘焙，失败即停并如实报出

用法：
  python bake_images.py --manifest manifest.json [--rpc http://127.0.0.1:8890/]

manifest.json（UTF-8，不要带 BOM）：
  {
    "editor_label": "复现",
    "html_file": "C:/path/body.html",     // 含 <p>PH_xxx</p> 占位
    "images": [
      {"ph": "PH_FLOW",     "file": "C:/path/a_flow.png"},
      {"ph": "PH_BRIDGE",   "file": "C:/path/a_bridge.png"}
    ],
    "timeout": 40
  }

退出码：0 = 全部成功；1 = 中途失败（已烘焙的图会保留在编辑器里）。
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

RPC_DEFAULT = "http://127.0.0.1:8890/"
FILE_INPUT_SELECTOR = 'input[type=file][accept*="image"]'


def rpc(url, method, params, timeout=180):
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json; charset=utf-8"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
    data = json.loads(raw)
    if "error" in data:
        raise RuntimeError(f"RPC {method} 失败: {data['error']}")
    return data.get("result", {})


def js_eval(url, script):
    return rpc(url, "browser.eval", {"script": script}).get("result")


def _box_prefix(label):
    """JS 前缀：按表单 label 定位编辑器容器，供下列 4 个 JS 构造函数共用（原逐份复制）。"""
    return (
        "(function(){var box=null;"
        'document.querySelectorAll(".w-e-text-container").forEach(function(b){'
        'var f=b.closest(".ant-form-item");'
        'var l=f?f.querySelector(".ant-form-item-label"):null;'
        f'if(l&&l.textContent.trim().indexOf("{label}")>=0)box=b;}});'
    )


def find_editor_js(label):
    """定位指定 label 的编辑器容器（复现 / 修复）。"""
    return (
        _box_prefix(label)
        + 'return box?"FOUND":"NO_BOX";})()'
    )


def click_image_button_js(label):
    return (
        _box_prefix(label)
        + 'if(!box)return "NO_BOX";'
        'var ed=box.querySelector(".w-e-text");if(ed)ed.focus();'
        "var tb=box.previousElementSibling;if(!tb)return \"NO_TB\";"
        'var btn=null;tb.querySelectorAll(".w-e-menu").forEach(function(m){'
        'if(m.querySelector(".w-e-icon-image"))btn=m;});'
        'if(!btn)return "NO_BTN";'
        "var rr=btn.getBoundingClientRect();"
        "var o={bubbles:true,cancelable:true,clientX:rr.left+6,"
        "clientY:rr.top+6,view:window};"
        'btn.dispatchEvent(new MouseEvent("mouseover",o));'
        'btn.dispatchEvent(new MouseEvent("mousedown",o));'
        'btn.dispatchEvent(new MouseEvent("mouseup",o));'
        'btn.dispatchEvent(new MouseEvent("click",o));return "CLICKED";})()'
    )


COUNT_FILE_INPUT_JS = (
    "(function(){return document.querySelectorAll('"
    + FILE_INPUT_SELECTOR
    + "').length;})()"
)


def wait_for_file_input(url, timeout=2.0, interval=0.3, min_wait=1.5):
    """点击图片按钮后等待 file input（DOM 生成有延迟，立即 uploadFile 会静默失败）。

    轮询上限 timeout 秒内 input 必须出现（超时返回 False，调用方输出
    FAIL <PH> file_input_timeout 并中止）；出现后再补齐到 min_wait 的稳定期
    （参考实现在点击后固定等 1.5s，见 bake_manual.py），确保 change 处理器就绪。
    """
    start = time.time()
    deadline = start + timeout
    found = False
    while time.time() < deadline:
        try:
            n = int(js_eval(url, COUNT_FILE_INPUT_JS) or 0)
        except (TypeError, ValueError):
            n = 0
        if n > 0:
            found = True
            break
        time.sleep(interval)
    if not found:
        return False
    remain = min_wait - (time.time() - start)
    if remain > 0:
        time.sleep(remain)
    return True


def probe_new_src_js(label):
    """取当前编辑器里**未 baked** 的 img src（即刚落盘的那张）。"""
    return (
        _box_prefix(label)
        + "if(!box)return '[]';"
        'var out=[];box.querySelectorAll(".w-e-text img").forEach(function(im){'
        "if(!im.getAttribute('data-baked')&&im.naturalWidth>0)"
        "out.push(im.getAttribute('src'));});"
        "return JSON.stringify(out);})()"
    )


def write_body_js(label, html):
    return (
        _box_prefix(label)
        + 'if(!box)return "NO_BOX";var t=box.querySelector(".w-e-text");'
        "t.innerHTML=" + json.dumps(html, ensure_ascii=False) + ";"
        't.dispatchEvent(new Event("input",{bubbles:true}));'
        'return "OK imgs="+t.querySelectorAll("img").length'
        '+" ph="+(t.innerHTML.match(/PH_/g)||[]).length;})()'
    )


def wait_for_src(url, label, timeout):
    """轮询直到出现新的（未 baked）src。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        raw = js_eval(url, probe_new_src_js(label))
        try:
            arr = json.loads(raw)
        except (TypeError, ValueError):
            arr = []
        if arr:
            return arr[0]
        time.sleep(1.5)
    return None


def main():
    ap = argparse.ArgumentParser(description="vulbox 多图上传与 src 回填")
    ap.add_argument("--manifest", required=True, help="manifest.json 路径")
    ap.add_argument("--rpc", default=RPC_DEFAULT, help="SecBrowser RPC 地址")
    ap.add_argument("--no-verify", action="store_true", help="烘焙后跳过校验")
    args = ap.parse_args()

    with open(args.manifest, encoding="utf-8-sig") as f:
        man = json.load(f)
    label = man.get("editor_label", "复现")
    timeout = int(man.get("timeout", 40))
    with open(man["html_file"], encoding="utf-8") as f:
        html = f.read()
    try:
        images = man["images"]
    except KeyError:
        print("FAIL manifest 缺少 images")
        return 1

    # 0. 定位编辑器
    if js_eval(args.rpc, find_editor_js(label)) != "FOUND":
        print(f"FAIL 未找到「{label}」编辑器容器")
        return 1

    # 1. 先写入含占位段的正文
    res = js_eval(args.rpc, write_body_js(label, html))
    print(f"[init] 写入正文: {res}")
    if "OK" not in str(res):
        print("FAIL 正文写入失败")
        return 1

    # 2. 逐张烘焙
    for idx, item in enumerate(images, 1):
        ph, path = item["ph"], item["file"]
        if not os.path.isfile(path):
            print(f"FAIL [{idx}/{len(images)}] 文件不存在: {path}")
            return 1

        if ph not in html:
            print(f"SKIP [{idx}/{len(images)}] 占位不存在（可能已烘焙）: {ph}")
            continue

        # 点图片按钮（每次都要点，file input 才会重新生成）
        if js_eval(args.rpc, click_image_button_js(label)) != "CLICKED":
            print(f"FAIL [{idx}/{len(images)}] 图片按钮点击失败")
            return 1

        # R24: 等待 file input 生成后再上传（否则第 2 张起静默超时）
        if not wait_for_file_input(args.rpc):
            print(f"FAIL {ph} file_input_timeout")
            return 1

        rpc(
            args.rpc,
            "browser.uploadFile",
            {"selector": FILE_INPUT_SELECTOR, "filePath": path},
        )

        src = wait_for_src(args.rpc, label, timeout)
        if not src:
            print(f"FAIL [{idx}/{len(images)}] 等待 CDN 回填超时: {ph}")
            return 1

        html = html.replace(
            f"<p>{ph}</p>",
            '<p><img data-baked="1" src="' + src
            + '" style="max-width:100%;height:auto;"/></p>',
        )
        res = js_eval(args.rpc, write_body_js(label, html))
        print(f"[{idx}/{len(images)}] {ph} -> {src[:58]}... | {res}")

    # 3. 收尾校验
    if not args.no_verify:
        left = html.count("PH_")
        if left:
            print(f"WARN 仍有 {left} 个占位未替换")
            return 1
        print("DONE 全部烘焙完成，无残留占位")

    return 0


if __name__ == "__main__":
    sys.exit(main())
