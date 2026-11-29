#!/usr/bin/env python3
"""capture_annotate.py - 一键"截图 → 标注"链（AG3 T4）。

单命令串起原需 3-4 条手工命令的浏览器取证链路:
  secbrowser browser.screenshot → browser_ingest.py → probe.py --ocr
  → annotate_suggest.py [--match] → annotate.py

用法:
  python capture_annotate.py --url http://127.0.0.1/pikachu
  python capture_annotate.py --tabId 2 --match "webHost|oauth" --out ev_ann.png
  python capture_annotate.py                # 不带 --url/--tabId 时截当前已开页面

stdout = 单行 JSON（VulnShot 输出约定）:
  成功: {"ok":true,"shot":"...","probe":"...","annotated":"...","boxes":N}
  失败: {"ok":false,"step":"...","error":"..."}   # exit 1

注意:
  --url 会导航当前标签，勿在已开的草稿/证据页上使用（见 references/browser_capture.md）；
  导航后断言 finalUrl 含目标 host，防 browser.navigate 假成功截错页。
"""

if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import argparse
import base64
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

from vulnshot.infra.log import get_logger as _get_logger
from vulnshot.infra.paths import EVIDENCE_DIR
from vulnshot.infra.paths import ROOT as TOOLS_DIR

_log = _get_logger(__name__)

DEFAULT_RPC_URL = "http://127.0.0.1:8890/"

DEFAULT_EVIDENCE_DIR = r"<USERPROFILE>\Documents\_evid\browser"


class StepError(Exception):
    def __init__(self, step: str, message: str) -> None:
        super().__init__(message)
        self.step = step
        self.message = str(message)


def rpc_call(rpc_url, method, params, timeout=30):
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        rpc_url, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise StepError("rpc", f"{method} 调用失败: {e}") from e
    if not isinstance(payload, dict):
        raise StepError("rpc", f"{method} 响应非 JSON 对象")
    if payload.get("error"):
        err = payload["error"]
        if not isinstance(err, dict):
            err = {"message": str(err)}
        raise StepError(method, f"{err.get('code', '')} {err.get('message', '')}")
    return payload.get("result") or {}


def set_economy(rpc_url):
    try:
        rpc_call(rpc_url, "agent.setEconomy",
                 {"enabled": True, "stripBase64": True}, timeout=15)
    except StepError as e:
        if e.step != "agent.setEconomy":
            raise
        rpc_call(rpc_url, "agent.setEconomy", {"enabled": True}, timeout=15)


def run_py(step, args, timeout=300):
    if os.environ.get("VULNSHOT_INPROC", "1") != "0" and args:
        from vulnshot.core import inproc
        if inproc.same_interpreter(sys.executable):
            mod = inproc.inproc_module_for(args[0])
            if mod is not None:
                try:
                    rc, out, err = inproc.run_module(mod, args[1:])
                except Exception as e:
                    raise StepError(step, f"内进程执行失败: {e}") from e
                if rc != 0:
                    tail = (err.strip() + "\n" + out.strip()).strip()
                    raise StepError(step, tail[-600:] or f"exit {rc}")
                return out.strip()
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        r = subprocess.run(
            [sys.executable] + args, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout, env=env,
            cwd=TOOLS_DIR)
    except Exception as e:
        raise StepError(step, f"子进程执行失败: {e}") from e
    if r.returncode != 0:
        tail = ((r.stderr or "").strip() + "\n" + (r.stdout or "").strip()).strip()
        raise StepError(step, tail[-600:] or f"exit {r.returncode}")
    return (r.stdout or "").strip()


def last_json(stdout):
    for line in reversed((stdout or "").splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except ValueError:
                _log.debug("跳过无法解析的 JSON 行: %r", line[:120])
                continue
    return {}


def do_screenshot(rpc_url, tab_id, evidence_dir):
    params = {}
    if tab_id is not None:
        if tab_id < 0:
            raise StepError("screenshot", f"--tabId 须为非负整数: {tab_id}")
        params["tabId"] = int(tab_id)
    res = rpc_call(rpc_url, "browser.screenshot", params, timeout=60)
    saved = res.get("savedPath")
    if saved and os.path.isfile(saved):
        return saved
    data = res.get("data")
    if data:
        os.makedirs(evidence_dir, exist_ok=True)
        path = os.path.join(
            evidence_dir, f"secbrowser_b64_{time.strftime('%Y%m%d_%H%M%S')}.png")
        try:
            with open(path, "wb") as f:
                f.write(base64.b64decode(data))
        except Exception as e:
            raise StepError("screenshot", f"base64 落盘失败: {e}") from e
        return path
    raise StepError(
        "screenshot",
        f"无 savedPath/data（经济模式下应返回 savedPath）: "
        f"{json.dumps(res, ensure_ascii=False)[:300]}")


def current_url(rpc_url):
    try:
        st = rpc_call(rpc_url, "agent.status", {}, timeout=10)
        return str(st.get("currentUrl") or "")
    except StepError:
        return ""


def assert_navigated(rpc_url, host, res):
    """断言已真正跳到目标 host（防 browser.navigate 假成功截错页）。

    navigate 返回的 finalUrl 可能是上一页的陈旧值（实测返回 ok 但 finalUrl
    仍是 vulbox 草稿页）——失败时再轮询 agent.status.currentUrl 若干次；
    只有确认含目标 host 才放行，否则抛 StepError。
    """
    state = str(res.get("state") or "")
    if state == "failed":
        raise StepError(
            "navigate",
            f"导航失败: {json.dumps(res, ensure_ascii=False)[:300]}")
    seen = str(res.get("finalUrl") or res.get("url") or "")
    if not host or host in seen:
        return
    last = seen
    for _ in range(5):
        time.sleep(2)
        last = current_url(rpc_url) or last
        if host in last:
            return
    raise StepError(
        "navigate",
        f"finalUrl 断言失败: 期望含 {host}, 实际 {last or '(空)'}"
        f"（browser.navigate 可能假成功/仍停留在原标签, 勿截错页）")


def capture(args):
    rpc_url = args.rpc

    if args.evidence_dir is None:
        args.evidence_dir = EVIDENCE_DIR

    set_economy(rpc_url)

    if args.url:
        raw = args.url if "://" in args.url else "https://" + args.url
        host = urlparse(raw).hostname or ""
        res = rpc_call(rpc_url, "browser.navigate",
                       {"url": args.url, "timeoutMs": 15000}, timeout=45)
        assert_navigated(rpc_url, host, res)

    saved = do_screenshot(rpc_url, args.tabId, args.evidence_dir)

    out_ingest = run_py("ingest", [
        os.path.join(TOOLS_DIR, "browser_ingest.py"), saved,
        "--evidence-dir", args.evidence_dir], timeout=120)
    ing = last_json(out_ingest)
    if not ing.get("ok") or not ing.get("path"):
        raise StepError("ingest", json.dumps(ing, ensure_ascii=False)[:400])
    img = ing["path"]

    sidecar = os.path.splitext(img)[0] + ".probe.json"
    run_py("probe", [
        os.path.join(TOOLS_DIR, "probe.py"), img, "--ocr", "--out", sidecar],
        timeout=600)

    draft = os.path.splitext(img)[0] + ".suggest.annotations.json"
    cmd = [os.path.join(TOOLS_DIR, "annotate_suggest.py"), sidecar, "--out", draft,
           "--level", args.level]
    if args.match:
        cmd += ["--match", args.match]
    sug = last_json(run_py("annotate_suggest", cmd, timeout=120))
    if not sug.get("ok"):
        raise StepError("annotate_suggest", json.dumps(sug, ensure_ascii=False)[:400])
    boxes = int(sug.get("count") or 0)

    annotated = args.out or (os.path.splitext(img)[0] + "_annotated.png")
    ann_cmd = [
        os.path.join(TOOLS_DIR, "annotate.py"), img, draft, annotated,
        "--probe", sidecar]
    if args.label_bg:
        ann_cmd += ["--label-bg", args.label_bg]
    run_py("annotate", ann_cmd, timeout=120)

    return {"ok": True, "shot": img, "probe": sidecar,
            "annotated": annotated, "boxes": boxes}


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="capture_annotate.py",
        description="secbrowser 截图 → 归一化 → OCR → 词级建议 → 标注（一键链）")
    p.add_argument("--url", help="先导航到该 URL 再截图（授权靶场页；会离开当前页）")
    p.add_argument("--tabId", type=int, default=None,
                   help="指定标签截图（整数；不给则截当前页）")
    p.add_argument("--match", help="透传 annotate_suggest.py --match 正则，命中框优先")
    p.add_argument("--level", choices=["word", "line"], default="word",
                   help="透传 annotate_suggest.py --level（默认 word，AG3-T2）")
    p.add_argument("--label-bg", choices=["halo", "light40", "solid", "none"],
                   default=None, help="透传 annotate.py --label-bg（默认 halo，AG3-T1）")
    p.add_argument("--out", help="标注图输出路径（默认 <shot>_annotated.png）")
    p.add_argument("--evidence-dir", default=None,
                   help=f"证据目录（默认 {EVIDENCE_DIR}）")
    p.add_argument("--rpc", default=DEFAULT_RPC_URL,
                   help=f"secbrowser JSON-RPC 地址（默认 {DEFAULT_RPC_URL}）")
    args = p.parse_args(argv)

    try:
        result = capture(args)
    except StepError as e:
        print(json.dumps({"ok": False, "step": e.step, "error": e.message},
                         ensure_ascii=False))
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
