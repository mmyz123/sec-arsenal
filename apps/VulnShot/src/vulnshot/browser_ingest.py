#!/usr/bin/env python3
"""browser_ingest.py - secbrowser 截图落盘归一化 helper（任务 D）。

secbrowser 经济模式 savedPath 落在 AppData\\Local\\PentestBrowser\\screenshots\\，
本工具把截图复制到规范化证据目录并按 时间戳_SHA256 重名，返回规范路径，
供 pipeline.py --img 作为前处理使用（不强制接入，纯 CLI）。

用法:
  python browser_ingest.py <截图路径或目录> [--evidence-dir DIR] [--probe]

stdout = 单行 JSON（VulnShot 输出约定）:
  单文件: {"ok":true,"path":"...","source":"...","copied":true}
  目录:   {"ok":true,"count":N,"paths":[...]}
"""

if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

from vulnshot.infra.paths import EVIDENCE_DIR
from vulnshot.infra.paths import ROOT as _TOOLS_DIR

DEFAULT_EVIDENCE_DIR = r"<USERPROFILE>\Documents\_evid\browser"
_IMG_EXTS = (".png", ".jpg", ".jpeg", ".webp")


def _hash8(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()[:8]


def canonical_name(src_path):
    """规范名: shot_<源文件mtime时间戳>_<sha256前8位><ext>"""
    ts = time.strftime("%Y%m%d_%H%M%S", time.localtime(os.path.getmtime(src_path)))
    return f"shot_{ts}_{_hash8(src_path)}{os.path.splitext(src_path)[1].lower()}"


def ingest_file(src_path, evidence_dir, probe=False):
    """复制单个截图到证据目录并重名。返回结果 dict（含 path）。"""
    src_path = os.path.abspath(src_path)
    if not os.path.isfile(src_path):
        return {"ok": False, "source": src_path, "error": "文件不存在"}
    if os.path.splitext(src_path)[1].lower() not in _IMG_EXTS:
        return {"ok": False, "source": src_path, "error": f"非图片文件: {src_path}"}

    os.makedirs(evidence_dir, exist_ok=True)
    name = canonical_name(src_path)
    dst = os.path.join(evidence_dir, name)

    if os.path.abspath(src_path) == os.path.abspath(dst):
        return {"ok": True, "path": dst, "source": src_path, "copied": False}

    copied = False
    if not os.path.isfile(dst):
        shutil.copy2(src_path, dst)
        copied = True
    elif _hash8(dst) != _hash8(src_path):
        # 同名不同内容（理论不可达：名字含内容哈希）——追加序号防覆盖
        base, ext = os.path.splitext(dst)
        i = 1
        while os.path.isfile(f"{base}_{i}{ext}"):
            i += 1
        dst = f"{base}_{i}{ext}"
        shutil.copy2(src_path, dst)
        copied = True

    result = {"ok": True, "path": dst, "source": src_path, "copied": copied}

    if probe:
        sidecar = os.path.splitext(dst)[0] + ".probe.json"
        try:
            r = subprocess.run(
                [sys.executable, os.path.join(_TOOLS_DIR, "probe.py"), dst, "--out", sidecar],
                capture_output=True, text=True, timeout=120)
            result["probe"] = r.returncode == 0
            if r.returncode != 0:
                result["probe_error"] = (r.stderr or r.stdout or "")[:300]
        except Exception as e:
            result["probe"] = False
            result["probe_error"] = str(e)
    return result


def ingest(src, evidence_dir=None, probe=False):
    """入参为文件或目录；目录则处理其中全部图片。

    evidence_dir defaults to paths.EVIDENCE_DIR (env-overridable, no hardcoded
    user path). The legacy DEFAULT_EVIDENCE_DIR is only used as a fallback by
    paths.EVIDENCE_DIR when that directory exists.
    """
    if evidence_dir is None:
        evidence_dir = EVIDENCE_DIR
    src = os.path.abspath(src)
    if os.path.isfile(src):
        return ingest_file(src, evidence_dir, probe)
    if os.path.isdir(src):
        items = []
        for f in sorted(os.listdir(src)):
            if os.path.splitext(f)[1].lower() in _IMG_EXTS:
                items.append(ingest_file(os.path.join(src, f), evidence_dir, probe))
        if not items:
            return {"ok": False, "error": f"目录中没有图片: {src}"}
        failed = [i for i in items if not i.get("ok")]
        return {"ok": not failed, "count": len(items),
                "paths": [i.get("path") for i in items if i.get("ok")],
                "failed": failed or None}
    return {"ok": False, "error": f"路径不存在: {src}"}


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="browser_ingest.py",
        description="secbrowser 截图 → 规范化证据目录（复制 + 时间戳/哈希重名）")
    p.add_argument("src", help="secbrowser 截图路径或目录")
    p.add_argument("--evidence-dir", default=None,
                   help=f"目标证据目录（默认 {EVIDENCE_DIR}）")
    p.add_argument("--probe", action="store_true",
                   help="顺带跑 probe.py 生成 <stem>.probe.json sidecar 与 .probe_cache")
    args = p.parse_args(argv)

    result = ingest(args.src, args.evidence_dir, args.probe)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
