"""Core functional checks: probe lines, verify --source, gate word fallback, bake stub."""
from __future__ import annotations

import json
import os
import sys
import tempfile

from vulnshot.bench.assets import _BAKE_SCRIPT, _SOURCE_IMG, _TERMINAL_ANN, _TERMINAL_IMG
from vulnshot.bench.shell import _sh
from vulnshot.infra.paths import ROOT as _PROJECT_ROOT


def _check_probe_lines():
    """1) terminal PNG --ocr must yield >10 probe lines (no whole-screen merge)."""
    if not os.path.isfile(_TERMINAL_IMG):
        return False, f"asset missing: {_TERMINAL_IMG}"
    py = sys.executable
    rc, out, err = _sh([py, os.path.join(_PROJECT_ROOT, "probe.py"),
                        _TERMINAL_IMG, "--ocr", "--no-cache"], timeout=120)
    if rc != 0:
        return False, f"probe rc={rc} err={err[:200]}"
    try:
        n = len(json.loads(out).get("lines", []))
    except Exception as e:
        return False, f"probe json parse failed: {e}"
    return (n > 10), f"lines={n} (>10 required)"


def _check_verify_source():
    """2) verify --source: wide rect -> 边框跨行覆盖 issue; narrow -> issues=0;
    no --source -> coverage_skipped=true; --strict -> rc!=0."""
    if not all(os.path.isfile(p) for p in (_TERMINAL_IMG, _TERMINAL_ANN, _SOURCE_IMG)):
        return False, f"asset missing: {_TERMINAL_IMG} / {_TERMINAL_ANN} / {_SOURCE_IMG}"
    py = sys.executable
    verify = os.path.join(_PROJECT_ROOT, "verify.py")
    details = []
    with tempfile.TemporaryDirectory() as td:
        # wide rect spanning >=2 source probe rows
        wide = os.path.join(td, "wide.annotations.json")
        with open(wide, "w", encoding="utf-8") as f:
            json.dump([{"type": "rect", "locate": "coord",
                        "bbox": [100, 100, 900, 200], "desc": "宽框跨行测试"}],
                      f, ensure_ascii=False)
        rc, out, _ = _sh([py, verify, _TERMINAL_IMG, wide, "--source", _SOURCE_IMG])
        try:
            wide_res = json.loads(out)
        except Exception:
            wide_res = {}
        hit = any("边框跨行覆盖" in i for i in wide_res.get("issues", []))
        details.append(f"wide: rc={rc} issues={len(wide_res.get('issues', []))} hit={hit}")
        if not hit:
            return False, "; ".join(details)

        # narrow rects must stay issues=0 under --source
        rc, out, _ = _sh([py, verify, _TERMINAL_IMG, _TERMINAL_ANN, "--source", _SOURCE_IMG])
        try:
            narrow_res = json.loads(out)
        except Exception:
            narrow_res = {}
        ok_narrow = narrow_res.get("ok") and not narrow_res.get("issues")
        details.append(f"narrow: ok={narrow_res.get('ok')} issues={narrow_res.get('issues')}")
        if not ok_narrow:
            return False, "; ".join(details)

        # no --source -> coverage_skipped true (+ --strict rc != 0)
        rc, out, _ = _sh([py, verify, _TERMINAL_IMG, _TERMINAL_ANN])
        try:
            nosrc = json.loads(out)
        except Exception:
            nosrc = {}
        skipped = nosrc.get("coverage_skipped") is True
        details.append(f"nosrc: rc={rc} coverage_skipped={nosrc.get('coverage_skipped')}")
        if not skipped or rc != 0:
            return False, "; ".join(details)

        rc2, out2, _ = _sh([py, verify, _TERMINAL_IMG, _TERMINAL_ANN, "--strict"])
        details.append(f"strict: rc={rc2}")
        if rc2 == 0:
            return False, "; ".join(details)
    return True, "; ".join(details)


def _check_gate_word_fallback():
    """3) shot word-level fallback: line text lacks pattern but words hit -> PASS."""
    if not os.path.isfile(_TERMINAL_IMG):
        return False, f"asset missing: {_TERMINAL_IMG}"
    py = sys.executable
    with tempfile.TemporaryDirectory() as td:
        stub = os.path.join(td, "probe_stub.py")
        with open(stub, "w", encoding="utf-8") as f:
            f.write(
                "import json\n"
                "print(json.dumps({\n"
                "    'width': 100, 'height': 100, 'ocr_status': 'ok',\n"
                "    'lines': [{'n': 1, 'y': [0, 20], 'x': [0, 100],\n"
                "               'text': 'line without target', 'role': 'output'}],\n"
                "    'words': [{'text': 'MainActivity', 'bbox': [0, 0, 10, 10], 'conf': 0.9}],\n"
                "}))\n"
            )
        rc, out, _ = _sh([py, os.path.join(_PROJECT_ROOT, "gate.py"), "shot",
                          _TERMINAL_IMG, "MainActivity", "--probe", stub])
        got = out.strip().splitlines()[-1] if out.strip() else ""
        ok = (rc == 0 and got == "PASS")
        return ok, f"rc={rc} out={got!r} (word fallback must PASS)"


def _check_bake_stub():
    """4) bake_images stub: file input appears with delay -> still uploads (no silent fail)."""
    if not os.path.isfile(_BAKE_SCRIPT):
        return False, f"script missing: {_BAKE_SCRIPT}"
    if not os.path.isfile(_TERMINAL_IMG):
        return False, f"asset missing: {_TERMINAL_IMG}"

    import importlib.util
    spec = importlib.util.spec_from_file_location("bake_images_r24", _BAKE_SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    events = []
    state = {"writes": 0}

    def fake_js_eval(url, script):
        if "input[type=file]" in script and "length" in script:
            # delayed appearance: 0 -> 1 (first poll must NOT see the input)
            polled = sum(1 for e in events if e.startswith("count"))
            n = 1 if polled >= 1 else 0
            events.append(f"count{n}")
            return str(n)
        if "data-baked" in script:
            events.append("probe_src")
            return json.dumps(["http://cdn.example/img1.png"])
        if "innerHTML=" in script:
            state["writes"] += 1
            return f"OK imgs=1 ph={1 if state['writes'] == 1 else 0}"
        if "MouseEvent" in script:
            events.append("click")
            return "CLICKED"
        events.append("find")
        return "FOUND"

    def fake_rpc(url, method, params, timeout=180):
        if method == "browser.uploadFile":
            events.append("upload")
            return {}
        return {}

    mod.js_eval = fake_js_eval
    mod.rpc = fake_rpc

    with tempfile.TemporaryDirectory() as td:
        body = os.path.join(td, "body.html")
        with open(body, "w", encoding="utf-8") as f:
            f.write("<p>PH_T1</p>")
        manifest = os.path.join(td, "manifest.json")
        with open(manifest, "w", encoding="utf-8") as f:
            json.dump({"editor_label": "复现", "html_file": body, "timeout": 5,
                       "images": [{"ph": "PH_T1", "file": _TERMINAL_IMG}]},
                      f, ensure_ascii=False)

        old_argv = sys.argv
        sys.argv = ["bake_images.py", "--manifest", manifest, "--rpc", "http://stub/"]
        try:
            rc = mod.main()
        finally:
            sys.argv = old_argv

    # input must have been polled (0 first) BEFORE uploadFile
    try:
        i0 = events.index("count0")
        i1 = events.index("count1")
        iu = events.index("upload")
    except ValueError:
        return False, f"missing poll/upload events: {events}"
    ok = rc == 0 and i0 < i1 < iu
    return ok, f"rc={rc} events={events} (poll0<poll1<upload required)"

