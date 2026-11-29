#!/usr/bin/env python3
"""VulnShot Golden Image Regression Test (C1). Compare output against known-good baselines.

Usage:
  python regression.py                     # T12 baseline_sha.json comparison + functional checks
  python regression.py <output_dir> [--golden-dir D] [--threshold N]   # golden image compare
  python regression.py --checks                                        # R24 functional checks
  python regression.py --baseline                                      # T12 baseline only
  python regression.py --checks --strict                               # fail on project-asset skips

Layout: this module is the CLI facade. The checks themselves live in
``vulnshot.bench`` — ``assets`` (fixture paths), ``core`` (probe/verify/gate/bake),
``ag3`` (label/word-box/degrade/live-RPC), ``link`` (manifest probe reuse) and
``baseline`` (T12 SHA comparison). Every public name below is re-exported so
existing imports (``from vulnshot.regression import run_functional_checks``)
keep working unchanged.
"""

if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import json
import sys
import time

from vulnshot.bench.ag3 import (
    _check_ag3_capture_annotate,
    _check_ag3_degrade,
    _check_ag3_label_no_opaque,
    _check_ag3_word_boxes,
    _check_t4_capture_annotate_stub,
)
from vulnshot.bench.assets import (
    _AG3_SIDECAR,
    _ANN_BADLOCATE,
    _ANN_OK,
    _ANN_SINGLE,
    _BAKE_SCRIPT,
    _BASELINE_PATH,
    _EV_DIR,
    _EV_SMOKE,
    _EV_WRAP,
    _EV_WRAP_ANN,
    _SOURCE_IMG,
    _TERMINAL_ANN,
    _TERMINAL_IMG,
    EXTERNAL_SKIP_ALLOWLIST,
    _reg_asset,
)
from vulnshot.bench.baseline import (
    np,
    regression_test,
    run_baseline_checks,
)
from vulnshot.bench.core import (
    _check_bake_stub,
    _check_gate_word_fallback,
    _check_probe_lines,
    _check_verify_source,
)
from vulnshot.bench.link import (
    _check_link_devtools_panel_region,
    _check_link_manifest_probe_reuse,
    _check_link_source_img_single_run,
)
from vulnshot.infra.log import get_logger as _get_logger
from vulnshot.infra.paths import ASSET_ROOT

_log = _get_logger(__name__)

# Checks that legitimately skip on a machine without external dependencies.
# Everything else that skips is a missing *project* asset and fails --strict.


def run_functional_checks(strict=False):
    """R24 改动6: run all functional checks -> {ok, results:[{name, ok, status, detail}]}.

    资产缺失（asset/script missing）→ status=skip（明确列出的偏差，不计 fail）。
    ``strict=True`` 时，除 EXTERNAL_SKIP_ALLOWLIST 中的外部依赖外，任何 skip 都算失败。
    """
    checks = [
        ("probe_terminal_lines", _check_probe_lines),
        ("verify_source_coverage", _check_verify_source),
        ("gate_word_fallback", _check_gate_word_fallback),
        ("bake_file_input_wait", _check_bake_stub),
        ("ag3_t1_label_no_opaque", _check_ag3_label_no_opaque),
        ("ag3_t2_word_boxes", _check_ag3_word_boxes),
        ("ag3_t3_degrade", _check_ag3_degrade),
        ("ag3_t4_capture_annotate", _check_ag3_capture_annotate),
        ("ag3_t4_capture_annotate_stub", _check_t4_capture_annotate_stub),
        ("link_v1_source_img_single_run", _check_link_source_img_single_run),
        ("link_v1_manifest_probe_reuse", _check_link_manifest_probe_reuse),
        ("link_v1_devtools_panel_region", _check_link_devtools_panel_region),
    ]
    results = []
    for name, fn in checks:
        t0 = time.time()
        try:
            ok, detail = fn()
        except Exception as e:
            ok, detail = False, f"exception: {e}"
        if ok:
            status = "pass"
        elif "asset missing" in str(detail) or "script missing" in str(detail) \
                or "environment missing" in str(detail):
            status = "skip"
        else:
            status = "fail"
        results.append({"name": name, "ok": bool(ok), "status": status, "detail": detail,
                        "ms": int((time.time() - t0) * 1000)})
    ok = not any(r["status"] == "fail" for r in results)
    skipped = [r["name"] for r in results if r["status"] == "skip"]
    strict_failures = []
    if strict:
        strict_failures = [r["name"] for r in results
                           if r["status"] == "skip"
                           and r["name"] not in EXTERNAL_SKIP_ALLOWLIST]
        if strict_failures:
            ok = False
    return {"ok": ok, "results": results, "skipped": skipped, "strict": strict,
            "strict_failures": strict_failures}


# ── T12: baseline_sha.json 一键回归 ──


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot Golden Image Regression")
    parser.add_argument("output_dir", nargs="?", help="Output directory with rendered images")
    parser.add_argument("--golden-dir", help="Golden images directory")
    parser.add_argument("--threshold", type=int, default=10, help="Max hamming distance")
    parser.add_argument("--checks", action="store_true",
                        help="R24: functional checks (probe lines / verify --source / gate word fallback / bake stub)")
    parser.add_argument("--baseline", action="store_true",
                        help="T12: 仅 baseline_sha.json 基线比对")
    parser.add_argument("--strict", action="store_true",
                        help="缺项目资产导致的 skip 视为失败（外部依赖 skip 仍允许）")
    args = parser.parse_args()

    if args.checks:
        result = run_functional_checks(strict=args.strict)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        sys.exit(0 if result.get("ok") else 1)

    if args.baseline:
        result = run_baseline_checks()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        sys.exit(0 if result.get("ok") else 1)

    if not args.output_dir:
        # T12 一键回归：基线比对 + 功能检查（缺资产的旧检查列为 skip，明确列出偏差）
        bl = run_baseline_checks()
        fc = run_functional_checks(strict=args.strict)
        result = {"ok": bool(bl.get("ok")) and bool(fc.get("ok")),
                  "baseline": bl, "checks": fc}
        print(json.dumps(result, ensure_ascii=False, indent=2))
        sys.exit(0 if result["ok"] else 1)

    if np is None:
        print(json.dumps({"ok": False, "error": "golden 模式需要 numpy（当前环境未安装）"},
                         ensure_ascii=False))
        sys.exit(2)
    result = regression_test(args.output_dir, args.golden_dir, args.threshold)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
