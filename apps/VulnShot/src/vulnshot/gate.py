#!/usr/bin/env python3
"""gate.py - VulnShot 门控统一入口（integrity / compliance / report / shot）。

合并自 integrity_gate.py（B4 证据完整性）、compliance_gate.py（B6 合规）、
report_validate.py（B7 报告校验）、assert_shot.py（截图内容门控）。

用法:
  python gate.py integrity  <evidence_dir>
  python gate.py compliance <evidence_dir> [--annotations ann.json]
  python gate.py report     <report.json|内联JSON> [--evidence-dir D]
  python gate.py shot       <png> <regex> [--probe <probe.py>]

integrity / compliance / report 输出 make_summary 单行 JSON
（status/ok/issues/warnings + 原有结构字段，ensure_ascii=False），
失败退出码 1；shot 保留原 assert_shot 文本契约（PASS / FAIL reason=...，
退出码 0=PASS / 1=FAIL / 2=参数或文件错误）。
"""
if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import argparse
import json
import os
import re
import subprocess
import sys
from typing import Any

from vulnshot.infra.paths import ROOT as _PROJECT_ROOT

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from vulnshot.core.utils import (
    compute_image_hash,
    compute_severity,
    make_summary,
    needs_attention,
    normalize_ocr,
    safe_load_json,
)

_USAGE = """\
usage: gate.py <integrity|compliance|report|shot> ...

  gate.py integrity  <evidence_dir>
  gate.py compliance <evidence_dir> [--annotations ann.json]
  gate.py report     <report.json|inline-json> [--evidence-dir D]
  gate.py shot       <png> <regex> [--probe <probe.py>]

integrity/compliance/report print one-line make_summary JSON (exit 0=ok / 1=fail);
shot keeps the assert_shot text contract: PASS | FAIL reason=... (0/1/2)."""

_SHOT_HELP = """\
gate.py shot - VulnShot screenshot content gate
usage: python gate.py shot <png> <regex> [--probe <probe.py>]
       python assert_shot.py <png> <regex> [--probe <probe.py>]  (compat shim)
output: PASS / FAIL on a single stdout line (FAIL carries reason=)"""


# ---- B4: evidence integrity (was integrity_gate.validate_evidence_package) ----

def validate_evidence_package(evidence_dir: str) -> dict[str, Any]:
    """B4: Validate evidence package integrity.

    Checks: all images exist, probe files match, vspj files present, no orphans.
    """
    issues = []
    warnings = []
    stats = {"images": 0, "probes": 0, "vspj": 0, "bindings": 0}

    if not os.path.isdir(evidence_dir):
        return {"ok": False, "issues": [f"directory not found: {evidence_dir}"]}

    files = os.listdir(evidence_dir)
    images = [f for f in files if f.lower().endswith((".png", ".jpg", ".jpeg", ".webp"))]

    for img in images:
        stats["images"] += 1
        img_path = os.path.join(evidence_dir, img)

        # Check probe exists
        probe_path = os.path.join(evidence_dir, img.rsplit(".", 1)[0] + ".probe.json")
        if os.path.isfile(probe_path):
            stats["probes"] += 1
            # Verify probe hash matches image
            try:
                img_hash = compute_image_hash(img_path)
                probe = safe_load_json(probe_path)
                probe = probe if isinstance(probe, dict) else {}
                probe_hash = probe.get("source_hash")
                if probe_hash and img_hash and probe_hash != img_hash:
                    issues.append(f"{img}: probe hash mismatch")
            except (OSError, ValueError, AttributeError):
                warnings.append(f"{img}: could not verify probe hash")
        else:
            warnings.append(f"{img}: no probe file")

        # Check binding exists
        binding_path = img_path + ".binding.json"
        if os.path.isfile(binding_path):
            stats["bindings"] += 1

    # Check for vspj files
    vspj_files = [f for f in files if f.endswith(".vspj.json")]
    stats["vspj"] = len(vspj_files)

    # Check for orphan files (no matching image)
    for f in files:
        if f.endswith(".binding.json") or f.endswith(".probe.json") or f.endswith(".version.txt"):
            base = f.split(".")[0]
            if not any(img.startswith(base) for img in images):
                warnings.append(f"orphan: {f}")

    return {
        "ok": len(issues) == 0,
        "level": "structural",
        "note": "structural only: file existence + hash match; content verification NOT performed",
        "issues": issues,
        "warnings": warnings,
        "stats": stats,
    }


# ---- B6: compliance (was compliance_gate.check_compliance) ----

COMPLIANCE_RULES = {
    "hash_integrity": {
        "description": "All evidence images must have SHA-256 hashes recorded",
        "check": "image_hashes",
        "severity": "block",
    },
    "probe_completeness": {
        "description": "All images must have probe results",
        "check": "probe_files",
        "severity": "warn",
    },
    "annotation_descriptions": {
        "description": "All annotations must have descriptions",
        "check": "ann_descs",
        "severity": "warn",
    },
    "source_hash_chain": {
        "description": "Source hashes must match between probe and annotation",
        "check": "hash_chain",
        "severity": "block",
    },
    "timestamp_completeness": {
        "description": "Evidence must have timestamps",
        "check": "timestamps",
        "severity": "info",
    },
    "pii_exposure": {
        "description": "Probe text must not contain unredacted PII (policy exceptions apply)",
        "check": "pii_scan",
        "severity": "block",
    },
}

_IMG_EXTS = (".png", ".jpg", ".jpeg")


def _list_images(evidence_dir: str) -> list[str]:
    return [
        f for f in os.listdir(evidence_dir)
        if f.lower().endswith(_IMG_EXTS)
    ]


def check_compliance(evidence_dir: str, annotations_map: dict[str, Any] | None = None,
                     ) -> dict[str, Any]:
    """B6: Run all compliance checks against evidence directory.

    Missing directory or directory with no evidence images is a hard failure
    (never silent pass). Every rule in COMPLIANCE_RULES has an execution branch.
    """
    from datetime import datetime

    if not os.path.isdir(evidence_dir):
        return {
            "ok": False,
            "level": "structural",
            "issues": [f"directory not found: {evidence_dir}"],
            "results": {},
            "timestamp": datetime.now().isoformat(),
        }

    images = _list_images(evidence_dir)
    if not images:
        return {
            "ok": False,
            "level": "structural",
            "issues": [f"no evidence images: {evidence_dir}"],
            "results": {},
            "timestamp": datetime.now().isoformat(),
        }

    results = {}
    all_ok = True

    for rule_name, rule in COMPLIANCE_RULES.items():
        check = rule["check"]

        if check == "image_hashes":
            passed, details = _rule_image_hashes(evidence_dir, images)
        elif check == "probe_files":
            passed, details = _rule_probe_files(evidence_dir, images)
        elif check == "ann_descs":
            passed, details = _rule_ann_descs(annotations_map or {})
        elif check == "hash_chain":
            passed, details = _rule_hash_chain(evidence_dir, images)
        elif check == "timestamps":
            passed, details = _rule_timestamps(evidence_dir, images)
        elif check == "pii_scan":
            passed, details = _rule_pii_scan(evidence_dir, images)
        else:
            # Defensive: unknown check id must not silently pass as dead rule.
            passed = False
            details = [{"error": f"unknown check: {check}"}]
        if not passed and rule["severity"] != "info":
            all_ok = False

        results[rule_name] = {
            "ok": passed,
            "severity": rule["severity"],
            "description": rule["description"],
            "details": details[:10],  # limit
        }

    return {
        "ok": all_ok,
        "level": "structural",
        "note": "structural: hash + probe + annotation completeness + pii text scan; pixel content NOT verified",
        "results": results,
        "timestamp": datetime.now().isoformat(),
    }


def _rule_image_hashes(evidence_dir: str, images: list[str]) -> tuple[bool, list[dict[str, Any]]]:
    """(passed, details) for the image_hashes rule: hash every evidence image."""
    passed = True
    details = []
    for f in images:
        img_path = os.path.join(evidence_dir, f)
        try:
            h = compute_image_hash(img_path, 16)
            if h is None:
                passed = False
                details.append({"file": f, "error": "hash failed"})
            else:
                details.append({"file": f, "hash": h})
        except OSError:
            passed = False
            details.append({"file": f, "error": "hash failed"})
    return passed, details


def _rule_probe_files(evidence_dir: str, images: list[str]) -> tuple[bool, list[dict[str, Any]]]:
    """(passed, details) for the probe_files rule: sidecar .probe.json must exist."""
    passed = True
    details = []
    for f in images:
        probe = os.path.join(evidence_dir, f.rsplit(".", 1)[0] + ".probe.json")
        if not os.path.isfile(probe):
            passed = False
            details.append({"file": f, "missing": "probe"})
    return passed, details


def _rule_ann_descs(annotations_map: dict[str, Any]) -> tuple[bool, list[dict[str, Any]]]:
    """(passed, details) for the ann_descs rule: every annotation needs a desc."""
    passed = True
    details = []
    if annotations_map:
        for img, anns in annotations_map.items():
            if not isinstance(anns, list):
                continue
            for i, a in enumerate(anns):
                if not isinstance(a, dict):
                    continue
                if not a.get("desc"):
                    passed = False
                    details.append({"image": img, "annotation": i, "missing": "desc"})
    return passed, details


def _rule_hash_chain(evidence_dir: str, images: list[str]) -> tuple[bool, list[dict[str, Any]]]:
    """(passed, details) for hash_chain: probe source_hash vs recomputed image hash."""
    passed = True
    details = []
    # Compare probe source_hash vs recomputed image hash.
    # Missing probe -> skip (probe_files rule owns that case).
    for f in images:
        probe_path = os.path.join(evidence_dir, f.rsplit(".", 1)[0] + ".probe.json")
        if not os.path.isfile(probe_path):
            continue
        try:
            probe = safe_load_json(probe_path)
            if not isinstance(probe, dict):
                continue
            probe_hash = probe.get("source_hash")
            img_hash = compute_image_hash(os.path.join(evidence_dir, f))
            if probe_hash and img_hash and probe_hash != img_hash:
                passed = False
                details.append({
                    "file": f,
                    "probe_hash": probe_hash,
                    "image_hash": img_hash,
                })
        except (OSError, ValueError, AttributeError):
            details.append({"file": f, "error": "hash chain check failed"})
    return passed, details


def _rule_timestamps(evidence_dir: str, images: list[str]) -> tuple[bool, list[dict[str, Any]]]:
    """(passed, details) for timestamps (info severity): probe must carry a time field."""
    passed = True
    details = []
    # info severity: record gaps in details, do not block all_ok.
    for f in images:
        probe_path = os.path.join(evidence_dir, f.rsplit(".", 1)[0] + ".probe.json")
        if not os.path.isfile(probe_path):
            continue
        try:
            probe = safe_load_json(probe_path)
            if not isinstance(probe, dict):
                continue
            has_ts = any(k in probe for k in ("ts", "timestamp", "time", "created_at"))
            if not has_ts:
                passed = False
                details.append({"file": f, "missing": "timestamp"})
        except (OSError, ValueError, AttributeError):
            details.append({"file": f, "error": "timestamp check failed"})
    return passed, details


def _rule_pii_scan(evidence_dir: str, images: list[str]) -> tuple[bool, list[dict[str, Any]]]:
    """(passed, details) for pii_scan: probe OCR text must be PII-free.

    Scans lines[].text (+ top-level text/ocr_text) via redact.detect_pii, so
    redact_policy.json exceptions apply. Missing sidecar -> skip (probe_files
    rule owns that case). Scan failure fails closed: this is a block-severity
    security rule and must never pass unscanned.
    """
    from vulnshot.redact import detect_pii
    passed = True
    details = []
    for f in images:
        probe_path = os.path.join(evidence_dir, f.rsplit(".", 1)[0] + ".probe.json")
        if not os.path.isfile(probe_path):
            continue
        try:
            probe = safe_load_json(probe_path)
            if not isinstance(probe, dict):
                continue
            texts = [ln.get("text", "") for ln in probe.get("lines", [])
                     if isinstance(ln, dict) and ln.get("text")]
            for k in ("text", "ocr_text"):
                if isinstance(probe.get(k), str) and probe[k]:
                    texts.append(probe[k])
            hits = []
            seen = set()
            for t in texts:
                for m in detect_pii(t):
                    key = (m["type"], m["match"])
                    if key in seen:
                        continue
                    seen.add(key)
                    hits.append({"type": m["type"], "match": m["match"],
                                 "action": m["action"], "severity": m["severity"]})
            if hits:
                passed = False
                details.append({"file": f, "pii": hits[:5], "count": len(hits)})
        except Exception as e:
            passed = False
            details.append({"file": f, "error": f"pii scan failed: {e}"})
    return passed, details


# ---- B7: report validation (was report_validate.validate_report) ----

def validate_report(report_path: str, evidence_dir: str | None = None) -> dict[str, Any]:
    """B7: Validate report structure and evidence references."""
    issues = []
    warnings = []

    if os.path.isfile(report_path):
        report = safe_load_json(report_path)
    else:
        try:
            report = json.loads(report_path)
        except json.JSONDecodeError:
            return {"ok": False, "issues": ["invalid report JSON"]}

    # Check schema
    report = report if isinstance(report, dict) else {}
    schema = report.get("schema", "")
    if not schema.startswith("vulnshot-report"):
        warnings.append(f"non-standard schema: {schema}")

    # Check sections
    sections = report.get("sections", [])
    if not sections:
        issues.append("report has no sections")

    for idx, sec in enumerate(sections):
        title = sec.get("title", f"Section {idx}")
        img = sec.get("image", "")

        # Check image exists
        if evidence_dir and img:
            img_path = os.path.join(evidence_dir, img)
            if not os.path.isfile(img_path):
                issues.append(f"{title}: referenced image not found: {img}")

        # Check verdict
        verdict = sec.get("verdict", "")
        if verdict not in ("PASS", "FAIL", "WARN", "SKIP"):
            warnings.append(f"{title}: unusual verdict: {verdict}")

        # Check for TODO notes
        notes = sec.get("notes", [])
        if not notes:
            warnings.append(f"{title}: no notes")

    # Check summary
    if not report.get("summary"):
        warnings.append("missing summary")

    return {
        "ok": len(issues) == 0,
        "issues": issues,
        "warnings": warnings,
        "section_count": len(sections),
    }


# ---- screenshot content gate (was assert_shot) ----

def _fail(reason: str, pattern: str | None = None, rc: int = 1) -> int:
    if pattern is not None:
        print(f"FAIL reason={reason} pattern={pattern}")
    else:
        print(f"FAIL reason={reason}")
    return rc


def _compile(pattern: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error:
        return re.compile(re.escape(pattern), re.IGNORECASE)


def shot_cli(argv: list[str]) -> int:
    """assert_shot contract: PASS / FAIL reason=... (exit 0 / 1 / 2)."""
    if argv and argv[0] in ("-h", "--help"):
        print(_SHOT_HELP)
        return 0
    if len(argv) < 2:
        return _fail("USAGE", rc=2)
    png = argv[0]
    pattern = argv[1]
    probe = os.path.join(_PROJECT_ROOT, "probe.py")
    if "--probe" in argv:
        i = argv.index("--probe")
        if i + 1 < len(argv):
            probe = argv[i + 1]
    if not os.path.exists(png) or not os.path.exists(probe):
        return _fail("INPUT_MISSING", pattern, rc=2)
    try:
        r = subprocess.run([sys.executable, probe, png, "--ocr"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        data = json.loads(r.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return _fail("PROBE_ERROR", pattern, rc=2)

    lines = data.get("lines") or []
    ocr_status = data.get("ocr_status")

    # 1) Exact match first (no false negatives from normalization).
    rx = _compile(pattern)
    for line in lines:
        if rx.search(line.get("text", "") or ""):
            print("PASS")
            return 0

    # 2) Normalized fallback: whoami matches whoaml / whoam1 / wh0ami.
    nrx = _compile(normalize_ocr(pattern))
    for line in lines:
        text = line.get("text", "") or ""
        if nrx.search(normalize_ocr(text)):
            print("PASS")
            return 0

    # 3) Word-level fallback (R24): line grouping/merge jitter can drop a word
    # from every line text while OCR still saw it — match raw words directly.
    words = data.get("words")
    if not words:
        words = [w for ln in lines for w in (ln.get("words") or [])]
    for w in words:
        wt = (w.get("text", "") if isinstance(w, dict) else str(w)) or ""
        if not wt:
            continue
        if rx.search(wt) or nrx.search(normalize_ocr(wt)):
            print("PASS")
            return 0

    # 4) Fail with a diagnosable reason (never bare FAIL).
    if ocr_status == "empty" or not lines:
        return _fail("OCR_EMPTY", pattern, rc=1)

    import difflib
    npat = normalize_ocr(pattern)
    best = 0.0
    for line in lines:
        nt = normalize_ocr(line.get("text", "") or "")
        if not nt:
            continue
        best = max(best, difflib.SequenceMatcher(None, npat, nt).ratio())
    if best >= 0.5:
        return _fail("OCR_MISREAD_SUSPECT", pattern, rc=1)
    return _fail("CONTENT_MISSING", pattern, rc=1)


# ---- unified CLI ----

def _emit(result: dict[str, Any]) -> int:
    """One-line make_summary JSON; exit 0 when ok, 1 otherwise."""
    ok = bool(result.get("ok"))
    issues = list(result.get("issues") or [])
    if "warnings" in result:
        warnings = list(result.get("warnings") or [])
    else:
        # compliance has no top-level warnings: derive from failed info rules.
        results = result.get("results") or {}
        warnings = [
            f"{name}: {r.get('description', '')}"
            for name, r in results.items()
            if isinstance(r, dict) and not r.get("ok") and r.get("severity") == "info"
        ]
    extra = {
        k: v for k, v in result.items()
        if k not in ("ok", "issues", "warnings", "status", "attention_required", "severity")
    }
    summary = make_summary(
        status="ok" if ok else "error",
        attention_required=needs_attention(ok, issues, warnings),
        severity=compute_severity(ok, issues, warnings),
        ok=ok,
        issues=issues,
        warnings=warnings,
        **extra,
    )
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if ok else 1


def _cli_integrity(rest: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="gate.py integrity", description="VulnShot Evidence Integrity Gate (B4)")
    parser.add_argument("evidence_dir", help="Evidence directory")
    args = parser.parse_args(rest)
    return _emit(validate_evidence_package(args.evidence_dir))


def _cli_compliance(rest: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="gate.py compliance", description="VulnShot Compliance Gate (B6)")
    parser.add_argument("evidence_dir", help="Evidence directory")
    parser.add_argument("--annotations", help="Annotations JSON for ann_descs check")
    args = parser.parse_args(rest)
    anns_map: dict[str, Any] | None = None
    if args.annotations:
        loaded = safe_load_json(args.annotations)
        # Normalize accepted shapes into the {img: [anns]} map that
        # _rule_ann_descs expects:
        #   [anns]                        (bare list)
        #   {schema, annotations: [anns]} (standard wrapper from annotate/verify/pipeline)
        #   {img: [anns]}                 (native map, passed through)
        if isinstance(loaded, list):
            anns_map = {"annotations": loaded}
        elif isinstance(loaded, dict) and isinstance(loaded.get("annotations"), list):
            anns_map = {"annotations": loaded["annotations"]}
        elif isinstance(loaded, dict):
            anns_map = loaded
        else:
            anns_map = None
    return _emit(check_compliance(args.evidence_dir, anns_map))


def _cli_report(rest: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="gate.py report", description="VulnShot Report Validation (B7)")
    parser.add_argument("report", help="Report JSON path or inline JSON")
    parser.add_argument("--evidence-dir", help="Evidence directory for image checks")
    args = parser.parse_args(rest)
    return _emit(validate_report(args.report, args.evidence_dir))


def cli(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("-h", "--help"):
        print(_USAGE)
        return 0
    if not argv:
        print(_USAGE, file=sys.stderr)
        return 2
    sub, rest = argv[0], argv[1:]
    try:
        if sub == "integrity":
            return _cli_integrity(rest)
        if sub == "compliance":
            return _cli_compliance(rest)
        if sub == "report":
            return _cli_report(rest)
        if sub == "shot":
            return shot_cli(rest)
    except SystemExit as e:
        code = e.code
        if code in (None, 0):
            return 0
        return code if isinstance(code, int) else 2
    print(_USAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(cli())
