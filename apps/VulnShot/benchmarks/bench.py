# VulnShot performance baseline (plan §10). Run: py -3 benchmarks\bench.py
# Outputs benchmarks\last_run.json + benchmarks\doctor_before.txt (stdout snapshot).
import hashlib
import importlib.util
import io
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
PY = sys.executable


def _run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, **kw)


def timed(cmd, n=3, **kw):
    xs = []
    for _ in range(n):
        t0 = time.perf_counter()
        r = _run(cmd, **kw)
        xs.append((time.perf_counter() - t0) * 1000.0)
        last = r
    return statistics.median(xs), last


def main():
    res = {}
    res["meta"] = {
        "python": sys.version.split()[0],
        "exe": PY,
        "when": time.strftime("%Y-%m-%d %H:%M:%S"),
        "root": str(ROOT),
    }

    med, _ = timed([PY, "-c", "pass"], n=5)
    res["interp_cold_ms"] = round(med, 1)

    med, _ = timed([PY, "-c", "from PIL import Image; import numpy"], n=3)
    res["import_pil_numpy_ms"] = round(med, 1)

    med, _ = timed([PY, "-c", "import rapidocr_onnxruntime"], n=3)
    res["import_rapidocr_ms"] = round(med, 1)

    med, _ = timed([PY, "-c", "from rapidocr_onnxruntime import RapidOCR; RapidOCR()"], n=1)
    res["rapidocr_init_ms"] = round(med, 1)

    probe_py = ROOT / "probe.py"
    load_snip = (
        "import importlib.util,sys,time;t0=time.perf_counter();"
        "sys.path.insert(0,sys.argv[1]);"
        "s=importlib.util.spec_from_file_location('probe',sys.argv[2]);"
        "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
        "print(round((time.perf_counter()-t0)*1000,1))"
    )
    vals = []
    for _ in range(3):
        r = _run([PY, "-c", load_snip, str(ROOT), str(probe_py)])
        if r.returncode == 0 and r.stdout.strip():
            vals.append(float(r.stdout.strip().splitlines()[-1]))
    res["import_probe_ms"] = round(statistics.median(vals), 1) if vals else None

    doc_med, doc_r = timed([PY, str(ROOT / "doctor.py")], n=5)
    res["doctor_ms"] = round(doc_med, 1)
    doc_txt = doc_r.stdout.decode("utf-8", "replace")
    res["doctor_sha256"] = hashlib.sha256(doc_r.stdout).hexdigest()[:16]
    (HERE / "doctor_before.txt").write_text(doc_txt, encoding="utf-8")

    fx = HERE / "fixture.png"
    if not fx.exists():
        from PIL import Image, ImageDraw

        im = Image.new("RGB", (1280, 720), "white")
        d = ImageDraw.Draw(im)
        rows = [
            "Vulnerability Title: SQL Injection",
            "Endpoint: /api/login?id=1",
            "Severity: High - CVSS 9.8",
        ]
        for i, t in enumerate(rows):
            d.text((60, 60 + i * 80), t, fill="black")
        im.save(fx)

    probe_heur, pr = timed([PY, str(probe_py), str(fx)], n=3)
    res["probe_heuristic_ms"] = round(probe_heur, 1)

    def _purge_fixture_ocr_cache(image_path):
        import glob

        h = hashlib.sha256(Path(image_path).read_bytes()).hexdigest()
        cache = ROOT / ".probe_cache"
        for f in glob.glob(str(cache / (h + "*"))):
            try:
                os.unlink(f)
            except OSError:
                pass
        return h[:12]

    res["fixture_hash12"] = _purge_fixture_ocr_cache(fx)
    out1 = HERE / "_bench_probe1.json"
    t0 = time.perf_counter()
    rr = _run([PY, str(probe_py), str(fx), "--ocr", "--out", str(out1)])
    res["probe_ocr_cold_ms"] = round((time.perf_counter() - t0) * 1000.0, 1)
    res["probe_ocr_cold_rc"] = rr.returncode
    out2 = HERE / "_bench_probe2.json"
    t0 = time.perf_counter()
    _run([PY, str(probe_py), str(fx), "--ocr", "--out", str(out2)])
    res["probe_ocr_warm_ms"] = round((time.perf_counter() - t0) * 1000.0, 1)
    for p in (out1, out2):
        if p.exists():
            p.unlink()

    chain_vals = []
    with tempfile.TemporaryDirectory(dir=HERE) as td:
        for i in range(3):
            od = os.path.join(td, "out%d" % i)
            cmd = [
                PY, str(ROOT / "pipeline.py"), "--img", str(fx),
                "--annotations", "[]", "--output-dir", od, "--gate", "none",
                "--out", os.path.join(td, "res%d.json" % i),
            ]
            t0 = time.perf_counter()
            r = _run(cmd)
            chain_vals.append((time.perf_counter() - t0) * 1000.0)
            last_rc = r.returncode
        res["pipeline_chain_ms"] = round(statistics.median(chain_vals), 1)
        res["pipeline_chain_rc"] = last_rc
        ocr_cmd = [
            PY, str(ROOT / "pipeline.py"), "--img", str(fx),
            "--annotations", "[]", "--output-dir", os.path.join(td, "ocrout"),
            "--gate", "none", "--ocr", "--out", os.path.join(td, "resocr.json"),
        ]
        t0 = time.perf_counter()
        r = _run(ocr_cmd)
        res["pipeline_chain_ocr_ms"] = round((time.perf_counter() - t0) * 1000.0, 1)
        res["pipeline_chain_ocr_rc"] = r.returncode

    (HERE / "last_run.json").write_text(
        json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
