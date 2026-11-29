"""Golden (characterization) tests for annotate rendering (S7 safety net).

Usage:
    py -3 benchmarks\\golden.py record   # write benchmarks/golden_shas.json
    py -3 benchmarks\\golden.py verify   # re-render and compare (exit 1 on drift)
"""
import hashlib
import io
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

from vulnshot.core import inproc  # noqa: E402

GOLDEN_JSON = os.path.join(ROOT, "benchmarks", "golden_shas.json")
OUT_DIR = os.path.join(ROOT, "benchmarks", "golden_out")

# Golden inputs MUST be immutable. They used to be read from `_test_shots/`, which is
# the *output* dir of the manual capture harnesses (tests/manual/*.py). Those harnesses
# overwrite ps_shot_01.png / win_shot.png every time they run — and merely importing
# them during pytest collection used to run them, silently destroying this baseline.
# So the inputs now live in benchmarks/fixtures/ (checked in, never written to).
FIXTURES = os.path.join(ROOT, "benchmarks", "fixtures")
INPUTS = [
    os.path.join(FIXTURES, "ps_shot_01.png"),
    os.path.join(FIXTURES, "win_shot.png"),
    os.path.join(FIXTURES, "fixture.png"),
]


def _standard_anns(w, h):
    from PIL import Image
    return [
        {"type": "rect", "locate": "coord",
         "bbox": [int(w * 0.1), int(h * 0.1), int(w * 0.4), int(h * 0.25)],
         "desc": "golden-rect"},
        {"type": "text", "locate": "coord", "point": [int(w * 0.5), int(h * 0.3)],
         "content": "golden 文本", "desc": "golden-text"},
        {"type": "arrow", "locate": "coord",
         "tail": [int(w * 0.2), int(h * 0.6)], "tip": [int(w * 0.5), int(h * 0.5)],
         "desc": "golden-arrow"},
        {"type": "mosaic", "locate": "coord",
         "bbox": [int(w * 0.55), int(h * 0.6), int(w * 0.85), int(h * 0.8)],
         "desc": "golden-mosaic"},
        {"type": "badge", "locate": "coord", "point": [int(w * 0.3), int(h * 0.7)],
         "num": 1, "desc": "golden-badge"},
    ]


def _render(img_path, anns, out_path):
    ann_json = os.path.join(OUT_DIR, os.path.basename(out_path) + ".ann.json")
    with open(ann_json, "w", encoding="utf-8") as f:
        json.dump(anns, f, ensure_ascii=False)
    rc, out, err = inproc.run_module(
        "annotate", [img_path, ann_json, out_path, "--no-self-check"])
    if rc != 0 or not os.path.isfile(out_path):
        raise RuntimeError(f"annotate failed rc={rc}: {err[-400:]}")
    h = hashlib.sha256(open(out_path, "rb").read()).hexdigest()
    return h


def _cases():
    os.makedirs(OUT_DIR, exist_ok=True)
    from PIL import Image
    cases = []
    for img in INPUTS:
        if not os.path.isfile(img):
            print("skip missing", img)
            continue
        w, h = Image.open(img).size
        stem = os.path.splitext(os.path.basename(img))[0]
        for tag, anns in (("empty", []), ("standard", _standard_anns(w, h))):
            out = os.path.join(OUT_DIR, f"{stem}__{tag}.png")
            cases.append((f"{stem}__{tag}", img, anns, out))
    return cases


def record():
    res = {}
    for name, img, anns, out in _cases():
        res[name] = _render(img, anns, out)
        print("recorded", name, res[name][:16])
    with open(GOLDEN_JSON, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2, sort_keys=True)
    print("wrote", GOLDEN_JSON, "n=", len(res))


def verify():
    with open(GOLDEN_JSON, encoding="utf-8") as f:
        expected = json.load(f)
    bad = []
    for name, img, anns, out in _cases():
        if name not in expected:
            print("UNTRACKED", name)
            continue
        got = _render(img, anns, out)
        ok = got == expected[name]
        print(("PASS" if ok else "DRIFT"), name, got[:16], "vs", expected[name][:16])
        if not ok:
            bad.append(name)
    if bad:
        print("GOLDEN FAIL:", bad)
        sys.exit(1)
    print("GOLDEN OK", len(expected))


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "verify"
    record() if mode == "record" else verify()
