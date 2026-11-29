"""Cross-script contracts: annotate.py -> verify.py -> gate.py must agree.

The scripts talk to each other through argv position and through the manifest
annotate writes. These tests pin both, because a positional reshuffle would
break every documented command line while unit tests stayed green.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANNOTATE = os.path.join(ROOT, "annotate.py")
VERIFY = os.path.join(ROOT, "verify.py")

ANN = {"schema": "1.0",
       "annotations": [{"type": "rect", "bbox": [8, 8, 120, 48], "desc": "smoke"}]}


def _run(script: str, *args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    return subprocess.run([sys.executable, script, *args], capture_output=True,
                          text=True, encoding="utf-8", errors="replace",
                          env=env, timeout=180)


@pytest.fixture
def annotated(tmp_path):
    img = tmp_path / "shot.png"
    Image.new("RGB", (200, 120), "white").save(img)
    anns = tmp_path / "ann.json"
    anns.write_text(json.dumps(ANN), encoding="utf-8")
    out = tmp_path / "out.png"

    # Positional order is the documented contract: <img> <annotations_json> <img_out>
    proc = _run(ANNOTATE, str(img), str(anns), str(out))

    assert proc.returncode == 0, proc.stderr
    assert out.is_file()
    return out


def test_annotate_keeps_annotations_json_as_the_second_positional(annotated):
    payload = json.loads(annotated.with_suffix(".annotations.json").read_text(encoding="utf-8-sig"))

    assert payload["annotations"][0]["desc"] == "smoke"


@pytest.mark.parametrize("argv_builder", [
    lambda img, anns, out: [str(img), str(anns)],          # too few positionals
    lambda img, anns, out: [str(anns), str(img), str(out)],  # annotations first
])
def test_annotate_rejects_wrong_positional_shapes(tmp_path, argv_builder):
    img = tmp_path / "shot.png"
    Image.new("RGB", (40, 40), "white").save(img)
    anns = tmp_path / "ann.json"
    anns.write_text(json.dumps(ANN), encoding="utf-8")

    proc = _run(ANNOTATE, *argv_builder(img, anns, tmp_path / "o.png"))

    assert proc.returncode != 0


def test_verify_accepts_the_manifest_and_exits_zero(annotated):
    proc = _run(VERIFY, str(annotated), str(annotated.with_suffix(".annotations.json")))

    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert json.loads(proc.stdout.splitlines()[-1])["ok"] is True


def test_verify_ignores_a_rectangle_that_is_not_on_the_annotated_image(tmp_path, annotated):
    # Without --source, coverage is skipped, so a claim that does not match only
    # raises a warning (overturned under --strict below), never a silent issue.
    bogus = json.loads(annotated.with_suffix(".annotations.json").read_text(encoding="utf-8-sig"))
    bogus["annotations"] = [{"type": "rect", "bbox": [120, 90, 199, 119], "desc": "elsewhere"}]
    path = tmp_path / "bogus.json"
    path.write_text(json.dumps(bogus), encoding="utf-8")

    proc = _run(VERIFY, str(annotated), str(path))
    out = json.loads(proc.stdout.splitlines()[-1])

    assert out["issues"] == []
    assert out["coverage_skipped"] is True
    assert proc.returncode == 0


def test_verify_strict_fails_when_coverage_was_skipped(annotated):
    # --strict promotes "coverage skipped" to a gate failure: that is the point
    # of the flag, and the documented way to require pixel-level evidence.
    proc = _run(VERIFY, str(annotated), str(annotated.with_suffix(".annotations.json")),
                "--strict")

    out = json.loads(proc.stdout.splitlines()[-1])
    assert out["coverage_skipped"] is True
    assert out["ok"] is False
    assert proc.returncode == 1


def test_verify_exits_two_on_unreadable_annotations(annotated, tmp_path):
    proc = _run(VERIFY, str(annotated), str(tmp_path / "missing.json"))

    assert proc.returncode != 0


def test_verify_prove_immutable_requires_a_source(annotated):
    proc = _run(VERIFY, str(annotated), str(annotated.with_suffix(".annotations.json")),
                "--prove-immutable")

    assert proc.returncode == 1
    assert "--source-img required" in proc.stderr


def test_verify_prove_immutable_passes_for_an_honest_annotation(annotated, tmp_path):
    img = tmp_path / "shot.png"
    Image.new("RGB", (200, 120), "white").save(img)

    # The full proof is only emitted with --verbose/--out (the compact summary
    # deliberately omits it to stay token-cheap).
    proc = _run(VERIFY, str(annotated), str(annotated.with_suffix(".annotations.json")),
                "--prove-immutable", "--source-img", str(img), "--verbose")

    out = json.loads(proc.stdout)
    assert out["immutable_proof"]["ok"] is True, proc.stdout
    assert out["ok"] is True
