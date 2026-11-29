"""Contract tests for vulnshot.gate — evidence integrity, compliance rules, report schema.

These exercise the real rule functions against real temp directories/images
(no mocks): a compliance gate that only passes because everything was stubbed
proves nothing.
"""
from __future__ import annotations

import json
import os
import sys

import pytest
from PIL import Image

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from vulnshot import gate  # noqa: E402


def _img(path: str, size: tuple[int, int] = (32, 32), color: str = "white") -> str:
    Image.new("RGB", size, color).save(path)
    return path


def _probe(path: str, **fields: object) -> str:
    payload = {"width": 32, "height": 32, "lines": [], **fields}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f)
    return path


@pytest.fixture
def evidence(tmp_path):
    """One image with a complete, consistent sidecar (the all-green baseline)."""
    from vulnshot.core.utils import compute_image_hash

    img = _img(str(tmp_path / "shot.png"))
    _probe(str(tmp_path / "shot.probe.json"),
           source_hash=compute_image_hash(img), ts="2026-01-01T00:00:00")
    return tmp_path


# ── _list_images ────────────────────────────────────────────────────────────

def test_list_images_keeps_only_image_extensions(tmp_path):
    _img(str(tmp_path / "a.png"))
    _img(str(tmp_path / "b.JPG"))
    (tmp_path / "notes.txt").write_text("x", encoding="utf-8")
    (tmp_path / "c.probe.json").write_text("{}", encoding="utf-8")

    found = gate._list_images(str(tmp_path))

    assert sorted(found) == ["a.png", "b.JPG"]


# ── _rule_ann_descs ─────────────────────────────────────────────────────────

def test_ann_descs_passes_when_every_annotation_has_a_desc():
    passed, details = gate._rule_ann_descs({
        "shot.png": [{"type": "rect", "bbox": [0, 0, 1, 1], "desc": "ok"}],
    })

    assert passed is True
    assert details == []


@pytest.mark.parametrize("bad", [{"type": "rect"}, {"type": "rect", "desc": ""}])
def test_ann_descs_flags_missing_or_empty_desc(bad):
    passed, details = gate._rule_ann_descs({"shot.png": [bad]})

    assert passed is False
    assert details == [{"image": "shot.png", "annotation": 0, "missing": "desc"}]


def test_ann_descs_ignores_non_dict_entries_and_non_list_values():
    # Malformed input must be skipped, not crash the gate.
    passed, details = gate._rule_ann_descs({"a.png": ["not-a-dict"], "b.png": "oops"})

    assert passed is True
    assert details == []


def test_ann_descs_empty_map_passes():
    assert gate._rule_ann_descs({}) == (True, [])


# ── _rule_probe_files ───────────────────────────────────────────────────────

def test_probe_files_requires_a_sidecar_per_image(tmp_path):
    _img(str(tmp_path / "a.png"))
    _img(str(tmp_path / "b.png"))
    _probe(str(tmp_path / "a.probe.json"))

    passed, details = gate._rule_probe_files(str(tmp_path), ["a.png", "b.png"])

    assert passed is False
    assert details == [{"file": "b.png", "missing": "probe"}]


# ── _rule_image_hashes ──────────────────────────────────────────────────────

def test_image_hashes_reports_one_truncated_hash_per_image(tmp_path):
    _img(str(tmp_path / "a.png"))

    passed, details = gate._rule_image_hashes(str(tmp_path), ["a.png"])

    assert passed is True
    assert details[0]["file"] == "a.png"
    # _rule_image_hashes asks for a 16-char prefix of the file's SHA-256.
    assert len(details[0]["hash"]) == 16


def test_image_hashes_hashes_file_bytes_not_decoded_pixels(tmp_path):
    # Documents an intentional property: the hash covers raw bytes, so a
    # truncated PNG still yields a hash rather than an error.
    (tmp_path / "broken.png").write_bytes(b"not an image")

    passed, details = gate._rule_image_hashes(str(tmp_path), ["broken.png"])

    assert passed is True
    assert "hash" in details[0]


def test_image_hashes_fails_when_the_file_cannot_be_opened(tmp_path):
    passed, details = gate._rule_image_hashes(str(tmp_path), ["does-not-exist.png"])

    assert passed is False
    assert details == [{"file": "does-not-exist.png", "error": "hash failed"}]


# ── _rule_hash_chain ────────────────────────────────────────────────────────

def test_hash_chain_passes_when_probe_hash_matches_image(tmp_path, evidence):
    passed, details = gate._rule_hash_chain(str(evidence), ["shot.png"])

    assert passed is True
    assert details == []


def test_hash_chain_detects_a_tampered_image(tmp_path, evidence):
    _img(str(tmp_path / "shot.png"), color="black")  # same name, different pixels

    passed, details = gate._rule_hash_chain(str(tmp_path), ["shot.png"])

    assert passed is False
    assert details[0]["file"] == "shot.png"
    assert details[0]["probe_hash"] != details[0]["image_hash"]


def test_hash_chain_skips_images_without_a_sidecar(tmp_path):
    # Missing sidecars are _rule_probe_files' business, not this rule's.
    _img(str(tmp_path / "a.png"))

    assert gate._rule_hash_chain(str(tmp_path), ["a.png"]) == (True, [])


# ── _rule_timestamps ────────────────────────────────────────────────────────

@pytest.mark.parametrize("field", ["ts", "timestamp", "time", "created_at"])
def test_timestamps_accepts_any_known_field(tmp_path, field):
    _img(str(tmp_path / "a.png"))
    _probe(str(tmp_path / "a.probe.json"), **{field: "2026-01-01"})

    passed, details = gate._rule_timestamps(str(tmp_path), ["a.png"])

    assert passed is True
    assert details == []


def test_timestamps_flags_sidecar_without_time(tmp_path):
    _img(str(tmp_path / "a.png"))
    _probe(str(tmp_path / "a.probe.json"))

    passed, details = gate._rule_timestamps(str(tmp_path), ["a.png"])

    assert passed is False
    assert details == [{"file": "a.png", "missing": "timestamp"}]


# ── _rule_pii_scan ──────────────────────────────────────────────────────────

def test_pii_scan_flags_a_phone_number_in_ocr_text(tmp_path):
    _img(str(tmp_path / "a.png"))
    _probe(str(tmp_path / "a.probe.json"), lines=[{"text": "call 13812345678 now"}])

    passed, details = gate._rule_pii_scan(str(tmp_path), ["a.png"])

    assert passed is False
    assert details[0]["pii"][0]["type"] == "phone"


def test_pii_scan_passes_clean_text(tmp_path):
    _img(str(tmp_path / "a.png"))
    _probe(str(tmp_path / "a.probe.json"), lines=[{"text": "Login failed"}])

    assert gate._rule_pii_scan(str(tmp_path), ["a.png"]) == (True, [])


def test_pii_scan_deduplicates_repeated_matches(tmp_path):
    _img(str(tmp_path / "a.png"))
    _probe(str(tmp_path / "a.probe.json"),
           lines=[{"text": "13812345678"}, {"text": "13812345678"}])

    _, details = gate._rule_pii_scan(str(tmp_path), ["a.png"])

    assert details[0]["count"] == 1


def test_pii_scan_fails_closed_when_the_scan_itself_breaks(tmp_path, monkeypatch):
    # Block-severity rule: an exception must never read as "clean".
    _img(str(tmp_path / "a.png"))
    _probe(str(tmp_path / "a.probe.json"), lines=[{"text": "x"}])

    def boom(_text):
        raise RuntimeError("engine down")

    monkeypatch.setattr("vulnshot.redact.detect_pii", boom)
    passed, details = gate._rule_pii_scan(str(tmp_path), ["a.png"])

    assert passed is False
    assert "pii scan failed" in details[0]["error"]


# ── check_compliance (aggregate) ────────────────────────────────────────────

def test_check_compliance_fails_on_missing_directory(tmp_path):
    result = gate.check_compliance(str(tmp_path / "nope"))

    assert result["ok"] is False
    assert result["level"] == "structural"
    assert result["issues"] == [f"directory not found: {tmp_path / 'nope'}"]
    assert result["results"] == {}


def test_check_compliance_fails_on_empty_directory(tmp_path):
    result = gate.check_compliance(str(tmp_path))

    assert result["ok"] is False
    assert result["issues"] == [f"no evidence images: {tmp_path}"]


def test_check_compliance_passes_a_complete_package(evidence):
    result = gate.check_compliance(str(evidence))

    assert result["ok"] is True, result
    assert set(result["results"]) == set(gate.COMPLIANCE_RULES)


def test_check_compliance_block_rules_can_fail_the_gate(evidence):
    # Remove the sidecar: probe_completeness (block) fails, timestamps is info-only.
    os.remove(str(evidence / "shot.probe.json"))

    result = gate.check_compliance(str(evidence))

    assert result["results"]["probe_completeness"]["ok"] is False
    assert result["ok"] is False


def test_info_severity_rules_do_not_block_the_gate(evidence):
    # Rewrite the sidecar without a timestamp but keep the hash consistent.
    from vulnshot.core.utils import compute_image_hash

    _probe(str(evidence / "shot.probe.json"),
           source_hash=compute_image_hash(str(evidence / "shot.png")))
    result = gate.check_compliance(str(evidence))

    info_rules = {k for k, v in gate.COMPLIANCE_RULES.items() if v["severity"] == "info"}
    assert info_rules, "expected at least one info-severity rule"
    assert all(result["results"][r]["ok"] is False for r in info_rules)
    assert result["ok"] is True


def test_check_compliance_caps_detail_lists(evidence):
    for i in range(20):
        _img(str(evidence / f"extra{i}.png"))

    result = gate.check_compliance(str(evidence))

    for entry in result["results"].values():
        assert len(entry["details"]) <= 10


# ── validate_report ─────────────────────────────────────────────────────────

def test_validate_report_accepts_a_well_formed_report():
    report = {
        "schema": "vulnshot-report/1.0",
        "summary": {"total": 1},
        "sections": [{"title": "S1", "verdict": "PASS", "notes": ["looks fine"]}],
    }

    result = gate.validate_report(json.dumps(report))

    assert result["ok"] is True
    assert result["issues"] == []
    assert result["warnings"] == []
    assert result["section_count"] == 1


def test_validate_report_rejects_invalid_json():
    assert gate.validate_report("{not json") == {"ok": False, "issues": ["invalid report JSON"]}


def test_validate_report_requires_sections():
    result = gate.validate_report(json.dumps({"schema": "vulnshot-report/1.0"}))

    assert result["ok"] is False
    assert result["issues"] == ["report has no sections"]


def test_validate_report_warns_on_schema_verdict_notes_and_summary():
    report = {"schema": "other", "sections": [{"title": "S1", "verdict": "MAYBE"}]}

    result = gate.validate_report(json.dumps(report))

    assert result["ok"] is True  # warnings only
    assert any("non-standard schema" in w for w in result["warnings"])
    assert any("unusual verdict" in w for w in result["warnings"])
    assert any("no notes" in w for w in result["warnings"])
    assert "missing summary" in result["warnings"]


def test_validate_report_checks_referenced_images_exist(tmp_path):
    report = {"schema": "vulnshot-report/1.0", "summary": {},
              "sections": [{"title": "S1", "verdict": "PASS", "image": "missing.png",
                            "notes": ["n"]}]}

    result = gate.validate_report(json.dumps(report), evidence_dir=str(tmp_path))

    assert result["ok"] is False
    assert result["issues"] == ["S1: referenced image not found: missing.png"]


# ── validate_evidence_package ───────────────────────────────────────────────

def test_validate_evidence_package_fails_on_missing_directory(tmp_path):
    result = gate.validate_evidence_package(str(tmp_path / "nope"))

    assert result["ok"] is False
    assert result["issues"] == [f"directory not found: {tmp_path / 'nope'}"]


def test_validate_evidence_package_counts_and_matches_hashes(evidence):
    (evidence / "shot.png.binding.json").write_text("{}", encoding="utf-8")
    (evidence / "case.vspj.json").write_text("{}", encoding="utf-8")

    result = gate.validate_evidence_package(str(evidence))

    assert result["ok"] is True
    assert result["stats"]["images"] == 1
    assert result["stats"]["probes"] == 1
    assert result["stats"]["bindings"] == 1
    assert result["stats"]["vspj"] == 1
    assert result["warnings"] == []


def test_validate_evidence_package_warns_on_missing_probe(tmp_path):
    _img(str(tmp_path / "shot.png"))

    result = gate.validate_evidence_package(str(tmp_path))

    assert result["ok"] is True  # structural note only; missing probe is a warning
    assert result["warnings"] == ["shot.png: no probe file"]
    assert result["stats"]["probes"] == 0


def test_validate_evidence_package_flags_a_hash_mismatch(tmp_path):
    _img(str(tmp_path / "shot.png"), color="white")
    _probe(str(tmp_path / "shot.probe.json"), source_hash="deadbeef")

    result = gate.validate_evidence_package(str(tmp_path))

    assert result["ok"] is False
    assert result["issues"] == ["shot.png: probe hash mismatch"]


def test_validate_evidence_package_warns_on_orphan_sidecars(tmp_path):
    _img(str(tmp_path / "shot.png"))
    _probe(str(tmp_path / "ghost.probe.json"))

    result = gate.validate_evidence_package(str(tmp_path))

    assert "orphan: ghost.probe.json" in result["warnings"]


# ── shot_cli: content gate exit-code matrix ─────────────────────────────────

def _stub_probe(tmp_path, payload: dict) -> str:
    """A fake probe.py that prints fixed JSON, so no OCR engine is needed."""
    path = tmp_path / "stub_probe.py"
    payload_json = json.dumps(payload)
    path.write_text(
        f"import json\nprint({payload_json!r})\n", encoding="utf-8")
    return str(path)


@pytest.fixture
def png(tmp_path):
    return _img(str(tmp_path / "shot.png"))


def test_shot_cli_help_exits_zero(png, capsys):
    assert gate.shot_cli(["--help"]) == 0
    assert capsys.readouterr().out.strip()


def test_shot_cli_usage_error_exits_two(capsys):
    assert gate.shot_cli(["only-one-arg"]) == 2
    assert "FAIL reason=USAGE" in capsys.readouterr().out


def test_shot_cli_exacts_match_exits_zero(tmp_path, png, capsys):
    probe = _stub_probe(tmp_path, {"lines": [{"text": "MainActivity"}]})

    assert gate.shot_cli([png, "MainActivity", "--probe", probe]) == 0
    assert capsys.readouterr().out.strip() == "PASS"


def test_shot_cli_normalised_fallback_matches_ocr_misreads(tmp_path, png, capsys):
    # whoam1 / wh0ami are classic OCR renderings of whoami.
    probe = _stub_probe(tmp_path, {"lines": [{"text": "wh0ami"}]})

    assert gate.shot_cli([png, "whoami", "--probe", probe]) == 0
    assert capsys.readouterr().out.strip() == "PASS"


def test_shot_cli_word_level_fallback_catches_split_lines(tmp_path, png, capsys):
    # The word survived only in the raw word list, not in any line text.
    probe = _stub_probe(tmp_path, {"lines": [{"text": "something else"}],
                                   "words": [{"text": "MainActivity"}]})

    assert gate.shot_cli([png, "MainActivity", "--probe", probe]) == 0


def test_shot_cli_reports_ocr_empty_exit_one(tmp_path, png, capsys):
    probe = _stub_probe(tmp_path, {"lines": [], "ocr_status": "empty"})

    assert gate.shot_cli([png, "MainActivity", "--probe", probe]) == 1
    assert "FAIL reason=OCR_EMPTY" in capsys.readouterr().out


def test_shot_cli_reports_content_missing_exit_one(tmp_path, png, capsys):
    probe = _stub_probe(tmp_path, {"lines": [{"text": "completely unrelated"}]})

    assert gate.shot_cli([png, "MainActivity", "--probe", probe]) == 1
    assert "FAIL reason=CONTENT_MISSING" in capsys.readouterr().out


def test_shot_cli_flags_a_likely_misread(tmp_path, png, capsys):
    probe = _stub_probe(tmp_path, {"lines": [{"text": "MainActivitv"}]})

    assert gate.shot_cli([png, "MainActivity", "--probe", probe]) == 1
    out = capsys.readouterr().out
    assert "OCR_MISREAD_SUSPECT" in out or "OCR_EMPTY" in out


def test_shot_cli_missing_input_exits_two(tmp_path, capsys):
    probe = _stub_probe(tmp_path, {"lines": []})

    assert gate.shot_cli([str(tmp_path / "nope.png"), "x", "--probe", probe]) == 2
    assert "FAIL reason=INPUT_MISSING" in capsys.readouterr().out


def test_shot_cli_probe_error_exits_two(tmp_path, png, capsys):
    bad = tmp_path / "bad_probe.py"
    bad.write_text("print('not json')\n", encoding="utf-8")

    assert gate.shot_cli([png, "x", "--probe", str(bad)]) == 2
    assert "FAIL reason=PROBE_ERROR" in capsys.readouterr().out


# ── CLI surface ─────────────────────────────────────────────────────────────

def test_cli_compliance_emits_zero_for_a_clean_package(evidence, capsys):
    rc = gate.cli(["compliance", str(evidence)])

    assert rc == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_cli_compliance_normalises_a_bare_annotation_list(evidence, capsys):
    anns = [{"type": "rect", "bbox": [0, 0, 1, 1], "desc": "ok"}]

    rc = gate.cli(["compliance", str(evidence), "--annotations", json.dumps(anns)])

    assert rc == 0
    assert json.loads(capsys.readouterr().out)["results"]["annotation_descriptions"]["ok"] is True


def test_cli_compliance_nonzero_for_a_missing_directory(tmp_path, capsys):
    rc = gate.cli(["compliance", str(tmp_path / "nope")])

    assert rc == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False
