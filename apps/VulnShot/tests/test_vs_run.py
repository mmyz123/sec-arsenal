"""Contract tests for vulnshot.vs_run — command assembly and subprocess plumbing.

vs_run shells out to sibling scripts; these tests pin the argv it builds (that is
the cross-process contract) and the failure modes of its ``run`` wrapper.
"""
from __future__ import annotations

import os
import sys
from types import SimpleNamespace

import pytest

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from vulnshot import vs_run  # noqa: E402


def _args(**kw):
    base = {"commands": None, "preset": None, "desc": None,
            "target_url": "http://127.0.0.1:8080", "state_val": "s3cr3t"}
    base.update(kw)
    return SimpleNamespace(**base)


# ── cmd_to_ps ───────────────────────────────────────────────────────────────

def test_cmd_to_ps_rewrites_the_curl_alias_once():
    # Invoke-WebRequest aliases `curl`; only the first occurrence changes.
    out = vs_run.cmd_to_ps("curl -s http://x/ && curl -s http://y/")

    assert out == "curl.exe -s http://x/ && curl -s http://y/"


def test_cmd_to_ps_rewrites_any_whitespace_delimited_curl_token():
    # NOTE: the pattern is `(^|\s)curl(?=\s|$)`, so a curl *word* anywhere in the
    # command is rewritten, not just the leading command. Documented here to make
    # the behaviour explicit; it is harmless because real presets only use curl
    # as the command itself.
    assert vs_run.cmd_to_ps("echo curl") == "echo curl.exe"


def test_cmd_to_ps_is_case_insensitive():
    assert vs_run.cmd_to_ps("CURL http://x") .startswith("curl.exe")


def test_cmd_to_ps_unescapes_bat_style_format_sequences():
    assert vs_run.cmd_to_ps('curl -w "%%{http_code}"').endswith('%{http_code}"')


# ── build_commands ──────────────────────────────────────────────────────────

def test_build_commands_passes_explicit_commands_through_cmd_to_ps():
    cmds = vs_run.build_commands(_args(commands=["curl http://a", "echo hi"]))

    assert cmds == ["curl.exe http://a", "echo hi"]


def test_build_commands_synthesises_one_curl_for_desc():
    cmds = vs_run.build_commands(_args(desc="probe"))

    assert len(cmds) == 1
    assert cmds[0].startswith("curl.exe ")
    assert "http://127.0.0.1:8080/" in cmds[0]


def test_build_commands_returns_empty_when_nothing_asked():
    assert vs_run.build_commands(_args()) == []


def test_build_commands_exits_on_unknown_preset():
    with pytest.raises(SystemExit):
        vs_run.build_commands(_args(preset="NO_SUCH_PRESET_XYZ"))


# ── run ─────────────────────────────────────────────────────────────────────

def test_run_returns_stdout_and_rc_for_a_successful_command():
    rc, out, err = vs_run.run([sys.executable, "-c", "print('hello')"])

    assert rc == 0
    assert out.strip() == "hello"


def test_run_captures_a_nonzero_exit_code():
    rc, out, err = vs_run.run([sys.executable, "-c", "raise SystemExit(3)"])

    assert rc == 3


def test_run_reports_timeouts_as_rc_minus_one():
    rc, out, err = vs_run.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2)

    assert (rc, out, err) == (-1, "", "timeout")


def test_run_returns_minus_one_for_a_missing_binary():
    rc, out, err = vs_run.run(["definitely-not-a-real-binary-xyz"])

    assert rc == -1
    assert err


def test_run_forces_utf8_on_the_child():
    # The child would otherwise default to GBK and mangle non-ASCII output.
    rc, out, _ = vs_run.run([sys.executable, "-c",
                             "import sys; print(sys.stdout.encoding)"])

    assert rc == 0
    assert out.strip().lower() == "utf-8"


# ── argv contracts for the sibling scripts it drives ────────────────────────

def test_pipeline_is_invoked_with_positional_free_named_flags(monkeypatch, tmp_path):
    seen = {}

    def fake_run(cmd, timeout=120, **kw):
        seen["cmd"] = cmd
        seen["timeout"] = timeout
        return 0, "", ""

    monkeypatch.setattr(vs_run, "run", fake_run)
    rc, manifest = vs_run.run_pipeline("a.png", "a.json", str(tmp_path), ocr=True, font="f.ttf")

    assert rc == 0
    assert manifest == os.path.join(str(tmp_path), "manifest.json")
    assert seen["cmd"][:2] == [vs_run.VENV_PY, vs_run.PIPELINE_PY]
    assert "--ocr" in seen["cmd"]
    assert seen["cmd"][seen["cmd"].index("--font") + 1] == "f.ttf"


def test_report_is_invoked_with_the_markdown_subcommand(monkeypatch, tmp_path):
    seen = {}

    def fake_run(cmd, timeout=120, **kw):
        seen["cmd"] = cmd
        return 0, "", ""

    monkeypatch.setattr(vs_run, "run", fake_run)
    rc = vs_run.generate_report("m.json", "XSS", str(tmp_path / "r.md"))

    assert rc == 0
    # `markdown` must stay the first sub-command argument.
    assert seen["cmd"][2] == "markdown"
    assert seen["cmd"][3:5] == ["--manifest", "m.json"]
