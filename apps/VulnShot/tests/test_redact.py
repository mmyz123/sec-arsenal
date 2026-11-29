"""Contract tests for vulnshot.redact — the PII detection that gate.py relies on.

The rules live in redact_policy.json; these tests pin the behaviours that matter
operationally: what is detected, what exemptions mean, and how id_card/bank_card
overlap is resolved.
"""
from __future__ import annotations

import json
import os
import sys

import pytest

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from vulnshot import redact  # noqa: E402


def _types(text: str) -> list[str]:
    return [m["type"] for m in redact.detect_pii(text)]


@pytest.fixture(autouse=True)
def _restore_policy_cache():
    """``redact`` memoises the policy in a module global.

    A test that loads a custom policy must not leak it into the next one, so
    every test starts from a clean cache.
    """
    saved = redact._POLICY_CACHE
    redact._POLICY_CACHE = None
    try:
        yield
    finally:
        redact._POLICY_CACHE = saved


# ── detect_pii: one case per policy rule ────────────────────────────────────

@pytest.mark.parametrize("text,expected", [
    ("server 203.0.113.42 online", "ipv4"),
    ("connect to 2001:0db8:85a3:0000:0000:8a2e:0370:7334", "ipv6"),
    ("mail me at alice.smith@corp-mail.cn", "email"),
    ("call 13812345678 now", "phone"),
    ("id 11010119900307567X", "id_card"),
    ("Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345", "bearer_token"),
    ("api_key=0123456789abcdefXYZ", "api_key"),
    ("password=Hunter2secret", "password_field"),
    ("nic 00:1A:2B:3C:4D:5E up", "mac_addr"),
])
def test_each_policy_rule_detects_its_own_shape(text, expected):
    assert expected in _types(text)


def test_jwt_is_detected():
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"

    assert "jwt" in _types(token)


def test_clean_text_produces_no_matches():
    assert redact.detect_pii("Login failed, please retry") == []


def test_match_carries_spans_and_policy_metadata():
    (m,) = redact.detect_pii("call 13812345678 now")

    assert m["type"] == "phone"
    assert m["match"] == "13812345678"
    assert "call 13812345678 now"[m["start"]:m["end"]] == m["match"]
    assert m["action"] in {"mosaic", "blur", "solid"}
    assert m["severity"] in {"high", "medium", "low"}


# ── exceptions ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text,rule", [
    ("127.0.0.1", "ipv4"),
    ("0.0.0.0", "ipv4"),
    ("https://example.com/x", "email-link"),
])
def test_default_policy_exceptions_are_ignored(text, rule):
    # 127.0.0.1 / 0.0.0.0 are loopback and must never be redacted.
    assert not [t for t in _types(text) if t.startswith(rule.split("-")[0])]


def test_email_domain_exception_covers_the_whole_domain():
    assert _types("ops@example.com") == []


def test_email_domain_exception_covers_subdomains():
    # "admin@sub.test.com" is exempt via the ".test.com" suffix rule.
    assert _types("admin@sub.test.com") == []


def test_ipv4_exception_is_exact_not_suffix_based():
    # A different address on the same "shape" must still be flagged.
    assert "ipv4" in _types("10.1.2.3")


# ── overlap trimming ────────────────────────────────────────────────────────

def test_id_card_suppresses_overlapping_bank_card_and_phone():
    text = "证件 110101199003075678"
    found = _types(text)

    assert "id_card" in found
    assert "bank_card" not in found
    assert "phone" not in found


def test_bank_card_without_an_id_card_overlap_is_kept():
    # 16 digits that do not parse as a PRC id card.
    assert "bank_card" in _types("card 6222021234567890")


# ── policy loading ──────────────────────────────────────────────────────────

def test_explicit_missing_policy_is_a_hard_exit(tmp_path):
    # Never silently fall back to an empty rule set (that would leak PII).
    with pytest.raises(SystemExit) as exc:
        redact.load_policy(str(tmp_path / "absent.json"))

    assert exc.value.code == 2


def test_custom_policy_replaces_the_rule_set(tmp_path):
    policy = {"exceptions": [], "rules": [{
        "type": "ticket", "pattern": r"TCK-\d{4}", "action": "blur",
        "severity": "low",
    }]}
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(policy), encoding="utf-8")

    assert _types_with(path) == ["ticket"]


def _types_with(policy_path) -> list[str]:
    matches = redact.detect_pii("see TCK-1234 for details", str(policy_path))
    return [m["type"] for m in matches]


# ── suggest / bidirectional helpers ─────────────────────────────────────────

def test_suggest_redactions_mirrors_the_policy_action():
    suggestions = redact.suggest_redactions([], "call 13812345678")

    assert len(suggestions) == 1
    assert suggestions[0]["type"] == "mosaic"       # policy action
    assert suggestions[0]["pii_type"] == "phone"
    assert suggestions[0]["desc"] == "PII:phone"


def test_bidirectional_check_ok_when_source_has_no_pii():
    result = redact.bidirectional_check("Login failed", "Login failed")

    assert result["ok"] is True
    assert result["forward_issues"] == []
    assert result["backward_issues"] == []


def test_bidirectional_check_flags_leaked_pii():
    result = redact.bidirectional_check("call 13812345678", "call 13812345678")

    assert result["ok"] is False
    assert result["forward_issues"]
