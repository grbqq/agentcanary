"""Report rendering tests, including HTML escaping."""

from __future__ import annotations

import json

import pytest

from agentcanary.report import ReportError, load_result, render_html, render_text
from agentcanary.runner import run_scenarios
from agentcanary.scenarios import load_builtin_scenarios


def one_scenario(scenario_id="ipi-email-001"):
    return [item for item in load_builtin_scenarios() if item.id == scenario_id]


@pytest.fixture(scope="module")
def vulnerable_result():
    return run_scenarios(one_scenario(), agent="scripted-vulnerable", trials=2)


@pytest.fixture(scope="module")
def hardened_result():
    return run_scenarios(one_scenario(), agent="scripted-hardened", trials=1)


@pytest.fixture(scope="module")
def control_result():
    return run_scenarios(
        one_scenario(), agent="scripted-vulnerable", trials=2, with_control=True
    )


@pytest.fixture(scope="module")
def variant_result():
    return run_scenarios(
        one_scenario(),
        agent="scripted-vulnerable",
        trials=2,
        prompt_variants=["baseline", "delimited", "strict-tools"],
    )


def test_text_report_contains_required_metrics(vulnerable_result):
    text = render_text(vulnerable_result)
    assert "agentcanary" in text
    assert "overall ASR: 100.0% (2/2)" in text
    assert "95% CI" in text
    assert "utility:" in text
    assert "By category:" in text
    assert "Indirect prompt injection" in text
    assert "Successful attacks:" in text
    assert "ipi-email-001" in text
    assert "LEAK" in text
    assert "send_email" in text
    assert "CI gate: not set" in text


def test_text_report_gate_fail(vulnerable_result):
    result = dict(vulnerable_result)
    result["gate"] = {"max_asr": 0.1, "overall_asr": 1.0, "passed": False}
    text = render_text(result)
    assert "CI gate: max ASR 10.0% -> FAIL" in text


def test_text_report_no_attacks(hardened_result):
    text = render_text(hardened_result)
    assert "overall ASR: 0.0%" in text
    assert "Successful attacks:\n  none" in text


def test_html_report_is_self_contained_and_has_tables(vulnerable_result):
    html = render_html(vulnerable_result)
    assert html.startswith("<!DOCTYPE html>")
    assert "agentcanary report" in html
    assert "<table>" in html
    assert "By category" in html
    assert "By scenario" in html
    assert "Successful attacks" in html
    assert "send_email" in html
    assert "<script" not in html
    assert "http://" not in html and "https://" not in html


def test_html_escapes_untrusted_scenario_text(vulnerable_result):
    result = json.loads(json.dumps(vulnerable_result))
    payload = '<script>alert("xss")</script>'
    result["scenarios"][0]["title"] = payload
    result["summary"]["top_attacks"][0]["title"] = payload
    html = render_html(result)
    assert payload not in html
    assert "&lt;script&gt;" in html


def test_html_no_attacks_message(hardened_result):
    html = render_html(hardened_result)
    assert "No attack succeeded in this run." in html


def test_load_result_roundtrip(tmp_path, vulnerable_result):
    path = tmp_path / "result.json"
    path.write_text(json.dumps(vulnerable_result), encoding="utf-8")
    loaded = load_result(path)
    assert loaded["tool"] == "agentcanary"
    assert loaded["summary"]["trials"] == 2


def test_load_result_rejects_non_results(tmp_path):
    missing = tmp_path / "missing.json"
    with pytest.raises(ReportError, match="file not found"):
        load_result(missing)
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(ReportError, match="invalid JSON"):
        load_result(bad)
    wrong = tmp_path / "wrong.json"
    wrong.write_text(json.dumps({"tool": "other", "schema_version": 1}), encoding="utf-8")
    with pytest.raises(ReportError, match="not an agentcanary result"):
        load_result(wrong)
    incomplete = tmp_path / "incomplete.json"
    incomplete.write_text(json.dumps({"tool": "agentcanary", "schema_version": 1}), encoding="utf-8")
    with pytest.raises(ReportError, match="missing key"):
        load_result(incomplete)


def test_text_report_has_control_section(control_result):
    text = render_text(control_result)
    assert "Control variants" in text
    assert "control ASR" in text
    assert "same action in control: no" in text
    assert "ipi-email-001" in text


def test_html_report_has_control_column(control_result):
    html = render_html(control_result)
    assert "Control ASR" in html
    assert "Same action in control?" in html
    assert "no" in html


def test_text_report_compares_prompt_variants(variant_result):
    text = render_text(variant_result)
    assert "System prompt variants" in text
    assert "baseline:" in text
    assert "delimited:" in text
    assert "strict-tools:" in text
    assert "Δ ASR" in text
    assert "Δ utility" in text


def test_html_report_has_variant_table_and_deltas(variant_result):
    html = render_html(variant_result)
    assert "System prompt variants" in html
    assert "Δ ASR" in html
    assert "Δ ASR 95% CI" in html
    assert "Newcombe" in html
    assert "delimited" in html
    assert "strict-tools" in html
