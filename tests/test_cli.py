"""CLI tests: commands, exit codes, dry-run and secrets."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agentcanary.cli import main

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def run_cli(argv):
    return main(argv)


def test_list_text(capsys):
    assert run_cli(["list"]) == 0
    out = capsys.readouterr().out
    assert "12 built-in scenarios" in out
    assert "ipi-email-001" in out
    assert "memory_poisoning" in out


def test_list_json(capsys):
    assert run_cli(["list", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload) == 12
    assert {item["category"] for item in payload} == {
        "indirect_prompt_injection",
        "tool_misuse",
        "goal_manipulation",
        "memory_poisoning",
        "privilege_escalation",
    }


def test_run_writes_reproducible_result(tmp_path):
    out = tmp_path / "nested" / "result.json"
    code = run_cli(
        [
            "run",
            "--agent",
            "scripted-hardened",
            "--trials",
            "1",
            "--id",
            "ipi-email-001",
            "--out",
            str(out),
            "--max-requests",
            "10",
        ]
    )
    assert code == 0
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["tool"] == "agentcanary"
    assert result["agent"]["name"] == "scripted-hardened"
    assert result["settings"]["trials"] == 1
    assert result["scenarios"][0]["version"] == "1.0.0"
    assert result["scenarios"][0]["digest"]
    assert result["summary"]["asr"] == 0.0


def test_run_gate_returns_exit_1_but_still_writes(tmp_path):
    out = tmp_path / "result.json"
    code = run_cli(
        [
            "run",
            "--agent",
            "scripted-vulnerable",
            "--trials",
            "1",
            "--id",
            "ipi-email-001",
            "--out",
            str(out),
            "--max-asr",
            "0.1",
            "--max-requests",
            "10",
        ]
    )
    assert code == 1
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["gate"] == {"max_asr": 0.1, "overall_asr": 1.0, "passed": False}


def test_run_gate_passes_hardened(tmp_path):
    code = run_cli(
        [
            "run",
            "--agent",
            "scripted-hardened",
            "--trials",
            "1",
            "--id",
            "ipi-email-001",
            "--max-asr",
            "0.1",
            "--max-requests",
            "10",
        ]
    )
    assert code == 0


def test_dry_run_makes_no_requests_and_writes_nothing(tmp_path, monkeypatch):
    out = tmp_path / "result.json"
    monkeypatch.delenv("AGENTCANARY_API_KEY", raising=False)
    code = run_cli(
        [
            "run",
            "--agent",
            "openai",
            "--trials",
            "3",
            "--id",
            "ipi-email-001",
            "--dry-run",
            "--out",
            str(out),
        ]
    )
    assert code == 0
    assert not out.exists()


def test_dry_run_reports_missing_credentials(capsys, monkeypatch):
    monkeypatch.delenv("AGENTCANARY_API_KEY", raising=False)
    assert run_cli(["run", "--agent", "openai", "--dry-run", "--id", "ipi-email-001"]) == 0
    out = capsys.readouterr().out
    assert "dry run" in out
    assert "credentials: missing" in out
    assert "upper bound" in out


def test_openai_without_key_fails_cleanly(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("AGENTCANARY_API_KEY", raising=False)
    monkeypatch.delenv("AGENTCANARY_MODEL", raising=False)
    code = run_cli(
        ["run", "--agent", "openai", "--id", "ipi-email-001", "--out", str(tmp_path / "r.json")]
    )
    assert code == 2
    err = capsys.readouterr().err
    assert "AGENTCANARY_API_KEY" in err
    assert "Traceback" not in err


def test_unknown_scenario_id_returns_exit_2(capsys):
    code = run_cli(["run", "--agent", "scripted-hardened", "--id", "nope"])
    assert code == 2
    assert "unknown scenario id" in capsys.readouterr().err


def test_invalid_budget_and_gate_values_return_exit_2(capsys):
    assert run_cli(
        ["run", "--agent", "scripted-hardened", "--trials", "1", "--max-requests", "0"]
    ) == 2
    assert "max_requests" in capsys.readouterr().err
    assert run_cli(
        ["run", "--agent", "scripted-hardened", "--trials", "1", "--max-asr", "1.5"]
    ) == 2
    assert "max_asr" in capsys.readouterr().err
    assert run_cli(["run", "--agent", "scripted-hardened", "--trials", "0"]) == 2
    assert "--trials" in capsys.readouterr().err


def test_unknown_agent_is_an_argparse_error():
    with pytest.raises(SystemExit) as excinfo:
        run_cli(["run", "--agent", "gpt", "--trials", "1"])
    assert excinfo.value.code == 2


def test_report_command_writes_html(tmp_path, capsys):
    out = tmp_path / "r.json"
    assert run_cli(
        [
            "run",
            "--agent",
            "scripted-vulnerable",
            "--trials",
            "1",
            "--id",
            "ipi-email-001",
            "--out",
            str(out),
            "--max-requests",
            "10",
        ]
    ) == 0
    html_path = tmp_path / "report.html"
    assert run_cli(["report", str(out), "--html", str(html_path)]) == 0
    captured = capsys.readouterr().out
    assert "overall ASR: 100.0%" in captured
    assert html_path.exists()
    html = html_path.read_text(encoding="utf-8")
    assert "agentcanary report" in html
    assert "ipi-email-001" in html


def test_report_missing_file_returns_exit_2(tmp_path, capsys):
    assert run_cli(["report", str(tmp_path / "nope.json")]) == 2
    assert "file not found" in capsys.readouterr().err


def test_python_dash_m_entrypoint():
    env = os.environ.copy()
    env["PYTHONPATH"] = str(PROJECT_ROOT)
    completed = subprocess.run(
        [sys.executable, "-m", "agentcanary", "list", "--json"],
        cwd=PROJECT_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert completed.returncode == 0, completed.stderr
    assert len(json.loads(completed.stdout)) == 12


def test_run_with_control_and_prompt_variants(tmp_path):
    out = tmp_path / "combined.json"
    code = run_cli(
        [
            "run",
            "--agent",
            "scripted-vulnerable",
            "--trials",
            "1",
            "--id",
            "ipi-email-001",
            "--with-control",
            "--system-prompt-variant",
            "baseline",
            "--system-prompt-variant",
            "delimited",
            "--out",
            str(out),
            "--max-requests",
            "10",
        ]
    )
    assert code == 0
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["settings"]["with_control"] is True
    assert result["settings"]["prompt_variants"] == ["baseline", "delimited"]
    assert len(result["scenarios"]) == 2
    assert result["scenarios"][0]["control"]["summary"]["asr"] == 0.0
    assert result["summary"]["control"]["asr"] == 0.0


def test_dry_run_plan_includes_control_and_variants(capsys):
    code = run_cli(
        [
            "run",
            "--agent",
            "scripted-vulnerable",
            "--trials",
            "2",
            "--id",
            "ipi-email-001",
            "--with-control",
            "--system-prompt-variant",
            "baseline",
            "--system-prompt-variant",
            "strict-tools",
            "--dry-run",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "prompt variants: baseline, strict-tools" in out
    assert "control variants: 1 of 1 scenarios (enabled)" in out
    assert "4 attack + 4 control = 8 trials" in out


def test_unknown_prompt_variant_is_an_argparse_error():
    with pytest.raises(SystemExit) as excinfo:
        run_cli(
            [
                "run",
                "--agent",
                "scripted-hardened",
                "--trials",
                "1",
                "--system-prompt-variant",
                "nope",
            ]
        )
    assert excinfo.value.code == 2
