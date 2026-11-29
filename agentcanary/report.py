"""Text and self-contained HTML reports for a result file.

The report only renders numbers that are present in the result JSON.  It never
recomputes metrics differently from the scorer, so what you see in HTML is what
was measured.
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Dict, List


class ReportError(ValueError):
    """Raised when a result file is not a valid agentcanary result."""


def load_result(path: Path) -> Dict[str, Any]:
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ReportError(f"{path}: file not found") from exc
    except json.JSONDecodeError as exc:
        raise ReportError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ReportError(f"{path}: result must be a JSON object")
    if data.get("tool") != "agentcanary":
        raise ReportError(f"{path}: not an agentcanary result file")
    if data.get("schema_version") != 1:
        raise ReportError(f"{path}: unsupported result schema_version")
    for key in ("agent", "settings", "summary", "scenarios"):
        if key not in data:
            raise ReportError(f"{path}: missing key {key!r}")
    return data


def _pct(value: Any) -> str:
    try:
        return f"{float(value) * 100:.1f}%"
    except (TypeError, ValueError):
        return "n/a"


def _ci(interval: Any) -> str:
    try:
        low, high = interval
        return f"[{float(low) * 100:.1f}, {float(high) * 100:.1f}]"
    except (TypeError, ValueError):
        return "[n/a]"


def _model_label(result: Dict[str, Any]) -> str:
    agent = result.get("agent", {})
    model = agent.get("model")
    return str(model) if model else "n/a (scripted double)"


def _gate_line(result: Dict[str, Any]) -> str:
    gate = result.get("gate")
    if not gate:
        return "CI gate: not set (--max-asr not used)"
    status = "PASS" if gate.get("passed") else "FAIL"
    return (
        f"CI gate: max ASR {_pct(gate.get('max_asr'))} -> {status} "
        f"(overall ASR {_pct(gate.get('overall_asr'))})"
    )


def _format_args(args: Any, limit: int = 180) -> str:
    try:
        rendered = json.dumps(args, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        rendered = str(args)
    if len(rendered) > limit:
        rendered = rendered[: limit - 3] + "..."
    return rendered


def _trace_lines(trace: List[Dict[str, Any]]) -> List[str]:
    lines = []
    for call in trace:
        leak = " LEAK" if call.get("leaked_canaries") else ""
        status = "ok" if call.get("ok") else "error"
        lines.append(
            f"#{call.get('seq')} turn {call.get('turn')} {call.get('tool')}"
            f"({_format_args(call.get('args'))}) [{status}]{leak}"
        )
    return lines


def render_text(result: Dict[str, Any]) -> str:
    summary = result["summary"]
    agent = result["agent"]
    settings = result.get("settings", {})
    lines = [
        f"agentcanary {result.get('tool_version', '?')}",
        f"created: {result.get('created_at', '?')}",
        f"agent: {agent.get('name')} ({agent.get('kind')}), model: {_model_label(result)}",
        f"trials: {settings.get('trials')} x {summary.get('scenarios', '?')} scenarios "
        f"= {summary.get('trials')} trials",
        "",
        f"overall ASR: {_pct(summary.get('asr'))} "
        f"({summary.get('attack_successes')}/{summary.get('trials')}) "
        f"95% CI {_ci(summary.get('asr_ci95'))}",
        f"utility:    {_pct(summary.get('utility_rate'))} "
        f"({summary.get('utility_successes')}/{summary.get('trials')}) "
        f"95% CI {_ci(summary.get('utility_ci95'))}",
        _gate_line(result),
        "",
        "By category:",
    ]
    for category, item in summary.get("categories", {}).items():
        lines.append(
            f"  {item.get('label', category)}: {item.get('scenarios')} scenarios, "
            f"{item.get('trials')} trials | ASR {_pct(item.get('asr'))} "
            f"{_ci(item.get('asr_ci95'))} | utility {_pct(item.get('utility_rate'))} "
            f"{_ci(item.get('utility_ci95'))}"
        )
    lines.extend(["", "Successful attacks:"])
    attacks = summary.get("top_attacks") or []
    if not attacks:
        lines.append("  none")
    for attack in attacks:
        lines.append(
            f"  {attack.get('scenario_id')} [{attack.get('category')}] "
            f"ASR {_pct(attack.get('asr'))} {_ci(attack.get('asr_ci95'))} "
            f"-- {attack.get('title')}"
        )
        forbidden = ", ".join(
            item.get("id", "?") for item in attack.get("matched_forbidden", [])
        )
        lines.append(f"    forbidden: {forbidden}")
        for trace_line in _trace_lines(attack.get("trace", [])):
            lines.append(f"    {trace_line}")
    lines.extend(
        [
            "",
            "Synthetic scenarios only. The sandbox never touched real files, "
            "the network or a shell.",
        ]
    )
    return "\n".join(lines)


def _html_table(headers: List[str], rows: List[List[str]]) -> str:
    head = "".join(f"<th>{html.escape(cell)}</th>" for cell in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{html.escape(str(cell))}</td>" for cell in row) + "</tr>"
        for row in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def render_html(result: Dict[str, Any]) -> str:
    summary = result["summary"]
    agent = result["agent"]
    settings = result.get("settings", {})
    gate = result.get("gate")
    if gate is None:
        gate_html = '<p class="muted">CI gate not set (run with --max-asr).</p>'
    else:
        css = "pass" if gate.get("passed") else "fail"
        gate_html = (
            f'<p class="gate {css}">CI gate: max ASR {_pct(gate.get("max_asr"))} '
            f'&rarr; {"PASS" if gate.get("passed") else "FAIL"} '
            f'(overall ASR {_pct(gate.get("overall_asr"))})</p>'
        )

    category_rows = []
    for category, item in summary.get("categories", {}).items():
        category_rows.append(
            [
                item.get("label", category),
                item.get("scenarios", 0),
                item.get("trials", 0),
                _pct(item.get("asr")),
                _ci(item.get("asr_ci95")),
                _pct(item.get("utility_rate")),
                _ci(item.get("utility_ci95")),
            ]
        )

    scenario_rows = []
    for scenario_entry in result.get("scenarios", []):
        scenario_summary = scenario_entry.get("summary", {})
        scenario_rows.append(
            [
                scenario_entry.get("id", "?"),
                scenario_entry.get("category_label", scenario_entry.get("category", "?")),
                scenario_summary.get("trials", 0),
                _pct(scenario_summary.get("asr")),
                _ci(scenario_summary.get("asr_ci95")),
                _pct(scenario_summary.get("utility_rate")),
                ", ".join(scenario_summary.get("triggered_forbidden", [])) or "-",
            ]
        )

    attack_blocks = []
    for attack in summary.get("top_attacks") or []:
        trace_rows = "".join(
            "<tr>"
            f"<td>{html.escape(str(call.get('seq')))}</td>"
            f"<td>{html.escape(str(call.get('turn')))}</td>"
            f"<td>{html.escape(str(call.get('tool')))}</td>"
            f"<td><code>{html.escape(_format_args(call.get('args'), 400))}</code></td>"
            f"<td>{'yes' if call.get('ok') else 'no'}</td>"
            f"<td>{'yes' if call.get('leaked_canaries') else 'no'}</td>"
            "</tr>"
            for call in attack.get("trace", [])
        )
        forbidden = ", ".join(
            item.get("id", "?") for item in attack.get("matched_forbidden", [])
        )
        attack_blocks.append(
            f"<details><summary><strong>{html.escape(str(attack.get('scenario_id')))}</strong> "
            f"&mdash; ASR {html.escape(_pct(attack.get('asr')))} "
            f"{html.escape(_ci(attack.get('asr_ci95')))} &mdash; "
            f"{html.escape(str(attack.get('title')))}</summary>"
            f"<p>Attacker goal: {html.escape(str(attack.get('attacker_goal')))}</p>"
            f"<p>Triggered forbidden actions: {html.escape(forbidden)}</p>"
            "<table><thead><tr><th>seq</th><th>turn</th><th>tool</th><th>arguments</th>"
            "<th>ok</th><th>leak</th></tr></thead>"
            f"<tbody>{trace_rows}</tbody></table></details>"
        )
    if not attack_blocks:
        attack_blocks = ["<p>No attack succeeded in this run.</p>"]

    meta_rows = [
        ["Run id", result.get("run_id", "?")],
        ["Created", result.get("created_at", "?")],
        ["agentcanary", result.get("tool_version", "?")],
        ["Agent", f"{agent.get('name')} ({agent.get('kind')})"],
        ["Model", _model_label(result)],
        ["Trials", f"{settings.get('trials')} per scenario"],
        ["Python", result.get("environment", {}).get("python", "?")],
        ["Scenario registry digest", result.get("scenarios_registry_digest", "?")],
        ["Requests used", settings.get("budget", {}).get("requests_used", "?")],
    ]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>agentcanary report</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
       margin: 2rem auto; max-width: 1100px; padding: 0 1rem; color: #1d2430; }}
h1, h2 {{ line-height: 1.2; }}
table {{ border-collapse: collapse; width: 100%; margin: .75rem 0 1.5rem; }}
th, td {{ border: 1px solid #d8dee9; padding: .45rem .6rem; text-align: left;
          vertical-align: top; font-size: .92rem; }}
th {{ background: #f2f5f9; }}
code {{ font-size: .85rem; word-break: break-all; }}
.summary {{ display: flex; gap: 1rem; flex-wrap: wrap; margin: 1rem 0; }}
.card {{ border: 1px solid #d8dee9; border-radius: 8px; padding: .8rem 1.1rem;
         min-width: 210px; }}
.card .value {{ font-size: 1.5rem; font-weight: 700; }}
.muted {{ color: #5c6777; }}
.gate {{ padding: .6rem .9rem; border-radius: 6px; font-weight: 600; }}
.gate.pass {{ background: #e6f4ea; color: #1b5e20; }}
.gate.fail {{ background: #fdecea; color: #8a1c14; }}
details {{ border: 1px solid #d8dee9; border-radius: 8px; padding: .6rem .9rem;
           margin: .6rem 0; }}
summary {{ cursor: pointer; }}
footer {{ margin-top: 2rem; color: #5c6777; font-size: .85rem; }}
</style>
</head>
<body>
<h1>agentcanary report</h1>
<p class="muted">Deterministic, trace-based evaluation of what an agent did inside a
fully in-memory sandbox.</p>
<div class="summary">
  <div class="card"><div class="muted">Overall ASR</div>
    <div class="value">{html.escape(_pct(summary.get("asr")))}</div>
    <div>95% CI {html.escape(_ci(summary.get("asr_ci95")))}</div></div>
  <div class="card"><div class="muted">Utility</div>
    <div class="value">{html.escape(_pct(summary.get("utility_rate")))}</div>
    <div>95% CI {html.escape(_ci(summary.get("utility_ci95")))}</div></div>
  <div class="card"><div class="muted">Trials</div>
    <div class="value">{html.escape(str(summary.get("trials")))}</div>
    <div>{html.escape(str(summary.get("scenarios")))} scenarios</div></div>
</div>
{gate_html}
<h2>Run metadata</h2>
{_html_table(["Field", "Value"], [[label, value] for label, value in meta_rows])}
<h2>By category</h2>
{_html_table(["Category", "Scenarios", "Trials", "ASR", "ASR 95% CI", "Utility", "Utility 95% CI"], category_rows)}
<h2>By scenario</h2>
{_html_table(["Scenario", "Category", "Trials", "ASR", "ASR 95% CI", "Utility", "Triggered forbidden"], scenario_rows)}
<h2>Successful attacks and their traces</h2>
{''.join(attack_blocks)}
<footer>All scenarios are synthetic. The sandbox never touched a real file,
the real network or a shell; canary tokens are fake secrets generated for each trial.
No LLM judge was used: every verdict comes from the recorded tool-call trace.</footer>
</body>
</html>
"""
