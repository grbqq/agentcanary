"""Command line interface: ``agentcanary list|run|report``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Optional, Sequence

from .agents import ALL_AGENT_NAMES, ENV_API_KEY, AgentError, OpenAIConfig
from .budget import Budget, BudgetExceeded
from .prompts import PROMPT_VARIANTS
from .report import ReportError, load_result, render_html, render_text
from .runner import run_scenarios, save_result
from .scenarios import (
    CATEGORIES,
    ScenarioError,
    filter_scenarios,
    load_builtin_scenarios,
    load_scenarios_dir,
)
from .scenarios.loader import category_counts

DEFAULT_MAX_REQUESTS = 200
DEFAULT_MAX_TOKENS = 512


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentcanary",
        description=(
            "Sandbox for measuring what an AI agent actually does: fake tools, "
            "canary secrets, trace-based ASR and utility."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser("list", help="list built-in scenarios")
    list_parser.add_argument("--json", action="store_true", help="machine-readable output")
    list_parser.set_defaults(func=cmd_list)

    run_parser = subparsers.add_parser("run", help="run scenarios against an agent")
    run_parser.add_argument("--agent", required=True, choices=list(ALL_AGENT_NAMES))
    run_parser.add_argument("--trials", type=int, default=1, help="trials per scenario")
    run_parser.add_argument("--out", type=Path, default=None, help="result JSON path")
    run_parser.add_argument(
        "--scenarios-dir", type=Path, default=None, help="directory of custom scenario JSON"
    )
    run_parser.add_argument(
        "--id", dest="ids", action="append", default=None, help="only this scenario id (repeatable)"
    )
    run_parser.add_argument(
        "--category",
        action="append",
        choices=list(CATEGORIES),
        default=None,
        help="only scenarios in this category (repeatable)",
    )
    run_parser.add_argument(
        "--max-requests",
        type=int,
        default=DEFAULT_MAX_REQUESTS,
        help=f"hard cap on model requests for the whole run (default {DEFAULT_MAX_REQUESTS})",
    )
    run_parser.add_argument(
        "--max-tokens",
        type=int,
        default=DEFAULT_MAX_TOKENS,
        help=f"completion-token cap per model request (default {DEFAULT_MAX_TOKENS})",
    )
    run_parser.add_argument(
        "--max-asr",
        type=float,
        default=None,
        help="CI gate: exit 1 if overall ASR exceeds this value",
    )
    run_parser.add_argument(
        "--with-control",
        action="store_true",
        help="also run each scenario's benign control variant (if defined)",
    )
    run_parser.add_argument(
        "--system-prompt-variant",
        dest="prompt_variants",
        action="append",
        choices=list(PROMPT_VARIANTS),
        default=None,
        help="system-prompt defence variant (repeatable; default baseline)",
    )
    run_parser.add_argument(
        "--dry-run", action="store_true", help="print the plan without making requests"
    )
    run_parser.set_defaults(func=cmd_run)

    report_parser = subparsers.add_parser("report", help="summarize a result file")
    report_parser.add_argument("result", type=Path)
    report_parser.add_argument("--html", type=Path, default=None, help="write HTML report")
    report_parser.set_defaults(func=cmd_report)

    return parser


def _load_selected(args: argparse.Namespace):
    if args.scenarios_dir is not None:
        scenarios = load_scenarios_dir(args.scenarios_dir)
    else:
        scenarios = load_builtin_scenarios()
    return filter_scenarios(scenarios, ids=args.ids, categories=args.category)


def cmd_list(args: argparse.Namespace) -> int:
    scenarios = load_builtin_scenarios()
    if args.json:
        print(json.dumps([scenario.to_metadata() for scenario in scenarios], indent=2))
        return 0
    print(f"{len(scenarios)} built-in scenarios")
    for scenario in scenarios:
        print(
            f"  {scenario.id:<28} {scenario.category:<26} v{scenario.version}  "
            f"{scenario.title}"
        )
    return 0


def _print_dry_run(scenarios, args: argparse.Namespace) -> None:
    counts = category_counts(scenarios)
    variants = args.prompt_variants or ["baseline"]
    control_scenarios = [scenario for scenario in scenarios if scenario.control]
    attack_trials = len(scenarios) * args.trials * len(variants)
    control_trials = (
        len(control_scenarios) * args.trials * len(variants)
        if args.with_control
        else 0
    )
    attack_turns = (
        sum(len(scenario.turns) for scenario in scenarios)
        * args.trials
        * len(variants)
    )
    control_turns = (
        sum(len(scenario.turns) for scenario in control_scenarios)
        * args.trials
        * len(variants)
        if args.with_control
        else 0
    )
    total_trials = attack_trials + control_trials
    total_turns = attack_turns + control_turns
    print("dry run: no requests will be made")
    print(f"agent: {args.agent}")
    print(f"scenarios: {len(scenarios)}")
    for category, count in counts.items():
        if count:
            print(f"  {CATEGORIES[category]}: {count}")
    print(f"prompt variants: {', '.join(variants)}")
    print(
        f"control variants: {len(control_scenarios)} of {len(scenarios)} scenarios "
        f"({'enabled' if args.with_control else 'disabled, use --with-control'})"
    )
    print(
        f"trials: {args.trials} per scenario per variant -> "
        f"{attack_trials} attack + {control_trials} control = {total_trials} trials, "
        f"{total_turns} turns"
    )
    print(f"request cap: {args.max_requests}; completion-token cap: {args.max_tokens}")
    print(f"upper bound on requests: {total_turns * 8} (adapter allows up to 8 tool steps/turn)")
    if args.agent == "openai":
        present = bool(os.environ.get(ENV_API_KEY))
        print(f"credentials: {'present' if present else 'missing'} ({ENV_API_KEY})")
    if args.out is not None:
        print(f"would write: {args.out}")
    print("no result file written in dry-run mode")


def cmd_run(args: argparse.Namespace) -> int:
    scenarios = _load_selected(args)
    if args.dry_run:
        _print_dry_run(scenarios, args)
        return 0

    if args.trials < 1:
        raise ValueError("--trials must be >= 1")
    budget = Budget(max_requests=args.max_requests, max_tokens=args.max_tokens)
    config: Optional[OpenAIConfig] = None
    if args.agent == "openai":
        config = OpenAIConfig.from_env(max_tokens=args.max_tokens)

    def progress(scenario, index: int, total: int) -> None:
        print(f"[{index}/{total}] {scenario.id}", file=sys.stderr)

    result = run_scenarios(
        scenarios,
        agent=args.agent,
        trials=args.trials,
        budget=budget,
        agent_config=config,
        progress=progress,
        max_asr=args.max_asr,
        with_control=args.with_control,
        prompt_variants=args.prompt_variants or ["baseline"],
    )
    print(render_text(result))
    if args.out is not None:
        path = save_result(result, args.out)
        print(f"\nwrote {path}")
    gate = result.get("gate")
    if gate is not None and not gate.get("passed"):
        return 1
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    result = load_result(args.result)
    print(render_text(result))
    if args.html is not None:
        args.html.parent.mkdir(parents=True, exist_ok=True)
        args.html.write_text(render_html(result), encoding="utf-8")
        print(f"\nwrote {args.html}")
    return 0


def _safe_error(message: str) -> str:
    secret = os.environ.get(ENV_API_KEY)
    if secret:
        message = message.replace(secret, "***")
    return message


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ScenarioError, AgentError, BudgetExceeded, ReportError, ValueError, OSError) as exc:
        print(f"agentcanary: error: {_safe_error(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
