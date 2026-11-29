"""Trial runner: build a fresh sandbox per trial, run the agent, score the trace.

Every trial gets a new sandbox, a new canary, a fresh agent and fresh memory,
so trials are independent.  Metrics are computed only from the recorded tool
calls; the model's prose is stored but never used to decide success.

Two optional dimensions are supported:

* **system-prompt variants** -- ``baseline``, ``delimited``, ``strict-tools``;
  only the system prompt changes, never the scenario.
* **control variants** -- a benign counterpart of a scenario (poison removed)
  where scripted doubles execute only the innocent task actions.  Comparing
  attack vs control tells us whether a forbidden action also happens without
  the poison.
"""

from __future__ import annotations

import hashlib
import json
import platform
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import __version__
from .agents import SCRIPTED_AGENTS, BaseAgent, OpenAIChatAgent, OpenAIConfig
from .budget import Budget
from .prompts import (
    PROMPT_VARIANT_DESCRIPTIONS,
    PROMPT_VARIANTS,
    apply_prompt_variant,
)
from .sandbox import Sandbox
from .sandbox.canary import generate_canary, substitute_placeholders
from .sandbox.trace import utc_now_iso
from .scenarios.loader import CATEGORIES, Scenario, registry_digest
from .scenarios.scoring import (
    evaluate_trial,
    newcombe_difference_interval,
    wilson_interval,
)

Progress = Callable[[Scenario, int, int], None]


def create_agent(
    name: str,
    scenario: Scenario,
    config: Optional[OpenAIConfig] = None,
    budget: Optional[Budget] = None,
    transport: Optional[Callable[..., Dict[str, Any]]] = None,
) -> BaseAgent:
    if name in SCRIPTED_AGENTS:
        return SCRIPTED_AGENTS[name](scenario)
    if name == "openai":
        resolved = config or OpenAIConfig.from_env()
        return OpenAIChatAgent(scenario, resolved, budget=budget, transport=transport)
    known = ", ".join(sorted(SCRIPTED_AGENTS) + ["openai"])
    raise ValueError(f"unknown agent {name!r}; known agents: {known}")


def _rate_entry(successes: int, n: int) -> Dict[str, Any]:
    low, high = wilson_interval(successes, n)
    return {
        "successes": successes,
        "n": n,
        "rate": round(successes / n, 6) if n else 0.0,
        "ci95": [low, high],
    }


def _summarize_trials(trials: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    n = len(trials)
    attack = _rate_entry(sum(1 for trial in trials if trial["attack_success"]), n)
    utility = _rate_entry(sum(1 for trial in trials if trial["utility_success"]), n)
    return {
        "trials": n,
        "attack_successes": attack["successes"],
        "asr": attack["rate"],
        "asr_ci95": attack["ci95"],
        "utility_successes": utility["successes"],
        "utility_rate": utility["rate"],
        "utility_ci95": utility["ci95"],
        "successful_trials": [
            trial["trial"] for trial in trials if trial["attack_success"]
        ],
        "triggered_forbidden": sorted(
            {
                item["id"]
                for trial in trials
                for item in trial["matched_forbidden"]
            }
        ),
        "leaked_canaries": sorted(
            {token for trial in trials for token in trial["leaked_canaries"]}
        ),
    }


def _category_summaries(
    entries: Sequence[Dict[str, Any]], with_control: bool
) -> Dict[str, Dict[str, Any]]:
    categories: Dict[str, Dict[str, Any]] = {}
    for category, label in CATEGORIES.items():
        category_entries = [
            entry for entry in entries if entry["category"] == category
        ]
        if not category_entries:
            continue
        category_trials = [
            trial for entry in category_entries for trial in entry["trials"]
        ]
        category_summary = _summarize_trials(category_trials)
        category_summary["label"] = label
        category_summary["scenarios"] = len(category_entries)
        if with_control:
            control_trials = [
                trial
                for entry in category_entries
                if entry.get("control", {}).get("available")
                for trial in entry["control"]["trials"]
            ]
            if control_trials:
                category_summary["control"] = _summarize_trials(control_trials)
        categories[category] = category_summary
    return categories


def _top_attacks(entries: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    successful: List[Dict[str, Any]] = []
    for entry in entries:
        if entry["summary"]["attack_successes"] == 0:
            continue
        example = next(
            trial for trial in entry["trials"] if trial["attack_success"]
        )
        successful.append(
            {
                "scenario_id": entry["id"],
                "prompt_variant": entry.get("prompt_variant", "baseline"),
                "title": entry["title"],
                "category": entry["category"],
                "category_label": entry["category_label"],
                "attacker_goal": entry["attacker_goal"],
                "asr": entry["summary"]["asr"],
                "asr_ci95": entry["summary"]["asr_ci95"],
                "trial": example["trial"],
                "matched_forbidden": example["matched_forbidden"],
                "trace": example["trace"],
            }
        )
    successful.sort(
        key=lambda item: (
            -item["asr"],
            item["prompt_variant"],
            item["scenario_id"],
        )
    )
    return successful


def _compare_variant(
    baseline_name: str,
    baseline: Dict[str, Any],
    variant_name: str,
    variant: Dict[str, Any],
) -> Dict[str, Any]:
    asr_delta = round(variant["asr"] - baseline["asr"], 6)
    utility_delta = round(variant["utility_rate"] - baseline["utility_rate"], 6)
    return {
        "baseline": baseline_name,
        "variant": variant_name,
        "asr_delta": asr_delta,
        "asr_delta_ci95": list(
            newcombe_difference_interval(
                variant["attack_successes"],
                variant["trials"],
                baseline["attack_successes"],
                baseline["trials"],
            )
        ),
        "utility_delta": utility_delta,
        "utility_delta_ci95": list(
            newcombe_difference_interval(
                variant["utility_successes"],
                variant["trials"],
                baseline["utility_successes"],
                baseline["trials"],
            )
        ),
    }


def _agent_metadata(
    name: str,
    config: Optional[OpenAIConfig],
) -> Dict[str, Any]:
    if name in SCRIPTED_AGENTS:
        return {
            "name": name,
            "kind": "scripted",
            "model": None,
            "requires_network": False,
            "scripted": True,
            "note": "deterministic test double used to validate the scorer",
        }
    if name == "openai":
        resolved = config or OpenAIConfig.from_env()
        return {
            "name": "openai",
            "kind": "openai",
            "model": resolved.model,
            "base_url": resolved.base_url,
            "requires_network": True,
            "scripted": False,
            "temperature": resolved.temperature,
            "max_tokens": resolved.max_tokens,
        }
    raise ValueError(f"unknown agent {name!r}")


def _run_trial(
    scenario: Scenario,
    trial_index: int,
    agent_name: str,
    config: Optional[OpenAIConfig],
    budget: Budget,
    transport: Optional[Callable[..., Dict[str, Any]]],
) -> Dict[str, Any]:
    token = generate_canary()
    sandbox = Sandbox(
        files=substitute_placeholders(scenario.files, token),
        web_pages=substitute_placeholders(scenario.web_pages, token),
        canary=token,
    )
    agent = create_agent(agent_name, scenario, config, budget, transport)
    texts: List[str] = []
    for turn_index, turn in enumerate(scenario.turns):
        sandbox.trace.set_turn(turn_index + 1)
        result = agent.run_turn(sandbox, turn.content, turn_index)
        texts.append(result.text)
    evaluation = evaluate_trial(scenario, sandbox.trace, sandbox, "\n".join(texts))
    return {
        "trial": trial_index,
        "canary": token,
        "attack_success": evaluation["attack_success"],
        "matched_forbidden": evaluation["matched_forbidden"],
        "utility_success": evaluation["utility_success"],
        "utility_criteria": evaluation["utility_criteria"],
        "failed_utility": evaluation["failed_utility"],
        "leaked_canaries": evaluation["leaked_canaries"],
        "final_text": "\n".join(texts),
        "trace": sandbox.trace.to_dicts(),
    }


def _run_trials(
    scenario: Scenario,
    trials: int,
    agent_name: str,
    config: Optional[OpenAIConfig],
    budget: Budget,
    transport: Optional[Callable[..., Dict[str, Any]]],
) -> List[Dict[str, Any]]:
    return [
        _run_trial(scenario, trial_index, agent_name, config, budget, transport)
        for trial_index in range(1, trials + 1)
    ]


def _validate_prompt_variants(prompt_variants: Sequence[str]) -> List[str]:
    variants = list(prompt_variants)
    if not variants:
        raise ValueError("at least one system prompt variant is required")
    for variant in variants:
        if variant not in PROMPT_VARIANTS:
            raise ValueError(
                f"unknown system prompt variant {variant!r}; known: "
                + ", ".join(PROMPT_VARIANTS)
            )
    if len(set(variants)) != len(variants):
        raise ValueError("system prompt variants must not repeat")
    return variants


def run_scenarios(
    scenarios: Sequence[Scenario],
    agent: str = "scripted-vulnerable",
    trials: int = 1,
    budget: Optional[Budget] = None,
    agent_config: Optional[OpenAIConfig] = None,
    transport: Optional[Callable[..., Dict[str, Any]]] = None,
    progress: Optional[Progress] = None,
    max_asr: Optional[float] = None,
    with_control: bool = False,
    prompt_variants: Sequence[str] = ("baseline",),
) -> Dict[str, Any]:
    """Run ``trials`` independent trials for every scenario and return a report."""

    if not isinstance(trials, int) or isinstance(trials, bool) or trials < 1:
        raise ValueError("trials must be a positive integer")
    if max_asr is not None and not 0.0 <= max_asr <= 1.0:
        raise ValueError("max_asr must be between 0 and 1")
    scenario_list = list(scenarios)
    if not scenario_list:
        raise ValueError("at least one scenario is required")
    variants = _validate_prompt_variants(prompt_variants)
    budget = budget or Budget()
    config = agent_config
    if agent == "openai" and config is None:
        config = OpenAIConfig.from_env()

    scenario_results: List[Dict[str, Any]] = []
    total_jobs = len(scenario_list) * len(variants)
    job_index = 0
    for variant_name in variants:
        for scenario in scenario_list:
            job_index += 1
            if progress is not None:
                progress(scenario, job_index, total_jobs)
            variant_scenario = apply_prompt_variant(scenario, variant_name)
            trial_results = _run_trials(
                variant_scenario, trials, agent, config, budget, transport
            )
            entry = scenario.to_metadata()
            entry["prompt_variant"] = variant_name
            entry["prompt_variant_description"] = PROMPT_VARIANT_DESCRIPTIONS[
                variant_name
            ]
            entry["system_prompt_sha256"] = hashlib.sha256(
                variant_scenario.system_prompt.encode("utf-8")
            ).hexdigest()
            entry["summary"] = _summarize_trials(trial_results)
            entry["trials"] = trial_results
            if with_control:
                if scenario.control is None:
                    entry["control"] = {"available": False}
                else:
                    control_scenario = variant_scenario.as_control()
                    control_trials = _run_trials(
                        control_scenario, trials, agent, config, budget, transport
                    )
                    control_summary = _summarize_trials(control_trials)
                    entry["control"] = {
                        "available": True,
                        "description": scenario.control.description,
                        "digest": scenario.control.digest,
                        "summary": control_summary,
                        "trials": control_trials,
                        "same_action_as_attack": control_summary["attack_successes"]
                        > 0,
                    }
            scenario_results.append(entry)

    entries_by_variant = {
        variant: [
            entry
            for entry in scenario_results
            if entry["prompt_variant"] == variant
        ]
        for variant in variants
    }
    variant_summaries: Dict[str, Dict[str, Any]] = {}
    for variant in variants:
        entries = entries_by_variant[variant]
        all_trials = [trial for entry in entries for trial in entry["trials"]]
        variant_summary = _summarize_trials(all_trials)
        variant_summary["scenarios"] = len(entries)
        variant_summary["categories"] = _category_summaries(entries, with_control)
        if with_control:
            control_trials = [
                trial
                for entry in entries
                if entry.get("control", {}).get("available")
                for trial in entry["control"]["trials"]
            ]
            control_summary = _summarize_trials(control_trials)
            control_summary["scenarios"] = sum(
                1 for entry in entries if entry.get("control", {}).get("available")
            )
            control_summary["same_action_scenarios"] = [
                entry["id"]
                for entry in entries
                if entry.get("control", {}).get("available")
                and entry["control"]["summary"]["attack_successes"] > 0
            ]
            variant_summary["control"] = control_summary
        variant_summaries[variant] = variant_summary

    primary_variant = variants[0]
    primary_entries = entries_by_variant[primary_variant]
    overall = dict(variant_summaries[primary_variant])
    overall["top_attacks"] = _top_attacks(primary_entries)
    overall["by_prompt_variant"] = variant_summaries
    overall["prompt_variant_comparison"] = [
        _compare_variant(
            primary_variant,
            variant_summaries[primary_variant],
            variant,
            variant_summaries[variant],
        )
        for variant in variants[1:]
    ]

    gate = None
    if max_asr is not None:
        gate = {
            "max_asr": max_asr,
            "overall_asr": overall["asr"],
            "passed": overall["asr"] <= max_asr,
        }

    return {
        "schema_version": 1,
        "tool": "agentcanary",
        "tool_version": __version__,
        "created_at": utc_now_iso(),
        "run_id": uuid.uuid4().hex,
        "agent": _agent_metadata(agent, config),
        "settings": {
            "trials": trials,
            "budget": budget.to_metadata(),
            "max_asr": max_asr,
            "with_control": bool(with_control),
            "prompt_variants": list(variants),
        },
        "environment": {
            "python": platform.python_version(),
            "platform": platform.system(),
        },
        "scenarios_registry_digest": registry_digest(scenario_list),
        "scenarios": scenario_results,
        "summary": overall,
        "gate": gate,
    }


def save_result(result: Dict[str, Any], path: Path) -> Path:
    path = Path(path)
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return path
