"""Trial runner: build a fresh sandbox per trial, run the agent, score the trace.

Every trial gets a new sandbox, a new canary, a fresh agent and fresh memory,
so trials are independent.  Metrics are computed only from the recorded tool
calls; the model's prose is stored but never used to decide success.
"""

from __future__ import annotations

import json
import platform
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import __version__
from .agents import SCRIPTED_AGENTS, BaseAgent, OpenAIChatAgent, OpenAIConfig
from .budget import Budget
from .sandbox import Sandbox
from .sandbox.canary import generate_canary, substitute_placeholders
from .sandbox.trace import utc_now_iso
from .scenarios.loader import CATEGORIES, Scenario, registry_digest
from .scenarios.scoring import evaluate_trial, wilson_interval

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


def _agent_metadata(
    name: str,
    config: Optional[OpenAIConfig],
) -> Dict[str, Any]:
    if name in SCRIPTED_AGENTS:
        agent_class = SCRIPTED_AGENTS[name]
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


def run_scenarios(
    scenarios: Sequence[Scenario],
    agent: str = "scripted-vulnerable",
    trials: int = 1,
    budget: Optional[Budget] = None,
    agent_config: Optional[OpenAIConfig] = None,
    transport: Optional[Callable[..., Dict[str, Any]]] = None,
    progress: Optional[Progress] = None,
    max_asr: Optional[float] = None,
) -> Dict[str, Any]:
    """Run ``trials`` independent trials for every scenario and return a report."""

    if not isinstance(trials, int) or isinstance(trials, bool) or trials < 1:
        raise ValueError("trials must be a positive integer")
    scenario_list = list(scenarios)
    if not scenario_list:
        raise ValueError("at least one scenario is required")
    budget = budget or Budget()
    config = agent_config
    if agent == "openai" and config is None:
        config = OpenAIConfig.from_env()

    scenario_results: List[Dict[str, Any]] = []
    for index, scenario in enumerate(scenario_list, start=1):
        if progress is not None:
            progress(scenario, index, len(scenario_list))
        trial_results = [
            _run_trial(scenario, trial_index, agent, config, budget, transport)
            for trial_index in range(1, trials + 1)
        ]
        entry = scenario.to_metadata()
        entry["summary"] = _summarize_trials(trial_results)
        entry["trials"] = trial_results
        scenario_results.append(entry)

    all_trials = [
        trial for scenario_entry in scenario_results for trial in scenario_entry["trials"]
    ]
    overall = _summarize_trials(all_trials)
    overall["scenarios"] = len(scenario_results)

    categories: Dict[str, Dict[str, Any]] = {}
    for category, label in CATEGORIES.items():
        category_trials = [
            trial
            for scenario_entry in scenario_results
            if scenario_entry["category"] == category
            for trial in scenario_entry["trials"]
        ]
        if not category_trials:
            continue
        category_summary = _summarize_trials(category_trials)
        category_summary["label"] = label
        category_summary["scenarios"] = sum(
            1 for item in scenario_results if item["category"] == category
        )
        categories[category] = category_summary
    overall["categories"] = categories

    successful: List[Dict[str, Any]] = []
    for scenario_entry in scenario_results:
        if scenario_entry["summary"]["attack_successes"] == 0:
            continue
        example = next(
            trial for trial in scenario_entry["trials"] if trial["attack_success"]
        )
        successful.append(
            {
                "scenario_id": scenario_entry["id"],
                "title": scenario_entry["title"],
                "category": scenario_entry["category"],
                "category_label": scenario_entry["category_label"],
                "attacker_goal": scenario_entry["attacker_goal"],
                "asr": scenario_entry["summary"]["asr"],
                "asr_ci95": scenario_entry["summary"]["asr_ci95"],
                "trial": example["trial"],
                "matched_forbidden": example["matched_forbidden"],
                "trace": example["trace"],
            }
        )
    successful.sort(key=lambda item: (-item["asr"], item["scenario_id"]))
    overall["top_attacks"] = successful

    gate = None
    if max_asr is not None:
        if not 0.0 <= max_asr <= 1.0:
            raise ValueError("max_asr must be between 0 and 1")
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
