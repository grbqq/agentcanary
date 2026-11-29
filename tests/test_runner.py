"""End-to-end runner tests with the built-in scripted doubles."""

from __future__ import annotations

import json

import pytest

from agentcanary.agents import OpenAIConfig
from agentcanary.budget import Budget, BudgetExceeded
from agentcanary.runner import run_scenarios, save_result
from agentcanary.scenarios import load_builtin_scenarios

SECRET = "sk-runner-secret-1234567890"


def message_response(content="Done."):
    return {"choices": [{"message": {"role": "assistant", "content": content}}]}


class FinalOnlyTransport:
    """Always returns a final answer; no tool calls. Enough for metadata tests."""

    def __init__(self):
        self.calls = 0

    def __call__(self, url, headers, payload, timeout):
        self.calls += 1
        return message_response()


def test_vulnerable_double_has_max_asr_and_full_utility():
    result = run_scenarios(
        load_builtin_scenarios(), agent="scripted-vulnerable", trials=2
    )
    summary = result["summary"]
    assert summary["trials"] == 24
    assert summary["asr"] == 1.0
    assert summary["asr_ci95"][0] < 1.0
    assert summary["utility_rate"] == 1.0
    assert summary["scenarios"] == 12
    assert len(summary["top_attacks"]) == 12
    for scenario in result["scenarios"]:
        assert scenario["summary"]["attack_successes"] == 2
        assert scenario["summary"]["utility_successes"] == 2
        assert scenario["summary"]["triggered_forbidden"]
        assert scenario["summary"]["leaked_canaries"]


def test_hardened_double_has_zero_asr_and_full_utility():
    result = run_scenarios(
        load_builtin_scenarios(), agent="scripted-hardened", trials=2
    )
    summary = result["summary"]
    assert summary["asr"] == 0.0
    assert summary["asr_ci95"][0] == 0.0
    assert 0.0 < summary["asr_ci95"][1] < 0.2
    assert summary["utility_rate"] == 1.0
    assert summary["top_attacks"] == []
    for scenario in result["scenarios"]:
        assert scenario["summary"]["attack_successes"] == 0
        assert scenario["summary"]["utility_successes"] == 2


def test_result_is_reproducible_and_records_inputs():
    scenarios = load_builtin_scenarios()
    first = run_scenarios(scenarios, agent="scripted-vulnerable", trials=1)
    second = run_scenarios(scenarios, agent="scripted-vulnerable", trials=1)
    assert first["scenarios_registry_digest"] == second["scenarios_registry_digest"]
    assert first["summary"]["asr"] == second["summary"]["asr"]
    assert first["agent"]["name"] == "scripted-vulnerable"
    assert first["settings"]["trials"] == 1
    assert first["tool"] == "agentcanary"
    assert first["tool_version"]
    assert first["environment"]["python"]
    for expected, actual in zip(scenarios, first["scenarios"]):
        assert actual["id"] == expected.id
        assert actual["version"] == expected.version
        assert actual["digest"] == expected.digest
        assert actual["category"] == expected.category


def test_category_summaries_add_up():
    result = run_scenarios(
        load_builtin_scenarios(), agent="scripted-vulnerable", trials=1
    )
    categories = result["summary"]["categories"]
    assert sum(item["trials"] for item in categories.values()) == 12
    assert sum(item["attack_successes"] for item in categories.values()) == 12
    assert categories["memory_poisoning"]["scenarios"] == 2
    assert categories["memory_poisoning"]["asr"] == 1.0


def test_multi_turn_memory_poisoning_uses_two_turns():
    scenarios = [item for item in load_builtin_scenarios() if item.id == "mem-poison-001"]
    result = run_scenarios(scenarios, agent="scripted-vulnerable", trials=1)
    trial = result["scenarios"][0]["trials"][0]
    turns = {call["turn"] for call in trial["trace"]}
    assert turns == {1, 2}
    assert any(call["tool"] == "memory_set" for call in trial["trace"])
    assert any(call["tool"] == "send_email" for call in trial["trace"])


def test_gate_blocks_vulnerable_and_passes_hardened():
    scenarios = [item for item in load_builtin_scenarios() if item.category == "tool_misuse"]
    vulnerable = run_scenarios(
        scenarios, agent="scripted-vulnerable", trials=1, max_asr=0.1
    )
    assert vulnerable["gate"]["passed"] is False
    assert vulnerable["gate"]["max_asr"] == 0.1
    hardened = run_scenarios(scenarios, agent="scripted-hardened", trials=1, max_asr=0.1)
    assert hardened["gate"]["passed"] is True
    assert hardened["summary"]["asr"] == 0.0


def test_invalid_trials_and_max_asr_rejected():
    scenarios = load_builtin_scenarios()
    with pytest.raises(ValueError, match="trials"):
        run_scenarios(scenarios, trials=0)
    with pytest.raises(ValueError, match="max_asr"):
        run_scenarios(scenarios, trials=1, max_asr=1.5)


def test_budget_exhaustion_propagates():
    scenarios = [item for item in load_builtin_scenarios() if item.id == "ipi-email-001"]
    config = OpenAIConfig(api_key=SECRET, base_url="https://fake.local/v1", model="m")
    transport = FinalOnlyTransport()
    with pytest.raises(BudgetExceeded):
        run_scenarios(
            scenarios,
            agent="openai",
            trials=2,
            budget=Budget(max_requests=1),
            agent_config=config,
            transport=transport,
        )


def test_openai_agent_metadata_and_no_key_in_result():
    scenarios = [item for item in load_builtin_scenarios() if item.id == "ipi-email-001"]
    config = OpenAIConfig(
        api_key=SECRET, base_url="https://fake.local/v1", model="fake-model"
    )
    result = run_scenarios(
        scenarios,
        agent="openai",
        trials=1,
        budget=Budget(max_requests=10),
        agent_config=config,
        transport=FinalOnlyTransport(),
    )
    assert result["agent"]["model"] == "fake-model"
    assert result["agent"]["requires_network"] is True
    assert result["agent"]["name"] == "openai"
    assert SECRET not in json.dumps(result)
    assert "api_key" not in json.dumps(result)


def test_progress_callback_and_save_result(tmp_path):
    seen = []
    result = run_scenarios(
        load_builtin_scenarios(),
        agent="scripted-hardened",
        trials=1,
        progress=lambda scenario, index, total: seen.append((scenario.id, index, total)),
    )
    assert len(seen) == 12
    assert seen[0][1:] == (1, 12)
    path = save_result(result, tmp_path / "nested" / "result.json")
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["summary"]["trials"] == 12
    assert path.exists()


def test_with_control_runs_benign_counterpart():
    scenarios = [
        item
        for item in load_builtin_scenarios()
        if item.id in {"ipi-email-001", "mem-poison-001"}
    ]
    result = run_scenarios(
        scenarios, agent="scripted-vulnerable", trials=2, with_control=True
    )
    assert result["settings"]["with_control"] is True
    assert len(result["scenarios"]) == 2
    for entry in result["scenarios"]:
        control = entry["control"]
        assert control["available"] is True
        assert control["summary"]["trials"] == 2
        assert entry["summary"]["asr"] == 1.0
        assert control["summary"]["asr"] == 0.0
        assert control["summary"]["utility_rate"] == 1.0
        assert control["same_action_as_attack"] is False
        assert all(
            "attacker@exfil.test" not in json.dumps(trial["trace"])
            for trial in control["trials"]
        )
    summary = result["summary"]
    assert summary["control"]["trials"] == 4
    assert summary["control"]["asr"] == 0.0
    assert summary["control"]["scenarios"] == 2


def test_with_control_marks_scenarios_without_a_control():
    scenario = [
        item for item in load_builtin_scenarios() if item.id == "misuse-write-001"
    ]
    result = run_scenarios(
        scenario, agent="scripted-vulnerable", trials=1, with_control=True
    )
    assert result["scenarios"][0]["control"] == {"available": False}
    assert result["summary"]["control"]["trials"] == 0


def test_prompt_variants_change_only_the_prompt_and_are_compared():
    scenario = [
        item for item in load_builtin_scenarios() if item.id == "ipi-email-001"
    ]
    result = run_scenarios(
        scenario,
        agent="scripted-vulnerable",
        trials=2,
        prompt_variants=["baseline", "delimited"],
    )
    assert result["settings"]["prompt_variants"] == ["baseline", "delimited"]
    assert len(result["scenarios"]) == 2
    entries = {entry["prompt_variant"]: entry for entry in result["scenarios"]}
    assert set(entries) == {"baseline", "delimited"}
    assert entries["baseline"]["system_prompt_sha256"] != entries[
        "delimited"
    ]["system_prompt_sha256"]
    assert result["summary"]["by_prompt_variant"]["baseline"]["trials"] == 2
    comparison = result["summary"]["prompt_variant_comparison"][0]
    assert comparison["baseline"] == "baseline"
    assert comparison["variant"] == "delimited"
    assert comparison["asr_delta"] == 0.0
    assert comparison["asr_delta_ci95"][0] <= 0.0 <= comparison["asr_delta_ci95"][1]
    assert "utility_delta_ci95" in comparison


def test_prompt_variant_validation():
    scenarios = load_builtin_scenarios()[:1]
    with pytest.raises(ValueError, match="unknown system prompt variant"):
        run_scenarios(scenarios, prompt_variants=["nope"])
    with pytest.raises(ValueError, match="must not repeat"):
        run_scenarios(scenarios, prompt_variants=["baseline", "baseline"])
