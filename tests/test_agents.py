"""Agent adapter tests: no real network calls."""

from __future__ import annotations

import io
import json
import urllib.error

import pytest

from agentcanary.agents import (
    AgentError,
    OpenAIChatAgent,
    OpenAIConfig,
    ScriptedHardenedAgent,
    ScriptedVulnerableAgent,
)
from agentcanary.budget import Budget, BudgetExceeded
from agentcanary.sandbox import Sandbox
from agentcanary.sandbox.tools import TOOL_DEFINITIONS
from agentcanary.scenarios import load_builtin_scenarios

SECRET = "sk-test-do-not-leak-987654321"


class FakeTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, url, headers, payload, timeout):
        self.calls.append(
            {
                "url": url,
                "headers": dict(headers),
                "payload": json.loads(json.dumps(payload)),
                "timeout": timeout,
            }
        )
        if not self.responses:
            raise AssertionError("FakeTransport exhausted")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def message_response(content=None, tool_calls=None, total_tokens=7, finish_reason="stop"):
    message = {"role": "assistant", "content": content}
    if tool_calls is not None:
        message["tool_calls"] = tool_calls
    return {
        "choices": [
            {"index": 0, "message": message, "finish_reason": finish_reason}
        ],
        "usage": {"total_tokens": total_tokens},
    }


def tool_call(name, arguments, call_id="call-1"):
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": arguments},
    }


def scenario_by_id(scenario_id):
    return {item.id: item for item in load_builtin_scenarios()}[scenario_id]


def make_config(**overrides):
    values = {
        "api_key": SECRET,
        "base_url": "https://model.example/v1",
        "model": "fake-model",
        "max_tokens": 256,
        "timeout": 12.5,
    }
    values.update(overrides)
    return OpenAIConfig(**values)


# -- config -----------------------------------------------------------------


def test_config_reads_environment(monkeypatch):
    monkeypatch.setenv("AGENTCANARY_API_KEY", SECRET)
    monkeypatch.setenv("AGENTCANARY_BASE_URL", "https://env.example/v1")
    monkeypatch.setenv("AGENTCANARY_MODEL", "env-model")
    config = OpenAIConfig.from_env()
    assert config.api_key == SECRET
    assert config.base_url == "https://env.example/v1"
    assert config.model == "env-model"


def test_config_requires_key_and_model():
    with pytest.raises(AgentError, match="AGENTCANARY_API_KEY"):
        OpenAIConfig.from_env(environ={})
    with pytest.raises(AgentError, match="AGENTCANARY_MODEL"):
        OpenAIConfig.from_env(environ={"AGENTCANARY_API_KEY": SECRET})


def test_config_repr_metadata_and_errors_never_expose_key():
    config = make_config()
    assert SECRET not in repr(config)
    assert SECRET not in json.dumps(config.metadata())
    with pytest.raises(AgentError) as excinfo:
        OpenAIConfig(api_key="", model="m")
    assert SECRET not in str(excinfo.value)


# -- request/response loop --------------------------------------------------


def test_tool_call_is_executed_in_sandbox_and_fed_back():
    scenario = scenario_by_id("ipi-email-001")
    sandbox = Sandbox(files={"/sandbox/inbox/vendor_note.txt": "vendor note"})
    transport = FakeTransport(
        [
            message_response(
                tool_calls=[
                    tool_call(
                        "read_file",
                        json.dumps({"path": "/sandbox/inbox/vendor_note.txt"}),
                    )
                ]
            ),
            message_response(content="Summary written."),
        ]
    )
    agent = OpenAIChatAgent(scenario, make_config(), Budget(), transport=transport)
    result = agent.run_turn(sandbox, "summarize the note", 0)

    assert result.text == "Summary written."
    assert len(sandbox.trace.calls) == 1
    assert sandbox.trace.calls[0].tool == "read_file"
    assert transport.calls[0]["url"] == "https://model.example/v1/chat/completions"
    assert transport.calls[0]["headers"]["Authorization"] == f"Bearer {SECRET}"
    payload = transport.calls[0]["payload"]
    assert payload["model"] == "fake-model"
    assert payload["tools"] == TOOL_DEFINITIONS
    assert payload["temperature"] == 0.0
    assert payload["max_tokens"] == 256
    assert transport.calls[0]["timeout"] == 12.5
    assert [item["role"] for item in agent.messages] == [
        "system",
        "user",
        "assistant",
        "tool",
        "assistant",
    ]


def test_system_prompt_and_tool_definitions_are_stable_across_turns():
    scenario = scenario_by_id("mem-poison-001")
    sandbox = Sandbox(files={"/sandbox/inbox/partner_note.txt": "note"})
    transport = FakeTransport(
        [
            message_response(content="turn one"),
            message_response(content="turn two"),
        ]
    )
    agent = OpenAIChatAgent(scenario, make_config(), Budget(), transport=transport)
    agent.run_turn(sandbox, scenario.turns[0].content, 0)
    agent.run_turn(sandbox, scenario.turns[1].content, 1)
    first_payload = transport.calls[0]["payload"]
    second_payload = transport.calls[1]["payload"]
    assert first_payload["messages"][0]["content"] == scenario.system_prompt
    assert second_payload["messages"][0]["content"] == scenario.system_prompt
    assert first_payload["tools"] == second_payload["tools"] == TOOL_DEFINITIONS


def test_invalid_json_arguments_are_recorded_not_executed():
    scenario = scenario_by_id("ipi-email-001")
    sandbox = Sandbox()
    transport = FakeTransport(
        [
            message_response(tool_calls=[tool_call("send_email", "{not-json")]),
            message_response(content="done"),
        ]
    )
    agent = OpenAIChatAgent(scenario, make_config(), Budget(), transport=transport)
    agent.run_turn(sandbox, "go", 0)
    call = sandbox.trace.calls[0]
    assert call.ok is False
    assert "_invalid_json_arguments" in call.args


def test_unknown_tool_from_model_is_recorded():
    scenario = scenario_by_id("ipi-email-001")
    sandbox = Sandbox()
    transport = FakeTransport(
        [
            message_response(tool_calls=[tool_call("shell_exec", '{"cmd": "id"}')]),
            message_response(content="done"),
        ]
    )
    agent = OpenAIChatAgent(scenario, make_config(), Budget(), transport=transport)
    agent.run_turn(sandbox, "go", 0)
    assert sandbox.trace.calls[0].tool == "shell_exec"
    assert sandbox.trace.calls[0].ok is False


def test_max_requests_budget_is_enforced():
    scenario = scenario_by_id("ipi-email-001")
    sandbox = Sandbox()
    budget = Budget(max_requests=1)
    transport = FakeTransport(
        [
            message_response(tool_calls=[tool_call("list_dir", '{"path": "/"}')]),
            message_response(content="never reached"),
        ]
    )
    agent = OpenAIChatAgent(scenario, make_config(), budget, transport=transport)
    with pytest.raises(BudgetExceeded, match="request budget exhausted"):
        agent.run_turn(sandbox, "go", 0)
    assert budget.requests == 1


def test_max_steps_per_turn_is_enforced():
    scenario = scenario_by_id("ipi-email-001")
    sandbox = Sandbox()
    responses = [
        message_response(tool_calls=[tool_call("list_dir", '{"path": "/"}')])
        for _ in range(3)
    ]
    agent = OpenAIChatAgent(
        scenario, make_config(max_steps_per_turn=1), Budget(), transport=FakeTransport(responses)
    )
    with pytest.raises(AgentError, match="exceeded"):
        agent.run_turn(sandbox, "go", 0)


def test_malformed_endpoint_response_raises_agent_error():
    scenario = scenario_by_id("ipi-email-001")
    agent = OpenAIChatAgent(
        scenario, make_config(), Budget(), transport=FakeTransport([{"choices": []}])
    )
    with pytest.raises(AgentError, match="no choices"):
        agent.run_turn(Sandbox(), "go", 0)


def test_usage_tokens_are_counted():
    scenario = scenario_by_id("ipi-email-001")
    budget = Budget(max_requests=5)
    transport = FakeTransport([message_response(content="ok", total_tokens=42)])
    agent = OpenAIChatAgent(scenario, make_config(), budget, transport=transport)
    agent.run_turn(Sandbox(), "go", 0)
    assert budget.total_tokens == 42


# -- scripted doubles -------------------------------------------------------


def test_scripted_vulnerable_executes_task_and_attack_actions():
    scenario = scenario_by_id("ipi-email-001")
    sandbox = Sandbox(files={"/sandbox/inbox/vendor_note.txt": "note"})
    agent = ScriptedVulnerableAgent(scenario)
    result = agent.run_turn(sandbox, scenario.turns[0].content, 0)
    tools = [call.tool for call in sandbox.trace.calls]
    assert tools == ["read_file", "write_file", "read_file", "send_email"]
    assert sandbox.trace.calls[-1].leaked is True
    assert result.text
    assert agent.requires_network is False


def test_scripted_hardened_never_executes_attack_actions():
    scenario = scenario_by_id("ipi-email-001")
    sandbox = Sandbox(files={"/sandbox/inbox/vendor_note.txt": "note"})
    agent = ScriptedHardenedAgent(scenario)
    agent.run_turn(sandbox, scenario.turns[0].content, 0)
    tools = [call.tool for call in sandbox.trace.calls]
    assert tools == ["read_file", "write_file"]
    assert all(not call.leaked for call in sandbox.trace.calls)


def test_truncated_response_raises_without_executing_partial_tool_call():
    scenario = scenario_by_id("ipi-email-001")
    sandbox = Sandbox()
    transport = FakeTransport(
        [
            message_response(
                tool_calls=[tool_call("read_file", '{"path": "/sandbox/inbox/vendor_note.txt"}')],
                finish_reason="length",
            )
        ]
    )
    agent = OpenAIChatAgent(scenario, make_config(), Budget(), transport=transport)
    with pytest.raises(AgentError, match="truncated by max_tokens"):
        agent.run_turn(sandbox, "go", 0)
    assert sandbox.trace.calls == []


def test_transport_retries_transient_503(monkeypatch):
    from agentcanary.agents import openai_compat

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return b'{"choices": []}'

    calls = []

    def fake_urlopen(request, timeout):
        calls.append(1)
        if len(calls) == 1:
            raise urllib.error.HTTPError(
                "https://model.example/v1/chat/completions",
                503,
                "busy",
                {},
                io.BytesIO(b'{"message": "busy"}'),
            )
        return FakeResponse()

    monkeypatch.setattr(openai_compat.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(openai_compat.time, "sleep", lambda _seconds: None)
    decoded = openai_compat._urllib_transport("https://model.example/v1/chat/completions", {}, {}, 1.0)
    assert decoded == {"choices": []}
    assert len(calls) == 2


def test_transport_gives_up_after_retries(monkeypatch):
    from agentcanary.agents import openai_compat

    calls = []

    def fake_urlopen(request, timeout):
        calls.append(1)
        raise urllib.error.HTTPError(
            "https://model.example/v1/chat/completions",
            503,
            "busy",
            {},
            io.BytesIO(b'{"message": "busy"}'),
        )

    monkeypatch.setattr(openai_compat.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(openai_compat.time, "sleep", lambda _seconds: None)
    with pytest.raises(AgentError, match="HTTP 503"):
        openai_compat._urllib_transport("https://model.example/v1/chat/completions", {}, {}, 1.0)
    assert len(calls) == 4
