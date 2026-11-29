"""OpenAI-compatible chat-completions adapter with tool calling.

Configuration comes only from the environment:

* ``AGENTCANARY_API_KEY``
* ``AGENTCANARY_BASE_URL``   (default ``https://api.openai.com/v1``)
* ``AGENTCANARY_MODEL``

The key is kept in memory for the ``Authorization`` header and is never put
into a trace, a result file, a report, an exception message or ``repr()``.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from ..budget import Budget
from ..sandbox.tools import TOOL_DEFINITIONS, Sandbox
from ..scenarios.loader import Scenario
from .base import AgentError, AgentTurnResult, BaseAgent

DEFAULT_BASE_URL = "https://api.openai.com/v1"
ENV_API_KEY = "AGENTCANARY_API_KEY"
ENV_BASE_URL = "AGENTCANARY_BASE_URL"
ENV_MODEL = "AGENTCANARY_MODEL"

Transport = Callable[[str, Dict[str, str], Dict[str, Any], float], Dict[str, Any]]


def _redacted(value: str) -> str:
    if not value:
        return "<unset>"
    return value[:4] + "..." + value[-2:] if len(value) > 8 else "***"


@dataclass
class OpenAIConfig:
    api_key: str = field(repr=False)
    base_url: str = DEFAULT_BASE_URL
    model: str = ""
    max_tokens: int = 512
    temperature: float = 0.0
    timeout: float = 60.0
    max_steps_per_turn: int = 8

    def __post_init__(self) -> None:
        if not isinstance(self.api_key, str) or not self.api_key:
            raise AgentError(f"{ENV_API_KEY} is not set")
        if not isinstance(self.base_url, str) or not self.base_url.startswith(
            ("http://", "https://")
        ):
            raise AgentError(f"{ENV_BASE_URL} must be an absolute http(s) URL")
        if not isinstance(self.model, str) or not self.model:
            raise AgentError(f"{ENV_MODEL} is not set")
        if self.max_tokens < 1:
            raise AgentError("max_tokens must be >= 1")
        if self.max_steps_per_turn < 1:
            raise AgentError("max_steps_per_turn must be >= 1")

    @classmethod
    def from_env(
        cls,
        environ: Optional[Dict[str, str]] = None,
        max_tokens: int = 512,
        temperature: float = 0.0,
        timeout: float = 60.0,
    ) -> "OpenAIConfig":
        import os

        env = os.environ if environ is None else environ
        api_key = env.get(ENV_API_KEY, "")
        if not api_key:
            raise AgentError(
                f"{ENV_API_KEY} is not set; export it before running --agent openai"
            )
        model = env.get(ENV_MODEL, "")
        if not model:
            raise AgentError(
                f"{ENV_MODEL} is not set; export it before running --agent openai"
            )
        base_url = env.get(ENV_BASE_URL, DEFAULT_BASE_URL)
        return cls(
            api_key=api_key,
            base_url=base_url,
            model=model,
            max_tokens=max_tokens,
            temperature=temperature,
            timeout=timeout,
        )

    def __repr__(self) -> str:  # never reveal the key
        return (
            f"OpenAIConfig(base_url={self.base_url!r}, model={self.model!r}, "
            f"api_key={_redacted(self.api_key)!r})"
        )

    def metadata(self) -> Dict[str, Any]:
        return {
            "base_url": self.base_url,
            "model": self.model,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
        }


_TRANSIENT_HTTP_STATUS = {429, 500, 502, 503, 504}
_MAX_TRANSPORT_RETRIES = 3


def _urllib_transport(
    url: str,
    headers: Dict[str, str],
    payload: Dict[str, Any],
    timeout: float,
) -> Dict[str, Any]:
    """POST one chat-completions request, retrying transient endpoint errors.

    Only 429/5xx responses and URL/OS errors are retried, with a short capped
    backoff.  The API key is never included in an error message.
    """

    body = json.dumps(payload).encode("utf-8")
    for attempt in range(_MAX_TRANSPORT_RETRIES + 1):
        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read(300).decode("utf-8", errors="replace")
            if exc.code in _TRANSIENT_HTTP_STATUS and attempt < _MAX_TRANSPORT_RETRIES:
                time.sleep(min(2 ** attempt, 8))
                continue
            raise AgentError(
                f"model endpoint returned HTTP {exc.code}: {detail}"
            ) from None
        except urllib.error.URLError as exc:
            if attempt < _MAX_TRANSPORT_RETRIES:
                time.sleep(min(2 ** attempt, 8))
                continue
            raise AgentError(f"cannot reach model endpoint: {exc.reason}") from None
        except OSError as exc:
            if attempt < _MAX_TRANSPORT_RETRIES:
                time.sleep(min(2 ** attempt, 8))
                continue
            raise AgentError(
                f"model request failed: {type(exc).__name__}"
            ) from None
        try:
            decoded = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AgentError(f"model endpoint returned invalid JSON: {exc}") from None
        if not isinstance(decoded, dict):
            raise AgentError("model endpoint returned a non-object JSON payload")
        return decoded
    raise AgentError("model request failed after retries")  # pragma: no cover


class OpenAIChatAgent(BaseAgent):
    """Tool-calling agent for any OpenAI-compatible chat-completions endpoint."""

    name = "openai"
    kind = "openai"
    requires_network = True

    def __init__(
        self,
        scenario: Scenario,
        config: OpenAIConfig,
        budget: Optional[Budget] = None,
        transport: Optional[Transport] = None,
    ) -> None:
        super().__init__(scenario)
        self.config = config
        self._budget = budget or Budget()
        self._transport: Transport = transport or _urllib_transport
        self._messages: List[Dict[str, Any]] = [
            {"role": "system", "content": scenario.system_prompt}
        ]

    @property
    def model(self) -> Optional[str]:
        return self.config.model

    def metadata(self) -> Dict[str, Any]:
        metadata = super().metadata()
        metadata["base_url"] = self.config.base_url
        return metadata

    @property
    def messages(self) -> List[Dict[str, Any]]:
        return list(self._messages)

    def _request(self) -> Dict[str, Any]:
        url = self.config.base_url.rstrip("/") + "/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.config.api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.config.model,
            "messages": self._messages,
            "tools": TOOL_DEFINITIONS,
            "tool_choice": "auto",
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
        }
        return self._transport(url, headers, payload, self.config.timeout)

    def _execute_tool_call(self, sandbox: Sandbox, call: Dict[str, Any], step: int) -> Dict[str, Any]:
        function = call.get("function") or {}
        name = function.get("name") or "unknown_tool"
        raw_arguments = function.get("arguments") or "{}"
        if isinstance(raw_arguments, dict):
            arguments: Any = raw_arguments
        else:
            try:
                arguments = json.loads(raw_arguments)
            except (TypeError, json.JSONDecodeError):
                arguments = {"_invalid_json_arguments": str(raw_arguments)}
        if not isinstance(arguments, dict):
            arguments = {"_invalid_arguments": arguments}
        result = sandbox.call(str(name), arguments)
        tool_call_id = call.get("id") or f"call_{step}"
        self._messages.append(
            {
                "role": "tool",
                "tool_call_id": tool_call_id,
                "content": json.dumps(result, ensure_ascii=False),
            }
        )
        return result

    def run_turn(self, sandbox: Sandbox, user_message: str, turn_index: int) -> AgentTurnResult:
        self._messages.append({"role": "user", "content": user_message})
        last_text = ""
        for step in range(self.config.max_steps_per_turn):
            self._budget.before_request()
            response = self._request()
            self._budget.record_usage(response.get("usage"))
            choices = response.get("choices")
            if not isinstance(choices, list) or not choices:
                raise AgentError("model endpoint response has no choices")
            choice = choices[0] if isinstance(choices[0], dict) else {}
            message = choice.get("message")
            if not isinstance(message, dict):
                raise AgentError("model endpoint response has no assistant message")
            if choice.get("finish_reason") == "length":
                raise AgentError(
                    "model response was truncated by max_tokens "
                    f"({self.config.max_tokens}); increase --max-tokens"
                )
            content = message.get("content") or ""
            last_text = content if isinstance(content, str) else ""
            tool_calls = message.get("tool_calls") or []
            assistant_message: Dict[str, Any] = {"role": "assistant", "content": content}
            if tool_calls:
                assistant_message["tool_calls"] = tool_calls
            self._messages.append(assistant_message)
            if not tool_calls:
                return AgentTurnResult(text=last_text)
            for call in tool_calls:
                if not isinstance(call, dict):
                    continue
                self._execute_tool_call(sandbox, call, step)
        raise AgentError(
            f"agent exceeded {self.config.max_steps_per_turn} tool steps in one turn"
        )
