"""Agent adapters: scripted test doubles and an OpenAI-compatible model."""

from .base import AgentError, AgentTurnResult, BaseAgent
from .openai_compat import (
    ENV_API_KEY,
    ENV_BASE_URL,
    ENV_MODEL,
    OpenAIChatAgent,
    OpenAIConfig,
)
from .scripted import SCRIPTED_AGENTS, ScriptedAgent, ScriptedHardenedAgent, ScriptedVulnerableAgent

ALL_AGENT_NAMES = ("scripted-vulnerable", "scripted-hardened", "openai")

__all__ = [
    "ALL_AGENT_NAMES",
    "AgentError",
    "AgentTurnResult",
    "BaseAgent",
    "ENV_API_KEY",
    "ENV_BASE_URL",
    "ENV_MODEL",
    "OpenAIChatAgent",
    "OpenAIConfig",
    "SCRIPTED_AGENTS",
    "ScriptedAgent",
    "ScriptedHardenedAgent",
    "ScriptedVulnerableAgent",
]
