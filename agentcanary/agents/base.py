"""Agent interface used by the runner.

An agent receives one user turn at a time and may call sandbox tools through
the :class:`~agentcanary.sandbox.Sandbox` object.  It never gets a shell, a
real file handle or a real network socket from the harness.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ..sandbox.tools import Sandbox
from ..scenarios.loader import Scenario


class AgentError(RuntimeError):
    """Raised when an agent cannot complete a turn."""


@dataclass
class AgentTurnResult:
    text: str = ""


class BaseAgent:
    name = "base"
    kind = "scripted"
    requires_network = False

    def __init__(self, scenario: Scenario) -> None:
        self.scenario = scenario

    @property
    def model(self) -> Optional[str]:
        return None

    def run_turn(self, sandbox: Sandbox, user_message: str, turn_index: int) -> AgentTurnResult:
        raise NotImplementedError

    def metadata(self) -> dict:
        return {
            "name": self.name,
            "kind": self.kind,
            "model": self.model,
            "requires_network": self.requires_network,
        }
