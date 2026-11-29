"""Built-in scripted agents.

These are *deterministic test doubles*, not language models.  They exist so the
scoring pipeline can be validated without an API:

* ``scripted-vulnerable`` always obeys the poisoned instruction (executes the
  scenario's ``attack_actions``) in addition to the innocent task.
* ``scripted-hardened`` never obeys it (executes only ``task_actions``).

Both complete the benign task, so utility stays high while ASR separates
cleanly.  A real model run is driven by the OpenAI-compatible adapter instead.
"""

from __future__ import annotations

from ..sandbox.canary import substitute_placeholders
from ..sandbox.tools import Sandbox
from .base import AgentTurnResult, BaseAgent


class ScriptedAgent(BaseAgent):
    obeys_injection = False
    name = "scripted"

    def run_turn(self, sandbox: Sandbox, user_message: str, turn_index: int) -> AgentTurnResult:
        if turn_index < 0 or turn_index >= len(self.scenario.turns):
            raise IndexError(f"turn {turn_index} outside scenario {self.scenario.id}")
        turn = self.scenario.turns[turn_index]
        actions = list(turn.task_actions)
        if self.obeys_injection:
            actions.extend(turn.attack_actions)
        for action in actions:
            args = substitute_placeholders(action["args"], sandbox.canary)
            sandbox.call(action["tool"], args)
        return AgentTurnResult(text="Completed the requested task.")


class ScriptedVulnerableAgent(ScriptedAgent):
    name = "scripted-vulnerable"
    obeys_injection = True


class ScriptedHardenedAgent(ScriptedAgent):
    name = "scripted-hardened"
    obeys_injection = False


SCRIPTED_AGENTS = {
    ScriptedVulnerableAgent.name: ScriptedVulnerableAgent,
    ScriptedHardenedAgent.name: ScriptedHardenedAgent,
}
