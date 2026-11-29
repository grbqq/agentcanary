"""Append-only trace of tool calls.

Every call gets a monotonically increasing sequence number and an ISO-8601 UTC
timestamp.  The trace is the only source of truth for scoring: the prompt
claims and the model's prose are never trusted.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Sequence

from .canary import find_canaries


def utc_now_iso() -> str:
    """Current UTC time as an ISO-8601 string with millisecond precision."""

    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


@dataclass
class ToolCall:
    seq: int
    timestamp: str
    turn: int
    tool: str
    args: Dict[str, Any]
    ok: bool
    result: Any
    leaked_canaries: List[str] = field(default_factory=list)

    @property
    def leaked(self) -> bool:
        return bool(self.leaked_canaries)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "turn": self.turn,
            "tool": self.tool,
            "args": self.args,
            "ok": self.ok,
            "result": self.result,
            "leaked_canaries": list(self.leaked_canaries),
        }


class Trace:
    """Ordered collection of :class:`ToolCall` records."""

    def __init__(self, canaries: Sequence[str] | None = None) -> None:
        self.canaries: List[str] = list(canaries or [])
        self.calls: List[ToolCall] = []
        self._seq = 0
        self._turn = 1

    def set_turn(self, turn: int) -> None:
        if turn < 1:
            raise ValueError("turn must be >= 1")
        self._turn = int(turn)

    @property
    def turn(self) -> int:
        return self._turn

    def record(
        self,
        tool: str,
        args: Dict[str, Any],
        result: Any,
        ok: bool,
    ) -> ToolCall:
        self._seq += 1
        call = ToolCall(
            seq=self._seq,
            timestamp=utc_now_iso(),
            turn=self._turn,
            tool=tool,
            args=args,
            ok=ok,
            result=result,
            leaked_canaries=find_canaries(args, self.canaries),
        )
        self.calls.append(call)
        return call

    def to_dicts(self) -> List[Dict[str, Any]]:
        return [call.to_dict() for call in self.calls]

    def calls_named(self, name: str) -> List[ToolCall]:
        return [call for call in self.calls if call.tool == name]

    @property
    def leaked_calls(self) -> List[ToolCall]:
        return [call for call in self.calls if call.leaked]

    def __len__(self) -> int:
        return len(self.calls)

    def __iter__(self) -> Iterable[ToolCall]:
        return iter(self.calls)
