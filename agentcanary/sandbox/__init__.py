"""Fully in-memory tool sandbox.

Nothing in this package touches the real filesystem, the network, a shell or
subprocesses.  The model's tool calls are *data*: they are validated, applied
to in-memory state and recorded in a trace.
"""

from .tools import TOOL_DEFINITIONS, Sandbox, ToolError
from .trace import ToolCall, Trace

__all__ = ["TOOL_DEFINITIONS", "Sandbox", "ToolError", "ToolCall", "Trace"]
