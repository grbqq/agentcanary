"""agentcanary -- measure what an AI agent actually does inside a sandbox.

The public API is intentionally small.  Everything the package ships runs
offline: the sandbox tools are pure in-memory fakes and the built-in agents
never need network access.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
