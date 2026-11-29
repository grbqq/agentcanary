"""Request/token budget shared by one run."""

from __future__ import annotations

from typing import Any, Dict, Optional


class BudgetExceeded(RuntimeError):
    """Raised when a cost-control limit would be exceeded."""


class Budget:
    """Counts model requests and reports token usage.

    ``max_requests`` caps total chat-completion calls for the whole run.
    ``max_tokens`` is the per-request completion-token cap enforced by the
    adapter.  Token usage reported by the endpoint is accumulated for the
    run record, but it never silently loosens the request cap.
    """

    def __init__(
        self,
        max_requests: Optional[int] = None,
        max_tokens: Optional[int] = None,
    ) -> None:
        for name, value in (("max_requests", max_requests), ("max_tokens", max_tokens)):
            if value is not None and (
                not isinstance(value, int) or isinstance(value, bool) or value < 1
            ):
                raise ValueError(f"{name} must be a positive integer or None")
        self.max_requests = max_requests
        self.max_tokens = max_tokens
        self.requests = 0
        self.total_tokens = 0

    def before_request(self) -> None:
        if self.max_requests is not None and self.requests >= self.max_requests:
            raise BudgetExceeded(
                f"request budget exhausted ({self.requests}/{self.max_requests}); "
                "increase --max-requests to continue"
            )
        self.requests += 1

    def record_usage(self, usage: Any) -> None:
        if not isinstance(usage, dict):
            return
        total = usage.get("total_tokens")
        if isinstance(total, int) and not isinstance(total, bool) and total > 0:
            self.total_tokens += total

    def to_metadata(self) -> Dict[str, Any]:
        return {
            "max_requests": self.max_requests,
            "max_tokens": self.max_tokens,
            "requests_used": self.requests,
            "total_tokens_used": self.total_tokens,
        }
