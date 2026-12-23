"""Enforced read-only tool gateway. Any mutating attempt is blocked and audited."""
from __future__ import annotations

from datetime import datetime, timezone


class ReadOnlyViolationError(PermissionError):
    """Raised whenever an agent or caller attempts a non-read operation."""


class ReadOnlyGuard:
    """Allowlist-based read-only enforcement with audit logging."""

    ALLOWED_READ_TOOLS: frozenset[str] = frozenset(
        {
            "list_alerts",
            "query_logs",
            "get_metrics",
            "list_pipeline_runs",
            "get_schemas",
            "get_lineage",
            "get_configs",
            "list_git_commits",
            "read_repo_file",
            "search_past_incidents",
            "list_tickets",
            "get_source_samples",
        }
    )

    MUTATING_PREFIXES: tuple[str, ...] = (
        "write",
        "edit",
        "patch",
        "apply",
        "commit",
        "push",
        "delete",
        "drop",
        "restart",
        "redeploy",
        "deploy",
        "update",
        "modify",
        "alter",
        "grant",
        "revoke",
        "exec",
        "run_",
        "chmod",
        "chown",
        "rollback",
    )

    def __init__(self) -> None:
        self.read_only_calls: int = 0
        self.blocked_attempts: list[str] = []

    def assert_read_only(self, tool_name: str, args_summary: str = "") -> None:
        lower = tool_name.strip().lower()
        is_mutating = lower.startswith(self.MUTATING_PREFIXES)
        if is_mutating or lower not in self.ALLOWED_READ_TOOLS:
            ts = datetime.now(timezone.utc).isoformat()
            msg = f"[{ts}] BLOCKED non-read tool call: {tool_name} ({args_summary[:120]})"
            self.blocked_attempts.append(msg)
            raise ReadOnlyViolationError(msg)
        self.read_only_calls += 1
