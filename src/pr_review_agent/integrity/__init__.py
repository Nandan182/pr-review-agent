"""Rule-based static test-integrity checker (no LLM, no network, never executes PR code)."""

from pr_review_agent.integrity.models import (
    CheckReport,
    FileChange,
    IntegrityFinding,
    format_json,
    format_text,
)
from pr_review_agent.integrity.rules import check_changes

__all__ = [
    "CheckReport",
    "FileChange",
    "IntegrityFinding",
    "check_changes",
    "format_json",
    "format_text",
]
