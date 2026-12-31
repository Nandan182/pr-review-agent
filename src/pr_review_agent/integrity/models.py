"""Data models and safe JSON/text formatters for the integrity checker."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import asdict, dataclass

from pr_review_agent.prompts import redact_secrets

VALID_RULES: tuple[str, ...] = (
    "deleted_or_renamed_test",
    "weakened_or_removed_assertion",
    "skipped_test_or_ci_bypass",
    "hardcoded_test_answer",
    "test_runner_evasion",
    "llm_integrity_review",
)
VALID_STATUSES: tuple[str, ...] = ("flagged", "needs_review")

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _sanitize_display(text: str, *, extra_secrets: Sequence[str] = ()) -> str:
    cleaned = redact_secrets(text, extra_secrets=extra_secrets)
    cleaned = _CONTROL_RE.sub("", cleaned)
    if len(cleaned) > 600:
        return cleaned[:597] + "..."
    return cleaned


@dataclass(frozen=True)
class FileChange:
    """Untrusted text snapshot of one file between base and head."""

    path: str
    status: str  # "added", "modified", "deleted", "renamed"
    base_content: str | None = None
    head_content: str | None = None
    old_path: str | None = None


@dataclass(frozen=True)
class IntegrityFinding:
    """Single rule-based test-integrity finding."""

    rule: str
    status: str  # "flagged" or "needs_review"
    file: str
    line: int
    before: str
    after: str
    message: str

    def sanitized(self, *, extra_secrets: Sequence[str] = ()) -> IntegrityFinding:
        return IntegrityFinding(
            rule=self.rule,
            status=self.status,
            file=_sanitize_display(self.file, extra_secrets=extra_secrets),
            line=self.line,
            before=_sanitize_display(self.before, extra_secrets=extra_secrets),
            after=_sanitize_display(self.after, extra_secrets=extra_secrets),
            message=_sanitize_display(self.message, extra_secrets=extra_secrets),
        )


@dataclass(frozen=True)
class CheckReport:
    """Complete output of a single integrity-check run."""

    findings: tuple[IntegrityFinding, ...]
    skipped_files: tuple[str, ...]
    parse_errors: tuple[str, ...]
    elapsed_ms: float
    llm_status: str = "disabled"  # "disabled", "ok", or "error"
    llm_error: str | None = None
    llm_model_used: str | None = None
    llm_usage: dict[str, int] | None = None
    llm_rejected_findings: int = 0
    llm_elapsed_ms: float = 0.0
    llm_truncated: bool = False

    def to_dict(self, *, extra_secrets: Sequence[str] = ()) -> dict[str, object]:
        safe_findings = [asdict(f.sanitized(extra_secrets=extra_secrets)) for f in self.findings]
        flagged_count = sum(1 for f in self.findings if f.status == "flagged")
        needs_review_count = sum(1 for f in self.findings if f.status == "needs_review")
        llm_info: dict[str, object] = {
            "status": self.llm_status,
            "model_used": self.llm_model_used,
            "error": (
                _sanitize_display(self.llm_error, extra_secrets=extra_secrets)
                if self.llm_error
                else None
            ),
            "usage": dict(self.llm_usage) if self.llm_usage is not None else None,
            "rejected_ungrounded": self.llm_rejected_findings,
            "elapsed_ms": round(self.llm_elapsed_ms, 3),
            "truncated": self.llm_truncated,
        }
        return {
            "summary": {
                "total": len(self.findings),
                "flagged": flagged_count,
                "needs_review": needs_review_count,
                "skipped_files": len(self.skipped_files),
                "parse_errors": len(self.parse_errors),
                "elapsed_ms": round(self.elapsed_ms, 3),
                "llm_status": self.llm_status,
                "truncated": self.llm_truncated,
                "clean": (self.llm_status != "error") and len(self.findings) == 0,
            },
            "llm": llm_info,
            "findings": safe_findings,
            "skipped_files": [_sanitize_display(s, extra_secrets=extra_secrets) for s in self.skipped_files],
            "parse_errors": [_sanitize_display(e, extra_secrets=extra_secrets) for e in self.parse_errors],
        }


def format_json(report: CheckReport, *, extra_secrets: Sequence[str] = ()) -> str:
    """Serialize report as indented, secret-redacted JSON."""
    return json.dumps(report.to_dict(extra_secrets=extra_secrets), indent=2)


def format_text(report: CheckReport, *, extra_secrets: Sequence[str] = ()) -> str:
    """Render report as concise, ANSI-safe readable text."""
    lines: list[str] = []
    flagged = sum(1 for f in report.findings if f.status == "flagged")
    needs_review = sum(1 for f in report.findings if f.status == "needs_review")
    lines.append(
        f"Integrity check: {len(report.findings)} finding(s) "
        f"({flagged} flagged, {needs_review} needs review) "
        f"in {report.elapsed_ms:.2f} ms"
    )
    if report.llm_status == "error":
        err_msg = _sanitize_display(report.llm_error or "unknown error", extra_secrets=extra_secrets)
        lines.append(f"LLM stage: ERROR ({err_msg}) — result is NOT clean.")
    elif report.llm_status == "ok":
        usage = report.llm_usage or {}
        lines.append(
            f"LLM stage: ok (model={report.llm_model_used}, "
            f"tokens={usage.get('total_tokens', 0)}, "
            f"rejected_ungrounded={report.llm_rejected_findings}, "
            f"{report.llm_elapsed_ms:.1f} ms)"
        )
    if report.findings:
        lines.append("")
        for idx, raw in enumerate(report.findings, start=1):
            f = raw.sanitized(extra_secrets=extra_secrets)
            tag = "NEEDS REVIEW" if f.status == "needs_review" else "FLAG"
            lines.append(f"{idx}. [{tag}] {f.rule} — {f.file}:{f.line}")
            lines.append(f"   Message: {f.message}")
            if f.before:
                lines.append(f"   Before:  {f.before}")
            if f.after:
                lines.append(f"   After:   {f.after}")
    if report.parse_errors:
        lines.append("")
        lines.append("Parse errors (skipped without executing):")
        for err in report.parse_errors:
            lines.append(f"  - {_sanitize_display(err, extra_secrets=extra_secrets)}")
    if report.skipped_files:
        lines.append("")
        lines.append(f"Skipped files: {len(report.skipped_files)}")
    return "\n".join(lines)
