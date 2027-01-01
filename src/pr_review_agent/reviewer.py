"""PR review orchestration: validate findings, filter diff lines and secrets, dedupe, post one review."""

from __future__ import annotations

import hashlib
import inspect
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from pr_review_agent.ast_checks import (
    collect_ast_anchors,
    collect_deterministic_ast_findings,
)
from pr_review_agent.config import Config
from pr_review_agent.context import build_caller_index, collect_full_file_context
from pr_review_agent.diff_parser import SkippedFile, filter_and_cap_files
from pr_review_agent.github_client import GitHubClient
from pr_review_agent.llm_client import GeminiClient, ReviewFinding
from pr_review_agent.prompts import (
    SPECIALIZED_PASSES,
    VERIFICATION_SYSTEM_INSTRUCTION,
    build_pass_system_instruction,
    build_review_prompt,
    build_verification_prompt,
    contains_secret,
    redact_secrets,
    strip_html_and_images,
)
from pr_review_agent.static_hints import collect_static_hints

_SEVERITY_RANK: dict[str, int] = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
}

_MARKER_PREFIX = "<!-- pr-review-agent:fp="
_MARKER_RE = re.compile(r"<!--\s*pr-review-agent:fp=([0-9a-f]{16,64})\s*-->")
_MAX_COMMENTS_PER_REVIEW = 50
DEFAULT_TRUSTED_COMMENT_LOGINS: frozenset[str] = frozenset({"github-actions[bot]"})


@dataclass(frozen=True)
class PreparedInlineComment:
    """Validated, redacted, deduplicated inline review comment ready for GitHub."""

    path: str
    line: int
    severity: str
    body: str
    fingerprint: str

    def to_github_comment(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "line": self.line,
            "side": "RIGHT",
            "body": self.body,
        }


@dataclass(frozen=True)
class ReviewOutput:
    """Structured review output and posting summary."""

    repo: str
    pr_number: int
    model_used: str
    fallback_used: bool
    thinking_level: str
    findings: tuple[ReviewFinding, ...]
    prepared_comments: tuple[PreparedInlineComment, ...]
    included_files: tuple[str, ...]
    skipped_files: tuple[SkippedFile, ...]
    total_diff_bytes: int
    truncated: bool
    dropped_out_of_diff: int = 0
    dropped_secrets: int = 0
    dropped_duplicates: int = 0
    dropped_capped: int = 0
    posted: bool = False
    review_id: int | None = None
    last_resort_used: bool = False
    models_used: tuple[str, ...] = ()


def compute_finding_fingerprint(path: str, line: int, issue: str) -> str:
    """Return a deterministic fingerprint for deduplicating findings across re-runs."""
    normalized_issue = " ".join(issue.lower().split())
    raw = f"{path}\n{line}\n{normalized_issue}".encode()
    return hashlib.sha256(raw).hexdigest()[:24]


def format_inline_comment_body(finding: ReviewFinding, fingerprint: str) -> str:
    """Format a validated finding as a concise GitHub inline comment with a dedupe marker."""
    label = finding.severity.upper()
    return (
        f"**[{label}]** {finding.issue}\n\n"
        f"**Suggested fix:** {finding.fix}\n\n"
        f"{_MARKER_PREFIX}{fingerprint} -->"
    )


def format_review_summary(
    *,
    comment_count: int,
    model_used: str,
    fallback_used: bool,
    thinking_level: str,
    skipped_files_count: int,
    truncated: bool,
    last_resort_used: bool = False,
    models_used: Sequence[str] = (),
) -> str:
    """Build a concise, secret-free summary body for the single PR review."""
    if last_resort_used:
        fallback_note = " (last-resort fallback)"
    elif fallback_used:
        fallback_note = " (fallback)"
    else:
        fallback_note = ""
    unique_models = tuple(dict.fromkeys(m for m in models_used if m))
    multi_model_note = (
        f", all models: {', '.join(f'`{m}`' for m in unique_models)}"
        if len(unique_models) > 1
        else ""
    )
    trunc_note = " Some files were omitted due to size or file caps." if truncated else ""
    plural = "comment" if comment_count == 1 else "comments"
    return (
        f"Automated AI code review posted {comment_count} inline {plural} "
        f"(model: `{model_used}`{fallback_note}{multi_model_note}, thinking: `{thinking_level}`, "
        f"skipped files: {skipped_files_count}).{trunc_note}\n\n"
        "<!-- pr-review-agent:summary -->"
    )


def extract_existing_agent_state(
    existing_comments: Sequence[dict[str, Any]],
    *,
    trusted_logins: frozenset[str] = DEFAULT_TRUSTED_COMMENT_LOGINS,
) -> tuple[set[str], set[tuple[str, int]]]:
    """Extract fingerprints and active (path, line) locations from trusted prior agent comments."""
    fingerprints: set[str] = set()
    active_locations: set[tuple[str, int]] = set()

    for comment in existing_comments:
        if not isinstance(comment, dict):
            continue
        user = comment.get("user")
        if not isinstance(user, dict) or user.get("login") not in trusted_logins:
            continue
        body = comment.get("body")
        if not isinstance(body, str):
            continue
        matches = _MARKER_RE.findall(body)
        if not matches:
            continue
        fingerprints.update(matches)
        path = comment.get("path")
        line = comment.get("line")
        if isinstance(path, str) and not isinstance(line, bool) and isinstance(line, int) and line >= 1:
            active_locations.add((path, line))

    return fingerprints, active_locations


def filter_and_prepare_comments(
    findings: Sequence[ReviewFinding],
    *,
    valid_lines_by_file: dict[str, frozenset[int]],
    existing_comments: Sequence[dict[str, Any]] = (),
    extra_secrets: Sequence[str] = (),
    max_comments: int = _MAX_COMMENTS_PER_REVIEW,
) -> tuple[tuple[PreparedInlineComment, ...], int, int, int, int]:
    """Validate lines against the diff, filter secrets, dedupe, and format inline comments.

    Returns (prepared_comments, dropped_out_of_diff, dropped_secrets, dropped_duplicates, dropped_capped).
    """
    existing_fps, existing_active_locs = extract_existing_agent_state(existing_comments)
    seen_fps: set[str] = set()
    seen_keys: set[tuple[str, int, str]] = set()

    prepared: list[PreparedInlineComment] = []
    dropped_out_of_diff = 0
    dropped_secrets = 0
    dropped_duplicates = 0
    dropped_capped = 0

    for finding in findings:
        allowed_lines = valid_lines_by_file.get(finding.file)
        if allowed_lines is None or finding.line not in allowed_lines:
            dropped_out_of_diff += 1
            continue

        if contains_secret(finding.file, extra_secrets=extra_secrets):
            dropped_secrets += 1
            continue
        if "<" in finding.file or ">" in finding.file or "![" in finding.file:
            dropped_out_of_diff += 1
            continue

        redacted_issue = strip_html_and_images(
            redact_secrets(finding.issue, extra_secrets=extra_secrets)
        )
        redacted_fix = strip_html_and_images(
            redact_secrets(finding.fix, extra_secrets=extra_secrets)
        )
        if not redacted_issue or not redacted_fix:
            dropped_out_of_diff += 1
            continue
        if contains_secret(redacted_issue, extra_secrets=extra_secrets) or contains_secret(
            redacted_fix, extra_secrets=extra_secrets
        ):
            dropped_secrets += 1
            continue

        clean_finding = ReviewFinding(
            file=finding.file,
            line=finding.line,
            severity=finding.severity,
            issue=redacted_issue,
            fix=redacted_fix,
        )
        fp = compute_finding_fingerprint(clean_finding.file, clean_finding.line, clean_finding.issue)
        dedupe_key = (
            clean_finding.file,
            clean_finding.line,
            " ".join(clean_finding.issue.lower().split()),
        )
        if (
            fp in existing_fps
            or fp in seen_fps
            or dedupe_key in seen_keys
            or (clean_finding.file, clean_finding.line) in existing_active_locs
        ):
            dropped_duplicates += 1
            continue

        body = format_inline_comment_body(clean_finding, fp)
        if contains_secret(body, extra_secrets=extra_secrets):
            dropped_secrets += 1
            continue

        if len(prepared) >= max_comments:
            dropped_capped += 1
            continue

        seen_fps.add(fp)
        seen_keys.add(dedupe_key)
        prepared.append(
            PreparedInlineComment(
                path=clean_finding.file,
                line=clean_finding.line,
                severity=clean_finding.severity,
                body=body,
                fingerprint=fp,
            )
        )

    return tuple(prepared), dropped_out_of_diff, dropped_secrets, dropped_duplicates, dropped_capped


def _merge_findings(batches: Sequence[Sequence[ReviewFinding]]) -> tuple[ReviewFinding, ...]:
    """Merge findings across specialized passes, keeping one best finding per (file, line)."""
    best_by_loc: dict[tuple[str, int], ReviewFinding] = {}
    for batch in batches:
        for finding in batch:
            key = (finding.file, finding.line)
            existing = best_by_loc.get(key)
            if existing is None:
                best_by_loc[key] = finding
                continue
            new_rank = _SEVERITY_RANK.get(finding.severity, 0)
            old_rank = _SEVERITY_RANK.get(existing.severity, 0)
            if new_rank > old_rank or (
                new_rank == old_rank and len(finding.issue) > len(existing.issue)
            ):
                best_by_loc[key] = finding
    return tuple(
        sorted(best_by_loc.values(), key=lambda f: (f.file, f.line, -_SEVERITY_RANK.get(f.severity, 0)))
    )


def _supports_system_instruction(review_fn: Any) -> bool:
    """Return True if review_fn accepts a system_instruction keyword argument."""
    try:
        sig = inspect.signature(review_fn)
    except (TypeError, ValueError):
        return False
    param = sig.parameters.get("system_instruction")
    if param is not None:
        return param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        )
    return any(p.kind is inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())


def _record_model(models_seen: list[str], model: str) -> None:
    if model and model not in models_seen:
        models_seen.append(model)


def _run_llm_passes(
    llm: GeminiClient,
    prompt: str,
    *,
    review_mode: str,
) -> tuple[tuple[ReviewFinding, ...], str, bool, bool, str, tuple[str, ...]]:
    if review_mode != "multi":
        res = llm.review(prompt)
        models = (res.model_used,) if res.model_used else ()
        return res.findings, res.model_used, res.fallback_used, res.last_resort_used, res.thinking_level, models

    accepts_sys = _supports_system_instruction(llm.review)
    batches: list[Sequence[ReviewFinding]] = []
    models_seen: list[str] = []
    model_used = ""
    fallback_used = False
    last_resort_used = False
    thinking_level = ""
    for _pass_name, pass_focus in SPECIALIZED_PASSES:
        sys_prompt = build_pass_system_instruction(pass_focus)
        if accepts_sys:
            res = llm.review(prompt, system_instruction=sys_prompt)
        else:
            res = llm.review(prompt)
        batches.append(res.findings)
        if res.model_used:
            model_used = res.model_used
            _record_model(models_seen, res.model_used)
        fallback_used = fallback_used or res.fallback_used
        last_resort_used = last_resort_used or res.last_resort_used
        thinking_level = res.thinking_level
    return (
        _merge_findings(batches),
        model_used,
        fallback_used,
        last_resort_used,
        thinking_level,
        tuple(models_seen),
    )


def review_pull_request(
    repo: str,
    pr_number: int,
    config: Config,
    *,
    github_client: GitHubClient | None = None,
    llm_client: GeminiClient | None = None,
    post_comments: bool = False,
) -> ReviewOutput:
    """Run a PR review, validate/filter/dedupe findings, and optionally post ONE COMMENT review."""
    gh = github_client or GitHubClient(
        api_base=config.github_api_base,
        token=config.github_token,
        timeout_seconds=config.request_timeout_seconds,
    )
    llm = llm_client or GeminiClient(config)

    metadata = gh.fetch_pull_request(repo, pr_number)
    raw_files = gh.fetch_pull_request_files(repo, pr_number)
    filtered = filter_and_cap_files(
        raw_files,
        max_file_diff_bytes=config.max_file_diff_bytes,
        max_total_diff_bytes=config.max_total_diff_bytes,
        max_files=config.max_files,
    )

    included_files = tuple(item.filename for item in filtered.files)
    if not filtered.files:
        return ReviewOutput(
            repo=repo,
            pr_number=pr_number,
            model_used=config.gemini_model,
            fallback_used=False,
            thinking_level=config.gemini_thinking_level,
            findings=(),
            prepared_comments=(),
            included_files=(),
            skipped_files=filtered.skipped,
            total_diff_bytes=0,
            truncated=filtered.truncated,
        )

    extra_secrets = tuple(s for s in (config.gemini_api_key, config.github_token) if s)
    file_contents = collect_full_file_context(
        repo,
        metadata.head_sha,
        included_files,
        gh,
    )
    caller_index = build_caller_index(file_contents)
    static_hint_lines: tuple[str, ...] = ()
    if config.enable_static_hints:
        hints = collect_static_hints(
            file_contents,
            allowed_files=included_files,
            extra_secrets=extra_secrets,
        )
        static_hint_lines = tuple(
            f"[{h.tool}:{h.rule_id}] {h.file}:L{h.line} {h.message}" for h in hints
        )
    valid_lines_by_file = {item.filename: item.new_lines for item in filtered.files}
    ast_sources: dict[str, str] = {}
    ast_anchor_lines: tuple[str, ...] = ()
    if config.enable_ast_checks:
        ast_sources = dict(file_contents)
        for item in filtered.files:
            if (
                item.filename not in ast_sources
                and item.filename.endswith(".py")
                and item.status == "added"
            ):
                reconstructed = "\n".join(
                    ln[1:]
                    for ln in item.patch.splitlines()
                    if ln.startswith("+") and not ln.startswith("+++ ")
                )
                if reconstructed:
                    ast_sources[item.filename] = reconstructed
        ast_anchor_lines = collect_ast_anchors(
            ast_sources,
            valid_lines_by_file=valid_lines_by_file,
            extra_secrets=extra_secrets,
        )
    prompt = build_review_prompt(
        metadata,
        filtered,
        extra_secrets=extra_secrets,
        file_contents=file_contents,
        caller_index=caller_index,
        static_hints=static_hint_lines,
        ast_anchors=ast_anchor_lines,
    )
    raw_findings, model_used, fallback_used, last_resort_used, thinking_level, models_tuple = (
        _run_llm_passes(
            llm,
            prompt,
            review_mode=config.review_mode,
        )
    )
    models_seen = list(models_tuple)

    if config.enable_verification_pass and raw_findings and _supports_system_instruction(llm.review):
        draft_findings = raw_findings
        candidate_dicts = [
            {
                "file": f.file,
                "line": f.line,
                "severity": f.severity,
                "issue": f.issue,
                "fix": f.fix,
            }
            for f in draft_findings
        ]
        verify_prompt = build_verification_prompt(
            prompt,
            candidate_dicts,
            extra_secrets=extra_secrets,
        )
        verify_res = llm.review(
            verify_prompt,
            system_instruction=VERIFICATION_SYSTEM_INSTRUCTION,
        )
        raw_findings = _merge_findings((draft_findings, verify_res.findings))
        if verify_res.model_used:
            model_used = verify_res.model_used
            _record_model(models_seen, verify_res.model_used)
        fallback_used = fallback_used or verify_res.fallback_used
        last_resort_used = last_resort_used or verify_res.last_resort_used
        thinking_level = verify_res.thinking_level

    if config.enable_ast_checks and ast_sources:
        deterministic_findings = collect_deterministic_ast_findings(
            ast_sources,
            valid_lines_by_file=valid_lines_by_file,
            extra_secrets=extra_secrets,
        )
        if deterministic_findings:
            existing_locs = {(f.file, f.line) for f in raw_findings}
            merged_list = list(raw_findings)
            for det in deterministic_findings:
                if (det.file, det.line) not in existing_locs:
                    merged_list.append(det)
                    existing_locs.add((det.file, det.line))
            raw_findings = tuple(merged_list)

    scoped_findings = tuple(
        f
        for f in raw_findings
        if f.file in valid_lines_by_file and f.line in valid_lines_by_file[f.file]
    )

    existing_comments: list[dict[str, Any]] = []
    if post_comments:
        existing_comments = gh.list_pull_request_review_comments(repo, pr_number)

    prepared, dropped_out_of_diff, dropped_secrets, dropped_duplicates, dropped_capped = (
        filter_and_prepare_comments(
            raw_findings,
            valid_lines_by_file=valid_lines_by_file,
            existing_comments=existing_comments,
            extra_secrets=extra_secrets,
        )
    )

    posted = False
    review_id: int | None = None
    if post_comments and prepared:
        summary_body = format_review_summary(
            comment_count=len(prepared),
            model_used=model_used,
            fallback_used=fallback_used,
            thinking_level=thinking_level,
            skipped_files_count=len(filtered.skipped),
            truncated=filtered.truncated,
            last_resort_used=last_resort_used,
            models_used=models_seen,
        )
        if contains_secret(summary_body, extra_secrets=extra_secrets):
            summary_body = redact_secrets(summary_body, extra_secrets=extra_secrets)
        if contains_secret(summary_body, extra_secrets=extra_secrets):
            raise RuntimeError("Refusing to post review summary containing a potential secret")

        response = gh.post_pull_request_review(
            repo,
            pr_number,
            commit_id=metadata.head_sha,
            body=summary_body,
            comments=[c.to_github_comment() for c in prepared],
        )
        posted = True
        raw_id = response.get("id")
        if not isinstance(raw_id, bool) and isinstance(raw_id, int):
            review_id = raw_id

    return ReviewOutput(
        repo=repo,
        pr_number=pr_number,
        model_used=model_used,
        fallback_used=fallback_used,
        thinking_level=thinking_level,
        findings=scoped_findings,
        prepared_comments=prepared,
        included_files=included_files,
        skipped_files=filtered.skipped,
        total_diff_bytes=filtered.total_bytes,
        truncated=filtered.truncated,
        dropped_out_of_diff=dropped_out_of_diff,
        dropped_secrets=dropped_secrets,
        dropped_duplicates=dropped_duplicates,
        dropped_capped=dropped_capped,
        posted=posted,
        review_id=review_id,
        last_resort_used=last_resort_used,
        models_used=tuple(models_seen),
    )
