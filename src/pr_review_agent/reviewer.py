"""Phase 2 orchestration: fetch diff, filter/cap, review with Gemini, return strict findings."""

from __future__ import annotations

from dataclasses import dataclass

from pr_review_agent.config import Config
from pr_review_agent.diff_parser import SkippedFile, filter_and_cap_files
from pr_review_agent.github_client import GitHubClient
from pr_review_agent.llm_client import GeminiClient, ReviewFinding
from pr_review_agent.prompts import build_review_prompt


@dataclass(frozen=True)
class ReviewOutput:
    """Structured review output without posting comments to GitHub."""

    repo: str
    pr_number: int
    model_used: str
    fallback_used: bool
    thinking_level: str
    findings: tuple[ReviewFinding, ...]
    included_files: tuple[str, ...]
    skipped_files: tuple[SkippedFile, ...]
    total_diff_bytes: int
    truncated: bool


def review_pull_request(
    repo: str,
    pr_number: int,
    config: Config,
    *,
    github_client: GitHubClient | None = None,
    llm_client: GeminiClient | None = None,
) -> ReviewOutput:
    """Run an end-to-end read-only PR review and return validated findings (does not post comments)."""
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
            included_files=(),
            skipped_files=filtered.skipped,
            total_diff_bytes=0,
            truncated=filtered.truncated,
        )

    extra_secrets = tuple(s for s in (config.gemini_api_key, config.github_token) if s)
    prompt = build_review_prompt(metadata, filtered, extra_secrets=extra_secrets)
    result = llm.review(prompt)

    allowed_paths = set(included_files)
    scoped_findings = tuple(f for f in result.findings if f.file in allowed_paths)

    return ReviewOutput(
        repo=repo,
        pr_number=pr_number,
        model_used=result.model_used,
        fallback_used=result.fallback_used,
        thinking_level=result.thinking_level,
        findings=scoped_findings,
        included_files=included_files,
        skipped_files=filtered.skipped,
        total_diff_bytes=filtered.total_bytes,
        truncated=filtered.truncated,
    )
