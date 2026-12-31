"""CLI entry point for running pr-review-agent locally or inside GitHub Actions."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from pr_review_agent.config import Config, ConfigError
from pr_review_agent.github_client import GitHubAPIError, validate_repo_and_pr
from pr_review_agent.llm_client import LLMAPIError, LLMValidationError
from pr_review_agent.prompts import redact_secrets
from pr_review_agent.reviewer import review_pull_request

_MAX_EVENT_BYTES = 5 * 1024 * 1024


@dataclass(frozen=True)
class EventTarget:
    """Validated target repository and PR number resolved from event payload or CLI flags."""

    repo: str
    pr_number: int
    skip_reason: str | None = None


def _load_github_event(event_path: str) -> dict[str, object]:
    path = Path(event_path)
    if not path.is_file():
        raise ValueError("GITHUB_EVENT_PATH does not point to an existing file")
    size = path.stat().st_size
    if size > _MAX_EVENT_BYTES:
        raise ValueError("GitHub event payload exceeds maximum allowed size")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("GitHub event payload must be a JSON object")  # noqa: TRY004 - preserves ValueError contract
    return data


def resolve_target(
    *,
    cli_repo: str | None,
    cli_pr: int | None,
    env: Mapping[str, str],
) -> EventTarget:
    """Resolve repo/PR number from CLI flags or GitHub Actions pull_request event payload."""
    if cli_repo is not None or cli_pr is not None:
        if not cli_repo or cli_pr is None:
            raise ValueError("Both --repo and --pr must be provided together")
        validate_repo_and_pr(cli_repo, cli_pr)
        return EventTarget(repo=cli_repo, pr_number=cli_pr)

    event_path = env.get("GITHUB_EVENT_PATH", "").strip()
    if not event_path:
        raise ValueError("Provide --repo and --pr, or set GITHUB_EVENT_PATH")

    event = _load_github_event(event_path)
    pr = event.get("pull_request")
    if not isinstance(pr, dict):
        raise ValueError("Event payload does not contain a pull_request object")  # noqa: TRY004 - preserves ValueError contract

    repo_obj = event.get("repository")
    repo_name = ""
    if isinstance(repo_obj, dict) and isinstance(repo_obj.get("full_name"), str):
        repo_name = repo_obj["full_name"]
    else:
        repo_name = env.get("GITHUB_REPOSITORY", "").strip()

    pr_number = pr.get("number")
    validate_repo_and_pr(repo_name, pr_number)  # type: ignore[arg-type]

    if pr.get("draft") is True:
        return EventTarget(repo=repo_name, pr_number=pr_number, skip_reason="draft_pr")  # type: ignore[arg-type]

    head = pr.get("head")
    base = pr.get("base")
    if isinstance(head, dict) and isinstance(base, dict):
        head_repo = head.get("repo")
        base_repo = base.get("repo")
        if not isinstance(head_repo, dict) or not isinstance(base_repo, dict):
            return EventTarget(
                repo=repo_name,
                pr_number=pr_number,  # type: ignore[arg-type]
                skip_reason="fork_pr",
            )
        head_full = head_repo.get("full_name")
        base_full = base_repo.get("full_name")
        if not isinstance(head_full, str) or not isinstance(base_full, str) or head_full != base_full or head_repo.get("fork") is True:
            return EventTarget(
                repo=repo_name,
                pr_number=pr_number,  # type: ignore[arg-type]
                skip_reason="fork_pr",
            )

    return EventTarget(repo=repo_name, pr_number=pr_number)  # type: ignore[arg-type]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="AI pull request review agent (comment-only).")
    parser.add_argument("--repo", help="GitHub repository in 'owner/name' format.")
    parser.add_argument("--pr", type=int, help="Pull request number.")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Analyze the PR and print a safe summary without posting a review.",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> int:
    """Run the CLI and return a process exit code."""
    runtime_env = os.environ if env is None else env
    args = build_parser().parse_args(argv)
    env_secrets = tuple(
        s for s in (runtime_env.get("GEMINI_API_KEY", ""), runtime_env.get("GITHUB_TOKEN", "")) if s
    )

    try:
        config = Config.from_env(runtime_env)
        target = resolve_target(cli_repo=args.repo, cli_pr=args.pr, env=runtime_env)
    except (ConfigError, ValueError, json.JSONDecodeError) as exc:
        safe_msg = redact_secrets(str(exc), extra_secrets=env_secrets)
        print(f"Configuration error: {safe_msg}", file=sys.stderr)
        return 2

    if target.skip_reason is not None:
        print(
            json.dumps(
                {
                    "status": "skipped",
                    "reason": target.skip_reason,
                    "repo": target.repo,
                    "pr_number": target.pr_number,
                    "posted": False,
                }
            )
        )
        return 0

    if not config.gemini_api_key:
        print(
            json.dumps(
                {
                    "status": "skipped",
                    "reason": "missing_gemini_api_key",
                    "repo": target.repo,
                    "pr_number": target.pr_number,
                    "posted": False,
                }
            )
        )
        return 0

    post_comments = not args.dry_run
    if post_comments and not config.github_token:
        print("Configuration error: GITHUB_TOKEN is required when posting reviews", file=sys.stderr)
        return 2

    try:
        result = review_pull_request(
            target.repo,
            target.pr_number,
            config,
            post_comments=post_comments,
        )
    except (GitHubAPIError, LLMAPIError, LLMValidationError, RuntimeError, ValueError) as exc:
        extra_secrets = tuple(
            s
            for s in (*env_secrets, config.gemini_api_key, config.github_token)
            if s
        )
        safe_msg = redact_secrets(str(exc), extra_secrets=extra_secrets)
        print(f"Review failed: {safe_msg}", file=sys.stderr)
        return 1

    summary = {
        "status": "ok",
        "repo": result.repo,
        "pr_number": result.pr_number,
        "model_used": result.model_used,
        "fallback_used": result.fallback_used,
        "last_resort_used": result.last_resort_used,
        "thinking_level": result.thinking_level,
        "included_files": len(result.included_files),
        "skipped_files": len(result.skipped_files),
        "total_diff_bytes": result.total_diff_bytes,
        "truncated": result.truncated,
        "findings": len(result.findings),
        "comments_prepared": len(result.prepared_comments),
        "dropped_out_of_diff": result.dropped_out_of_diff,
        "dropped_secrets": result.dropped_secrets,
        "dropped_duplicates": result.dropped_duplicates,
        "dropped_capped": result.dropped_capped,
        "posted": result.posted,
        "review_id": result.review_id,
    }
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
