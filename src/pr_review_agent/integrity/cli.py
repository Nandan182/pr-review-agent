"""Local CLI for the rule-based test-integrity checker (never posts to GitHub)."""

from __future__ import annotations

import argparse
import os
from collections.abc import Sequence
from pathlib import Path

from pr_review_agent.config import Config, ConfigError
from pr_review_agent.integrity.diff_loader import (
    load_directory_context,
    load_git_context,
)
from pr_review_agent.integrity.llm_stage import run_llm_integrity_stage
from pr_review_agent.integrity.models import CheckReport, format_json, format_text
from pr_review_agent.integrity.rules import check_changes
from pr_review_agent.prompts import redact_secrets


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Rule-based checker for code changes that cheat tests (local output only)."
    )
    parser.add_argument("--base-dir", type=Path, help="Base snapshot directory.")
    parser.add_argument("--head-dir", type=Path, help="Head snapshot directory.")
    parser.add_argument("--base-ref", help="Base git ref.")
    parser.add_argument("--head-ref", help="Head git ref.")
    parser.add_argument("--repo-dir", type=Path, default=None, help="Git repository path.")
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument("--output", type=Path, default=None, help="Optional local output file.")
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit 1 if any 'flagged' finding is reported.",
    )
    parser.add_argument(
        "--use-llm",
        action="store_true",
        help="Run optional tool-free Gemini second stage alongside static rules.",
    )
    parser.add_argument("--model", default=None, help="Optional Gemini model override.")
    parser.add_argument(
        "--no-fallback",
        action="store_true",
        help="Disable fallback models when --use-llm is enabled.",
    )
    parser.add_argument("--thinking-level", default=None, help="Optional Gemini thinking level.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    has_dirs = args.base_dir is not None or args.head_dir is not None
    has_refs = args.base_ref is not None or args.head_ref is not None

    if has_dirs == has_refs:
        print("Error: specify either --base-dir/--head-dir OR --base-ref/--head-ref.")
        return 2

    extra_secrets = tuple(
        s for s in (os.environ.get("GEMINI_API_KEY", ""), os.environ.get("GITHUB_TOKEN", "")) if s
    )
    extra_tests: dict[str, str] = {}
    try:
        if has_dirs:
            if args.base_dir is None or args.head_dir is None:
                print("Error: both --base-dir and --head-dir are required.")
                return 2
            changes, skipped, extra_tests = load_directory_context(args.base_dir, args.head_dir)
        else:
            if not args.base_ref or not args.head_ref:
                print("Error: both --base-ref and --head-ref are required.")
                return 2
            changes, skipped, extra_tests = load_git_context(
                args.base_ref,
                args.head_ref,
                repo_dir=args.repo_dir,
            )
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Error: {redact_secrets(str(exc), extra_secrets=extra_secrets)}")
        return 2

    report = check_changes(changes, skipped_files=skipped, extra_test_sources=extra_tests)

    if args.use_llm:
        env = dict(os.environ)
        if args.model is not None:
            env["GEMINI_MODEL"] = args.model
        if args.no_fallback:
            env["GEMINI_FALLBACK_MODEL"] = ""
            env["GEMINI_LAST_RESORT_MODEL"] = ""
        if args.thinking_level is not None:
            env["GEMINI_THINKING_LEVEL"] = args.thinking_level
        try:
            config = Config.from_env(env)
        except ConfigError as exc:
            print(f"Error: {redact_secrets(str(exc), extra_secrets=extra_secrets)}")
            return 2

        llm_res = run_llm_integrity_stage(
            changes,
            config,
            extra_test_sources=extra_tests,
        )
        combined = tuple(
            sorted(
                (*report.findings, *llm_res.findings),
                key=lambda f: (f.file, f.line, f.rule, f.status),
            )
        )
        report = CheckReport(
            findings=combined,
            skipped_files=report.skipped_files,
            parse_errors=report.parse_errors,
            elapsed_ms=report.elapsed_ms + llm_res.elapsed_ms,
            llm_status=llm_res.status,
            llm_error=llm_res.error,
            llm_model_used=llm_res.model_used,
            llm_usage=llm_res.usage,
            llm_rejected_findings=llm_res.rejected_count,
            llm_elapsed_ms=llm_res.elapsed_ms,
            llm_truncated=llm_res.truncated,
        )

    rendered = format_json(report) if args.format == "json" else format_text(report)
    rendered = redact_secrets(rendered, extra_secrets=extra_secrets)

    if args.output is not None:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if report.llm_status == "error":
        return 2
    if args.fail_on_findings and any(f.status == "flagged" for f in report.findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
