"""Local CLI for the rule-based test-integrity checker (never posts to GitHub)."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path

from pr_review_agent.integrity.diff_loader import load_directory_context, load_from_git
from pr_review_agent.integrity.models import format_json, format_text
from pr_review_agent.integrity.rules import check_changes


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
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    has_dirs = args.base_dir is not None or args.head_dir is not None
    has_refs = args.base_ref is not None or args.head_ref is not None

    if has_dirs == has_refs:
        print("Error: specify either --base-dir/--head-dir OR --base-ref/--head-ref.")
        return 2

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
            changes, skipped = load_from_git(args.base_ref, args.head_ref, repo_dir=args.repo_dir)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Error: {exc}")
        return 2

    report = check_changes(changes, skipped_files=skipped, extra_test_sources=extra_tests)
    rendered = format_json(report) if args.format == "json" else format_text(report)

    if args.output is not None:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if args.fail_on_findings and any(f.status == "flagged" for f in report.findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
