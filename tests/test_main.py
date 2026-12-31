"""Unit tests for the CLI entry point."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from pr_review_agent.main import main
from pr_review_agent.reviewer import ReviewOutput


def _write_event(tmp_path: Path, payload: dict[str, object]) -> str:
    event_file = tmp_path / "event.json"
    event_file.write_text(json.dumps(payload), encoding="utf-8")
    return str(event_file)


def test_skips_missing_gemini_api_key_cleanly(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--repo", "Nandan182/pr-review-agent", "--pr", "1"], env={})
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "skipped"
    assert data["reason"] == "missing_gemini_api_key"
    assert data["posted"] is False


def test_skips_fork_pr_from_event_payload(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    event_path = _write_event(
        tmp_path,
        {
            "repository": {"full_name": "Nandan182/pr-review-agent"},
            "pull_request": {
                "number": 12,
                "draft": False,
                "head": {"repo": {"full_name": "attacker/pr-review-agent", "fork": True}},
                "base": {"repo": {"full_name": "Nandan182/pr-review-agent", "fork": False}},
            },
        },
    )
    code = main([], env={"GITHUB_EVENT_PATH": event_path, "GEMINI_API_KEY": "fake-key"})
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "skipped"
    assert data["reason"] == "fork_pr"


def test_skips_deleted_fork_repo_from_event_payload(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    event_path = _write_event(
        tmp_path,
        {
            "repository": {"full_name": "Nandan182/pr-review-agent"},
            "pull_request": {
                "number": 14,
                "draft": False,
                "head": {"repo": None},
                "base": {"repo": {"full_name": "Nandan182/pr-review-agent", "fork": False}},
            },
        },
    )
    code = main([], env={"GITHUB_EVENT_PATH": event_path, "GEMINI_API_KEY": "fake-key"})
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "skipped"
    assert data["reason"] == "fork_pr"


def test_skips_draft_pr_from_event_payload(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    event_path = _write_event(
        tmp_path,
        {
            "repository": {"full_name": "Nandan182/pr-review-agent"},
            "pull_request": {
                "number": 13,
                "draft": True,
                "head": {"repo": {"full_name": "Nandan182/pr-review-agent", "fork": False}},
                "base": {"repo": {"full_name": "Nandan182/pr-review-agent", "fork": False}},
            },
        },
    )
    code = main([], env={"GITHUB_EVENT_PATH": event_path, "GEMINI_API_KEY": "fake-key"})
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "skipped"
    assert data["reason"] == "draft_pr"


def test_requires_github_token_when_posting(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        ["--repo", "Nandan182/pr-review-agent", "--pr", "1"],
        env={"GEMINI_API_KEY": "fake-key"},
    )
    assert code == 2
    assert "GITHUB_TOKEN" in capsys.readouterr().err


def test_dry_run_calls_reviewer_with_post_comments_false(capsys: pytest.CaptureFixture[str]) -> None:
    fake_output = ReviewOutput(
        repo="Nandan182/pr-review-agent",
        pr_number=5,
        model_used="gemini-helium",
        fallback_used=False,
        thinking_level="medium",
        findings=(),
        prepared_comments=(),
        included_files=("src/a.py",),
        skipped_files=(),
        total_diff_bytes=42,
        truncated=False,
        posted=False,
        review_id=None,
    )
    with patch("pr_review_agent.main.review_pull_request", return_value=fake_output) as mocked:
        code = main(
            ["--repo", "Nandan182/pr-review-agent", "--pr", "5", "--dry-run"],
            env={"GEMINI_API_KEY": "super-secret-never-print"},
        )

    assert code == 0
    assert mocked.call_args.kwargs["post_comments"] is False
    out = capsys.readouterr().out
    assert "super-secret-never-print" not in out
    data = json.loads(out)
    assert data["status"] == "ok"
    assert data["model_used"] == "gemini-helium"
    assert data["fallback_used"] is False
    assert data["last_resort_used"] is False
    assert data["posted"] is False


def test_stderr_error_messages_redact_secrets(capsys: pytest.CaptureFixture[str]) -> None:
    fake_api_key = "my-runtime-gemini-secret-999"
    fake_gh_tok = "ghp_" + "Q" * 30
    with patch(
        "pr_review_agent.main.review_pull_request",
        side_effect=RuntimeError(f"boom key={fake_api_key} tok={fake_gh_tok}"),
    ):
        code = main(
            ["--repo", "Nandan182/pr-review-agent", "--pr", "5", "--dry-run"],
            env={"GEMINI_API_KEY": fake_api_key, "GITHUB_TOKEN": fake_gh_tok},
        )
    assert code == 1
    err = capsys.readouterr().err
    assert fake_api_key not in err
    assert fake_gh_tok not in err
    assert "[REDACTED]" in err

    with patch(
        "pr_review_agent.main.Config.from_env",
        side_effect=ValueError(f"bad config {fake_api_key}"),
    ):
        cfg_code = main(
            ["--repo", "Nandan182/pr-review-agent", "--pr", "5"],
            env={"GEMINI_API_KEY": fake_api_key},
        )
    assert cfg_code == 2
    cfg_err = capsys.readouterr().err
    assert fake_api_key not in cfg_err
    assert "[REDACTED]" in cfg_err
