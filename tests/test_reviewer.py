"""End-to-end Phase 2 orchestration tests using mocked GitHub and Gemini APIs."""

from __future__ import annotations

import json
import urllib.request

from pr_review_agent.config import Config
from pr_review_agent.github_client import GitHubClient
from pr_review_agent.llm_client import GeminiClient
from pr_review_agent.reviewer import review_pull_request


def test_review_pull_request_mocked_end_to_end_never_posts_comments() -> None:
    gh_methods: list[str] = []

    def fake_gh(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        gh_methods.append(req.get_method())
        if req.full_url.endswith("/pulls/9"):
            return 200, json.dumps(
                {
                    "title": "Add auth helper",
                    "body": "Simple helper",
                    "base": {"sha": "b" * 40},
                    "head": {"sha": "h" * 40},
                    "html_url": "https://github.com/Nandan182/pr-review-agent/pull/9",
                }
            ).encode("utf-8")
        return 200, json.dumps(
            [
                {"filename": "uv.lock", "status": "modified", "patch": "@@ -1 +1 @@\n+lock"},
                {"filename": "logo.png", "status": "added", "patch": None},
                {
                    "filename": "src/auth.py",
                    "status": "modified",
                    "patch": "@@ -1,1 +1,2 @@\n def check(a, b):\n+    return a == b",
                },
            ]
        ).encode("utf-8")

    def fake_gemini(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        findings = [
            {
                "file": "src/auth.py",
                "line": 2,
                "severity": "medium",
                "issue": "Non-constant-time token comparison.",
                "fix": "Use hmac.compare_digest(a, b).",
            },
            {
                "file": "src/not_in_diff.py",
                "line": 1,
                "severity": "low",
                "issue": "Hallucinated file should be dropped.",
                "fix": "Ignore.",
            },
        ]
        body = {"candidates": [{"content": {"parts": [{"text": json.dumps(findings)}]}}]}
        return 200, json.dumps(body).encode("utf-8")

    config = Config(gemini_api_key="fake-key-only", max_file_diff_bytes=5000, max_total_diff_bytes=10000)
    output = review_pull_request(
        "Nandan182/pr-review-agent",
        9,
        config,
        github_client=GitHubClient(transport=fake_gh),
        llm_client=GeminiClient(config, transport=fake_gemini),
    )

    assert gh_methods == ["GET", "GET"]
    assert output.model_used == "gemini-helium"
    assert output.fallback_used is False
    assert output.thinking_level == "medium"
    assert output.included_files == ("src/auth.py",)
    assert {s.filename for s in output.skipped_files} == {"uv.lock", "logo.png"}
    assert len(output.findings) == 1
    assert output.findings[0].file == "src/auth.py"
    assert output.findings[0].line == 2


def test_skips_gemini_call_when_all_files_filtered_out() -> None:
    llm_called = False

    def fake_gh(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        if req.full_url.endswith("/pulls/10"):
            return 200, json.dumps({"title": "Deps", "body": "", "base": {}, "head": {}}).encode("utf-8")
        return 200, json.dumps(
            [{"filename": "package-lock.json", "status": "modified", "patch": "@@ -1 +1 @@\n+x"}]
        ).encode("utf-8")

    def fake_gemini(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        nonlocal llm_called
        llm_called = True
        return 200, b"{}"

    config = Config(gemini_api_key="fake-key-only")
    output = review_pull_request(
        "Nandan182/pr-review-agent",
        10,
        config,
        github_client=GitHubClient(transport=fake_gh),
        llm_client=GeminiClient(config, transport=fake_gemini),
    )

    assert llm_called is False
    assert output.findings == ()
    assert output.included_files == ()
    assert len(output.skipped_files) == 1
