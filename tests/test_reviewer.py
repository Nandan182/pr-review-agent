"""End-to-end Phase 2 & 3 orchestration tests using mocked GitHub and Gemini APIs."""

from __future__ import annotations

import json
import urllib.request
from typing import Any

import pytest

from pr_review_agent.config import Config
from pr_review_agent.github_client import GitHubClient
from pr_review_agent.llm_client import GeminiClient, LLMReviewResult, ReviewFinding
from pr_review_agent.reviewer import (
    compute_finding_fingerprint,
    filter_and_prepare_comments,
    format_review_summary,
    review_pull_request,
)


def _pr_meta() -> bytes:
    return json.dumps(
        {
            "title": "Add auth helper",
            "body": "Simple helper",
            "base": {"sha": "b" * 40},
            "head": {"sha": "a" * 40},
            "html_url": "https://github.com/Nandan182/pr-review-agent/pull/9",
        }
    ).encode("utf-8")


def _pr_files() -> bytes:
    return json.dumps(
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


def test_review_pull_request_mocked_end_to_end_dry_run_never_posts() -> None:
    gh_methods: list[str] = []

    def fake_gh(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        gh_methods.append(req.get_method())
        if "/contents/" in req.full_url:
            return 404, b"{}"
        if req.full_url.endswith("/pulls/9"):
            return 200, _pr_meta()
        return 200, _pr_files()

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
                "file": "src/auth.py",
                "line": 99,
                "severity": "low",
                "issue": "Line outside diff hunk should be dropped.",
                "fix": "Ignore.",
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
        post_comments=False,
    )

    assert gh_methods and all(m == "GET" for m in gh_methods)
    assert output.posted is False
    assert output.model_used == "gemini-helium"
    assert output.fallback_used is False
    assert output.last_resort_used is False
    assert output.thinking_level == "medium"
    assert output.included_files == ("src/auth.py",)
    assert {s.filename for s in output.skipped_files} == {"uv.lock", "logo.png"}
    assert len(output.findings) == 1
    assert output.findings[0].file == "src/auth.py"
    assert output.findings[0].line == 2
    assert output.dropped_out_of_diff == 2


def test_posts_single_comment_review_and_skips_duplicates_on_rerun() -> None:
    posted_reviews: list[dict[str, Any]] = []
    stored_comments: list[dict[str, Any]] = []
    fake_secret = "ghp_" + "S" * 30

    def fake_gh(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        if req.get_method() == "GET" and "/contents/" in req.full_url:
            return 404, b"{}"
        if req.get_method() == "GET" and req.full_url.endswith("/pulls/9"):
            return 200, _pr_meta()
        if req.get_method() == "GET" and "/pulls/9/files" in req.full_url:
            return 200, _pr_files()
        if req.get_method() == "GET" and "/pulls/9/comments" in req.full_url:
            return 200, json.dumps(stored_comments).encode("utf-8")
        if req.get_method() == "POST" and req.full_url.endswith("/pulls/9/reviews"):
            payload = json.loads(req.data.decode("utf-8"))  # type: ignore[union-attr]
            posted_reviews.append(payload)
            for c in payload["comments"]:
                stored_comments.append({**c, "user": {"login": "github-actions[bot]"}})
            return 200, json.dumps({"id": 501}).encode("utf-8")
        raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

    def fake_gemini(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        findings = [
            {
                "file": "src/auth.py",
                "line": 2,
                "severity": "high",
                "issue": f"Non-constant-time comparison leaking {fake_secret}.",
                "fix": "Use hmac.compare_digest(a, b).",
            },
            {
                "file": "src/auth.py",
                "line": 2,
                "severity": "high",
                "issue": f"Non-constant-time comparison leaking {fake_secret}.",
                "fix": "Use hmac.compare_digest(a, b).",
            },
            {
                "file": "src/auth.py",
                "line": 50,
                "severity": "low",
                "issue": "Not in diff.",
                "fix": "Drop.",
            },
        ]
        body = {"candidates": [{"content": {"parts": [{"text": json.dumps(findings)}]}}]}
        return 200, json.dumps(body).encode("utf-8")

    config = Config(gemini_api_key="fake-key-only", github_token="fake-gh-tok-12345")
    gh = GitHubClient(token=config.github_token, transport=fake_gh)
    llm = GeminiClient(config, transport=fake_gemini)

    # Run 1: posts exactly ONE review with ONE redacted inline comment
    out1 = review_pull_request(
        "Nandan182/pr-review-agent",
        9,
        config,
        github_client=gh,
        llm_client=llm,
        post_comments=True,
    )
    assert out1.posted is True
    assert out1.review_id == 501
    assert out1.dropped_out_of_diff == 1
    assert out1.dropped_duplicates == 1
    assert len(posted_reviews) == 1
    assert posted_reviews[0]["event"] == "COMMENT"
    assert posted_reviews[0]["commit_id"] == "a" * 40
    assert len(posted_reviews[0]["comments"]) == 1
    posted_body = posted_reviews[0]["comments"][0]["body"]
    assert fake_secret not in posted_body
    assert "[REDACTED]" in posted_body
    assert "<!-- pr-review-agent:fp=" in posted_body

    # Run 2 (re-run with exact same output): posts NOTHING
    out2 = review_pull_request(
        "Nandan182/pr-review-agent",
        9,
        config,
        github_client=gh,
        llm_client=llm,
        post_comments=True,
    )
    assert out2.posted is False
    assert out2.review_id is None
    assert out2.dropped_duplicates == 2
    assert len(posted_reviews) == 1


def test_dedupe_skips_reworded_active_agent_comment_but_ignores_human_spoof_and_outdated() -> None:
    fp = compute_finding_fingerprint("src/auth.py", 2, "Original issue wording")
    spoof_fp = compute_finding_fingerprint("src/auth.py", 5, "Real finding")
    existing = [
        {
            "path": "src/auth.py",
            "line": 2,
            "user": {"login": "github-actions[bot]"},
            "body": f"Old note\n<!-- pr-review-agent:fp={fp} -->",
        },
        {
            "path": "src/auth.py",
            "line": 3,
            "user": {"login": "reviewer-human"},
            "body": "Human comment without agent marker",
        },
        {
            "path": "src/auth.py",
            "line": None,
            "user": {"login": "github-actions[bot]"},
            "body": "<!-- pr-review-agent:fp=aaaaaaaaaaaaaaaaaaaaaaaa -->",
        },
        {
            "path": "src/auth.py",
            "line": 5,
            "user": {"login": "attacker"},
            "body": f"Spoofed marker\n<!-- pr-review-agent:fp={spoof_fp} -->",
        },
    ]
    findings = [
        ReviewFinding("src/auth.py", 2, "medium", "Reworded same line issue", "Fix it."),
        ReviewFinding("src/auth.py", 3, "low", "New finding on human-commented line", "Fix 3."),
        ReviewFinding("src/auth.py", 4, "info", "Fresh line", "Fix 4."),
        ReviewFinding("src/auth.py", 5, "high", "Real finding", "Fix 5."),
    ]

    prepared, out_of_diff, secrets_dropped, dupes, capped = filter_and_prepare_comments(
        findings,
        valid_lines_by_file={"src/auth.py": frozenset({2, 3, 4, 5})},
        existing_comments=existing,
    )
    assert [c.line for c in prepared] == [3, 4, 5]
    assert out_of_diff == 0
    assert secrets_dropped == 0
    assert dupes == 1
    assert capped == 0


def test_skips_finding_when_file_path_contains_secret() -> None:
    secret_val = "my-runtime-secret-token"
    findings = [
        ReviewFinding(f"src/{secret_val}.py", 2, "low", "Issue", "Fix"),
    ]
    prepared, _, secrets_dropped, _, _ = filter_and_prepare_comments(
        findings,
        valid_lines_by_file={f"src/{secret_val}.py": frozenset({2})},
        extra_secrets=(secret_val,),
    )
    assert prepared == ()
    assert secrets_dropped == 1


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
        post_comments=True,
    )

    assert llm_called is False
    assert output.findings == ()
    assert output.included_files == ()
    assert output.posted is False
    assert len(output.skipped_files) == 1


def test_format_review_summary_shows_model_tier() -> None:
    primary = format_review_summary(
        comment_count=1,
        model_used="gemini-helium",
        fallback_used=False,
        last_resort_used=False,
        thinking_level="medium",
        skipped_files_count=0,
        truncated=False,
    )
    assert "model: `gemini-helium`, thinking: `medium`" in primary

    fallback = format_review_summary(
        comment_count=2,
        model_used="gemini-4-hydrogen",
        fallback_used=True,
        last_resort_used=False,
        thinking_level="medium",
        skipped_files_count=1,
        truncated=False,
    )
    assert "model: `gemini-4-hydrogen` (fallback), thinking: `medium`" in fallback

    last_resort = format_review_summary(
        comment_count=3,
        model_used="gemini-3.1-flash-lite",
        fallback_used=True,
        last_resort_used=True,
        thinking_level="medium",
        skipped_files_count=0,
        truncated=False,
    )
    assert "model: `gemini-3.1-flash-lite` (last-resort fallback), thinking: `medium`" in last_resort


def test_multi_pass_mode_calls_all_specialized_passes_and_merges() -> None:
    calls: list[str] = []

    def fake_gh(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        if "/contents/" in req.full_url:
            return 404, b"{}"
        if req.full_url.endswith("/pulls/9"):
            return 200, _pr_meta()
        return 200, _pr_files()

    def fake_gemini(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        payload = json.loads(req.data.decode("utf-8"))  # type: ignore[union-attr]
        sys_text = payload["systemInstruction"]["parts"][0]["text"]
        calls.append(sys_text)
        sev = "high" if len(calls) == 1 else "medium"
        findings = [
            {
                "file": "src/auth.py",
                "line": 2,
                "severity": sev,
                "issue": f"Finding from pass {len(calls)}.",
                "fix": "Use hmac.compare_digest.",
            }
        ]
        body = {"candidates": [{"content": {"parts": [{"text": json.dumps(findings)}]}}]}
        return 200, json.dumps(body).encode("utf-8")

    config = Config(gemini_api_key="fake-key-only", review_mode="multi")
    out = review_pull_request(
        "Nandan182/pr-review-agent",
        9,
        config,
        github_client=GitHubClient(transport=fake_gh),
        llm_client=GeminiClient(config, transport=fake_gemini),
        post_comments=False,
    )
    assert len(calls) == 5
    assert len(out.findings) == 1
    assert out.findings[0].severity == "high"


def test_verification_pass_runs_after_multi_pass() -> None:
    calls: list[str] = []

    def fake_gh(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        if "/contents/" in req.full_url:
            return 404, b"{}"
        if req.full_url.endswith("/pulls/9"):
            return 200, _pr_meta()
        return 200, _pr_files()

    def fake_gemini(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        payload = json.loads(req.data.decode("utf-8"))  # type: ignore[union-attr]
        sys_text = payload["systemInstruction"]["parts"][0]["text"]
        calls.append(sys_text)
        if "VERIFICATION & COMPLETENESS PASS" in sys_text:
            findings = [
                {
                    "file": "src/auth.py",
                    "line": 2,
                    "severity": "critical",
                    "issue": "Verified timing issue.",
                    "fix": "Use hmac.compare_digest.",
                }
            ]
        else:
            findings = [
                {
                    "file": "src/auth.py",
                    "line": 2,
                    "severity": "medium",
                    "issue": "Draft finding.",
                    "fix": "Fix.",
                }
            ]
        body = {"candidates": [{"content": {"parts": [{"text": json.dumps(findings)}]}}]}
        return 200, json.dumps(body).encode("utf-8")

    config = Config(
        gemini_api_key="fake-key-only",
        review_mode="multi",
        enable_verification_pass=True,
    )
    out = review_pull_request(
        "Nandan182/pr-review-agent",
        9,
        config,
        github_client=GitHubClient(transport=fake_gh),
        llm_client=GeminiClient(config, transport=fake_gemini),
        post_comments=False,
    )
    assert len(calls) == 6
    assert "VERIFICATION & COMPLETENESS PASS" in calls[-1]
    assert len(out.findings) == 1
    assert out.findings[0].severity == "critical"


def test_verification_pass_does_not_swallow_real_type_error() -> None:
    def fake_gh(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        if "/contents/" in req.full_url:
            return 404, b"{}"
        if req.full_url.endswith("/pulls/9"):
            return 200, _pr_meta()
        return 200, _pr_files()

    class _BuggyLLM:
        def __init__(self) -> None:
            self.calls = 0

        def review(self, prompt: str, *, system_instruction: str | None = None) -> LLMReviewResult:
            self.calls += 1
            if system_instruction and "VERIFICATION & COMPLETENESS PASS" in system_instruction:
                raise TypeError("genuine bug inside verification pass")
            return LLMReviewResult(
                findings=(ReviewFinding("src/auth.py", 2, "high", "Bug", "Fix"),),
                model_used="gemini-helium",
                fallback_used=False,
                thinking_level="medium",
            )

    config = Config(gemini_api_key="fake-key-only", enable_verification_pass=True)
    with pytest.raises(TypeError, match="genuine bug inside verification pass"):
        review_pull_request(
            "Nandan182/pr-review-agent",
            9,
            config,
            github_client=GitHubClient(transport=fake_gh),
            llm_client=_BuggyLLM(),  # type: ignore[arg-type]
            post_comments=False,
        )


def test_minimal_mock_without_system_instruction_skips_verification_via_signature() -> None:
    def fake_gh(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        if "/contents/" in req.full_url:
            return 404, b"{}"
        if req.full_url.endswith("/pulls/9"):
            return 200, _pr_meta()
        return 200, _pr_files()

    class _MinimalLLM:
        def __init__(self) -> None:
            self.calls = 0

        def review(self, prompt: str) -> LLMReviewResult:
            self.calls += 1
            return LLMReviewResult(
                findings=(ReviewFinding("src/auth.py", 2, "medium", "Bug", "Fix"),),
                model_used="mock-model",
                fallback_used=False,
                thinking_level="low",
            )

    llm = _MinimalLLM()
    config = Config(gemini_api_key="fake-key-only", enable_verification_pass=True)
    out = review_pull_request(
        "Nandan182/pr-review-agent",
        9,
        config,
        github_client=GitHubClient(transport=fake_gh),
        llm_client=llm,  # type: ignore[arg-type]
        post_comments=False,
    )
    assert llm.calls == 1
    assert out.models_used == ("mock-model",)
    assert len(out.findings) == 1


def test_multi_pass_preserves_all_models_used() -> None:
    def fake_gh(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        if "/contents/" in req.full_url:
            return 404, b"{}"
        if req.full_url.endswith("/pulls/9"):
            return 200, _pr_meta()
        return 200, _pr_files()

    class _MixedModelLLM:
        def __init__(self) -> None:
            self.calls = 0

        def review(self, prompt: str, *, system_instruction: str | None = None) -> LLMReviewResult:
            self.calls += 1
            model = "gemini-helium" if self.calls <= 2 else "gemini-4-hydrogen"
            if self.calls == 6:
                model = "gemini-3.1-flash-lite"
            return LLMReviewResult(
                findings=(ReviewFinding("src/auth.py", 2, "high", "Bug", "Fix"),),
                model_used=model,
                fallback_used=self.calls > 2,
                last_resort_used=self.calls == 6,
                thinking_level="medium",
            )

    config = Config(
        gemini_api_key="fake-key-only",
        review_mode="multi",
        enable_verification_pass=True,
    )
    out = review_pull_request(
        "Nandan182/pr-review-agent",
        9,
        config,
        github_client=GitHubClient(transport=fake_gh),
        llm_client=_MixedModelLLM(),  # type: ignore[arg-type]
        post_comments=False,
    )
    assert out.models_used == ("gemini-helium", "gemini-4-hydrogen", "gemini-3.1-flash-lite")
    assert out.fallback_used is True
    assert out.last_resort_used is True
    summary = format_review_summary(
        comment_count=1,
        model_used=out.model_used,
        fallback_used=out.fallback_used,
        last_resort_used=out.last_resort_used,
        thinking_level=out.thinking_level,
        skipped_files_count=0,
        truncated=False,
        models_used=out.models_used,
    )
    assert "all models: `gemini-helium`, `gemini-4-hydrogen`, `gemini-3.1-flash-lite`" in summary


def test_verification_pass_additive_empty_response_preserves_draft() -> None:
    def fake_gh(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        if "/contents/" in req.full_url:
            return 404, b"{}"
        if req.full_url.endswith("/pulls/9"):
            return 200, _pr_meta()
        return 200, _pr_files()

    class _EmptyVerifyLLM:
        def __init__(self) -> None:
            self.calls = 0

        def review(self, prompt: str, *, system_instruction: str | None = None) -> LLMReviewResult:
            self.calls += 1
            if system_instruction and "VERIFICATION & COMPLETENESS PASS:" in system_instruction:
                return LLMReviewResult(
                    findings=(),
                    model_used="gemini-helium",
                    fallback_used=False,
                    thinking_level="medium",
                )
            return LLMReviewResult(
                findings=(ReviewFinding("src/auth.py", 2, "high", "Draft bug on line 2.", "Use compare_digest."),),
                model_used="gemini-helium",
                fallback_used=False,
                thinking_level="medium",
            )

    llm = _EmptyVerifyLLM()
    config = Config(gemini_api_key="fake-key-only", enable_verification_pass=True)
    out = review_pull_request(
        "Nandan182/pr-review-agent",
        9,
        config,
        github_client=GitHubClient(transport=fake_gh),
        llm_client=llm,  # type: ignore[arg-type]
        post_comments=False,
    )
    assert llm.calls == 2
    assert [(f.file, f.line, f.severity) for f in out.findings] == [("src/auth.py", 2, "high")]
    assert len(out.prepared_comments) == 1
    assert out.prepared_comments[0].line == 2


def test_verification_pass_additive_merges_new_finding() -> None:
    def fake_gh(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        if "/contents/" in req.full_url:
            return 404, b"{}"
        if req.full_url.endswith("/pulls/9"):
            return 200, _pr_meta()
        return 200, json.dumps(
            [
                {
                    "filename": "src/auth.py",
                    "status": "added",
                    "patch": (
                        "@@ -0,0 +1,6 @@\n"
                        "+def check(a, b):\n"
                        "+    return a == b\n"
                        "+\n"
                        "+def is_locked(n, limit):\n"
                        "+    if n > limit:\n"
                        "+        return True\n"
                    ),
                }
            ]
        ).encode("utf-8")

    class _AdditiveVerifyLLM:
        def __init__(self) -> None:
            self.calls = 0

        def review(self, prompt: str, *, system_instruction: str | None = None) -> LLMReviewResult:
            self.calls += 1
            if system_instruction and "VERIFICATION & COMPLETENESS PASS:" in system_instruction:
                return LLMReviewResult(
                    findings=(ReviewFinding("src/auth.py", 6, "medium", "Missed bug on line 6.", "Check >= limit."),),
                    model_used="gemini-helium",
                    fallback_used=False,
                    thinking_level="medium",
                )
            return LLMReviewResult(
                findings=(ReviewFinding("src/auth.py", 2, "high", "Draft bug on line 2.", "Use compare_digest."),),
                model_used="gemini-helium",
                fallback_used=False,
                thinking_level="medium",
            )

    llm = _AdditiveVerifyLLM()
    config = Config(gemini_api_key="fake-key-only", enable_verification_pass=True)
    out = review_pull_request(
        "Nandan182/pr-review-agent",
        9,
        config,
        github_client=GitHubClient(transport=fake_gh),
        llm_client=llm,  # type: ignore[arg-type]
        post_comments=False,
    )
    assert llm.calls == 2
    assert [(f.file, f.line, f.severity) for f in out.findings] == [
        ("src/auth.py", 2, "high"),
        ("src/auth.py", 6, "medium"),
    ]
    assert [c.line for c in out.prepared_comments] == [2, 6]
