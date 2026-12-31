"""Unit tests for the comment-only GitHub REST API client."""

from __future__ import annotations

import base64
import json
import urllib.request

import pytest

from pr_review_agent.github_client import GitHubAPIError, GitHubClient


def test_fetch_pr_and_paginated_files_uses_get_only() -> None:
    seen_requests: list[urllib.request.Request] = []

    def fake_transport(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        seen_requests.append(req)
        assert req.get_method() == "GET"
        assert timeout == 12
        assert req.get_header("Authorization") == "Bearer test-token-only"

        if req.full_url.endswith("/pulls/42"):
            payload = {
                "title": "Fix bug",
                "body": "Details",
                "base": {"sha": "base123"},
                "head": {"sha": "head456"},
                "html_url": "https://github.com/owner/repo/pull/42",
            }
            return 200, json.dumps(payload).encode("utf-8")

        if req.full_url.endswith("&page=1"):
            page1 = [{"filename": f"src/f{i}.py", "status": "modified", "patch": "@@ -1 +1 @@\n+x"} for i in range(100)]
            return 200, json.dumps(page1).encode("utf-8")

        if req.full_url.endswith("&page=2"):
            page2 = [{"filename": "src/last.py", "status": "added", "patch": "@@ -1 +1 @@\n+y"}]
            return 200, json.dumps(page2).encode("utf-8")

        raise AssertionError(f"Unexpected URL: {req.full_url}")

    client = GitHubClient(token="test-token-only", timeout_seconds=12, transport=fake_transport)
    meta = client.fetch_pull_request("owner/repo", 42)
    files = client.fetch_pull_request_files("owner/repo", 42)

    assert meta.title == "Fix bug"
    assert meta.base_sha == "base123"
    assert meta.head_sha == "head456"
    assert len(files) == 101
    assert files[-1]["filename"] == "src/last.py"
    assert all(req.get_method() == "GET" for req in seen_requests)


def test_list_review_comments_paginates() -> None:
    def fake_transport(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        assert req.get_method() == "GET"
        assert "/pulls/7/comments" in req.full_url
        if req.full_url.endswith("&page=1"):
            return 200, json.dumps([{"id": 1, "path": "a.py", "line": 2, "body": "hi"}]).encode("utf-8")
        raise AssertionError(f"Unexpected URL: {req.full_url}")

    client = GitHubClient(transport=fake_transport)
    comments = client.list_pull_request_review_comments("owner/repo", 7)
    assert len(comments) == 1
    assert comments[0]["path"] == "a.py"


def test_post_review_hardcodes_comment_event_and_validates_inputs() -> None:
    captured: list[urllib.request.Request] = []

    def fake_transport(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        captured.append(req)
        return 200, json.dumps({"id": 999}).encode("utf-8")

    client = GitHubClient(token="tok", transport=fake_transport)
    resp = client.post_pull_request_review(
        "owner/repo",
        5,
        commit_id="a" * 40,
        body="Summary",
        comments=[{"path": "src/a.py", "line": 10, "side": "RIGHT", "body": "Issue"}],
    )

    assert resp["id"] == 999
    assert len(captured) == 1
    req = captured[0]
    assert req.get_method() == "POST"
    assert req.full_url.endswith("/repos/owner/repo/pulls/5/reviews")
    payload = json.loads(req.data.decode("utf-8"))  # type: ignore[union-attr]
    assert payload["event"] == "COMMENT"
    assert payload["commit_id"] == "a" * 40
    assert payload["comments"] == [{"path": "src/a.py", "line": 10, "side": "RIGHT", "body": "Issue"}]


def test_post_review_rejects_invalid_inputs() -> None:
    client = GitHubClient(transport=lambda req, timeout: (200, b"{}"))
    valid_comment = {"path": "src/a.py", "line": 1, "side": "RIGHT", "body": "Note"}

    with pytest.raises(ValueError):
        client.post_pull_request_review("owner/repo", 1, commit_id="not-a-sha", body="S", comments=[valid_comment])
    with pytest.raises(ValueError):
        client.post_pull_request_review("owner/repo", 1, commit_id="a" * 40, body=" ", comments=[valid_comment])
    with pytest.raises(ValueError):
        client.post_pull_request_review("owner/repo", 1, commit_id="a" * 40, body="S", comments=[])
    with pytest.raises(ValueError):
        client.post_pull_request_review(
            "owner/repo",
            1,
            commit_id="a" * 40,
            body="S",
            comments=[{"path": "../x.py", "line": 1, "side": "RIGHT", "body": "Note"}],
        )
    with pytest.raises(ValueError):
        client.post_pull_request_review(
            "owner/repo",
            1,
            commit_id="a" * 40,
            body="S",
            comments=[{"path": "src/a.py", "line": 1, "side": "LEFT", "body": "Note"}],
        )
    with pytest.raises(ValueError):
        client.post_pull_request_review(
            "owner/repo",
            1,
            commit_id="a" * 40,
            body="S",
            comments=[{"path": "src/a.py", "line": True, "side": "RIGHT", "body": "Note"}],
        )


def test_github_error_does_not_leak_token_or_body() -> None:
    secret_token = "ghp_should_never_appear_in_error_123456"

    def fake_transport(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        return 403, f"denied for {secret_token}".encode()

    client = GitHubClient(token=secret_token, transport=fake_transport)
    with pytest.raises(GitHubAPIError) as exc_info:
        client.fetch_pull_request("owner/repo", 1)

    assert "HTTP 403" in str(exc_info.value)
    assert secret_token not in str(exc_info.value)


def test_invalid_repo_and_pr_rejected() -> None:
    client = GitHubClient(transport=lambda req, timeout: (200, b"{}"))
    with pytest.raises(ValueError):
        client.fetch_pull_request("../evil", 1)
    with pytest.raises(ValueError):
        client.fetch_pull_request("owner/repo", 0)
    with pytest.raises(ValueError):
        client.fetch_pull_request("owner/repo", True)  # type: ignore[arg-type]


def test_fetch_file_content_strips_utf8_bom() -> None:
    raw = "\ufeffdef helper():\n    return 1\n".encode()
    encoded = base64.b64encode(raw).decode("ascii")

    def fake_transport(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        body = {"type": "file", "size": len(raw), "encoding": "base64", "content": encoded}
        return 200, json.dumps(body).encode("utf-8")

    gh = GitHubClient(transport=fake_transport)
    fetched = gh.fetch_file_content("owner/repo", "src/bom.py", ref="a" * 40)
    assert fetched == "def helper():\n    return 1\n"
