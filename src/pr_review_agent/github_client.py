"""Comment-only GitHub REST API client for reading PRs and posting a single review."""

from __future__ import annotations

import base64
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from pr_review_agent import __version__
from pr_review_agent.diff_parser import is_safe_repo_path

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40,64}$")
_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_REQUIRED_COMMENT_KEYS = frozenset({"path", "line", "side", "body"})

TransportFn = Callable[[urllib.request.Request, int], tuple[int, bytes]]


class GitHubAPIError(RuntimeError):
    """Raised when a GitHub API request fails or returns invalid data."""


@dataclass(frozen=True)
class PullRequestMetadata:
    """Untrusted metadata describing a pull request."""

    repo: str
    number: int
    title: str
    body: str
    base_sha: str
    head_sha: str
    html_url: str


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disallow redirects so credentials are never forwarded elsewhere."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _default_transport(request: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(request, timeout=timeout) as response:
            status = int(response.getcode())
            data = response.read(_MAX_RESPONSE_BYTES + 1)
            if len(data) > _MAX_RESPONSE_BYTES:
                raise GitHubAPIError("GitHub API response exceeded maximum allowed size")
            return status, data
    except urllib.error.HTTPError as exc:
        body = exc.read(4096) if exc.fp is not None else b""
        return int(exc.code), body
    except (TimeoutError, OSError, urllib.error.URLError) as exc:
        raise GitHubAPIError("Network error or timeout while calling GitHub API") from exc


def validate_repo_and_pr(repo: str, pr_number: int) -> None:
    """Validate GitHub repository slug and pull request number."""
    if not _REPO_RE.fullmatch(repo) or ".." in repo.split("/"):
        raise ValueError("repo must match 'owner/name'")
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number < 1:
        raise ValueError("pr_number must be a positive integer")


class GitHubClient:
    """Minimal GitHub REST client: reads PR data and posts COMMENT reviews only.

    Never approves, requests changes, merges, or pushes code.
    """

    def __init__(
        self,
        *,
        api_base: str = "https://api.github.com",
        token: str = "",
        timeout_seconds: int = 30,
        transport: TransportFn | None = None,
    ) -> None:
        self._api_base = api_base.rstrip("/")
        self._token = token
        self._timeout_seconds = timeout_seconds
        self._transport = transport or _default_transport

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        if method not in ("GET", "POST"):
            raise ValueError("Only GET and POST requests are allowed")

        url = f"{self._api_base}{path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": f"pr-review-agent/{__version__}",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"

        encoded: bytes | None = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            encoded = json.dumps(payload).encode("utf-8")

        request = urllib.request.Request(url, data=encoded, headers=headers, method=method)
        status, raw_body = self._transport(request, self._timeout_seconds)
        if status < 200 or status >= 300:
            raise GitHubAPIError(f"GitHub API request failed with HTTP {status}")

        try:
            return json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GitHubAPIError("GitHub API returned invalid JSON") from exc

    def _get_json(self, path: str) -> Any:
        return self._request_json("GET", path)

    def fetch_pull_request(self, repo: str, pr_number: int) -> PullRequestMetadata:
        """Fetch pull request metadata from the GitHub REST API."""
        validate_repo_and_pr(repo, pr_number)
        data = self._get_json(f"/repos/{repo}/pulls/{pr_number}")
        if not isinstance(data, dict):
            raise GitHubAPIError("Unexpected pull request payload from GitHub API")

        base = data.get("base") if isinstance(data.get("base"), dict) else {}
        head = data.get("head") if isinstance(data.get("head"), dict) else {}
        return PullRequestMetadata(
            repo=repo,
            number=pr_number,
            title=str(data.get("title") or ""),
            body=str(data.get("body") or ""),
            base_sha=str(base.get("sha") or ""),
            head_sha=str(head.get("sha") or ""),
            html_url=str(data.get("html_url") or ""),
        )

    def fetch_pull_request_files(
        self,
        repo: str,
        pr_number: int,
        *,
        max_pages: int = 10,
        per_page: int = 100,
    ) -> list[dict[str, Any]]:
        """Fetch paginated PR file entries (including patches when provided by GitHub)."""
        validate_repo_and_pr(repo, pr_number)
        if max_pages < 1 or per_page < 1 or per_page > 100:
            raise ValueError("Invalid pagination bounds")

        files: list[dict[str, Any]] = []
        for page in range(1, max_pages + 1):
            payload = self._get_json(
                f"/repos/{repo}/pulls/{pr_number}/files?per_page={per_page}&page={page}"
            )
            if not isinstance(payload, list):
                raise GitHubAPIError("Unexpected PR files payload from GitHub API")
            for item in payload:
                if isinstance(item, dict):
                    files.append(item)
            if len(payload) < per_page:
                break
        return files

    def list_pull_request_review_comments(
        self,
        repo: str,
        pr_number: int,
        *,
        max_pages: int = 10,
        per_page: int = 100,
    ) -> list[dict[str, Any]]:
        """Fetch paginated inline review comments currently on the PR."""
        validate_repo_and_pr(repo, pr_number)
        if max_pages < 1 or per_page < 1 or per_page > 100:
            raise ValueError("Invalid pagination bounds")

        comments: list[dict[str, Any]] = []
        for page in range(1, max_pages + 1):
            payload = self._get_json(
                f"/repos/{repo}/pulls/{pr_number}/comments?per_page={per_page}&page={page}"
            )
            if not isinstance(payload, list):
                raise GitHubAPIError("Unexpected PR review comments payload from GitHub API")
            for item in payload:
                if isinstance(item, dict):
                    comments.append(item)
            if len(payload) < per_page:
                break
        return comments

    def fetch_file_content(
        self,
        repo: str,
        path: str,
        *,
        ref: str,
        max_bytes: int = 40_000,
    ) -> str | None:
        """Read a single UTF-8 file at ref via GET contents API; returns None if missing/oversized."""
        validate_repo_and_pr(repo, 1)
        if not is_safe_repo_path(path):
            return None
        if not _REF_RE.fullmatch(ref) or ".." in ref:
            return None
        quoted_path = "/".join(urllib.parse.quote(part, safe="") for part in path.split("/"))
        query = urllib.parse.urlencode({"ref": ref})
        try:
            payload = self._get_json(f"/repos/{repo}/contents/{quoted_path}?{query}")
        except GitHubAPIError:
            return None
        if not isinstance(payload, dict) or payload.get("type") != "file":
            return None
        size = payload.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0 or size > max_bytes:
            return None
        encoding = payload.get("encoding")
        raw_content = payload.get("content")
        if encoding != "base64" or not isinstance(raw_content, str):
            return None
        try:
            decoded = base64.b64decode(raw_content, validate=False)
        except ValueError:
            return None
        if len(decoded) > max_bytes or b"\x00" in decoded:
            return None
        try:
            return decoded.decode("utf-8-sig")
        except UnicodeDecodeError:
            return None

    def post_pull_request_review(
        self,
        repo: str,
        pr_number: int,
        *,
        commit_id: str,
        body: str,
        comments: Sequence[dict[str, Any]],
    ) -> dict[str, Any]:
        """Post a single COMMENT review with inline comments.

        Event is strictly hardcoded to 'COMMENT'; approvals and change requests are disallowed.
        """
        validate_repo_and_pr(repo, pr_number)
        if not _COMMIT_SHA_RE.fullmatch(commit_id):
            raise ValueError("commit_id must be a valid lowercase hex SHA")
        if not isinstance(body, str) or not body.strip():
            raise ValueError("Review body must be a non-empty string")
        if not comments:
            raise ValueError("At least one inline comment is required to post a review")

        validated_comments: list[dict[str, Any]] = []
        for idx, comment in enumerate(comments):
            if not isinstance(comment, dict) or set(comment.keys()) != _REQUIRED_COMMENT_KEYS:
                raise ValueError(f"Inline comment #{idx} must contain exactly path, line, side, body")
            path = comment["path"]
            line = comment["line"]
            side = comment["side"]
            comment_body = comment["body"]
            if not isinstance(path, str) or not is_safe_repo_path(path):
                raise ValueError(f"Inline comment #{idx} has invalid path")
            if isinstance(line, bool) or not isinstance(line, int) or line < 1:
                raise ValueError(f"Inline comment #{idx} has invalid line number")
            if side != "RIGHT":
                raise ValueError(f"Inline comment #{idx} side must be 'RIGHT'")
            if not isinstance(comment_body, str) or not comment_body.strip():
                raise ValueError(f"Inline comment #{idx} body must be non-empty")
            validated_comments.append(
                {"path": path, "line": line, "side": "RIGHT", "body": comment_body}
            )

        payload: dict[str, Any] = {
            "commit_id": commit_id,
            "event": "COMMENT",
            "body": body,
            "comments": validated_comments,
        }
        response = self._request_json(
            "POST",
            f"/repos/{repo}/pulls/{pr_number}/reviews",
            payload=payload,
        )
        if not isinstance(response, dict):
            raise GitHubAPIError("Unexpected create-review response from GitHub API")
        return response
