"""Read-only GitHub REST API client for fetching PR metadata and diffs (Phase 2)."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pr_review_agent import __version__

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_MAX_RESPONSE_BYTES = 10 * 1024 * 1024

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
    except urllib.error.URLError as exc:
        raise GitHubAPIError("Network error while calling GitHub API") from exc


def validate_repo_and_pr(repo: str, pr_number: int) -> None:
    """Validate GitHub repository slug and pull request number."""
    if not _REPO_RE.fullmatch(repo) or ".." in repo.split("/"):
        raise ValueError("repo must match 'owner/name'")
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number < 1:
        raise ValueError("pr_number must be a positive integer")


class GitHubClient:
    """Minimal read-only GitHub REST client. Never approves, merges, pushes, or comments in Phase 2."""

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

    def _get_json(self, path: str) -> Any:
        url = f"{self._api_base}{path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": f"pr-review-agent/{__version__}",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"

        request = urllib.request.Request(url, headers=headers, method="GET")
        status, raw_body = self._transport(request, self._timeout_seconds)
        if status < 200 or status >= 300:
            raise GitHubAPIError(f"GitHub API request failed with HTTP {status}")

        try:
            return json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GitHubAPIError("GitHub API returned invalid JSON") from exc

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
