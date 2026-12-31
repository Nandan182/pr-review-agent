"""Unit tests for read-only full-file context and static AST caller index."""

from __future__ import annotations

import base64
import json
import urllib.request

from pr_review_agent.context import (
    build_caller_index,
    collect_full_file_context,
    discover_python_imports,
)
from pr_review_agent.github_client import GitHubClient


def test_discover_python_imports_and_build_caller_index() -> None:
    src_a = (
        "from pkg.helper import compute_fee\n"
        "def charge(x: int) -> int:\n"
        "    return compute_fee(x)\n"
    )
    src_b = "def compute_fee(x: int) -> int:\n    return x * 2\n"

    imports = discover_python_imports(src_a, "pkg/service.py")
    assert "pkg/helper.py" in imports

    edges = build_caller_index({"pkg/service.py": src_a, "pkg/helper.py": src_b})
    assert any("charge() calls pkg/helper.py:L1 compute_fee()" in edge for edge in edges)


def test_fetch_file_content_is_get_only_and_rejects_traversal() -> None:
    methods: list[str] = []
    content = "print('hello')\n"
    encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")

    def fake_transport(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        methods.append(req.get_method())
        body = {"type": "file", "size": len(content), "encoding": "base64", "content": encoded}
        return 200, json.dumps(body).encode("utf-8")

    gh = GitHubClient(transport=fake_transport)
    assert gh.fetch_file_content("owner/repo", "../secret.py", ref="a" * 40) is None
    assert gh.fetch_file_content("owner/repo", "src/app.py", ref="../main") is None
    assert methods == []

    fetched = gh.fetch_file_content("owner/repo", "src/app.py", ref="a" * 40)
    assert fetched == content
    assert methods == ["GET"]


def test_collect_full_file_context_follows_imports_safely() -> None:
    files = {
        "pkg/main.py": "from pkg.util import helper\ndef run():\n    return helper()\n",
        "pkg/util.py": "def helper():\n    return 1\n",
    }

    class _FakeGH:
        def fetch_file_content(self, repo: str, path: str, *, ref: str) -> str | None:
            return files.get(path)

    ctx = collect_full_file_context("owner/repo", "a" * 40, ["pkg/main.py"], _FakeGH())
    assert set(ctx.keys()) == {"pkg/main.py", "pkg/util.py"}


def test_bom_prefixed_sources_discover_imports_and_build_caller_edges() -> None:
    src_a = (
        "\ufefffrom pkg.helper import compute_fee\n"
        "def charge(x: int) -> int:\n"
        "    return compute_fee(x)\n"
    )
    src_b = "\ufeffdef compute_fee(x: int) -> int:\n    return x * 2\n"

    imports = discover_python_imports(src_a, "pkg/service.py")
    assert "pkg/helper.py" in imports

    edges = build_caller_index({"pkg/service.py": src_a, "pkg/helper.py": src_b})
    assert any("charge() calls pkg/helper.py:L1 compute_fee()" in edge for edge in edges)
