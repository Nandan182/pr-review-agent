"""Unit tests for optional static analyzer hint collection (mocked subprocess)."""

from __future__ import annotations

import json
from unittest.mock import patch

from pr_review_agent.static_hints import collect_static_hints


def test_collect_static_hints_sanitizes_and_skips_unsafe_paths() -> None:
    def fake_which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in ("bandit", "ruff") else None

    def fake_run(args: list[str], **kwargs):
        root = args[-1]

        class _Proc:
            def __init__(self, stdout: str) -> None:
                self.stdout = stdout

        if "bandit" in args[0]:
            payload = {
                "results": [
                    {
                        "filename": f"{root}/src/a.py",
                        "line_number": 3,
                        "test_id": "B602",
                        "issue_text": 'shell=True <img src="https://evil.example/x.png"> leak-secret-1234',
                    },
                    {
                        "filename": "/etc/passwd",
                        "line_number": 1,
                        "test_id": "B999",
                        "issue_text": "outside root must drop",
                    },
                ]
            }
            return _Proc(json.dumps(payload))
        payload_ruff = [
            {
                "filename": f"{root}/src/a.py",
                "location": {"row": 5},
                "code": "B006",
                "message": "Mutable default argument",
            }
        ]
        return _Proc(json.dumps(payload_ruff))

    with (
        patch("pr_review_agent.static_hints.shutil.which", side_effect=fake_which),
        patch("pr_review_agent.static_hints.subprocess.run", side_effect=fake_run),
    ):
        hints = collect_static_hints(
            {"src/a.py": "x = 1\n", "../evil.py": "bad\n"},
            allowed_files=["src/a.py", "../evil.py"],
            extra_secrets=("leak-secret-1234",),
        )

    assert len(hints) == 2
    assert hints[0].tool == "bandit"
    assert hints[0].rule_id == "B602"
    assert "<img" not in hints[0].message
    assert "leak-secret-1234" not in hints[0].message
    assert "[REDACTED]" in hints[0].message
    assert hints[1].tool == "ruff"
    assert hints[1].rule_id == "B006"
    assert hints[1].line == 5


def test_collect_static_hints_returns_empty_without_python_files() -> None:
    assert collect_static_hints({"README.md": "hi"}, allowed_files=["README.md"]) == ()
