"""Unit tests for optional static analyzer hint collection (mocked subprocess)."""

from __future__ import annotations

import json
from pathlib import Path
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


def test_collect_static_hints_sanitizes_env_and_skips_semgrep_without_local_config(
    tmp_path: Path,
) -> None:
    captured_envs: list[dict[str, str]] = []
    captured_args: list[list[str]] = []

    def fake_which(name: str) -> str | None:
        return f"/usr/bin/{name}"

    def fake_run(args: list[str], **kwargs):
        captured_args.append(list(args))
        captured_envs.append(dict(kwargs.get("env") or {}))

        class _Proc:
            stdout = json.dumps({"results": []}) if "bandit" in args[0] or "semgrep" in args[0] else "[]"

        return _Proc()

    secret_env = {
        "PATH": "/usr/bin",
        "LANG": "en_US.UTF-8",
        "GEMINI_API_KEY": "must-never-leak-gemini",
        "GITHUB_TOKEN": "must-never-leak-gh",
        "ARBITRARY_SECRET": "must-never-leak-other",
        "SEMGREP_LOCAL_CONFIG": "",
    }
    with (
        patch.dict("os.environ", secret_env, clear=True),
        patch("pr_review_agent.static_hints.shutil.which", side_effect=fake_which),
        patch("pr_review_agent.static_hints.subprocess.run", side_effect=fake_run),
    ):
        collect_static_hints({"src/a.py": "x = 1\n"}, allowed_files=["src/a.py"])

    # Semgrep must be skipped when no explicit local config is provided.
    assert len(captured_args) == 2
    assert all("semgrep" not in args[0] for args in captured_args)

    for env in captured_envs:
        assert "GEMINI_API_KEY" not in env
        assert "GITHUB_TOKEN" not in env
        assert "ARBITRARY_SECRET" not in env
        assert env["PATH"] == "/usr/bin"
        assert env["LANG"] == "en_US.UTF-8"
        assert env["HOME"] == env["TMPDIR"] == env["TEMP"] == env["TMP"]
        assert "pr_review_static_" in env["HOME"]

    # Remote registry spec is rejected; explicit local config runs with --no-version-check.
    local_cfg = tmp_path / "local_rules.yml"
    local_cfg.write_text("rules: []\n", encoding="utf-8")
    captured_args.clear()
    with (
        patch.dict("os.environ", secret_env, clear=True),
        patch("pr_review_agent.static_hints.shutil.which", side_effect=fake_which),
        patch("pr_review_agent.static_hints.subprocess.run", side_effect=fake_run),
    ):
        collect_static_hints(
            {"src/a.py": "x = 1\n"},
            allowed_files=["src/a.py"],
            semgrep_configs=("p/python", "https://example.com/r.yml", str(local_cfg)),
        )

    semgrep_calls = [args for args in captured_args if "semgrep" in args[0]]
    assert len(semgrep_calls) == 1
    assert "--no-version-check" in semgrep_calls[0]
    assert "--metrics=off" in semgrep_calls[0]
    assert "p/python" not in semgrep_calls[0]
    assert "https://example.com/r.yml" not in semgrep_calls[0]
    assert str(local_cfg.resolve()) in semgrep_calls[0]

    # SEMGREP_LOCAL_CONFIG env var enables local semgrep scan without remote fetches.
    captured_args.clear()
    env_with_cfg = {**secret_env, "SEMGREP_LOCAL_CONFIG": str(local_cfg)}
    with (
        patch.dict("os.environ", env_with_cfg, clear=True),
        patch("pr_review_agent.static_hints.shutil.which", side_effect=fake_which),
        patch("pr_review_agent.static_hints.subprocess.run", side_effect=fake_run),
    ):
        collect_static_hints({"src/a.py": "x = 1\n"}, allowed_files=["src/a.py"])
    env_semgrep_calls = [args for args in captured_args if "semgrep" in args[0]]
    assert len(env_semgrep_calls) == 1
    assert "--no-version-check" in env_semgrep_calls[0]
    assert str(local_cfg.resolve()) in env_semgrep_calls[0]
