"""Unit tests for benchmark runner configuration and fallback recording."""

from __future__ import annotations

import importlib.util
from pathlib import Path


def _load_runner():
    path = Path(__file__).resolve().parent.parent / "benchmarks" / "run_benchmark.py"
    spec = importlib.util.spec_from_file_location("run_benchmark", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_build_config_no_fallback_clears_both_fallbacks() -> None:
    runner = _load_runner()
    cfg = runner._build_config(
        api_key="fake-key",
        model="gemini-3.1-flash-lite",
        fallback_model="gemini-4-hydrogen",
        last_resort_model="gemini-3.1-flash-lite",
        no_fallback=True,
        thinking_level="medium",
    )
    assert cfg.gemini_model == "gemini-3.1-flash-lite"
    assert cfg.gemini_fallback_model == ""
    assert cfg.gemini_last_resort_model == ""
    assert cfg.gemini_thinking_level == "medium"


def test_score_pr_no_double_counting_line_range_and_must_not_contain() -> None:
    runner = _load_runner()
    spec = {
        "bugs": [
            {
                "id": "B1",
                "category": "security",
                "file": "src/a.py",
                "summary": "SQL injection",
                "keywords": ["sql"],
                "line_range": [10, 15],
                "must_not_contain": ["false alarm"],
            },
            {
                "id": "B2",
                "category": "security",
                "file": "src/a.py",
                "summary": "Second SQL issue",
                "keywords": ["sql"],
                "must_not_contain": ["false alarm"],
            },
        ],
        "clean_controls": [
            {"file": "src/a.py", "line_range": [40, 45]},
        ],
    }
    findings = [
        {"file": "src/a.py", "line": 12, "severity": "high", "issue": "SQL injection false alarm", "fix": "ignore"},
        {"file": "src/a.py", "line": 13, "severity": "high", "issue": "SQL injection via f-string", "fix": "parameterize"},
        {"file": "src/a.py", "line": 42, "severity": "low", "issue": "Style note on clean helper", "fix": "none"},
    ]
    scored = runner._score_pr(spec, findings)
    # Finding 0 rejected by must_not_contain; finding 1 matches B1 and must NOT be double-counted for B2.
    assert [h["bug"] for h in scored["hits"]] == ["B1"]
    assert scored["hits"][0]["finding"]["line"] == 13
    assert [m["bug"] for m in scored["misses"]] == ["B2"]
    assert scored["clean_control_fp"] == 1


def test_counting_gemini_client_forwards_response_schema() -> None:
    from unittest.mock import patch

    from pr_review_agent.config import Config

    runner = _load_runner()
    cfg = Config(gemini_api_key="fake-key-only")
    client = runner._CountingGeminiClient(cfg)
    custom_schema = {"type": "ARRAY", "items": {"type": "OBJECT"}}

    with patch.object(runner.GeminiClient, "_call_model", return_value=(200, b"{}")) as mocked:
        status, body = client._call_model(
            "gemini-helium",
            "prompt",
            timeout_seconds=10,
            system_instruction="sys",
            response_schema=custom_schema,
        )
    assert (status, body) == (200, b"{}")
    assert client.api_calls == 1
    assert mocked.call_args.kwargs["response_schema"] == custom_schema
    assert mocked.call_args.kwargs["system_instruction"] == "sys"
    assert mocked.call_args.kwargs["timeout_seconds"] == 10


def test_git_helpers_sanitize_env_and_parse_name_status() -> None:
    from unittest.mock import patch

    runner = _load_runner()
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_check_output(args: list[str], **kwargs: object):
        calls.append((list(args), dict(kwargs)))
        if "--name-status" in args:
            return b"M\x00src/mod.py\x00A\x00src/new.py\x00"
        return "@@ -1 +1 @@\n+x = 1\n"

    with (
        patch.dict("os.environ", {"PATH": "/usr/bin", "GEMINI_API_KEY": "secret-never-leak"}, clear=True),
        patch.object(runner.shutil, "which", return_value="/usr/bin/git"),
        patch.object(runner.subprocess, "check_output", side_effect=fake_check_output),
    ):
        files = runner._git_files_for_branch("main", "feat")

    assert [(f["filename"], f["status"]) for f in files] == [
        ("src/mod.py", "modified"),
        ("src/new.py", "added"),
    ]
    assert calls
    for args, kwargs in calls:
        assert "core.hooksPath=/dev/null" in args
        assert "core.fsmonitor=false" in args
        assert "protocol.ext.allow=never" in args
        assert kwargs.get("timeout") == 30
        env = kwargs.get("env")
        assert isinstance(env, dict)
        assert "GEMINI_API_KEY" not in env


def test_git_rename_passes_old_and_new_paths_and_clean_control_without_range() -> None:
    from unittest.mock import patch

    runner = _load_runner()
    calls: list[list[str]] = []

    def fake_check_output(args: list[str], **kwargs: object):
        calls.append(list(args))
        if "--name-status" in args:
            return b"R100\x00src/old_name.py\x00src/new_name.py\x00C100\x00src/a.py\x00src/b.py\x00"
        return "@@ -1 +1 @@\n+x = 1\n"

    with (
        patch.dict("os.environ", {"PATH": "/usr/bin"}, clear=True),
        patch.object(runner.shutil, "which", return_value="/usr/bin/git"),
        patch.object(runner.subprocess, "check_output", side_effect=fake_check_output),
    ):
        files = runner._git_files_for_branch("main", "feat")

    assert [(f["filename"], f["status"]) for f in files] == [
        ("src/new_name.py", "renamed"),
        ("src/b.py", "added"),
    ]
    diff_calls = [c for c in calls if "--name-status" not in c]
    assert diff_calls[0][-3:] == ["--", "src/old_name.py", "src/new_name.py"]
    assert "-M" in diff_calls[0] and "-C" in diff_calls[0]
    assert diff_calls[1][-3:] == ["--", "src/a.py", "src/b.py"]

    spec = {
        "bugs": [],
        "clean_controls": [{"file": "src/clean.py"}],
    }
    scored = runner._score_pr(
        spec,
        [{"file": "src/clean.py", "line": 12, "severity": "low", "issue": "FP", "fix": "none"}],
    )
    assert scored["clean_control_fp"] == 1


def test_clean_control_symbol_resolution_via_ast() -> None:
    runner = _load_runner()
    source = (
        "\ufeffdef fetch_item_by_id(conn, item_id):\n"
        "    return conn.execute('SELECT ?', (item_id,)).fetchone()\n\n"
        "def reserve_stock(conn, sku, qty):\n"
        "    row = conn.execute('SELECT qty').fetchone()\n"
        "    return row\n\n"
        "class Store:\n"
        "    def atomic_deposit(self, x):\n"
        "        return x\n"
    )
    spec = {
        "bugs": [],
        "clean_controls": [
            {"file": "src/repo.py", "symbol": "fetch_item_by_id"},
            {"file": "src/repo.py", "symbol": "Store.atomic_deposit"},
        ],
    }
    # Finding in reserve_stock (line 4) must NOT count as FP on fetch_item_by_id or Store.atomic_deposit.
    scored_clean = runner._score_pr(
        spec,
        [{"file": "src/repo.py", "line": 4, "severity": "high", "issue": "race", "fix": "lock"}],
        file_contents={"src/repo.py": source},
    )
    assert scored_clean["clean_control_fp"] == 0

    # Finding inside fetch_item_by_id (line 2) AND inside Store.atomic_deposit (line 10) MUST count.
    scored_fp = runner._score_pr(
        spec,
        [
            {"file": "src/repo.py", "line": 2, "severity": "low", "issue": "fp1", "fix": "none"},
            {"file": "src/repo.py", "line": 10, "severity": "low", "issue": "fp2", "fix": "none"},
        ],
        file_contents={"src/repo.py": source},
    )
    assert scored_fp["clean_control_fp"] == 2


def test_counting_gemini_client_inter_call_delay_skips_first_call() -> None:
    from unittest.mock import patch

    import pytest

    from pr_review_agent.config import Config

    runner = _load_runner()
    cfg = Config(gemini_api_key="fake-key-only")
    with pytest.raises(ValueError, match="inter_call_delay"):
        runner._CountingGeminiClient(cfg, inter_call_delay=-1.0)
    with pytest.raises(ValueError, match="inter_call_delay"):
        runner._CountingGeminiClient(cfg, inter_call_delay=float("nan"))

    client = runner._CountingGeminiClient(cfg, inter_call_delay=15.0)
    with (
        patch.object(runner.GeminiClient, "_call_model", return_value=(200, b"{}")),
        patch.object(runner.time, "sleep") as sleep_mock,
    ):
        client._call_model("gemini-3-flash-preview", "p1")
        assert sleep_mock.call_count == 0
        client._call_model("gemini-3-flash-preview", "p2")
        client._call_model("gemini-3-flash-preview", "p3")
    assert [c.args[0] for c in sleep_mock.call_args_list] == [15.0, 15.0]
    assert client.api_calls == 3


def test_counting_gemini_client_429_uses_long_backoff_and_503_timeout_use_short() -> None:
    from unittest.mock import patch

    import pytest

    from pr_review_agent.config import Config

    runner = _load_runner()
    cfg = Config(gemini_api_key="fake-key-only")

    client_429 = runner._CountingGeminiClient(cfg, max_call_attempts=3)
    err_429 = runner.LLMAPIError("HTTP 429", status_code=429)
    with (
        patch.object(runner.GeminiClient, "review", side_effect=err_429),
        patch.object(runner.time, "sleep") as sleep_429,
        pytest.raises(RuntimeError, match="All 3 pass attempts failed"),
    ):
        client_429.review("prompt")
    assert [c.args[0] for c in sleep_429.call_args_list] == [65, 90]

    client_503 = runner._CountingGeminiClient(cfg, max_call_attempts=3)
    err_503 = runner.LLMAPIError("HTTP 503", status_code=503)
    with (
        patch.object(runner.GeminiClient, "review", side_effect=err_503),
        patch.object(runner.time, "sleep") as sleep_503,
        pytest.raises(RuntimeError, match="All 3 pass attempts failed"),
    ):
        client_503.review("prompt")
    assert [c.args[0] for c in sleep_503.call_args_list] == [8, 15]

    client_timeout = runner._CountingGeminiClient(cfg, max_call_attempts=3)
    err_timeout = runner.LLMAPIError("timeout", is_timeout=True)
    with (
        patch.object(runner.GeminiClient, "review", side_effect=err_timeout),
        patch.object(runner.time, "sleep") as sleep_timeout,
        pytest.raises(RuntimeError, match="All 3 pass attempts failed"),
    ):
        client_timeout.review("prompt")
    assert [c.args[0] for c in sleep_timeout.call_args_list] == [8, 15]


def test_main_rejects_negative_inter_call_delay() -> None:
    from unittest.mock import patch

    import pytest

    runner = _load_runner()
    with (
        patch.object(
            runner.sys,
            "argv",
            ["run_benchmark.py", "--key-file", "k.json", "--out-prefix", "o", "--inter-call-delay", "-0.5"],
        ),
        pytest.raises(SystemExit) as exc_info,
    ):
        runner.main()
    assert exc_info.value.code == 2
