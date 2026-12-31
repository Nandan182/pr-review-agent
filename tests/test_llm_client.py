"""Unit tests for the tool-free Gemini client, fallback behavior, and strict JSON validation."""

from __future__ import annotations

import json
import urllib.request
from typing import Any

import pytest

from pr_review_agent.config import Config
from pr_review_agent.llm_client import (
    GeminiClient,
    LLMAPIError,
    LLMValidationError,
    parse_and_validate_findings,
)


def _gemini_ok_body(text: str, *, include_thought: bool = False) -> bytes:
    parts: list[dict[str, Any]] = []
    if include_thought:
        parts.append({"text": "internal reasoning not json", "thought": True})
    parts.append({"text": text})
    return json.dumps({"candidates": [{"content": {"parts": parts}}]}).encode("utf-8")


def _make_config(**overrides: Any) -> Config:
    base: dict[str, Any] = {
        "gemini_api_key": "fake-gemini-key-test-only",
        "gemini_model": "gemini-helium",
        "gemini_fallback_model": "gemini-4-hydrogen",
        "gemini_thinking_level": "medium",
    }
    base.update(overrides)
    return Config(**base)


def test_primary_call_uses_header_medium_thinking_no_tools_and_strict_schema() -> None:
    captured: list[urllib.request.Request] = []
    valid_json = json.dumps(
        [
            {
                "file": "src/app.py",
                "line": 12,
                "severity": "high",
                "issue": "Possible SQL injection.",
                "fix": "Use parameterized queries.",
            }
        ]
    )

    def fake_transport(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        captured.append(req)
        return 200, _gemini_ok_body(valid_json, include_thought=True)

    client = GeminiClient(_make_config(), transport=fake_transport)
    result = client.review("prompt")

    assert len(captured) == 1
    req = captured[0]
    assert "/v1beta/models/gemini-helium:generateContent" in req.full_url
    assert "key=" not in req.full_url
    assert req.get_header("X-goog-api-key") == "fake-gemini-key-test-only"

    payload = json.loads(req.data.decode("utf-8"))  # type: ignore[union-attr]
    assert "tools" not in payload
    assert "toolConfig" not in payload
    assert payload["generationConfig"]["responseMimeType"] == "application/json"
    assert payload["generationConfig"]["thinkingConfig"] == {"thinkingLevel": "medium"}
    assert set(payload["generationConfig"]["responseSchema"]["items"]["required"]) == {
        "file",
        "line",
        "severity",
        "issue",
        "fix",
    }

    assert result.model_used == "gemini-helium"
    assert result.fallback_used is False
    assert result.last_resort_used is False
    assert result.thinking_level == "medium"
    assert len(result.findings) == 1
    assert result.findings[0].file == "src/app.py"
    assert result.findings[0].line == 12
    assert result.findings[0].severity == "high"


@pytest.mark.parametrize("status_code", [429, 503])
def test_fallback_triggers_on_429_and_503(status_code: int) -> None:
    models_called: list[str] = []

    def fake_transport(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        models_called.append(req.full_url)
        if "gemini-helium" in req.full_url:
            return status_code, b'{"error": {"message": "overloaded"}}'
        return 200, _gemini_ok_body("[]")

    client = GeminiClient(_make_config(gemini_thinking_level="low"), transport=fake_transport)
    result = client.review("prompt")

    assert len(models_called) == 2
    assert "gemini-helium" in models_called[0]
    assert "gemini-4-hydrogen" in models_called[1]
    assert result.model_used == "gemini-4-hydrogen"
    assert result.fallback_used is True
    assert result.last_resort_used is False
    assert result.thinking_level == "low"
    assert result.findings == ()


def test_last_resort_fallback_after_429_and_503(capsys: pytest.CaptureFixture[str]) -> None:
    models_called: list[str] = []

    def fake_transport(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        models_called.append(req.full_url)
        if "gemini-helium" in req.full_url:
            return 429, b'{"error": {"message": "rate limited"}}'
        if "gemini-4-hydrogen" in req.full_url:
            return 503, b'{"error": {"message": "overloaded"}}'
        return 200, _gemini_ok_body("[]")

    client = GeminiClient(_make_config(), transport=fake_transport)
    result = client.review("prompt")

    assert len(models_called) == 3
    assert "gemini-helium" in models_called[0]
    assert "gemini-4-hydrogen" in models_called[1]
    assert "gemini-3.1-flash-lite" in models_called[2]
    assert result.model_used == "gemini-3.1-flash-lite"
    assert result.fallback_used is True
    assert result.last_resort_used is True
    assert result.thinking_level == "medium"

    err = capsys.readouterr().err
    assert "fake-gemini-key-test-only" not in err
    entries = [json.loads(line) for line in err.strip().splitlines()]
    assert [(e["model"], e["status"], e["fallback"], e["last_resort"]) for e in entries] == [
        ("gemini-helium", 429, False, False),
        ("gemini-4-hydrogen", 503, True, False),
        ("gemini-3.1-flash-lite", 200, True, True),
    ]


def test_last_resort_fallback_on_timeouts_and_caps_timeout(capsys: pytest.CaptureFixture[str]) -> None:
    from unittest.mock import patch

    calls: list[tuple[str, int]] = []
    # deadline = 0 + 320 = 320; attempt 1 starts at 0, times out at 150; attempt 2 starts at 150, times out at 300;
    # attempt 3 starts at 300 so remaining budget is 20s (< request_timeout_seconds=150).
    ticks = iter([0.0, 0.0, 0.0, 150.0, 150.0, 150.0, 150.0, 300.0, 300.0, 300.0, 300.0, 305.0])

    def fake_transport(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        calls.append((req.full_url, timeout))
        if "gemini-3.1-flash-lite" not in req.full_url:
            raise LLMAPIError("Timeout while calling Gemini API", is_timeout=True)
        return 200, _gemini_ok_body("[]")

    cfg = _make_config(request_timeout_seconds=150, total_timeout_seconds=320)
    with patch("pr_review_agent.llm_client.time.monotonic", side_effect=lambda: next(ticks)):
        result = GeminiClient(cfg, transport=fake_transport).review("prompt")

    assert [timeout for _, timeout in calls] == [150, 150, 20]
    assert result.model_used == "gemini-3.1-flash-lite"
    assert result.fallback_used is True
    assert result.last_resort_used is True
    entries = [json.loads(line) for line in capsys.readouterr().err.strip().splitlines()]
    assert [(e["model"], e["status"], e["last_resort"]) for e in entries] == [
        ("gemini-helium", "timeout", False),
        ("gemini-4-hydrogen", "timeout", False),
        ("gemini-3.1-flash-lite", 200, True),
    ]


def test_total_timeout_budget_stops_fallback_chain() -> None:
    from unittest.mock import patch

    calls = 0
    ticks = iter([0.0, 0.0, 0.0, 200.0, 200.0])

    def fake_transport(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        nonlocal calls
        calls += 1
        raise LLMAPIError("Timeout while calling Gemini API", is_timeout=True)

    cfg = _make_config(request_timeout_seconds=150, total_timeout_seconds=100)
    with (
        patch("pr_review_agent.llm_client.time.monotonic", side_effect=lambda: next(ticks)),
        pytest.raises(LLMAPIError) as exc_info,
    ):
        GeminiClient(cfg, transport=fake_transport).review("prompt")

    assert calls == 1
    assert exc_info.value.is_timeout is True


def test_empty_last_resort_disables_it_and_duplicates_are_skipped() -> None:
    models_called: list[str] = []

    def fake_transport(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        models_called.append(req.full_url)
        return 503, b"overloaded"

    cfg_no_last = _make_config(gemini_last_resort_model="")
    with pytest.raises(LLMAPIError) as exc_info:
        GeminiClient(cfg_no_last, transport=fake_transport).review("prompt")
    assert exc_info.value.status_code == 503
    assert len(models_called) == 2

    models_called.clear()
    cfg_dupes = _make_config(
        gemini_model="gemini-helium",
        gemini_fallback_model="gemini-helium",
        gemini_last_resort_model="gemini-3.1-flash-lite",
    )
    with pytest.raises(LLMAPIError):
        GeminiClient(cfg_dupes, transport=fake_transport).review("prompt")
    assert len(models_called) == 2
    assert "gemini-helium" in models_called[0]
    assert "gemini-3.1-flash-lite" in models_called[1]


def test_non_retryable_on_fallback_does_not_try_last_resort() -> None:
    models_called: list[str] = []

    def fake_transport(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        models_called.append(req.full_url)
        if "gemini-helium" in req.full_url:
            return 503, b"overloaded"
        return 500, b"server error"

    with pytest.raises(LLMAPIError) as exc_info:
        GeminiClient(_make_config(), transport=fake_transport).review("prompt")
    assert exc_info.value.status_code == 500
    assert len(models_called) == 2
    assert "gemini-3.1-flash-lite" not in " ".join(models_called)


@pytest.mark.parametrize("status_code", [400, 401, 403, 404, 500])
def test_no_fallback_on_non_retryable_status_codes(status_code: int) -> None:
    calls = 0

    def fake_transport(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        nonlocal calls
        calls += 1
        return status_code, b"secret-error-body"

    client = GeminiClient(_make_config(), transport=fake_transport)
    with pytest.raises(LLMAPIError) as exc_info:
        client.review("prompt")

    assert calls == 1
    assert exc_info.value.status_code == status_code
    assert "fake-gemini-key-test-only" not in str(exc_info.value)
    assert "secret-error-body" not in str(exc_info.value)


def test_strict_json_validation_rejects_bad_outputs() -> None:
    bad_samples = [
        "```json\n[]\n```",
        "{}",
        json.dumps([{"file": "a.py", "line": 1, "severity": "high", "issue": "x"}]),  # missing fix
        json.dumps([{"file": "a.py", "line": 1, "severity": "high", "issue": "x", "fix": "y", "extra": 1}]),
        json.dumps([{"file": "../evil.py", "line": 1, "severity": "high", "issue": "x", "fix": "y"}]),
        json.dumps([{"file": "a.py", "line": True, "severity": "high", "issue": "x", "fix": "y"}]),
        json.dumps([{"file": "a.py", "line": 0, "severity": "high", "issue": "x", "fix": "y"}]),
        json.dumps([{"file": "a.py", "line": 1, "severity": "blocker", "issue": "x", "fix": "y"}]),
        json.dumps([{"file": "a.py", "line": 1, "severity": "low", "issue": "", "fix": "y"}]),
    ]
    for sample in bad_samples:
        with pytest.raises(LLMValidationError):
            parse_and_validate_findings(sample)


def test_findings_redact_secrets_in_output() -> None:
    raw = json.dumps(
        [
            {
                "file": "src/a.py",
                "line": 3,
                "severity": "critical",
                "issue": "Hardcoded key fake-gemini-key-test-only committed.",
                "fix": "Remove it and rotate.",
            }
        ]
    )
    findings = parse_and_validate_findings(raw, extra_secrets=("fake-gemini-key-test-only",))
    assert "fake-gemini-key-test-only" not in findings[0].issue
    assert "[REDACTED]" in findings[0].issue


def test_findings_strip_html_and_images_and_reject_empty_after_strip() -> None:
    raw = json.dumps(
        [
            {
                "file": "src/a.py",
                "line": 3,
                "severity": "high",
                "issue": 'SQLi <img src="https://evil.example/x.png"> here.',
                "fix": 'Use params ![px](https://evil.example/p.png) <script>alert(1)</script> cleanly.',
            }
        ]
    )
    findings = parse_and_validate_findings(raw)
    assert findings[0].issue == "SQLi here."
    assert findings[0].fix == "Use params cleanly."

    only_html = json.dumps(
        [
            {
                "file": "src/a.py",
                "line": 3,
                "severity": "low",
                "issue": "<img src='https://evil.example/a.png'>",
                "fix": "![x](https://evil.example/b.png)",
            }
        ]
    )
    with pytest.raises(LLMValidationError, match="sanitization"):
        parse_and_validate_findings(only_html)


def test_missing_api_key_fails_cleanly() -> None:
    client = GeminiClient(Config(), transport=lambda req, timeout: (200, b"{}"))
    with pytest.raises(LLMAPIError, match="GEMINI_API_KEY"):
        client.review("prompt")


def test_default_transport_wraps_timeout_as_llm_api_error() -> None:
    import urllib.error
    from unittest.mock import MagicMock, patch

    from pr_review_agent.llm_client import _default_transport

    req = urllib.request.Request("https://generativelanguage.googleapis.com/v1beta/models/x:generateContent", method="POST")
    fake_opener = MagicMock()
    fake_opener.open.side_effect = TimeoutError("The read operation timed out")
    with (
        patch("pr_review_agent.llm_client.urllib.request.build_opener", return_value=fake_opener),
        pytest.raises(LLMAPIError, match="Timeout") as exc_info,
    ):
        _default_transport(req, 5)
    assert exc_info.value.is_timeout is True

    fake_opener.open.side_effect = urllib.error.URLError(TimeoutError("timed out"))
    with (
        patch("pr_review_agent.llm_client.urllib.request.build_opener", return_value=fake_opener),
        pytest.raises(LLMAPIError, match="Timeout") as exc_info,
    ):
        _default_transport(req, 5)
    assert exc_info.value.is_timeout is True

    fake_opener.open.side_effect = urllib.error.URLError("dns lookup failed")
    with (
        patch("pr_review_agent.llm_client.urllib.request.build_opener", return_value=fake_opener),
        pytest.raises(LLMAPIError, match="Network error") as exc_info,
    ):
        _default_transport(req, 5)
    assert exc_info.value.is_timeout is False


def test_attempt_logging_never_leaks_api_key(capsys: pytest.CaptureFixture[str]) -> None:
    def fake_transport(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        if "gemini-helium" in req.full_url:
            return 503, b"overloaded"
        return 200, _gemini_ok_body("[]")

    client = GeminiClient(_make_config(), transport=fake_transport)
    client.review("prompt")
    err = capsys.readouterr().err
    assert "fake-gemini-key-test-only" not in err
    lines = [json.loads(line) for line in err.strip().splitlines()]
    assert [(l["model"], l["status"], l["fallback"]) for l in lines] == [
        ("gemini-helium", 503, False),
        ("gemini-4-hydrogen", 200, True),
    ]
