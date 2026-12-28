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
    assert result.thinking_level == "low"
    assert result.findings == ()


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
    from unittest.mock import MagicMock, patch

    from pr_review_agent.llm_client import _default_transport

    req = urllib.request.Request("https://generativelanguage.googleapis.com/v1beta/models/x:generateContent", method="POST")
    fake_opener = MagicMock()
    fake_opener.open.side_effect = TimeoutError("The read operation timed out")
    with patch("pr_review_agent.llm_client.urllib.request.build_opener", return_value=fake_opener):
        with pytest.raises(LLMAPIError, match="timeout"):
            _default_transport(req, 5)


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
