"""Tool-free Gemini REST API client with fallback and strict JSON validation."""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pr_review_agent.config import Config
from pr_review_agent.diff_parser import is_safe_repo_path
from pr_review_agent.prompts import SYSTEM_INSTRUCTION, redact_secrets, strip_html_and_images

VALID_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
FALLBACK_STATUS_CODES: frozenset[int] = frozenset({429, 503})
REQUIRED_FINDING_KEYS: frozenset[str] = frozenset({"file", "line", "severity", "issue", "fix"})

_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_MAX_FINDINGS = 200
_MAX_TEXT_FIELD_LEN = 2_000

TransportFn = Callable[[urllib.request.Request, int], tuple[int, bytes]]

FINDINGS_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "ARRAY",
    "items": {
        "type": "OBJECT",
        "properties": {
            "file": {"type": "STRING"},
            "line": {"type": "INTEGER"},
            "severity": {"type": "STRING", "enum": list(VALID_SEVERITIES)},
            "issue": {"type": "STRING"},
            "fix": {"type": "STRING"},
        },
        "required": ["file", "line", "severity", "issue", "fix"],
    },
}


class LLMAPIError(RuntimeError):
    """Raised when the Gemini API call fails."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class LLMValidationError(ValueError):
    """Raised when the model response violates the strict JSON finding schema."""


@dataclass(frozen=True)
class ReviewFinding:
    """A single validated code review finding."""

    file: str
    line: int
    severity: str
    issue: str
    fix: str


@dataclass(frozen=True)
class LLMReviewResult:
    """Validated findings and execution metadata from a Gemini review call."""

    findings: tuple[ReviewFinding, ...]
    model_used: str
    fallback_used: bool
    thinking_level: str


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disallow redirects so the API key header is never forwarded elsewhere."""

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
                raise LLMAPIError("Gemini API response exceeded maximum allowed size")
            return status, data
    except urllib.error.HTTPError as exc:
        body = exc.read(4096) if exc.fp is not None else b""
        return int(exc.code), body
    except (TimeoutError, OSError, urllib.error.URLError) as exc:
        raise LLMAPIError("Network error or timeout while calling Gemini API") from exc


def build_generate_content_payload(
    prompt: str,
    *,
    thinking_level: str,
    system_instruction: str = SYSTEM_INSTRUCTION,
) -> dict[str, Any]:
    """Build a tool-free Gemini generateContent request payload with strict JSON schema."""
    return {
        "systemInstruction": {
            "parts": [{"text": system_instruction}],
        },
        "contents": [
            {
                "role": "user",
                "parts": [{"text": prompt}],
            }
        ],
        "generationConfig": {
            "responseMimeType": "application/json",
            "responseSchema": FINDINGS_RESPONSE_SCHEMA,
            "thinkingConfig": {
                "thinkingLevel": thinking_level,
            },
        },
    }


def _extract_response_text(envelope: Any) -> str:
    if not isinstance(envelope, dict):
        raise LLMValidationError("Gemini API envelope must be a JSON object")
    candidates = envelope.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise LLMValidationError("Gemini API response contained no candidates")
    first = candidates[0]
    if not isinstance(first, dict):
        raise LLMValidationError("Gemini API candidate must be an object")
    content = first.get("content")
    if not isinstance(content, dict):
        raise LLMValidationError("Gemini API candidate missing content")
    parts = content.get("parts")
    if not isinstance(parts, list) or not parts:
        raise LLMValidationError("Gemini API candidate missing content parts")

    text_chunks: list[str] = []
    for part in parts:
        if not isinstance(part, dict):
            continue
        if part.get("thought") is True:
            continue
        text = part.get("text")
        if isinstance(text, str):
            text_chunks.append(text)

    if not text_chunks:
        raise LLMValidationError("Gemini API candidate contained no text output")
    return "".join(text_chunks).strip()


def parse_and_validate_findings(
    raw_text: str,
    *,
    extra_secrets: tuple[str, ...] = (),
) -> tuple[ReviewFinding, ...]:
    """Parse and strictly validate the model's JSON array of review findings."""
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise LLMValidationError("Model output was not valid strict JSON") from exc

    if not isinstance(parsed, list):
        raise LLMValidationError("Model output must be a JSON array")
    if len(parsed) > _MAX_FINDINGS:
        raise LLMValidationError(f"Model output exceeded maximum of {_MAX_FINDINGS} findings")

    findings: list[ReviewFinding] = []
    for index, item in enumerate(parsed):
        if not isinstance(item, dict):
            raise LLMValidationError(f"Finding #{index} must be a JSON object")
        keys = set(item.keys())
        if keys != REQUIRED_FINDING_KEYS:
            missing = sorted(REQUIRED_FINDING_KEYS - keys)
            extra = sorted(keys - REQUIRED_FINDING_KEYS)
            raise LLMValidationError(
                f"Finding #{index} has invalid keys (missing={missing}, extra={extra})"
            )

        file_path = item["file"]
        if not isinstance(file_path, str) or not is_safe_repo_path(file_path):
            raise LLMValidationError(f"Finding #{index} has invalid 'file' path")

        line_no = item["line"]
        if isinstance(line_no, bool) or not isinstance(line_no, int) or line_no < 1:
            raise LLMValidationError(f"Finding #{index} 'line' must be an integer >= 1")

        severity = item["severity"]
        if not isinstance(severity, str) or severity.strip().lower() not in VALID_SEVERITIES:
            raise LLMValidationError(f"Finding #{index} has invalid 'severity'")
        normalized_severity = severity.strip().lower()

        issue = item["issue"]
        if not isinstance(issue, str) or not issue.strip() or len(issue) > _MAX_TEXT_FIELD_LEN:
            raise LLMValidationError(f"Finding #{index} has invalid 'issue'")

        fix = item["fix"]
        if not isinstance(fix, str) or not fix.strip() or len(fix) > _MAX_TEXT_FIELD_LEN:
            raise LLMValidationError(f"Finding #{index} has invalid 'fix'")

        clean_issue = strip_html_and_images(
            redact_secrets(issue.strip(), extra_secrets=extra_secrets)
        )
        clean_fix = strip_html_and_images(
            redact_secrets(fix.strip(), extra_secrets=extra_secrets)
        )
        if not clean_issue or not clean_fix:
            raise LLMValidationError(f"Finding #{index} empty after HTML/image sanitization")

        findings.append(
            ReviewFinding(
                file=file_path,
                line=line_no,
                severity=normalized_severity,
                issue=clean_issue,
                fix=clean_fix,
            )
        )
    return tuple(findings)


class GeminiClient:
    """Tool-free Gemini client supporting configurable thinking and 429/503 model fallback."""

    def __init__(
        self,
        config: Config,
        *,
        transport: TransportFn | None = None,
    ) -> None:
        self._config = config
        self._transport = transport or _default_transport

    def _call_model(self, model: str, prompt: str) -> tuple[int, bytes]:
        if not self._config.gemini_api_key:
            raise LLMAPIError("GEMINI_API_KEY is not configured")

        url = f"{self._config.gemini_api_base}/v1beta/models/{model}:generateContent"
        payload = build_generate_content_payload(
            prompt,
            thinking_level=self._config.gemini_thinking_level,
        )
        encoded = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=encoded,
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": self._config.gemini_api_key,
            },
            method="POST",
        )
        return self._transport(request, self._config.request_timeout_seconds)

    def _log_attempt(self, model: str, status: int, elapsed_s: float, *, fallback: bool) -> None:
        print(
            json.dumps(
                {
                    "event": "llm_attempt",
                    "model": model,
                    "status": status,
                    "elapsed_s": round(elapsed_s, 1),
                    "fallback": fallback,
                }
            ),
            file=sys.stderr,
        )

    def review(self, prompt: str) -> LLMReviewResult:
        """Send a review prompt to Gemini, falling back only on 429 or 503."""
        primary = self._config.gemini_model
        fallback = self._config.gemini_fallback_model
        model_used = primary
        fallback_used = False

        t0 = time.monotonic()
        status, raw_body = self._call_model(primary, prompt)
        self._log_attempt(primary, status, time.monotonic() - t0, fallback=False)
        if status in FALLBACK_STATUS_CODES and fallback and fallback != primary:
            model_used = fallback
            fallback_used = True
            t1 = time.monotonic()
            status, raw_body = self._call_model(fallback, prompt)
            self._log_attempt(fallback, status, time.monotonic() - t1, fallback=True)

        if status < 200 or status >= 300:
            raise LLMAPIError(
                f"Gemini API request for model '{model_used}' failed with HTTP {status}",
                status_code=status,
            )

        try:
            envelope = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LLMValidationError("Gemini API HTTP body was not valid JSON") from exc

        extra_secrets = tuple(
            s for s in (self._config.gemini_api_key, self._config.github_token) if s
        )
        raw_text = _extract_response_text(envelope)
        findings = parse_and_validate_findings(raw_text, extra_secrets=extra_secrets)

        return LLMReviewResult(
            findings=findings,
            model_used=model_used,
            fallback_used=fallback_used,
            thinking_level=self._config.gemini_thinking_level,
        )
