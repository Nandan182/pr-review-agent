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
from pr_review_agent.prompts import (
    SYSTEM_INSTRUCTION,
    redact_secrets,
    strip_html_and_images,
)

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

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        is_timeout: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.is_timeout = is_timeout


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
class LLMUsage:
    """Token usage counts reported by Gemini usageMetadata."""

    prompt_tokens: int = 0
    output_tokens: int = 0
    thought_tokens: int = 0
    total_tokens: int = 0


@dataclass(frozen=True)
class LLMRawResult:
    """Raw extracted text output and execution metadata from a Gemini call."""

    raw_text: str
    model_used: str
    fallback_used: bool
    thinking_level: str
    last_resort_used: bool = False
    usage: LLMUsage = LLMUsage()


@dataclass(frozen=True)
class LLMReviewResult:
    """Validated findings and execution metadata from a Gemini review call."""

    findings: tuple[ReviewFinding, ...]
    model_used: str
    fallback_used: bool
    thinking_level: str
    last_resort_used: bool = False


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
    except TimeoutError as exc:
        raise LLMAPIError("Timeout while calling Gemini API", is_timeout=True) from exc
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, TimeoutError):
            raise LLMAPIError("Timeout while calling Gemini API", is_timeout=True) from exc
        raise LLMAPIError("Network error while calling Gemini API") from exc
    except OSError as exc:
        raise LLMAPIError("Network error while calling Gemini API") from exc


def build_generate_content_payload(
    prompt: str,
    *,
    thinking_level: str,
    system_instruction: str = SYSTEM_INSTRUCTION,
    response_schema: dict[str, Any] = FINDINGS_RESPONSE_SCHEMA,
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
            "responseSchema": response_schema,
            "thinkingConfig": {
                "thinkingLevel": thinking_level,
            },
        },
    }


def _extract_usage(envelope: dict[str, Any]) -> LLMUsage:
    meta = envelope.get("usageMetadata")
    if not isinstance(meta, dict):
        return LLMUsage()

    def _int_field(key: str) -> int:
        val = meta.get(key)
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            return 0
        return val

    prompt_t = _int_field("promptTokenCount")
    output_t = _int_field("candidatesTokenCount")
    thought_t = _int_field("thoughtsTokenCount")
    total_t = _int_field("totalTokenCount") or (prompt_t + output_t + thought_t)
    return LLMUsage(
        prompt_tokens=prompt_t,
        output_tokens=output_t,
        thought_tokens=thought_t,
        total_tokens=total_t,
    )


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
    """Tool-free Gemini client supporting configurable thinking and 429/503/timeout fallback."""

    def __init__(
        self,
        config: Config,
        *,
        transport: TransportFn | None = None,
    ) -> None:
        self._config = config
        self._transport = transport or _default_transport

    def _call_model(
        self,
        model: str,
        prompt: str,
        *,
        timeout_seconds: int | None = None,
        system_instruction: str = SYSTEM_INSTRUCTION,
        response_schema: dict[str, Any] = FINDINGS_RESPONSE_SCHEMA,
    ) -> tuple[int, bytes]:
        if not self._config.gemini_api_key:
            raise LLMAPIError("GEMINI_API_KEY is not configured")

        url = f"{self._config.gemini_api_base}/v1beta/models/{model}:generateContent"
        payload = build_generate_content_payload(
            prompt,
            thinking_level=self._config.gemini_thinking_level,
            system_instruction=system_instruction,
            response_schema=response_schema,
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
        timeout = (
            self._config.request_timeout_seconds
            if timeout_seconds is None
            else timeout_seconds
        )
        return self._transport(request, timeout)

    def _log_attempt(
        self,
        model: str,
        status: int | str,
        elapsed_s: float,
        *,
        fallback: bool,
        last_resort: bool,
    ) -> None:
        print(
            json.dumps(
                {
                    "event": "llm_attempt",
                    "model": model,
                    "status": status,
                    "elapsed_s": round(elapsed_s, 1),
                    "fallback": fallback,
                    "last_resort": last_resort,
                }
            ),
            file=sys.stderr,
        )

    def _model_chain(self) -> list[tuple[str, bool, bool]]:
        chain: list[tuple[str, bool, bool]] = []
        seen: set[str] = set()
        candidates = (
            (self._config.gemini_model, False, False),
            (self._config.gemini_fallback_model, True, False),
            (self._config.gemini_last_resort_model, True, True),
        )
        for model_name, is_fallback, is_last_resort in candidates:
            if model_name and model_name not in seen:
                seen.add(model_name)
                chain.append((model_name, is_fallback, is_last_resort))
        return chain

    def raw_generate(
        self,
        prompt: str,
        *,
        system_instruction: str = SYSTEM_INSTRUCTION,
        response_schema: dict[str, Any] = FINDINGS_RESPONSE_SCHEMA,
        retry_on_timeout: bool = False,
    ) -> LLMRawResult:
        """Send a tool-free prompt to Gemini and return extracted JSON text plus usage metadata."""
        chain = self._model_chain()
        deadline = time.monotonic() + self._config.total_timeout_seconds
        model_used = chain[0][0]
        fallback_used = False
        last_resort_used = False
        status: int | None = None
        raw_body = b""

        for idx, (model_name, is_fallback, is_last_resort) in enumerate(chain):
            model_used = model_name
            fallback_used = is_fallback
            last_resort_used = is_last_resort
            has_next = idx + 1 < len(chain)
            retries_left = 1 if retry_on_timeout else 0
            should_fallback = False

            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise LLMAPIError(
                        f"Total Gemini API timeout budget exhausted before calling model '{model_name}'",
                        is_timeout=True,
                    )
                call_timeout = max(1, min(self._config.request_timeout_seconds, int(remaining)))
                attempt_start = time.monotonic()
                try:
                    status, raw_body = self._call_model(
                        model_name,
                        prompt,
                        timeout_seconds=call_timeout,
                        system_instruction=system_instruction,
                        response_schema=response_schema,
                    )
                except LLMAPIError as exc:
                    elapsed = time.monotonic() - attempt_start
                    if exc.is_timeout:
                        self._log_attempt(
                            model_name,
                            "timeout",
                            elapsed,
                            fallback=is_fallback,
                            last_resort=is_last_resort,
                        )
                        if retries_left > 0 and (deadline - time.monotonic()) > 0:
                            retries_left -= 1
                            continue
                        if has_next and (deadline - time.monotonic()) > 0:
                            should_fallback = True
                            break
                    raise

                self._log_attempt(
                    model_name,
                    status,
                    time.monotonic() - attempt_start,
                    fallback=is_fallback,
                    last_resort=is_last_resort,
                )
                if (
                    status in FALLBACK_STATUS_CODES
                    and has_next
                    and (deadline - time.monotonic()) > 0
                ):
                    should_fallback = True
                break

            if should_fallback:
                continue
            break

        if status is None or status < 200 or status >= 300:
            raise LLMAPIError(
                f"Gemini API request for model '{model_used}' failed with HTTP {status}",
                status_code=status,
            )

        try:
            envelope = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LLMValidationError("Gemini API HTTP body was not valid JSON") from exc

        raw_text = _extract_response_text(envelope)
        usage = _extract_usage(envelope)
        return LLMRawResult(
            raw_text=raw_text,
            model_used=model_used,
            fallback_used=fallback_used,
            thinking_level=self._config.gemini_thinking_level,
            last_resort_used=last_resort_used,
            usage=usage,
        )

    def review(
        self,
        prompt: str,
        *,
        system_instruction: str = SYSTEM_INSTRUCTION,
    ) -> LLMReviewResult:
        """Send a review prompt to Gemini, falling back only on 429, 503, or timeout."""
        raw = self.raw_generate(
            prompt,
            system_instruction=system_instruction,
            response_schema=FINDINGS_RESPONSE_SCHEMA,
        )
        extra_secrets = tuple(
            s for s in (self._config.gemini_api_key, self._config.github_token) if s
        )
        findings = parse_and_validate_findings(raw.raw_text, extra_secrets=extra_secrets)
        return LLMReviewResult(
            findings=findings,
            model_used=raw.model_used,
            fallback_used=raw.fallback_used,
            thinking_level=raw.thinking_level,
            last_resort_used=raw.last_resort_used,
        )
