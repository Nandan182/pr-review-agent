"""Environment-based configuration with strict validation."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlparse

DEFAULT_GEMINI_MODEL = "gemini-helium"
DEFAULT_GEMINI_FALLBACK_MODEL = "gemini-4-hydrogen"
DEFAULT_GEMINI_LAST_RESORT_MODEL = "gemini-3.1-flash-lite"
DEFAULT_THINKING_LEVEL = "medium"
VALID_THINKING_LEVELS: tuple[str, ...] = ("minimal", "low", "medium", "high", "xhigh")

DEFAULT_GITHUB_API_BASE = "https://api.github.com"
DEFAULT_GEMINI_API_BASE = "https://generativelanguage.googleapis.com"

DEFAULT_MAX_FILE_DIFF_BYTES = 20_000
DEFAULT_MAX_TOTAL_DIFF_BYTES = 100_000
DEFAULT_MAX_FILES = 50
DEFAULT_TIMEOUT_SECONDS = 150
DEFAULT_TOTAL_TIMEOUT_SECONDS = 420
DEFAULT_REVIEW_MODE = "single"
VALID_REVIEW_MODES: tuple[str, ...] = ("single", "multi")

_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class ConfigError(ValueError):
    """Raised when configuration values are missing or invalid."""


def _parse_positive_int(name: str, raw: str | None, default: int) -> int:
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be a positive integer") from exc
    if value < 1:
        raise ConfigError(f"{name} must be >= 1")
    return value


def _validate_model_name(name: str, value: str) -> str:
    cleaned = value.strip()
    if not _MODEL_NAME_RE.fullmatch(cleaned) or ".." in cleaned:
        raise ConfigError(f"{name} contains invalid characters")
    return cleaned


def _validate_https_base(name: str, value: str) -> str:
    cleaned = value.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ConfigError(f"{name} must be a valid https:// URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ConfigError(f"{name} must not include credentials, query, or fragment")
    return cleaned


@dataclass(frozen=True)
class Config:
    """Validated runtime configuration for the PR review agent."""

    gemini_model: str = DEFAULT_GEMINI_MODEL
    gemini_fallback_model: str = DEFAULT_GEMINI_FALLBACK_MODEL
    gemini_last_resort_model: str = DEFAULT_GEMINI_LAST_RESORT_MODEL
    gemini_thinking_level: str = DEFAULT_THINKING_LEVEL
    gemini_api_key: str = field(default="", repr=False)
    github_token: str = field(default="", repr=False)
    github_api_base: str = DEFAULT_GITHUB_API_BASE
    gemini_api_base: str = DEFAULT_GEMINI_API_BASE
    max_file_diff_bytes: int = DEFAULT_MAX_FILE_DIFF_BYTES
    max_total_diff_bytes: int = DEFAULT_MAX_TOTAL_DIFF_BYTES
    max_files: int = DEFAULT_MAX_FILES
    request_timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    total_timeout_seconds: int = DEFAULT_TOTAL_TIMEOUT_SECONDS
    review_mode: str = DEFAULT_REVIEW_MODE
    enable_static_hints: bool = False
    enable_verification_pass: bool = False
    enable_ast_checks: bool = True

    def __post_init__(self) -> None:
        _validate_model_name("GEMINI_MODEL", self.gemini_model)
        if self.gemini_fallback_model != "":
            _validate_model_name("GEMINI_FALLBACK_MODEL", self.gemini_fallback_model)
        if self.gemini_last_resort_model != "":
            _validate_model_name("GEMINI_LAST_RESORT_MODEL", self.gemini_last_resort_model)
        if self.gemini_thinking_level not in VALID_THINKING_LEVELS:
            allowed = ", ".join(VALID_THINKING_LEVELS)
            raise ConfigError(f"GEMINI_THINKING_LEVEL must be one of: {allowed}")
        _validate_https_base("GITHUB_API_BASE", self.github_api_base)
        _validate_https_base("GEMINI_API_BASE", self.gemini_api_base)
        if self.max_file_diff_bytes < 1:
            raise ConfigError("MAX_FILE_DIFF_BYTES must be >= 1")
        if self.max_total_diff_bytes < 1:
            raise ConfigError("MAX_TOTAL_DIFF_BYTES must be >= 1")
        if self.max_files < 1:
            raise ConfigError("MAX_FILES must be >= 1")
        if self.request_timeout_seconds < 1:
            raise ConfigError("REQUEST_TIMEOUT_SECONDS must be >= 1")
        if self.total_timeout_seconds < 1:
            raise ConfigError("TOTAL_TIMEOUT_SECONDS must be >= 1")
        if self.review_mode not in VALID_REVIEW_MODES:
            allowed_modes = ", ".join(VALID_REVIEW_MODES)
            raise ConfigError(f"GEMINI_REVIEW_MODE must be one of: {allowed_modes}")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Config:
        """Load and validate configuration from environment variables."""
        source = os.environ if env is None else env

        raw_model = source.get("GEMINI_MODEL", "").strip()
        gemini_model = raw_model or DEFAULT_GEMINI_MODEL

        if "GEMINI_FALLBACK_MODEL" in source:
            gemini_fallback_model = source["GEMINI_FALLBACK_MODEL"].strip()
        else:
            gemini_fallback_model = DEFAULT_GEMINI_FALLBACK_MODEL

        if "GEMINI_LAST_RESORT_MODEL" in source:
            gemini_last_resort_model = source["GEMINI_LAST_RESORT_MODEL"].strip()
        else:
            gemini_last_resort_model = DEFAULT_GEMINI_LAST_RESORT_MODEL

        raw_thinking = source.get("GEMINI_THINKING_LEVEL", "").strip().lower()
        gemini_thinking_level = raw_thinking or DEFAULT_THINKING_LEVEL

        raw_github_base = source.get("GITHUB_API_BASE", "").strip()
        github_api_base = (raw_github_base or DEFAULT_GITHUB_API_BASE).rstrip("/")

        raw_gemini_base = source.get("GEMINI_API_BASE", "").strip()
        gemini_api_base = (raw_gemini_base or DEFAULT_GEMINI_API_BASE).rstrip("/")

        raw_review_mode = source.get("GEMINI_REVIEW_MODE", "").strip().lower()
        review_mode = raw_review_mode or DEFAULT_REVIEW_MODE

        raw_static = source.get("ENABLE_STATIC_HINTS", "").strip().lower()
        enable_static_hints = raw_static in ("1", "true", "yes")

        raw_verify = source.get("ENABLE_VERIFICATION_PASS", "").strip().lower()
        enable_verification_pass = raw_verify in ("1", "true", "yes")

        raw_ast = source.get("ENABLE_AST_CHECKS", "").strip().lower()
        enable_ast_checks = raw_ast not in ("0", "false", "no")

        return cls(
            gemini_model=gemini_model,
            gemini_fallback_model=gemini_fallback_model,
            gemini_last_resort_model=gemini_last_resort_model,
            gemini_thinking_level=gemini_thinking_level,
            gemini_api_key=source.get("GEMINI_API_KEY", "").strip(),
            github_token=source.get("GITHUB_TOKEN", "").strip(),
            github_api_base=github_api_base,
            gemini_api_base=gemini_api_base,
            max_file_diff_bytes=_parse_positive_int(
                "MAX_FILE_DIFF_BYTES",
                source.get("MAX_FILE_DIFF_BYTES"),
                DEFAULT_MAX_FILE_DIFF_BYTES,
            ),
            max_total_diff_bytes=_parse_positive_int(
                "MAX_TOTAL_DIFF_BYTES",
                source.get("MAX_TOTAL_DIFF_BYTES"),
                DEFAULT_MAX_TOTAL_DIFF_BYTES,
            ),
            max_files=_parse_positive_int(
                "MAX_FILES",
                source.get("MAX_FILES"),
                DEFAULT_MAX_FILES,
            ),
            request_timeout_seconds=_parse_positive_int(
                "REQUEST_TIMEOUT_SECONDS",
                source.get("REQUEST_TIMEOUT_SECONDS"),
                DEFAULT_TIMEOUT_SECONDS,
            ),
            total_timeout_seconds=_parse_positive_int(
                "TOTAL_TIMEOUT_SECONDS",
                source.get("TOTAL_TIMEOUT_SECONDS"),
                DEFAULT_TOTAL_TIMEOUT_SECONDS,
            ),
            review_mode=review_mode,
            enable_static_hints=enable_static_hints,
            enable_verification_pass=enable_verification_pass,
            enable_ast_checks=enable_ast_checks,
        )
