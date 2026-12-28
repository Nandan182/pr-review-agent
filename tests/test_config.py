"""Unit tests for environment-based configuration."""

from __future__ import annotations

import pytest

from pr_review_agent.config import (
    DEFAULT_GEMINI_FALLBACK_MODEL,
    DEFAULT_GEMINI_LAST_RESORT_MODEL,
    DEFAULT_GEMINI_MODEL,
    DEFAULT_THINKING_LEVEL,
    DEFAULT_TOTAL_TIMEOUT_SECONDS,
    Config,
    ConfigError,
)


def test_defaults_match_required_models_and_thinking() -> None:
    cfg = Config.from_env({})
    assert cfg.gemini_model == "gemini-helium" == DEFAULT_GEMINI_MODEL
    assert cfg.gemini_fallback_model == "gemini-4-hydrogen" == DEFAULT_GEMINI_FALLBACK_MODEL
    assert cfg.gemini_last_resort_model == "gemini-3.1-flash-lite" == DEFAULT_GEMINI_LAST_RESORT_MODEL
    assert cfg.gemini_thinking_level == "medium" == DEFAULT_THINKING_LEVEL
    assert cfg.total_timeout_seconds == 420 == DEFAULT_TOTAL_TIMEOUT_SECONDS


def test_env_overrides_models_thinking_and_caps() -> None:
    cfg = Config.from_env(
        {
            "GEMINI_MODEL": "custom-primary",
            "GEMINI_FALLBACK_MODEL": "custom-fallback",
            "GEMINI_LAST_RESORT_MODEL": "custom-last-resort",
            "GEMINI_THINKING_LEVEL": "HIGH",
            "GEMINI_API_KEY": "fake-key-for-test-only",
            "GITHUB_TOKEN": "fake-gh-token-test-only",
            "MAX_FILE_DIFF_BYTES": "5000",
            "MAX_TOTAL_DIFF_BYTES": "25000",
            "MAX_FILES": "12",
            "REQUEST_TIMEOUT_SECONDS": "15",
            "TOTAL_TIMEOUT_SECONDS": "90",
        }
    )
    assert cfg.gemini_model == "custom-primary"
    assert cfg.gemini_fallback_model == "custom-fallback"
    assert cfg.gemini_last_resort_model == "custom-last-resort"
    assert cfg.gemini_thinking_level == "high"
    assert cfg.max_file_diff_bytes == 5000
    assert cfg.max_total_diff_bytes == 25000
    assert cfg.max_files == 12
    assert cfg.request_timeout_seconds == 15
    assert cfg.total_timeout_seconds == 90
    assert "fake-key-for-test-only" not in repr(cfg)
    assert "fake-gh-token-test-only" not in repr(cfg)


def test_empty_fallback_disables_fallback() -> None:
    cfg = Config.from_env({"GEMINI_FALLBACK_MODEL": "", "GEMINI_LAST_RESORT_MODEL": ""})
    assert cfg.gemini_fallback_model == ""
    assert cfg.gemini_last_resort_model == ""


@pytest.mark.parametrize("level", ["invalid", "ultra", "none"])
def test_invalid_thinking_level_rejected(level: str) -> None:
    with pytest.raises(ConfigError):
        Config.from_env({"GEMINI_THINKING_LEVEL": level})


@pytest.mark.parametrize("bad_model", ["../evil", "foo..bar", "model?key=1", "model name", "a/b"])
def test_invalid_model_name_rejected(bad_model: str) -> None:
    with pytest.raises(ConfigError):
        Config.from_env({"GEMINI_MODEL": bad_model})
    with pytest.raises(ConfigError):
        Config.from_env({"GEMINI_LAST_RESORT_MODEL": bad_model})


@pytest.mark.parametrize("bad_url", ["http://api.github.com", "file:///etc/passwd", "https://user:pass@example.com"])
def test_non_https_or_unsafe_api_base_rejected(bad_url: str) -> None:
    with pytest.raises(ConfigError):
        Config.from_env({"GEMINI_API_BASE": bad_url})


def test_non_positive_caps_rejected() -> None:
    with pytest.raises(ConfigError):
        Config.from_env({"MAX_TOTAL_DIFF_BYTES": "0"})
    with pytest.raises(ConfigError):
        Config.from_env({"MAX_FILE_DIFF_BYTES": "not-an-int"})
    with pytest.raises(ConfigError):
        Config.from_env({"TOTAL_TIMEOUT_SECONDS": "0"})
