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
