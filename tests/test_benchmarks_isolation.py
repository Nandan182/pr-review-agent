"""Ensure the agent source code cannot reference benchmark answer keys."""

from __future__ import annotations

from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src"


def test_src_never_references_benchmarks_or_answer_keys() -> None:
    for py_file in SRC_DIR.rglob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        assert "answer_key" not in text, f"{py_file} references answer_key"
        assert "benchmarks/" not in text, f"{py_file} references benchmarks/"
        assert "holdout_sync" not in text, f"{py_file} references holdout_sync"
        assert "unseen32" not in text, f"{py_file} references unseen32"
        assert "unseen_" not in text, f"{py_file} references unseen_"
        assert "unseen2_" not in text, f"{py_file} references unseen2_"
        assert "unseen2/" not in text, f"{py_file} references unseen2/"
