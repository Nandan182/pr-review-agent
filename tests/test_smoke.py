"""Smoke tests for the initial project setup."""

import pr_review_agent


def test_package_exposes_version() -> None:
    assert isinstance(pr_review_agent.__version__, str)
    assert pr_review_agent.__version__ == "0.1.0"
