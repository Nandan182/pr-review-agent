"""Static security checks on the GitHub Actions pull_request workflow."""

from __future__ import annotations

import re
from pathlib import Path

WORKFLOW_PATH = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "pr-review.yml"
_SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")


def test_workflow_exists_and_uses_pull_request_only() -> None:
    content = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "pull_request:" in content
    assert "pull_request_target" not in content


def test_workflow_permissions_are_minimal() -> None:
    lines = WORKFLOW_PATH.read_text(encoding="utf-8").splitlines()
    # Top-level permissions must grant nothing
    assert "permissions: {}" in lines
    # Job-level permissions must be strictly contents: read and pull-requests: write
    job_perm_idx = next(i for i, line in enumerate(lines) if line.strip() == "permissions:" and line.startswith("    "))
    perm_lines: list[str] = []
    for line in lines[job_perm_idx + 1 :]:
        if not line.strip() or not line.startswith("      "):
            break
        perm_lines.append(line.split("#", 1)[0].strip())
    assert perm_lines == ["contents: read", "pull-requests: write"]


def test_workflow_pins_all_actions_to_full_commit_shas() -> None:
    uses_refs: list[str] = []
    for line in WORKFLOW_PATH.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("uses:"):
            ref = stripped.split("uses:", 1)[1].split("#", 1)[0].strip()
            uses_refs.append(ref)
    assert len(uses_refs) >= 2
    for ref in uses_refs:
        assert _SHA_PIN_RE.fullmatch(ref), f"Action not pinned to 40-char SHA: {ref}"


def test_workflow_checks_out_base_sha_without_credentials() -> None:
    content = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "ref: ${{ github.event.pull_request.base.sha }}" in content
    assert "persist-credentials: false" in content
    assert "head.sha" not in content
    assert "head.repo.full_name == github.repository" in content
    assert "draft == false" in content


def test_workflow_has_no_expression_interpolation_in_run_lines() -> None:
    for line in WORKFLOW_PATH.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("run:"):
            assert "${{" not in stripped, f"Untrusted expression inside run line: {stripped}"


def test_workflow_configures_last_resort_model_via_env() -> None:
    content = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "GEMINI_LAST_RESORT_MODEL: ${{ vars.GEMINI_LAST_RESORT_MODEL || 'gemini-3.1-flash-lite' }}" in content


def test_tests_workflow_is_minimal_and_sha_pinned() -> None:
    tests_workflow = WORKFLOW_PATH.parent / "tests.yml"
    content = tests_workflow.read_text(encoding="utf-8")
    lines = content.splitlines()
    assert "permissions: {}" in lines
    assert "push:" in content
    assert "pull_request:" in content
    assert "contents: read" in content
    assert "pull-requests: write" not in content
    assert "pull_request_target" not in content
    assert "secrets." not in content
    assert "persist-credentials: false" in content
    assert "requirements-dev.txt" in content
    assert "python -m pytest -v" in content
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("run:"):
            assert "${{" not in stripped, f"Untrusted expression inside run line: {stripped}"
    uses_refs = [
        line.strip().split("uses:", 1)[1].split("#", 1)[0].strip()
        for line in lines
        if line.strip().startswith("uses:")
    ]
    assert len(uses_refs) >= 2
    for ref in uses_refs:
        assert _SHA_PIN_RE.fullmatch(ref), f"Action not pinned to 40-char SHA: {ref}"


def test_benchmark_proof_workflow_is_main_only_minimal_and_sha_pinned() -> None:
    proof_workflow = WORKFLOW_PATH.parent / "benchmark-proof.yml"
    content = proof_workflow.read_text(encoding="utf-8")
    lines = content.splitlines()
    assert "workflow_dispatch:" in content
    assert "pull_request_target" not in content
    assert "if: github.ref == 'refs/heads/main'" in content
    assert "permissions: {}" in lines
    assert "contents: read" in content
    assert "pull-requests: write" not in content
    assert "persist-credentials: false" in content
    assert "--no-fallback" in content
    assert "GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}" in content
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("run:"):
            assert "${{" not in stripped, f"Untrusted expression inside run line: {stripped}"
    uses_refs = [
        line.strip().split("uses:", 1)[1].split("#", 1)[0].strip()
        for line in lines
        if line.strip().startswith("uses:")
    ]
    assert len(uses_refs) >= 3
    for ref in uses_refs:
        assert _SHA_PIN_RE.fullmatch(ref), f"Action not pinned to 40-char SHA: {ref}"
