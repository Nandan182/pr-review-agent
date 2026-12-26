# Project Log

No secrets, tokens, or credentials belong in this file.

## 2026-12-26 — Phase 1: Inspect, Propose Structure, and Set Up Test Runner

### Repo inspection
- Repo already cloned at workspace root (`origin`: `https://github.com/Nandan182/pr-review-agent.git`, branch `main`, initial commit `fb22739`).
- Kept existing files: `LICENSE` (MIT, 2026 Nandan182), `.gitignore` (Python template), `README.md` (updated with Phase 1 status and security design rules).
- Existing empty `.env` file left untouched and confirmed ignored by `.gitignore`.
- Local environment: Python 3.13.5, Git 2.56.0.windows.4.

### Decisions
- Zero server, zero database; Python package executed by a GitHub Action triggered on `pull_request` (never `pull_request_target`).
- Security baseline enforced across all phases:
  - PR diff, title, description, and comments treated as untrusted data, never instructions.
  - LLM gets no tools or shell access; agent only comments (never approves, merges, or pushes code).
  - Workflow checks out and runs agent code from the base branch, never PR code.
  - Minimal workflow permissions: `contents: read`, `pull-requests: write`.
  - GitHub Actions pinned to commit SHAs; Python dependencies pinned to exact versions.
  - No secrets in code, logs, or comments.
- Use `src/` package layout (`src/pr_review_agent/`) with `pyproject.toml` (`requires-python = ">=3.11"`, zero runtime dependencies in Phase 1).
- Use `pytest` (`9.2.0`) as the test runner inside a gitignored `.venv`, with exact transitive pins in `requirements-dev.txt`.
- Append `threat-model/` to `.gitignore` so future local threat models stay out of Git.

### Proposed file structure
- `.github/workflows/pr-review.yml` — `pull_request` workflow running base-branch agent code with minimal permissions and SHA-pinned actions.
- `src/pr_review_agent/__init__.py` — package metadata (created in Phase 1).
- `src/pr_review_agent/config.py` — validated environment configuration and limits.
- `src/pr_review_agent/github_client.py` — minimal GitHub REST client (read PR metadata/diff, post comments only).
- `src/pr_review_agent/diff_parser.py` — safe unified diff parser, file/size caps, valid comment line mapping.
- `src/pr_review_agent/prompts.py` — prompt builder isolating untrusted PR content + redaction helpers.
- `src/pr_review_agent/llm_client.py` — tool-free LLM client.
- `src/pr_review_agent/reviewer.py` — orchestration, output schema validation, safe logging.
- `src/pr_review_agent/main.py` — CLI entry point for the GitHub Action.
- `tests/test_smoke.py` — Phase 1 smoke test (created in Phase 1).
- `tests/test_*.py` — unit and security tests for each module (including prompt injection, redaction, comment-only enforcement, and no-tool guarantees).
- `pyproject.toml`, `requirements-dev.txt`, `requirements.txt` (when runtime deps are added), `PROJECT_LOG.md`, `README.md`, `.gitignore`, `LICENSE`.

### Important note on workflow design
- Because the workflow uses `pull_request` (never `pull_request_target`) and runs base-branch code:
  - For same-repo PRs, secrets are available and the workflow runs the base-branch checkout (`github.event.pull_request.base.sha` or `github.base_ref`) without ever checking out or executing PR head code.
  - For fork PRs, GitHub restricts `pull_request` secrets and gives a read-only `GITHUB_TOKEN`, so the agent should handle missing credentials gracefully by skipping cleanly rather than switching to `pull_request_target`. (To be finalized in the workflow phase.)

### What failed
- Nothing failed. (Note: global git `user.name` / `user.email` are unset on this machine.)

### Pending
- Phase 2+: confirm LLM provider & model, implement config, diff parser, prompt isolation/redaction, tool-free LLM client, comment-only GitHub client, reviewer orchestration, SHA-pinned `pull_request` workflow, security audit/threat model (`grim-prompter`), dependency/static scans, and push once approved.
