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
- Confirm live free-tier access for `gemini-helium` and `gemini-4-hydrogen` once `GEMINI_API_KEY` is configured locally.
- Phase 3+: post validated inline/summary comments via GitHub API, add CLI entry point (`main.py`), add SHA-pinned `pull_request` workflow running base-branch code, run threat model (`grim-prompter`) and dependency/static scans.

## 2026-12-26 — Phase 2: Diff Fetching, Filtering, Tool-Free Gemini Client & Strict JSON

### Done
- Audited commit `50c67c1` (no `.venv`, `.env`, or secrets included) and pushed it to `origin/main` (`fb22739..50c67c1`).
- Checked for a local Gemini API key without printing values: `.env` is 0 bytes, process env and Windows user env contain no Gemini/Google API key variables, so live free-tier verification could not be executed yet.
- Verified via Google docs/web search that model IDs `gemini-helium` and `gemini-4-hydrogen` exist, both support free tier access in Google AI Studio, and `gemini-helium` supports `thinkingLevel` values `minimal`, `low`, `medium`, `high`, `xhigh`.
- Implemented zero-runtime-dependency stdlib modules:
  - `src/pr_review_agent/config.py` — env-based config defaulting to `GEMINI_MODEL=gemini-helium`, `GEMINI_FALLBACK_MODEL=gemini-4-hydrogen`, `GEMINI_THINKING_LEVEL=medium`; validates model names, HTTPS API bases, positive caps; hides secret fields from `repr`.
  - `src/pr_review_agent/diff_parser.py` — safe path validation, lockfile skipping, binary skipping (extension, NUL bytes, binary patch markers), missing/empty patch skipping, per-file byte cap, max-file cap, total diff byte cap, new-side hunk line extraction.
  - `src/pr_review_agent/github_client.py` — read-only `GET` client for PR metadata and paginated PR files; disallows redirects so credentials cannot leak; sanitizes HTTP errors. Does **not** post comments, approve, merge, or push.
  - `src/pr_review_agent/prompts.py` — system instruction isolating PR data as untrusted text (never instructions), per-call randomized XML-like delimiter nonce with breakout neutralization, metadata truncation, secret redaction (`AIza...`, `ghp_...`/`github_pat_...`, `sk-...`, `AKIA...`, `Bearer ...`, private keys, and runtime secrets).
  - `src/pr_review_agent/llm_client.py` — tool-free Gemini REST `generateContent` client (`x-goog-api-key` header, no `tools`/`toolConfig`, no redirects), configurable `generationConfig.thinkingConfig.thinkingLevel`, strict `responseMimeType: "application/json"` + `responseSchema`, fallback from primary to fallback model **only** on HTTP `429` or `503`, skips `thought: true` parts, strict JSON validator requiring exact keys `file`, `line`, `severity`, `issue`, `fix`, rejects `bool` lines/bad paths/bad severities/markdown fences/extra keys, redacts secrets in output.
  - `src/pr_review_agent/reviewer.py` — read-only orchestration that fetches, filters/caps, skips Gemini when no reviewable files remain, builds isolated prompt, calls Gemini, and drops findings targeting files outside the filtered diff.
- Added mocked unit tests across `tests/test_config.py`, `tests/test_diff_parser.py`, `tests/test_prompts.py`, `tests/test_github_client.py`, `tests/test_llm_client.py`, and `tests/test_reviewer.py`.
- Test run: `.\.venv\Scripts\python.exe -m pytest -v` → `40 passed in 0.29s`.

### Decisions
- Used Python stdlib `urllib.request` instead of third-party SDKs to maintain zero runtime dependencies, zero supply-chain surface, and full control over headers, redirects, timeouts, and tool-free payloads.
- Sent `GEMINI_API_KEY` via the `x-goog-api-key` header rather than `?key=` query string to prevent accidental leakage in URLs or logs.

### What failed / blocked
- Live API verification against the user's Gemini API key could not run because no `GEMINI_API_KEY` is currently set in `.env` (0 bytes), process env, or Windows user env.
