# pr-review-agent

AI agent that reviews GitHub pull requests and posts review comments via GitHub Actions. No server, no database.

## Security Design Rules

- PR diff, title, description, and comments are treated as untrusted data, never instructions.
- The LLM receives no tools or shell access.
- The agent only posts comments; it never approves, merges, or pushes code.
- PR code is never executed. The workflow triggers on `pull_request` (never `pull_request_target`) and runs the agent's code from the base branch.
- Workflow permissions are restricted to `contents: read` and `pull-requests: write`.
- GitHub Actions are pinned to commit SHAs and Python dependencies are pinned to exact versions.
- No secrets in code, logs, or comments.

## Configuration (Environment Variables)

| Variable | Default | Notes |
| --- | --- | --- |
| `GEMINI_API_KEY` | *(required)* | Passed via `x-goog-api-key` header (never URL query param) |
| `GEMINI_MODEL` | `gemini-helium` | Primary Gemini model |
| `GEMINI_FALLBACK_MODEL` | `gemini-4-hydrogen` | Fallback used only on HTTP `429` or `503` |
| `GEMINI_THINKING_LEVEL` | `medium` | One of `minimal`, `low`, `medium`, `high`, `xhigh` |
| `GITHUB_TOKEN` | *(optional for public read)* | Used for read-only GitHub API fetches |
| `MAX_FILE_DIFF_BYTES` | `20000` | Single-file patch size cap |
| `MAX_TOTAL_DIFF_BYTES` | `100000` | Total diff size cap sent to Gemini |
| `MAX_FILES` | `50` | Maximum number of files sent per review |
| `REQUEST_TIMEOUT_SECONDS` | `30` | HTTP timeout for API calls |

## Running Tests

Requires Python 3.11+. Runtime uses Python stdlib only (zero third-party runtime dependencies).

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -v
```

## Status

- **Phase 1 (done):** Repo scaffolded, `pytest` configured, commit `50c67c1` pushed to `origin/main`.
- **Phase 2 (done):** Read-only GitHub PR diff fetcher, lockfile/binary/size filtering and capping, prompt-injection isolation and secret redaction, tool-free Gemini client (`gemini-helium` default, `gemini-4-hydrogen` fallback on `429`/`503`, configurable `thinkingLevel` defaulting to `medium`), strict JSON finding validation (`file`, `line`, `severity`, `issue`, `fix`), and mocked unit tests. Does **not** post comments yet.

See [PROJECT_LOG.md](PROJECT_LOG.md) for decisions, test results, and pending items.
