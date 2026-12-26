# pr-review-agent

AI agent that reviews GitHub pull requests and posts review comments via GitHub Actions. No server, no database.

## Security Design Rules

- PR diff, title, description, and comments are treated as untrusted data, never instructions.
- The LLM receives no tools or shell access.
- The agent only posts `COMMENT` reviews; it never approves, requests changes, merges, or pushes code.
- PR code is never executed. The workflow triggers on `pull_request` (never `pull_request_target`) and runs the agent's code from `github.event.pull_request.base.sha` with `persist-credentials: false`.
- Workflow-level permissions are `permissions: {}`; the `review` job grants only `contents: read` and `pull-requests: write`.
- GitHub Actions are pinned to 40-char commit SHAs and Python dependencies are pinned to exact versions.
- No secrets in code, logs, or comments. Output comments are redacted and dropped if any secret remains.
- Deduplication trusts only comments authored by `github-actions[bot]` so PR authors cannot spoof dedupe markers.

## Configuration (Environment Variables)

| Variable | Default | Notes |
| --- | --- | --- |
| `GEMINI_API_KEY` | *(required to run; skipped cleanly if absent)* | Passed via `x-goog-api-key` header (never URL query param) |
| `GEMINI_MODEL` | `gemini-helium` | Primary Gemini model |
| `GEMINI_FALLBACK_MODEL` | `gemini-4-hydrogen` | Fallback used only on HTTP `429` or `503` |
| `GEMINI_THINKING_LEVEL` | `medium` | One of `minimal`, `low`, `medium`, `high`, `xhigh` |
| `GITHUB_TOKEN` | *(required when posting)* | Used for GitHub API reads and `COMMENT` review posting |
| `MAX_FILE_DIFF_BYTES` | `20000` | Single-file patch size cap |
| `MAX_TOTAL_DIFF_BYTES` | `100000` | Total diff size cap sent to Gemini |
| `MAX_FILES` | `50` | Maximum number of files sent per review |
| `REQUEST_TIMEOUT_SECONDS` | `90` | HTTP timeout for API calls (sized for Gemini medium thinking) |

## Running Locally & Tests

Requires Python 3.11+. Runtime uses Python stdlib only (zero third-party runtime dependencies).

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -v
```

Dry run (does not post comments):

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m pr_review_agent.main --repo Nandan182/pr-review-agent --pr 1 --dry-run
```

## Security Verification (Phase 4)

Verified locally with free/open-source scanners (installed outside the repo; zero code uploaded):

- `gitleaks` `v8.30.1` (`git` + `dir`, `--redact=100`): **0 leaks found**
- `pip-audit` `2.10.1` (`requirements-dev.txt`): **No known vulnerabilities found**
- `bandit` `1.9.4` (`src`, all severities/confidences): **0 issues identified**
- `semgrep` `1.190.0` Community (`p/python`, `p/security-audit`, `p/github-actions`, `--metrics=off`): **0 findings** (211 rules, 9 files)
- `zizmor` `1.33.1` (`--offline --persona=pedantic`): **0 findings** (1 auditor-only note: `secrets-outside-env` because `GEMINI_API_KEY` is intentionally a repository secret)

## Status

- **Phase 1 (done):** Repo scaffolded, `pytest` configured, commit `50c67c1` pushed to `origin/main`.
- **Phase 2 (done):** Read-only GitHub PR diff fetcher, lockfile/binary/size filtering and capping, prompt-injection isolation and secret redaction, tool-free Gemini client, strict JSON finding validation, commit `29a15fc` pushed to `origin/main`.
- **Phase 3 (done locally):** Out-of-diff line dropping, output secret filtering/dropping, single `COMMENT` review posting with inline comments, re-run deduplication, CLI entry point (`main.py`), and SHA-pinned `pull_request` workflow running base-branch code (`b89409e`, awaiting push with `workflow` OAuth scope).
- **Phase 4 (local scans clean; push & demo PR blocked on `workflow` scope):** Wrote gitignored threat model, fixed threat-model and `zizmor` findings, passed 58/58 tests and all 5 scanners cleanly. Demo PR and Actions verification are pending push of `main`.

See [PROJECT_LOG.md](PROJECT_LOG.md) for decisions, probe results, scan results, and pending items.
