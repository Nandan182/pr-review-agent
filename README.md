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

## Project Setup (Phase 1)

Requires Python 3.11+.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest
```

## Status

Phase 1 complete: repository inspected, project scaffolded, and `pytest` configured. See [PROJECT_LOG.md](PROJECT_LOG.md) for decisions and next phases.
