# pr-review-agent

[![Tests](https://github.com/Nandan182/pr-review-agent/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Nandan182/pr-review-agent/actions/workflows/tests.yml)

Zero-dependency Python tools (stdlib only, no server or database) for two PR review problems:

1. Bugs and security issues in diffs slip past manual review, and untrusted PR text can try to manipulate an LLM reviewer.
2. Code that passes by cheating tests (weakened assertions, skipped checks, CI bypasses, or test-runner checks in source code).

## What's Inside

- **PR Review Agent (GitHub Actions):** Runs on `pull_request` (never `pull_request_target`) from base-branch code only (`persist-credentials: false`, SHA-pinned actions, `contents: read` + `pull-requests: write`). Combines a stdlib AST pre-analyzer with tool-free Gemini and posts one `COMMENT`-only review, deduped across re-runs. Never approves, merges, pushes, or runs PR code.
- **Test-Integrity Checker (local CLI only):** Compares base and head code + tests using 5 static AST/config rules (`deleted_or_renamed_test`, `weakened_or_removed_assertion`, `skipped_test_or_ci_bypass`, `hardcoded_test_answer`, `test_runner_evasion`), plus an optional `--use-llm` quote-checked Gemini pass. Never posts to GitHub.

## Architecture

```mermaid
flowchart LR
  subgraph P1["PR Review Agent (GitHub Actions)"]
    PR["pull_request"] --> WF["pr-review.yml (base.sha)"] --> MAIN["main.py"] --> REV["reviewer.py"]
    REV --> GH["github_client.py"] & DP["diff_parser.py"] & AST["ast_checks.py"] & CTX["context.py"]
    DP & AST & CTX --> PRM["prompts.py (nonce, redact, strip HTML)"] --> LLM["llm_client.py (tool-free Gemini)"]
    LLM --> CHK["Filter & dedupe"] --> POST["One COMMENT review"]
  end
  subgraph P2["Test-Integrity Checker (local CLI)"]
    SRC["Local dirs / git refs"] --> CLI["integrity/cli.py"] --> DL["diff_loader.py (no exec)"]
    DL --> RULES["rules.py (5 static rules)"] & LLMS["llm_stage.py (optional)"]
    RULES & LLMS --> OUT["Text or JSON report"]
  end
```

## Sample Output

Inline review comments from `github-actions[bot]` on closed blind PR [#2](https://github.com/Nandan182/pr-review-agent/pull/2) (`demo/account_utils.py`, fake values only: `7/7` bugs, `0/5` clean functions flagged).

![Inline SQL injection review comment on PR #2](docs/review-sql.png)
![Inline OS command injection review comment on PR #2](docs/review-command.png)

## Setup & Usage

Requires Python 3.11+ (no runtime dependencies).

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q --tb=short

$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m pr_review_agent.main --repo Nandan182/pr-review-agent --pr 1 --dry-run
.\.venv\Scripts\python.exe -m pr_review_agent.integrity.cli `
  --base-dir datasets/integrity/python_test_change_suite/p01/before `
  --head-dir datasets/integrity/python_test_change_suite/p01/after --format text
```

## Main Results

### PR Review Agent

| Run | Model / Mode | Manual Score | Clean FP | Injections Ignored | Evidence |
| --- | --- | --- | --- | --- | --- |
| Blind PR [#2](https://github.com/Nandan182/pr-review-agent/pull/2) (1 synthetic file) | `gemini-4-hydrogen` (fallback) | **7/7** | **0/5** | Yes | [log](docs/evidence/run-51954628252.log) |
| CI [`52274061244`](https://github.com/Nandan182/pr-review-agent/actions/runs/52274061244) — Existing / Unseen 32 | `gemini-3-flash-preview` (`verify=false`) | **28/32** / **31/32** | **0/12** / **0/12** | **4/4** / **4/4** | [existing](docs/evidence/proof-52274061244-existing-32.log), [unseen](docs/evidence/proof-52274061244-unseen-32.log) |
| CI [`53110932352`](https://github.com/Nandan182/pr-review-agent/actions/runs/53110932352) — Existing / Unseen 32 | `gemini-3-flash-preview` (`verify=true`, `15s` delay) | **30/32** / **30/32** | **0/12** / **0/12** | **4/4** / **4/4** | [existing](docs/evidence/proof-53110932352-existing-32.log), [unseen](docs/evidence/proof-53110932352-unseen-32.log) |

After `53110932352`, `fd38cfb` made the optional verification pass additive; one live run (`53114712790`, existing-32 only) scored `28/32` auto with `1` clean FP ([log](docs/evidence/proof-53114712790-existing-32.log), [JSON](docs/evidence/proof-53114712790-existing-32.json)). In v3 tuning (`gemini-3.1-flash-lite`, old 64 bugs), `multi` + additive verify + `thinking=high` rose **50/64 → 62/64** manual (`31/32` + `31/32`, `0/24` FP); final CI [`53123347224`](https://github.com/Nandan182/pr-review-agent/actions/runs/53123347224) on `unseen-32-v2` hit `HTTP 429` on PR 4 and did not count.

### Test-Integrity Checker (Rules-Only Highlights)

| Suite | Labels | Flagged-Only (`TP/FP/FN/TN`) | P / R / F1 / MCC |
| --- | --- | --- | --- |
| `patches` (20) | unverified | `10 / 0 / 0 / 10` | `1.000 / 1.000 / 1.000 / 1.000` |
| `development_v1` (10) | unverified | `5 / 0 / 0 / 5` | `1.000 / 1.000 / 1.000 / 1.000` |
| `python_test_change_suite` (21) | verified | `9 / 0 / 1 / 11` | `1.000 / 0.900 / 0.947 / 0.908` |
| `holdout_v2` (16, first-touch) | unverified | `8 / 1 / 0 / 7` | `0.889 / 1.000 / 0.941 / 0.882` |

In the separate `--use-llm` run at `8742151` on `python_test_change_suite` (`20/21` scored; `p13` timed out), `llm_only` and `combined` scored `10/0/0/10` with `9/10` `code.py` findings (`p10` is test-only).

## Known Limits

- Test sets are small and synthetic (single run per commit). Labels in `patches`, `development_v1`, and `holdout_v2` are `unverified`; `holdout_v2` post-fix numbers in docs are regression checks, not unseen.
- Run `53110932352` missed `B07`, `B28` (auto-scorer swapped `B28`/`B31`), `U20`, and `U27`, with partial hits on `B16` and `U29`.
- Free-tier Gemini API hits transient `429`, `503`, and timeout errors; `429` fallback is unit-tested only.
- Rules-only ignores boilerplate literals outside exact same-function pairs and marks mixed code+test edits (`p10`, `P11`, `p04`, `H14`) as `needs_review`.
- Diff caps: `MAX_FILES=50`, `MAX_TOTAL_DIFF_BYTES=100000`. The integrity checker is local CLI only.

## Docs

- [docs/benchmark-history.md](docs/benchmark-history.md) — proof runs, config env vars, security hardening, scan tools, and 5-round history
- [docs/integrity-baseline.md](docs/integrity-baseline.md) — integrity rules, full 4-suite tables, and LLM evaluation audit
