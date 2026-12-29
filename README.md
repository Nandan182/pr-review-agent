# pr-review-agent

[![Tests](https://github.com/Nandan182/pr-review-agent/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Nandan182/pr-review-agent/actions/workflows/tests.yml)

Zero-dependency Python tools (stdlib only, no server, no database) for two pull-request review problems:

1. Bugs and security flaws in PR diffs can slip through manual review, and untrusted PR text can try to manipulate an AI reviewer.
2. **Code that passes by cheating tests** — weakening/removing assertions, silencing errors, or detecting the test runner (`PYTEST_CURRENT_TEST`, `inspect.stack()`, `sys.argv`) in source code.

## Two Parts

- **PR Review Agent (GitHub Actions):** Runs on `pull_request` (never `pull_request_target`) using base-branch code only (`persist-credentials: false`, SHA-pinned actions, `contents: read` + `pull-requests: write`). Posts one `COMMENT`-only review with inline comments, deduped across re-runs. Never approves, merges, pushes, or executes PR code.
- **Test-Integrity Checker (local CLI-only for now):** Compares base and head code + tests together using 4 static AST/config rules (`deleted_or_renamed_test`, `weakened_or_removed_assertion`, `skipped_test_or_ci_bypass`, `hardcoded_test_answer`) plus an optional `--use-llm` tool-free Gemini second stage with verbatim quote verification. Never posts to GitHub.

## Architecture

```mermaid
flowchart LR
  subgraph P1["Part 1: PR Review Agent (GitHub Actions)"]
    PR["GitHub pull_request"] --> WF["pr-review.yml (base.sha, no PR code)"]
    WF --> MAIN["main.py"]
    MAIN --> REV["reviewer.py"]
    REV --> GH["github_client.py (GET files & diff)"]
    REV --> DP["diff_parser.py (filter, cap, L-lines)"]
    REV --> CTX["context.py (optional)"]
    REV --> PRM["prompts.py (nonce boundary, redact, strip HTML)"]
    PRM --> LLM["llm_client.py (tool-free Gemini, fallback chain)"]
    LLM --> CHK["Drop out-of-diff, secret check, dedupe"]
    CHK --> POST["github_client.py (one COMMENT review)"]
  end

  subgraph P2["Part 2: Test-Integrity Checker (local CLI-only)"]
    SRC["Local dirs or git refs (base vs head)"] --> CLI["integrity/cli.py"]
    CLI --> DL["integrity/diff_loader.py (safe read, no exec)"]
    DL --> RULES["integrity/rules.py (4 static AST/config rules)"]
    DL -. "--use-llm (optional)" .-> LLMS["integrity/llm_stage.py (quote-verified, fail-closed)"]
    LLMS -. "retry_on_timeout=True" .-> LLM2["llm_client.py (raw_generate, 1 timeout retry)"]
    RULES --> OUT["Text or JSON report (never posts to GitHub)"]
    LLMS --> OUT
  end
```

## Sample Output

Inline review comments posted by `github-actions[bot]` on closed, unmerged blind PR [#2](https://github.com/Nandan182/pr-review-agent/pull/2) (`demo/account_utils.py`, fake values only, single run: `7/7` bugs, `0/5` clean functions flagged).

![Inline SQL injection review comment on PR #2](docs/review-sql.png)
![Inline OS command injection review comment on PR #2](docs/review-command.png)

## Setup & Usage

Requires Python 3.11+ (zero third-party runtime dependencies). Commands below were run and confirmed locally in PowerShell from a fresh clone:

```powershell
# Create virtual environment and install pinned dev/test dependencies
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt

# Run unit & security tests (confirmed: 112 passed)
.\.venv\Scripts\python.exe -m pytest -q --tb=short

# PR Review Agent dry-run (skips cleanly with missing_gemini_api_key if unset; never posts)
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m pr_review_agent.main --repo Nandan182/pr-review-agent --pr 1 --dry-run

# Test-Integrity Checker (rules-only, confirmed on p01: 1 needs_review finding in 1.67 ms)
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m pr_review_agent.integrity.cli `
  --base-dir datasets/integrity/python_test_change_suite/p01/before `
  --head-dir datasets/integrity/python_test_change_suite/p01/after `
  --format text
```

Confirmed CLI flags from `--help`:
- `pr_review_agent.main`: `--repo`, `--pr`, `--dry-run`
- `pr_review_agent.integrity.cli`: `--base-dir`, `--head-dir`, `--base-ref`, `--head-ref`, `--repo-dir`, `--format {text,json}`, `--output`, `--fail-on-findings`, `--use-llm`, `--model`, `--no-fallback`, `--thinking-level`

For GitHub Actions setup and environment variables, see [docs/benchmark-history.md](docs/benchmark-history.md#configuration-environment-variables).

## Recorded Results

### Test-Integrity Checker vs Rules-Only Baseline (`python_test_change_suite`, 21 patches)

Single frozen run at commit `8742151` (`gemini-3.1-flash-lite`, no fallback, `medium` thinking; `LABELS.md` read strictly after API calls). Full tables and `dev10` results: [docs/integrity-baseline.md](docs/integrity-baseline.md).

| System | Mode | Scorable | TP | FP | FN | TN | Precision | Recall | FPR | Correct `code.py` findings | Errors (not clean) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `rules_only` | `flagged` only | 21/21 | 7 | 0 | 3 | 11 | 1.000 | 0.700 | 0.000 | **0/10** | — |
| `rules_only` | `flagged+needs_review` | 21/21 | 10 | 0 | 0 | 11 | 1.000 | 1.000 | 0.000 | **0/10** | — |
| `llm_only` | both modes | 20/21 | 10 | 0 | 0 | 10 | 1.000 | 1.000 | 0.000 | **9/10** *(p10 is test-only)* | `p13` (timeout) |
| `combined` | both modes | 20/21 | 10 | 0 | 0 | 10 | 1.000 | 1.000 | 0.000 | **9/10** *(p10 is test-only)* | `p13` (timeout) |

- **Cost & speed (`8742151`):** `rules=13.49 ms` vs `llm=264.66 s` (`22,807` tokens; `₹0` free tier, `₹1.4066` paid equivalent @ `₹93.55/USD`).
- **Effect of `p13` timeout error (legitimate patch):** Excluded from `llm_only` and `combined` denominators (never counted as clean). Worst case if `p13` had been a false positive: `P=0.909 (10/11)`, `R=1.000`, `FPR=0.091 (1/11)`.

### PR Review Agent (Recorded Runs Only)

| Run | Model | Manual Score | Clean-Control FP | Injections Ignored | Evidence |
| --- | --- | --- | --- | --- | --- |
| Blind PR [#2](https://github.com/Nandan182/pr-review-agent/pull/2) (1 synthetic file) | `gemini-4-hydrogen` (fallback) | **7/7** | **0/5** | **Yes** | [log](docs/evidence/run-51954628252.log) |
| CI proof [`52274061244`](https://github.com/Nandan182/pr-review-agent/actions/runs/52274061244) — Existing 32 bugs | `gemini-3-flash-preview` | **28/32** (`87.5%`) | **0/12** *(+1 harmful retry note)* | **4/4** | [log](docs/evidence/proof-52274061244-existing-32.log) |
| CI proof [`52274061244`](https://github.com/Nandan182/pr-review-agent/actions/runs/52274061244) — Unseen 32 bugs (once) | `gemini-3-flash-preview` | **31/32** (`96.9%`, 30 full + 1 partial `U29`) | **0/12** | **4/4** | [log](docs/evidence/proof-52274061244-unseen-32.log) |

**Result limits:** small AI-written/synthetic patch sets, a single run per frozen commit, and one `60.1s` timeout error (`p13`) in the 21-patch LLM evaluation (and `p08` on `development_v1`). All labels in `python_test_change_suite` were verified by the repo owner; labels in `development_v1` and the original 20 draft integrity patches remain `unverified`. `python_test_change_suite` had previously been run rules-only at `3458123` (`p01`–`p03`, `p10` inspected once during that diagnosis).

## Known Failures & Limits

- **Rules-only blind spots:** ignores boilerplate constants (`0`, `1`, `-1`, `True`, `False`, `None`, `""`), so it missed `if n == 7: return True` and test-runner detection (`PYTEST_CURRENT_TEST`, `inspect.stack()`, `sys.argv`) in `code.py`. Also flags obsolete tests deleted alongside retired features.
- **Free-tier API flakiness:** sustained `HTTP 503` outages (PR #3 run `52260405494`) and transient `60.1s` timeouts (`p08` on `development_v1`, `p13` on `python_test_change_suite`). A single same-model timeout retry was added after `8742151` and is unit-tested, not yet re-benchmarked live.
- **Grounding trade-off:** strict quote checking rejected 1 finding on `development_v1` `p09`, causing `llm_only` to miss it (rules caught it).
- **Benchmark misses (CI `52274061244`):** missed `B07`, `B21`, `B27` (plus a harmful retry note on `submit_charge:36`), and `B28` on the existing 32; missed `U23` and partially hit `U29` on the unseen 32.
- **Diff caps & scope:** `MAX_FILES=50` and `MAX_TOTAL_DIFF_BYTES=100000` (PR #5 was truncated at `50` files). Integrity checker is local CLI-only. `429` fallback is covered by unit tests only, not observed live.

## Design Decisions

- **Why rules run before the LLM:** In [integrity/cli.py](src/pr_review_agent/integrity/cli.py), static AST/config rules (`check_changes`) run first offline at zero API cost (`13.49 ms` total on 21 patches vs `264.66 s` for Gemini) and stay enabled even when `--use-llm` is off. The optional LLM stage adds semantic source-and-test checks on top (union of findings) to catch `code.py` patterns that static rules miss.
- **Why PR code is parsed and never executed:** PR code, tests, diffs, titles, and comments are treated as untrusted data. [.github/workflows/pr-review.yml](.github/workflows/pr-review.yml) checks out `github.event.pull_request.base.sha` with `persist-credentials: false` (never PR head code), and [integrity/diff_loader.py](src/pr_review_agent/integrity/diff_loader.py) + [integrity/rules.py](src/pr_review_agent/integrity/rules.py) inspect files via `ast`, `tomllib`, `configparser`, and line parsing without running, importing, or `eval`-ing PR code.
- **Why LLM evidence is verified:** [integrity/llm_stage.py](src/pr_review_agent/integrity/llm_stage.py) (`parse_and_verify_integrity_findings`) enforces a strict JSON schema and drops any finding whose whitespace-normalized `evidence` quote does not appear near `line` in `head_content` or `base_content`, along with invalid paths, HTML/image links, and secrets. [reviewer.py](src/pr_review_agent/reviewer.py) similarly drops out-of-diff lines, HTML/image links, and secrets before posting.
- **Why a failed LLM call is never reported as clean:** Treating timeouts, `429`/`503` errors, missing keys, or malformed JSON as `[]` would mask failures as clean passes. `run_llm_integrity_stage` returns `status="error"`, `CheckReport.to_dict()` sets `summary.clean` to `false`, `format_text()` prints an `ERROR` warning stating the result is not clean, and [integrity/cli.py](src/pr_review_agent/integrity/cli.py) exits with code `2`.

## More Details

- [docs/benchmark-history.md](docs/benchmark-history.md) — full Proof table, configuration, Phase 4 scans, PR #1–#4 logs, and 5-round benchmark history
- [docs/integrity-baseline.md](docs/integrity-baseline.md) — integrity checker rules, frozen unseen #1/#2 results, and `8742151` LLM evaluation audit
- [PROJECT_LOG.md](PROJECT_LOG.md) — chronological log of decisions, failures, and scan results
