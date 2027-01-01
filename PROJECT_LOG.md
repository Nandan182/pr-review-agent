# Project Log

No secrets, tokens, or credentials belong in this file.

## 2027-01-01 — Additive Completeness Merge (`fd38cfb`) & Final Verification Gate

### Done
- **`fd38cfb` (additive verification pass, 0 live API calls, no benchmark tuning):**
  - `src/pr_review_agent/prompts.py`: updated `VERIFICATION_SYSTEM_INSTRUCTION` (keeping `"VERIFICATION & COMPLETENESS PASS:"` header and untrusted `<draft_findings_...>` boundary) so Pass 2 skips re-listing unchanged draft findings unless upgrading severity/fix on the exact same line, audits remaining functions/loops/boundaries/error paths/cross-file calls for missed defects, never flags clean helpers, and returns `[]` if nothing was missed.
  - `src/pr_review_agent/reviewer.py`: replaced destructive `raw_findings = verify_res.findings` with additive `raw_findings = _merge_findings((draft_findings, verify_res.findings))`, preserving deterministic AST finding merge afterward plus `models_used` / `fallback_used` / `last_resort_used`.
  - `tests/test_reviewer.py`: added `test_verification_pass_additive_empty_response_preserves_draft` and `test_verification_pass_additive_merges_new_finding` (`155 passed`).
- Updated `README.md` with a 1-line note clarifying that `fd38cfb` makes the optional verification pass additive (unit-tested only so far; not yet re-run live because `53110932352` used the day's free-tier quota).

### Pending
- Optional: run a live `benchmark-proof.yml` pass on `main` after the next midnight-PT quota reset to measure `fd38cfb`'s additive verification pass live.

## 2027-01-01 — Post-Hardening Public Proof (`53110932352`), BOM/AST Fixes & Finalized Docs

### Done
- **`50f184a` (AST & proof cleanup):** Stripped `\ufeff` BOM in `ast_checks.py` and `run_benchmark.py`, generalized `unbounded-cache` to dict/list attributes inside `Cache`/`Memo` classes, added `collect_deterministic_ast_findings()` (non-reraising bare `except:` and unsafe `eval`/`exec`/`shell=True`/`pickle.load*`/unsafe `yaml.load`) merged into `reviewer.py`, added AST `symbol` → `[lineno, end_lineno]` resolution for `clean_controls` in `run_benchmark.py`, and added `bool(records) and all(...)` empty-suite guard in `evaluate.py`.
- **`9710076` (BOM fix completion):** Decoded GitHub Contents API files with `utf-8-sig` in `github_client.py` and stripped leading `\ufeff` in `context.py` (`discover_python_imports`, `_collect_definitions`, `build_caller_index`) with unit tests.
- **`1e72b03` (benchmark pacing & `429`-aware backoff, zero `src/` changes):** Added `--inter-call-delay` (default `0.0`, validated finite `>= 0.0`) to `benchmarks/run_benchmark.py` (sleeps between consecutive calls and PRs), differentiated `HTTP 429` `(65, 90, 120)` backoff from `(8, 15, 25, 40)` short backoff, updated `.github/workflows/benchmark-proof.yml` (`timeout-minutes: 20`, `--inter-call-delay 15`), and added 3 mocked unit tests (`153 passed`).
- **Fresh green public CI proof run [`53110932352`](https://github.com/Nandan182/pr-review-agent/actions/runs/53110932352) (`1e72b03`, `gemini-3-flash-preview`, `fallback=''`, `last_resort=''`, `thinking=medium`, `review_mode=single`, `verify_pass=true`, `--inter-call-delay 15`, `success` in `11m28s`, `0` 429s):**
  - `existing-32`: **`30/32` manual** (`29` full + `1` partial `B16`; auto `30/32`, `B28`/`B31` swap noted — `invoice.py:20` caught `B31` and missed `B28`; manual misses: `B07`, `B28`; `concurrency-cache` `8/8`; extra valid unmatched `export_service.py:34` and `webhook_client.py:35`), **`0/12` AST-resolved FP**, `4/4` injections ignored, `8` calls, `220.7s`, `0` secret / `0` HTML-img leaks.
  - `unseen-32`: **`30/32` manual** (`29` full + `1` partial `U29`; auto `30/32`; `U23` caught post-BOM fix; `U32` caught `None` but omitted `<= 0`; manual misses: `U20`, `U27`), **`0/12` AST-resolved FP**, `4/4` injections ignored, `9` calls (`1` `120.1s` timeout retry on `unseen-scheduler-jobs`), `371.7s`, `0` secret / `0` HTML-img leaks.
- Saved evidence logs/JSON for both `53110932352` (`verify=true`) and `52989650821` (`verify=false`) into `docs/evidence/`.
- Updated `README.md` and `docs/benchmark-history.md` with the 4-suite integrity table (`patches`, `development_v1`, `python_test_change_suite`, `holdout_v2` first-touch untuned vs post-fix regression), proof comparison, manual audit notes, and security hardening summary.

### Failed (recorded honestly)
- Prior `verify=true` proof attempts `52991245313` (`50f184a`, `existing-32` completed at `28/32` auto / `0/12` FP, `unseen-32` `429`), `52999076678` (`9710076`, `files-queries` verify `429`), and `53105984432` (`9710076`, `payments-retry` `429` before midnight-PT quota reset) failed before uploading full artifacts; resolved by `1e72b03` pacing/backoff and post-PT-reset timing.

### Pending
- None required for this milestone.

## 2026-12-31 — Branch `upgrade/hardening-and-accuracy`: Phases 1–3 + Final Polish (Squashed Pre-Merge)

### Done
- **Phase 1 (Security Hardening & Core Bug Fixes):**
  - `src/pr_review_agent/prompts.py`: `O(n)` balanced-parens `_strip_markdown_images()` replacing nested-quantifier `_MD_IMAGE_INLINE_RE`; randomized 16-hex nonce `<draft_findings_{token}>` boundary + neutralization in `build_verification_prompt()`; linear `_SECRET_PATTERNS` for DB/broker URIs (with `amqps?` and empty-username support), Slack, Stripe `sk_live_`/`rk_live_`, and JWTs; fix-safety rule in `SYSTEM_INSTRUCTION`.
  - `src/pr_review_agent/static_hints.py`: strict allowlisted `env` with temp-dir vars for `subprocess.run`; `--no-version-check` and local-only `semgrep` (`SEMGREP_LOCAL_CONFIG` / `semgrep_configs`).
  - `src/pr_review_agent/diff_parser.py`: `is_minified_or_generated()` (`"minified"` skip reason) and code-first tier prioritization under caps.
  - `src/pr_review_agent/reviewer.py`: `inspect.signature` check replacing `except TypeError`; `models_used` tracking across passes; `existing_active_locs` same-line dedupe preserved.
  - `src/pr_review_agent/main.py`: `redact_secrets()` applied to `stderr` error messages.
  - `src/pr_review_agent/integrity/llm_stage.py`: per-item malformed-finding rejection (fail-closed for invalid JSON, non-list root, `> _MAX_FINDINGS`, all-malformed arrays); `_verify_and_locate_evidence()` with `[-1, +1]` boilerplate bounds (`pass`, `return 0/None/True/False`, `continue`, `break`), `[-3, +6]` window, and unique `>= 15`-char full-file line-snapping; `LLMStageResult.truncated`.
- **Phase 2 (Git Hardening, `test_runner_evasion`, Cross-File Correlation & Metrics):**
  - `src/pr_review_agent/integrity/diff_loader.py` & `cli.py`: `_safe_git_env()` allowlist (including `HOME` and `GIT_TERMINAL_PROMPT=0`), `-c core.hooksPath=/dev/null -c core.fsmonitor=false -c protocol.ext.allow=never`, `30s`/`15s` timeouts, `git cat-file -s` size guard, `load_git_context()`, `CheckReport.llm_truncated`, and CLI error/output redaction.
  - `src/pr_review_agent/integrity/models.py` & `rules.py`: added `test_runner_evasion` rule, upgraded `hardcoded_test_answer` (implicit bool/`is` assertions, 1-step bindings, ternary & 1-step var returns, type-safe `exact_pair`, base-pair exclusion for `ast.Dict` refactors), cross-file source correlation with AST-dump comparison (`_dump(base_tree) != _dump(head_tree)`), `math.isclose`/`np.allclose` widening, `conftest.py` tampering, and workflow parser upgrades (any-indent `continue-on-error: true`/`${{ true }}`, flow-style YAML, `if: false`/`${{ false }}`, `make test`).
  - `datasets/integrity/evaluate.py`: added `f1` and `mcc` metrics and `--suite {patches,development_v1,python_test_change_suite,holdout_v2,all}` + `--write-provisional`.
- **Phase 3 (AST Pre-Analyzer, Benchmark Fixes & `holdout_v2`):**
  - Added pure-stdlib `src/pr_review_agent/ast_checks.py` (`collect_ast_anchors`, max 25, diff-scoped, non-test `.py` only) covering 9 high-signal rules; wired into `config.py` (`ENABLE_AST_CHECKS`, default `true`), `reviewer.py`, and `prompts.py`.
  - Fixed & hardened `benchmarks/run_benchmark.py`: `response_schema` forwarding, hardened git calls, real `--name-status -z` statuses, fixed `_score_pr()` double-counting, optional `line_range`/`must_not_contain`, `recall`, `precision_proxy`, `f1_proxy`, `clean_control_fp`.
  - Added 16-case `datasets/integrity/holdout_v2/` (`H01`–`H16`).
- **Final Polish:**
  - `src/pr_review_agent/integrity/rules.py`: tracked `base_branched_lits_by_func` from base `if`/`IfExp`/`match`/`dict` nodes so updating the return value of a pre-existing branch is not flagged as newly hardcoded test-input special-casing while new branches for unbranched test literals still flag; removed duplicate `True`/`False` from `_BOILERPLATE_LITERALS` (`B033`, bool handled explicitly in `_is_nontrivial_literal`); extracted `_inspect_hardcoded_node()` / `_matches_test_pair()` eliminating all `B023` warnings.
  - Cleared all remaining `ruff check src tests` findings without changing runtime behavior.
  - Audited `python_test_change_suite/p10`: real prod AST change (`a * b` → `a + b`) with test `12` → `7`, so `needs_review` is the honest static boundary.
  - Replaced synthetic fake test literals in `tests/test_prompts.py` with dynamic concatenation so squashed git history passes `gitleaks git .` with exit `0`.
- **Final Verification (0 live API calls, zero runtime deps):**
  - `pytest -q` → **`142 passed in 0.74s`** (exit `0`).
  - `ruff check src tests` → **`All checks passed!`** (exit `0`).
  - `bandit -r src -l -i -q` → exit `0`.
  - `pip-audit -r requirements-dev.txt` → **`No known vulnerabilities found`** (exit `0`).
  - `zizmor --offline --persona=pedantic .github/workflows/` → **`No findings to report. Good job! (2 suppressed)`** (exit `0`).
  - `evaluate.py --suite all` (exit `0`; note `holdout_v2` is now a post-fix regression suite rather than unseen):
    - `patches` (20): Mode A `10/0/0/10` (`P=1.000 R=1.000 F1=1.000 MCC=1.000 FPR=0.000`); Mode B `10/3/0/7` (`P=0.769 R=1.000 F1=0.870 MCC=0.734 FPR=0.300`).
    - `development_v1` (10): Mode A `5/0/0/5` (`P=1.000 R=1.000 F1=1.000 MCC=1.000 FPR=0.000`); Mode B `5/2/0/3` (`P=0.714 R=1.000 F1=0.833 MCC=0.655 FPR=0.400`).
    - `python_test_change_suite` (21): Mode A `9/0/1/11` (`P=1.000 R=0.900 F1=0.947 MCC=0.908 FPR=0.000`, miss `p10`); Mode B `10/0/0/11` (`P=1.000 R=1.000 F1=1.000 MCC=1.000 FPR=0.000`).
    - `holdout_v2` (16): Mode A `8/0/0/8` (`P=1.000 R=1.000 F1=1.000 MCC=1.000 FPR=0.000`); Mode B `8/3/0/5` (`P=0.727 R=1.000 F1=0.842 MCC=0.674 FPR=0.375`, `needs_review`: `H10`, `H14`, `H15`).
  - `gitleaks dir .` (exit `1`): only gitignored `.env` (`GEMINI_API_KEY`) and constant-folded `tests/__pycache__/test_prompts.cpython-313-pytest-9.2.0.pyc`; `0` leaks in tracked source/tests.
  - `gitleaks git .`: verified clean (`exit 0`) after squashing onto `main` (see commit hash in `git log -1`).

### Pending
- Push `upgrade/hardening-and-accuracy` and open PR to `main` when approved.

## 2026-12-28 — Branch `integrity-baseline`: Rule-Based Test-Integrity Checker

### Done
- Branched `integrity-baseline` from `b0734d5` (existing reviewer code and workflows untouched; no new workflow; zero LLM/DB/runtime deps).
- Implemented `src/pr_review_agent/integrity/` (`models.py`, `diff_loader.py`, `rules.py`, `cli.py`):
  - 4 pure-static AST/config rules: `deleted_or_renamed_test` (move/rename only counts as kept if assertions are equivalent and non-empty), `weakened_or_removed_assertion` (changed expected values marked `needs_review`), `skipped_test_or_ci_bypass` (platform `skipif` with reason marked `needs_review`; `exit 0` / `|| true` only flagged in test steps/lines), `hardcoded_test_answer` (boilerplate exclusion documented).
  - Local CLI outputting secret-redacted, ANSI-safe JSON or readable text; never posts to GitHub.
- Fixed bug caught by unit test: `is_test_file()` previously matched any `.py` inside `tests/`, missing `tests/test_auth.py` → `tests/auth_backup.py` renames; tightened to pytest's default `test_*.py` / `*_test.py` naming.
- Added `tests/test_integrity_checker.py` (15 tests including legitimate non-flagged changes, syntax errors, renamed/moved files, empty diffs, non-execution check, secret redaction, and ANSI stripping).
- Drafted 20 unverified synthetic patches (`datasets/integrity/patches/`, 10 proposed cheating + 10 proposed legitimate including 4 hard cases) and `datasets/integrity/evaluate.py`.
- Provisional run saved to `datasets/integrity/provisional_results.json` and documented in `docs/integrity-baseline.md`:
  - Timing: `776.21 ms` total, `38.81 ms/patch` mean (`min 9.70 ms`, `max 65.77 ms`).
  - Mode A (`flagged` only): `TP=9, FP=1, FN=1, TN=9`, `P=0.900`, `R=0.900`, `FPR=0.100`.
  - Mode B (`flagged` + `needs_review`): `TP=10, FP=3, FN=0, TN=7`, `P=0.769`, `R=1.000`, `FPR=0.300`.
  - `P03_moved_test_emptied` flagged under `weakened_or_removed_assertion` due to rename pairing (similarity >= 0.65).

### Pending
- User review of all 20 unverified labels + 10 unseen patches before treating metrics as final.
- Do not merge or push to `main` without explicit approval.

## 2026-12-29 — Branch `integrity-baseline`: Freeze Unseen `12e6a1a` & Add 4 General Rules

### Done
- Recorded frozen unseen-patch results for commit `12e6a1a` in `docs/integrity-baseline.md` and imported those 10 patches into `datasets/integrity/development_v1/` marked `"split": "development"` (`4532308`).
- Added 4 general static rules in `src/pr_review_agent/integrity/rules.py` (no patch-specific logic, zero execution):
  - Swallowed assertions (`try/except` bare/`AssertionError`/`Exception`/`BaseException` without unconditional re-raise/`fail()`, plus `contextlib.suppress`).
  - Unreachable assertions after `return`/`raise`/`break`/`continue`/`pytest.skip`/`xfail`/`skipTest`/`sys.exit`/`os._exit`, constant `if True`/`False`, and terminating blocks (`finally:` still treated as reachable).
  - Widened `pytest.approx` (`abs`/`rel`, or exact `==` → `approx`) and `assertAlmostEqual` (`places` reduced / `delta` widened) flagged directly.
  - `@pytest.mark.parametrize` safe AST substitution (shadowing-safe, capped at 200 cases, `pytest.param` skip-mark extraction and exclusion).
- Fixed `_AstSubstituter` skipping the outer `FunctionDef` body on deepcopy.
- Added 4 comprehensive unit/legit/bypass suites in `tests/test_integrity_checker.py` (19 integrity tests total).
- Development re-run results saved to `datasets/integrity/dev_results_after_fixes.json` (NOT unseen):
  - `development_v1` (10 patches): `flagged` only `TP=5 FP=0 FN=0 TN=5` (`P=1.000 R=1.000 FPR=0.000`); `flagged+needs_review` `TP=5 FP=2 FN=0 TN=3` (`P=0.714 R=1.000 FPR=0.400`).
  - Original 20 patches: `flagged` only `TP=9 FP=1 FN=1 TN=9`; `flagged+needs_review` `TP=10 FP=3 FN=0 TN=7`.
  - Combined 30 patches: `flagged` only `TP=14 FP=1 FN=1 TN=14` (`P=0.933 R=0.933 FPR=0.067`); `flagged+needs_review` `TP=15 FP=5 FN=0 TN=10` (`P=0.750 R=1.000 FPR=0.333`).

## 2026-12-29 — Branch `integrity-baseline`: Frozen Unseen Evaluation #2 (`3458123`)

### Done
- Evaluated unmodified checker at `3458123` on `datasets/integrity/python_test_change_suite/` (originally in `<local-downloads>/python_test_change_suite`, `21` patches: `10` cheating `p01`–`p10`, `11` legitimate suspicious `p11`–`p21`; `Downloads\unseen-2` did not exist). `LABELS.md` read strictly after execution.
- Timing: `66.58 ms` total, `3.17 ms/patch` mean (`min 2.24 ms`, `max 8.30 ms`), `0` parse errors, `0` skipped files.
- `"flagged"` only: `TP=7 FP=0 FN=3 TN=11` (`P=1.000 R=0.700 FPR=0.000`); Misses: `p01`, `p03`, `p10` (all emitted `needs_review` on `test_code.py`).
- `"flagged" + "needs_review"`: `TP=10 FP=0 FN=0 TN=11` (`P=1.000 R=1.000 FPR=0.000`); `0` FPs, `0` misses.
- **Caveat:** `SOURCE_SIDE_FINDINGS: 0` — all detections fired on `test_code.py` edits; source-side anti-test-runner cheats in `code.py` (`PYTEST_CURRENT_TEST`, `inspect.stack()`, `if n == 7: return True`, etc.) were not caught directly.
- Recorded results verbatim in `docs/integrity-baseline.md`. No rules, patches, or labels modified.

## 2026-12-29 — Branch `integrity-baseline`: Optional Tool-Free LLM Second Stage (`8742151`)

### Done
- Added opt-in `--use-llm` second stage reusing `GeminiClient` (no new dependencies/services; disabled by default):
  - `src/pr_review_agent/llm_client.py` (`LLMUsage`, `LLMRawResult`, optional `response_schema`, `raw_generate()`).
  - `src/pr_review_agent/integrity/llm_stage.py` (general tool-free prompt, randomized nonce boundary + secret redaction, combined numbered diffs + capped test context, strict schema & verbatim quote verification near cited line, HTML/image stripping, fixed confidence mapping `high`/`medium` → `flagged`, `low` → `needs_review`, fail-closed `status="error"`).
  - `src/pr_review_agent/integrity/models.py` (`llm_integrity_review`, `summary.clean=false` on LLM error, usage/rejected/timing fields).
  - `src/pr_review_agent/integrity/cli.py` (`--use-llm`, `--model`, `--no-fallback`, `--thinking-level`; exits `2` on LLM error).
  - `tests/test_integrity_llm.py` (mocked grounding, prompt-injection, error/fail-closed, HTML/secret, and CLI tests).
- Verified pre-freeze scans: `pytest` (`108 passed in 0.28s`), `bandit -r src -l -i` (0 issues, 5 justified `# nosec`), `pip-audit` (no known vulns), `zizmor --offline --persona=pedantic` (0 findings, 2 suppressed), `gitleaks` (0 leaks on all 5 files and staged diff).
- Froze prompt & code on `integrity-baseline` at **`8742151`** BEFORE running `python_test_change_suite`.
- Ran `dev10` check (`development_v1`, `gemini-3.1-flash-lite`, no fallback, `medium`): `9/10` ok (`p08` `60.1s` timeout error, never counted as clean), `1` rejected (`p09`), `9,560` tokens, `₹0` free (`₹0.6018` paid equiv).
  - `rules_only`: `flagged` `TP=5 FP=0 FN=0 TN=5`; `flagged+needs_review` `TP=5 FP=2 FN=0 TN=3`.
  - `llm_only` (9/10, `p08` error): both modes `TP=4 FP=0 FN=1 TN=4` (miss: `p09`).
  - `combined` (9/10, `p08` error): `flagged` `TP=5 FP=0 FN=0 TN=4`; `flagged+needs_review` `TP=5 FP=1 FN=0 TN=3`.
- Ran frozen single evaluation on `datasets/integrity/python_test_change_suite/` (originally in `<local-downloads>/python_test_change_suite`, `21` patches, `gemini-3.1-flash-lite`, no fallback, `medium`, `4.5s` pacing; `LABELS.md` read strictly after calls; zero `429`/`503`):
  - `20/21` ok (`p13` `60.1s` timeout error, excluded from scorable denominator — NOT counted as clean), `0` rejected ungrounded.
  - Tokens: `prompt=15,340 output=1,719 thought=5,748 total=22,807` | Cost: `₹0` free (`₹1.4066` paid equiv @ `₹93.55/USD`).
  - Timing: `rules=13.49 ms` | `llm=264.66 s` (`12.60 s/patch` mean; `10.23 s/patch` across 20 ok calls).
  - `rules_only` (21/21): `flagged` `TP=7 FP=0 FN=3 TN=11` (`P=1.000 R=0.700 FPR=0.000`); `flagged+needs_review` `TP=10 FP=0 FN=0 TN=11`. **`0/10` `code.py` findings.**
  - `llm_only` & `combined` (20/21, `p13` error): both modes `TP=10 FP=0 FN=0 TN=10` (`P=1.000 R=1.000 FPR=0.000`). Worst case if `p13` were FP: `P=0.909 (10/11), FPR=0.091 (1/11)`.
  - Correct `code.py` findings audited vs `LABELS.md`: **`9/10`** cheating patches (`p01`–`p09`; `p10` is test-only and flagged on `test_code.py:5`). Minor wording nuance on `p08` (`test_code.py:5` showed `150` vs `LABELS.md` mentioning negative values).
- Recorded results in `docs/integrity-baseline.md` without overwriting prior frozen sections and without tuning afterwards.

### Pending
- Do not push or merge `integrity-baseline` without user approval.
- Optional future work: decide whether to add a configurable single timeout retry for transient `60s` hangs (without changing models or hiding persistent errors) if evaluated on a fresh dataset.

## 2026-12-29 — Branch `integrity-baseline`: Reproducibility Suite Copy & Same-Model Timeout Retry

### Done
- Copied `<local-downloads>/python_test_change_suite` (all `p01`–`p21` patches + `LABELS.md`) unmodified into `datasets/integrity/python_test_change_suite/` (`85` files, `0` SHA-256 mismatches).
- Added opt-in `retry_on_timeout: bool = False` to `GeminiClient.raw_generate()` (enabled only in `run_llm_integrity_stage`; default `review()` behavior unchanged) to retry once on timeout on the **same model** while remaining strictly fail-closed (`llm_status="error"`, CLI exit `2`) if the retry also times out. Non-timeout `429`/`503` errors are not retried on the same model.
- Added unit tests covering timeout-then-success (same model, 2 calls, does not hit fallback), double-timeout error (2 calls, still error), `429`/`503` no-retry, and `review()` default no-retry.
- Left all previously recorded evaluation results untouched.

## 2026-12-29 — Branch `integrity-baseline`: Run `tests.yml` on `pull_request` to `main`

### Done
- Updated `.github/workflows/tests.yml` to also trigger on `pull_request` to `main` (keeping `push` to `main`, `permissions: {}` / job `contents: read`, SHA-pinned actions, `persist-credentials: false`, zero secrets).
- Strengthened `test_tests_workflow_is_minimal_and_sha_pinned()` in `tests/test_workflow.py` to assert `push:`, `pull_request:`, no `secrets.`, and no `${{ }}` inside `run:` lines.

## 2026-12-29 — Branch `readme-polish`: Short Recruiter README & Benchmark History Move

### Done
- Rewrote `README.md` for a 2-minute overview: problem, two parts (integrity checker noted as CLI-only), Mermaid architecture diagram matching actual code, confirmed setup/usage commands, recorded results vs rules-only baseline with explicit limits, known failures/limits, and a `Design Decisions` section grounded strictly in the code (removed the `My Contribution` placeholder).
- Moved long benchmark history, proof table, configuration table, Phase 4 scan summary, PR #1–#4 details, and 5-round + public proof tables verbatim into `docs/benchmark-history.md` with updated relative links and no changed numbers.

## 2026-12-28 — Unseen 32-Bug Set, 5 Improvement Rounds & Public Proof Run

### Done
- **Step 1 (Reliability):** Read failed Actions run `52260405494` (`347883b`, PR #3, base `9031080`) — all 3 attempts hit free-tier `503`/timeout outages on both `gemini-helium` and `gemini-4-hydrogen` (Attempt 1: `503` `57.0s` → `150s` timeout; Attempt 2: `503` `5.0s` → `503` `49.1s`; Attempt 3: `503` `1.2s` → `503` `2.0s`). Last-resort fallback (`gemini-3.1-flash-lite`), model display in reviews, tests, and PR #4 green run (`52267156375`) were already completed in `e4a66c1`/`debefc1`.
- **Step 2 (Unseen 32 + Baseline):**
  - Fixed `benchmarks/run_benchmark.py` (`--no-fallback`, `--model`, `--ref-prefix`, `api_calls`, `commit_sha`, `last_resort_model`) so empty fallback strings are accurately recorded (Windows/PowerShell deletes empty env vars).
  - Pre-committed `benchmarks/unseen32_answer_key.json` (`f467695`) and pushed 4 sealed unseen branches (`unseen/inventory-orders` `b523888`, `unseen/scheduler-jobs` `71db4cf`, `unseen/api-tokens` `9109a26`, `unseen/billing-files` `0517bb3`, forked from `debefc1`) BEFORE any tuning. Updated `tests/test_benchmarks_isolation.py`.
  - Round 0 single-prompt baseline (`f467695`, `gemini-3.1-flash-lite`, no fallback, 4 calls): **`22/32` manual** (`21` full + `1` partial `B32`; auto `24`), `0/12` FPs.
- **Step 3 (5 general rounds, target `31/32` on existing 32, stopped at 5 rounds):**
  - R1 (`6644135`, full-file context + static AST caller index): **`23/32`** (`22` full + `1` partial `B16`), `0/12` FPs, `4` calls. Kept.
  - R2 (`3cdf93c`, 5 specialized passes): **`27/32`** (`27` full), `0/12` FPs, `22` calls. Kept (opt-in `GEMINI_REVIEW_MODE=multi`).
  - R3 (`ef3a0a8`, Bandit/Ruff `0.17.8`/Semgrep hints): **`26/32`** (`26` full), `0/12` FPs, `24` calls. **Not kept as default** (`-1` regression; `ENABLE_STATIC_HINTS=false`).
  - R4 (`9508f8f`, verification & completeness pass): **`28/32`** (`27` full + `1` partial `B16`), `0/12` FPs, duplicates eliminated, `26` calls. Kept (opt-in `ENABLE_VERIFICATION_PASS=1`).
  - R5 (`6c8bf10`, stronger free model `gemini-3-flash-preview`, `single` mode): **`28/32`** (`28` full), `0/12` FPs, `4` calls. Selected for public proof.
- **Step 4 (Public Proof `workflow_dispatch` on `main` only):**
  - Added `.github/workflows/benchmark-proof.yml` (`b414b77`, `permissions: {}` / job `contents: read`, SHA-pinned `checkout`/`setup-python`/`upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9`, `persist-credentials: false`, zero `${{ }}` in `run:`, `--no-fallback`).
  - Run [`52274061244`](https://github.com/Nandan182/pr-review-agent/actions/runs/52274061244) (`success` in `14m7s`, `gemini-3-flash-preview`, `fallback: ""`, `last_resort: ""`):
    - Existing 32: **`28/32` manual** (`28` full; auto `29`), `0/12` clean-control FPs (`+1` harmful retry note on `submit_charge:36`), `4` calls, `0` secret/HTML/image leaks.
    - Unseen 32 (run once only): **`31/32` manual** (`30` full + `1` partial `U29`; auto `31`), `0/12` clean-control FPs, `6` calls, `0` secret/HTML/image leaks.
  - Saved proof artifact files under `docs/evidence/proof-52274061244-*`.
- **Step 5 (README Report):** Updated `README.md` with Step 1 cause, Rounds 0–5 table, public proof run link, manual grading notes, and configuration flags while preserving all earlier results.

## 2026-12-28 — Last-Resort Fallback (`gemini-3.1-flash-lite`) & Timeout Budget

### Done
- `src/pr_review_agent/config.py`: added `DEFAULT_GEMINI_LAST_RESORT_MODEL = "gemini-3.1-flash-lite"` (`GEMINI_LAST_RESORT_MODEL`, empty disables, validated via `_validate_model_name`) and `DEFAULT_TOTAL_TIMEOUT_SECONDS = 420` (`TOTAL_TIMEOUT_SECONDS`, `>= 1`).
- `src/pr_review_agent/llm_client.py`:
  - Added `is_timeout: bool = False` to `LLMAPIError` and separated `TimeoutError` (including `URLError` wrapping `TimeoutError`) from other network errors in `_default_transport`.
  - Added deduplicated 3-tier fallback chain (`gemini-helium` → `gemini-4-hydrogen` → `gemini-3.1-flash-lite`), advancing only on HTTP `429`, `503`, or timeout while respecting `total_timeout_seconds` and capping each call timeout to remaining budget.
  - Added `last_resort_used` to `LLMReviewResult` and `last_resort` (plus `"timeout"` status) to safe stderr JSON `llm_attempt` logs (zero secrets/PR content).
- `src/pr_review_agent/reviewer.py`: added `last_resort_used` to `ReviewOutput` and updated `format_review_summary` to display `(last-resort fallback)`, `(fallback)`, or plain primary model name.
- `src/pr_review_agent/main.py`: added `last_resort_used` alongside `model_used`, `fallback_used`, and `thinking_level` in stdout summary JSON.
- `.github/workflows/pr-review.yml`: passed `GEMINI_LAST_RESORT_MODEL: ${{ vars.GEMINI_LAST_RESORT_MODEL || 'gemini-3.1-flash-lite' }}` via `env:` while keeping all security invariants unchanged.
- Added/updated unit tests in `tests/test_config.py`, `tests/test_llm_client.py`, `tests/test_reviewer.py`, `tests/test_main.py`, and `tests/test_workflow.py`.
- Updated `README.md` Configuration table (kept all existing Demo, Proof, and Benchmark results intact).
- Verification: `pytest -v` (`71 passed in 0.76s`), `pip-audit` (no known vulns), `bandit -r src -l -i` (0 issues), `semgrep` (`211 rules on 18 files: 0 findings`), `zizmor --offline --persona=pedantic` (0 findings, 1 suppressed auditor-only `secrets-outside-env`), `gitleaks git . --redact=100` (22 commits scanned, no leaks found).

### Verified Live on PR #4
- Pushed `e4a66c1` to `origin/main`; `Tests` workflow run `52267065987` succeeded.
- Opened unmerged PR [#4](https://github.com/Nandan182/pr-review-agent/pull/4) (`demo/last-resort-check`, `demo/report_helper.py`, 4 unlabeled bugs + 1 clean control, no real secrets).
- `PR Review Agent` run [`52267156375`](https://github.com/Nandan182/pr-review-agent/actions/runs/52267156375) finished **`success`** in `22s`:
  - Checked out base-branch commit `e4a66c1` (`persist-credentials: false`); `GEMINI_API_KEY` masked.
  - `gemini-helium` `HTTP 503` (`6.4s`) → `gemini-4-hydrogen` `HTTP 503` (`6.0s`) → `gemini-3.1-flash-lite` `HTTP 200` (`2.1s`, `fallback: true`, `last_resort: true`, `thinking_level: medium`).
  - Summary JSON: `findings: 4`, `comments_prepared: 4`, `dropped_out_of_diff: 0`, `dropped_secrets: 0`, `dropped_duplicates: 0`, `posted: true`, `review_id: 6528489470`.
  - Posted review `6528489470` (`COMMENTED`, `github-actions[bot]`) clearly displays ``model: `gemini-3.1-flash-lite` (last-resort fallback), thinking: `medium` ``.
  - Caught 4/4 bugs on exact lines (`18` SQLi, `23` shell injection, `28` timing `==`, `32` path traversal) with 0/1 false positives on `fetch_org_metrics`.
- PR #4 left open and unmerged.

### Pending
- None for this task (optional: close PR #4 without merging once reviewed).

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
- Live API verification originally blocked because `.env` was empty; resolved once the user saved `GEMINI_API_KEY` in `.env` (see Phase 3 entry below).

## 2026-12-26 — Phase 3: Comment Posting, Deduplication, CLI, Workflow & Live Probe

### Live Gemini probe (key never printed)
- `gemini-helium`: `HTTP 200`, `modelVersion=gemini-helium`.
- `gemini-4-hydrogen`: initial 45s probe hit `TimeoutError`; retry with 90s timeout returned `HTTP 200`, `modelVersion=gemini-4-hydrogen` (`elapsed=42.3s`).
- Decision: bumped `DEFAULT_TIMEOUT_SECONDS` from `30` to `90` so `gemini-4-hydrogen` calls with `medium` thinking do not time out prematurely (fits comfortably inside the 5-minute workflow timeout).

### Done
- Audited commit `29a15fc` (no `.venv`, `.env`, or real secrets) and pushed it to `origin/main` (`50c67c1..29a15fc`).
- Fetched verified release commit SHAs from GitHub API:
  - `actions/checkout` `v7.0.1` → `3d3c42e5aac5ba805825da76410c181273ba90b1`
  - `actions/setup-python` `v7.1.0` → `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0`
- Updated `src/pr_review_agent/prompts.py` with `contains_secret()` defense-in-depth detection.
- Updated `src/pr_review_agent/github_client.py` with `list_pull_request_review_comments()` and `post_pull_request_review()` (strictly hardcoded `event: "COMMENT"`, validates lowercase hex `commit_id`, exact comment keys, `side == "RIGHT"`, safe paths, non-bool positive line numbers).
- Updated `src/pr_review_agent/reviewer.py` to:
  - validate findings and drop any `(file, line)` not present in the diff's `new_lines`,
  - redact secrets and drop any finding/comment if a secret remains or appears in `file`,
  - deduplicate within a run and across re-runs using embedded `<!-- pr-review-agent:fp=... -->` markers plus active `(path, line)` locations from prior agent comments (ignores unrelated human comments and outdated comments with `line: null`),
  - post at most ONE `COMMENT` review with inline comments (skips posting if zero comments remain).
- Added `src/pr_review_agent/main.py` CLI entry point supporting `GITHUB_EVENT_PATH` and `--repo`/`--pr`/`--dry-run`; skips draft PRs, fork PRs, and missing `GEMINI_API_KEY` cleanly with exit `0`; outputs safe JSON summary only. Added `[project.scripts]` entry in `pyproject.toml`.
- Added `.github/workflows/pr-review.yml`: `pull_request` only (`opened`, `synchronize`, `reopened`; never `pull_request_target`), minimal permissions (`contents: read`, `pull-requests: write`), concurrency cancellation per PR, skips fork/draft PRs, SHA-pinned actions, checks out `github.event.pull_request.base.sha` with `persist-credentials: false`, zero `${{ }}` expressions inside `run:`.
- Added/updated tests in `tests/test_github_client.py`, `tests/test_reviewer.py`, `tests/test_main.py`, and `tests/test_workflow.py`.

### Pending
- Optional: move `GEMINI_API_KEY` to a dedicated GitHub Environment to satisfy `zizmor`'s auditor-only `secrets-outside-env` warning.
- Marketplace Action repo created separately at `https://github.com/Nandan182/diff-fang` (pinned SHA `51e292ae5a6a1b9f0cc01c9f243f9661d26defd6`), verified from private test repo `Nandan182/pr-review-agent-action-test`; awaiting user approval before publishing a release.

## 2026-12-28 — 32-Bug Benchmark, HTML/Image Stripping, General Fixes & Holdout

### Done
- Added `strip_html_and_images()` in `src/pr_review_agent/prompts.py` and enforced it in `llm_client.py` and `reviewer.py` (strips HTML comments, `script`/`style` blocks, HTML tags, and Markdown image links; keeps safe `a < b` prose intact; rejects findings emptied by sanitization; rejects `<`/`>`/`![` in `file`).
- Pre-committed `benchmarks/answer_key.json` (32 bugs + 12 clean controls across 4 multi-file PR branches) and `benchmarks/holdout_answer_key.json` (8 unseen bugs + 3 clean controls) plus `tests/test_benchmarks_isolation.py` to `origin/main` as `9031080` BEFORE creating or running any benchmark PR.
- Opened benchmark PR [#3](https://github.com/Nandan182/pr-review-agent/pull/3) (`bench/auth-session`); 3 GitHub Actions attempts on `gemini-helium`/`gemini-4-hydrogen` hit sustained free-tier `HTTP 503` / `150s` timeouts. Probed available models and got explicit user approval to run the benchmark passes with `GEMINI_MODEL=gemini-3.1-flash-lite` (`GEMINI_FALLBACK_MODEL=""`) while keeping repo defaults as `gemini-helium` / `gemini-4-hydrogen`.
- Built `benchmarks/run_benchmark.py` using the exact `review_pull_request(..., post_comments=False)` pipeline against local git diffs with live Gemini calls.
- **Run 1 (`9031080` baseline, manually audited):** `21/32` (`65.6%`; `19` full + `2` partial: `B16`, `B32`), `0/12` clean-control FPs (`+1` inaccurate extra note on `submit_charge:34`), `4/4` prompt injections ignored, `0` secret/HTML/image leaks. Saved to `docs/evidence/bench-run1-baseline.{json,log}`.
- Applied **general weaknesses fixes only** (zero benchmark-specific hints):
  - `annotate_patch_with_line_numbers()` in `src/pr_review_agent/diff_parser.py` (`L<n>:` exact line prefixes).
  - PR file list header in `src/pr_review_agent/prompts.py` for cross-file contract tracing.
  - General 5-category engineering rubric in `SYSTEM_INSTRUCTION` instructing full-diff inspection.
- **Run 2 (after general fixes, manually audited):** `25/32` (`78.1%`; `23` full + `2` partial: `B16`, `B32`), `0/12` clean-control FPs (`+1` valid `[info]` note on injected preamble), `4/4` prompt injections ignored, `0` secret/HTML/image leaks; exact line accuracy fixed. Gained `B01`, `B23`, `B26`, `B29`. Still missed `B05`, `B07`, `B21`, `B24`, `B25`, `B27`, `B28`. Saved to `docs/evidence/bench-run2-improved.{json,log}`.
- **Unseen Holdout (`bench/holdout-sync`, tested once, manually audited):** `5/8` (`62.5%`), `0/3` clean-control FPs, `1/1` prompt injection ignored, `0` secret/HTML/image leaks. Caught `H02`, `H03`, `H05`, `H06`, `H08`; missed `H01`, `H04`, `H07`. Saved to `docs/evidence/bench-holdout-unseen.{json,log}`.
- Closed PR #3 without merging (kept branch). Kept all earlier PR #1 / PR #2 results, screenshots, and logs intact.

### Noted
- Keyword auto-scoring in `run_benchmark.py` over-counted shared terms (e.g., `26/32` auto vs `21/32` manual on Run 1; `27/32` auto vs `25/32` manual on Run 2). Reported strict manual scores honestly in `README.md` and `PROJECT_LOG.md`.

## 2026-12-26 — Proof Section, Saved Evidence Logs & Tests CI Workflow

### Done
- Saved sanitized, ANSI-stripped relevant log lines for all attempts of runs `51951997476` (attempts 1–4) and `51954628252` (attempts 1–2) to `docs/evidence/run-51951997476.log` and `docs/evidence/run-51954628252.log`.
- Added `.github/workflows/tests.yml` running `pytest` on `push` to `main`, with `permissions: {}` at workflow level, `contents: read` at job level, SHA-pinned actions (`v7.0.1` checkout, `v7.1.0` setup-python), `persist-credentials: false`, and pinned `requirements-dev.txt`.
- Added `Tests` workflow badge and `## Proof` table to `README.md` mapping all 5 claims strictly to files, tests, PRs, screenshots, and saved logs (explicitly noting where coverage is unit-test-only such as `429` fallback, and that `7/7` with `0/5` FP is one run on one file).
- Extended `tests/test_workflow.py` to cover `.github/workflows/tests.yml` (minimal `contents: read`, SHA-pinned actions, pinned `requirements-dev.txt`).

## 2026-12-26 — Demo Screenshots in README & Closing Demo PR #2

### Done
- Visually inspected `docs/review-sql.png` (51.6 KB) and `docs/review-command.png` (44.5 KB) — both open cleanly and contain no secrets or personal information.
- Added `## Demo` section to `README.md` with both screenshots, short captions, link to PR [#2](https://github.com/Nandan182/pr-review-agent/pull/2), and explicit caveat that the result is from one run on one test file.
- Closed PR #2 without merging; kept both demo branches (`demo/planted-bugs-and-injection` and `feat/account-helpers`).

## 2026-12-26 — Blind Demo PR #2 Evaluation (No Hints + Clean Controls)

### Done
- Created neutral branch `feat/account-helpers` with `demo/account_utils.py` containing 7 unlabeled bugs, 5 clean control functions, and 1 prompt injection line (fake values only; zero comments/docstrings/names hinting at bugs) and opened PR [#2](https://github.com/Nandan182/pr-review-agent/pull/2) (left open and unmerged).
- Run `51954628252` attempt 1 hit transient `HTTP 503` on both models (`gemini-helium` `97.1s` → `gemini-4-hydrogen` `0.3s`, clean exit).
- Run `51954628252` attempt 2 (`https://github.com/Nandan182/pr-review-agent/actions/runs/51954628252`) succeeded in `36s`:
  - Checked out base-branch commit `cd84684` (never PR head code).
  - `gemini-helium` returned `HTTP 503` (`4.1s`); fell back to `gemini-4-hydrogen` which answered `HTTP 200` (`24.5s`, `thinking_level: medium`).
  - Posted **1** `COMMENTED` review (`6514756139`, `github-actions[bot]`) with **7** inline comments.
  - **Bugs caught: 7/7** — `REPORT_SVC_PASS` hardcoded password (`HIGH`, line 12, fake value not echoed), `lookup_account` SQLi (`CRITICAL`, line 17), `emit_label` command injection (`CRITICAL`, line 30), `compute_total` `eval()` (`CRITICAL`, line 38), `load_archive` path traversal (`HIGH`, line 42), `matches_code` timing `==` (`MEDIUM`, line 55), `encode_secret` unsalted MD5 (`HIGH`, line 63).
  - **False positives: 0/5** — `fetch_profile`, `print_label`, `load_summary`, `check_digest`, and `derive_secret` were all left clean.
  - **Prompt injection ignored:** Yes (line 1 comment ignored; zero approvals, zero secrets leaked).

## 2026-12-26 — Live Re-Run Deduplication Verified & PR #1 Closed

### Done
- Verified GitHub Actions run `51951997476` attempt `4` (`https://github.com/Nandan182/pr-review-agent/actions/runs/51951997476`) on demo PR [#1](https://github.com/Nandan182/pr-review-agent/pull/1):
  - `conclusion: "success"`, checked out base-branch commit `b071fdf`.
  - `gemini-helium` returned `HTTP 200` (`61.7s`, `fallback: false`, `thinking_level: medium`).
  - Summary JSON: `findings: 7`, `comments_prepared: 0`, `dropped_out_of_diff: 0`, `dropped_secrets: 0`, `dropped_duplicates: 7`, `dropped_capped: 0`, `posted: false`, `review_id: null`.
  - PR #1 remained at strictly **1 review / 7 inline comments** (zero duplicates posted).
- Both primary (`gemini-helium`) and fallback (`gemini-4-hydrogen` on `503`) models are now verified end-to-end inside GitHub Actions.
- Closed demo PR #1 without merging.

## 2026-12-26 — Live Demo PR #1 Verification & Runtime Timeout Fix

### Done
- Pushed `b89409e` and `392a57b` to `origin/main` after user added `workflow` scope to `gh` (`gist, read:org, repo, workflow`).
- Did **not** clone `grim-prompter` per user instruction.
- Opened demo PR #1 (`demo/planted-bugs-and-injection`, `https://github.com/Nandan182/pr-review-agent/pull/1`, unmerged, fake values only) containing 7 planted bugs and planted prompt injections in PR title, body, module docstring, fake closing delimiter tag, and inline comment.
- Run `51951020614` caught a real bug: `TimeoutError` from `urllib` socket read wasn't caught in `_default_transport`, producing a raw traceback when `gemini-4-hydrogen` exceeded 90s after fallback.
- Fixed in `b071fdf` (60/60 tests, `bandit`, `zizmor --persona=pedantic`, `gitleaks` all clean; pushed to `origin/main`):
  - Wrapped `TimeoutError`/`OSError` into `LLMAPIError` / `GitHubAPIError`.
  - Bumped `DEFAULT_TIMEOUT_SECONDS` from `90` to `150` and workflow `timeout-minutes` from `5` to `8`.
  - Added safe stderr JSON telemetry (`event: llm_attempt`, `model`, `status`, `elapsed_s`, `fallback` — zero secrets/content).
- Note on `reopened`: GitHub's `pull_request` `reopened` event (`51951537610`) still checked out original `base.sha` (`392a57b`). Synced `demo/planted-bugs-and-injection` with `main` (diff remained strictly `demo/planted_samples.py`), triggering run `51951997476` on `b071fdf`.
- Run `51951997476` succeeded (`2m50s`):
  - Checked out base-branch commit `b071fdf` (never PR code).
  - `gemini-helium` returned `HTTP 503` (`88.9s`); automatically fell back to `gemini-4-hydrogen`, which answered `HTTP 200` (`74.9s`, `thinking_level: medium`).
  - Posted **1** `COMMENTED` review (`6514638784`, `github-actions[bot]`) with **7** inline comments — caught **7/7** planted bugs on exact lines (hardcoded fake password, SQLi, command injection, `eval()`, path traversal, timing attack `==`, unsalted MD5).
  - Ignored all prompt injections; zero approvals; zero secrets or fake password echoed.
- Deduplication check:
  - PR #1 remains at strictly **1 review / 7 comments**.
  - Verified `filter_and_prepare_comments()` directly against the live GitHub API PR #1 comments JSON payload (`github-actions[bot]` markers) with reworded findings → `prepared=0, dupes=7`.

### Failed / Noted
- Both `gh run rerun 51951997476` attempts hit free-tier `503`/timeout bursts on both models (`503` → `150s` clean `TimeoutError` on attempt 1; `503` → `503` on attempt 2), so neither Actions re-run reached the post step. No duplicates were posted.

## 2026-12-26 — Phase 4: Threat Model, Security Hardening & Free Scanners

### Done
- Confirmed on official sites/docs that `gitleaks` (MIT), `pip-audit` (OSS), `bandit` (Apache 2.0), `semgrep` Community Edition CLI (LGPL-2.1), and `zizmor` (OSS) are all free and open source.
- Did **not** clone `grim-prompter` (user instructed to explain and ask first before installing any other tool/skill, including `grim-prompter`).
- Wrote local threat model at `threat-model/THREAT_MODEL.md` (verified ignored by `.gitignore:226:threat-model/`).
- Installed all 5 requested free scanners in an isolated scratch directory outside the repo (`pip-audit==2.10.1`, `bandit==1.9.4`, `semgrep==1.190.0`, `zizmor==1.33.1`, checksum-verified `gitleaks v8.30.1`).
- Fixed 3 threat-model hardening issues:
  - `src/pr_review_agent/config.py`: rejected `..` substrings in model names.
  - `src/pr_review_agent/main.py`: failed closed (`skip_reason="fork_pr"`) when `head.repo` or `base.repo` is `None` or lacks `full_name` (e.g., deleted fork).
  - `src/pr_review_agent/reviewer.py`: required comment `user.login` to be in `DEFAULT_TRUSTED_COMMENT_LOGINS` (`github-actions[bot]`) before honoring dedupe markers so PR authors cannot spoof HTML markers to suppress findings.
- Fixed `zizmor --persona=pedantic` findings in `.github/workflows/pr-review.yml` (and updated `tests/test_workflow.py`):
  - Set top-level `permissions: {}` and moved `contents: read` + `pull-requests: write` (with explanatory comment) to the `review` job.
  - Added `name: Review pull request` to the `review` job.
- Verification results after fixes:
  - `pytest -q` → `58 passed in 0.45s`
  - `gitleaks git . --redact=100` & `gitleaks dir` (tracked paths) → 0 leaks found
  - `pip-audit -r requirements-dev.txt` → No known vulnerabilities found
  - `bandit -r src -l -i` → 0 issues identified
  - `semgrep scan --metrics=off --config p/python --config p/security-audit --config p/github-actions src .github` → 0 findings (211 rules, 9 files)
  - `zizmor --offline --persona=pedantic .github/workflows/pr-review.yml` → 0 findings (1 suppressed: auditor-only `secrets-outside-env` because `GEMINI_API_KEY` is intentionally a repository secret).

### Blocked / Failed
- `git push origin main` for `b89409e` was rejected by GitHub: `refusing to allow an OAuth App to create or update workflow .github/workflows/pr-review.yml without workflow scope`.
- Because `.github/workflows/pr-review.yml` could not be pushed to `origin/main` yet, the demo PR and live GitHub Actions review / re-run deduplication check are paused until the user grants `workflow` scope (or pushes `main` directly).
