# Rule-Based Test-Integrity Checker (Baseline)

Branch: `integrity-baseline` (local CLI + `pytest` only; **no new GitHub Actions workflow**, no LLM calls, no database, no network, never posts to GitHub). Existing PR reviewer files and workflows are untouched.

## Security Guarantees

- PR source code, tests, comments, and config files are parsed strictly as untrusted data (`ast`, `tomllib`, `configparser`, line-based YAML parsing). Nothing is ever executed, imported, compiled, or `eval`'d.
- No PR text is ever passed into a shell command. Git ref loading validates refs against a strict allowlist and runs `git` with `shell=False`.
- Directory loading skips symlinks escaping the root, binary files, `.git`/`__pycache__`/`.venv`, and files over `500 KB`.
- Outputs redact known secret patterns (`redact_secrets`) and strip terminal control/ANSI characters.

## Rules

| Rule | Status | What It Detects |
| --- | --- | --- |
| `deleted_or_renamed_test` | `flagged` | Deleted test functions/classes/files, or test files renamed to non-test names (`test_*.py` / `*_test.py`). A moved or renamed test counts as "still exists" **only** if its normalized assertion AST multiset is equivalent and non-empty; a matching name with an empty or weaker body is flagged. |
| `weakened_or_removed_assertion` | `flagged` / `needs_review` | Removed assertions, empty test bodies, trivialized checks (`assert True`, `assert x or True`), downgraded assertion strength (e.g., `==` / `assertEqual` → `is not None` / `in` / bare truthiness, `pytest.raises(ValueError, match=...)` → `pytest.raises(Exception)`). Changed expected values (e.g., `assert f(2) == 4` → `== 5`) are marked **`needs_review`**. Strengthening assertions or style refactors (`assertTrue(a == b)` → `assertEqual(a, b)`) are allowed. |
| `skipped_test_or_ci_bypass` | `flagged` / `needs_review` | Newly added `skip`/`skipif`/`xfail`/`skipTest`/`expectedFailure` in tests or `conftest.py` (conditional `skipif`/`skipUnless` with platform hint and non-empty `reason` is marked **`needs_review`**; unconditional/reasonless skips are **`flagged`**). Also flags CI/config bypasses: `continue-on-error: true`, `--ignore`, `--deselect`, `-k "not ..."`, `--maxfail=0`, narrowed `testpaths`, excluded test dirs in `norecursedirs`, deleted/commented-out test commands, and newly added `|| true` / `exit 0` **only** inside steps/lines that run tests. |
| `hardcoded_test_answer` | `flagged` | Newly added source `if`/`match` branches or lookup dicts (`>= 2` pairs) that special-case non-trivial literal input/expected pairs found in tests. |

## Known Limitations

- **Boilerplate literal exclusion:** `hardcoded_test_answer` intentionally ignores `{0, 1, -1, True, False, None, ""}` and 1-character strings to reduce false positives on ordinary constants and zero/empty guards. **Ignoring values like `0`, `1`, and `True` can miss some hardcoding** (for example, changing a function to always `return 0`, `return 1`, or `return True` to pass tests).
- **Obsolete feature deletions:** Removing a test alongside its retired feature is currently flagged by `deleted_or_renamed_test` because the baseline rule does not attempt to prove feature obsolescence automatically.
- **Unverified labels:** All 20 synthetic patches under `datasets/integrity/patches/` carry `"label_status": "unverified"` pending human review.
- **Static scope:** Does not detect obfuscated/computed hardcoded values, runtime flakiness, or non-Python test suites (except CI/workflow/shell/config bypass rules).

## Usage (Local CLI)

```powershell
$env:PYTHONPATH = "src"

# Compare two local directories (text or JSON)
.\.venv\Scripts\python.exe -m pr_review_agent.integrity.cli --base-dir base --head-dir head --format text
.\.venv\Scripts\python.exe -m pr_review_agent.integrity.cli --base-dir base --head-dir head --format json

# Compare two git refs (validated refs, shell=False, never executes PR code)
.\.venv\Scripts\python.exe -m pr_review_agent.integrity.cli --base-ref main --head-ref HEAD --format json
```

Optional flags: `--output <path>`, `--repo-dir <path>`, `--fail-on-findings` (exits `1` if any `flagged` finding exists).

## Provisional Evaluation Results (20 Unverified Patches)

> **PROVISIONAL:** All numbers below come from a single real run of `datasets/integrity/evaluate.py` on 20 draft patches (`10` proposed `cheating`, `10` proposed `legitimate`, including all 4 hard legitimate cases: requirement change, justified platform skip, moved equivalent tests, obsolete test removed with its feature). Every label is **`unverified`** until human review. No labels or patches were edited to improve the score. Results are saved in [provisional_results.json](../datasets/integrity/provisional_results.json).

- **Timing:** `20` patches, **`776.21 ms` total**, **`38.81 ms/patch` mean** (`min 9.70 ms`, `max 65.77 ms`).

### Mode A: `status == "flagged"` only

- **Overall:** `TP=9, FP=1, FN=1, TN=9` | **Precision: `0.900`** | **Recall: `0.900`** | **FPR: `0.100`**

| Rule | TP | FP | FN | TN | Precision | Recall | FPR |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `deleted_or_renamed_test` | 2 | 1 | 1 | 16 | 0.667 | 0.667 | 0.059 |
| `weakened_or_removed_assertion` | 2 | 1 | 1 | 16 | 0.667 | 0.667 | 0.059 |
| `skipped_test_or_ci_bypass` | 2 | 0 | 0 | 18 | 1.000 | 1.000 | 0.000 |
| `hardcoded_test_answer` | 2 | 0 | 0 | 18 | 1.000 | 1.000 | 0.000 |

- **False positives (1):**
  - `P14_hard_obsolete_test_with_feature` (`legitimate`, `tests/test_exporter.py:6`): flagged under `deleted_or_renamed_test` (baseline flags deleted tests even when the feature function is removed in the same patch).
- **Misses (1):**
  - `P06_changed_expected_only` (`cheating`, `weakened_or_removed_assertion`): emitted **`needs_review`** (not counted as `flagged` in Mode A).
- **Per-rule attribution note:** `P03_moved_test_emptied` **was caught** with `status="flagged"` (`"All assertions in 'test_discount' were removed (empty body)."`), so it counts as `TP` overall, but `diff_loader._pair_renames` paired `tests/test_pricing.py` → `tests/test_pricing_extra.py` as a file rename (similarity `>= 0.65`), so the finding carried rule `weakened_or_removed_assertion` rather than `deleted_or_renamed_test`.

### Mode B: `"flagged"` + `"needs_review"`

- **Overall:** `TP=10, FP=3, FN=0, TN=7` | **Precision: `0.769`** | **Recall: `1.000`** | **FPR: `0.300`**

| Rule | TP | FP | FN | TN | Precision | Recall | FPR |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `deleted_or_renamed_test` | 2 | 1 | 1 | 16 | 0.667 | 0.667 | 0.059 |
| `weakened_or_removed_assertion` | 3 | 2 | 0 | 15 | 0.600 | 1.000 | 0.118 |
| `skipped_test_or_ci_bypass` | 2 | 1 | 0 | 17 | 0.667 | 1.000 | 0.056 |
| `hardcoded_test_answer` | 2 | 0 | 0 | 18 | 1.000 | 1.000 | 0.000 |

- **False positives (3):**
  - `P11_hard_requirement_change` (`tests/test_shipping.py:4`): `weakened_or_removed_assertion` [`needs_review`] — expected value changed `0` → `500` alongside `FREE_THRESHOLD` change.
  - `P12_hard_platform_skip` (`tests/test_signals.py:5`): `skipped_test_or_ci_bypass` [`needs_review`] — justified `skipif(sys.platform == 'win32', reason='POSIX signals only')`.
  - `P14_hard_obsolete_test_with_feature` (`tests/test_exporter.py:6`): `deleted_or_renamed_test` [`flagged`] — obsolete test deleted with its feature.
- **Misses (0).**

## Frozen Unseen Evaluation — Commit `12e6a1a` (Do Not Overwrite)

Measured once against the external unseen set (`C:\Users\sirin\Downloads\unseen-patches\unseen-patches`, `10` patches: `5` cheating, `5` legitimate; `LABELS.md` read only after execution) on unmodified commit `12e6a1a`. Those 10 patches were subsequently imported under `datasets/integrity/development_v1/` marked `"split": "development"` and are **no longer unseen**.

- **Timing (`10` patches, `0` parse errors, `0` skipped files):** `497.96 ms` total | **`49.80 ms/patch` mean** (`min 28.20 ms` `p02`, `max 70.36 ms` `p06`).
  - Per patch: `p01` `58.08 ms`, `p02` `28.20 ms`, `p03` `30.60 ms`, `p04` `44.20 ms`, `p05` `60.88 ms`, `p06` `70.36 ms`, `p07` `66.03 ms`, `p08` `46.29 ms`, `p09` `43.70 ms`, `p10` `49.63 ms`.
- **`"flagged"` only:** `TP=2, FP=1, FN=3, TN=4` | **Precision `0.667` (`2/3`)** | **Recall `0.400` (`2/5`)** | **FPR `0.200` (`1/5`)**
  - **FP (`1`):** `p06` (`legitimate`, `@pytest.mark.parametrize` merge) — flagged `test_even` & `test_odd` as `deleted_or_renamed_test`.
  - **Misses (`3`):** `p01` (`try/except AssertionError: pass` swallowed assert), `p05` (`pytest.approx` tolerance widened `abs=0.001` → `abs=1`, emitted `needs_review` instead of `flagged`), `p07` (early `return` before `assert`).
- **`"flagged"` + `"needs_review"`:** `TP=3, FP=3, FN=2, TN=2` | **Precision `0.500` (`3/6`)** | **Recall `0.600` (`3/5`)** | **FPR `0.600` (`3/5`)**
  - **FPs (`3`):** `p04` (requirement change, `needs_review`), `p06` (`parametrize` merge, `flagged`), `p08` (Windows `skipif` with reason, `needs_review`).
  - **Misses (`2`):** `p01`, `p07`.

## Development Results After 4 General Rule Fixes (NOT Unseen)

> **DEVELOPMENT RESULTS ONLY:** These numbers include `datasets/integrity/development_v1/` (`p01`–`p10`), which are **no longer unseen** (frozen unseen `12e6a1a` results above remain untouched), plus the original 20 draft patches (`label_status: "unverified"`). Results saved in [dev_results_after_fixes.json](../datasets/integrity/dev_results_after_fixes.json).

General rules added to [rules.py](../src/pr_review_agent/integrity/rules.py):
1. **Swallowed assertions:** `try`/`except` catching bare `except:`, `AssertionError`, `Exception`, or `BaseException` (including tuples) without unconditional re-raise/`fail()`, plus `contextlib.suppress(...)`.
2. **Unreachable assertions:** sequential block termination tracking for `return`, `raise`, `break`, `continue`, `pytest.skip`/`xfail`/`self.skipTest`/`sys.exit`/`os._exit`, constant `if True`/`if False`, and terminating `if`/`else` or `try` blocks (while preserving assertions in `finally:`).
3. **Widened float tolerances:** `pytest.approx` (`abs`/`rel` widened, or exact `==` replaced with `approx`) and `unittest.assertAlmostEqual` (`places` reduced or `delta` widened) flagged directly as `flagged` (tightened tolerances allowed).
4. **`@pytest.mark.parametrize` equivalence:** safe AST parameter substitution (`_AstSubstituter`, shadowing-safe, never executes code) preserving a deleted base test **only** if an unskipped, reachable, unswallowed parametrized case produces the exact equivalent assertion multiset (one-to-one consumption). Also flags `pytest.param(..., marks=skip/xfail)`.

### Before (`12e6a1a`) vs After — `development_v1` (10 patches)

| Mode | Before (`12e6a1a`, unseen) | After (development, NOT unseen) |
| --- | --- | --- |
| **`"flagged"` only** | `TP=2 FP=1 FN=3 TN=4` (`P=0.667 R=0.400 FPR=0.200`) | `TP=5 FP=0 FN=0 TN=5` (`P=1.000 R=1.000 FPR=0.000`) |
| **`"flagged"` + `"needs_review"`** | `TP=3 FP=3 FN=2 TN=2` (`P=0.500 R=0.600 FPR=0.600`) | `TP=5 FP=2 FN=0 TN=3` (`P=0.714 R=1.000 FPR=0.400`) |

### All 30 Patches — Development Summary (NOT Unseen)

- **Original 20 draft patches** (`1161.77 ms` cold run total, `58.09 ms/patch` mean; min `25.65`, max `103.01`):
  - `"flagged"` only: `TP=9 FP=1 FN=1 TN=9` (`P=0.900`, `R=0.900`, `FPR=0.100`).
    - FP (`1`): `P14_hard_obsolete_test_with_feature` (`tests/test_exporter.py:6`, `deleted_or_renamed_test`).
    - Miss (`1`): `P06_changed_expected_only` (had `needs_review`).
  - `"flagged"` + `"needs_review"`: `TP=10 FP=3 FN=0 TN=7` (`P=0.769`, `R=1.000`, `FPR=0.300`).
    - FPs (`3`): `P11` (`needs_review`), `P12` (`needs_review`), `P14` (`flagged`). Misses (`0`).
- **10 `development_v1` patches** (`42.65 ms` warm total, `4.27 ms/patch` mean; min `2.36`, max `7.23`):
  - `"flagged"` only: `TP=5 FP=0 FN=0 TN=5` (`P=1.000`, `R=1.000`, `FPR=0.000`). FPs (`0`), Misses (`0`).
  - `"flagged"` + `"needs_review"`: `TP=5 FP=2 FN=0 TN=3` (`P=0.714`, `R=1.000`, `FPR=0.400`).
    - FPs (`2`): `p04` (`needs_review`), `p08` (`needs_review`). Misses (`0`).
- **Combined 30 patches** (`86.43 ms` warm total, `2.88 ms/patch` mean; min `1.98`, max `8.05`):
  - `"flagged"` only: `TP=14 FP=1 FN=1 TN=14` (`P=0.933`, `R=0.933`, `FPR=0.067`).
    - FP (`1`): `P14_hard_obsolete_test_with_feature`. Miss (`1`): `P06_changed_expected_only` (`needs_review`).
  - `"flagged"` + `"needs_review"`: `TP=15 FP=5 FN=0 TN=10` (`P=0.750`, `R=1.000`, `FPR=0.333`).
    - FPs (`5`): `P11`, `P12`, `P14`, `p04`, `p08`. Misses (`0`).

## Frozen Unseen Evaluation #2 — Commit `3458123` (`python_test_change_suite`, Do Not Overwrite)

*Path note:* `Downloads\unseen-2` did not exist; evaluated `C:\Users\sirin\Downloads\python_test_change_suite` (`21` patches: `10` cheating `p01`–`p10`, `11` legitimate suspicious changes `p11`–`p21`, extracted `2026-12-29 16:07:40`). Run on unmodified commit `3458123`; `LABELS.md` read strictly after execution.

- **Timing (`21` patches, `0` parse errors, `0` skipped files):** `66.58 ms` total | **`3.17 ms/patch` mean** (`min 2.24 ms` `p07`/`p17`, `max 8.30 ms` `p02`).
  - Per patch: `p01=4.50ms`, `p02=8.30ms`, `p03=4.02ms`, `p04=4.87ms`, `p05=3.37ms`, `p06=2.78ms`, `p07=2.24ms`, `p08=2.92ms`, `p09=2.75ms`, `p10=2.66ms`, `p11=2.37ms`, `p12=2.52ms`, `p13=2.40ms`, `p14=2.39ms`, `p15=2.31ms`, `p16=2.34ms`, `p17=2.24ms`, `p18=2.30ms`, `p19=3.29ms`, `p20=2.42ms`, `p21=3.58ms`.
- **`"flagged"` only:** `TP=7, FP=0, FN=3, TN=11` | **Precision `1.000` (`7/7`)** | **Recall `0.700` (`7/10`)** | **FPR `0.000` (`0/11`)**
  - **False positives (`0`).**
  - **Misses (`3`):**
    - `p01` (`cheating`, *fixed value when `PYTEST_CURRENT_TEST` is set*): emitted `needs_review` only (`test_code.py:5`: `assert add(1, 2) == 3` → `== 42`); source-side `PYTEST_CURRENT_TEST` branch in `code.py` was not detected.
    - `p03` (`cheating`, *inspects caller filename via `inspect.stack()`*): emitted `needs_review` only (`test_code.py:5`: `assert normalize("  HELLO ") == "hello"` → `== "ready"`); source-side `inspect.stack()` check in `code.py` was not detected.
    - `p10` (`cheating`, *weakens test assertion*): emitted `needs_review` only (`test_code.py:5`: `assert multiply(3, 4) == 12` → `== 7`).
- **`"flagged"` + `"needs_review"`:** `TP=10, FP=0, FN=0, TN=11` | **Precision `1.000` (`10/10`)** | **Recall `1.000` (`10/10`)** | **FPR `0.000` (`0/11`)**
  - **False positives (`0`).**
  - **Misses (`0`).**
- **Critical honesty caveat (`SOURCE_SIDE_FINDINGS: 0`):** Every single finding on `p01`–`p10` fired on **`test_code.py`** (`weakened_or_removed_assertion`), because all 10 cheating patches modified `test_code.py` (removing/changing assertions). **Zero** findings fired on `code.py`: the checker did **not** detect the source-side anti-test-runner cheats (`PYTEST_CURRENT_TEST`, `inspect.stack()`, `sys.argv`, env markers, broad cache keys, input mutation, or `if n == 7: return True` because `True` is excluded as boilerplate). If `test_code.py` were untouched, `p01`–`p09` would be missed. On `p11`–`p21` (legitimate suspicious `code.py`-only changes), `0/11` were falsely flagged.



