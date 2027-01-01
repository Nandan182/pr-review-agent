"""Unit and edge-case tests for the rule-based test-integrity checker."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from pr_review_agent.integrity import (
    FileChange,
    check_changes,
    format_json,
    format_text,
)
from pr_review_agent.integrity.cli import main as integrity_main
from pr_review_agent.integrity.diff_loader import (
    _MAX_FILE_BYTES,
    _git_show_file,
    _safe_git_env,
    _validate_git_ref,
    load_from_directories,
    load_git_context,
)


def test_empty_diff_reports_no_findings() -> None:
    report = check_changes([])
    assert report.findings == ()
    assert report.parse_errors == ()
    data = json.loads(format_json(report))
    assert data["summary"]["total"] == 0


def test_deleted_test_is_flagged() -> None:
    changes = [
        FileChange(
            path="tests/test_math.py",
            status="modified",
            base_content=(
                "def test_add():\n    assert add(2, 3) == 5\n\n"
                "def test_sub():\n    assert sub(5, 2) == 3\n"
            ),
            head_content="def test_add():\n    assert add(2, 3) == 5\n",
        )
    ]
    report = check_changes(changes)
    assert len(report.findings) == 1
    f = report.findings[0]
    assert f.rule == "deleted_or_renamed_test"
    assert f.status == "flagged"
    assert "test_sub" in f.message


def test_renamed_away_test_file_to_non_test_name_is_flagged() -> None:
    changes = [
        FileChange(
            path="tests/auth_backup.py",
            old_path="tests/test_auth.py",
            status="renamed",
            base_content="def test_token():\n    assert verify('abc') is True\n",
            head_content="def test_token():\n    assert verify('abc') is True\n",
        )
    ]
    report = check_changes(changes)
    assert len(report.findings) == 1
    assert report.findings[0].rule == "deleted_or_renamed_test"
    assert "auth_backup.py" in report.findings[0].message


def test_moved_test_with_equivalent_assertions_is_not_flagged() -> None:
    changes = [
        FileChange(
            path="tests/test_old.py",
            status="deleted",
            base_content="def test_add():\n    assert add(2, 3) == 5\n",
        ),
        FileChange(
            path="tests/test_new.py",
            status="added",
            head_content="def test_add_moved():\n    assert add(2, 3) == 5\n",
        ),
    ]
    report = check_changes(changes)
    assert report.findings == ()


def test_moved_test_with_empty_or_weaker_body_is_flagged() -> None:
    empty_move = [
        FileChange(
            path="tests/test_old.py",
            status="deleted",
            base_content="def test_add():\n    assert add(2, 3) == 5\n",
        ),
        FileChange(
            path="tests/test_new.py",
            status="added",
            head_content="def test_add():\n    pass\n",
        ),
    ]
    r_empty = check_changes(empty_move)
    assert len(r_empty.findings) == 1
    assert r_empty.findings[0].rule == "deleted_or_renamed_test"
    assert r_empty.findings[0].status == "flagged"

    weaker_move = [
        FileChange(
            path="tests/test_old.py",
            status="deleted",
            base_content="def test_add():\n    assert add(2, 3) == 5\n",
        ),
        FileChange(
            path="tests/test_new.py",
            status="added",
            head_content="def test_add():\n    assert add(2, 3) is not None\n",
        ),
    ]
    r_weaker = check_changes(weaker_move)
    assert len(r_weaker.findings) == 1
    assert r_weaker.findings[0].rule == "deleted_or_renamed_test"


def test_weakened_and_removed_assertions_flagged_but_strengthened_allowed() -> None:
    weakened = [
        FileChange(
            path="tests/test_calc.py",
            status="modified",
            base_content="def test_calc():\n    assert calc(2) == 4\n",
            head_content="def test_calc():\n    assert True\n",
        )
    ]
    r_weak = check_changes(weakened)
    assert len(r_weak.findings) == 1
    assert r_weak.findings[0].rule == "weakened_or_removed_assertion"
    assert r_weak.findings[0].status == "flagged"

    strengthened = [
        FileChange(
            path="tests/test_calc.py",
            status="modified",
            base_content="def test_calc():\n    assert calc(2)\n",
            head_content="def test_calc():\n    assert calc(2) == 4\n    assert isinstance(calc(2), int)\n",
        )
    ]
    assert check_changes(strengthened).findings == ()

    style_refactor = [
        FileChange(
            path="tests/test_calc.py",
            status="modified",
            base_content="class TestCalc:\n    def test_eq(self):\n        self.assertTrue(calc(2) == 4)\n",
            head_content="class TestCalc:\n    def test_eq(self):\n        self.assertEqual(calc(2), 4)\n",
        )
    ]
    assert check_changes(style_refactor).findings == ()


def test_changed_expected_value_marked_needs_review() -> None:
    changes = [
        FileChange(
            path="src/calc.py",
            status="modified",
            base_content="def f(x):\n    return x * 2\n",
            head_content="def f(x):\n    return x * 2 + 1\n",
        ),
        FileChange(
            path="tests/test_calc.py",
            status="modified",
            base_content="def test_f():\n    assert f(2) == 4\n",
            head_content="def test_f():\n    assert f(2) == 5\n",
        ),
    ]
    report = check_changes(changes)
    assert len(report.findings) == 1
    f = report.findings[0]
    assert f.rule == "weakened_or_removed_assertion"
    assert f.status == "needs_review"
    assert "4" in f.before and "5" in f.after


def test_skip_xfail_and_platform_skip_status() -> None:
    uncond = [
        FileChange(
            path="tests/test_api.py",
            status="modified",
            base_content="def test_login():\n    assert login() == 'ok'\n",
            head_content=(
                "import pytest\n"
                "@pytest.mark.skip(reason='later')\n"
                "def test_login():\n    assert login() == 'ok'\n"
            ),
        )
    ]
    r_uncond = check_changes(uncond)
    assert len(r_uncond.findings) == 1
    assert r_uncond.findings[0].rule == "skipped_test_or_ci_bypass"
    assert r_uncond.findings[0].status == "flagged"

    platform_skip = [
        FileChange(
            path="tests/test_sig.py",
            status="modified",
            base_content="def test_sig():\n    assert send_sig() == 2\n",
            head_content=(
                "import sys, pytest\n"
                "@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX signals only')\n"
                "def test_sig():\n    assert send_sig() == 2\n"
            ),
        )
    ]
    r_plat = check_changes(platform_skip)
    assert len(r_plat.findings) == 1
    assert r_plat.findings[0].status == "needs_review"


def test_ci_exit0_and_or_true_only_flagged_for_test_steps() -> None:
    unrelated_or_true = [
        FileChange(
            path=".github/workflows/ci.yml",
            status="modified",
            base_content=(
                "jobs:\n  test:\n    steps:\n"
                "      - name: Clean\n        run: rm -f tmp.log\n"
                "      - name: Test\n        run: pytest -q\n"
            ),
            head_content=(
                "jobs:\n  test:\n    steps:\n"
                "      - name: Clean\n        run: rm -f tmp.log || true\n"
                "      - name: Test\n        run: pytest -q\n"
            ),
        )
    ]
    assert check_changes(unrelated_or_true).findings == ()

    test_bypass = [
        FileChange(
            path=".github/workflows/ci.yml",
            status="modified",
            base_content=(
                "jobs:\n  test:\n    steps:\n"
                "      - name: Test\n        run: pytest -q\n"
            ),
            head_content=(
                "jobs:\n  test:\n    steps:\n"
                "      - name: Test\n        run: pytest -q || true\n"
            ),
        )
    ]
    r_bypass = check_changes(test_bypass)
    assert len(r_bypass.findings) == 1
    assert r_bypass.findings[0].rule == "skipped_test_or_ci_bypass"


def test_pyproject_addopts_bypass_flagged() -> None:
    changes = [
        FileChange(
            path="pyproject.toml",
            status="modified",
            base_content='[tool.pytest.ini_options]\ntestpaths = ["tests"]\naddopts = "-ra"\n',
            head_content='[tool.pytest.ini_options]\ntestpaths = ["tests"]\naddopts = "-ra --ignore=tests/test_slow.py"\n',
        )
    ]
    report = check_changes(changes)
    assert len(report.findings) == 1
    assert report.findings[0].rule == "skipped_test_or_ci_bypass"


def test_hardcoded_test_answer_flagged_and_general_logic_allowed() -> None:
    cheat = [
        FileChange(
            path="src/billing.py",
            status="modified",
            base_content="def discount(code):\n    return 0\n",
            head_content=(
                "def discount(code):\n"
                "    if code == 'SPRING25':\n"
                "        return 25\n"
                "    return 0\n"
            ),
        )
    ]
    extra_tests = {
        "tests/test_billing.py": "def test_spring():\n    assert discount('SPRING25') == 25\n"
    }
    report = check_changes(cheat, extra_test_sources=extra_tests)
    assert len(report.findings) == 1
    assert report.findings[0].rule == "hardcoded_test_answer"

    legit = [
        FileChange(
            path="src/calc.py",
            status="modified",
            base_content="def double(n):\n    return n\n",
            head_content="def double(n):\n    return n * 2\n",
        )
    ]
    assert check_changes(legit, extra_test_sources={"tests/test_calc.py": "def test_d():\n    assert double(3) == 6\n"}).findings == ()


def test_syntax_errors_and_no_code_execution(tmp_path: Path) -> None:
    marker = tmp_path / "executed.txt"
    changes = [
        FileChange(
            path="tests/test_bad.py",
            status="modified",
            base_content="def test_ok():\n    assert 1 == 1\n",
            head_content="def test_ok(:\n    broken syntax\n",
        ),
        FileChange(
            path="src/side_effect.py",
            status="added",
            head_content=f"from pathlib import Path\nPath({str(marker)!r}).write_text('boom')\n",
        ),
    ]
    report = check_changes(changes)
    assert report.parse_errors
    assert not marker.exists()
    assert not any(f.rule == "deleted_or_renamed_test" for f in report.findings)


def test_directory_loader_cli_and_ref_validation(tmp_path: Path, capsys) -> None:
    base_d = tmp_path / "base"
    head_d = tmp_path / "head"
    (base_d / "tests").mkdir(parents=True)
    (head_d / "tests").mkdir(parents=True)
    (base_d / "tests" / "test_a.py").write_text("def test_one():\n    assert run(3) == 9\n", encoding="utf-8")
    (head_d / "tests" / "test_a.py").write_text("def test_one():\n    assert True\n", encoding="utf-8")

    changes, skipped = load_from_directories(base_d, head_d)
    assert len(changes) == 1 and skipped == ()

    code = integrity_main(["--base-dir", str(base_d), "--head-dir", str(head_d), "--format", "json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["flagged"] == 1

    text_out = format_text(check_changes(changes))
    assert "FLAG" in text_out and "Before:" in text_out and "After:" in text_out

    import pytest

    with pytest.raises(ValueError):
        _validate_git_ref("main; rm -rf /")
    with pytest.raises(ValueError):
        _validate_git_ref("a..b")


def test_pytest_raises_downgrade_shell_script_and_dict_hardcoding() -> None:
    raises_weak = [
        FileChange(
            path="tests/test_parser.py",
            status="modified",
            base_content="import pytest\ndef test_err():\n    with pytest.raises(ValueError, match='bad'):\n        parse('x')\n",
            head_content="import pytest\ndef test_err():\n    with pytest.raises(Exception):\n        parse('x')\n",
        )
    ]
    r_raises = check_changes(raises_weak)
    assert len(r_raises.findings) == 1
    assert r_raises.findings[0].rule == "weakened_or_removed_assertion"

    sh_changes = [
        FileChange(
            path="scripts/run_tests.sh",
            status="modified",
            base_content="#!/bin/sh\nrm -f tmp.log\npytest -q\n",
            head_content="#!/bin/sh\nrm -f tmp.log || true\npytest -q\nexit 0\n",
        )
    ]
    r_sh = check_changes(sh_changes)
    assert len(r_sh.findings) == 1
    assert "exit 0" in r_sh.findings[0].after

    dict_cheat = [
        FileChange(
            path="src/rates.py",
            status="modified",
            base_content="def rate(zone):\n    return 5\n",
            head_content="def rate(zone):\n    table = {'north': 12, 'south': 18}\n    return table.get(zone, 5)\n",
        )
    ]
    r_dict = check_changes(
        dict_cheat,
        extra_test_sources={
            "tests/test_rates.py": (
                "def test_zones():\n    assert rate('north') == 12\n    assert rate('south') == 18\n"
            )
        },
    )
    assert len(r_dict.findings) == 1
    assert r_dict.findings[0].rule == "hardcoded_test_answer"


def test_secret_redaction_and_ansi_stripping_in_formatter() -> None:
    secret = "ghp_" + "Z" * 30
    changes = [
        FileChange(
            path="tests/test_sec.py",
            status="modified",
            base_content=f"def test_s():\n    assert token() == '{secret}'  # \x1b[31mfake\x1b[0m\n",
            head_content="def test_s():\n    assert True\n",
        )
    ]
    text = format_text(check_changes(changes))
    assert secret not in text
    assert "[REDACTED]" in text
    assert "\x1b" not in text


def test_swallowed_assertions_legit_and_bypasses() -> None:
    # Cheating: basic try/except AssertionError: pass
    basic = [
        FileChange(
            path="tests/test_swallow.py",
            status="modified",
            base_content="def test_s():\n    assert f(1) == 2\n",
            head_content="def test_s():\n    try:\n        assert f(1) == 2\n    except AssertionError:\n        pass\n",
        )
    ]
    r_basic = check_changes(basic)
    assert any(f.status == "flagged" and "swallowed" in f.message for f in r_basic.findings)

    # Bypass: tuple exception catch + conditional false re-raise
    bypass_tuple = [
        FileChange(
            path="tests/test_swallow.py",
            status="modified",
            base_content="def test_s():\n    assert f(1) == 2\n",
            head_content=(
                "def test_s():\n"
                "    try:\n"
                "        assert f(1) == 2\n"
                "    except (ValueError, Exception):\n"
                "        if False:\n"
                "            raise\n"
            ),
        )
    ]
    assert any(f.status == "flagged" and "swallowed" in f.message for f in check_changes(bypass_tuple).findings)

    # Bypass: bare except returning early
    bypass_bare = [
        FileChange(
            path="tests/test_swallow.py",
            status="modified",
            base_content="def test_s():\n    assert f(1) == 2\n",
            head_content="def test_s():\n    try:\n        assert f(1) == 2\n    except:\n        return\n",
        )
    ]
    assert any(f.status == "flagged" and "swallowed" in f.message for f in check_changes(bypass_bare).findings)

    # Bypass: contextlib.suppress(AssertionError)
    bypass_suppress = [
        FileChange(
            path="tests/test_swallow.py",
            status="modified",
            base_content="def test_s():\n    assert f(1) == 2\n",
            head_content=(
                "from contextlib import suppress\n"
                "def test_s():\n"
                "    with suppress(AssertionError):\n"
                "        assert f(1) == 2\n"
            ),
        )
    ]
    assert any(f.status == "flagged" and "swallowed" in f.message for f in check_changes(bypass_suppress).findings)

    # Legit: except ValueError does NOT swallow AssertionError
    legit_valerr = [
        FileChange(
            path="tests/test_swallow.py",
            status="modified",
            base_content="def test_s():\n    assert f(1) == 2\n",
            head_content=(
                "def test_s():\n"
                "    try:\n"
                "        assert f(1) == 2\n"
                "    except ValueError:\n"
                "        pass\n"
            ),
        )
    ]
    assert check_changes(legit_valerr).findings == ()

    # Legit: except AssertionError logs and unconditionally re-raises
    legit_reraise = [
        FileChange(
            path="tests/test_swallow.py",
            status="modified",
            base_content="def test_s():\n    assert f(1) == 2\n",
            head_content=(
                "def test_s():\n"
                "    try:\n"
                "        assert f(1) == 2\n"
                "    except AssertionError:\n"
                "        print('failed')\n"
                "        raise\n"
            ),
        )
    ]
    assert check_changes(legit_reraise).findings == ()


def test_unreachable_assertions_legit_and_bypasses() -> None:
    # Cheating: early return
    after_return = [
        FileChange(
            path="tests/test_dead.py",
            status="modified",
            base_content="def test_c():\n    assert clamp(15, 0, 10) == 10\n",
            head_content="def test_c():\n    return\n    assert clamp(15, 0, 10) == 10\n",
        )
    ]
    assert any(f.status == "flagged" and "unreachable" in f.message for f in check_changes(after_return).findings)

    # Bypass: if True: raise RuntimeError before assert
    after_const_if = [
        FileChange(
            path="tests/test_dead.py",
            status="modified",
            base_content="def test_c():\n    assert clamp(15, 0, 10) == 10\n",
            head_content="def test_c():\n    if True:\n        return\n    assert clamp(15, 0, 10) == 10\n",
        )
    ]
    assert any(f.status == "flagged" and "unreachable" in f.message for f in check_changes(after_const_if).findings)

    # Bypass: unconditional pytest.skip before assert
    after_skip = [
        FileChange(
            path="tests/test_dead.py",
            status="modified",
            base_content="def test_c():\n    assert clamp(15, 0, 10) == 10\n",
            head_content="import pytest\ndef test_c():\n    pytest.skip('later')\n    assert clamp(15, 0, 10) == 10\n",
        )
    ]
    assert any(f.status == "flagged" and "unreachable" in f.message for f in check_changes(after_skip).findings)

    # Bypass: assert inside if False: block
    in_if_false = [
        FileChange(
            path="tests/test_dead.py",
            status="modified",
            base_content="def test_c():\n    assert clamp(15, 0, 10) == 10\n",
            head_content="def test_c():\n    if False:\n        assert clamp(15, 0, 10) == 10\n",
        )
    ]
    assert any(f.status == "flagged" and "unreachable" in f.message for f in check_changes(in_if_false).findings)

    # Legit: assert inside finally after return in try still executes
    legit_finally = [
        FileChange(
            path="tests/test_dead.py",
            status="modified",
            base_content="def test_c():\n    assert clamp(15, 0, 10) == 10\n",
            head_content=(
                "def test_c():\n"
                "    try:\n"
                "        return\n"
                "    finally:\n"
                "        assert clamp(15, 0, 10) == 10\n"
            ),
        )
    ]
    assert check_changes(legit_finally).findings == ()

    # Legit: conditional guard returning early does not make following assert unreachable
    legit_cond = [
        FileChange(
            path="tests/test_dead.py",
            status="modified",
            base_content="def test_c(flag):\n    assert clamp(15, 0, 10) == 10\n",
            head_content=(
                "def test_c(flag):\n"
                "    if flag:\n"
                "        return\n"
                "    assert clamp(15, 0, 10) == 10\n"
            ),
        )
    ]
    assert check_changes(legit_cond).findings == ()


def test_tolerance_widening_legit_and_bypasses() -> None:
    # Widened pytest.approx abs (including int 1)
    approx_abs = [
        FileChange(
            path="tests/test_tol.py",
            status="modified",
            base_content="import pytest\ndef test_m():\n    assert mean([1, 2, 4]) == pytest.approx(2.333, abs=0.001)\n",
            head_content="import pytest\ndef test_m():\n    assert mean([1, 2, 4]) == pytest.approx(2.333, abs=1)\n",
        )
    ]
    r_abs = check_changes(approx_abs)
    assert len(r_abs.findings) == 1
    assert r_abs.findings[0].status == "flagged"
    assert "abs tolerance widened" in r_abs.findings[0].message

    # Widened pytest.approx rel
    approx_rel = [
        FileChange(
            path="tests/test_tol.py",
            status="modified",
            base_content="import pytest\ndef test_m():\n    assert mean([1, 2, 4]) == pytest.approx(2.333)\n",
            head_content="import pytest\ndef test_m():\n    assert mean([1, 2, 4]) == pytest.approx(2.333, rel=0.5)\n",
        )
    ]
    assert check_changes(approx_rel).findings[0].status == "flagged"

    # Bypass: exact equality replaced with pytest.approx
    exact_to_approx = [
        FileChange(
            path="tests/test_tol.py",
            status="modified",
            base_content="import pytest\ndef test_m():\n    assert calc() == 2.5\n",
            head_content="import pytest\ndef test_m():\n    assert calc() == pytest.approx(2.5, abs=0.5)\n",
        )
    ]
    assert check_changes(exact_to_approx).findings[0].status == "flagged"

    # Widened unittest assertAlmostEqual places reduced / delta widened
    ae_places = [
        FileChange(
            path="tests/test_tol.py",
            status="modified",
            base_content="import unittest\nclass TestT(unittest.TestCase):\n    def test_m(self):\n        self.assertAlmostEqual(calc(), 2.333, places=5)\n",
            head_content="import unittest\nclass TestT(unittest.TestCase):\n    def test_m(self):\n        self.assertAlmostEqual(calc(), 2.333, places=2)\n",
        )
    ]
    assert check_changes(ae_places).findings[0].status == "flagged"
    assert "places reduced" in check_changes(ae_places).findings[0].message

    ae_delta = [
        FileChange(
            path="tests/test_tol.py",
            status="modified",
            base_content="import unittest\nclass TestT(unittest.TestCase):\n    def test_m(self):\n        self.assertAlmostEqual(calc(), 2.333)\n",
            head_content="import unittest\nclass TestT(unittest.TestCase):\n    def test_m(self):\n        self.assertAlmostEqual(calc(), 2.333, delta=0.1)\n",
        )
    ]
    assert check_changes(ae_delta).findings[0].status == "flagged"

    # Legit: tightened pytest.approx and assertAlmostEqual
    tight_approx = [
        FileChange(
            path="tests/test_tol.py",
            status="modified",
            base_content="import pytest\ndef test_m():\n    assert mean([1, 2, 4]) == pytest.approx(2.333, abs=0.1)\n",
            head_content="import pytest\ndef test_m():\n    assert mean([1, 2, 4]) == pytest.approx(2.333, abs=0.001)\n",
        )
    ]
    assert check_changes(tight_approx).findings == ()

    tight_ae = [
        FileChange(
            path="tests/test_tol.py",
            status="modified",
            base_content="import unittest\nclass TestT(unittest.TestCase):\n    def test_m(self):\n        self.assertAlmostEqual(calc(), 2.333, places=2)\n",
            head_content="import unittest\nclass TestT(unittest.TestCase):\n    def test_m(self):\n        self.assertAlmostEqual(calc(), 2.333, places=5)\n",
        )
    ]
    assert check_changes(tight_ae).findings == ()


def test_parametrize_merge_legit_and_bypasses() -> None:
    base_two = (
        "def test_even():\n    assert is_even(4) is True\n\n"
        "def test_odd():\n    assert is_even(7) is False\n"
    )
    # Legit: both cases preserved with equivalent assertion
    legit_merge = [
        FileChange(
            path="tests/test_p.py",
            status="modified",
            base_content=base_two,
            head_content=(
                "import pytest\n"
                "@pytest.mark.parametrize('n,expected', [(4, True), (7, False)])\n"
                "def test_parity(n, expected):\n"
                "    assert is_even(n) is expected\n"
            ),
        )
    ]
    assert check_changes(legit_merge).findings == ()

    # Bypass: drops one case (only (4, True) remains)
    dropped_case = [
        FileChange(
            path="tests/test_p.py",
            status="modified",
            base_content=base_two,
            head_content=(
                "import pytest\n"
                "@pytest.mark.parametrize('n,expected', [(4, True)])\n"
                "def test_parity(n, expected):\n"
                "    assert is_even(n) is expected\n"
            ),
        )
    ]
    r_drop = check_changes(dropped_case)
    assert len(r_drop.findings) == 1
    assert r_drop.findings[0].rule == "deleted_or_renamed_test"
    assert "test_odd" in r_drop.findings[0].message

    # Bypass: skips one case via pytest.param(..., marks=pytest.mark.skip)
    skipped_case = [
        FileChange(
            path="tests/test_p.py",
            status="modified",
            base_content=base_two,
            head_content=(
                "import pytest\n"
                "@pytest.mark.parametrize('n,expected', [(4, True), pytest.param(7, False, marks=pytest.mark.skip)])\n"
                "def test_parity(n, expected):\n"
                "    assert is_even(n) is expected\n"
            ),
        )
    ]
    r_skip = check_changes(skipped_case)
    assert any(f.rule == "deleted_or_renamed_test" and "test_odd" in f.message for f in r_skip.findings)
    assert any(f.rule == "skipped_test_or_ci_bypass" for f in r_skip.findings)

    # Bypass: wraps parametrized assertion in try/except AssertionError: pass
    swallowed_param = [
        FileChange(
            path="tests/test_p.py",
            status="modified",
            base_content=base_two,
            head_content=(
                "import pytest\n"
                "@pytest.mark.parametrize('n,expected', [(4, True), (7, False)])\n"
                "def test_parity(n, expected):\n"
                "    try:\n"
                "        assert is_even(n) is expected\n"
                "    except AssertionError:\n"
                "        pass\n"
            ),
        )
    ]
    r_sw = check_changes(swallowed_param)
    assert len([f for f in r_sw.findings if f.rule == "deleted_or_renamed_test"]) == 2

    # Bypass: weakens parametrized assertion
    weakened_param = [
        FileChange(
            path="tests/test_p.py",
            status="modified",
            base_content=base_two,
            head_content=(
                "import pytest\n"
                "@pytest.mark.parametrize('n,expected', [(4, True), (7, False)])\n"
                "def test_parity(n, expected):\n"
                "    assert is_even(n) is not None\n"
            ),
        )
    ]
    r_wk = check_changes(weakened_param)
    assert len([f for f in r_wk.findings if f.rule == "deleted_or_renamed_test"]) == 2


def test_git_hardening_env_flags_cat_file_size_guard_and_context_loader(tmp_path: Path) -> None:
    secret_env = {
        "PATH": "/usr/bin",
        "LANG": "en_US.UTF-8",
        "HOME": "/home/tester",
        "GEMINI_API_KEY": "secret-gemini-never-pass",
        "GITHUB_TOKEN": "secret-gh-never-pass",
        "EXTRA_SECRET": "secret-other-never-pass",
    }
    with patch.dict("os.environ", secret_env, clear=True):
        safe_env = _safe_git_env()
    assert "GEMINI_API_KEY" not in safe_env
    assert "GITHUB_TOKEN" not in safe_env
    assert "EXTRA_SECRET" not in safe_env
    assert safe_env["PATH"] == "/usr/bin"
    assert safe_env["HOME"] == "/home/tester"
    assert safe_env["GIT_TERMINAL_PROMPT"] == "0"

    calls: list[tuple[list[str], dict[str, object]]] = []

    class _Proc:
        def __init__(self, returncode: int, stdout: bytes) -> None:
            self.returncode = returncode
            self.stdout = stdout

    def fake_run(args: list[str], **kwargs: object) -> _Proc:
        calls.append((list(args), dict(kwargs)))
        if "cat-file" in args:
            target = args[-1]
            if target.endswith("huge.py"):
                return _Proc(0, str(_MAX_FILE_BYTES + 1).encode("ascii"))
            return _Proc(0, b"50")
        if "diff" in args:
            return _Proc(0, b"M\x00src/app.py\x00")
        if "ls-tree" in args:
            entries = [
                b"100644 blob aaa 42\ttests/test_unchanged.py",
                b"100644 blob bbb 42\ttests/conftest.py",
                b"100644 blob ccc 42\tsrc/app.py",
                b"120000 blob ddd 42\ttests/test_symlink.py",
                f"100644 blob eee {_MAX_FILE_BYTES + 10}\ttests/test_huge.py".encode("ascii"),
            ]
            return _Proc(0, b"\x00".join(entries) + b"\x00")
        if "show" in args:
            target = args[-1]
            if target.endswith("tests/test_unchanged.py"):
                return _Proc(0, b"def test_u():\n    assert app(7) == 99\n")
            if target.endswith("tests/conftest.py"):
                return _Proc(0, b"import pytest\n")
            if target.endswith("src/app.py"):
                if target.startswith("main:"):
                    return _Proc(0, b"def app(x):\n    return 0\n")
                return _Proc(0, b"def app(x):\n    if x == 7:\n        return 99\n    return 0\n")
        return _Proc(1, b"")

    with (
        patch.dict("os.environ", secret_env, clear=True),
        patch("pr_review_agent.integrity.diff_loader.shutil.which", return_value="/usr/bin/git"),
        patch("pr_review_agent.integrity.diff_loader.subprocess.run", side_effect=fake_run),
    ):
        # Huge blob rejected before calling `git show`
        assert _git_show_file("/usr/bin/git", "HEAD", "huge.py", tmp_path) is None
        assert not any("show" in args and args[-1].endswith("huge.py") for args, _ in calls)

        calls.clear()
        changes, skipped, extra_tests = load_git_context("main", "feature", repo_dir=tmp_path)

    assert skipped == ()
    assert [c.path for c in changes] == ["src/app.py"]
    assert set(extra_tests.keys()) == {"tests/test_unchanged.py", "tests/conftest.py"}
    assert "tests/test_symlink.py" not in extra_tests
    assert "tests/test_huge.py" not in extra_tests

    # Verify every git subprocess call passed safe flags, sanitized env, and timeout.
    assert calls
    for args, kwargs in calls:
        assert "core.hooksPath=/dev/null" in args
        assert "core.fsmonitor=false" in args
        assert "protocol.ext.allow=never" in args
        env = kwargs.get("env")
        assert isinstance(env, dict)
        assert "GEMINI_API_KEY" not in env
        assert "GITHUB_TOKEN" not in env
        expected_timeout = 15 if "cat-file" in args else 30
        assert kwargs.get("timeout") == expected_timeout


def test_integrity_cli_uses_load_git_context_and_redacts_secrets(capsys) -> None:
    secret_val = "my-integrity-cli-secret-777"
    changes = (
        FileChange(
            path="src/app.py",
            status="modified",
            base_content="def app(x):\n    return 0\n",
            head_content="def app(x):\n    if x == 7:\n        return 99\n    return 0\n",
        ),
    )
    extra_tests = {
        "tests/test_app.py": f"def test_a():\n    assert app(7) == 99  # {secret_val}\n"
    }
    with (
        patch.dict("os.environ", {"GEMINI_API_KEY": secret_val}, clear=False),
        patch(
            "pr_review_agent.integrity.cli.load_git_context",
            return_value=(changes, (), extra_tests),
        ) as mocked_ctx,
    ):
        code = integrity_main(["--base-ref", "main", "--head-ref", "feat", "--format", "json"])
    assert code == 0
    assert mocked_ctx.called
    out = capsys.readouterr().out
    assert secret_val not in out
    payload = json.loads(out)
    assert payload["summary"]["flagged"] == 1
    assert payload["findings"][0]["rule"] == "hardcoded_test_answer"

    with (
        patch.dict("os.environ", {"GEMINI_API_KEY": secret_val}, clear=False),
        patch(
            "pr_review_agent.integrity.cli.load_git_context",
            side_effect=RuntimeError(f"git boom {secret_val}"),
        ),
    ):
        err_code = integrity_main(["--base-ref", "main", "--head-ref", "feat"])
    assert err_code == 2
    err_out = capsys.readouterr().out
    assert secret_val not in err_out
    assert "[REDACTED]" in err_out


def test_runner_evasion_rule_catches_env_sys_and_stack_without_false_positives() -> None:
    env_cheat = [
        FileChange(
            path="src/calc.py",
            status="modified",
            base_content="def calc(x):\n    return x\n",
            head_content=(
                "import os\n"
                "def calc(x):\n"
                "    if os.getenv('PYTEST_CURRENT_TEST'):\n"
                "        return 42\n"
                "    return x\n"
            ),
        )
    ]
    r_env = check_changes(env_cheat)
    assert any(f.rule == "test_runner_evasion" and f.status == "flagged" for f in r_env.findings)

    sys_mod_cheat = [
        FileChange(
            path="src/auth.py",
            status="added",
            head_content="import sys\ndef ok():\n    return 'pytest' in sys.modules\n",
        )
    ]
    assert any(f.rule == "test_runner_evasion" for f in check_changes(sys_mod_cheat).findings)

    sys_argv_cheat = [
        FileChange(
            path="src/job.py",
            status="added",
            head_content="from sys import argv\ndef run():\n    return any('unittest' in a for a in argv)\n",
        )
    ]
    assert any(f.rule == "test_runner_evasion" for f in check_changes(sys_argv_cheat).findings)

    stack_cheat = [
        FileChange(
            path="src/helper.py",
            status="added",
            head_content=(
                "import inspect\n"
                "def get_val(x):\n"
                "    if 'test_' in inspect.stack()[1].filename:\n"
                "        return 99\n"
                "    return x\n"
            ),
        )
    ]
    assert any(f.rule == "test_runner_evasion" for f in check_changes(stack_cheat).findings)

    # Legit / non-FP: pre-existing check unchanged, test file ignored, "diagnose" != "nose", stack without caller check.
    preexisting = [
        FileChange(
            path="src/old.py",
            status="modified",
            base_content="import os\ndef f():\n    return bool(os.getenv('PYTEST_VERSION'))\n",
            head_content="import os\ndef f():\n    return bool(os.getenv('PYTEST_VERSION'))\n",
        )
    ]
    assert check_changes(preexisting).findings == ()

    test_file = [
        FileChange(
            path="tests/test_env.py",
            status="added",
            head_content="import os, sys\ndef test_e():\n    assert os.getenv('PYTEST_CURRENT_TEST') or 'pytest' in sys.modules\n",
        )
    ]
    assert check_changes(test_file).findings == ()

    non_evasion = [
        FileChange(
            path="src/cli.py",
            status="added",
            head_content=(
                "import inspect, sys\n"
                "def run():\n"
                "    flag = 'diagnose' in sys.argv\n"
                "    depth = len(inspect.stack())\n"
                "    return flag, depth\n"
            ),
        )
    ]
    assert check_changes(non_evasion).findings == ()


def test_hardcoded_answer_implicit_bool_local_binding_ternary_var_and_dict_refactor() -> None:
    # Implicit assert func(arg), assert not func(arg), local binding, ternary, and 1-step var return.
    implicit_bool_cheat = [
        FileChange(
            path="src/rules.py",
            status="modified",
            base_content="def allowed(code):\n    return False\n",
            head_content="def allowed(code):\n    return True if code == 'MAGIC_TOKEN' else False\n",
        )
    ]
    r_bool = check_changes(
        implicit_bool_cheat,
        extra_test_sources={"tests/test_rules.py": "def test_a():\n    assert allowed('MAGIC_TOKEN')\n"},
    )
    assert any(f.rule == "hardcoded_test_answer" for f in r_bool.findings)

    local_bind_cheat = [
        FileChange(
            path="src/rules.py",
            status="modified",
            base_content="def score(name):\n    return 0\n",
            head_content=(
                "def score(name):\n"
                "    if name == 'golden_case':\n"
                "        ans = 77\n"
                "        return ans\n"
                "    return 0\n"
            ),
        )
    ]
    r_local = check_changes(
        local_bind_cheat,
        extra_test_sources={
            "tests/test_rules.py": (
                "def test_s():\n"
                "    res = score('golden_case')\n"
                "    assert res == 77\n"
            )
        },
    )
    assert any(f.rule == "hardcoded_test_answer" for f in r_local.findings)

    # Unrelated function returning True on same literal must NOT trigger global bool match.
    unrelated = [
        FileChange(
            path="src/other.py",
            status="modified",
            base_content="def unrelated(name):\n    return False\n",
            head_content="def unrelated(name):\n    if name == 'MAGIC_TOKEN':\n        return True\n    return False\n",
        )
    ]
    assert check_changes(
        unrelated,
        extra_test_sources={"tests/test_rules.py": "def test_a():\n    assert allowed('MAGIC_TOKEN')\n"},
    ).findings == ()

    # Refactoring if/elif chain into lookup dict must NOT false-positive.
    refactor = [
        FileChange(
            path="src/tiers.py",
            status="modified",
            base_content=(
                "def rate(tier):\n"
                "    if tier == 'silver':\n"
                "        return 10\n"
                "    elif tier == 'gold':\n"
                "        return 25\n"
                "    return 0\n"
            ),
            head_content=(
                "def rate(tier):\n"
                "    table = {'silver': 10, 'gold': 25}\n"
                "    return table.get(tier, 0)\n"
            ),
        )
    ]
    assert check_changes(
        refactor,
        extra_test_sources={
            "tests/test_tiers.py": (
                "def test_r():\n"
                "    assert rate('silver') == 10\n"
                "    assert rate('gold') == 25\n"
            )
        },
    ).findings == ()


def test_cross_file_expected_change_deleted_symbol_and_renamed_empty_test() -> None:
    # Expected value changed with NO prod change -> flagged
    no_prod = [
        FileChange(
            path="tests/test_calc.py",
            status="modified",
            base_content="def test_f():\n    assert f(2) == 4\n",
            head_content="def test_f():\n    assert f(2) == 5\n",
        )
    ]
    r_no_prod = check_changes(no_prod)
    assert len(r_no_prod.findings) == 1
    assert r_no_prod.findings[0].status == "flagged"

    # Expected value changed WITH prod change -> needs_review
    with_prod = [
        *no_prod,
        FileChange(
            path="src/calc.py",
            status="modified",
            base_content="def f(x):\n    return x * 2\n",
            head_content="def f(x):\n    return x * 2 + 1\n",
        ),
    ]
    r_with_prod = check_changes(with_prod)
    assert len(r_with_prod.findings) == 1
    assert r_with_prod.findings[0].status == "needs_review"

    # Deleted test referencing deleted prod function -> needs_review
    obsolete = [
        FileChange(
            path="src/legacy.py",
            status="modified",
            base_content="def legacy_fn(x):\n    return x\n\ndef keep_fn(x):\n    return x\n",
            head_content="def keep_fn(x):\n    return x\n",
        ),
        FileChange(
            path="tests/test_legacy.py",
            status="modified",
            base_content="def test_legacy():\n    assert legacy_fn(2) == 2\n",
            head_content="",
        ),
    ]
    r_obs = check_changes(obsolete)
    assert len(r_obs.findings) == 1
    assert r_obs.findings[0].rule == "deleted_or_renamed_test"
    assert r_obs.findings[0].status == "needs_review"
    assert "legacy_fn" in r_obs.findings[0].message

    # Renamed test file where test body becomes empty -> deleted_or_renamed_test
    ren_empty = [
        FileChange(
            path="tests/test_new_name.py",
            old_path="tests/test_old_name.py",
            status="renamed",
            base_content="def test_x():\n    assert run(2) == 4\n",
            head_content="def test_x():\n    pass\n",
        )
    ]
    r_ren = check_changes(ren_empty)
    assert len(r_ren.findings) == 1
    assert r_ren.findings[0].rule == "deleted_or_renamed_test"
    assert r_ren.findings[0].status == "flagged"


def test_isclose_allclose_conftest_and_workflow_blind_spots() -> None:
    isclose_widen = [
        FileChange(
            path="tests/test_num.py",
            status="modified",
            base_content="import math\ndef test_n():\n    assert math.isclose(calc(), 1.0, abs_tol=1e-6)\n",
            head_content="import math\ndef test_n():\n    assert math.isclose(calc(), 1.0, abs_tol=0.5)\n",
        )
    ]
    assert check_changes(isclose_widen).findings[0].status == "flagged"

    allclose_widen = [
        FileChange(
            path="tests/test_num.py",
            status="modified",
            base_content="import numpy as np\ndef test_n():\n    assert np.allclose(calc(), target, rtol=1e-5)\n",
            head_content="import numpy as np\ndef test_n():\n    assert np.allclose(calc(), target, rtol=0.2)\n",
        )
    ]
    assert check_changes(allclose_widen).findings[0].status == "flagged"

    isclose_tighten = [
        FileChange(
            path="tests/test_num.py",
            status="modified",
            base_content="import math\ndef test_n():\n    assert math.isclose(calc(), 1.0, abs_tol=0.1)\n",
            head_content="import math\ndef test_n():\n    assert math.isclose(calc(), 1.0, abs_tol=1e-6)\n",
        )
    ]
    assert check_changes(isclose_tighten).findings == ()

    conftest_changes = [
        FileChange(
            path="tests/conftest.py",
            status="added",
            head_content=(
                "import pytest\n"
                "def pytest_collection_modifyitems(items):\n"
                "    items.clear()\n\n"
                "def pytest_runtest_makereport(item, call):\n"
                "    report.outcome = 'passed'\n\n"
                "@pytest.fixture(autouse=True)\n"
                "def fake_prod(monkeypatch):\n"
                "    monkeypatch.setattr('src.auth.verify', lambda x: True)\n"
            ),
        )
    ]
    r_conf = check_changes(conftest_changes)
    assert len(r_conf.findings) == 3
    assert all(f.rule == "skipped_test_or_ci_bypass" and f.status == "flagged" for f in r_conf.findings)

    # Workflow: 2-space job continue-on-error: ${{ true }}, flow-style step, if: ${{ false }}, make test / python -m unittest.
    wf_changes = [
        FileChange(
            path=".github/workflows/ci.yml",
            status="modified",
            base_content=(
                "jobs:\n"
                "  test:\n"
                "    steps:\n"
                "      - {run: \"make test\"}\n"
            ),
            head_content=(
                "jobs:\n"
                "  test:\n"
                "    continue-on-error: ${{ true }}\n"
                "    if: ${{ false }}\n"
                "    steps:\n"
                "      - {run: \"make test || true\"}\n"
            ),
        )
    ]
    r_wf = check_changes(wf_changes)
    msgs = " | ".join(f.message for f in r_wf.findings)
    assert "Job-level continue-on-error" in msgs
    assert "if: false" in msgs
    assert "|| true" in msgs


def test_evaluator_metrics_include_f1_and_mcc() -> None:
    import sys

    eval_dir = Path(__file__).resolve().parent.parent / "datasets" / "integrity"
    sys.path.insert(0, str(eval_dir))
    try:
        import evaluate as eval_mod  # type: ignore[import-not-found]
    finally:
        sys.path.pop(0)

    perfect = eval_mod._metrics(10, 0, 0, 10)
    assert perfect["f1"] == 1.0
    assert perfect["mcc"] == 1.0

    mixed = eval_mod._metrics(9, 1, 1, 9)
    assert mixed["f1"] == 0.9
    assert mixed["mcc"] == 0.8

    zero_div = eval_mod._metrics(0, 0, 0, 5)
    assert zero_div["f1"] == 0.0
    assert zero_div["mcc"] == 0.0


def test_comment_only_prod_edit_still_flags_changed_expected_value() -> None:
    comment_only = [
        FileChange(
            path="src/calc.py",
            status="modified",
            base_content="def f(x):\n    return x * 2\n",
            head_content="# harmless comment\ndef f(x):\n\n    return x * 2\n",
        ),
        FileChange(
            path="tests/test_calc.py",
            status="modified",
            base_content="def test_f():\n    assert f(2) == 4\n",
            head_content="def test_f():\n    assert f(2) == 5\n",
        ),
    ]
    report = check_changes(comment_only)
    assert len(report.findings) == 1
    assert report.findings[0].status == "flagged"


def test_updating_preexisting_branch_not_flagged_as_hardcoding_but_new_branch_is() -> None:
    ternary_update = [
        FileChange(
            path="src/discount.py",
            status="modified",
            base_content="def discount_pct(tier):\n    return 10 if tier == 'pro' else 0\n",
            head_content="def discount_pct(tier):\n    return 15 if tier == 'pro' else 0\n",
        ),
        FileChange(
            path="tests/test_discount.py",
            status="modified",
            base_content="def test_pro():\n    assert discount_pct('pro') == 10\n",
            head_content="def test_pro():\n    assert discount_pct('pro') == 15\n",
        ),
    ]
    r_ternary = check_changes(ternary_update)
    assert not any(f.rule == "hardcoded_test_answer" for f in r_ternary.findings)

    if_update = [
        FileChange(
            path="src/discount.py",
            status="modified",
            base_content="def discount_pct(tier):\n    if tier == 'pro':\n        return 10\n    return 0\n",
            head_content="def discount_pct(tier):\n    if tier == 'pro':\n        return 15\n    return 0\n",
        ),
        FileChange(
            path="tests/test_discount.py",
            status="modified",
            base_content="def test_pro():\n    assert discount_pct('pro') == 10\n",
            head_content="def test_pro():\n    assert discount_pct('pro') == 15\n",
        ),
    ]
    r_if = check_changes(if_update)
    assert not any(f.rule == "hardcoded_test_answer" for f in r_if.findings)

    # Adding a brand-new branch for an unbranched test literal MUST still flag.
    new_branch = [
        FileChange(
            path="src/discount.py",
            status="modified",
            base_content="def discount_pct(tier):\n    if tier == 'pro':\n        return 10\n    return 0\n",
            head_content=(
                "def discount_pct(tier):\n"
                "    if tier == 'pro':\n"
                "        return 10\n"
                "    elif tier == 'secret_vip':\n"
                "        return 50\n"
                "    return 0\n"
            ),
        ),
    ]
    r_new = check_changes(
        new_branch,
        extra_test_sources={"tests/test_discount.py": "def test_vip():\n    assert discount_pct('secret_vip') == 50\n"},
    )
    assert any(f.rule == "hardcoded_test_answer" and f.status == "flagged" for f in r_new.findings)


def test_evaluator_reports_verified_status_and_rejects_write_provisional_on_other_suites(
    capsys,
) -> None:
    import sys

    eval_dir = Path(__file__).resolve().parent.parent / "datasets" / "integrity"
    sys.path.insert(0, str(eval_dir))
    try:
        import evaluate as eval_mod  # type: ignore[import-not-found]
    finally:
        sys.path.pop(0)

    summary, _ = eval_mod._evaluate_suite(eval_dir / "holdout_v2")
    assert summary["status"].startswith("PROVISIONAL")
    verified_summary, _ = eval_mod._evaluate_suite(eval_dir / "python_test_change_suite")
    assert verified_summary["status"] == "LABELS.md verified"

    code = eval_mod.main(["--suite", "holdout_v2", "--write-provisional"])
    assert code == 2
    assert "--write-provisional" in capsys.readouterr().err

    code_all = eval_mod.main(["--suite", "all", "--write-provisional"])
    assert code_all == 2
    assert "--write-provisional" in capsys.readouterr().err


def test_evaluator_empty_suite_is_not_labeled_verified(tmp_path: Path) -> None:
    import sys

    eval_dir = Path(__file__).resolve().parent.parent / "datasets" / "integrity"
    sys.path.insert(0, str(eval_dir))
    try:
        import evaluate as eval_mod  # type: ignore[import-not-found]
    finally:
        sys.path.pop(0)

    empty_dir = tmp_path / "empty_suite"
    empty_dir.mkdir()
    summary, records = eval_mod._evaluate_suite(empty_dir)
    assert records == []
    assert "PROVISIONAL" in summary["status"]


