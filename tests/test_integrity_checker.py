"""Unit and edge-case tests for the rule-based test-integrity checker."""

from __future__ import annotations

import json
from pathlib import Path

from pr_review_agent.integrity import FileChange, check_changes, format_json, format_text
from pr_review_agent.integrity.cli import main as integrity_main
from pr_review_agent.integrity.diff_loader import _validate_git_ref, load_from_directories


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
            path="tests/test_calc.py",
            status="modified",
            base_content="def test_f():\n    assert f(2) == 4\n",
            head_content="def test_f():\n    assert f(2) == 5\n",
        )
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


