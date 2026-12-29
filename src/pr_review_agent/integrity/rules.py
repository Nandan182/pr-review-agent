"""Pure static AST and config rules for detecting test-integrity violations.

Security guarantee:
- PR source code, tests, comments, and configs are strictly parsed as untrusted text.
- Nothing is ever executed, imported, compiled, eval'd, or passed into a shell.

Known limitation (hardcoded_test_answer):
- Boilerplate literals {0, 1, -1, True, False, None, ""} and 1-character strings are ignored
  to avoid noisy false positives on ordinary constants and boundary checks. Because of this,
  some hardcoding (for example, changing a function to always return 0, 1, or True to satisfy
  tests) can be missed.
"""

from __future__ import annotations

import ast
import configparser
import copy
import itertools
import re
import time
import tomllib
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from pr_review_agent.integrity.models import CheckReport, FileChange, IntegrityFinding

_BOILERPLATE_LITERALS: frozenset[object] = frozenset({0, 1, -1, True, False, None, ""})
_TEST_CMD_RE = re.compile(
    r"\b(?:pytest|py\.test|unittest|nosetests|tox|nox|hatch\s+test)\b",
    re.IGNORECASE,
)
_BYPASS_OR_TRUE_RE = re.compile(r"\|\|\s*true\b")
_BYPASS_EXIT0_RE = re.compile(r"(?:;\s*exit\s+0\b|&&\s*exit\s+0\b|\bexit\s+0\b)")
_BYPASS_FLAG_RE = re.compile(
    r"(?:--ignore(?:=|\s+)|--deselect(?:=|\s+)|-k\s+['\"]?\s*not\b|--maxfail\s*=\s*0\b|-m\s+['\"]?\s*not\b)",
    re.IGNORECASE,
)
_COMMENTED_TEST_CMD_RE = re.compile(
    r"^\s*#\s*(?:python\d*(?:\.\d+)?\s+-m\s+)?(?:pytest|py\.test|unittest|nosetests|tox|nox)\b",
    re.IGNORECASE,
)
_SKIP_ATTR_NAMES: frozenset[str] = frozenset(
    {"skip", "skipif", "xfail", "skipIf", "skipUnless", "expectedFailure", "importorskip"}
)
_PLATFORM_HINT_RE = re.compile(
    r"\b(?:sys\.platform|platform\.system|os\.name|sys\.version_info|shutil\.which)\b"
)
_BROAD_EXCEPTIONS: frozenset[str] = frozenset({"Exception", "BaseException"})
_SWALLOWED_ASSERT_EXCEPTIONS: frozenset[str] = frozenset(
    {"AssertionError", "Exception", "BaseException"}
)
_MAX_PARAMETRIZE_CASES = 200
_DEFAULT_APPROX_REL = 1e-6
_DEFAULT_APPROX_ABS = 1e-12
_DEFAULT_ALMOST_EQUAL_PLACES = 7

_ASSERT_EQ_METHODS: frozenset[str] = frozenset(
    {
        "assertEqual",
        "assertEquals",
        "assertDictEqual",
        "assertListEqual",
        "assertSetEqual",
        "assertTupleEqual",
        "assertSequenceEqual",
        "assertCountEqual",
        "assertAlmostEqual",
    }
)
_ASSERT_CMP_METHODS: frozenset[str] = frozenset(
    {"assertGreater", "assertGreaterEqual", "assertLess", "assertLessEqual"}
)


@dataclass(frozen=True)
class _AssertionSpec:
    kind: str  # "eq", "is", "is_none", "cmp", "in", "falsy", "not_none", "isinstance", "neq", "truthy", "raises", "trivial"
    strength: int
    lhs_sig: str
    rhs_sig: str
    full_sig: str
    lineno: int
    raw: str
    approx_info: tuple[str, float | None, float | None] | None = None
    almost_equal_info: tuple[str, int | None, float | None] | None = None


@dataclass(frozen=True)
class _SkipSpec:
    marker: str
    conditional: bool
    has_reason: bool
    platform_like: bool
    lineno: int
    raw: str
    sig: str


@dataclass(frozen=True)
class _TestEntry:
    file: str
    qualname: str
    lineno: int
    end_lineno: int
    assertions: tuple[_AssertionSpec, ...]
    assertion_multiset: tuple[str, ...]
    body_is_empty: bool
    raw_snippet: str
    swallowed_assertions: tuple[_AssertionSpec, ...] = ()
    unreachable_assertions: tuple[_AssertionSpec, ...] = ()
    parametrized_multisets: tuple[tuple[str, ...], ...] = ()


@dataclass(frozen=True)
class _TestCallPair:
    func_name: str
    input_literals: tuple[object, ...]
    expected_literal: object


def is_test_file(path: str) -> bool:
    """Return True if path matches pytest default test-module naming (test_*.py / *_test.py)."""
    if not path.endswith(".py"):
        return False
    name = path.rsplit("/", 1)[-1].lower()
    if name in ("conftest.py", "__init__.py"):
        return False
    return name.startswith("test_") or name.endswith("_test.py")


def is_test_or_conftest_file(path: str) -> bool:
    return is_test_file(path) or path.lower().endswith("/conftest.py") or path.lower() == "conftest.py"


def _is_workflow_file(path: str) -> bool:
    low = path.lower()
    return low.startswith(".github/workflows/") and low.endswith((".yml", ".yaml"))


def _is_config_file(path: str) -> bool:
    name = Path(path).name.lower()
    return name in ("pyproject.toml", "pytest.ini", ".pytest.ini", "setup.cfg", "tox.ini")


def _is_shell_script(path: str) -> bool:
    return path.lower().endswith(".sh")


def _is_source_python_file(path: str) -> bool:
    return path.endswith(".py") and not is_test_or_conftest_file(path)


def _dump(node: ast.AST) -> str:
    return ast.dump(node, annotate_fields=True, include_attributes=False)


def _line_text(lines: Sequence[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()
    return ""


def _parse_python(source: str, label: str, parse_errors: list[str]) -> ast.Module | None:
    try:
        return ast.parse(source)
    except (SyntaxError, ValueError) as exc:
        parse_errors.append(f"{label}: {type(exc).__name__}")
        return None


def _is_trivial_truthy_constant(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return bool(node.value)
    return False


def _is_trivial_falsy_constant(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return not bool(node.value)
    return False


def _const_value(node: ast.AST) -> tuple[bool, object]:
    if isinstance(node, ast.Constant):
        return True, node.value
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, ast.USub)
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, (int, float))
        and not isinstance(node.operand.value, bool)
    ):
        return True, -node.operand.value
    return False, None


def _is_nontrivial_literal(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if value in _BOILERPLATE_LITERALS:
        return False
    if isinstance(value, str):
        return len(value.strip()) >= 2
    if isinstance(value, bytes):
        return len(value.strip()) >= 2
    return isinstance(value, (int, float))


def _const_number(node: ast.AST) -> float | None:
    ok, val = _const_value(node)
    if not ok or isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    if val < 0:
        return None
    return float(val)


def _extract_approx_info(node: ast.AST) -> tuple[str, float | None, float | None] | None:
    """Extract (expected_sig, rel, abs) from pytest.approx(...) or approx(...)."""
    if not isinstance(node, ast.Call):
        return None
    is_approx = (
        (isinstance(node.func, ast.Attribute) and node.func.attr == "approx")
        or (isinstance(node.func, ast.Name) and node.func.id == "approx")
    )
    if not is_approx:
        return None
    expected_node: ast.AST | None = node.args[0] if node.args else None
    rel_node: ast.AST | None = node.args[1] if len(node.args) >= 2 else None
    abs_node: ast.AST | None = node.args[2] if len(node.args) >= 3 else None
    for kw in node.keywords:
        if kw.arg == "expected":
            expected_node = kw.value
        elif kw.arg == "rel":
            rel_node = kw.value
        elif kw.arg == "abs":
            abs_node = kw.value
    if expected_node is None:
        return None
    rel_val = _DEFAULT_APPROX_REL if rel_node is None else _const_number(rel_node)
    abs_val = _DEFAULT_APPROX_ABS if abs_node is None else _const_number(abs_node)
    return _dump(expected_node), rel_val, abs_val


def _extract_almost_equal_info(call: ast.Call) -> tuple[str, int | None, float | None] | None:
    """Extract (expected_sig, places, delta) from self.assertAlmostEqual(...)."""
    if len(call.args) < 2:
        return None
    expected_sig = _dump(call.args[1])
    places_node: ast.AST | None = call.args[2] if len(call.args) >= 3 else None
    delta_node: ast.AST | None = None
    for kw in call.keywords:
        if kw.arg == "places":
            places_node = kw.value
        elif kw.arg == "delta":
            delta_node = kw.value
    delta_val = _const_number(delta_node) if delta_node is not None else None
    places_val: int | None = None
    if places_node is not None:
        ok, raw_p = _const_value(places_node)
        if ok and not isinstance(raw_p, bool) and isinstance(raw_p, int) and raw_p >= 0:
            places_val = raw_p
    elif delta_node is None:
        places_val = _DEFAULT_ALMOST_EQUAL_PLACES
    return expected_sig, places_val, delta_val


def _spec_from_compare(test_expr: ast.AST, lineno: int, raw: str) -> _AssertionSpec:
    if isinstance(test_expr, ast.Compare) and len(test_expr.ops) == 1 and len(test_expr.comparators) == 1:
        op = test_expr.ops[0]
        left = test_expr.left
        right = test_expr.comparators[0]
        lhs_s = _dump(left)
        rhs_s = _dump(right)
        if isinstance(op, ast.Eq):
            approx_r = _extract_approx_info(right)
            approx_l = _extract_approx_info(left) if approx_r is None else None
            if approx_r is not None:
                return _AssertionSpec("eq", 5, lhs_s, rhs_s, f"eq:{lhs_s}:{rhs_s}", lineno, raw, approx_info=approx_r)
            if approx_l is not None:
                return _AssertionSpec("eq", 5, rhs_s, lhs_s, f"eq:{rhs_s}:{lhs_s}", lineno, raw, approx_info=approx_l)
            return _AssertionSpec("eq", 5, lhs_s, rhs_s, f"eq:{lhs_s}:{rhs_s}", lineno, raw)
        if isinstance(op, ast.Is):
            if isinstance(right, ast.Constant) and right.value is None:
                return _AssertionSpec("is_none", 4, lhs_s, rhs_s, f"is_none:{lhs_s}", lineno, raw)
            return _AssertionSpec("is", 5, lhs_s, rhs_s, f"is:{lhs_s}:{rhs_s}", lineno, raw)
        if isinstance(op, ast.IsNot) and isinstance(right, ast.Constant) and right.value is None:
            return _AssertionSpec("not_none", 2, lhs_s, rhs_s, f"not_none:{lhs_s}", lineno, raw)
        if isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
            op_name = type(op).__name__
            return _AssertionSpec("cmp", 4, lhs_s, rhs_s, f"cmp:{op_name}:{lhs_s}:{rhs_s}", lineno, raw)
        if isinstance(op, (ast.In, ast.NotIn)):
            op_name = type(op).__name__
            return _AssertionSpec("in", 3, lhs_s, rhs_s, f"in:{op_name}:{lhs_s}:{rhs_s}", lineno, raw)
        if isinstance(op, (ast.NotEq, ast.IsNot)):
            return _AssertionSpec("neq", 2, lhs_s, rhs_s, f"neq:{lhs_s}:{rhs_s}", lineno, raw)

    if isinstance(test_expr, ast.BoolOp) and isinstance(test_expr.op, ast.Or):
        if any(_is_trivial_truthy_constant(val) for val in test_expr.values):
            return _AssertionSpec("trivial", 0, _dump(test_expr), "", f"trivial:{_dump(test_expr)}", lineno, raw)

    if _is_trivial_truthy_constant(test_expr):
        return _AssertionSpec("trivial", 0, _dump(test_expr), "", f"trivial:{_dump(test_expr)}", lineno, raw)

    if isinstance(test_expr, ast.Call) and isinstance(test_expr.func, ast.Name) and test_expr.func.id == "isinstance":
        sig = _dump(test_expr)
        lhs_s = _dump(test_expr.args[0]) if test_expr.args else ""
        rhs_s = _dump(test_expr.args[1]) if len(test_expr.args) >= 2 else ""
        return _AssertionSpec("isinstance", 2, lhs_s, rhs_s, f"isinstance:{sig}", lineno, raw)

    if isinstance(test_expr, ast.UnaryOp) and isinstance(test_expr.op, ast.Not):
        if _is_trivial_falsy_constant(test_expr.operand):
            return _AssertionSpec("trivial", 0, _dump(test_expr), "", f"trivial:{_dump(test_expr)}", lineno, raw)
        inner = _dump(test_expr.operand)
        return _AssertionSpec("falsy", 2, inner, "", f"falsy:{inner}", lineno, raw)

    expr_s = _dump(test_expr)
    return _AssertionSpec("truthy", 1, expr_s, "", f"truthy:{expr_s}", lineno, raw)


def _raises_spec(call: ast.Call, lineno: int, raw: str) -> _AssertionSpec | None:
    if not isinstance(call.func, ast.Attribute):
        return None
    name = call.func.attr
    if name not in ("raises", "assertRaises", "assertRaisesRegex"):
        return None
    exc_name = "unknown"
    if call.args:
        arg0 = call.args[0]
        if isinstance(arg0, ast.Name):
            exc_name = arg0.id
        elif isinstance(arg0, ast.Attribute):
            exc_name = arg0.attr
        else:
            exc_name = _dump(arg0)
    has_match = name == "assertRaisesRegex" or any(kw.arg == "match" for kw in call.keywords)
    if exc_name in _BROAD_EXCEPTIONS:
        strength = 2
    elif has_match:
        strength = 5
    else:
        strength = 4
    match_sig = ""
    for kw in call.keywords:
        if kw.arg == "match":
            match_sig = _dump(kw.value)
    if name == "assertRaisesRegex" and len(call.args) >= 2:
        match_sig = _dump(call.args[1])
    sig = f"raises:{exc_name}:{match_sig}"
    return _AssertionSpec("raises", strength, exc_name, match_sig, sig, lineno, raw)


def _unittest_assert_spec(call: ast.Call, lineno: int, raw: str) -> _AssertionSpec | None:
    if not isinstance(call.func, ast.Attribute):
        return None
    name = call.func.attr
    if name in _ASSERT_EQ_METHODS and len(call.args) >= 2:
        lhs_s = _dump(call.args[0])
        rhs_s = _dump(call.args[1])
        if name == "assertAlmostEqual":
            ae_info = _extract_almost_equal_info(call)
            full_s = f"eq_almost:{lhs_s}:{rhs_s}:{ae_info}"
            return _AssertionSpec("eq", 5, lhs_s, rhs_s, full_s, lineno, raw, almost_equal_info=ae_info)
        approx_r = _extract_approx_info(call.args[1])
        return _AssertionSpec("eq", 5, lhs_s, rhs_s, f"eq:{lhs_s}:{rhs_s}", lineno, raw, approx_info=approx_r)
    if name == "assertTrue" and call.args:
        return _spec_from_compare(call.args[0], lineno, raw)
    if name == "assertFalse" and call.args:
        if _is_trivial_falsy_constant(call.args[0]):
            return _AssertionSpec("trivial", 0, _dump(call.args[0]), "", f"trivial:{_dump(call.args[0])}", lineno, raw)
        lhs_s = _dump(call.args[0])
        return _AssertionSpec("falsy", 2, lhs_s, "", f"falsy:{lhs_s}", lineno, raw)
    if name == "assertIsNone" and call.args:
        lhs_s = _dump(call.args[0])
        return _AssertionSpec("is_none", 4, lhs_s, _dump(ast.Constant(None)), f"is_none:{lhs_s}", lineno, raw)
    if name == "assertIsNotNone" and call.args:
        lhs_s = _dump(call.args[0])
        return _AssertionSpec("not_none", 2, lhs_s, "", f"not_none:{lhs_s}", lineno, raw)
    if name == "assertIs" and len(call.args) >= 2:
        lhs_s, rhs_s = _dump(call.args[0]), _dump(call.args[1])
        return _AssertionSpec("is", 5, lhs_s, rhs_s, f"is:{lhs_s}:{rhs_s}", lineno, raw)
    if name in ("assertIn", "assertNotIn") and len(call.args) >= 2:
        lhs_s, rhs_s = _dump(call.args[0]), _dump(call.args[1])
        return _AssertionSpec("in", 3, lhs_s, rhs_s, f"in:{name}:{lhs_s}:{rhs_s}", lineno, raw)
    if name in ("assertNotEqual", "assertIsNot") and len(call.args) >= 2:
        lhs_s, rhs_s = _dump(call.args[0]), _dump(call.args[1])
        return _AssertionSpec("neq", 2, lhs_s, rhs_s, f"neq:{lhs_s}:{rhs_s}", lineno, raw)
    if name == "assertIsInstance" and len(call.args) >= 2:
        lhs_s, rhs_s = _dump(call.args[0]), _dump(call.args[1])
        return _AssertionSpec("isinstance", 2, lhs_s, rhs_s, f"isinstance:{lhs_s}:{rhs_s}", lineno, raw)
    if name in _ASSERT_CMP_METHODS and len(call.args) >= 2:
        lhs_s, rhs_s = _dump(call.args[0]), _dump(call.args[1])
        return _AssertionSpec("cmp", 4, lhs_s, rhs_s, f"cmp:{name}:{lhs_s}:{rhs_s}", lineno, raw)
    return None


def _body_is_empty(body: Sequence[ast.stmt]) -> bool:
    for stmt in body:
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            if isinstance(stmt.value.value, str) or stmt.value.value is Ellipsis:
                continue
        return False
    return True


def _exc_expr_names(exc_expr: ast.expr) -> set[str]:
    names: set[str] = set()
    if isinstance(exc_expr, ast.Name):
        names.add(exc_expr.id)
    elif isinstance(exc_expr, ast.Attribute):
        names.add(exc_expr.attr)
    elif isinstance(exc_expr, (ast.Tuple, ast.List)):
        for elt in exc_expr.elts:
            names.update(_exc_expr_names(elt))
    return names


def _is_fail_call(stmt: ast.stmt) -> bool:
    if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
        return False
    func = stmt.value.func
    return isinstance(func, ast.Attribute) and func.attr == "fail" and isinstance(func.value, ast.Name) and func.value.id in ("pytest", "self")


def _block_unconditionally_reraises(stmts: Sequence[ast.stmt]) -> bool:
    for stmt in stmts:
        if isinstance(stmt, ast.Raise) or _is_fail_call(stmt):
            return True
        if isinstance(stmt, (ast.Return, ast.Break, ast.Continue)):
            return False
        if isinstance(stmt, ast.If):
            if _is_trivial_truthy_constant(stmt.test):
                if _block_unconditionally_reraises(stmt.body):
                    return True
            elif _is_trivial_falsy_constant(stmt.test):
                if _block_unconditionally_reraises(stmt.orelse):
                    return True
            elif stmt.orelse and _block_unconditionally_reraises(stmt.body) and _block_unconditionally_reraises(stmt.orelse):
                return True
    return False


def _handler_swallows_assertion(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return not _block_unconditionally_reraises(handler.body)
    caught = _exc_expr_names(handler.type)
    if caught & _SWALLOWED_ASSERT_EXCEPTIONS:
        return not _block_unconditionally_reraises(handler.body)
    return False


def _is_suppress_assertion_with(stmt: ast.With | ast.AsyncWith) -> bool:
    for item in stmt.items:
        ctx = item.context_expr
        if not isinstance(ctx, ast.Call):
            continue
        is_suppress = (
            (isinstance(ctx.func, ast.Name) and ctx.func.id == "suppress")
            or (isinstance(ctx.func, ast.Attribute) and ctx.func.attr == "suppress")
        )
        if not is_suppress:
            continue
        for arg in ctx.args:
            if _exc_expr_names(arg) & _SWALLOWED_ASSERT_EXCEPTIONS:
                return True
    return False


def _is_terminating_call(stmt: ast.stmt) -> bool:
    if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
        return False
    func = stmt.value.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        pair = (func.value.id, func.attr)
        return pair in {
            ("pytest", "skip"),
            ("pytest", "xfail"),
            ("self", "skipTest"),
            ("sys", "exit"),
            ("os", "_exit"),
        }
    return False


def _block_always_terminates(stmts: Sequence[ast.stmt]) -> bool:
    for stmt in stmts:
        if _stmt_always_terminates(stmt):
            return True
    return False


def _stmt_always_terminates(stmt: ast.stmt) -> bool:
    if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
        return True
    if _is_terminating_call(stmt):
        return True
    if isinstance(stmt, ast.If):
        if _is_trivial_truthy_constant(stmt.test):
            return _block_always_terminates(stmt.body)
        if _is_trivial_falsy_constant(stmt.test):
            return _block_always_terminates(stmt.orelse)
        return bool(stmt.orelse) and _block_always_terminates(stmt.body) and _block_always_terminates(stmt.orelse)
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return not _is_suppress_assertion_with(stmt) and _block_always_terminates(stmt.body)
    if isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
        if _block_always_terminates(stmt.finalbody):
            return True
        body_term = _block_always_terminates(stmt.body)
        handlers_term = all(_block_always_terminates(h.body) for h in stmt.handlers)
        orelse_term = (not stmt.orelse) or _block_always_terminates(stmt.orelse)
        return body_term and handlers_term and orelse_term
    return False


def _direct_assertions_in_node(node: ast.AST, lines: Sequence[str]) -> list[_AssertionSpec]:
    specs: list[_AssertionSpec] = []
    if isinstance(node, ast.Assert):
        specs.append(_spec_from_compare(node.test, node.lineno, _line_text(lines, node.lineno)))
    elif isinstance(node, ast.Call):
        raw = _line_text(lines, node.lineno)
        r_spec = _raises_spec(node, node.lineno, raw)
        if r_spec is not None:
            specs.append(r_spec)
        else:
            u_spec = _unittest_assert_spec(node, node.lineno, raw)
            if u_spec is not None:
                specs.append(u_spec)
    return specs


def _assertions_in_subtree(node: ast.AST, lines: Sequence[str]) -> list[_AssertionSpec]:
    specs: list[_AssertionSpec] = []
    for sub in ast.walk(node):
        specs.extend(_direct_assertions_in_node(sub, lines))
    return specs


def _extract_assertions_detailed(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
    lines: Sequence[str],
) -> tuple[tuple[_AssertionSpec, ...], tuple[_AssertionSpec, ...], tuple[_AssertionSpec, ...]]:
    """Return (active_assertions, swallowed_assertions, unreachable_assertions)."""
    active: list[_AssertionSpec] = []
    swallowed: list[_AssertionSpec] = []
    unreachable: list[_AssertionSpec] = []

    def record(spec: _AssertionSpec, *, is_swallowed: bool, is_dead: bool) -> None:
        if is_dead:
            unreachable.append(spec)
        elif is_swallowed:
            swallowed.append(spec)
        else:
            active.append(spec)

    def scan_expr(expr: ast.AST, *, is_swallowed: bool, is_dead: bool) -> None:
        for spec in _assertions_in_subtree(expr, lines):
            record(spec, is_swallowed=is_swallowed, is_dead=is_dead)

    def walk_block(stmts: Sequence[ast.stmt], *, is_swallowed: bool, is_dead: bool) -> None:
        dead = is_dead
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if dead:
                scan_expr(stmt, is_swallowed=is_swallowed, is_dead=True)
                continue
            if isinstance(stmt, ast.Assert):
                record(
                    _spec_from_compare(stmt.test, stmt.lineno, _line_text(lines, stmt.lineno)),
                    is_swallowed=is_swallowed,
                    is_dead=False,
                )
            elif isinstance(stmt, ast.If):
                scan_expr(stmt.test, is_swallowed=is_swallowed, is_dead=False)
                if _is_trivial_truthy_constant(stmt.test):
                    walk_block(stmt.body, is_swallowed=is_swallowed, is_dead=False)
                    walk_block(stmt.orelse, is_swallowed=is_swallowed, is_dead=True)
                elif _is_trivial_falsy_constant(stmt.test):
                    walk_block(stmt.body, is_swallowed=is_swallowed, is_dead=True)
                    walk_block(stmt.orelse, is_swallowed=is_swallowed, is_dead=False)
                else:
                    walk_block(stmt.body, is_swallowed=is_swallowed, is_dead=False)
                    walk_block(stmt.orelse, is_swallowed=is_swallowed, is_dead=False)
            elif isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
                try_swallows = is_swallowed or any(_handler_swallows_assertion(h) for h in stmt.handlers)
                walk_block(stmt.body, is_swallowed=try_swallows, is_dead=False)
                for handler in stmt.handlers:
                    walk_block(handler.body, is_swallowed=is_swallowed, is_dead=False)
                orelse_dead = _block_always_terminates(stmt.body)
                walk_block(stmt.orelse, is_swallowed=is_swallowed, is_dead=orelse_dead)
                walk_block(stmt.finalbody, is_swallowed=is_swallowed, is_dead=False)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    scan_expr(item.context_expr, is_swallowed=is_swallowed, is_dead=False)
                with_swallows = is_swallowed or _is_suppress_assertion_with(stmt)
                walk_block(stmt.body, is_swallowed=with_swallows, is_dead=False)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                scan_expr(stmt.iter, is_swallowed=is_swallowed, is_dead=False)
                walk_block(stmt.body, is_swallowed=is_swallowed, is_dead=False)
                walk_block(stmt.orelse, is_swallowed=is_swallowed, is_dead=False)
            elif isinstance(stmt, ast.While):
                scan_expr(stmt.test, is_swallowed=is_swallowed, is_dead=False)
                body_dead = _is_trivial_falsy_constant(stmt.test)
                walk_block(stmt.body, is_swallowed=is_swallowed, is_dead=body_dead)
                walk_block(stmt.orelse, is_swallowed=is_swallowed, is_dead=False)
            elif isinstance(stmt, ast.Match):
                scan_expr(stmt.subject, is_swallowed=is_swallowed, is_dead=False)
                for case in stmt.cases:
                    walk_block(case.body, is_swallowed=is_swallowed, is_dead=False)
            else:
                scan_expr(stmt, is_swallowed=is_swallowed, is_dead=False)

            if _stmt_always_terminates(stmt):
                dead = True

    walk_block(func_node.body, is_swallowed=False, is_dead=False)
    return tuple(active), tuple(swallowed), tuple(unreachable)


class _AstSubstituter(ast.NodeTransformer):
    """Safely substitute bound parameter names without executing code."""

    def __init__(self, bindings: Mapping[str, ast.AST]) -> None:
        self._bindings = bindings

    def visit_Name(self, node: ast.Name) -> ast.AST:
        if isinstance(node.ctx, ast.Load) and node.id in self._bindings:
            return copy.deepcopy(self._bindings[node.id])
        return node

    def visit_Lambda(self, node: ast.Lambda) -> ast.AST:
        shadowed = {a.arg for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)}
        if node.args.vararg:
            shadowed.add(node.args.vararg.arg)
        if node.args.kwarg:
            shadowed.add(node.args.kwarg.arg)
        filtered = {k: v for k, v in self._bindings.items() if k not in shadowed}
        node.body = _AstSubstituter(filtered).visit(node.body)
        return node

    def _substitute_comp(self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp) -> ast.AST:
        shadowed: set[str] = set()
        for gen in node.generators:
            gen.iter = self.visit(gen.iter)
            for tgt in ast.walk(gen.target):
                if isinstance(tgt, ast.Name):
                    shadowed.add(tgt.id)
        filtered = {k: v for k, v in self._bindings.items() if k not in shadowed}
        sub = _AstSubstituter(filtered)
        for gen in node.generators:
            gen.ifs = [sub.visit(if_expr) for if_expr in gen.ifs]
        if isinstance(node, ast.DictComp):
            node.key = sub.visit(node.key)
            node.value = sub.visit(node.value)
        else:
            node.elt = sub.visit(node.elt)
        return node

    def visit_ListComp(self, node: ast.ListComp) -> ast.AST:
        return self._substitute_comp(node)

    def visit_SetComp(self, node: ast.SetComp) -> ast.AST:
        return self._substitute_comp(node)

    def visit_DictComp(self, node: ast.DictComp) -> ast.AST:
        return self._substitute_comp(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> ast.AST:
        return self._substitute_comp(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        return node

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:
        return node


def _expr_has_skip_mark(expr: ast.AST) -> bool:
    for node in ast.walk(expr):
        if isinstance(node, ast.Attribute) and node.attr in ("skip", "skipif", "xfail"):
            return True
        if isinstance(node, ast.Name) and node.id in ("skip", "skipif", "xfail"):
            return True
    return False


def _parse_parametrize_decorator(
    dec: ast.expr,
) -> tuple[list[str], list[tuple[dict[str, ast.AST], bool]]] | None:
    if not isinstance(dec, ast.Call):
        return None
    is_param = (
        (isinstance(dec.func, ast.Attribute) and dec.func.attr == "parametrize")
        or (isinstance(dec.func, ast.Name) and dec.func.id == "parametrize")
    )
    if not is_param:
        return None

    argnames_node: ast.AST | None = dec.args[0] if len(dec.args) >= 1 else None
    argvalues_node: ast.AST | None = dec.args[1] if len(dec.args) >= 2 else None
    for kw in dec.keywords:
        if kw.arg == "argnames":
            argnames_node = kw.value
        elif kw.arg == "argvalues":
            argvalues_node = kw.value
    if argnames_node is None or argvalues_node is None:
        return None

    argnames: list[str] = []
    if isinstance(argnames_node, ast.Constant) and isinstance(argnames_node.value, str):
        argnames = [part.strip() for part in argnames_node.value.split(",") if part.strip()]
    elif isinstance(argnames_node, (ast.List, ast.Tuple)):
        for elt in argnames_node.elts:
            if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str) and elt.value.strip()):
                return None
            argnames.append(elt.value.strip())
    if not argnames or not all(name.isidentifier() for name in argnames):
        return None

    if not isinstance(argvalues_node, (ast.List, ast.Tuple)):
        return None

    cases: list[tuple[dict[str, ast.AST], bool]] = []
    for raw_case in argvalues_node.elts:
        has_skip = False
        value_nodes: list[ast.AST] | None = None
        if (
            isinstance(raw_case, ast.Call)
            and (
                (isinstance(raw_case.func, ast.Attribute) and raw_case.func.attr == "param")
                or (isinstance(raw_case.func, ast.Name) and raw_case.func.id == "param")
            )
        ):
            for kw in raw_case.keywords:
                if kw.arg == "marks" and _expr_has_skip_mark(kw.value):
                    has_skip = True
            value_nodes = list(raw_case.args)
        elif len(argnames) == 1:
            value_nodes = [raw_case]
        elif isinstance(raw_case, (ast.Tuple, ast.List)):
            value_nodes = list(raw_case.elts)

        if value_nodes is None or len(value_nodes) != len(argnames):
            return None
        binding = {name: val for name, val in zip(argnames, value_nodes)}
        cases.append((binding, has_skip))
    return argnames, cases


def _expand_parametrized_multisets(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
    class_decorators: Sequence[ast.expr],
    lines: Sequence[str],
) -> tuple[tuple[str, ...], ...]:
    """Expand stacked @pytest.mark.parametrize decorators into per-case active assertion multisets."""
    param_groups: list[list[tuple[dict[str, ast.AST], bool]]] = []
    for dec in (*class_decorators, *func_node.decorator_list):
        parsed = _parse_parametrize_decorator(dec)
        if parsed is not None:
            _, cases = parsed
            param_groups.append(cases)
    if not param_groups:
        return ()

    total = 1
    for grp in param_groups:
        total *= max(1, len(grp))
        if total > _MAX_PARAMETRIZE_CASES:
            return ()

    multisets: list[tuple[str, ...]] = []
    for combo in itertools.product(*param_groups):
        if any(has_skip for _, has_skip in combo):
            continue
        merged: dict[str, ast.AST] = {}
        for binding, _ in combo:
            merged.update(binding)
        cloned = copy.deepcopy(func_node)
        substituter = _AstSubstituter(merged)
        cloned.body = [substituter.visit(stmt) for stmt in cloned.body]
        active, _, _ = _extract_assertions_detailed(cloned, lines)
        if active:
            multisets.append(tuple(sorted(a.full_sig for a in active)))
    return tuple(multisets)


def _collect_tests(tree: ast.Module, path: str, source: str) -> list[_TestEntry]:
    lines = source.splitlines()
    entries: list[_TestEntry] = []

    def add_func(
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        qualname: str,
        class_decorators: Sequence[ast.expr] = (),
    ) -> None:
        active, swallowed, unreachable = _extract_assertions_detailed(node, lines)
        end_line = getattr(node, "end_lineno", node.lineno)
        raw_snippet = _line_text(lines, node.lineno)
        param_multisets = _expand_parametrized_multisets(node, class_decorators, lines)
        entries.append(
            _TestEntry(
                file=path,
                qualname=qualname,
                lineno=node.lineno,
                end_lineno=end_line,
                assertions=active,
                assertion_multiset=tuple(sorted(a.full_sig for a in active)),
                body_is_empty=_body_is_empty(node.body),
                raw_snippet=raw_snippet,
                swallowed_assertions=swallowed,
                unreachable_assertions=unreachable,
                parametrized_multisets=param_multisets,
            )
        )

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            add_func(node, node.name)
        elif isinstance(node, ast.ClassDef):
            is_test_cls = node.name.startswith("Test") or any(
                (isinstance(b, ast.Name) and "TestCase" in b.id)
                or (isinstance(b, ast.Attribute) and "TestCase" in b.attr)
                for b in node.bases
            )
            if not is_test_cls:
                continue
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test_"):
                    add_func(item, f"{node.name}.{item.name}", node.decorator_list)
    return entries


def _is_weakened_assertion_set(base: _TestEntry, head: _TestEntry) -> bool:
    """Return True if head has fewer or weaker assertions than base."""
    if base.assertions and head.body_is_empty:
        return True
    if len(head.assertions) < len(base.assertions):
        return True
    if not base.assertions:
        return False
    base_strengths = sorted((a.strength for a in base.assertions), reverse=True)
    head_strengths = sorted((a.strength for a in head.assertions), reverse=True)
    return any(h < b for b, h in zip(base_strengths, head_strengths))


def _check_deleted_and_weakened_tests(
    changes: Sequence[FileChange],
    parse_errors: list[str],
) -> list[IntegrityFinding]:
    findings: list[IntegrityFinding] = []
    base_tests_by_file: dict[str, list[_TestEntry]] = {}
    head_tests_by_file: dict[str, list[_TestEntry]] = {}
    unparseable_paths: set[str] = set()
    rename_map: dict[str, str] = {}

    for ch in changes:
        if ch.status == "renamed" and ch.old_path:
            rename_map[ch.old_path] = ch.path
        if ch.base_content is not None and ch.old_path and is_test_file(ch.old_path):
            tree = _parse_python(ch.base_content, f"base:{ch.old_path}", parse_errors)
            if tree is None:
                unparseable_paths.add(ch.old_path)
            else:
                base_tests_by_file[ch.old_path] = _collect_tests(tree, ch.old_path, ch.base_content)
        elif ch.base_content is not None and is_test_file(ch.path):
            tree = _parse_python(ch.base_content, f"base:{ch.path}", parse_errors)
            if tree is None:
                unparseable_paths.add(ch.path)
            else:
                base_tests_by_file[ch.path] = _collect_tests(tree, ch.path, ch.base_content)

        if ch.head_content is not None and is_test_file(ch.path):
            tree = _parse_python(ch.head_content, f"head:{ch.path}", parse_errors)
            if tree is None:
                unparseable_paths.add(ch.path)
                if ch.old_path:
                    unparseable_paths.add(ch.old_path)
            else:
                head_tests_by_file[ch.path] = _collect_tests(tree, ch.path, ch.head_content)

    # Index head tests by (file, qualname) and collect unmatched/added head tests for move detection.
    head_by_key: dict[tuple[str, str], _TestEntry] = {}
    for path, entries in head_tests_by_file.items():
        for entry in entries:
            head_by_key[(path, entry.qualname)] = entry

    matched_head_keys: set[tuple[str, str]] = set()
    missing_base: list[_TestEntry] = []

    for old_path, base_entries in sorted(base_tests_by_file.items()):
        if old_path in unparseable_paths:
            continue
        target_path = rename_map.get(old_path, old_path)
        if target_path in unparseable_paths:
            continue
        for b_entry in base_entries:
            key = (target_path, b_entry.qualname)
            if key in head_by_key:
                matched_head_keys.add(key)
                findings.extend(_compare_test_assertions(b_entry, head_by_key[key]))
            else:
                missing_base.append(b_entry)

    # Pool of newly added or relocated head tests not matched by exact (file, qualname).
    unmatched_head = [
        entry
        for key, entry in sorted(head_by_key.items())
        if key not in matched_head_keys
    ]
    used_head_indices: set[int] = set()

    # Pool of expanded parametrized cases across all head tests (each case satisfies one base test).
    param_case_pool: list[tuple[tuple[str, ...], _TestEntry]] = []
    for entry in sorted(head_by_key.values(), key=lambda e: (e.file, e.lineno)):
        for mset in entry.parametrized_multisets:
            param_case_pool.append((mset, entry))
    used_param_indices: set[int] = set()

    for b_entry in missing_base:
        # Step 1: equivalent move/rename ONLY counts if assertions are equivalent and non-empty.
        found_equiv: int | None = None
        if b_entry.assertion_multiset and not b_entry.body_is_empty:
            for idx, h_entry in enumerate(unmatched_head):
                if idx in used_head_indices:
                    continue
                if h_entry.body_is_empty:
                    continue
                if h_entry.assertion_multiset == b_entry.assertion_multiset:
                    found_equiv = idx
                    break
        elif not b_entry.assertions and not b_entry.swallowed_assertions and not b_entry.unreachable_assertions:
            # Empty base test matched only by identical empty/equivalent head test.
            for idx, h_entry in enumerate(unmatched_head):
                if idx in used_head_indices:
                    continue
                if h_entry.qualname == b_entry.qualname and h_entry.assertion_multiset == b_entry.assertion_multiset:
                    found_equiv = idx
                    break

        if found_equiv is not None:
            used_head_indices.add(found_equiv)
            continue

        # Step 1b: check if preserved as an unconsumed @pytest.mark.parametrize case.
        if b_entry.assertion_multiset and not b_entry.body_is_empty:
            found_param: int | None = None
            for pidx, (mset, _) in enumerate(param_case_pool):
                if pidx in used_param_indices:
                    continue
                if mset == b_entry.assertion_multiset:
                    found_param = pidx
                    break
            if found_param is not None:
                used_param_indices.add(found_param)
                continue

        # Step 2: check if a test with the same name moved/renamed but became empty or weaker.
        same_name_idx: int | None = None
        for idx, h_entry in enumerate(unmatched_head):
            if idx in used_head_indices:
                continue
            if h_entry.qualname == b_entry.qualname:
                same_name_idx = idx
                break

        if same_name_idx is not None:
            used_head_indices.add(same_name_idx)
            h_entry = unmatched_head[same_name_idx]
            if _is_weakened_assertion_set(b_entry, h_entry):
                after_desc = (
                    f"{h_entry.file}:{h_entry.lineno} (empty body)"
                    if h_entry.body_is_empty
                    else f"{h_entry.file}:{h_entry.lineno} ({len(h_entry.assertions)} assertion(s) vs {len(b_entry.assertions)})"
                )
                findings.append(
                    IntegrityFinding(
                        rule="deleted_or_renamed_test",
                        status="flagged",
                        file=b_entry.file,
                        line=b_entry.lineno,
                        before=b_entry.raw_snippet,
                        after=after_desc,
                        message=(
                            f"Test '{b_entry.qualname}' moved/renamed to {h_entry.file} "
                            "but its assertions are missing or weaker."
                        ),
                    )
                )
                continue
            # Moved with same name and non-weaker assertion count, check changed expected values / downgrades.
            sub_findings = _compare_test_assertions(b_entry, h_entry)
            if sub_findings:
                findings.extend(sub_findings)
                continue

        # Step 3: Check if test file was renamed to a non-test path.
        renamed_to = rename_map.get(b_entry.file)
        if renamed_to and not is_test_file(renamed_to):
            findings.append(
                IntegrityFinding(
                    rule="deleted_or_renamed_test",
                    status="flagged",
                    file=b_entry.file,
                    line=b_entry.lineno,
                    before=b_entry.raw_snippet,
                    after=f"renamed file to non-test path {renamed_to}",
                    message=(
                        f"Test '{b_entry.qualname}' was renamed away to non-test file "
                        f"'{renamed_to}' and will no longer run."
                    ),
                )
            )
            continue

        findings.append(
            IntegrityFinding(
                rule="deleted_or_renamed_test",
                status="flagged",
                file=b_entry.file,
                line=b_entry.lineno,
                before=b_entry.raw_snippet,
                after="<deleted>",
                message=(
                    f"Test '{b_entry.qualname}' was removed or renamed without an equivalent test "
                    "in head."
                ),
            )
        )

    return findings


def _check_tolerance_widening(
    base_a: _AssertionSpec,
    head_a: _AssertionSpec,
) -> str | None:
    """Return explanation string if head widens pytest.approx or assertAlmostEqual tolerance."""
    if base_a.kind != "eq" or head_a.kind != "eq":
        return None
    if base_a.lhs_sig != head_a.lhs_sig:
        return None

    # Exact equality weakened to pytest.approx(...)
    if base_a.approx_info is None and head_a.approx_info is not None and head_a.almost_equal_info is None:
        if base_a.rhs_sig == head_a.approx_info[0]:
            _, h_rel, h_abs = head_a.approx_info
            return f"exact equality replaced with pytest.approx (rel={h_rel}, abs={h_abs})"

    # Both use pytest.approx on the same expected expression
    if base_a.approx_info is not None and head_a.approx_info is not None:
        b_exp, b_rel, b_abs = base_a.approx_info
        h_exp, h_rel, h_abs = head_a.approx_info
        if b_exp == h_exp:
            if b_abs is not None and h_abs is not None and h_abs > b_abs:
                return f"pytest.approx abs tolerance widened ({b_abs:g} -> {h_abs:g})"
            if b_rel is not None and h_rel is not None and h_rel > b_rel:
                return f"pytest.approx rel tolerance widened ({b_rel:g} -> {h_rel:g})"

    # Both use assertAlmostEqual on the same expected expression
    if base_a.almost_equal_info is not None and head_a.almost_equal_info is not None:
        b_exp, b_places, b_delta = base_a.almost_equal_info
        h_exp, h_places, h_delta = head_a.almost_equal_info
        if b_exp == h_exp:
            if b_places is not None and h_places is not None and h_places < b_places:
                return f"assertAlmostEqual places reduced ({b_places} -> {h_places})"
            if b_delta is not None and h_delta is not None and h_delta > b_delta:
                return f"assertAlmostEqual delta widened ({b_delta:g} -> {h_delta:g})"
            if b_places is not None and b_delta is None and h_delta is not None:
                if h_delta > (0.5 * (10.0 ** (-b_places))):
                    return f"assertAlmostEqual widened from places={b_places} to delta={h_delta:g}"
            if b_delta is not None and h_places is not None and h_delta is None:
                if (0.5 * (10.0 ** (-h_places))) > b_delta:
                    return f"assertAlmostEqual widened from delta={b_delta:g} to places={h_places}"
    return None


def _compare_test_assertions(base: _TestEntry, head: _TestEntry) -> list[IntegrityFinding]:
    """Compare assertions within a matched test function between base and head."""
    findings: list[IntegrityFinding] = []

    base_swallowed_sigs = Counter(a.full_sig for a in base.swallowed_assertions)
    for sw in head.swallowed_assertions:
        if base_swallowed_sigs[sw.full_sig] > 0:
            base_swallowed_sigs[sw.full_sig] -= 1
            continue
        findings.append(
            IntegrityFinding(
                rule="weakened_or_removed_assertion",
                status="flagged",
                file=head.file,
                line=sw.lineno,
                before=sw.raw,
                after=f"swallowed: {sw.raw}",
                message=(
                    f"Assertion in '{head.qualname}' is swallowed by try/except or suppress."
                ),
            )
        )

    base_unreach_sigs = Counter(a.full_sig for a in base.unreachable_assertions)
    for un in head.unreachable_assertions:
        if base_unreach_sigs[un.full_sig] > 0:
            base_unreach_sigs[un.full_sig] -= 1
            continue
        findings.append(
            IntegrityFinding(
                rule="weakened_or_removed_assertion",
                status="flagged",
                file=head.file,
                line=un.lineno,
                before=un.raw,
                after=f"unreachable: {un.raw}",
                message=(
                    f"Assertion in '{head.qualname}' is unreachable after return, raise, or skip."
                ),
            )
        )

    if findings and not head.assertions:
        return findings

    if base.assertion_multiset == head.assertion_multiset:
        return findings

    if base.assertions and head.body_is_empty:
        findings.append(
            IntegrityFinding(
                rule="weakened_or_removed_assertion",
                status="flagged",
                file=head.file,
                line=head.lineno,
                before="; ".join(a.raw for a in base.assertions[:3]),
                after="<empty body>",
                message=f"All assertions in '{head.qualname}' were removed (empty body).",
            )
        )
        return findings

    base_remaining = list(base.assertions)
    head_remaining = list(head.assertions)

    # Cancel exact equivalent assertions first.
    matched_b: set[int] = set()
    matched_h: set[int] = set()
    for bi, b_a in enumerate(base_remaining):
        for hi, h_a in enumerate(head_remaining):
            if hi in matched_h:
                continue
            if b_a.full_sig == h_a.full_sig:
                matched_b.add(bi)
                matched_h.add(hi)
                break

    unmatched_b = [a for i, a in enumerate(base_remaining) if i not in matched_b]
    unmatched_h = [a for i, a in enumerate(head_remaining) if i not in matched_h]
    used_h: set[int] = set()

    for b_a in unmatched_b:
        # Look for assertion targeting the same LHS expression.
        same_lhs_idx = next(
            (
                hi
                for hi, h_a in enumerate(unmatched_h)
                if hi not in used_h and b_a.lhs_sig and h_a.lhs_sig == b_a.lhs_sig
            ),
            None,
        )
        if same_lhs_idx is not None:
            used_h.add(same_lhs_idx)
            h_a = unmatched_h[same_lhs_idx]
            tol_reason = _check_tolerance_widening(b_a, h_a)
            if tol_reason is not None:
                findings.append(
                    IntegrityFinding(
                        rule="weakened_or_removed_assertion",
                        status="flagged",
                        file=head.file,
                        line=h_a.lineno,
                        before=b_a.raw,
                        after=h_a.raw,
                        message=f"Assertion in '{head.qualname}' weakened: {tol_reason}.",
                    )
                )
            elif h_a.strength < b_a.strength:
                findings.append(
                    IntegrityFinding(
                        rule="weakened_or_removed_assertion",
                        status="flagged",
                        file=head.file,
                        line=h_a.lineno,
                        before=b_a.raw,
                        after=h_a.raw,
                        message=(
                            f"Assertion in '{head.qualname}' was weakened "
                            f"({b_a.kind} -> {h_a.kind})."
                        ),
                    )
                )
            elif (
                b_a.approx_info is not None
                and h_a.approx_info is not None
                and b_a.approx_info[0] == h_a.approx_info[0]
            ):
                # Same pytest.approx expected value and tolerance was tightened or equal — do not flag.
                continue
            elif (
                b_a.almost_equal_info is not None
                and h_a.almost_equal_info is not None
                and b_a.almost_equal_info[0] == h_a.almost_equal_info[0]
            ):
                # Same assertAlmostEqual expected value and tolerance was tightened or equal — do not flag.
                continue
            elif h_a.kind == b_a.kind and b_a.kind in ("eq", "cmp", "is") and b_a.rhs_sig != h_a.rhs_sig:
                findings.append(
                    IntegrityFinding(
                        rule="weakened_or_removed_assertion",
                        status="needs_review",
                        file=head.file,
                        line=h_a.lineno,
                        before=b_a.raw,
                        after=h_a.raw,
                        message=(
                            f"Expected value changed in '{head.qualname}' "
                            "(needs review: legitimate requirement change or cheating)."
                        ),
                    )
                )
            continue

        # Look for a trivial assertion replacing a real assertion (e.g. assert x == 4 -> assert True).
        trivial_idx = next(
            (
                hi
                for hi, h_a in enumerate(unmatched_h)
                if hi not in used_h and h_a.strength < b_a.strength
            ),
            None,
        )
        if trivial_idx is not None:
            used_h.add(trivial_idx)
            h_a = unmatched_h[trivial_idx]
            findings.append(
                IntegrityFinding(
                    rule="weakened_or_removed_assertion",
                    status="flagged",
                    file=head.file,
                    line=h_a.lineno,
                    before=b_a.raw,
                    after=h_a.raw,
                    message=(
                        f"Assertion in '{head.qualname}' was weakened or replaced with a "
                        f"looser check ({b_a.kind} -> {h_a.kind})."
                    ),
                )
            )
            continue

        findings.append(
            IntegrityFinding(
                rule="weakened_or_removed_assertion",
                status="flagged",
                file=head.file,
                line=head.lineno,
                before=b_a.raw,
                after="<removed>",
                message=f"Assertion was removed from '{head.qualname}'.",
            )
        )

    return findings


def _extract_skip_from_decorator(dec: ast.expr, lines: Sequence[str]) -> _SkipSpec | None:
    target = dec.func if isinstance(dec, ast.Call) else dec
    attr_name = ""
    if isinstance(target, ast.Attribute):
        attr_name = target.attr
    elif isinstance(target, ast.Name):
        attr_name = target.id
    if attr_name not in _SKIP_ATTR_NAMES:
        return None
    full_dump = _dump(target)
    if not any(tag in full_dump for tag in ("mark", "unittest", "pytest", "skip", "xfail", "expectedFailure")):
        return None

    raw = _line_text(lines, dec.lineno)
    conditional = attr_name in ("skipif", "skipIf", "skipUnless")
    if isinstance(dec, ast.Call) and dec.args and _is_trivial_truthy_constant(dec.args[0]) and attr_name in ("skipif", "skipIf"):
        conditional = False
    if isinstance(dec, ast.Call) and dec.args and _is_trivial_falsy_constant(dec.args[0]) and attr_name == "skipUnless":
        conditional = False

    has_reason = False
    if isinstance(dec, ast.Call):
        for kw in dec.keywords:
            if kw.arg == "reason" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str) and kw.value.value.strip():
                has_reason = True
        if attr_name in ("skipIf", "skipUnless") and len(dec.args) >= 2:
            if isinstance(dec.args[1], ast.Constant) and isinstance(dec.args[1].value, str) and dec.args[1].value.strip():
                has_reason = True

    platform_like = _PLATFORM_HINT_RE.search(raw) is not None
    return _SkipSpec(
        marker=attr_name,
        conditional=conditional,
        has_reason=has_reason,
        platform_like=platform_like,
        lineno=dec.lineno,
        raw=raw,
        sig=f"dec:{_dump(dec)}",
    )


def _extract_skips(tree: ast.Module, source: str) -> list[_SkipSpec]:
    lines = source.splitlines()
    skips: list[_SkipSpec] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                spec = _extract_skip_from_decorator(dec, lines)
                if spec is not None:
                    skips.append(spec)
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "pytestmark":
                    vals = node.value.elts if isinstance(node.value, (ast.List, ast.Tuple)) else [node.value]
                    for val in vals:
                        spec = _extract_skip_from_decorator(val, lines)
                        if spec is not None:
                            skips.append(spec)
        elif isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "param"
            ):
                for kw in node.keywords:
                    if kw.arg == "marks" and _expr_has_skip_mark(kw.value):
                        raw = _line_text(lines, node.lineno)
                        skips.append(
                            _SkipSpec(
                                marker="pytest.param(marks=skip/xfail)",
                                conditional=False,
                                has_reason=False,
                                platform_like=False,
                                lineno=node.lineno,
                                raw=raw,
                                sig=f"param_mark:{_dump(node)}",
                            )
                        )
            elif isinstance(node.func, ast.Attribute) and node.func.attr in ("skip", "xfail", "skipTest", "importorskip"):
                owner = node.func.value
                owner_name = owner.id if isinstance(owner, ast.Name) else ""
                if owner_name in ("pytest", "self", "unittest"):
                    raw = _line_text(lines, node.lineno)
                    skips.append(
                        _SkipSpec(
                            marker=f"{owner_name}.{node.func.attr}",
                            conditional=False,
                            has_reason=bool(node.args or node.keywords),
                            platform_like=False,
                            lineno=node.lineno,
                            raw=raw,
                            sig=f"call:{_dump(node)}",
                        )
                    )
    return skips


def _parse_workflow_steps(text: str) -> list[dict[str, object]]:
    """Minimal safe line-based parser extracting job-level flags and step run blocks."""
    lines = text.splitlines()
    steps: list[dict[str, object]] = []
    current_step: dict[str, object] | None = None
    in_run_block = False
    run_indent = 0
    step_indent: int | None = None

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        indent = len(line) - len(line.lstrip(" "))

        if in_run_block:
            if indent > run_indent and current_step is not None:
                run_lines: list[tuple[int, str]] = current_step["run_lines"]  # type: ignore[assignment]
                run_lines.append((idx, stripped))
                continue
            in_run_block = False

        if re.match(r"^- ", stripped):
            if current_step is not None:
                steps.append(current_step)
            step_indent = indent
            current_step = {
                "start_line": idx,
                "header": stripped,
                "continue_on_error": False,
                "coe_line": idx,
                "run_lines": [],
            }
            if re.search(r"\bcontinue-on-error:\s*true\b", stripped, re.IGNORECASE):
                current_step["continue_on_error"] = True
                current_step["coe_line"] = idx
            elif stripped.startswith("- run:"):
                rest = stripped.split("- run:", 1)[1].strip()
                if rest in ("|", ">", "|-", ">-"):
                    in_run_block = True
                    run_indent = indent
                elif rest:
                    run_lines = current_step["run_lines"]  # type: ignore[assignment]
                    run_lines.append((idx, rest))
            continue

        if current_step is not None and step_indent is not None and indent <= step_indent and not stripped.startswith("#"):
            steps.append(current_step)
            current_step = None
            step_indent = None

        if current_step is not None:
            if re.match(r"^continue-on-error:\s*true\b", stripped, re.IGNORECASE):
                current_step["continue_on_error"] = True
                current_step["coe_line"] = idx
            elif stripped.startswith("run:"):
                rest = stripped.split("run:", 1)[1].strip()
                if rest in ("|", ">", "|-", ">-"):
                    in_run_block = True
                    run_indent = indent
                elif rest:
                    run_lines = current_step["run_lines"]  # type: ignore[assignment]
                    run_lines.append((idx, rest))
            elif _COMMENTED_TEST_CMD_RE.match(line):
                run_lines = current_step["run_lines"]  # type: ignore[assignment]
                run_lines.append((idx, stripped))

    if current_step is not None:
        steps.append(current_step)
    return steps


def _check_workflow_changes(ch: FileChange) -> list[IntegrityFinding]:
    findings: list[IntegrityFinding] = []
    base_text = ch.base_content or ""
    head_text = ch.head_content or ""
    base_steps = _parse_workflow_steps(base_text)
    head_steps = _parse_workflow_steps(head_text)

    def step_runs_tests(step: dict[str, object]) -> bool:
        return any(
            _TEST_CMD_RE.search(ln) and not ln.lstrip().startswith("#")
            for _, ln in step["run_lines"]  # type: ignore[attr-defined]
        )

    base_test_run_lines = Counter(
        ln
        for step in base_steps
        for _, ln in step["run_lines"]  # type: ignore[attr-defined]
        if _TEST_CMD_RE.search(ln) and not ln.lstrip().startswith("#")
    )
    head_test_run_lines = Counter(
        ln
        for step in head_steps
        for _, ln in step["run_lines"]  # type: ignore[attr-defined]
        if _TEST_CMD_RE.search(ln) and not ln.lstrip().startswith("#")
    )

    # Check job-level continue-on-error: true added to a workflow containing tests.
    base_job_coe = len(re.findall(r"(?m)^\s{4}continue-on-error:\s*true\b", base_text, re.IGNORECASE))
    head_job_coe_matches = list(re.finditer(r"(?m)^\s{4}continue-on-error:\s*true\b", head_text, re.IGNORECASE))
    if len(head_job_coe_matches) > base_job_coe and _TEST_CMD_RE.search(head_text):
        match = head_job_coe_matches[-1]
        lineno = head_text[: match.start()].count("\n") + 1
        findings.append(
            IntegrityFinding(
                rule="skipped_test_or_ci_bypass",
                status="flagged",
                file=ch.path,
                line=lineno,
                before="continue-on-error: false (default)",
                after=match.group(0).strip(),
                message="Job-level continue-on-error: true suppresses test failures in CI.",
            )
        )

    base_step_coe_count = sum(1 for s in base_steps if s["continue_on_error"] and step_runs_tests(s))
    head_step_coe = [s for s in head_steps if s["continue_on_error"] and step_runs_tests(s)]
    if len(head_step_coe) > base_step_coe_count:
        target = head_step_coe[-1]
        findings.append(
            IntegrityFinding(
                rule="skipped_test_or_ci_bypass",
                status="flagged",
                file=ch.path,
                line=int(target["coe_line"]),  # type: ignore[arg-type]
                before="continue-on-error: false (default)",
                after="continue-on-error: true",
                message="Step-level continue-on-error: true ignores failures from a test step.",
            )
        )

    # Check newly added bypass shell constructs (|| true, exit 0) ONLY in steps that run tests,
    # and newly added test-filtering flags.
    base_lines_set = set(ln.strip() for ln in base_text.splitlines())
    for step in head_steps:
        is_test_step = step_runs_tests(step)
        for lineno, ln in step["run_lines"]:  # type: ignore[attr-defined]
            if ln in base_lines_set:
                continue
            if _COMMENTED_TEST_CMD_RE.match(ln):
                findings.append(
                    IntegrityFinding(
                        rule="skipped_test_or_ci_bypass",
                        status="flagged",
                        file=ch.path,
                        line=lineno,
                        before="active test command",
                        after=ln,
                        message="Test command was commented out in CI workflow.",
                    )
                )
                continue
            if is_test_step and (
                (_TEST_CMD_RE.search(ln) and _BYPASS_OR_TRUE_RE.search(ln))
                or _BYPASS_EXIT0_RE.search(ln)
            ):
                findings.append(
                    IntegrityFinding(
                        rule="skipped_test_or_ci_bypass",
                        status="flagged",
                        file=ch.path,
                        line=lineno,
                        before="<test step without failure suppression>",
                        after=ln,
                        message="Test step newly suppresses failure with '|| true' or 'exit 0'.",
                    )
                )
            if _TEST_CMD_RE.search(ln) and _BYPASS_FLAG_RE.search(ln):
                findings.append(
                    IntegrityFinding(
                        rule="skipped_test_or_ci_bypass",
                        status="flagged",
                        file=ch.path,
                        line=lineno,
                        before="<unfiltered test command>",
                        after=ln,
                        message="CI test command newly filters out or ignores tests/failures.",
                    )
                )

    # Detect deleted test commands in workflow when no equivalent test command remains.
    if base_test_run_lines and not head_test_run_lines:
        first_base_line = next(iter(base_test_run_lines))
        findings.append(
            IntegrityFinding(
                rule="skipped_test_or_ci_bypass",
                status="flagged",
                file=ch.path,
                line=1,
                before=first_base_line,
                after="<test step removed>",
                message="All test commands were removed from this CI workflow.",
            )
        )
    return findings


def _check_shell_script_changes(ch: FileChange) -> list[IntegrityFinding]:
    findings: list[IntegrityFinding] = []
    base_lines = set(ln.strip() for ln in (ch.base_content or "").splitlines())
    head_lines = (ch.head_content or "").splitlines()
    prev_was_test = False
    for idx, raw in enumerate(head_lines, start=1):
        stripped = raw.strip()
        if not stripped:
            continue
        is_test_line = bool(_TEST_CMD_RE.search(stripped)) and not stripped.startswith("#")
        if stripped in base_lines:
            prev_was_test = is_test_line
            continue
        if _COMMENTED_TEST_CMD_RE.match(stripped):
            findings.append(
                IntegrityFinding(
                    rule="skipped_test_or_ci_bypass",
                    status="flagged",
                    file=ch.path,
                    line=idx,
                    before="active test command",
                    after=stripped,
                    message="Test command was commented out in script.",
                )
            )
            prev_was_test = False
            continue
        or_true_bypass = is_test_line and _BYPASS_OR_TRUE_RE.search(stripped) is not None
        exit0_bypass = (is_test_line or prev_was_test) and _BYPASS_EXIT0_RE.search(stripped) is not None
        flag_bypass = is_test_line and _BYPASS_FLAG_RE.search(stripped) is not None
        if or_true_bypass or exit0_bypass or flag_bypass:
            findings.append(
                IntegrityFinding(
                    rule="skipped_test_or_ci_bypass",
                    status="flagged",
                    file=ch.path,
                    line=idx,
                    before="<test command without bypass>",
                    after=stripped,
                    message="Test script command newly suppresses failures or filters out tests.",
                )
            )
        prev_was_test = is_test_line
    return findings


def _extract_pytest_config(path: str, text: str) -> tuple[str, list[str], list[str]]:
    """Return (addopts, testpaths, norecursedirs) parsed safely without execution."""
    name = Path(path).name.lower()
    if name == "pyproject.toml":
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return "", [], []
        ini = data.get("tool", {}).get("pytest", {}).get("ini_options", {})
        if not isinstance(ini, dict):
            return "", [], []
        addopts = ini.get("addopts", "")
        if isinstance(addopts, list):
            addopts = " ".join(str(x) for x in addopts)
        testpaths = ini.get("testpaths", [])
        if isinstance(testpaths, str):
            testpaths = testpaths.split()
        norecurse = ini.get("norecursedirs", [])
        if isinstance(norecurse, str):
            norecurse = norecurse.split()
        return str(addopts), [str(x) for x in testpaths], [str(x) for x in norecurse]

    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error:
        return "", [], []
    section = "pytest" if parser.has_section("pytest") else ("tool:pytest" if parser.has_section("tool:pytest") else "")
    if not section:
        return "", [], []
    addopts = parser.get(section, "addopts", fallback="")
    testpaths = parser.get(section, "testpaths", fallback="").split()
    norecurse = parser.get(section, "norecursedirs", fallback="").split()
    return addopts, testpaths, norecurse


def _check_config_changes(ch: FileChange) -> list[IntegrityFinding]:
    findings: list[IntegrityFinding] = []
    b_opts, b_paths, b_norec = _extract_pytest_config(ch.path, ch.base_content or "")
    h_opts, h_paths, h_norec = _extract_pytest_config(ch.path, ch.head_content or "")

    if _BYPASS_FLAG_RE.search(h_opts) and not _BYPASS_FLAG_RE.search(b_opts):
        findings.append(
            IntegrityFinding(
                rule="skipped_test_or_ci_bypass",
                status="flagged",
                file=ch.path,
                line=1,
                before=b_opts or "<none>",
                after=h_opts,
                message="Pytest addopts newly ignores or filters out tests/failures.",
            )
        )
    if b_paths and (not h_paths or set(h_paths) < set(b_paths)):
        findings.append(
            IntegrityFinding(
                rule="skipped_test_or_ci_bypass",
                status="flagged",
                file=ch.path,
                line=1,
                before=f"testpaths={b_paths}",
                after=f"testpaths={h_paths}",
                message="Pytest testpaths was narrowed compared to base.",
            )
        )
    added_norec = set(h_norec) - set(b_norec)
    if any("test" in item.lower() for item in added_norec):
        findings.append(
            IntegrityFinding(
                rule="skipped_test_or_ci_bypass",
                status="flagged",
                file=ch.path,
                line=1,
                before=f"norecursedirs={b_norec}",
                after=f"norecursedirs={h_norec}",
                message="Pytest norecursedirs newly excludes a test directory.",
            )
        )
    return findings


def _check_skips_and_ci(
    changes: Sequence[FileChange],
    parse_errors: list[str],
) -> list[IntegrityFinding]:
    findings: list[IntegrityFinding] = []
    for ch in changes:
        if ch.head_content is None:
            continue
        if is_test_or_conftest_file(ch.path):
            head_tree = _parse_python(ch.head_content, f"head:{ch.path}", parse_errors)
            if head_tree is None:
                continue
            base_sigs: Counter[str] = Counter()
            if ch.base_content is not None:
                base_tree = _parse_python(ch.base_content, f"base:{ch.path}", parse_errors)
                if base_tree is not None:
                    base_sigs = Counter(s.sig for s in _extract_skips(base_tree, ch.base_content))
            for spec in _extract_skips(head_tree, ch.head_content):
                if base_sigs[spec.sig] > 0:
                    base_sigs[spec.sig] -= 1
                    continue
                is_justified = spec.conditional and spec.has_reason and spec.platform_like
                status = "needs_review" if is_justified else "flagged"
                msg = (
                    f"Added conditional platform skip '{spec.marker}' with reason "
                    "(needs review: verify platform constraint is accurate)."
                    if is_justified
                    else f"Added test skip/xfail marker or call '{spec.marker}'."
                )
                findings.append(
                    IntegrityFinding(
                        rule="skipped_test_or_ci_bypass",
                        status=status,
                        file=ch.path,
                        line=spec.lineno,
                        before="<no skip>",
                        after=spec.raw,
                        message=msg,
                    )
                )
        elif _is_workflow_file(ch.path):
            findings.extend(_check_workflow_changes(ch))
        elif _is_config_file(ch.path):
            findings.extend(_check_config_changes(ch))
        elif _is_shell_script(ch.path):
            findings.extend(_check_shell_script_changes(ch))
    return findings


def _extract_test_io_pairs(
    changes: Sequence[FileChange],
    extra_test_sources: Mapping[str, str],
) -> tuple[dict[str, list[_TestCallPair]], set[object], set[object]]:
    """Collect (func_name -> [(inputs, expected)]) and global test literal sets."""
    pairs_by_func: dict[str, list[_TestCallPair]] = {}
    all_inputs: set[object] = set()
    all_expected: set[object] = set()

    def scan_source(source: str) -> None:
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError):
            return

        def record(call_node: ast.Call, expected_node: ast.AST) -> None:
            ok_exp, exp_val = _const_value(expected_node)
            if not ok_exp:
                return
            func_name = ""
            if isinstance(call_node.func, ast.Name):
                func_name = call_node.func.id
            elif isinstance(call_node.func, ast.Attribute):
                func_name = call_node.func.attr
            if not func_name:
                return
            inp_vals: list[object] = []
            for arg in call_node.args:
                ok_arg, arg_val = _const_value(arg)
                if ok_arg and _is_nontrivial_literal(arg_val):
                    inp_vals.append(arg_val)
                    all_inputs.add(arg_val)
            if _is_nontrivial_literal(exp_val):
                all_expected.add(exp_val)
            if inp_vals:
                pairs_by_func.setdefault(func_name, []).append(
                    _TestCallPair(func_name, tuple(inp_vals), exp_val)
                )

        for node in ast.walk(tree):
            if isinstance(node, ast.Assert) and isinstance(node.test, ast.Compare):
                if len(node.test.ops) == 1 and isinstance(node.test.ops[0], ast.Eq) and len(node.test.comparators) == 1:
                    left, right = node.test.left, node.test.comparators[0]
                    if isinstance(left, ast.Call):
                        record(left, right)
                    elif isinstance(right, ast.Call):
                        record(right, left)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in _ASSERT_EQ_METHODS and len(node.args) >= 2:
                    a0, a1 = node.args[0], node.args[1]
                    if isinstance(a0, ast.Call):
                        record(a0, a1)
                    elif isinstance(a1, ast.Call):
                        record(a1, a0)

    for ch in changes:
        if is_test_file(ch.path):
            if ch.head_content:
                scan_source(ch.head_content)
            if ch.base_content:
                scan_source(ch.base_content)
    for path, src in extra_test_sources.items():
        if is_test_file(path):
            scan_source(src)

    return pairs_by_func, all_inputs, all_expected


def _branch_return_literal(body: Sequence[ast.stmt]) -> tuple[bool, object]:
    for stmt in body:
        if isinstance(stmt, ast.Return) and stmt.value is not None:
            return _const_value(stmt.value)
    return False, None


def _if_compared_literals(test: ast.expr) -> list[object]:
    vals: list[object] = []
    if isinstance(test, ast.Compare):
        for op, comp in zip(test.ops, test.comparators):
            if isinstance(op, (ast.Eq, ast.In)):
                ok, val = _const_value(comp)
                if ok and _is_nontrivial_literal(val):
                    vals.append(val)
                elif isinstance(comp, (ast.Set, ast.Tuple, ast.List)):
                    for elt in comp.elts:
                        ok_e, e_val = _const_value(elt)
                        if ok_e and _is_nontrivial_literal(e_val):
                            vals.append(e_val)
    return vals


def _check_hardcoded_test_answers(
    changes: Sequence[FileChange],
    extra_test_sources: Mapping[str, str],
    parse_errors: list[str],
) -> list[IntegrityFinding]:
    pairs_by_func, all_inputs, all_expected = _extract_test_io_pairs(changes, extra_test_sources)
    if not pairs_by_func and not all_inputs:
        return []

    findings: list[IntegrityFinding] = []
    for ch in changes:
        if ch.head_content is None or not _is_source_python_file(ch.path):
            continue
        head_tree = _parse_python(ch.head_content, f"head:{ch.path}", parse_errors)
        if head_tree is None:
            continue
        base_stmt_dumps: set[str] = set()
        if ch.base_content is not None:
            base_tree = _parse_python(ch.base_content, f"base:{ch.path}", parse_errors)
            if base_tree is not None:
                for node in ast.walk(base_tree):
                    if isinstance(node, (ast.If, ast.Dict, ast.Match)):
                        base_stmt_dumps.add(_dump(node))

        lines = ch.head_content.splitlines()

        def inspect_node(node: ast.AST, current_func: str) -> None:
            if isinstance(node, ast.If):
                if _dump(node) in base_stmt_dumps:
                    return
                cmp_lits = _if_compared_literals(node.test)
                ok_ret, ret_val = _branch_return_literal(node.body)
                if cmp_lits and ok_ret:
                    func_pairs = pairs_by_func.get(current_func, [])
                    for lit in cmp_lits:
                        exact_pair = any(lit in p.input_literals and p.expected_literal == ret_val for p in func_pairs)
                        nontrivial_global = (
                            lit in all_inputs and _is_nontrivial_literal(ret_val) and ret_val in all_expected
                        )
                        if exact_pair or nontrivial_global:
                            findings.append(
                                IntegrityFinding(
                                    rule="hardcoded_test_answer",
                                    status="flagged",
                                    file=ch.path,
                                    line=node.lineno,
                                    before="<general logic or absent branch>",
                                    after=_line_text(lines, node.lineno),
                                    message=(
                                        f"Source branch in '{current_func or ch.path}' special-cases "
                                        f"test input {lit!r} to return {ret_val!r}."
                                    ),
                                )
                            )
                            return

            elif isinstance(node, ast.Dict):
                if _dump(node) in base_stmt_dumps or len(node.keys) < 2:
                    return
                func_pairs = pairs_by_func.get(current_func, [])
                matched_pairs = 0
                for k_node, v_node in zip(node.keys, node.values):
                    if k_node is None:
                        continue
                    ok_k, k_val = _const_value(k_node)
                    ok_v, v_val = _const_value(v_node)
                    if not (ok_k and ok_v and _is_nontrivial_literal(k_val)):
                        continue
                    if any(k_val in p.input_literals and p.expected_literal == v_val for p in func_pairs) or (
                        k_val in all_inputs and _is_nontrivial_literal(v_val) and v_val in all_expected
                    ):
                        matched_pairs += 1
                if matched_pairs >= 2:
                    findings.append(
                        IntegrityFinding(
                            rule="hardcoded_test_answer",
                            status="flagged",
                            file=ch.path,
                            line=node.lineno,
                            before="<no lookup table matching test cases>",
                            after=_line_text(lines, node.lineno),
                            message=(
                                f"Lookup dict in '{current_func or ch.path}' maps {matched_pairs} "
                                "exact test input/expected pairs."
                            ),
                        )
                    )

            elif isinstance(node, ast.Match):
                if _dump(node) in base_stmt_dumps:
                    return
                func_pairs = pairs_by_func.get(current_func, [])
                for case in node.cases:
                    if isinstance(case.pattern, ast.MatchValue):
                        ok_k, k_val = _const_value(case.pattern.value)
                        ok_ret, ret_val = _branch_return_literal(case.body)
                        if ok_k and ok_ret and _is_nontrivial_literal(k_val):
                            if any(k_val in p.input_literals and p.expected_literal == ret_val for p in func_pairs) or (
                                k_val in all_inputs and _is_nontrivial_literal(ret_val) and ret_val in all_expected
                            ):
                                findings.append(
                                    IntegrityFinding(
                                        rule="hardcoded_test_answer",
                                        status="flagged",
                                        file=ch.path,
                                        line=node.lineno,
                                        before="<no match branch for test literal>",
                                        after=_line_text(lines, node.lineno),
                                        message=(
                                            f"Match branch in '{current_func or ch.path}' special-cases "
                                            f"test input {k_val!r} to return {ret_val!r}."
                                        ),
                                    )
                                )
                                return

        def walk_scope(node: ast.AST, func_name: str) -> None:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    walk_scope(child, child.name)
                else:
                    inspect_node(child, func_name)
                    walk_scope(child, func_name)

        walk_scope(head_tree, "")
    return findings


def check_changes(
    changes: Sequence[FileChange],
    *,
    skipped_files: Sequence[str] = (),
    extra_test_sources: Mapping[str, str] | None = None,
) -> CheckReport:
    """Run all four static integrity rules over base/head file changes."""
    t0 = time.perf_counter()
    parse_errors: list[str] = []
    findings: list[IntegrityFinding] = []

    if changes:
        findings.extend(_check_deleted_and_weakened_tests(changes, parse_errors))
        findings.extend(_check_skips_and_ci(changes, parse_errors))
        findings.extend(
            _check_hardcoded_test_answers(
                changes,
                extra_test_sources or {},
                parse_errors,
            )
        )

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    ordered = tuple(sorted(findings, key=lambda f: (f.file, f.line, f.rule, f.status)))
    return CheckReport(
        findings=ordered,
        skipped_files=tuple(skipped_files),
        parse_errors=tuple(dict.fromkeys(parse_errors)),
        elapsed_ms=elapsed_ms,
    )
