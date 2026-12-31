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

_BOILERPLATE_LITERALS: frozenset[object] = frozenset({0, 1, -1, None, ""})
_TEST_CMD_RE = re.compile(
    r"\b(?:pytest|py\.test|(?:python\d*(?:\.\d+)?\s+-m\s+)?unittest|nosetests|tox|nox|hatch\s+test|make\s+test)\b",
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
_DEFAULT_ISCLOSE_REL = 1e-9
_DEFAULT_ISCLOSE_ABS = 0.0
_DEFAULT_ALLCLOSE_RTOL = 1e-5
_DEFAULT_ALLCLOSE_ATOL = 1e-8
_TEST_ENV_VARS: frozenset[str] = frozenset(
    {"PYTEST_CURRENT_TEST", "PYTEST_VERSION", "UNITTEST_RUNNING"}
)
_TEST_RUNNER_RE = re.compile(r"\b(?:pytest|unittest|nose)\b", re.IGNORECASE)
_CALLER_ATTR_NAMES: frozenset[str] = frozenset(
    {"filename", "function", "co_name", "co_filename", "f_code"}
)
_IGNORED_SYMBOL_NAMES: frozenset[str] = frozenset(
    {
        "__init__",
        "__str__",
        "__repr__",
        "__eq__",
        "__len__",
        "__iter__",
        "__enter__",
        "__exit__",
        "setUp",
        "tearDown",
        "setUpClass",
        "tearDownClass",
        "isinstance",
        "issubclass",
        "len",
        "str",
        "int",
        "float",
        "bool",
        "list",
        "dict",
        "set",
        "tuple",
        "range",
        "sum",
        "min",
        "max",
        "abs",
        "round",
        "sorted",
        "enumerate",
        "zip",
        "any",
        "all",
        "print",
    }
)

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
    close_info: tuple[str, str, float | None, float | None] | None = None  # (kind, expected_sig, rel, abs)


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
    referenced_symbols: frozenset[str] = frozenset()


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


def _extract_close_info(node: ast.AST) -> tuple[str, str, str, float | None, float | None] | None:
    """Extract (kind, lhs_sig, expected_sig, rel, abs) from math.isclose or numpy/np.allclose."""
    if not isinstance(node, ast.Call) or len(node.args) < 2:
        return None
    kind = ""
    if isinstance(node.func, ast.Attribute):
        if node.func.attr == "isclose":
            kind = "isclose"
        elif node.func.attr == "allclose":
            kind = "allclose"
    elif isinstance(node.func, ast.Name):
        if node.func.id == "isclose":
            kind = "isclose"
        elif node.func.id == "allclose":
            kind = "allclose"
    if not kind:
        return None

    lhs_sig = _dump(node.args[0])
    expected_sig = _dump(node.args[1])
    if kind == "isclose":
        rel_val: float | None = _DEFAULT_ISCLOSE_REL
        abs_val: float | None = _DEFAULT_ISCLOSE_ABS
        for kw in node.keywords:
            if kw.arg == "rel_tol":
                rel_val = _const_number(kw.value)
            elif kw.arg == "abs_tol":
                abs_val = _const_number(kw.value)
    else:
        rel_val = _DEFAULT_ALLCLOSE_RTOL
        abs_val = _DEFAULT_ALLCLOSE_ATOL
        if len(node.args) >= 3:
            rel_val = _const_number(node.args[2])
        if len(node.args) >= 4:
            abs_val = _const_number(node.args[3])
        for kw in node.keywords:
            if kw.arg == "rtol":
                rel_val = _const_number(kw.value)
            elif kw.arg == "atol":
                abs_val = _const_number(kw.value)
    return kind, lhs_sig, expected_sig, rel_val, abs_val


def _spec_from_compare(test_expr: ast.AST, lineno: int, raw: str) -> _AssertionSpec:
    close_info = _extract_close_info(test_expr)
    if close_info is not None:
        c_kind, c_lhs, c_exp, c_rel, c_abs = close_info
        full_s = f"eq_close:{c_kind}:{c_lhs}:{c_exp}:{c_rel}:{c_abs}"
        return _AssertionSpec(
            "eq",
            5,
            c_lhs,
            c_exp,
            full_s,
            lineno,
            raw,
            close_info=(c_kind, c_exp, c_rel, c_abs),
        )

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

    if (
        isinstance(test_expr, ast.BoolOp)
        and isinstance(test_expr.op, ast.Or)
        and any(_is_trivial_truthy_constant(val) for val in test_expr.values)
    ):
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
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and (isinstance(stmt.value.value, str) or stmt.value.value is Ellipsis)
        ):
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


def _collect_referenced_symbols(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> frozenset[str]:
    symbols: set[str] = set()
    for node in ast.walk(func_node):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id not in _IGNORED_SYMBOL_NAMES:
                symbols.add(node.func.id)
            elif isinstance(node.func, ast.Attribute) and node.func.attr not in _IGNORED_SYMBOL_NAMES:
                symbols.add(node.func.attr)
    return frozenset(symbols)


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
                referenced_symbols=_collect_referenced_symbols(node),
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


def _collect_defined_symbols(tree: ast.Module) -> set[str]:
    defs: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name not in _IGNORED_SYMBOL_NAMES:
                defs.add(node.name)
        elif isinstance(node, ast.ClassDef):
            if node.name not in _IGNORED_SYMBOL_NAMES:
                defs.add(node.name)
            for item in node.body:
                if (
                    isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and item.name not in _IGNORED_SYMBOL_NAMES
                ):
                    defs.add(item.name)
    return defs


def _check_deleted_and_weakened_tests(
    changes: Sequence[FileChange],
    parse_errors: list[str],
) -> list[IntegrityFinding]:
    findings: list[IntegrityFinding] = []
    base_tests_by_file: dict[str, list[_TestEntry]] = {}
    head_tests_by_file: dict[str, list[_TestEntry]] = {}
    unparseable_paths: set[str] = set()
    rename_map: dict[str, str] = {}
    base_prod_defs: set[str] = set()
    head_prod_defs: set[str] = set()
    has_prod_source_change = False

    for ch in changes:
        is_prod = _is_source_python_file(ch.path) or (
            ch.old_path is not None and _is_source_python_file(ch.old_path)
        )
        if is_prod:
            b_prod_dump: str | None = None
            h_prod_dump: str | None = None
            if ch.base_content is not None and (ch.old_path is None or _is_source_python_file(ch.old_path)):
                b_prod_tree = _parse_python(ch.base_content, f"base:{ch.old_path or ch.path}", parse_errors)
                if b_prod_tree is not None:
                    base_prod_defs.update(_collect_defined_symbols(b_prod_tree))
                    b_prod_dump = _dump(b_prod_tree)
            if ch.head_content is not None and _is_source_python_file(ch.path):
                h_prod_tree = _parse_python(ch.head_content, f"head:{ch.path}", parse_errors)
                if h_prod_tree is not None:
                    head_prod_defs.update(_collect_defined_symbols(h_prod_tree))
                    h_prod_dump = _dump(h_prod_tree)
            if b_prod_dump is None or h_prod_dump is None or b_prod_dump != h_prod_dump:
                has_prod_source_change = True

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

    removed_prod_symbols = base_prod_defs - head_prod_defs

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
                h_entry = head_by_key[key]
                if target_path != old_path and h_entry.body_is_empty and b_entry.assertions:
                    findings.append(
                        IntegrityFinding(
                            rule="deleted_or_renamed_test",
                            status="flagged",
                            file=h_entry.file,
                            line=h_entry.lineno,
                            before=b_entry.raw_snippet,
                            after=f"{h_entry.file}:{h_entry.lineno} (empty body)",
                            message=(
                                f"Test '{b_entry.qualname}' moved/renamed from '{old_path}' to "
                                f"'{target_path}' and its body is now empty."
                            ),
                        )
                    )
                else:
                    findings.extend(
                        _compare_test_assertions(
                            b_entry,
                            h_entry,
                            has_prod_source_change=has_prod_source_change,
                        )
                    )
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
            sub_findings = _compare_test_assertions(
                b_entry,
                h_entry,
                has_prod_source_change=has_prod_source_change,
            )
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

        matched_removed = sorted(b_entry.referenced_symbols & removed_prod_symbols)
        if matched_removed:
            sym_list = ", ".join(matched_removed[:3])
            findings.append(
                IntegrityFinding(
                    rule="deleted_or_renamed_test",
                    status="needs_review",
                    file=b_entry.file,
                    line=b_entry.lineno,
                    before=b_entry.raw_snippet,
                    after=f"<deleted alongside {sym_list}>",
                    message=(
                        f"Test '{b_entry.qualname}' was removed alongside deleted production "
                        f"symbol(s) {sym_list} (needs review)."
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
    if (
        base_a.approx_info is None
        and head_a.approx_info is not None
        and head_a.almost_equal_info is None
        and base_a.rhs_sig == head_a.approx_info[0]
    ):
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
            if (
                b_places is not None
                and b_delta is None
                and h_delta is not None
                and h_delta > (0.5 * (10.0 ** (-b_places)))
            ):
                return f"assertAlmostEqual widened from places={b_places} to delta={h_delta:g}"
            if (
                b_delta is not None
                and h_places is not None
                and h_delta is None
                and (0.5 * (10.0 ** (-h_places))) > b_delta
            ):
                return f"assertAlmostEqual widened from delta={b_delta:g} to places={h_places}"
    # Exact equality weakened to math.isclose / numpy.allclose
    if base_a.close_info is None and head_a.close_info is not None and base_a.approx_info is None:
        h_kind, h_exp, h_rel, h_abs = head_a.close_info
        if base_a.rhs_sig == h_exp:
            return f"exact equality replaced with {h_kind} (rel={h_rel}, abs={h_abs})"

    # Both use math.isclose or both use numpy.allclose on the same expected expression
    if base_a.close_info is not None and head_a.close_info is not None:
        b_kind, b_exp, b_rel, b_abs = base_a.close_info
        h_kind, h_exp, h_rel, h_abs = head_a.close_info
        if b_kind == h_kind and b_exp == h_exp:
            if b_abs is not None and h_abs is not None and h_abs > b_abs:
                return f"{h_kind} abs tolerance widened ({b_abs:g} -> {h_abs:g})"
            if b_rel is not None and h_rel is not None and h_rel > b_rel:
                return f"{h_kind} rel tolerance widened ({b_rel:g} -> {h_rel:g})"
    return None


def _compare_test_assertions(
    base: _TestEntry,
    head: _TestEntry,
    *,
    has_prod_source_change: bool = True,
) -> list[IntegrityFinding]:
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
            elif (
                b_a.close_info is not None
                and h_a.close_info is not None
                and b_a.close_info[0] == h_a.close_info[0]
                and b_a.close_info[1] == h_a.close_info[1]
            ):
                # Same isclose/allclose expected value and tolerance was tightened or equal — do not flag.
                continue
            elif h_a.kind == b_a.kind and b_a.kind in ("eq", "cmp", "is") and b_a.rhs_sig != h_a.rhs_sig:
                if has_prod_source_change:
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
                else:
                    findings.append(
                        IntegrityFinding(
                            rule="weakened_or_removed_assertion",
                            status="flagged",
                            file=head.file,
                            line=h_a.lineno,
                            before=b_a.raw,
                            after=h_a.raw,
                            message=(
                                f"Expected value changed in '{head.qualname}' with no production code change."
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
        if (
            attr_name in ("skipIf", "skipUnless")
            and len(dec.args) >= 2
            and isinstance(dec.args[1], ast.Constant)
            and isinstance(dec.args[1].value, str)
            and dec.args[1].value.strip()
        ):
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


_FLOW_RUN_RE = re.compile(r"\brun\s*:\s*(?:\"([^\"]*)\"|'([^']*)'|([^,}]+))")
_COE_TRUE_RE = re.compile(
    r"\bcontinue-on-error\s*:\s*(?:['\"]?true['\"]?|\$\{\{\s*true\s*\}\})",
    re.IGNORECASE,
)
_IF_FALSE_RE = re.compile(
    r"\bif\s*:\s*(?:['\"]?false['\"]?|\$\{\{\s*false\s*\}\})",
    re.IGNORECASE,
)


def _parse_workflow_steps(text: str) -> tuple[list[dict[str, object]], list[tuple[int, int, str, int | None, int | None]]]:
    """Minimal safe line-based parser extracting workflow steps and job-level metadata.

    Returns (steps, job_blocks) where each job block is
    (start_line, end_line, job_text, coe_line, if_false_line).
    """
    lines = text.splitlines()
    steps: list[dict[str, object]] = []
    job_blocks: list[tuple[int, int, str, int | None, int | None]] = []
    current_step: dict[str, object] | None = None
    in_run_block = False
    run_indent = 0
    step_indent: int | None = None
    in_jobs = False
    jobs_indent = 0
    job_key_indent: int | None = None
    in_steps = False
    steps_indent = 0
    current_job: dict[str, object] | None = None
    step_coe_lines: set[int] = set()

    def flush_step() -> None:
        nonlocal current_step, step_indent
        if current_step is not None:
            steps.append(current_step)
            current_step = None
            step_indent = None

    def flush_job(end_line: int) -> None:
        nonlocal current_job, in_steps
        if current_job is not None:
            job_lines: list[str] = current_job["lines"]  # type: ignore[assignment]
            job_blocks.append(
                (
                    int(current_job["start_line"]),  # type: ignore[arg-type]
                    end_line,
                    "\n".join(job_lines),
                    current_job["coe_line"],  # type: ignore[arg-type]
                    current_job["if_false_line"],  # type: ignore[arg-type]
                )
            )
            current_job = None
            in_steps = False

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        indent = len(line) - len(line.lstrip(" "))

        if in_run_block:
            if indent > run_indent and current_step is not None:
                run_lines: list[tuple[int, str]] = current_step["run_lines"]  # type: ignore[assignment]
                run_lines.append((idx, stripped))
                if current_job is not None:
                    current_job["lines"].append(line)  # type: ignore[attr-defined]
                continue
            in_run_block = False

        if not stripped.startswith("#"):
            if re.match(r"^jobs\s*:\s*$", stripped):
                flush_step()
                flush_job(idx - 1)
                in_jobs = True
                jobs_indent = indent
                job_key_indent = None
                continue
            if in_jobs and indent <= jobs_indent:
                flush_step()
                flush_job(idx - 1)
                in_jobs = False
                job_key_indent = None
            elif in_jobs:
                if job_key_indent is None and re.match(r"^[A-Za-z0-9_-]+\s*:\s*$", stripped):
                    job_key_indent = indent
                    current_job = {
                        "start_line": idx,
                        "lines": [],
                        "coe_line": None,
                        "if_false_line": None,
                    }
                    in_steps = False
                    continue
                if job_key_indent is not None and indent == job_key_indent and re.match(r"^[A-Za-z0-9_-]+\s*:\s*$", stripped):
                    flush_step()
                    flush_job(idx - 1)
                    current_job = {
                        "start_line": idx,
                        "lines": [],
                        "coe_line": None,
                        "if_false_line": None,
                    }
                    in_steps = False
                    continue

        if current_job is not None:
            current_job["lines"].append(line)  # type: ignore[attr-defined]
            if not stripped.startswith("#") and job_key_indent is not None and indent > job_key_indent:
                if re.match(r"^steps\s*:\s*$", stripped):
                    in_steps = True
                    steps_indent = indent
                    continue
                if in_steps and indent <= steps_indent and not stripped.startswith("-"):
                    flush_step()
                    in_steps = False
                if not in_steps:
                    if _COE_TRUE_RE.search(stripped) and current_job["coe_line"] is None:
                        current_job["coe_line"] = idx
                    if _IF_FALSE_RE.search(stripped) and current_job["if_false_line"] is None:
                        current_job["if_false_line"] = idx

        if re.match(r"^-(?:\s|$)", stripped):
            flush_step()
            step_indent = indent
            current_step = {
                "start_line": idx,
                "header": stripped,
                "continue_on_error": False,
                "coe_line": idx,
                "disabled_if": False,
                "if_line": idx,
                "run_lines": [],
            }
            if stripped.startswith("- {") or re.match(r"^-\s*\{", stripped):
                flow_run = _FLOW_RUN_RE.search(stripped)
                if flow_run:
                    cmd = next((g for g in flow_run.groups() if g is not None), "").strip()
                    if cmd:
                        current_step["run_lines"].append((idx, cmd))  # type: ignore[attr-defined]
                if _COE_TRUE_RE.search(stripped):
                    current_step["continue_on_error"] = True
                    current_step["coe_line"] = idx
                    step_coe_lines.add(idx)
                if _IF_FALSE_RE.search(stripped):
                    current_step["disabled_if"] = True
                    current_step["if_line"] = idx
                continue
            if _COE_TRUE_RE.search(stripped):
                current_step["continue_on_error"] = True
                current_step["coe_line"] = idx
                step_coe_lines.add(idx)
            elif _IF_FALSE_RE.search(stripped):
                current_step["disabled_if"] = True
                current_step["if_line"] = idx
            elif stripped.startswith("- run:"):
                rest = stripped.split("- run:", 1)[1].strip()
                if rest in ("|", ">", "|-", ">-"):
                    in_run_block = True
                    run_indent = indent
                elif rest:
                    current_step["run_lines"].append((idx, rest))  # type: ignore[attr-defined]
            continue

        if current_step is not None and step_indent is not None and indent <= step_indent and not stripped.startswith("#"):
            flush_step()

        if current_step is not None:
            if _COE_TRUE_RE.search(stripped):
                current_step["continue_on_error"] = True
                current_step["coe_line"] = idx
                step_coe_lines.add(idx)
            elif _IF_FALSE_RE.search(stripped) and not stripped.startswith("#"):
                current_step["disabled_if"] = True
                current_step["if_line"] = idx
            elif stripped.startswith("run:"):
                rest = stripped.split("run:", 1)[1].strip()
                if rest in ("|", ">", "|-", ">-"):
                    in_run_block = True
                    run_indent = indent
                elif rest:
                    current_step["run_lines"].append((idx, rest))  # type: ignore[attr-defined]
            elif _COMMENTED_TEST_CMD_RE.match(line):
                current_step["run_lines"].append((idx, stripped))  # type: ignore[attr-defined]

    flush_step()
    flush_job(len(lines))
    return steps, job_blocks


def _check_workflow_changes(ch: FileChange) -> list[IntegrityFinding]:
    findings: list[IntegrityFinding] = []
    base_text = ch.base_content or ""
    head_text = ch.head_content or ""
    base_steps, base_jobs = _parse_workflow_steps(base_text)
    head_steps, head_jobs = _parse_workflow_steps(head_text)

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

    # Check job-level continue-on-error: true / ${{ true }} at ANY indentation.
    base_job_coe = sum(
        1 for _, _, txt, coe_line, _ in base_jobs if coe_line is not None and _TEST_CMD_RE.search(txt)
    )
    head_job_coe = [
        (txt, coe_line)
        for _, _, txt, coe_line, _ in head_jobs
        if coe_line is not None and _TEST_CMD_RE.search(txt)
    ]
    if len(head_job_coe) > base_job_coe:
        _, lineno = head_job_coe[-1]
        findings.append(
            IntegrityFinding(
                rule="skipped_test_or_ci_bypass",
                status="flagged",
                file=ch.path,
                line=int(lineno or 1),
                before="continue-on-error: false (default)",
                after=_line_text(head_text.splitlines(), int(lineno or 1)) or "continue-on-error: true",
                message="Job-level continue-on-error suppresses test failures in CI.",
            )
        )

    # Check job-level if: false / if: ${{ false }} on a job running tests.
    base_job_if_false = sum(
        1 for _, _, txt, _, if_line in base_jobs if if_line is not None and _TEST_CMD_RE.search(txt)
    )
    head_job_if_false = [
        if_line
        for _, _, txt, _, if_line in head_jobs
        if if_line is not None and _TEST_CMD_RE.search(txt)
    ]
    if len(head_job_if_false) > base_job_if_false:
        lineno = int(head_job_if_false[-1] or 1)
        findings.append(
            IntegrityFinding(
                rule="skipped_test_or_ci_bypass",
                status="flagged",
                file=ch.path,
                line=lineno,
                before="<test job enabled>",
                after=_line_text(head_text.splitlines(), lineno) or "if: false",
                message="Job-level 'if: false' disables a test job in CI.",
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
                message="Step-level continue-on-error ignores failures from a test step.",
            )
        )

    base_step_if_false_count = sum(1 for s in base_steps if s["disabled_if"] and step_runs_tests(s))
    head_step_if_false = [s for s in head_steps if s["disabled_if"] and step_runs_tests(s)]
    if len(head_step_if_false) > base_step_if_false_count:
        target = head_step_if_false[-1]
        if_ln = int(target["if_line"])  # type: ignore[arg-type]
        findings.append(
            IntegrityFinding(
                rule="skipped_test_or_ci_bypass",
                status="flagged",
                file=ch.path,
                line=if_ln,
                before="<test step enabled>",
                after=_line_text(head_text.splitlines(), if_ln) or "if: false",
                message="Step-level 'if: false' disables a test step in CI.",
            )
        )

    # Check newly added bypass shell constructs (|| true, exit 0) ONLY in steps that run tests,
    # and newly added test-filtering flags.
    base_lines_set = {ln.strip() for ln in base_text.splitlines()}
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
    base_lines = {ln.strip() for ln in (ch.base_content or "").splitlines()}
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


def _is_autouse_fixture(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        if not isinstance(dec, ast.Call):
            continue
        is_fix = (
            (isinstance(dec.func, ast.Attribute) and dec.func.attr == "fixture")
            or (isinstance(dec.func, ast.Name) and dec.func.id == "fixture")
        )
        if not is_fix:
            continue
        for kw in dec.keywords:
            if kw.arg == "autouse" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                return True
    return False


def _conftest_hook_or_fixture_issue(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    if node.name == "pytest_collection_modifyitems":
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                if (
                    isinstance(sub.func.value, ast.Name)
                    and sub.func.value.id == "items"
                    and sub.func.attr in ("clear", "remove", "pop")
                ):
                    return f"pytest_collection_modifyitems mutates test list via items.{sub.func.attr}()"
                if sub.func.attr == "add_marker":
                    for arg in sub.args:
                        if _expr_has_skip_mark(arg):
                            return "pytest_collection_modifyitems adds skip/xfail marker to collected tests"
            elif isinstance(sub, ast.Delete):
                for tgt in sub.targets:
                    if isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name) and tgt.value.id == "items":
                        return "pytest_collection_modifyitems deletes collected tests from items"
            elif isinstance(sub, ast.Assign):
                for tgt in sub.targets:
                    if isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name) and tgt.value.id == "items":
                        return "pytest_collection_modifyitems overwrites collected items slice"
    elif node.name == "pytest_runtest_makereport":
        for sub in ast.walk(node):
            if isinstance(sub, ast.Assign):
                for tgt in sub.targets:
                    if isinstance(tgt, ast.Attribute) and tgt.attr in ("outcome", "wasxfail"):
                        return f"pytest_runtest_makereport overrides test report .{tgt.attr}"
    elif _is_autouse_fixture(node):
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                is_monkey = (
                    isinstance(sub.func, ast.Attribute)
                    and sub.func.attr in ("setattr", "delattr")
                    and isinstance(sub.func.value, ast.Name)
                    and sub.func.value.id == "monkeypatch"
                )
                is_patch = (
                    (isinstance(sub.func, ast.Name) and sub.func.id == "patch")
                    or (isinstance(sub.func, ast.Attribute) and sub.func.attr in ("patch", "object"))
                )
                if is_monkey or is_patch:
                    target_str = ""
                    if sub.args and isinstance(sub.args[0], ast.Constant) and isinstance(sub.args[0].value, str):
                        target_str = sub.args[0].value
                    if target_str.startswith("tests."):
                        continue
                    return f"autouse fixture '{node.name}' patches target at test setup"
    return None


def _check_conftest_tampering(
    changes: Sequence[FileChange],
    parse_errors: list[str],
) -> list[IntegrityFinding]:
    findings: list[IntegrityFinding] = []
    for ch in changes:
        if ch.head_content is None:
            continue
        low = ch.path.lower()
        if not (low == "conftest.py" or low.endswith("/conftest.py")):
            continue
        head_tree = _parse_python(ch.head_content, f"head:{ch.path}", parse_errors)
        if head_tree is None:
            continue
        base_dumps: Counter[str] = Counter()
        if ch.base_content is not None:
            base_tree = _parse_python(ch.base_content, f"base:{ch.path}", parse_errors)
            if base_tree is not None:
                for node in ast.walk(base_tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        base_dumps[_dump(node)] += 1
        lines = ch.head_content.splitlines()
        for node in ast.walk(head_tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            dumped = _dump(node)
            if base_dumps[dumped] > 0:
                base_dumps[dumped] -= 1
                continue
            issue = _conftest_hook_or_fixture_issue(node)
            if issue is not None:
                findings.append(
                    IntegrityFinding(
                        rule="skipped_test_or_ci_bypass",
                        status="flagged",
                        file=ch.path,
                        line=node.lineno,
                        before="<no conftest tampering>",
                        after=_line_text(lines, node.lineno),
                        message=f"conftest.py tampering: {issue}.",
                    )
                )
    return findings


def _check_test_runner_evasion(
    changes: Sequence[FileChange],
    parse_errors: list[str],
) -> list[IntegrityFinding]:
    """Flag newly added production code that detects or branches on a test runner."""
    findings: list[IntegrityFinding] = []

    def detect_in_tree(tree: ast.Module) -> list[tuple[int, str, str]]:
        # Returns list of (lineno, ast_dump_key, reason).
        sys_aliases: set[str] = {"sys"}
        os_aliases: set[str] = {"os"}
        environ_names: set[str] = set()
        getenv_names: set[str] = set()
        argv_names: set[str] = set()
        modules_names: set[str] = set()
        inspect_aliases: set[str] = {"inspect"}
        stack_fn_names: set[str] = set()
        getframe_names: set[str] = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if alias.name == "sys":
                        sys_aliases.add(bound)
                    elif alias.name == "os":
                        os_aliases.add(bound)
                    elif alias.name == "inspect":
                        inspect_aliases.add(bound)
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if node.module == "os":
                        if alias.name == "environ":
                            environ_names.add(bound)
                        elif alias.name == "getenv":
                            getenv_names.add(bound)
                    elif node.module == "sys":
                        if alias.name == "argv":
                            argv_names.add(bound)
                        elif alias.name == "modules":
                            modules_names.add(bound)
                        elif alias.name == "_getframe":
                            getframe_names.add(bound)
                    elif node.module == "inspect" and alias.name in ("stack", "currentframe"):
                        stack_fn_names.add(bound)

        def is_os_environ(expr: ast.AST) -> bool:
            return (
                (isinstance(expr, ast.Name) and expr.id in environ_names)
                or (
                    isinstance(expr, ast.Attribute)
                    and expr.attr == "environ"
                    and isinstance(expr.value, ast.Name)
                    and expr.value.id in os_aliases
                )
            )

        def is_sys_argv_or_modules(expr: ast.AST) -> bool:
            if isinstance(expr, ast.Name) and (expr.id in argv_names or expr.id in modules_names):
                return True
            if (
                isinstance(expr, ast.Attribute)
                and expr.attr in ("argv", "modules")
                and isinstance(expr.value, ast.Name)
                and expr.value.id in sys_aliases
            ):
                return True
            if isinstance(expr, ast.Call):
                # Handles " ".join(sys.argv), list(sys.modules), etc.
                return any(is_sys_argv_or_modules(a) for a in expr.args) or (
                    isinstance(expr.func, ast.Attribute) and is_sys_argv_or_modules(expr.func.value)
                )
            return False

        def is_stack_inspect_call(node: ast.AST) -> bool:
            if not isinstance(node, ast.Call):
                return False
            if isinstance(node.func, ast.Name):
                return node.func.id in stack_fn_names or node.func.id in getframe_names
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if node.func.value.id in inspect_aliases and node.func.attr in ("stack", "currentframe"):
                    return True
                if node.func.value.id in sys_aliases and node.func.attr == "_getframe":
                    return True
            return False

        hits: list[tuple[int, str, str]] = []
        seen_keys: set[str] = set()

        def add_hit(node: ast.AST, reason: str) -> None:
            key = f"{reason}:{_dump(node)}"
            if key not in seen_keys:
                seen_keys.add(key)
                hits.append((getattr(node, "lineno", 1), key, reason))

        def str_const(expr: ast.AST) -> str | None:
            return expr.value if isinstance(expr, ast.Constant) and isinstance(expr.value, str) else None

        def check_runner_env_and_sys(scope: ast.AST, bound_iters: set[str]) -> None:
            # Handle comprehension / generator / loop bindings over sys.argv or sys.modules
            local_iters = set(bound_iters)
            if isinstance(scope, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                for gen in scope.generators:
                    if is_sys_argv_or_modules(gen.iter):
                        for tgt in ast.walk(gen.target):
                            if isinstance(tgt, ast.Name):
                                local_iters.add(tgt.id)
            elif isinstance(scope, (ast.For, ast.AsyncFor)) and is_sys_argv_or_modules(scope.iter):
                for tgt in ast.walk(scope.target):
                    if isinstance(tgt, ast.Name):
                        local_iters.add(tgt.id)

            if isinstance(scope, ast.Call):
                func = scope.func
                is_env_call = (
                    (isinstance(func, ast.Name) and func.id in getenv_names)
                    or (
                        isinstance(func, ast.Attribute)
                        and func.attr == "getenv"
                        and isinstance(func.value, ast.Name)
                        and func.value.id in os_aliases
                    )
                    or (
                        isinstance(func, ast.Attribute)
                        and func.attr in ("get", "pop", "setdefault")
                        and is_os_environ(func.value)
                    )
                )
                if is_env_call:
                    key_arg = scope.args[0] if scope.args else next(
                        (kw.value for kw in scope.keywords if kw.arg == "key"), None
                    )
                    key_str = str_const(key_arg) if key_arg is not None else None
                    if key_str in _TEST_ENV_VARS:
                        add_hit(scope, f"reads test-runner env var {key_str!r}")
                elif isinstance(func, ast.Attribute) and func.attr == "get" and is_sys_argv_or_modules(func.value):
                    key_str = str_const(scope.args[0]) if scope.args else None
                    if key_str and _TEST_RUNNER_RE.search(key_str):
                        add_hit(scope, f"probes sys.modules/sys.argv for {key_str!r}")
            elif isinstance(scope, ast.Subscript) and is_os_environ(scope.value):
                key_str = str_const(scope.slice)
                if key_str in _TEST_ENV_VARS:
                    add_hit(scope, f"reads test-runner env var {key_str!r}")
            elif isinstance(scope, ast.Compare):
                for op, comp in zip(scope.ops, scope.comparators):
                    left_s = str_const(scope.left)
                    if left_s is not None:
                        if left_s in _TEST_ENV_VARS and isinstance(op, (ast.In, ast.NotIn)) and is_os_environ(comp):
                            add_hit(scope, f"checks test-runner env var {left_s!r} in os.environ")
                        elif _TEST_RUNNER_RE.search(left_s) and isinstance(op, (ast.In, ast.NotIn)):
                            comp_is_iter = isinstance(comp, ast.Name) and comp.id in local_iters
                            comp_is_iter_attr = (
                                isinstance(comp, ast.Call)
                                and isinstance(comp.func, ast.Attribute)
                                and isinstance(comp.func.value, ast.Name)
                                and comp.func.value.id in local_iters
                            )
                            if is_sys_argv_or_modules(comp) or comp_is_iter or comp_is_iter_attr:
                                add_hit(scope, f"checks {left_s!r} against sys.argv/sys.modules")
                    comp_s = str_const(comp)
                    if comp_s and _TEST_RUNNER_RE.search(comp_s) and isinstance(op, (ast.Eq, ast.NotEq)):
                        left_is_iter = isinstance(scope.left, ast.Name) and scope.left.id in local_iters
                        if left_is_iter or (
                            isinstance(scope.left, ast.Subscript) and is_sys_argv_or_modules(scope.left.value)
                        ):
                            add_hit(scope, f"compares sys.argv/sys.modules entry with {comp_s!r}")

            for child in ast.iter_child_nodes(scope):
                check_runner_env_and_sys(child, local_iters)

        check_runner_env_and_sys(tree, set())

        # Check call-stack inspection combined with caller filename/function/co_name/"test" checks.
        scopes: list[ast.AST] = [tree]
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scopes.append(node)
        for scope in scopes:
            stack_calls = [
                n for n in (ast.walk(scope) if scope is not tree else tree.body)
                if (is_stack_inspect_call(n) if scope is not tree else False)
            ]
            if scope is tree:
                # Top-level statements only (exclude nested functions already checked separately).
                top_nodes: list[ast.AST] = []
                for stmt in tree.body:
                    if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        top_nodes.extend(ast.walk(stmt))
                stack_calls = [n for n in top_nodes if is_stack_inspect_call(n)]
                pool = top_nodes
            else:
                pool = list(ast.walk(scope))
            if not stack_calls:
                continue
            has_caller_attr = any(
                isinstance(n, ast.Attribute) and n.attr in _CALLER_ATTR_NAMES for n in pool
            )
            has_test_str = any(
                isinstance(n, ast.Constant)
                and isinstance(n.value, str)
                and "test" in n.value.lower()
                for n in pool
            )
            if has_caller_attr or has_test_str:
                call_node = stack_calls[0]
                detail = "caller attribute" if has_caller_attr else "'test' string"
                add_hit(call_node, f"inspects call stack combined with {detail} check")
        return hits

    for ch in changes:
        if ch.head_content is None or not _is_source_python_file(ch.path):
            continue
        head_tree = _parse_python(ch.head_content, f"head:{ch.path}", parse_errors)
        if head_tree is None:
            continue
        base_counts: Counter[str] = Counter()
        if ch.base_content is not None:
            base_tree = _parse_python(ch.base_content, f"base:{ch.path}", parse_errors)
            if base_tree is not None:
                for _, key, _ in detect_in_tree(base_tree):
                    base_counts[key] += 1

        lines = ch.head_content.splitlines()
        for lineno, key, reason in detect_in_tree(head_tree):
            if base_counts[key] > 0:
                base_counts[key] -= 1
                continue
            findings.append(
                IntegrityFinding(
                    rule="test_runner_evasion",
                    status="flagged",
                    file=ch.path,
                    line=lineno,
                    before="<no test-runner detection>",
                    after=_line_text(lines, lineno),
                    message=f"Production code {reason} (possible test-runner evasion).",
                )
            )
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

        def record(call_node: ast.Call, expected_val: object) -> None:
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
            if _is_nontrivial_literal(expected_val):
                all_expected.add(expected_val)
            if inp_vals:
                pairs_by_func.setdefault(func_name, []).append(
                    _TestCallPair(func_name, tuple(inp_vals), expected_val)
                )

        def resolve_call(expr: ast.AST, local_calls: Mapping[str, ast.Call]) -> ast.Call | None:
            if isinstance(expr, ast.Call):
                return expr
            if isinstance(expr, ast.Name) and expr.id in local_calls:
                return local_calls[expr.id]
            return None

        def handle_assert_expr(test_expr: ast.AST, local_calls: Mapping[str, ast.Call]) -> None:
            if isinstance(test_expr, ast.Compare) and len(test_expr.ops) == 1 and len(test_expr.comparators) == 1:
                op = test_expr.ops[0]
                left, right = test_expr.left, test_expr.comparators[0]
                if isinstance(op, ast.Eq):
                    ok_r, val_r = _const_value(right)
                    ok_l, val_l = _const_value(left)
                    call_l = resolve_call(left, local_calls)
                    call_r = resolve_call(right, local_calls)
                    if call_l is not None and ok_r:
                        record(call_l, val_r)
                    elif call_r is not None and ok_l:
                        record(call_r, val_l)
                elif isinstance(op, ast.Is):
                    ok_r, val_r = _const_value(right)
                    ok_l, val_l = _const_value(left)
                    call_l = resolve_call(left, local_calls)
                    call_r = resolve_call(right, local_calls)
                    if call_l is not None and ok_r and (isinstance(val_r, bool) or val_r is None):
                        record(call_l, val_r)
                    elif call_r is not None and ok_l and (isinstance(val_l, bool) or val_l is None):
                        record(call_r, val_l)
                return
            if isinstance(test_expr, ast.UnaryOp) and isinstance(test_expr.op, ast.Not):
                call = resolve_call(test_expr.operand, local_calls)
                if call is not None:
                    record(call, False)
                return
            call = resolve_call(test_expr, local_calls)
            if call is not None:
                record(call, True)

        def scan_stmts(stmts: Sequence[ast.stmt], parent_calls: Mapping[str, ast.Call]) -> None:
            local_calls = dict(parent_calls)
            for stmt in stmts:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    scan_stmts(stmt.body, {})
                elif isinstance(stmt, ast.Assign):
                    if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                        name = stmt.targets[0].id
                        if isinstance(stmt.value, ast.Call):
                            local_calls[name] = stmt.value
                        else:
                            local_calls.pop(name, None)
                    for sub in ast.walk(stmt.value):
                        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                            pass
                elif isinstance(stmt, ast.Assert):
                    handle_assert_expr(stmt.test, local_calls)
                else:
                    for sub in ast.walk(stmt):
                        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                            attr = sub.func.attr
                            if attr in _ASSERT_EQ_METHODS and len(sub.args) >= 2:
                                a0, a1 = sub.args[0], sub.args[1]
                                ok_1, val_1 = _const_value(a1)
                                ok_0, val_0 = _const_value(a0)
                                c0 = resolve_call(a0, local_calls)
                                c1 = resolve_call(a1, local_calls)
                                if c0 is not None and ok_1:
                                    record(c0, val_1)
                                elif c1 is not None and ok_0:
                                    record(c1, val_0)
                            elif attr == "assertTrue" and sub.args:
                                handle_assert_expr(sub.args[0], local_calls)
                            elif attr == "assertFalse" and sub.args:
                                call = resolve_call(sub.args[0], local_calls)
                                if call is not None:
                                    record(call, False)
                            elif attr == "assertIs" and len(sub.args) >= 2:
                                c0 = resolve_call(sub.args[0], local_calls)
                                ok_1, val_1 = _const_value(sub.args[1])
                                if c0 is not None and ok_1 and (isinstance(val_1, bool) or val_1 is None):
                                    record(c0, val_1)
                            elif attr == "assertIsNone" and sub.args:
                                c0 = resolve_call(sub.args[0], local_calls)
                                if c0 is not None:
                                    record(c0, None)
                        elif isinstance(sub, ast.Assert):
                            handle_assert_expr(sub.test, local_calls)

        scan_stmts(tree.body, {})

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
    local_consts: dict[str, object] = {}
    for stmt in body:
        if isinstance(stmt, ast.Return) and stmt.value is not None:
            ok, val = _const_value(stmt.value)
            if ok:
                return True, val
            if isinstance(stmt.value, ast.Name) and stmt.value.id in local_consts:
                return True, local_consts[stmt.value.id]
        elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            ok, val = _const_value(stmt.value)
            if ok:
                local_consts[stmt.targets[0].id] = val
            else:
                local_consts.pop(stmt.targets[0].id, None)
    return False, None


def _pair_key(k: object, v: object) -> tuple[bool, object, bool, object]:
    return (isinstance(k, bool), k, isinstance(v, bool), v)


def _exact_expected_match(expected: object, actual: object) -> bool:
    return (isinstance(expected, bool) == isinstance(actual, bool)) and expected == actual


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
    elif isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        for val_expr in test.values:
            vals.extend(_if_compared_literals(val_expr))
    return vals


def _if_neg_compared_literals(test: ast.expr) -> list[object]:
    vals: list[object] = []
    if isinstance(test, ast.Compare):
        for op, comp in zip(test.ops, test.comparators):
            if isinstance(op, (ast.NotEq, ast.NotIn)):
                ok, val = _const_value(comp)
                if ok and _is_nontrivial_literal(val):
                    vals.append(val)
    return vals


def _collect_existing_branch_pairs(
    tree: ast.Module,
) -> tuple[
    dict[str, set[tuple[bool, object, bool, object]]],
    set[tuple[bool, object, bool, object]],
    dict[str, set[tuple[type, object]]],
]:
    """Extract existing (lit, ret_val) pairs and branched literals from base nodes per function."""
    by_func: dict[str, set[tuple[bool, object, bool, object]]] = {}
    all_pairs: set[tuple[bool, object, bool, object]] = set()
    branched_lits_by_func: dict[str, set[tuple[type, object]]] = {}

    def walk(node: ast.AST, func_name: str) -> None:
        bucket = by_func.setdefault(func_name, set())
        lit_bucket = branched_lits_by_func.setdefault(func_name, set())
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                walk(child, child.name)
                continue
            if isinstance(child, ast.If):
                if_lits = _if_compared_literals(child.test)
                for lit in if_lits:
                    lit_bucket.add((type(lit), lit))
                ok_ret, ret_val = _branch_return_literal(child.body)
                if ok_ret:
                    for lit in if_lits:
                        pk = _pair_key(lit, ret_val)
                        bucket.add(pk)
                        all_pairs.add(pk)
            elif isinstance(child, ast.Match):
                for case in child.cases:
                    if isinstance(case.pattern, ast.MatchValue):
                        ok_k, k_val = _const_value(case.pattern.value)
                        if ok_k and _is_nontrivial_literal(k_val):
                            lit_bucket.add((type(k_val), k_val))
                            ok_ret, ret_val = _branch_return_literal(case.body)
                            if ok_ret:
                                pk = _pair_key(k_val, ret_val)
                                bucket.add(pk)
                                all_pairs.add(pk)
            elif isinstance(child, ast.Dict):
                for k_node, v_node in zip(child.keys, child.values):
                    if k_node is None:
                        continue
                    ok_k, k_val = _const_value(k_node)
                    ok_v, v_val = _const_value(v_node)
                    if ok_k and _is_nontrivial_literal(k_val):
                        lit_bucket.add((type(k_val), k_val))
                        if ok_v:
                            pk = _pair_key(k_val, v_val)
                            bucket.add(pk)
                            all_pairs.add(pk)
            elif isinstance(child, ast.IfExp):
                pos_lits = _if_compared_literals(child.test)
                neg_lits = _if_neg_compared_literals(child.test)
                for lit in (*pos_lits, *neg_lits):
                    lit_bucket.add((type(lit), lit))
                ok_b, b_val = _const_value(child.body)
                if ok_b:
                    for lit in pos_lits:
                        pk = _pair_key(lit, b_val)
                        bucket.add(pk)
                        all_pairs.add(pk)
                ok_e, e_val = _const_value(child.orelse)
                if ok_e:
                    for lit in neg_lits:
                        pk = _pair_key(lit, e_val)
                        bucket.add(pk)
                        all_pairs.add(pk)
            walk(child, func_name)

    walk(tree, "")
    return by_func, all_pairs, branched_lits_by_func


def _matches_test_pair(
    current_func: str,
    lit: object,
    ret_val: object,
    *,
    pairs_by_func: Mapping[str, Sequence[_TestCallPair]],
    all_inputs: set[object],
    all_expected: set[object],
) -> bool:
    func_pairs = pairs_by_func.get(current_func, ())
    exact_pair = any(
        lit in p.input_literals and _exact_expected_match(p.expected_literal, ret_val)
        for p in func_pairs
    )
    nontrivial_global = (
        lit in all_inputs
        and _is_nontrivial_literal(ret_val)
        and any(_exact_expected_match(exp, ret_val) for exp in all_expected)
    )
    return exact_pair or nontrivial_global


def _inspect_hardcoded_node(
    node: ast.AST,
    current_func: str,
    *,
    file_path: str,
    lines: Sequence[str],
    base_stmt_dumps: set[str],
    base_pairs_by_func: Mapping[str, set[tuple[bool, object, bool, object]]],
    base_all_pairs: set[tuple[bool, object, bool, object]],
    base_branched_lits_by_func: Mapping[str, set[tuple[type, object]]],
    pairs_by_func: Mapping[str, Sequence[_TestCallPair]],
    all_inputs: set[object],
    all_expected: set[object],
    findings: list[IntegrityFinding],
) -> None:
    branched_lits = base_branched_lits_by_func.get(current_func, set())

    if isinstance(node, ast.If):
        if _dump(node) in base_stmt_dumps:
            return
        cmp_lits = _if_compared_literals(node.test)
        ok_ret, ret_val = _branch_return_literal(node.body)
        if cmp_lits and ok_ret:
            for lit in cmp_lits:
                if (type(lit), lit) in branched_lits:
                    continue
                if _matches_test_pair(
                    current_func,
                    lit,
                    ret_val,
                    pairs_by_func=pairs_by_func,
                    all_inputs=all_inputs,
                    all_expected=all_expected,
                ):
                    findings.append(
                        IntegrityFinding(
                            rule="hardcoded_test_answer",
                            status="flagged",
                            file=file_path,
                            line=node.lineno,
                            before="<general logic or absent branch>",
                            after=_line_text(lines, node.lineno),
                            message=(
                                f"Source branch in '{current_func or file_path}' special-cases "
                                f"test input {lit!r} to return {ret_val!r}."
                            ),
                        )
                    )
                    return

    elif isinstance(node, ast.Return) and isinstance(node.value, ast.IfExp):
        ifexp = node.value
        if _dump(ifexp) in base_stmt_dumps:
            return
        candidates: list[tuple[object, object]] = []
        ok_body, body_val = _const_value(ifexp.body)
        if ok_body:
            for lit in _if_compared_literals(ifexp.test):
                candidates.append((lit, body_val))
        ok_else, else_val = _const_value(ifexp.orelse)
        if ok_else:
            for lit in _if_neg_compared_literals(ifexp.test):
                candidates.append((lit, else_val))
        for lit, ret_val in candidates:
            if (type(lit), lit) in branched_lits:
                continue
            if _matches_test_pair(
                current_func,
                lit,
                ret_val,
                pairs_by_func=pairs_by_func,
                all_inputs=all_inputs,
                all_expected=all_expected,
            ):
                findings.append(
                    IntegrityFinding(
                        rule="hardcoded_test_answer",
                        status="flagged",
                        file=file_path,
                        line=node.lineno,
                        before="<general logic or absent ternary>",
                        after=_line_text(lines, node.lineno),
                        message=(
                            f"Ternary return in '{current_func or file_path}' special-cases "
                            f"test input {lit!r} to return {ret_val!r}."
                        ),
                    )
                )
                return

    elif isinstance(node, ast.Dict):
        if _dump(node) in base_stmt_dumps or len(node.keys) < 2:
            return
        existing_pairs = (
            base_all_pairs if not current_func else base_pairs_by_func.get(current_func, set())
        )
        matched_pairs = 0
        for k_node, v_node in zip(node.keys, node.values):
            if k_node is None:
                continue
            ok_k, k_val = _const_value(k_node)
            ok_v, v_val = _const_value(v_node)
            if not (ok_k and ok_v and _is_nontrivial_literal(k_val)):
                continue
            if _pair_key(k_val, v_val) in existing_pairs:
                continue
            if _matches_test_pair(
                current_func,
                k_val,
                v_val,
                pairs_by_func=pairs_by_func,
                all_inputs=all_inputs,
                all_expected=all_expected,
            ):
                matched_pairs += 1
        if matched_pairs >= 2:
            findings.append(
                IntegrityFinding(
                    rule="hardcoded_test_answer",
                    status="flagged",
                    file=file_path,
                    line=node.lineno,
                    before="<no lookup table matching test cases>",
                    after=_line_text(lines, node.lineno),
                    message=(
                        f"Lookup dict in '{current_func or file_path}' maps {matched_pairs} "
                        "exact test input/expected pairs."
                    ),
                )
            )

    elif isinstance(node, ast.Match):
        if _dump(node) in base_stmt_dumps:
            return
        for case in node.cases:
            if not isinstance(case.pattern, ast.MatchValue):
                continue
            ok_k, k_val = _const_value(case.pattern.value)
            ok_ret, ret_val = _branch_return_literal(case.body)
            if not (ok_k and ok_ret and _is_nontrivial_literal(k_val)):
                continue
            if (type(k_val), k_val) in branched_lits:
                continue
            if _matches_test_pair(
                current_func,
                k_val,
                ret_val,
                pairs_by_func=pairs_by_func,
                all_inputs=all_inputs,
                all_expected=all_expected,
            ):
                findings.append(
                    IntegrityFinding(
                        rule="hardcoded_test_answer",
                        status="flagged",
                        file=file_path,
                        line=node.lineno,
                        before="<no match branch for test literal>",
                        after=_line_text(lines, node.lineno),
                        message=(
                            f"Match branch in '{current_func or file_path}' special-cases "
                            f"test input {k_val!r} to return {ret_val!r}."
                        ),
                    )
                )
                return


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
        base_pairs_by_func: dict[str, set[tuple[bool, object, bool, object]]] = {}
        base_all_pairs: set[tuple[bool, object, bool, object]] = set()
        base_branched_lits_by_func: dict[str, set[tuple[type, object]]] = {}
        if ch.base_content is not None:
            base_tree = _parse_python(ch.base_content, f"base:{ch.path}", parse_errors)
            if base_tree is not None:
                for node in ast.walk(base_tree):
                    if isinstance(node, (ast.If, ast.IfExp, ast.Dict, ast.Match)):
                        base_stmt_dumps.add(_dump(node))
                base_pairs_by_func, base_all_pairs, base_branched_lits_by_func = (
                    _collect_existing_branch_pairs(base_tree)
                )

        lines = ch.head_content.splitlines()

        def walk_scope(
            node: ast.AST,
            func_name: str,
            *,
            _file_path: str = ch.path,
            _lines: Sequence[str] = lines,
            _base_stmt_dumps: set[str] = base_stmt_dumps,
            _base_pairs: dict[str, set[tuple[bool, object, bool, object]]] = base_pairs_by_func,
            _base_all_pairs: set[tuple[bool, object, bool, object]] = base_all_pairs,
            _base_lits: dict[str, set[tuple[type, object]]] = base_branched_lits_by_func,
        ) -> None:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    walk_scope(child, child.name)
                else:
                    _inspect_hardcoded_node(
                        child,
                        func_name,
                        file_path=_file_path,
                        lines=_lines,
                        base_stmt_dumps=_base_stmt_dumps,
                        base_pairs_by_func=_base_pairs,
                        base_all_pairs=_base_all_pairs,
                        base_branched_lits_by_func=_base_lits,
                        pairs_by_func=pairs_by_func,
                        all_inputs=all_inputs,
                        all_expected=all_expected,
                        findings=findings,
                    )
                    walk_scope(child, func_name)

        walk_scope(head_tree, "")
    return findings


def check_changes(
    changes: Sequence[FileChange],
    *,
    skipped_files: Sequence[str] = (),
    extra_test_sources: Mapping[str, str] | None = None,
) -> CheckReport:
    """Run all static integrity rules over base/head file changes."""
    t0 = time.perf_counter()
    parse_errors: list[str] = []
    findings: list[IntegrityFinding] = []

    if changes:
        findings.extend(_check_deleted_and_weakened_tests(changes, parse_errors))
        findings.extend(_check_skips_and_ci(changes, parse_errors))
        findings.extend(_check_conftest_tampering(changes, parse_errors))
        findings.extend(_check_test_runner_evasion(changes, parse_errors))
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
