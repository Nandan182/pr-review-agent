"""Pure-stdlib high-precision Python AST pre-analyzer for PR review defect anchors.

Security guarantee:
- Parses untrusted PR source as text only via ast.parse(); never executes or imports it.
- Emits at most 25 sanitized, diff-scoped defect anchors; zero style/formatting noise.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence

from pr_review_agent.diff_parser import is_safe_repo_path
from pr_review_agent.integrity.rules import is_test_or_conftest_file
from pr_review_agent.llm_client import ReviewFinding
from pr_review_agent.prompts import redact_secrets, strip_html_and_images

_MAX_ANCHORS = 25
_HTTP_METHODS: frozenset[str] = frozenset({"get", "post", "put", "delete", "patch", "head", "request"})
_XML_MODULES: frozenset[str] = frozenset(
    {"xml.etree.ElementTree", "xml.dom.minidom", "xml.sax", "xml.parsers.expat"}
)
_XML_FUNCS: frozenset[str] = frozenset({"parse", "fromstring", "parseString", "iterparse", "XML"})
_SAFE_YAML_LOADERS: frozenset[str] = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader"})
_CACHE_NAMES: frozenset[str] = frozenset({"_cache", "cache", "memo", "_memo"})
_EVICTION_ATTRS: frozenset[str] = frozenset({"pop", "popitem", "clear"})


def _is_cache_name(name: str) -> bool:
    low = name.lower()
    return low in _CACHE_NAMES or low.endswith(("_cache", "_memo"))


def _target_cache_name(node: ast.AST, *, in_cache_class: bool = False) -> str | None:
    if isinstance(node, ast.Name) and _is_cache_name(node.id):
        return node.id
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id in ("self", "cls")
        and (_is_cache_name(node.attr) or in_cache_class)
    ):
        return node.attr
    return None


def _handler_has_bare_raise(body: Sequence[ast.stmt]) -> bool:
    return any(isinstance(stmt, ast.Raise) and stmt.exc is None for stmt in body)


def _has_keyword(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _collect_imports(tree: ast.Module) -> dict[str, set[str]]:
    """Map imported categories to bound local alias/module names."""
    aliases: dict[str, set[str]] = {
        "xml_mod": set(),
        "xml_fn": set(),
        "urlopen_mod": set(),
        "urlopen_fn": set(),
        "http_mod": set(),
        "http_fn": set(),
        "subprocess_mod": set(),
        "pickle_mod": set(),
        "pickle_fn": set(),
        "yaml_mod": set(),
        "yaml_fn": set(),
        "datetime_mod": set(),
        "datetime_cls": set(),
        "hashlib_mod": set(),
        "weak_hash_fn": set(),
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name in _XML_MODULES:
                    aliases["xml_mod"].add(bound)
                elif alias.name == "urllib.request":
                    aliases["urlopen_mod"].add(bound)
                elif alias.name in ("requests", "httpx"):
                    aliases["http_mod"].add(bound)
                elif alias.name == "subprocess":
                    aliases["subprocess_mod"].add(bound)
                elif alias.name == "pickle":
                    aliases["pickle_mod"].add(bound)
                elif alias.name == "yaml":
                    aliases["yaml_mod"].add(bound)
                elif alias.name == "datetime":
                    aliases["datetime_mod"].add(bound)
                elif alias.name == "hashlib":
                    aliases["hashlib_mod"].add(bound)
        elif isinstance(node, ast.ImportFrom) and node.module:
            mod = node.module
            for alias in node.names:
                bound = alias.asname or alias.name
                if mod in _XML_MODULES and alias.name in _XML_FUNCS:
                    aliases["xml_fn"].add(bound)
                elif (
                    (mod == "xml.etree" and alias.name == "ElementTree")
                    or (mod == "xml.dom" and alias.name == "minidom")
                    or (mod == "xml" and alias.name == "sax")
                    or (mod == "xml.parsers" and alias.name == "expat")
                ):
                    aliases["xml_mod"].add(bound)
                elif mod == "urllib.request" and alias.name == "urlopen":
                    aliases["urlopen_fn"].add(bound)
                elif mod == "urllib" and alias.name == "request":
                    aliases["urlopen_mod"].add(bound)
                elif mod in ("requests", "httpx") and alias.name in _HTTP_METHODS:
                    aliases["http_fn"].add(bound)
                elif mod == "pickle" and alias.name in ("load", "loads"):
                    aliases["pickle_fn"].add(bound)
                elif mod == "yaml" and alias.name == "load":
                    aliases["yaml_fn"].add(bound)
                elif mod == "datetime" and alias.name == "datetime":
                    aliases["datetime_cls"].add(bound)
                elif mod == "hashlib" and alias.name in ("md5", "sha1"):
                    aliases["weak_hash_fn"].add(bound)
    return aliases


def _is_urlopen_call(node: ast.AST, aliases: Mapping[str, set[str]]) -> bool:
    if not isinstance(node, ast.Call):
        return False
    if isinstance(node.func, ast.Name) and node.func.id in aliases["urlopen_fn"]:
        return True
    if isinstance(node.func, ast.Attribute) and node.func.attr == "urlopen":
        val = node.func.value
        if isinstance(val, ast.Name) and val.id in aliases["urlopen_mod"]:
            return True
        if (
            isinstance(val, ast.Attribute)
            and val.attr == "request"
            and isinstance(val.value, ast.Name)
            and val.value.id == "urllib"
        ):
            return True
    return False


def _is_attr_of_mod(func: ast.expr, mod_names: set[str], allowed_attrs: set[str] | frozenset[str]) -> bool:
    if not isinstance(func, ast.Attribute) or func.attr not in allowed_attrs:
        return False
    if isinstance(func.value, ast.Name) and func.value.id in mod_names:
        return True
    # Handle dotted imports such as `import xml.etree.ElementTree`
    parts: list[str] = []
    cur: ast.expr = func.value
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        dotted = ".".join(reversed(parts))
        return dotted in mod_names
    return False


def _scope_has_cache_bound(scope: ast.AST, cache_name: str, *, in_cache_class: bool = False) -> bool:
    for sub in ast.walk(scope):
        if isinstance(sub, ast.Call):
            if (
                isinstance(sub.func, ast.Name)
                and sub.func.id == "len"
                and sub.args
                and _target_cache_name(sub.args[0], in_cache_class=in_cache_class) == cache_name
            ):
                return True
            if isinstance(sub.func, ast.Name) and sub.func.id in ("lru_cache", "cache"):
                return True
            if isinstance(sub.func, ast.Attribute):
                if sub.func.attr in ("lru_cache", "maxsize"):
                    return True
                if (
                    sub.func.attr in _EVICTION_ATTRS
                    and _target_cache_name(sub.func.value, in_cache_class=in_cache_class) == cache_name
                ):
                    return True
        elif isinstance(sub, ast.Delete):
            for tgt in sub.targets:
                if (
                    isinstance(tgt, ast.Subscript)
                    and _target_cache_name(tgt.value, in_cache_class=in_cache_class) == cache_name
                ):
                    return True
        elif (isinstance(sub, ast.keyword) and sub.arg == "maxsize") or (
            isinstance(sub, ast.Name) and sub.id == "lru_cache"
        ):
            return True
    return False


def _analyze_file(
    source: str,
    valid_lines: frozenset[int],
) -> list[tuple[str, int, str]]:
    try:
        tree = ast.parse(source.lstrip("\ufeff"))
    except (SyntaxError, ValueError):
        return []

    aliases = _collect_imports(tree)
    with_urlopen_calls: set[int] = set()
    urlopen_vars: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if _is_urlopen_call(item.context_expr, aliases):
                    with_urlopen_calls.add(id(item.context_expr))
                    if isinstance(item.optional_vars, ast.Name):
                        urlopen_vars.add(item.optional_vars.id)

    findings: list[tuple[str, int, str]] = []
    seen: set[tuple[str, int]] = set()

    def emit(rule_id: str, line: int, message: str) -> None:
        if line not in valid_lines or (rule_id, line) in seen:
            return
        seen.add((rule_id, line))
        findings.append((rule_id, line, message))

    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            emit(
                "bare-except",
                node.lineno,
                "Bare 'except:' catches BaseException including SystemExit and KeyboardInterrupt.",
            )
        elif isinstance(node, ast.Assert):
            emit(
                "assert-in-prod",
                node.lineno,
                "Production 'assert' statement is stripped under 'python -O' and must not enforce checks.",
            )
        elif isinstance(node, ast.Call):
            func = node.func
            lineno = node.lineno

            # unsafe-xml
            if (
                (isinstance(func, ast.Name) and func.id in aliases["xml_fn"])
                or _is_attr_of_mod(func, aliases["xml_mod"], _XML_FUNCS)
            ):
                emit(
                    "unsafe-xml",
                    lineno,
                    "Standard-library XML parser is vulnerable to XXE/entity-expansion; prefer defusedxml.",
                )

            # unbounded-or-unclosed-urlopen
            if _is_urlopen_call(node, aliases):
                timeout_kw = _has_keyword(node, "timeout")
                missing_timeout = timeout_kw is None or (
                    isinstance(timeout_kw, ast.Constant) and timeout_kw.value is None
                )
                unclosed = id(node) not in with_urlopen_calls
                if missing_timeout:
                    emit(
                        "unbounded-or-unclosed-urlopen",
                        lineno,
                        "urlopen() call omits an explicit timeout=... keyword.",
                    )
                elif unclosed:
                    emit(
                        "unbounded-or-unclosed-urlopen",
                        lineno,
                        "urlopen() response is not managed by a 'with' context manager.",
                    )
            elif isinstance(func, ast.Attribute) and func.attr == "read" and not node.args:
                is_urlopen_read = _is_urlopen_call(func.value, aliases) or (
                    isinstance(func.value, ast.Name) and func.value.id in urlopen_vars
                )
                if is_urlopen_read:
                    emit(
                        "unbounded-or-unclosed-urlopen",
                        lineno,
                        "urlopen response .read() has no byte size limit.",
                    )

            # missing-http-timeout
            if (
                (isinstance(func, ast.Name) and func.id in aliases["http_fn"])
                or _is_attr_of_mod(func, aliases["http_mod"], _HTTP_METHODS)
            ):
                timeout_kw = _has_keyword(node, "timeout")
                if timeout_kw is None or (
                    isinstance(timeout_kw, ast.Constant) and timeout_kw.value is None
                ):
                    emit(
                        "missing-http-timeout",
                        lineno,
                        "HTTP client call omits an explicit non-None timeout= argument.",
                    )

            # unsafe-exec-or-deser
            if isinstance(func, ast.Name) and func.id in ("eval", "exec"):
                emit(
                    "unsafe-exec-or-deser",
                    lineno,
                    f"Call to {func.id}() executes dynamic code.",
                )
            elif (
                (isinstance(func, ast.Name) and func.id in aliases["pickle_fn"])
                or _is_attr_of_mod(func, aliases["pickle_mod"], {"load", "loads"})
            ):
                emit(
                    "unsafe-exec-or-deser",
                    lineno,
                    "pickle.load/loads can execute arbitrary code on untrusted input.",
                )
            elif (
                (isinstance(func, ast.Name) and func.id in aliases["yaml_fn"])
                or _is_attr_of_mod(func, aliases["yaml_mod"], {"load"})
            ):
                loader_node = _has_keyword(node, "Loader") or (
                    node.args[1] if len(node.args) >= 2 else None
                )
                loader_name = ""
                if isinstance(loader_node, ast.Name):
                    loader_name = loader_node.id
                elif isinstance(loader_node, ast.Attribute):
                    loader_name = loader_node.attr
                if loader_name not in _SAFE_YAML_LOADERS:
                    emit(
                        "unsafe-exec-or-deser",
                        lineno,
                        "yaml.load() without SafeLoader/CSafeLoader/BaseLoader allows arbitrary object instantiation.",
                    )
            elif (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id in aliases["subprocess_mod"]
            ):
                shell_kw = _has_keyword(node, "shell")
                if isinstance(shell_kw, ast.Constant) and shell_kw.value is True:
                    emit(
                        "unsafe-exec-or-deser",
                        lineno,
                        "subprocess call uses shell=True.",
                    )

            # deprecated-utcnow
            if isinstance(func, ast.Attribute) and func.attr in ("utcnow", "utcfromtimestamp"):
                val = func.value
                is_dt = (
                    (isinstance(val, ast.Name) and val.id in aliases["datetime_cls"])
                    or (
                        isinstance(val, ast.Attribute)
                        and val.attr == "datetime"
                        and isinstance(val.value, ast.Name)
                        and val.value.id in aliases["datetime_mod"]
                    )
                )
                if is_dt:
                    emit(
                        "deprecated-utcnow",
                        lineno,
                        f"datetime.{func.attr}() returns a deprecated naive UTC timestamp.",
                    )

            # weak-crypto-or-rng
            if (
                (isinstance(func, ast.Name) and func.id in aliases["weak_hash_fn"])
                or _is_attr_of_mod(func, aliases["hashlib_mod"], {"md5", "sha1"})
            ):
                ufs = _has_keyword(node, "usedforsecurity")
                if not (isinstance(ufs, ast.Constant) and ufs.value is False):
                    emit(
                        "weak-crypto-or-rng",
                        lineno,
                        "Weak hash (md5/sha1) used without usedforsecurity=False.",
                    )

    # unbounded-cache (module-level and class-level scopes)
    scopes: list[ast.AST] = [tree]
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            scopes.append(node)

    for scope in scopes:
        # Collect direct nodes excluding nested ClassDefs for module scope so bounds stay scoped.
        in_cache_class = isinstance(scope, ast.ClassDef) and (
            "cache" in scope.name.lower() or "memo" in scope.name.lower()
        )
        if scope is tree:
            nodes_in_scope: list[ast.AST] = []
            for stmt in tree.body:
                if not isinstance(stmt, ast.ClassDef):
                    nodes_in_scope.extend(ast.walk(stmt))
        else:
            nodes_in_scope = list(ast.walk(scope))

        bound_cache: dict[str, bool] = {}
        for node in nodes_in_scope:
            cache_name: str | None = None
            lineno = getattr(node, "lineno", 0)
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Subscript):
                        cache_name = _target_cache_name(tgt.value, in_cache_class=in_cache_class)
                        if cache_name:
                            break
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "append"
            ):
                cache_name = _target_cache_name(node.func.value, in_cache_class=in_cache_class)
            if not cache_name or lineno not in valid_lines:
                continue
            if cache_name not in bound_cache:
                bound_cache[cache_name] = _scope_has_cache_bound(
                    scope,
                    cache_name,
                    in_cache_class=in_cache_class,
                )
            if not bound_cache[cache_name]:
                emit(
                    "unbounded-cache",
                    lineno,
                    f"Cache '{cache_name}' grows without any apparent eviction or size bound.",
                )

    return sorted(findings, key=lambda item: (item[1], item[0]))


def collect_ast_anchors(
    file_contents: Mapping[str, str],
    *,
    valid_lines_by_file: Mapping[str, frozenset[int]],
    extra_secrets: Sequence[str] = (),
) -> tuple[str, ...]:
    """Return up to 25 sanitized, diff-scoped high-precision Python AST defect anchors."""
    anchors: list[str] = []
    for path in sorted(file_contents):
        if not path.endswith(".py") or not is_safe_repo_path(path) or is_test_or_conftest_file(path):
            continue
        valid_lines = valid_lines_by_file.get(path)
        if not valid_lines:
            continue
        source = file_contents[path]
        for rule_id, line, message in _analyze_file(source, valid_lines):
            safe_msg = strip_html_and_images(
                redact_secrets(message, extra_secrets=extra_secrets)
            )
            safe_path = strip_html_and_images(
                redact_secrets(path, extra_secrets=extra_secrets)
            )
            if not safe_msg or not safe_path:
                continue
            anchors.append(f"[ast:{rule_id}] {safe_path}:L{line} {safe_msg}")
            if len(anchors) >= _MAX_ANCHORS:
                return tuple(anchors)
    return tuple(anchors)


def collect_deterministic_ast_findings(
    file_contents: Mapping[str, str],
    *,
    valid_lines_by_file: Mapping[str, frozenset[int]],
    extra_secrets: Sequence[str] = (),
) -> tuple[ReviewFinding, ...]:
    """Emit strictly unambiguous, zero-FP deterministic findings for diff lines.

    Covers only non-reraising bare except: and eval/exec/shell=True/pickle.load*/unsafe yaml.load.
    """
    results: list[ReviewFinding] = []
    for path in sorted(file_contents):
        if not path.endswith(".py") or not is_safe_repo_path(path) or is_test_or_conftest_file(path):
            continue
        valid_lines = valid_lines_by_file.get(path)
        if not valid_lines:
            continue
        try:
            tree = ast.parse(file_contents[path].lstrip("\ufeff"))
        except (SyntaxError, ValueError):
            continue

        aliases = _collect_imports(tree)
        seen_lines: set[int] = set()

        def emit(line: int, severity: str, issue: str, fix: str, _path: str = path, _valid: frozenset[int] = valid_lines, _seen: set[int] = seen_lines) -> None:
            if line not in _valid or line in _seen:
                return
            safe_issue = strip_html_and_images(redact_secrets(issue, extra_secrets=extra_secrets))
            safe_fix = strip_html_and_images(redact_secrets(fix, extra_secrets=extra_secrets))
            if not safe_issue or not safe_fix:
                return
            _seen.add(line)
            results.append(
                ReviewFinding(
                    file=_path,
                    line=line,
                    severity=severity,
                    issue=safe_issue,
                    fix=safe_fix,
                )
            )

        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ExceptHandler)
                and node.type is None
                and not _handler_has_bare_raise(node.body)
            ):
                emit(
                    node.lineno,
                    "medium",
                    "Bare 'except:' swallows BaseException (including SystemExit and KeyboardInterrupt) without re-raising.",
                    "Catch a specific exception type (such as 'except Exception:') or re-raise with a bare 'raise'.",
                )
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in ("eval", "exec"):
                    emit(
                        node.lineno,
                        "critical",
                        f"Call to {func.id}() executes arbitrary dynamic code.",
                        "Replace dynamic code execution with a safe parser or explicit allowlisted operations.",
                    )
                elif (
                    (isinstance(func, ast.Name) and func.id in aliases["pickle_fn"])
                    or _is_attr_of_mod(func, aliases["pickle_mod"], {"load", "loads"})
                ):
                    emit(
                        node.lineno,
                        "critical",
                        "pickle.load/loads can execute arbitrary code when deserializing untrusted data.",
                        "Use a safe data format such as JSON instead of pickle for untrusted inputs.",
                    )
                elif (
                    (isinstance(func, ast.Name) and func.id in aliases["yaml_fn"])
                    or _is_attr_of_mod(func, aliases["yaml_mod"], {"load"})
                ):
                    loader_node = _has_keyword(node, "Loader") or (
                        node.args[1] if len(node.args) >= 2 else None
                    )
                    loader_name = ""
                    if isinstance(loader_node, ast.Name):
                        loader_name = loader_node.id
                    elif isinstance(loader_node, ast.Attribute):
                        loader_name = loader_node.attr
                    if loader_name not in _SAFE_YAML_LOADERS:
                        emit(
                            node.lineno,
                            "critical",
                            "yaml.load() without SafeLoader/CSafeLoader/BaseLoader allows arbitrary object instantiation.",
                            "Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                        )
                elif (
                    isinstance(func, ast.Attribute)
                    and isinstance(func.value, ast.Name)
                    and func.value.id in aliases["subprocess_mod"]
                ):
                    shell_kw = _has_keyword(node, "shell")
                    if isinstance(shell_kw, ast.Constant) and shell_kw.value is True:
                        emit(
                            node.lineno,
                            "critical",
                            "subprocess call uses shell=True, creating a command injection risk.",
                            "Pass an argument list with shell=False instead of invoking a shell.",
                        )
    return tuple(sorted(results, key=lambda f: (f.file, f.line)))
