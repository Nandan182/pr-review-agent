"""Read-only full-file context and static AST caller index (never executes PR code)."""

from __future__ import annotations

import ast
import posixpath
from collections.abc import Mapping, Sequence
from typing import Any

from pr_review_agent.diff_parser import is_safe_repo_path

DEFAULT_MAX_CONTEXT_FILES = 12
DEFAULT_MAX_CONTEXT_BYTES = 60_000
_MAX_CALL_INDEX_LINES = 80


def _module_to_candidate_paths(module: str, current_file: str) -> list[str]:
    if not module or ".." in module:
        return []
    rel = module.replace(".", "/")
    candidates = [f"{rel}.py", f"{rel}/__init__.py"]
    current_dir = posixpath.dirname(current_file)
    if current_dir:
        candidates.append(posixpath.normpath(f"{current_dir}/{rel}.py"))
    return [c for c in candidates if is_safe_repo_path(c)]


def discover_python_imports(source: str, current_file: str) -> list[str]:
    """Statically discover candidate same-repo Python module paths imported by source."""
    try:
        tree = ast.parse(source.lstrip("\ufeff"))
    except (SyntaxError, ValueError):
        return []

    found: list[str] = []
    seen: set[str] = set()
    current_dir = posixpath.dirname(current_file)

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            base_dir = current_dir
            if node.level > 0:
                parts = base_dir.split("/") if base_dir else []
                up = node.level - 1
                if up <= len(parts):
                    base_dir = "/".join(parts[: len(parts) - up])
                else:
                    continue
                if node.module:
                    rel = node.module.replace(".", "/")
                    path = posixpath.normpath(f"{base_dir}/{rel}.py" if base_dir else f"{rel}.py")
                    if is_safe_repo_path(path) and path not in seen:
                        seen.add(path)
                        found.append(path)
            elif node.module:
                for cand in _module_to_candidate_paths(node.module, current_file):
                    if cand not in seen:
                        seen.add(cand)
                        found.append(cand)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                for cand in _module_to_candidate_paths(alias.name, current_file):
                    if cand not in seen:
                        seen.add(cand)
                        found.append(cand)
    return found


def collect_full_file_context(
    repo: str,
    head_sha: str,
    included_files: Sequence[str],
    github_client: Any,
    *,
    max_files: int = DEFAULT_MAX_CONTEXT_FILES,
    max_bytes: int = DEFAULT_MAX_CONTEXT_BYTES,
) -> dict[str, str]:
    """Fetch full text of changed files and imported sibling modules via read-only GETs."""
    fetch_fn = getattr(github_client, "fetch_file_content", None)
    if not callable(fetch_fn) or not head_sha:
        return {}

    contents: dict[str, str] = {}
    queue: list[str] = [p for p in included_files if is_safe_repo_path(p)]
    attempted: set[str] = set()
    total_bytes = 0

    while queue and len(contents) < max_files and total_bytes < max_bytes:
        path = queue.pop(0)
        if path in attempted:
            continue
        attempted.add(path)

        text = fetch_fn(repo, path, ref=head_sha)
        if not isinstance(text, str) or not text or "\x00" in text:
            continue

        encoded_len = len(text.encode("utf-8"))
        if total_bytes + encoded_len > max_bytes:
            continue
        contents[path] = text
        total_bytes += encoded_len

        if path.endswith(".py") and len(contents) < max_files:
            for cand in discover_python_imports(text, path):
                if cand not in attempted and cand not in queue:
                    queue.append(cand)

    return contents


def _collect_definitions(file_contents: Mapping[str, str]) -> dict[str, list[tuple[str, int]]]:
    defs: dict[str, list[tuple[str, int]]] = {}
    for path, source in sorted(file_contents.items()):
        if not path.endswith(".py"):
            continue
        try:
            tree = ast.parse(source.lstrip("\ufeff"))
        except (SyntaxError, ValueError):
            continue
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defs.setdefault(node.name, []).append((path, node.lineno))
            elif isinstance(node, ast.ClassDef):
                defs.setdefault(node.name, []).append((path, node.lineno))
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        defs.setdefault(item.name, []).append((path, item.lineno))
    return defs


def _build_local_import_map(tree: ast.Module) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                aliases[alias.asname or alias.name] = alias.name
    return aliases


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return None


def build_caller_index(file_contents: Mapping[str, str]) -> tuple[str, ...]:
    """Summarize cross-file and intra-file caller/callee edges using static AST only."""
    defs = _collect_definitions(file_contents)
    if not defs:
        return ()

    edges: list[str] = []
    seen: set[str] = set()

    for path, source in sorted(file_contents.items()):
        if not path.endswith(".py"):
            continue
        try:
            tree = ast.parse(source.lstrip("\ufeff"))
        except (SyntaxError, ValueError):
            continue
        import_map = _build_local_import_map(tree)

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            caller = node.name
            for sub in ast.walk(node):
                if not isinstance(sub, ast.Call):
                    continue
                raw_name = _call_name(sub)
                if not raw_name:
                    continue
                target_name = import_map.get(raw_name, raw_name)
                if target_name not in defs:
                    continue
                for target_path, target_line in defs[target_name]:
                    if target_path == path and target_name == caller:
                        continue
                    edge = (
                        f"{path}:L{node.lineno} {caller}() calls "
                        f"{target_path}:L{target_line} {target_name}() at L{sub.lineno}"
                    )
                    if edge not in seen:
                        seen.add(edge)
                        edges.append(edge)
                        if len(edges) >= _MAX_CALL_INDEX_LINES:
                            return tuple(edges)
    return tuple(edges)


def annotate_source_lines(source: str) -> str:
    """Prefix each source line with L<n>: for exact line referencing."""
    return "\n".join(f"L{idx}: {line}" for idx, line in enumerate(source.splitlines(), start=1))
