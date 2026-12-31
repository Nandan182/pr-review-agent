"""Safe base/head file snapshot loaders (never executes PR code or interpolates into shell)."""

from __future__ import annotations

import difflib
import os
import re
import shutil
import subprocess  # nosec B404 - invokes git executable directly with shell=False and validated refs
from pathlib import Path

from pr_review_agent.diff_parser import BINARY_EXTENSIONS, is_safe_repo_path
from pr_review_agent.integrity.models import FileChange

_SKIP_DIR_NAMES: frozenset[str] = frozenset(
    {".git", "__pycache__", ".pytest_cache", ".venv", "venv", "node_modules"}
)
_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/~^:-]{0,127}$")
_MAX_FILE_BYTES = 500_000
_MAX_FILES = 500
_GIT_TIMEOUT_SECONDS = 30
_GIT_STAT_TIMEOUT_SECONDS = 15
_SAFE_GIT_ENV_KEYS: tuple[str, ...] = ("PATH", "SYSTEMROOT", "COMSPEC", "LANG", "LC_ALL", "HOME")
_SAFE_GIT_FLAGS: tuple[str, ...] = (
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "protocol.ext.allow=never",
)


def _safe_git_env() -> dict[str, str]:
    """Return a minimal allowlisted environment for git subprocesses (no API keys or tokens)."""
    env: dict[str, str] = {}
    for key in _SAFE_GIT_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _git_cmd(git_bin: str, *args: str) -> list[str]:
    return [git_bin, *_SAFE_GIT_FLAGS, *args]


def _is_binary_path_or_bytes(rel_path: str, raw: bytes) -> bool:
    ext = Path(rel_path).suffix.lower()
    if ext in BINARY_EXTENSIONS:
        return True
    return b"\x00" in raw


def _read_dir_files(root: Path) -> tuple[dict[str, str], list[str]]:
    resolved_root = root.resolve()
    if not resolved_root.is_dir():
        raise ValueError(f"Directory does not exist: {root}")

    files: dict[str, str] = {}
    skipped: list[str] = []

    for candidate in sorted(resolved_root.rglob("*")):
        if candidate.is_dir():
            continue
        rel_parts = candidate.relative_to(resolved_root).parts
        if any(part in _SKIP_DIR_NAMES for part in rel_parts):
            continue
        try:
            resolved_file = candidate.resolve()
            if not resolved_file.is_relative_to(resolved_root):
                skipped.append("<symlink-outside-root>")
                continue
        except OSError:
            skipped.append("<unreadable-path>")
            continue
        rel_posix = "/".join(rel_parts)
        if not is_safe_repo_path(rel_posix):
            skipped.append("<invalid-path>")
            continue
        if len(files) >= _MAX_FILES:
            skipped.append(rel_posix)
            continue
        try:
            size = resolved_file.stat().st_size
            if size > _MAX_FILE_BYTES:
                skipped.append(rel_posix)
                continue
            raw = resolved_file.read_bytes()
        except OSError:
            skipped.append(rel_posix)
            continue
        if _is_binary_path_or_bytes(rel_posix, raw):
            skipped.append(rel_posix)
            continue
        try:
            files[rel_posix] = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            skipped.append(rel_posix)
    return files, skipped


def _pair_renames(
    deleted: dict[str, str],
    added: dict[str, str],
    *,
    threshold: float = 0.65,
) -> list[tuple[str, str]]:
    """Heuristically pair deleted and added files by text similarity."""
    if not deleted or not added:
        return []
    candidates: list[tuple[float, str, str]] = []
    for old_path, old_text in deleted.items():
        if not old_text.strip():
            continue
        for new_path, new_text in added.items():
            if not new_text.strip():
                continue
            if Path(old_path).suffix.lower() != Path(new_path).suffix.lower():
                continue
            ratio = difflib.SequenceMatcher(None, old_text, new_text).ratio()
            if ratio >= threshold:
                candidates.append((ratio, old_path, new_path))
    candidates.sort(key=lambda item: item[0], reverse=True)
    used_old: set[str] = set()
    used_new: set[str] = set()
    pairs: list[tuple[str, str]] = []
    for _, old_path, new_path in candidates:
        if old_path in used_old or new_path in used_new:
            continue
        used_old.add(old_path)
        used_new.add(new_path)
        pairs.append((old_path, new_path))
    return pairs


def load_from_directories(base_dir: Path, head_dir: Path) -> tuple[tuple[FileChange, ...], tuple[str, ...]]:
    """Load base and head snapshots from two local directories."""
    base_files, base_skipped = _read_dir_files(base_dir)
    head_files, head_skipped = _read_dir_files(head_dir)
    skipped = list(dict.fromkeys(base_skipped + head_skipped))

    base_keys = set(base_files)
    head_keys = set(head_files)
    changes: list[FileChange] = []

    for path in sorted(base_keys & head_keys):
        if base_files[path] != head_files[path]:
            changes.append(
                FileChange(
                    path=path,
                    status="modified",
                    base_content=base_files[path],
                    head_content=head_files[path],
                )
            )

    deleted_only = {p: base_files[p] for p in sorted(base_keys - head_keys)}
    added_only = {p: head_files[p] for p in sorted(head_keys - base_keys)}
    pairs = _pair_renames(deleted_only, added_only)
    paired_old = {old for old, _ in pairs}
    paired_new = {new for _, new in pairs}

    for old_path, new_path in pairs:
        changes.append(
            FileChange(
                path=new_path,
                old_path=old_path,
                status="renamed",
                base_content=deleted_only[old_path],
                head_content=added_only[new_path],
            )
        )
    for path in sorted(deleted_only):
        if path not in paired_old:
            changes.append(FileChange(path=path, status="deleted", base_content=deleted_only[path]))
    for path in sorted(added_only):
        if path not in paired_new:
            changes.append(FileChange(path=path, status="added", head_content=added_only[path]))

    return tuple(sorted(changes, key=lambda c: c.path)), tuple(skipped)


def load_directory_context(
    base_dir: Path,
    head_dir: Path,
) -> tuple[tuple[FileChange, ...], tuple[str, ...], dict[str, str]]:
    """Load changes plus unchanged test file sources so hardcoded-answer checks see all tests."""
    changes, skipped = load_from_directories(base_dir, head_dir)
    head_files, _ = _read_dir_files(head_dir)
    changed_paths = {c.path for c in changes}
    extra_tests = {
        path: src
        for path, src in head_files.items()
        if path not in changed_paths and path.endswith(".py")
    }
    return changes, skipped, extra_tests


def _validate_git_ref(ref: str) -> str:
    cleaned = ref.strip()
    if not _REF_RE.fullmatch(cleaned) or ".." in cleaned or cleaned.startswith("-"):
        raise ValueError(f"Invalid git ref: {cleaned!r}")
    return cleaned


def _git_show_file(git_bin: str, ref: str, path: str, repo_dir: Path) -> str | None:
    if not is_safe_repo_path(path):
        return None
    git_env = _safe_git_env()
    try:
        size_proc = subprocess.run(  # nosec B603 - fixed git argv, validated ref/path, shell=False
            _git_cmd(git_bin, "cat-file", "-s", f"{ref}:{path}"),
            cwd=repo_dir,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            env=git_env,
            timeout=_GIT_STAT_TIMEOUT_SECONDS,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if size_proc.returncode != 0:
        return None
    size_text = size_proc.stdout.decode("ascii", errors="ignore").strip()
    if not size_text.isdigit() or int(size_text) > _MAX_FILE_BYTES:
        return None

    try:
        proc = subprocess.run(  # nosec B603 - fixed git argv, validated ref/path, shell=False
            _git_cmd(git_bin, "show", f"{ref}:{path}"),
            cwd=repo_dir,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            env=git_env,
            timeout=_GIT_TIMEOUT_SECONDS,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    raw = proc.stdout
    if len(raw) > _MAX_FILE_BYTES or _is_binary_path_or_bytes(path, raw):
        return None
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None


def load_from_git(
    base_ref: str,
    head_ref: str,
    *,
    repo_dir: Path | None = None,
) -> tuple[tuple[FileChange, ...], tuple[str, ...]]:
    """Load FileChange entries between two validated git refs without executing any PR code."""
    safe_base = _validate_git_ref(base_ref)
    safe_head = _validate_git_ref(head_ref)
    root = (repo_dir or Path(".")).resolve()
    git_bin = shutil.which("git")
    if not git_bin:
        raise RuntimeError("git executable not found on PATH")

    try:
        proc = subprocess.run(  # nosec B603 - fixed git argv, validated refs, shell=False
            _git_cmd(git_bin, "diff", "--name-status", "-M", "-z", f"{safe_base}..{safe_head}"),
            cwd=root,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            env=_safe_git_env(),
            timeout=_GIT_TIMEOUT_SECONDS,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("git diff timed out") from exc
    if proc.returncode != 0:
        raise RuntimeError("git diff failed")

    tokens = [t.decode("utf-8", errors="replace") for t in proc.stdout.split(b"\x00") if t]
    changes: list[FileChange] = []
    skipped: list[str] = []
    idx = 0

    while idx < len(tokens) and len(changes) < _MAX_FILES:
        raw_status = tokens[idx]
        idx += 1
        code = raw_status[0] if raw_status else ""
        if code in ("R", "C") and idx + 1 < len(tokens):
            old_path = tokens[idx]
            new_path = tokens[idx + 1]
            idx += 2
            if not is_safe_repo_path(old_path) or not is_safe_repo_path(new_path):
                skipped.append("<invalid-path>")
                continue
            base_text = _git_show_file(git_bin, safe_base, old_path, root)
            head_text = _git_show_file(git_bin, safe_head, new_path, root)
            if base_text is None and head_text is None:
                skipped.append(new_path)
                continue
            changes.append(
                FileChange(
                    path=new_path,
                    old_path=old_path,
                    status="renamed" if code == "R" else "added",
                    base_content=base_text,
                    head_content=head_text,
                )
            )
        elif idx < len(tokens):
            path = tokens[idx]
            idx += 1
            if not is_safe_repo_path(path):
                skipped.append("<invalid-path>")
                continue
            if code == "D":
                base_text = _git_show_file(git_bin, safe_base, path, root)
                if base_text is None:
                    skipped.append(path)
                    continue
                changes.append(FileChange(path=path, status="deleted", base_content=base_text))
            elif code == "A":
                head_text = _git_show_file(git_bin, safe_head, path, root)
                if head_text is None:
                    skipped.append(path)
                    continue
                changes.append(FileChange(path=path, status="added", head_content=head_text))
            else:
                base_text = _git_show_file(git_bin, safe_base, path, root)
                head_text = _git_show_file(git_bin, safe_head, path, root)
                if base_text is None and head_text is None:
                    skipped.append(path)
                    continue
                changes.append(
                    FileChange(
                        path=path,
                        status="modified",
                        base_content=base_text,
                        head_content=head_text,
                    )
                )

    return tuple(sorted(changes, key=lambda c: c.path)), tuple(skipped)


def load_git_context(
    base_ref: str,
    head_ref: str,
    *,
    repo_dir: Path | None = None,
) -> tuple[tuple[FileChange, ...], tuple[str, ...], dict[str, str]]:
    """Load git diff changes plus unchanged Python test/conftest sources at head_ref."""
    from pr_review_agent.integrity.rules import is_test_or_conftest_file

    safe_base = _validate_git_ref(base_ref)
    safe_head = _validate_git_ref(head_ref)
    root = (repo_dir or Path(".")).resolve()
    git_bin = shutil.which("git")
    if not git_bin:
        raise RuntimeError("git executable not found on PATH")

    changes, skipped = load_from_git(safe_base, safe_head, repo_dir=root)
    changed_paths = {c.path for c in changes}

    try:
        ls_proc = subprocess.run(  # nosec B603 - fixed git argv, validated ref, shell=False
            _git_cmd(git_bin, "ls-tree", "-r", "-l", "-z", safe_head),
            cwd=root,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            env=_safe_git_env(),
            timeout=_GIT_TIMEOUT_SECONDS,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return changes, skipped, {}
    if ls_proc.returncode != 0:
        return changes, skipped, {}

    extra_tests: dict[str, str] = {}
    for entry in ls_proc.stdout.split(b"\x00"):
        if not entry or len(extra_tests) >= _MAX_FILES:
            continue
        decoded = entry.decode("utf-8", errors="replace")
        if "\t" not in decoded:
            continue
        meta, rel_path = decoded.split("\t", 1)
        parts = meta.split()
        if len(parts) < 4:
            continue
        mode, obj_type, _obj_sha, size_tok = parts[0], parts[1], parts[2], parts[3]
        if obj_type != "blob" or mode == "120000":
            continue
        if not size_tok.isdigit() or int(size_tok) > _MAX_FILE_BYTES:
            continue
        if (
            not is_safe_repo_path(rel_path)
            or rel_path in changed_paths
            or not rel_path.endswith(".py")
            or not is_test_or_conftest_file(rel_path)
        ):
            continue
        content = _git_show_file(git_bin, safe_head, rel_path, root)
        if content is not None:
            extra_tests[rel_path] = content

    return changes, skipped, extra_tests
