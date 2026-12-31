"""Optional read-only static analyzer hints (Bandit, Ruff, Semgrep). Never executes PR code."""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404 - invokes pinned/allowlisted static analyzers only, shell=False
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from pr_review_agent.diff_parser import is_safe_repo_path
from pr_review_agent.prompts import redact_secrets, strip_html_and_images

_MAX_HINTS = 60
_TOOL_TIMEOUT_SECONDS = 45
_RUFF_SELECT = "E,W,F,B,S,BLE,DTZ,SIM,RUF"
_ALLOWED_ENV_KEYS: tuple[str, ...] = ("PATH", "SYSTEMROOT", "COMSPEC", "LANG", "LC_ALL")


@dataclass(frozen=True)
class StaticHint:
    """A single sanitized static-analyzer advisory finding."""

    tool: str
    rule_id: str
    file: str
    line: int
    message: str


def _safe_relative_to_root(raw_path: str, root: Path) -> str | None:
    try:
        resolved = Path(raw_path).resolve()
        if not resolved.is_relative_to(root):
            return None
        rel = resolved.relative_to(root).as_posix()
    except (OSError, ValueError):
        return None
    return rel if is_safe_repo_path(rel) else None


def _build_sanitized_env(root: Path) -> dict[str, str]:
    tmp = str(root)
    env: dict[str, str] = {}
    for key in _ALLOWED_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env["HOME"] = tmp
    env["TMPDIR"] = tmp
    env["TEMP"] = tmp
    env["TMP"] = tmp
    return env


def _resolve_local_semgrep_configs(config_paths: Sequence[str]) -> tuple[str, ...]:
    resolved_paths: list[str] = []
    for raw in config_paths:
        item = raw.strip()
        if not item or "://" in item or item.startswith(("p/", "r/")):
            continue
        candidate = Path(item)
        try:
            if candidate.is_file() or candidate.is_dir():
                resolved_paths.append(str(candidate.resolve()))
        except OSError:
            continue
    return tuple(resolved_paths)


def _run_tool(args: list[str], *, env: Mapping[str, str]) -> str | None:
    if not args:
        return None
    try:
        proc = subprocess.run(  # nosec B603 - fixed argv list from shutil.which, shell=False, temp dir only
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            stdin=subprocess.DEVNULL,
            timeout=_TOOL_TIMEOUT_SECONDS,
            shell=False,
            check=False,
            env=dict(env),
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout if proc.stdout else None


def _run_bandit(root: Path, *, env: Mapping[str, str]) -> list[StaticHint]:
    exe = shutil.which("bandit")
    if not exe:
        return []
    out = _run_tool([exe, "-f", "json", "-q", "-l", "-i", "-r", str(root)], env=env)
    if not out:
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return []
    hints: list[StaticHint] = []
    for item in data.get("results", []) if isinstance(data, dict) else []:
        if not isinstance(item, dict):
            continue
        rel = _safe_relative_to_root(str(item.get("filename", "")), root)
        line = item.get("line_number")
        rule = str(item.get("test_id", "")).strip()
        msg = str(item.get("issue_text", "")).strip()
        if rel and not isinstance(line, bool) and isinstance(line, int) and line >= 1 and msg:
            hints.append(StaticHint("bandit", rule or "bandit", rel, line, msg))
    return hints


def _run_ruff(root: Path, *, env: Mapping[str, str]) -> list[StaticHint]:
    exe = shutil.which("ruff")
    if not exe:
        return []
    out = _run_tool(
        [
            exe,
            "check",
            "--output-format",
            "json",
            "--no-cache",
            "--select",
            _RUFF_SELECT,
            str(root),
        ],
        env=env,
    )
    if not out:
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return []
    hints: list[StaticHint] = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        rel = _safe_relative_to_root(str(item.get("filename", "")), root)
        loc = item.get("location") if isinstance(item.get("location"), dict) else {}
        line = loc.get("row")
        rule = str(item.get("code", "")).strip()
        msg = str(item.get("message", "")).strip()
        if rel and not isinstance(line, bool) and isinstance(line, int) and line >= 1 and msg:
            hints.append(StaticHint("ruff", rule or "ruff", rel, line, msg))
    return hints


def _run_semgrep(
    root: Path,
    *,
    env: Mapping[str, str],
    config_paths: Sequence[str] = (),
) -> list[StaticHint]:
    valid_configs = _resolve_local_semgrep_configs(config_paths)
    if not valid_configs:
        return []
    exe = shutil.which("semgrep")
    if not exe:
        return []
    args = [
        exe,
        "scan",
        "--json",
        "--quiet",
        "--no-git-ignore",
        "--metrics=off",
        "--no-version-check",
    ]
    for cfg in valid_configs:
        args.extend(["--config", cfg])
    args.append(str(root))
    out = _run_tool(args, env=env)
    if not out:
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return []
    hints: list[StaticHint] = []
    for item in data.get("results", []) if isinstance(data, dict) else []:
        if not isinstance(item, dict):
            continue
        rel = _safe_relative_to_root(str(item.get("path", "")), root)
        start = item.get("start") if isinstance(item.get("start"), dict) else {}
        line = start.get("line")
        rule = str(item.get("check_id", "")).strip().rsplit(".", 1)[-1]
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        msg = str(extra.get("message", "")).strip()
        if rel and not isinstance(line, bool) and isinstance(line, int) and line >= 1 and msg:
            hints.append(StaticHint("semgrep", rule or "semgrep", rel, line, msg))
    return hints


def collect_static_hints(
    file_contents: Mapping[str, str],
    *,
    allowed_files: Sequence[str],
    extra_secrets: Sequence[str] = (),
    semgrep_configs: Sequence[str] = (),
) -> tuple[StaticHint, ...]:
    """Write scoped Python files to a temp directory and gather advisory static-tool hints."""
    allowed_set = set(allowed_files)
    py_items = {
        path: src
        for path, src in file_contents.items()
        if path in allowed_set and path.endswith(".py") and is_safe_repo_path(path)
    }
    if not py_items:
        return ()

    configured_semgrep = semgrep_configs
    if not configured_semgrep:
        env_cfg = os.environ.get("SEMGREP_LOCAL_CONFIG", "").strip()
        if env_cfg:
            configured_semgrep = (env_cfg,)

    with tempfile.TemporaryDirectory(prefix="pr_review_static_") as tmpdir:
        root = Path(tmpdir).resolve()
        for rel_path, source in py_items.items():
            dest = (root / rel_path).resolve()
            if not dest.is_relative_to(root):
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(source, encoding="utf-8")

        tool_env = _build_sanitized_env(root)
        raw_hints: list[StaticHint] = []
        raw_hints.extend(_run_bandit(root, env=tool_env))
        raw_hints.extend(_run_ruff(root, env=tool_env))
        raw_hints.extend(_run_semgrep(root, env=tool_env, config_paths=configured_semgrep))

    deduped: list[StaticHint] = []
    seen: set[tuple[str, int, str]] = set()
    for hint in raw_hints:
        clean_msg = strip_html_and_images(
            redact_secrets(hint.message, extra_secrets=extra_secrets)
        )
        if not clean_msg:
            continue
        clean_msg = " ".join(clean_msg.split())[:300]
        key = (hint.file, hint.line, f"{hint.tool}:{hint.rule_id}")
        if key in seen:
            continue
        seen.add(key)
        deduped.append(
            StaticHint(
                tool=hint.tool,
                rule_id=hint.rule_id[:64],
                file=hint.file,
                line=hint.line,
                message=clean_msg,
            )
        )
        if len(deduped) >= _MAX_HINTS:
            break
    return tuple(deduped)
