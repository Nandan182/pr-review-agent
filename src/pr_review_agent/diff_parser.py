"""Safe PR diff filtering, lockfile/binary skipping, and size capping."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

LOCKFILE_NAMES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
        "poetry.lock",
        "pipfile.lock",
        "uv.lock",
        "pdm.lock",
        "cargo.lock",
        "composer.lock",
        "gemfile.lock",
        "go.sum",
        "mix.lock",
        "podfile.lock",
        "pubspec.lock",
        "gradle.lockfile",
        "flake.lock",
        "paket.lock",
        "packages.lock.json",
        "shrinkwrap.yaml",
        "deno.lock",
    }
)

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".tiff",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp3",
        ".mp4",
        ".mov",
        ".avi",
        ".wav",
        ".flac",
        ".ogg",
        ".webm",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bin",
        ".dat",
        ".class",
        ".jar",
        ".war",
        ".pyc",
        ".pyo",
        ".pyd",
        ".whl",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".parquet",
        ".pickle",
        ".pkl",
        ".npy",
        ".npz",
        ".pb",
        ".onnx",
        ".pt",
        ".pth",
        ".safetensors",
    }
)

_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


@dataclass(frozen=True)
class DiffFile:
    """A filtered, reviewable file diff entry."""

    filename: str
    status: str
    patch: str
    byte_size: int
    new_lines: frozenset[int]


@dataclass(frozen=True)
class SkippedFile:
    """Metadata describing a file omitted from review."""

    filename: str
    reason: str


@dataclass(frozen=True)
class FilteredDiff:
    """Result of filtering and capping PR diff files."""

    files: tuple[DiffFile, ...]
    skipped: tuple[SkippedFile, ...]
    total_bytes: int
    truncated: bool


def is_safe_repo_path(path: str) -> bool:
    """Return True if path looks like a clean relative repository path."""
    if not path or "\x00" in path or "\\" in path:
        return False
    if any(ord(ch) < 32 for ch in path):
        return False
    if path.startswith("/"):
        return False
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    return True


def is_lockfile(filename: str) -> bool:
    """Return True if filename is a dependency lockfile."""
    base = posixpath.basename(filename).lower()
    return base in LOCKFILE_NAMES or base.endswith((".lock", ".lockfile"))


def is_binary_file(filename: str, patch: str | None) -> bool:
    """Return True if filename or patch indicates binary content."""
    lower = posixpath.basename(filename).lower()
    _, ext = posixpath.splitext(lower)
    if ext in BINARY_EXTENSIONS:
        return True
    if patch is not None:
        if "\x00" in patch:
            return True
        if patch.startswith("GIT binary patch") or "\nGIT binary patch" in patch:
            return True
        if patch.startswith("Binary files ") and " differ" in patch:
            return True
    return False


def extract_new_line_numbers(patch: str) -> frozenset[int]:
    """Extract valid new-side line numbers present in a unified diff patch."""
    lines: set[int] = set()
    current_new_line: int | None = None

    for raw_line in patch.splitlines():
        match = _HUNK_HEADER_RE.match(raw_line)
        if match:
            current_new_line = int(match.group(1))
            continue
        if current_new_line is None:
            continue
        if raw_line.startswith("+"):
            lines.add(current_new_line)
            current_new_line += 1
        elif raw_line.startswith(" "):
            lines.add(current_new_line)
            current_new_line += 1
        elif raw_line.startswith("-") or raw_line.startswith("\\"):
            continue
    return frozenset(lines)


def annotate_patch_with_line_numbers(patch: str) -> str:
    """Prefix each new-side line in a unified diff with its exact line number for accurate review."""
    output: list[str] = []
    current_new_line: int | None = None

    for raw_line in patch.splitlines():
        match = _HUNK_HEADER_RE.match(raw_line)
        if match:
            current_new_line = int(match.group(1))
            output.append(raw_line)
            continue
        if current_new_line is None:
            output.append(raw_line)
            continue
        if raw_line.startswith("+") or raw_line.startswith(" "):
            output.append(f"L{current_new_line}: {raw_line}")
            current_new_line += 1
        else:
            output.append(f"     {raw_line}")
    return "\n".join(output)


def filter_and_cap_files(
    raw_files: Sequence[Mapping[str, Any]],
    *,
    max_file_diff_bytes: int,
    max_total_diff_bytes: int,
    max_files: int,
) -> FilteredDiff:
    """Filter out lockfiles, binaries, and oversized diffs while capping total size."""
    if max_file_diff_bytes < 1 or max_total_diff_bytes < 1 or max_files < 1:
        raise ValueError("Size and file caps must be >= 1")

    included: list[DiffFile] = []
    skipped: list[SkippedFile] = []
    total_bytes = 0
    truncated = False

    for entry in raw_files:
        filename = str(entry.get("filename", ""))
        status = str(entry.get("status", "modified"))
        raw_patch = entry.get("patch")
        patch = raw_patch if isinstance(raw_patch, str) else None

        if not is_safe_repo_path(filename):
            skipped.append(SkippedFile(filename="<invalid-path>", reason="invalid_path"))
            continue
        if is_lockfile(filename):
            skipped.append(SkippedFile(filename=filename, reason="lockfile"))
            continue
        if is_binary_file(filename, patch):
            skipped.append(SkippedFile(filename=filename, reason="binary"))
            continue
        if patch is None or patch.strip() == "":
            skipped.append(SkippedFile(filename=filename, reason="no_patch"))
            continue

        patch_bytes = len(patch.encode("utf-8"))
        if patch_bytes > max_file_diff_bytes:
            skipped.append(SkippedFile(filename=filename, reason="file_too_large"))
            continue
        if len(included) >= max_files:
            skipped.append(SkippedFile(filename=filename, reason="max_files_reached"))
            truncated = True
            continue
        if total_bytes + patch_bytes > max_total_diff_bytes:
            skipped.append(SkippedFile(filename=filename, reason="total_size_cap"))
            truncated = True
            continue

        included.append(
            DiffFile(
                filename=filename,
                status=status,
                patch=patch,
                byte_size=patch_bytes,
                new_lines=extract_new_line_numbers(patch),
            )
        )
        total_bytes += patch_bytes

    return FilteredDiff(
        files=tuple(included),
        skipped=tuple(skipped),
        total_bytes=total_bytes,
        truncated=truncated,
    )
