"""Unit tests for PR diff filtering, lockfile/binary skipping, and caps."""

from __future__ import annotations

from pr_review_agent.diff_parser import (
    annotate_patch_with_line_numbers,
    extract_new_line_numbers,
    filter_and_cap_files,
    is_binary_file,
    is_lockfile,
    is_safe_repo_path,
)


def test_lockfile_detection() -> None:
    assert is_lockfile("package-lock.json")
    assert is_lockfile("frontend/yarn.lock")
    assert is_lockfile("poetry.lock")
    assert is_lockfile("uv.lock")
    assert is_lockfile("Cargo.lock")
    assert is_lockfile("go.sum")
    assert is_lockfile("custom.lockfile")
    assert not is_lockfile("src/locker.py")
    assert not is_lockfile("package.json")


def test_binary_detection() -> None:
    assert is_binary_file("assets/logo.png", "@@ -1 +1 @@\n+x")
    assert is_binary_file("dist/app.whl", None)
    assert is_binary_file("data/file.txt", "abc\x00def")
    assert is_binary_file("data/file.txt", "GIT binary patch\nliteral 4")
    assert is_binary_file("data/file.txt", "Binary files a/x and b/x differ")
    assert not is_binary_file("src/app.py", "@@ -1,1 +1,2 @@\n+x = 1\n y = 2")


def test_safe_repo_path() -> None:
    assert is_safe_repo_path("src/pr_review_agent/config.py")
    assert not is_safe_repo_path("")
    assert not is_safe_repo_path("../secrets.txt")
    assert not is_safe_repo_path("a/../b.py")
    assert not is_safe_repo_path("/etc/passwd")
    assert not is_safe_repo_path("src\\win.py")
    assert not is_safe_repo_path("bad\x00name.py")


def test_extract_new_line_numbers() -> None:
    patch = "\n".join(
        [
            "@@ -10,3 +20,4 @@ def foo():",
            " line20",
            "-removed",
            "+added21",
            "+added22",
            " line23",
        ]
    )
    assert extract_new_line_numbers(patch) == frozenset({20, 21, 22, 23})
    annotated = annotate_patch_with_line_numbers(patch)
    assert annotated.splitlines() == [
        "@@ -10,3 +20,4 @@ def foo():",
        "L20:  line20",
        "     -removed",
        "L21: +added21",
        "L22: +added22",
        "L23:  line23",
    ]


def test_filter_skips_lockfiles_binaries_large_and_caps_total() -> None:
    small_patch = "@@ -1,1 +1,1 @@\n-a = 1\n+a = 2"
    huge_patch = "@@ -1,1 +1,1 @@\n+" + ("x" * 200)
    raw_files = [
        {"filename": "package-lock.json", "status": "modified", "patch": small_patch},
        {"filename": "images/banner.png", "status": "added", "patch": small_patch},
        {"filename": "big.bin_no_patch", "status": "modified"},  # missing patch
        {"filename": "huge.py", "status": "modified", "patch": huge_patch},
        {"filename": "../escape.py", "status": "modified", "patch": small_patch},
        {"filename": "src/one.py", "status": "modified", "patch": small_patch},
        {"filename": "src/two.py", "status": "modified", "patch": small_patch},
    ]

    result = filter_and_cap_files(
        raw_files,
        max_file_diff_bytes=100,
        max_total_diff_bytes=len(small_patch.encode("utf-8")) + 5,
        max_files=5,
    )

    assert [f.filename for f in result.files] == ["src/one.py"]
    assert result.truncated is True
    assert result.total_bytes == len(small_patch.encode("utf-8"))

    reasons = {s.filename: s.reason for s in result.skipped}
    assert reasons["package-lock.json"] == "lockfile"
    assert reasons["images/banner.png"] == "binary"
    assert reasons["big.bin_no_patch"] == "no_patch"
    assert reasons["huge.py"] == "file_too_large"
    assert reasons["<invalid-path>"] == "invalid_path"
    assert reasons["src/two.py"] == "total_size_cap"


def test_max_files_cap_enforced() -> None:
    patch = "@@ -1 +1 @@\n+x"
    raw_files = [{"filename": f"src/f{i}.py", "status": "added", "patch": patch} for i in range(4)]
    result = filter_and_cap_files(
        raw_files,
        max_file_diff_bytes=100,
        max_total_diff_bytes=1000,
        max_files=2,
    )
    assert len(result.files) == 2
    assert result.truncated is True
    assert [s.reason for s in result.skipped] == ["max_files_reached", "max_files_reached"]
