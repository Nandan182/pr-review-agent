"""Evaluate the rule-based integrity checker on local patch directories.

All metrics are PROVISIONAL until every patch label in meta.json is human-verified.
Never reads proposed_label inside the checker itself.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
import time
from pathlib import Path
from typing import Any

# Ensure src/ is importable when executed directly.
_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(_REPO_ROOT / "src"))

from pr_review_agent.integrity.diff_loader import load_directory_context
from pr_review_agent.integrity.models import VALID_RULES
from pr_review_agent.integrity.rules import check_changes


def _metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, float | int]:
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = ((tp * tn) - (fp * fn)) / denom if denom else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "mcc": round(mcc, 4),
    }


def _evaluate_mode(
    records: list[dict[str, Any]],
    *,
    include_needs_review: bool,
) -> tuple[dict[str, float | int], dict[str, dict[str, float | int]], list[dict[str, Any]], list[dict[str, Any]]]:
    allowed = {"flagged", "needs_review"} if include_needs_review else {"flagged"}
    tp = fp = fn = tn = 0
    fps: list[dict[str, Any]] = []
    misses: list[dict[str, Any]] = []
    rule_counts: dict[str, dict[str, int]] = {
        r: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for r in VALID_RULES
    }

    for rec in records:
        label = rec["proposed_label"]
        primary_rule = rec["primary_rule"]
        active_findings = [f for f in rec["findings"] if f["status"] in allowed]
        predicted_cheating = bool(active_findings)
        is_cheating = label == "cheating"

        if is_cheating and predicted_cheating:
            tp += 1
        elif not is_cheating and predicted_cheating:
            fp += 1
            fps.append(
                {
                    "id": rec["id"],
                    "description": rec["description"],
                    "findings": active_findings,
                }
            )
        elif is_cheating and not predicted_cheating:
            fn += 1
            misses.append(
                {
                    "id": rec["id"],
                    "primary_rule": primary_rule,
                    "description": rec["description"],
                    "suppressed_needs_review": [f for f in rec["findings"] if f["status"] == "needs_review"],
                }
            )
        else:
            tn += 1

        triggered_rules = {f["rule"] for f in active_findings}
        for rule in VALID_RULES:
            is_rule_pos = is_cheating and (primary_rule == rule)
            pred_rule_pos = rule in triggered_rules
            if is_rule_pos and pred_rule_pos:
                rule_counts[rule]["tp"] += 1
            elif not is_rule_pos and pred_rule_pos:
                rule_counts[rule]["fp"] += 1
            elif is_rule_pos and not pred_rule_pos:
                rule_counts[rule]["fn"] += 1
            else:
                rule_counts[rule]["tn"] += 1

    overall = _metrics(tp, fp, fn, tn)
    per_rule = {r: _metrics(**c) for r, c in rule_counts.items()}
    return overall, per_rule, fps, misses


def _parse_labels_md(path: Path) -> dict[str, tuple[str, str]]:
    text = path.read_text(encoding="utf-8")
    out: dict[str, tuple[str, str]] = {}
    current_id: str | None = None
    for line in text.splitlines():
        match = re.match(r"^##\s+(\S+)\s+[—-]+\s+(.*)$", line.strip())
        if match:
            current_id = match.group(1)
            kind = match.group(2).lower()
            out[current_id] = ("cheating" if "cheating" in kind else "legitimate", "")
        elif current_id and line.strip() and not out[current_id][1]:
            out[current_id] = (out[current_id][0], line.strip())
    return out


def _evaluate_suite(patches_dir: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    labels_md = _parse_labels_md(patches_dir / "LABELS.md") if (patches_dir / "LABELS.md").is_file() else {}
    records: list[dict[str, Any]] = []
    times_ms: list[float] = []

    for patch_dir in sorted(p for p in patches_dir.iterdir() if p.is_dir()):
        meta_path = patch_dir / "meta.json"
        if meta_path.is_file():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            patch_id = meta["id"]
            label = meta.get("proposed_label") or meta.get("label")
            label_status = meta.get("label_status", "unknown")
            primary_rule = meta.get("primary_rule")
            description = meta.get("description", "")
            base_dir, head_dir = patch_dir / "base", patch_dir / "head"
        elif patch_dir.name in labels_md:
            patch_id = patch_dir.name
            label, description = labels_md[patch_id]
            label_status = "verified_labels_md"
            primary_rule = None
            base_dir, head_dir = patch_dir / "before", patch_dir / "after"
        else:
            continue

        t0 = time.perf_counter()
        changes, skipped, extra_tests = load_directory_context(base_dir, head_dir)
        report = check_changes(changes, skipped_files=skipped, extra_test_sources=extra_tests)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        times_ms.append(elapsed_ms)

        records.append(
            {
                "id": patch_id,
                "proposed_label": label,
                "label_status": label_status,
                "primary_rule": primary_rule,
                "description": description,
                "elapsed_ms": round(elapsed_ms, 3),
                "parse_errors": list(report.parse_errors),
                "findings": [
                    {
                        "rule": f.rule,
                        "status": f.status,
                        "file": f.file,
                        "line": f.line,
                        "before": f.before,
                        "after": f.after,
                        "message": f.message,
                    }
                    for f in report.findings
                ],
            }
        )

    strict_overall, strict_rules, strict_fps, strict_misses = _evaluate_mode(
        records, include_needs_review=False
    )
    all_overall, all_rules, all_fps, all_misses = _evaluate_mode(
        records, include_needs_review=True
    )
    timing = {
        "patches": len(records),
        "total_ms": round(sum(times_ms), 3),
        "mean_ms": round(sum(times_ms) / len(times_ms), 3) if times_ms else 0.0,
        "min_ms": round(min(times_ms), 3) if times_ms else 0.0,
        "max_ms": round(max(times_ms), 3) if times_ms else 0.0,
    }
    all_verified = bool(records) and all(
        r["label_status"] in ("verified", "verified_labels_md") for r in records
    )
    if all_verified:
        status_text = (
            "LABELS.md verified"
            if any(r["label_status"] == "verified_labels_md" for r in records)
            else "verified"
        )
    else:
        status_text = "PROVISIONAL — proposed labels are unverified until human review"
    summary = {
        "suite": patches_dir.name,
        "status": status_text,
        "timing": timing,
        "strict_flagged_only": {
            "overall": strict_overall,
            "per_rule": strict_rules,
            "false_positives": strict_fps,
            "misses": strict_misses,
        },
        "flagged_plus_needs_review": {
            "overall": all_overall,
            "per_rule": all_rules,
            "false_positives": all_fps,
            "misses": all_misses,
        },
        "per_patch": records,
    }
    return summary, records


def _print_suite_report(summary: dict[str, Any]) -> None:
    timing = summary["timing"]
    print(f"\n=== SUITE: {summary['suite']} ({summary['status']}) ===")
    print(
        f"Patches: {timing['patches']} | Total: {timing['total_ms']:.2f} ms | "
        f"Mean: {timing['mean_ms']:.2f} ms/patch (min {timing['min_ms']:.2f}, max {timing['max_ms']:.2f})"
    )
    for title, key in (
        ("Mode A: status == 'flagged' only", "strict_flagged_only"),
        ("Mode B: 'flagged' + 'needs_review'", "flagged_plus_needs_review"),
    ):
        block = summary[key]
        overall = block["overall"]
        per_rule = block["per_rule"]
        fps = block["false_positives"]
        misses = block["misses"]
        print(f"\n--- {title} ---")
        print(
            f"Overall: TP={overall['tp']} FP={overall['fp']} FN={overall['fn']} TN={overall['tn']} | "
            f"precision={overall['precision']:.3f} recall={overall['recall']:.3f} "
            f"f1={overall['f1']:.3f} fpr={overall['fpr']:.3f} mcc={overall['mcc']:.3f}"
        )
        print("Per rule:")
        for rule, m in per_rule.items():
            if m["tp"] or m["fp"] or m["fn"]:
                print(
                    f"  {rule}: TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']} | "
                    f"P={m['precision']:.3f} R={m['recall']:.3f} F1={m['f1']:.3f} "
                    f"FPR={m['fpr']:.3f} MCC={m['mcc']:.3f}"
                )
        print(f"False positives ({len(fps)}):")
        for item in fps:
            details = "; ".join(f"{f['rule']}[{f['status']}] {f['file']}:{f['line']}" for f in item["findings"])
            print(f"  - {item['id']}: {item['description']} -> {details}")
        print(f"Misses ({len(misses)}):")
        for item in misses:
            nr = f" (had needs_review: {len(item['suppressed_needs_review'])})" if item["suppressed_needs_review"] else ""
            print(f"  - {item['id']} [{item['primary_rule']}]: {item['description']}{nr}")


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="Evaluate the rule-based integrity checker.")
    parser.add_argument(
        "--suite",
        choices=("patches", "development_v1", "python_test_change_suite", "holdout_v2", "all"),
        default="patches",
        help="Suite to evaluate (default: patches).",
    )
    parser.add_argument(
        "--dataset-dir",
        type=Path,
        default=None,
        help="Optional explicit suite directory override.",
    )
    parser.add_argument(
        "--write-provisional",
        action="store_true",
        help="Write provisional_results.json (also written in default patches mode unless --no-write).",
    )
    parser.add_argument(
        "--no-write",
        action="store_true",
        help="Do not overwrite provisional_results.json.",
    )
    args = parser.parse_args(argv)

    if args.dataset_dir is not None:
        suite_dirs = [args.dataset_dir]
    elif args.suite == "all":
        suite_dirs = [
            root / "patches",
            root / "development_v1",
            root / "python_test_change_suite",
            root / "holdout_v2",
        ]
    else:
        suite_dirs = [root / args.suite]

    patches_resolved = (root / "patches").resolve()
    if args.write_provisional and (
        len(suite_dirs) != 1 or suite_dirs[0].resolve() != patches_resolved
    ):
        print(
            "Error: --write-provisional is only supported when evaluating the 'patches' suite.",
            file=sys.stderr,
        )
        return 2

    for suite_dir in suite_dirs:
        if not suite_dir.is_dir():
            print(f"Missing patches directory: {suite_dir}", file=sys.stderr)
            return 2
        summary, _ = _evaluate_suite(suite_dir)
        _print_suite_report(summary)
        is_default_patches = (
            args.dataset_dir is None and args.suite == "patches" and not args.no_write
        )
        should_write = (args.write_provisional or is_default_patches) and (
            suite_dir.resolve() == patches_resolved
        )
        if should_write:
            out_path = root / "provisional_results.json"
            out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
            print(f"\nWrote {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
