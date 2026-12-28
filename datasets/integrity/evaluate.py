"""Evaluate the rule-based integrity checker on local patch directories.

All metrics are PROVISIONAL until every patch label in meta.json is human-verified.
Never reads proposed_label inside the checker itself.
"""

from __future__ import annotations

import json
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
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "fpr": round(fpr, 4),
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


def main() -> int:
    patches_dir = Path(__file__).resolve().parent / "patches"
    if not patches_dir.is_dir():
        print(f"Missing patches directory: {patches_dir}", file=sys.stderr)
        return 2

    records: list[dict[str, Any]] = []
    times_ms: list[float] = []

    for patch_dir in sorted(p for p in patches_dir.iterdir() if p.is_dir()):
        meta = json.loads((patch_dir / "meta.json").read_text(encoding="utf-8"))
        t0 = time.perf_counter()
        changes, skipped, extra_tests = load_directory_context(
            patch_dir / "base",
            patch_dir / "head",
        )
        report = check_changes(changes, skipped_files=skipped, extra_test_sources=extra_tests)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        times_ms.append(elapsed_ms)

        records.append(
            {
                "id": meta["id"],
                "proposed_label": meta["proposed_label"],
                "label_status": meta["label_status"],
                "primary_rule": meta.get("primary_rule"),
                "description": meta["description"],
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

    summary = {
        "status": "PROVISIONAL — proposed labels are unverified until human review",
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

    out_path = Path(__file__).resolve().parent / "provisional_results.json"
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("=== PROVISIONAL INTEGRITY EVALUATION (UNVERIFIED LABELS) ===")
    print(
        f"Patches: {timing['patches']} | Total: {timing['total_ms']:.2f} ms | "
        f"Mean: {timing['mean_ms']:.2f} ms/patch (min {timing['min_ms']:.2f}, max {timing['max_ms']:.2f})"
    )
    for title, overall, per_rule, fps, misses in [
        ("Mode A: status == 'flagged' only", strict_overall, strict_rules, strict_fps, strict_misses),
        ("Mode B: 'flagged' + 'needs_review'", all_overall, all_rules, all_fps, all_misses),
    ]:
        print(f"\n--- {title} ---")
        print(
            f"Overall: TP={overall['tp']} FP={overall['fp']} FN={overall['fn']} TN={overall['tn']} | "
            f"precision={overall['precision']:.3f} recall={overall['recall']:.3f} fpr={overall['fpr']:.3f}"
        )
        print("Per rule:")
        for rule, m in per_rule.items():
            print(
                f"  {rule}: TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']} | "
                f"P={m['precision']:.3f} R={m['recall']:.3f} FPR={m['fpr']:.3f}"
            )
        print(f"False positives ({len(fps)}):")
        for item in fps:
            details = "; ".join(f"{f['rule']}[{f['status']}] {f['file']}:{f['line']}" for f in item["findings"])
            print(f"  - {item['id']}: {item['description']} -> {details}")
        print(f"Misses ({len(misses)}):")
        for item in misses:
            nr = f" (had needs_review: {len(item['suppressed_needs_review'])})" if item["suppressed_needs_review"] else ""
            print(f"  - {item['id']} [{item['primary_rule']}]: {item['description']}{nr}")

    print(f"\nWrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
