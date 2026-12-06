"""Empirical precision, recall, and false-positive evaluation suite for mcpsheriff."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path

from mcpsheriff.scanner import run_config_scan

EVALS_DIR = Path(__file__).resolve().parent


async def _evaluate_split(split_dir: Path, *, expect_finding: bool) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    manifest_path = split_dir / "manifest.json"
    manifest: dict[str, list[str]] = json.loads(manifest_path.read_text(encoding="utf-8"))

    for case_name, expected_rules in sorted(manifest.items()):
        case_dir = split_dir / case_name
        t0 = time.perf_counter()
        report = await run_config_scan(
            explicit_paths=(),
            cwd=case_dir,
            include_global=False,
            include_skills=True,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        all_findings = [*report.static_findings, *report.shadowing_findings]
        found_rules = sorted({f.rule_id for f in all_findings})

        if expect_finding:
            expected_set = set(expected_rules)
            passed = expected_set.issubset(set(found_rules))
        else:
            passed = len(found_rules) == 0

        records.append(
            {
                "case": case_name,
                "split": "malicious" if expect_finding else "benign",
                "expected_rules": expected_rules,
                "found_rules": found_rules,
                "passed": passed,
                "elapsed_ms": elapsed_ms,
            }
        )
    return records


def main() -> int:
    benign_records = asyncio.run(_evaluate_split(EVALS_DIR / "benign", expect_finding=False))
    malicious_records = asyncio.run(_evaluate_split(EVALS_DIR / "malicious", expect_finding=True))

    tp = sum(1 for r in malicious_records if r["passed"])
    fn = len(malicious_records) - tp
    tn = sum(1 for r in benign_records if r["passed"])
    fp = len(benign_records) - tn

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / len(benign_records) if benign_records else 0.0

    summary = {
        "total_cases": len(benign_records) + len(malicious_records),
        "benign_cases": len(benign_records),
        "malicious_cases": len(malicious_records),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "cases": [*benign_records, *malicious_records],
    }

    if "--json" in sys.argv:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"mcpsheriff evals: {summary['total_cases']} cases "
            f"({summary['benign_cases']} benign, {summary['malicious_cases']} malicious)"
        )
        print(
            f"TP={tp} FP={fp} TN={tn} FN={fn} | "
            f"Precision={precision * 100:.1f}% Recall={recall * 100:.1f}% "
            f"F1={f1 * 100:.1f}% FPR={fpr * 100:.1f}%"
        )
        for rec in summary["cases"]:
            status = "PASS" if rec["passed"] else "FAIL"
            print(
                f"  [{status}] {rec['split']:<9} {rec['case']:<30} "
                f"expected={rec['expected_rules']} found={rec['found_rules']} "
                f"({rec['elapsed_ms']}ms)"
            )

    return 0 if (fp == 0 and fn == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
