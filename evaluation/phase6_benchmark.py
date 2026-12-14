"""Repeated performance run using only the controlled local E2E fixture."""
from __future__ import annotations

import argparse
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import statistics
import sys

from review_ii.run_controlled_e2e import main as run_controlled_e2e

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "phase6_artifacts" / "benchmark-results.json"


def summarize(values):
    return {
        "runs": len(values),
        "average": statistics.mean(values) if values else None,
        "minimum": min(values) if values else None,
        "maximum": max(values) if values else None,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=5, help="Repeated local fixture runs (minimum 3).")
    parser.add_argument("--output", type=Path, default=OUT)
    args = parser.parse_args()
    if args.runs < 3:
        parser.error("--runs must be at least 3 to report repeated-run ranges.")

    runs = []
    for index in range(args.runs):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            result = run_controlled_e2e()
        if not result or not result.get("performance"):
            raise RuntimeError(f"Controlled E2E run {index + 1} returned no performance measurements.")
        runs.append({"iteration": index + 1, **result["performance"]})

    metric_paths = {
        "end_to_end_wall_seconds": ("end_to_end_wall_seconds",),
        "investigation_post_to_case_seconds": ("investigation_post_to_case_seconds",),
        "playwright_driver_start_seconds": ("playwright_driver_start_seconds",),
        "chromium_launch_seconds": ("chromium_launch_seconds",),
        "browser_cold_start_seconds": ("browser_cold_start_seconds",),
        "application_browser_inspection_seconds": ("browser_inspector_timings", "total_seconds"),
        "pdf_generation_total_seconds": ("pdf_generation_total_seconds",),
        "database_case_read_average_seconds": ("database_case_read_10_runs", "average_seconds"),
        "peak_process_tree_rss_mib": ("peak_process_tree_rss_mib",),
    }
    aggregate = {}
    for name, path in metric_paths.items():
        values = []
        for run in runs:
            value = run
            for key in path:
                value = value.get(key) if isinstance(value, dict) else None
            if isinstance(value, (int, float)):
                values.append(float(value))
        aggregate[name] = summarize(values)

    first = runs[0]
    report = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scenario": "Controlled 127.0.0.1 HTML fixture; one redirect; DNS/TLS mocked unavailable; browser external requests blocked.",
        "runs_requested": args.runs,
        "runs_completed": len(runs),
        "hardware": {
            "platform": first["platform"],
            "python": first["python"],
            "logical_cpu_count": first["logical_cpu_count"],
            "physical_memory_gib": first["physical_memory_gib"],
        },
        "measurements": aggregate,
        "individual_runs": runs,
        "comparison_to_original": "No comparable original-implementation benchmark exists in the supplied artifacts.",
        "limitations": [
            "Fixture timings do not represent public DNS, TLS, or remote-site network latency.",
            "The process-tree RSS sample is a sampled peak during this harness; it is not an OS-enforced memory limit.",
            "The E2E scenario is intentionally incomplete because DNS/TLS is stubbed, so it cannot qualify final verdict latency.",
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "runs": len(runs), "measurements": aggregate}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
