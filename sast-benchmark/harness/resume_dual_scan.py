#!/usr/bin/env python3
"""Retry failed DeepSec cases in an existing dual scan and finalize results."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import deepsec_benchmark as deepsec
import dual_scan
import score as benchmark_core


HARNESS_DIR = Path(__file__).resolve().parent
PROJECT_DIR = HARNESS_DIR.parent


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument(
        "--deepsec-compose",
        type=Path,
        default=HARNESS_DIR / "configs" / "docker-compose.deepsec.yml",
    )
    parser.add_argument(
        "--config", type=Path, default=HARNESS_DIR / "configs" / "9router.json"
    )
    parser.add_argument(
        "--lock-file", type=Path, default=HARNESS_DIR / "benchmark-lock.json"
    )
    parser.add_argument(
        "--benchmark-dir", type=Path, default=PROJECT_DIR / "benchmark-src"
    )
    return parser.parse_args()


def process_runs(data_root: Path) -> list[tuple[Path, dict[str, Any]]]:
    values: list[tuple[Path, dict[str, Any]]] = []
    for path in (data_root / "owasp-benchmark" / "runs").glob("*.json"):
        value = json.loads(path.read_text(encoding="utf-8"))
        if value.get("type") == "process":
            values.append((path, value))
    return sorted(values, key=lambda pair: str(pair[1].get("createdAt", "")))


def normalize_deepsec_multi(
    selected: list[benchmark_core.BenchmarkCase],
    *,
    benchmark_dir: Path,
    data_root: Path,
    run_ids: set[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    predictions: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    for case in selected:
        relative = case.source_path.relative_to(benchmark_dir).as_posix()
        record_path = deepsec.file_record_path(
            data_root, "owasp-benchmark", relative
        )
        record = json.loads(record_path.read_text(encoding="utf-8"))
        if record.get("status") != "analyzed":
            raise RuntimeError(f"DeepSec case is not analyzed: {case.test_id}")
        analyses = [
            item
            for item in record.get("analysisHistory", [])
            if str(item.get("runId")) in run_ids
        ]
        if not analyses:
            raise RuntimeError(f"No DeepSec analysis history for {case.test_id}")
        findings = [
            item
            for item in record.get("findings", [])
            if str(item.get("producedByRunId")) in run_ids
        ]
        matching = [
            item
            for item in findings
            if deepsec.finding_matches_category(item, case.category)
        ]
        predicted = bool(matching)
        predictions.append(
            {
                "test_id": case.test_id,
                "file": relative,
                "category": case.category,
                "expected_cwe": case.cwe,
                "ground_truth": case.ground_truth,
                "predicted_positive": predicted,
                "outcome": deepsec.classify(case.ground_truth, predicted),
                "deepsec_findings": len(findings),
                "matching_findings": len(matching),
                "deepsec_status": record.get("status"),
                "analysis": analyses,
            }
        )
        for finding in findings:
            all_findings.append(
                {
                    "test_id": case.test_id,
                    "file": relative,
                    "category": case.category,
                    "expected_cwe": case.cwe,
                    "matches_expected_category": finding in matching,
                    **finding,
                }
            )
    return predictions, all_findings


def elapsed_seconds(value: str) -> float:
    total = 0.0
    number = ""
    for character in value:
        if character.isdigit() or character == ".":
            number += character
            continue
        if not number:
            continue
        amount = float(number)
        number = ""
        if character == "h":
            total += amount * 3600
        elif character == "m":
            total += amount * 60
        elif character == "s":
            total += amount
    return total


def iso_duration_seconds(meta: dict[str, Any]) -> float:
    created = datetime.fromisoformat(str(meta["createdAt"]).replace("Z", "+00:00"))
    completed = datetime.fromisoformat(
        str(meta["completedAt"]).replace("Z", "+00:00")
    )
    return (completed - created).total_seconds()


def main() -> int:
    args = parse_args()
    args.run_dir = args.run_dir.resolve()
    args.deepsec_compose = args.deepsec_compose.resolve()
    args.config = args.config.resolve()
    args.lock_file = args.lock_file.resolve()
    args.benchmark_dir = args.benchmark_dir.resolve()
    expected_runs_root = (PROJECT_DIR / "runs").resolve()
    if args.run_dir.parent != expected_runs_root:
        raise RuntimeError(f"Run directory must be directly under {expected_runs_root}")

    router = benchmark_core.load_router_config(args.config)
    model = router["model"]
    cases = benchmark_core.load_cases(args.benchmark_dir)
    lock = benchmark_core.validate_benchmark_lock(
        args.benchmark_dir, args.lock_file, len(cases)
    )
    selected = dual_scan.first_cases(cases, args.count)
    data_root = args.run_dir / "deepsec-data"

    failed_paths: list[str] = []
    for case in selected:
        relative = case.source_path.relative_to(args.benchmark_dir).as_posix()
        path = deepsec.file_record_path(data_root, "owasp-benchmark", relative)
        if not path.is_file():
            failed_paths.append(relative)
            continue
        record = json.loads(path.read_text(encoding="utf-8"))
        if record.get("status") != "analyzed":
            failed_paths.append(relative)

    retry_seconds = 0.0
    retry_code: int | None = None
    if failed_paths:
        retry_file = args.run_dir / "raw" / "deepsec-retry-files.txt"
        retry_file.write_text("\n".join(failed_paths) + "\n", encoding="utf-8")
        api_key = os.environ.get(
            router["api_key_env"],
            router.get("local_fallback_key", "local-router-no-auth"),
        )
        benchmark_core.verify_router(router["base_url"], api_key, model, 30.0)
        environment = os.environ.copy()
        environment["NINE_ROUTER_API_KEY"] = api_key
        environment["SAST_BENCHMARK_RUN_DIR"] = str(args.run_dir)
        environment["COMPOSE_PROJECT_NAME"] = "sast-benchmark-deepsec-retry"
        command = deepsec.compose_command(
            args.deepsec_compose,
            "run",
            "--rm",
            "deepsec",
            "process",
            "--project-id",
            "owasp-benchmark",
            "--root",
            "/benchmark",
            "--files-from",
            "/run/raw/deepsec-retry-files.txt",
            "--agent",
            "pi",
            "--model",
            f"openai/{model}",
            "--ai-provider",
            "openai",
            "--ai-base-url",
            "http://host.docker.internal:20128/v1",
            "--ai-api-key-env",
            "NINE_ROUTER_API_KEY",
            "--concurrency",
            "1",
            "--batch-size",
            "1",
            "--max-turns",
            "80",
            "--thinking-level",
            "medium",
        )
        retry_code, retry_seconds = deepsec.run_logged(
            command,
            cwd=PROJECT_DIR,
            env=environment,
            log_path=args.run_dir / "logs" / "deepsec-retry.log",
        )
        if retry_code not in (0, 1):
            raise RuntimeError(f"DeepSec retry exited {retry_code}")

    runs = process_runs(data_root)
    incomplete = [
        path
        for path, meta in runs
        if meta.get("phase") != "done" or not meta.get("completedAt")
    ]
    if incomplete:
        raise RuntimeError(f"Incomplete DeepSec metadata: {incomplete}")
    run_ids = {str(meta["runId"]) for _, meta in runs}
    ds_predictions, ds_findings = normalize_deepsec_multi(
        selected,
        benchmark_dir=args.benchmark_dir,
        data_root=data_root,
        run_ids=run_ids,
    )

    envelope = json.loads(
        (args.run_dir / "raw" / "open-code-review.json").read_text(
            encoding="utf-8"
        )
    )
    ocr_predictions, ocr_findings = dual_scan.normalize_ocr_results(
        selected, envelope, args.benchmark_dir
    )
    ocr_summary = envelope["summary"]
    ocr_result = dual_scan.scanner_result(
        name="Alibaba OpenCodeReview",
        commit=dual_scan.OCR_COMMIT,
        predictions=ocr_predictions,
        findings=ocr_findings,
        input_tokens=int(ocr_summary["input_tokens"]),
        output_tokens=int(ocr_summary["output_tokens"]),
        process_seconds=elapsed_seconds(str(ocr_summary["elapsed"])),
        analysis_seconds=None,
        build_seconds=0,
        extra={
            "role": "primary",
            "session_id": envelope.get("session_id"),
            "process_exit_code": 0,
        },
    )

    ds_stats = [meta.get("stats") or {} for _, meta in runs]
    ds_input = sum(int(stats.get("totalInputTokens") or 0) for stats in ds_stats)
    ds_output = sum(int(stats.get("totalOutputTokens") or 0) for stats in ds_stats)
    ds_analysis = sum(
        int(stats.get("totalDurationMs") or 0) for stats in ds_stats
    ) / 1000
    ds_wall = sum(iso_duration_seconds(meta) for _, meta in runs)
    ds_result = dual_scan.scanner_result(
        name="Vercel DeepSec",
        commit=dual_scan.DEEPSEC_COMMIT,
        predictions=ds_predictions,
        findings=ds_findings,
        input_tokens=ds_input,
        output_tokens=ds_output,
        process_seconds=ds_wall,
        analysis_seconds=ds_analysis,
        build_seconds=0,
        extra={
            "role": "comparison",
            "backend": "Pi",
            "deepsec_run_ids": sorted(run_ids),
            "retry_files": failed_paths,
            "retry_exit_code": retry_code,
            "retry_wall_clock_seconds": round(retry_seconds, 6),
        },
    )

    relative_paths = [
        case.source_path.relative_to(args.benchmark_dir).as_posix()
        for case in selected
    ]
    results = {
        "schema_version": 1,
        "run_id": args.run_dir.name,
        "status": "success",
        "selection": {
            "policy": "first 100 files by zero-padded BenchmarkTest filename",
            "selected_cases": args.count,
            "first_file": relative_paths[0],
            "last_file": relative_paths[-1],
            "positive": sum(case.ground_truth for case in selected),
            "negative": sum(not case.ground_truth for case in selected),
        },
        "router": {
            "base_url": router["base_url"],
            "model": model,
            "api_key_persisted": False,
        },
        "benchmark": {
            "commit": lock["commit"],
            "ground_truth": "expectedresults-1.2.csv",
            "ground_truth_joined_after_scanning": True,
        },
        "scanners": {
            "open_code_review": ocr_result,
            "deepsec": ds_result,
        },
        "combined": {
            "wall_clock_seconds": round(
                ocr_result["timing"]["process_wall_clock_seconds"] + ds_wall, 6
            ),
            "total_tokens": (
                ocr_result["tokens"]["total_tokens"]
                + ds_result["tokens"]["total_tokens"]
            ),
            "total_findings": (
                ocr_result["findings"]["total"] + ds_result["findings"]["total"]
            ),
        },
    }
    dual_scan.write_jsonl(
        args.run_dir / "raw" / "deepsec-findings.jsonl", ds_findings
    )
    dual_scan.write_jsonl(
        args.run_dir / "normalized" / "deepsec-predictions.jsonl",
        ds_predictions,
    )
    dual_scan.write_json(
        args.run_dir / "metrics" / "open-code-review-overall.json",
        ocr_result["metrics"],
    )
    dual_scan.write_json(
        args.run_dir / "metrics" / "deepsec-overall.json",
        ds_result["metrics"],
    )
    (args.run_dir / "metrics" / "comparison.md").write_text(
        dual_scan.render_comparison(results), encoding="utf-8"
    )
    dual_scan.write_json(args.run_dir / "results.json", results)

    manifest_path = args.run_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["status"] = "success"
    manifest["ended_at"] = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    manifest["recovery"] = {
        "failed_deepsec_files": failed_paths,
        "process_run_ids": sorted(run_ids),
        "policy": "retry only failed files; retain successful per-file analyses",
    }
    dual_scan.write_json(manifest_path, manifest)

    print(f"Results: {args.run_dir / 'results.json'}")
    for key, result in results["scanners"].items():
        metric = result["metrics"]["overall"]
        print(
            f"{key}: findings={result['findings']['total']} "
            f"tokens={result['tokens']['total_tokens']} "
            f"TP={metric['TP']} FP={metric['FP']} "
            f"FN={metric['FN']} TN={metric['TN']} "
            f"precision={metric['precision']} recall={metric['recall']}"
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
