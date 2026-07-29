#!/usr/bin/env python3
"""Run Alibaba OpenCodeReview and Vercel DeepSec on the first Benchmark files.

Both scanners receive the same Java-only manifest and use the same local
9Router model. OWASP ground truth is joined only after both scans finish.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterable

import deepsec_benchmark as deepsec
import score as benchmark_core


HARNESS_DIR = Path(__file__).resolve().parent
PROJECT_DIR = HARNESS_DIR.parent
DEFAULT_BENCHMARK_DIR = PROJECT_DIR / "benchmark-src"
DEFAULT_RUNS_DIR = PROJECT_DIR / "runs"
DEFAULT_ROUTER_CONFIG = HARNESS_DIR / "configs" / "9router.json"
DEFAULT_LOCK_FILE = HARNESS_DIR / "benchmark-lock.json"
DEFAULT_OCR_COMPOSE = HARNESS_DIR / "configs" / "docker-compose.open-code-review.yml"
DEFAULT_DEEPSEC_COMPOSE = HARNESS_DIR / "configs" / "docker-compose.deepsec.yml"
OCR_COMMIT = "69e68a93173826aa81bfce13264048a7647bb8b9"
DEEPSEC_COMMIT = "f75a16803ec5250938bacfe41571d929e8564f45"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compare OpenCodeReview and DeepSec on the first OWASP Benchmark files."
    )
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--benchmark-dir", type=Path, default=DEFAULT_BENCHMARK_DIR)
    parser.add_argument("--output-root", type=Path, default=DEFAULT_RUNS_DIR)
    parser.add_argument("--config", type=Path, default=DEFAULT_ROUTER_CONFIG)
    parser.add_argument("--lock-file", type=Path, default=DEFAULT_LOCK_FILE)
    parser.add_argument("--ocr-compose", type=Path, default=DEFAULT_OCR_COMPOSE)
    parser.add_argument("--deepsec-compose", type=Path, default=DEFAULT_DEEPSEC_COMPOSE)
    parser.add_argument("--model", default=None)
    parser.add_argument("--deepsec-concurrency", type=int, default=1)
    parser.add_argument("--deepsec-batch-size", type=int, default=1)
    parser.add_argument("--deepsec-max-turns", type=int, default=80)
    parser.add_argument(
        "--thinking-level",
        choices=("off", "minimal", "low", "medium", "high"),
        default="medium",
    )
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.count < 1:
        parser.error("--count must be positive")
    if args.deepsec_concurrency < 1 or args.deepsec_batch_size < 1:
        parser.error("DeepSec concurrency and batch size must be positive")
    return args


def utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def write_jsonl(path: Path, values: Iterable[Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(
            json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n"
            for value in values
        ),
        encoding="utf-8",
    )


def first_cases(
    cases: list[benchmark_core.BenchmarkCase], count: int
) -> list[benchmark_core.BenchmarkCase]:
    selected = sorted(cases, key=lambda case: case.test_id)[:count]
    if len(selected) != count:
        raise RuntimeError(f"Requested {count} cases but only found {len(selected)}")
    expected = [f"BenchmarkTest{index:05d}" for index in range(1, count + 1)]
    actual = [case.test_id for case in selected]
    if actual != expected:
        raise RuntimeError(
            f"First-file selection is not contiguous: first={actual[0]} last={actual[-1]}"
        )
    return selected


def extract_ocr_envelope(log_path: Path) -> dict[str, Any]:
    text = log_path.read_text(encoding="utf-8", errors="replace").lstrip("\ufeff")
    decoder = json.JSONDecoder()
    candidates: list[dict[str, Any]] = []
    for match in re.finditer(r"\{", text):
        try:
            value, _ = decoder.raw_decode(text[match.start() :])
        except json.JSONDecodeError:
            continue
        if (
            isinstance(value, dict)
            and value.get("status") == "success"
            and isinstance(value.get("comments"), list)
        ):
            candidates.append(value)
    if not candidates:
        raise RuntimeError(f"OpenCodeReview produced no successful JSON envelope: {log_path}")
    return candidates[-1]


def normalize_path(value: Any) -> str:
    path = str(value or "").replace("\\", "/").lstrip("/")
    if path.startswith("source/"):
        path = path.removeprefix("source/")
    return path


def ocr_finding_matches(comment: dict[str, Any], category: str) -> bool:
    text = " ".join(
        str(comment.get(key) or "")
        for key in ("content", "suggestion_code", "existing_code", "category", "severity")
    ).lower()
    return any(
        pattern in text for pattern in deepsec.CATEGORY_PATTERNS.get(category, ())
    )


def normalize_ocr_results(
    selected: list[benchmark_core.BenchmarkCase],
    envelope: dict[str, Any],
    benchmark_dir: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    selected_paths = {
        case.source_path.relative_to(benchmark_dir).as_posix(): case
        for case in selected
    }
    comments_by_path: dict[str, list[dict[str, Any]]] = defaultdict(list)
    unexpected: list[str] = []
    for comment in envelope["comments"]:
        relative = normalize_path(comment.get("path"))
        if relative not in selected_paths:
            unexpected.append(relative)
            continue
        comments_by_path[relative].append(comment)
    if unexpected:
        raise RuntimeError(
            "OpenCodeReview returned findings outside the fixed manifest: "
            + ", ".join(sorted(set(unexpected))[:10])
        )

    predictions: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for case in selected:
        relative = case.source_path.relative_to(benchmark_dir).as_posix()
        file_comments = comments_by_path.get(relative, [])
        matching = [
            comment
            for comment in file_comments
            if ocr_finding_matches(comment, case.category)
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
                "open_code_review_findings": len(file_comments),
                "matching_findings": len(matching),
            }
        )
        for comment in file_comments:
            findings.append(
                {
                    "test_id": case.test_id,
                    "file": relative,
                    "category": case.category,
                    "expected_cwe": case.cwe,
                    "matches_expected_category": comment in matching,
                    **comment,
                }
            )
    return predictions, findings


def metrics_by_cwe(predictions: list[dict[str, Any]]) -> dict[str, Any]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for prediction in predictions:
        grouped[f"CWE-{prediction['expected_cwe']}"].append(prediction)
    return {key: deepsec.confusion(value) for key, value in sorted(grouped.items())}


def scanner_result(
    *,
    name: str,
    commit: str,
    predictions: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    input_tokens: int,
    output_tokens: int,
    process_seconds: float,
    analysis_seconds: float | None,
    build_seconds: float,
    extra: dict[str, Any],
) -> dict[str, Any]:
    return {
        "scanner": {"name": name, "commit": commit, **extra},
        "coverage": {
            "selected_cases": len(predictions),
            "processed_cases": len(predictions),
            "complete": True,
        },
        "timing": {
            "build_wall_clock_seconds": round(build_seconds, 6),
            "process_wall_clock_seconds": round(process_seconds, 6),
            "scanner_reported_analysis_seconds": (
                round(analysis_seconds, 6) if analysis_seconds is not None else None
            ),
        },
        "tokens": {
            "accounting": "scanner/API-reported usage",
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "total_tokens": input_tokens + output_tokens,
        },
        "findings": {
            "total": len(findings),
            "matching_expected_category": sum(
                bool(item["matches_expected_category"]) for item in findings
            ),
            "files_with_findings": len({item["file"] for item in findings}),
            "by_severity": dict(
                Counter(str(item.get("severity", "unknown")).lower() for item in findings)
            ),
        },
        "metrics": {
            "scoring": "OWASP ground truth; no LLM judge",
            "match_policy": "finding text mapped to the CWE/category expected for each test",
            "overall": deepsec.confusion(predictions),
            "by_cwe": metrics_by_cwe(predictions),
        },
    }


def percentage(value: float | None) -> str:
    return "N/A" if value is None else f"{value * 100:.2f}%"


def render_comparison(results: dict[str, Any]) -> str:
    lines = [
        "# Alibaba OpenCodeReview vs Vercel DeepSec/Pi",
        "",
        f"- Run: `{results['run_id']}`",
        f"- Scope: `{results['selection']['first_file']}` through `{results['selection']['last_file']}`",
        f"- Model/router: `{results['router']['model']}` via 9Router",
        "- Ground truth: OWASP Benchmark expectedresults-1.2.csv, joined after scanning",
        "",
        "| Scanner | Files | Findings | Tokens | Seconds | TP | FP | FN | TN | Precision | Recall |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for key in ("open_code_review", "deepsec"):
        scanner = results["scanners"][key]
        metric = scanner["metrics"]["overall"]
        lines.append(
            f"| {scanner['scanner']['name']} | {scanner['coverage']['processed_cases']} | "
            f"{scanner['findings']['total']} | {scanner['tokens']['total_tokens']} | "
            f"{scanner['timing']['process_wall_clock_seconds']:.3f} | "
            f"{metric['TP']} | {metric['FP']} | {metric['FN']} | {metric['TN']} | "
            f"{percentage(metric['precision'])} | {percentage(metric['recall'])} |"
        )
    lines.extend(
        [
            "",
            "A test is positive only when a finding matches that test's expected",
            "OWASP Benchmark vulnerability category. No LLM judge is used.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    args = parse_args()
    for field in (
        "benchmark_dir",
        "output_root",
        "config",
        "lock_file",
        "ocr_compose",
        "deepsec_compose",
    ):
        setattr(args, field, getattr(args, field).resolve())

    router = benchmark_core.load_router_config(args.config)
    model = args.model or router["model"]
    all_cases = benchmark_core.load_cases(args.benchmark_dir)
    lock = benchmark_core.validate_benchmark_lock(
        args.benchmark_dir, args.lock_file, len(all_cases)
    )
    selected = first_cases(all_cases, args.count)
    relative_paths = [
        case.source_path.relative_to(args.benchmark_dir).as_posix()
        for case in selected
    ]
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-ocr-deepsec-first100"
    run_dir = args.output_root / run_id
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "run_id": run_id,
        "status": "dry-run" if args.dry_run else "running",
        "started_at": utc_now(),
        "selection": {
            "policy": f"lexicographically first {args.count} BenchmarkTest Java files",
            "count": args.count,
            "first": selected[0].test_id,
            "last": selected[-1].test_id,
            "positive": sum(case.ground_truth for case in selected),
            "negative": sum(not case.ground_truth for case in selected),
        },
        "benchmark": {
            "commit": lock["commit"],
            "expected_results_sha256": lock["expected_results"]["sha256"],
            "total_cases": len(all_cases),
        },
        "scanners": {
            "primary": {"name": "Alibaba OpenCodeReview", "commit": OCR_COMMIT},
            "comparison": {
                "name": "Vercel DeepSec",
                "backend": "Pi",
                "commit": DEEPSEC_COMMIT,
            },
        },
        "router": {
            "base_url": router["base_url"],
            "model": model,
            "api_key_env": router["api_key_env"],
            "api_key_persisted": False,
        },
        "leakage_controls": {
            "ground_truth_sent_to_scanners": False,
            "expected_results_mounted_in_containers": False,
            "metadata_xml_mounted_in_containers": False,
            "scanner_mount": "Java testcode directory only",
        },
    }
    write_json(run_dir / "manifest.json", manifest)
    write_jsonl(
        run_dir / "raw" / "selected-cases.jsonl",
        (
            {
                **asdict(case),
                "source_path": relative,
            }
            for case, relative in zip(selected, relative_paths, strict=True)
        ),
    )
    (run_dir / "raw" / "selected-files.txt").write_text(
        "\n".join(relative_paths) + "\n", encoding="utf-8"
    )
    if args.dry_run:
        print(f"Dry run created: {run_dir}")
        return 0

    api_key = os.environ.get(
        router["api_key_env"], router.get("local_fallback_key", "local-router-no-auth")
    )
    benchmark_core.verify_router(router["base_url"], api_key, model, 30.0)
    env = os.environ.copy()
    env["NINE_ROUTER_API_KEY"] = api_key
    env["SAST_BENCHMARK_RUN_DIR"] = str(run_dir)
    total_started = time.perf_counter()

    ocr_build_seconds = 0.0
    if not args.skip_build:
        env["COMPOSE_PROJECT_NAME"] = "sast-benchmark-ocr"
        code, ocr_build_seconds = deepsec.run_logged(
            deepsec.compose_command(args.ocr_compose, "build", "open-code-review"),
            cwd=PROJECT_DIR,
            env=env,
            log_path=run_dir / "logs" / "open-code-review-build.log",
        )
        if code:
            raise RuntimeError("OpenCodeReview image build failed")

    env["COMPOSE_PROJECT_NAME"] = "sast-benchmark-ocr"
    ocr_log = run_dir / "logs" / "open-code-review-process.log"
    ocr_code, ocr_seconds = deepsec.run_logged(
        deepsec.compose_command(
            args.ocr_compose,
            "run",
            "--rm",
            "open-code-review",
            "batch-scan",
            "/run/raw/selected-files.txt",
            "/work/rule.json",
        ),
        cwd=PROJECT_DIR,
        env=env,
        log_path=ocr_log,
    )
    if ocr_code:
        raise RuntimeError(f"OpenCodeReview exited {ocr_code}; see {ocr_log}")
    envelope = extract_ocr_envelope(ocr_log)
    ocr_summary = envelope.get("summary") or {}
    if int(ocr_summary.get("files_reviewed") or 0) != args.count:
        raise RuntimeError(
            f"OpenCodeReview coverage mismatch: {ocr_summary.get('files_reviewed')}/{args.count}"
        )
    write_json(run_dir / "raw" / "open-code-review.json", envelope)
    ocr_predictions, ocr_findings = normalize_ocr_results(
        selected, envelope, args.benchmark_dir
    )
    write_jsonl(
        run_dir / "raw" / "open-code-review-findings.jsonl", ocr_findings
    )
    write_jsonl(
        run_dir / "normalized" / "open-code-review-predictions.jsonl",
        ocr_predictions,
    )
    ocr_input = int(ocr_summary.get("input_tokens") or 0)
    ocr_output = int(ocr_summary.get("output_tokens") or 0)
    ocr_result = scanner_result(
        name="Alibaba OpenCodeReview",
        commit=OCR_COMMIT,
        predictions=ocr_predictions,
        findings=ocr_findings,
        input_tokens=ocr_input,
        output_tokens=ocr_output,
        process_seconds=ocr_seconds,
        analysis_seconds=None,
        build_seconds=ocr_build_seconds,
        extra={
            "role": "primary",
            "session_id": envelope.get("session_id") or envelope.get("session_ids"),
            "process_exit_code": ocr_code,
        },
    )

    deepsec_build_seconds = 0.0
    env["COMPOSE_PROJECT_NAME"] = "sast-benchmark-deepsec"
    if not args.skip_build:
        code, deepsec_build_seconds = deepsec.run_logged(
            deepsec.compose_command(args.deepsec_compose, "build", "deepsec"),
            cwd=PROJECT_DIR,
            env=env,
            log_path=run_dir / "logs" / "deepsec-build.log",
        )
        if code:
            raise RuntimeError("DeepSec image build failed")

    process_args = [
        "run",
        "--rm",
        "deepsec",
        "process",
        "--project-id",
        "owasp-benchmark",
        "--root",
        "/benchmark",
        "--files-from",
        "/run/raw/selected-files.txt",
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
        str(args.deepsec_concurrency),
        "--batch-size",
        str(args.deepsec_batch_size),
        "--max-turns",
        str(args.deepsec_max_turns),
        "--thinking-level",
        args.thinking_level,
    ]
    deepsec_log = run_dir / "logs" / "deepsec-process.log"
    deepsec_code, deepsec_seconds = deepsec.run_logged(
        deepsec.compose_command(args.deepsec_compose, *process_args),
        cwd=PROJECT_DIR,
        env=env,
        log_path=deepsec_log,
    )
    data_root = run_dir / "deepsec-data"
    meta_path, run_meta = deepsec.latest_process_run(data_root, "owasp-benchmark")
    if run_meta.get("phase") != "done":
        raise RuntimeError(f"DeepSec run is incomplete: {meta_path}")
    stats = run_meta.get("stats") or {}
    if int(stats.get("filesProcessed") or 0) != args.count:
        raise RuntimeError(
            f"DeepSec coverage mismatch: {stats.get('filesProcessed')}/{args.count}"
        )
    if deepsec_code not in (0, 1):
        raise RuntimeError(f"DeepSec exited {deepsec_code}; see {deepsec_log}")
    deepsec_run_id = str(run_meta["runId"])
    ds_predictions, ds_findings, record_tokens = deepsec.normalize_deepsec_results(
        selected,
        benchmark_dir=args.benchmark_dir,
        data_root=data_root,
        project_id="owasp-benchmark",
        deepsec_run_id=deepsec_run_id,
    )
    write_jsonl(run_dir / "raw" / "deepsec-findings.jsonl", ds_findings)
    write_jsonl(
        run_dir / "normalized" / "deepsec-predictions.jsonl", ds_predictions
    )
    ds_input = int(stats.get("totalInputTokens") or record_tokens["input_tokens"])
    ds_output = int(stats.get("totalOutputTokens") or record_tokens["output_tokens"])
    ds_result = scanner_result(
        name="Vercel DeepSec",
        commit=DEEPSEC_COMMIT,
        predictions=ds_predictions,
        findings=ds_findings,
        input_tokens=ds_input,
        output_tokens=ds_output,
        process_seconds=deepsec_seconds,
        analysis_seconds=int(stats.get("totalDurationMs") or 0) / 1000,
        build_seconds=deepsec_build_seconds,
        extra={
            "role": "comparison",
            "backend": "Pi",
            "deepsec_run_id": deepsec_run_id,
            "process_exit_code": deepsec_code,
        },
    )

    results = {
        "schema_version": 1,
        "run_id": run_id,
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
            "wall_clock_seconds": round(time.perf_counter() - total_started, 6),
            "total_tokens": (
                ocr_result["tokens"]["total_tokens"]
                + ds_result["tokens"]["total_tokens"]
            ),
            "total_findings": (
                ocr_result["findings"]["total"] + ds_result["findings"]["total"]
            ),
        },
    }
    write_json(run_dir / "results.json", results)
    write_json(
        run_dir / "metrics" / "open-code-review-overall.json",
        ocr_result["metrics"],
    )
    write_json(run_dir / "metrics" / "deepsec-overall.json", ds_result["metrics"])
    (run_dir / "metrics" / "comparison.md").write_text(
        render_comparison(results), encoding="utf-8"
    )
    manifest["status"] = "success"
    manifest["ended_at"] = utc_now()
    manifest["output_files"] = [
        "results.json",
        "raw/selected-cases.jsonl",
        "raw/selected-files.txt",
        "raw/open-code-review.json",
        "raw/open-code-review-findings.jsonl",
        "raw/deepsec-findings.jsonl",
        "normalized/open-code-review-predictions.jsonl",
        "normalized/deepsec-predictions.jsonl",
        "metrics/open-code-review-overall.json",
        "metrics/deepsec-overall.json",
        "metrics/comparison.md",
        "logs/open-code-review-process.log",
        "logs/deepsec-process.log",
    ]
    write_json(run_dir / "manifest.json", manifest)
    print(f"Run artifacts: {run_dir}")
    for key, result in results["scanners"].items():
        metric = result["metrics"]["overall"]
        print(
            f"{key}: findings={result['findings']['total']} "
            f"tokens={result['tokens']['total_tokens']} "
            f"TP={metric['TP']} FP={metric['FP']} "
            f"FN={metric['FN']} TN={metric['TN']}"
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        raise SystemExit(130)
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
