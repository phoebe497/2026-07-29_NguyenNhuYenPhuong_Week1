import json
from pathlib import Path

from week2.normalizer import normalize_file
from week2.search import load_jsonl, search
from week2.indexer import build


ROOT = Path(__file__).parent


def test_normalized_week1_artifact_has_common_schema():
    rows = normalize_file(ROOT.parent / "webgoat-src" / "deliverables" / "findings.jsonl")
    assert len(rows) >= 100
    required = {"tool", "severity", "file_or_url", "title", "description", "evidence", "recommendation"}
    assert required <= rows[0].keys()


def test_knowledge_search_acceptance_cases():
    rows = load_jsonl(ROOT / "data" / "knowledge_base.jsonl")
    assert any("SQL Injection" in x["title"] for x in search(rows, "SQL Injection"))
    assert any("XSS" in x["title"] for x in search(rows, "XSS"))


def test_generated_dataset_is_valid_json():
    data = json.loads((ROOT / "data" / "normalized_findings.json").read_text(encoding="utf-8"))
    assert len(data) == 121


def test_multi_source_fts_index():
    db = ROOT / "data" / ".test-sentinel.db"
    try:
        result = build(ROOT / "config" / "sources.json", db, ROOT / "data" / "knowledge_base.jsonl")
        assert result["findings"] >= 400
        from week2 import search as search_module
        assert search_module.search_index(db, "SQL Injection", "knowledge")
        benchmark_hits = search_module.search_index(db, "CWE-89", "findings", dataset="owasp-benchmark")
        assert benchmark_hits
        assert {"dataset", "tool", "severity", "run_id", "source_artifact"} <= benchmark_hits[0].keys()
        assert search_module.search_index(db, "SQLi", "findings")
        assert not search_module.search_index(db, "qzxvplm norkblat", "findings")
    finally:
        if db.exists(): db.unlink()
