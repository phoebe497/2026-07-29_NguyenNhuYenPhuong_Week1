# Project Sentinel — Week 1 & Week 2

Project Sentinel là pipeline thử nghiệm hỗ trợ chuẩn hóa và tra cứu kết quả security scan để làm đầu vào cho Security Analysis Agent.

[![Open Week 2 Demo](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](https://search-feature-kb-w2.streamlit.app/)

**Live demo Week 2:** https://search-feature-kb-w2.streamlit.app/

## Trạng thái hiện tại

| Giai đoạn | Nội dung | Trạng thái |
|---|---|---|
| Week 1 | Chạy và đánh giá SAST trên WebGoat/OWASP Benchmark | Hoàn thành |
| Week 2 | Chuẩn hóa findings, knowledge base, SQLite FTS5 search và Streamlit UI | Hoàn thành |

## Week 1 — SAST Benchmark

Week 1 thiết lập harness và chạy so sánh:

- Vercel DeepSec/Pi;
- Alibaba OpenCodeReview;
- Semgrep non-LLM baseline;
- 100 test case đầu của OWASP BenchmarkJava có ground truth;
- WebGoat findings thuộc SQL Injection, JWT và XSS.

Tài liệu chính:

- [Báo cáo Week 1](2026-07-29_NguyenNhuYenPhuong_Week1.md)
- [SAST benchmark workspace](sast-benchmark/README.md)
- [Harness và hướng dẫn scanner](sast-benchmark/harness/README.md)

## Week 2 — Normalization và Knowledge Search

Week 2 chuyển các artifact scan thành common schema và search index:

- 121 normalized WebGoat findings;
- 493 scanner observations từ WebGoat và OWASP Benchmark;
- 395 deterministic canonical groups;
- 12 knowledge documents về OWASP/CWE;
- SQLite FTS5/BM25 retrieval;
- filter theo dataset và severity;
- Streamlit UI hiển thị evidence, recommendation và provenance;
- export kết quả dưới dạng JSON.

Tài liệu và sản phẩm:

- [Week 2 README](week2/README.md)
- [Báo cáo Week 2](week2/2026-08-01_NguyenNhuYenPhuong_Week2.md)
- [Manual test cases](week2/TEST_CASES.md)
- [Streamlit application](week2/app.py)
- [Live Streamlit demo](https://search-feature-kb-w2.streamlit.app/)

## Chạy Week 2 ở local

```powershell
python -m pip install -r week2/requirements.txt
python week2/indexer.py
python -m pytest week2/test_week2.py -q
streamlit run week2/app.py
```

Sau khi mở UI, thử các query:

```text
SQL Injection
SQLi
XSS
CWE-89
CWE-79
Path Traversal
SSRF
```

## Cấu trúc chính

```text
.
├── 2026-07-29_NguyenNhuYenPhuong_Week1.md
├── sast-benchmark/             # Week 1 harness, runs và metrics
└── week2/
    ├── normalizer.py           # Common-schema normalization
    ├── indexer.py              # Multi-source ingest + SQLite FTS5
    ├── search.py               # Retrieval
    ├── app.py                  # Streamlit UI
    ├── config/sources.json     # Input manifest
    ├── data/                   # Normalized data và knowledge base
    ├── TEST_CASES.md
    └── 2026-08-01_NguyenNhuYenPhuong_Week2.md
```

## Lưu ý

- Scanner observation không mặc định là lỗ hổng đã được xác minh.
- Canonical group hiện dùng deterministic key, chưa phải semantic correlation.
- SQLite index được build lại khi cần và không được commit.
- Không commit API key, token hoặc secret vào repository.
