# Project Sentinel - Week 2

[![Open in Streamlit](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](https://search-feature-kb-w2.streamlit.app/)

**Live demo:** https://search-feature-kb-w2.streamlit.app/

Week 2 chuyển kết quả security scan thành dữ liệu thống nhất để AI Agent có thể sử dụng, đồng thời xây knowledge base và chức năng retrieval. Bản hiện tại chạy hoàn toàn local, không gọi LLM và không cần vector database.

## Kết quả bàn giao

- Chuẩn hóa JSON/JSONL của WebGoat, Semgrep, OpenCodeReview và DeepSec.
- Dataset WebGoat chuẩn hóa gồm 121 records.
- SQLite index gồm 493 scanner observations từ WebGoat và OWASP Benchmark.
- 395 canonical groups được tạo bằng khóa deterministic.
- Knowledge base gồm 12 tài liệu/ví dụ OWASP/CWE.
- SQLite FTS5 search theo tên lỗ hổng, nội dung, CWE, OWASP và file.
- Streamlit UI có filter dataset/severity, evidence, provenance và export JSON.

> Scanner observation là output của một scanner, không đồng nghĩa lỗ hổng đã được xác minh. Canonical group là phép gom ban đầu, không phải CVE hoặc ground-truth ID.

## Kiến trúc

```text
WebGoat findings ──────────────┐
OWASP OpenCodeReview findings ├─> normalizer/adapters
OWASP DeepSec findings ───────┤       │
OWASP Semgrep JSON ───────────┘       v
                               common observations
                                      │
knowledge_base.jsonl ─────────────────┤
                                      v
                              SQLite + FTS5 index
                                      │
                                      v
                                Streamlit UI
```

## Kỹ thuật được sử dụng

### 1. Normalization

`normalizer.py` tự nhận dạng:

- JSON array;
- JSON object có trường `results` như Semgrep;
- JSON object có trường `findings`;
- JSONL, mỗi dòng là một record.

Severity được map về `critical`, `high`, `medium`, `low`, `info`. Schema chung giữ title, CWE/OWASP, vị trí, evidence, remediation, confidence và source artifact.

### 2. Manifest-driven ingestion

`config/sources.json` khai báo dataset, tool, run ID và đường dẫn artifact. `indexer.py` đọc manifest nên có thể thêm nguồn mới mà không sửa UI.

### 3. Provenance và canonical ID

Mỗi observation giữ:

```text
dataset → run_id → tool → source_artifact
```

Canonical ID là SHA-256 rút gọn của:

```text
dataset + file + line range + CWE + normalized title
```

Phương pháp này deterministic và dễ tái lập, nhưng chưa phải semantic correlation nâng cao.

### 4. SQLite FTS5 retrieval

FTS5 index các trường title, description, evidence, recommendation, CWE, OWASP và file. BM25 tích hợp của SQLite dùng để xếp hạng. Search hỗ trợ alias như `SQLi → SQL Injection` và filter theo dataset/severity.

FTS5 được chọn thay cho embedding trong Week 2 vì nhẹ, offline, dễ giải thích và đáp ứng acceptance query `SQL Injection`/`XSS`.

## Cấu trúc thư mục

```text
week2/
├── app.py                       # Streamlit UI
├── normalizer.py                # Common-schema normalization
├── indexer.py                   # Manifest ingestion + SQLite FTS5
├── search.py                    # Lexical/FTS retrieval
├── test_week2.py                # Automated tests
├── TEST_CASES.md                # Manual UI test cases
├── week2-report.md              # Báo cáo ngắn
├── requirements.txt
├── config/sources.json
└── data/
    ├── normalized_findings.json
    ├── knowledge_base.jsonl
    └── sentinel.db
```

## Yêu cầu môi trường

- Python 3.11 trở lên.
- Windows PowerShell, Terminal hoặc shell tương đương.
- Các artifact Week 1 còn đúng vị trí được khai báo trong `config/sources.json`.

## Cài đặt

Từ root repository:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r week2/requirements.txt
```

Nếu PowerShell chặn activate script, có thể chạy trực tiếp:

```powershell
.\.venv\Scripts\python.exe -m pip install -r week2/requirements.txt
```

## Build dữ liệu và chạy UI

### Bước 1 — Chuẩn hóa snapshot WebGoat

```powershell
python week2/normalizer.py webgoat-src/deliverables/findings.jsonl -o week2/data/normalized_findings.json
```

### Bước 2 — Build multi-source search index

```powershell
python week2/indexer.py
```

Kết quả mong đợi:

```json
{"findings": 493, "knowledge": 12}
```

### Bước 3 — Chạy test

```powershell
python -m pytest week2/test_week2.py -q
```

### Bước 4 — Mở UI

```powershell
streamlit run week2/app.py
```

Mở URL Streamlit in trên terminal, thường là `http://localhost:8501`.

## Demo đề xuất

1. Tìm `SQL Injection` với Dataset=`all`.
2. Tìm `CWE-89` với Dataset=`owasp-benchmark`.
3. Tìm `XSS` hoặc `CWE-79`.
4. Mở finding để xem evidence, recommendation và provenance.
5. Tải kết quả JSON để làm input cho Agent ở tuần sau.

Danh sách kiểm thử đầy đủ nằm trong `TEST_CASES.md`.

## Deploy nhanh bằng Streamlit Community Cloud

Ứng dụng đã được deploy tại:

**https://search-feature-kb-w2.streamlit.app/**

Ứng dụng không cần secret. `sentinel.db` không được commit; app tự build SQLite FTS5 index từ các JSON/JSONL đã track ở lần khởi động đầu tiên.

1. Truy cập `https://share.streamlit.io` và đăng nhập bằng GitHub.
2. Chọn **Create app** hoặc nút **Deploy** trong Streamlit.
3. Cấu hình:

```text
Repository: phoebe497/project-senitnel-F
Branch: master
Main file path: week2/app.py
```

4. Có thể chọn custom subdomain dễ nhớ, ví dụ `project-sentinel-week2`, nếu tên còn trống.
5. Nhấn **Deploy** và đợi build hoàn tất.

Community Cloud đọc `week2/requirements.txt`. Sau mỗi lần push lên GitHub, ứng dụng sẽ tự cập nhật từ branch `master`.

## Thêm nguồn scan mới

Thêm một entry vào `config/sources.json`:

```json
{
  "id": "my-semgrep-run",
  "dataset": "my-application",
  "tool": "Semgrep",
  "path": "path/to/semgrep.json",
  "run_id": "20260801-example"
}
```

Sau đó chạy lại:

```powershell
python week2/indexer.py
```

## Xử lý lỗi thường gặp

- **UI báo chưa có index:** chạy `python week2/indexer.py`.
- **FileNotFoundError:** kiểm tra các path trong `config/sources.json`.
- **Không có kết quả:** đặt filter về `all`, thử CWE hoặc alias khác.
- **Port 8501 bận:** chạy `streamlit run week2/app.py --server.port 8502`.
- **Dữ liệu thay đổi nhưng UI chưa cập nhật:** build lại index và restart Streamlit.

## Giới hạn

- Knowledge base mới có 12 tài liệu ngắn, chưa phải corpus production đầy đủ.
- Chưa có embedding/vector retrieval hoặc reranker.
- Correlation vẫn dựa trên deterministic key.
- OWASP Benchmark mới gồm 100/2.740 test case.
- Finding của scanner cần human validation trước khi xem là lỗ hổng thực tế.
