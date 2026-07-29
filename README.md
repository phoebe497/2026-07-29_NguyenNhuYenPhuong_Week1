# SAST Benchmark workspace

Thư mục này nằm ngang hàng với `webgoat-src`. Nó dùng OWASP BenchmarkJava
làm tập đánh giá có ground truth và so sánh:

- Candidate LLM: Vercel DeepSec/Pi qua 9Router.
- LLM comparator: Alibaba OpenCodeReview qua cùng model.
- Non-LLM baseline: Semgrep S0 (`p/java`).

Mặc định, benchmark chỉ chạy 100 file đầu
(`BenchmarkTest00001.java`–`BenchmarkTest00100.java`) để phù hợp thời gian
Week 1.

## Cấu trúc thư mục

```text
sast-benchmark/
├── benchmark-src/                  # Full clone BenchmarkJava, pinned commit
├── scanner-src/                    # Full clone scanner upstream
│   ├── open-code-review/
│   └── deepsec/
├── harness/
│   ├── dual_scan.py                # Điều phối OpenCodeReview + DeepSec
│   ├── resume_dual_scan.py         # Retry/recovery cho DeepSec
│   ├── semgrep_baseline.py         # Semgrep S0–S3
│   ├── deepsec_benchmark.py        # Adapter/runner DeepSec
│   ├── score.py                    # Runner model trực tiếp qua 9Router
│   ├── configs/                    # Docker, 9Router và scanner configs
│   ├── benchmark-lock.json         # Commit/checksum khóa benchmark
│   └── SEMgrep.md                  # Hướng dẫn Semgrep baseline
├── _bmad-output/implementation-artifacts/
│   └── spec-benchmark-first100-dual-scan.md
└── runs/<run-id>/
    ├── results.json                # Metrics tổng hợp
    ├── manifest.json               # Scope, commit và cấu hình
    ├── raw/                        # Output gốc và selected files
    ├── normalized/                 # Predictions đã chuẩn hóa
    ├── metrics/                    # Metrics theo scanner/CWE
    ├── variants/                   # Semgrep raw output và terminal logs
    └── logs/                       # Log build/process của LLM scanners
```

## Cấu hình chung

Hai scanner LLM dùng endpoint 9Router:

```text
http://127.0.0.1:20128/v1
model: gc/gemini-2.5-flash
```

Ground truth từ `expectedresults-1.2.csv` chỉ được join sau khi scanner chạy
xong. File CSV/XML không được mount vào scanner container.

## Chạy pipeline LLM

Lệnh này chạy OpenCodeReview và DeepSec độc lập, tuần tự, in tiến trình ra
terminal và lưu log trong `runs/<run-id>/logs/`:

```powershell
cd ..\sentinel-week1\sast-benchmark
rtk python -u -B .\harness\dual_scan.py --count 100
```

Nếu DeepSec có file lỗi, chạy recovery trên run tương ứng:

```powershell
rtk python -u -B .\harness\resume_dual_scan.py `
  .\runs\<run-id>
```

## Chạy non-LLM baseline và A/B configuration study

Semgrep chạy bốn biến thể trên cùng 100 file:

- S0: `p/java` — baseline chính.
- S1: `p/security-audit`.
- S2: `p/java` + `p/security-audit`.
- S3: `p/java` nhưng chỉ severity `ERROR`.

Chạy toàn bộ và in log ra terminal:

```powershell
rtk python -u -B .\harness\semgrep_baseline.py --count 100
```

Chạy một biến thể:

```powershell
rtk python -u -B .\harness\semgrep_baseline.py `
  --count 100 --variant java
```

Log Semgrep nằm tại:
`runs/<run-id>/variants/<variant>/terminal.log`.

## Đọc kết quả

Mỗi run thành công có:

- `results.json`: tokens, runtime, findings và TP/FP/FN/TN;
- `metrics/*.json`: metrics chi tiết theo scanner/CWE;
- `normalized/`: dự đoán đã chuẩn hóa;
- `comparison.md`: bảng của run;
- `comparison-all-scanners.md`: so sánh DeepSec, OpenCodeReview và Semgrep.

Precision/recall được tính từ ground truth của BenchmarkJava, không dùng LLM
judge.

## Phần source upstream được ẩn khỏi deliverable

`benchmark-src/` và `scanner-src/` là source checkout từ các repository công
khai. `gitignore` đã
loại `benchmark-src/`; khi đóng gói deliverable nên loại thêm `scanner-src/`,
`runs/*/raw/targets/` và các dữ liệu build/cache lớn.

Các file nên giữ lại khi nộp kết quả:

- `harness/`;
- `README.md`, `SEMgrep.md`;
- `runs/<run-id>/manifest.json`;
- `runs/<run-id>/results.json`;
- `runs/<run-id>/metrics/`;
- `runs/<run-id>/comparison*.md`;
- các log cần thiết để kiểm chứng.

Không commit API key hoặc file cấu hình 9Router chứa secret thật. Chỉ giữ
endpoint/model và dùng biến môi trường cho credential.
