# Semgrep baseline và A/B

`semgrep_baseline.py` chạy Semgrep trên đúng dải
`BenchmarkTest00001.java` đến `BenchmarkTest00100.java`.

Quy ước tên: `O0–O3` dành cho ablation của OpenCodeReview (chưa chạy trong
run này). `S0–S3` dành cho các biến thể Semgrep dưới đây; `S0` là baseline
non-LLM chính.

Các biến thể Semgrep:

- `java`: `p/java`, baseline non-LLM chính.
- `security-audit`: `p/security-audit`, ruleset rộng hơn.
- `java-plus-audit`: hợp hai ruleset.
- `java-error`: `p/java` nhưng chỉ giữ severity `ERROR`.

Chạy và hiển thị log trực tiếp:

```powershell
cd D:\VinSOC\sentinel-week1\sast-benchmark
rtk python -u -B .\harness\semgrep_baseline.py --count 100
```

Chỉ chạy một biến thể:

```powershell
rtk python -u -B .\harness\semgrep_baseline.py --count 100 --variant java
```

Mỗi run lưu tại `runs/<run-id>/`:

- `results.json`, `comparison.md`: tổng hợp metrics;
- `variants/<name>/raw.json`: output gốc của Semgrep;
- `variants/<name>/terminal.log`: toàn bộ stdout/stderr của scanner;
- `variants/<name>/findings.jsonl`: findings đã chuẩn hóa;
- `variants/<name>/predictions.jsonl`: dự đoán theo từng test;
- `variants/<name>/metrics.json`: TP/FP/FN/TN, precision, recall, F1 và thời gian.

Semgrep là non-LLM nên token được ghi là `0` với accounting
`not applicable: Semgrep is a non-LLM scanner`.
