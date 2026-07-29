# SAST benchmark workspace

Project này nằm cùng cấp với `webgoat-src` và dùng full clone OWASP
BenchmarkJava có ground truth để đo chất lượng hai scanner.

```text
sast-benchmark/
├── benchmark-src/                  # BenchmarkJava full clone, pinned
├── scanner-src/
│   ├── open-code-review/           # Alibaba OpenCodeReview, pinned
│   └── deepsec/                    # Vercel DeepSec, pinned
├── harness/
│   ├── dual_scan.py                # Runner chính cho hai scanner
│   ├── deepsec_benchmark.py
│   ├── score.py                    # Runner model trực tiếp; không dùng cho run này
│   ├── configs/
│   └── benchmark-lock.json
├── _bmad-output/implementation-artifacts/
│   └── spec-benchmark-first100-dual-scan.md
└── runs/<run-id>/
    ├── results.json
    ├── manifest.json
    ├── raw/
    ├── normalized/
    ├── metrics/
    └── logs/
```

## Run được yêu cầu

```powershell
python .\harness\dual_scan.py --count 100
```

Runner khóa scope ở đúng `BenchmarkTest00001.java` đến
`BenchmarkTest00100.java`. Alibaba OpenCodeReview là scanner chính; Vercel
DeepSec/Pi là scanner đối chiếu. Cả hai dùng
`gc/gemini-2.5-flash` qua 9Router.

`results.json` chứa riêng cho từng scanner:

- input/output/total tokens;
- build time, process time và scanner-reported analysis time nếu có;
- tổng findings, files có finding và breakdown severity;
- TP, FP, FN, TN, precision, recall, F1 và false-positive rate.

Ground truth trong `expectedresults-1.2.csv` chỉ được join sau scan. Scanner
containers chỉ mount read-only thư mục Java `testcode`; CSV và XML metadata
không được mount. Run chỉ thành công khi cả hai scanner xử lý đủ 100/100 file.
