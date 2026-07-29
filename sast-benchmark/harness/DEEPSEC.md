# DeepSec benchmark runner

`deepsec_benchmark.py` chạy **Vercel DeepSec** thật, không gọi model trực tiếp:

1. chọn deterministic sample từ 2.740 OWASP Benchmark Java case;
2. ghi danh sách source vào `raw/selected-files.txt`;
3. chạy DeepSec direct mode `process --files-from` trong container;
4. DeepSec dùng Pi backend gọi model qua 9Router local;
5. đọc DeepSec run metadata và file records để lấy token, duration, findings;
6. join prediction với `expectedresults-1.2.csv` sau inference;
7. sinh `results.json` cùng TP/FP/FN/TN, precision, recall và F1.

Ground truth, XML metadata và expected-results CSV không được mount vào container
DeepSec. Container chỉ mount `benchmark-src` read-only và output run hiện tại.

## Chạy

Từ `D:\VinSOC\sentinel-week1\sast-benchmark`:

```powershell
# Kiểm tra selection, không build và không gọi model
python .\harness\deepsec_benchmark.py --dry-run --limit 10

# Smoke test
python .\harness\deepsec_benchmark.py --limit 2

# Sample cân bằng 100 case
python .\harness\deepsec_benchmark.py --limit 100

# Full 2.740 case; chỉ chạy sau khi xác nhận quota/token budget
python .\harness\deepsec_benchmark.py --limit 0
```

Lần đầu runner build image `sast-benchmark-deepsec:f75a168` từ source được pin
tại `scanner-src/deepsec`. Các lần sau có thể thêm `--skip-build`.

## Output

File chính là:

```text
runs/<run-id>/results.json
```

Nó chứa:

- `timing`: build, DeepSec process, DeepSec analysis và total wall-clock;
- `tokens`: input, output, total, cache-read và cache-creation token;
- `findings`: tổng finding, số khớp expected class và phân bố severity;
- `metrics.overall`: TP, FP, FN, TN, precision, recall, F1 và FPR;
- `metrics.by_cwe`: cùng metrics theo từng CWE;
- `coverage`: số case được chọn và xử lý.

Raw DeepSec data, normalized predictions, logs và báo cáo Markdown được giữ
trong cùng run directory.
