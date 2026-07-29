# OWASP Benchmark Java + 9Router harness

Harness này đánh giá trực tiếp model trên 9Router bằng ground truth chính thức
của OWASP Benchmark Java. Model chỉ nhận source `.java`; file
`expectedresults-1.2.csv` và XML metadata không được đưa vào request.

## Mặc định

- Benchmark source: `../benchmark-src`
- Benchmark được pin tại commit trong `benchmark-lock.json`; runner dừng nếu
  commit, checksum ground truth hoặc số test case không khớp.
- Cấu hình 9Router: `configs/9router.json`
- 9Router: `http://127.0.0.1:20128/v1`
- Model: `gc/gemini-2.5-flash`
- API key env: `NINE_ROUTER_API_KEY`
- Nếu env không tồn tại, dùng placeholder `local-router-no-auth` giống setup
  local hiện tại; giá trị này không được ghi vào artifact.
- Chọn cân bằng 20 test, concurrency 1 để hạn chế quota.
- Output budget mặc định 4.096 token để model có đủ chỗ cho hidden reasoning và
  JSON kết quả.

## Chạy

Kiểm tra selection mà không gọi model:

```powershell
python .\harness\score.py --dry-run
```

Smoke test 4 case:

```powershell
python .\harness\score.py --limit 4
```

Chạy sample 100 case:

```powershell
python .\harness\score.py --limit 100
```

Chạy toàn bộ 2.740 case:

```powershell
python .\harness\score.py --limit 0
```

Không chạy full benchmark trước khi ước lượng token và xác nhận quota. Có thể
lọc category:

```powershell
python .\harness\score.py --limit 40 --categories sqli,xss
```

## Output

Mỗi lần chạy tạo thư mục bất biến theo timestamp trong `runs/`:

| File | Nội dung |
| --- | --- |
| `manifest.json` | Commit benchmark, model, endpoint, prompt hash, selection và leakage controls. |
| `raw/selected-cases.jsonl` | Danh sách case được chọn và ground truth dùng sau inference. |
| `raw/model-responses.jsonl` | Nội dung model trả về, token, retry và parse error. |
| `normalized/predictions.jsonl` | Prediction chuẩn hóa và outcome TP/FP/FN/TN theo case. |
| `metrics/overall.json` | Token, thời gian, finding và toàn bộ confusion metrics. |
| `metrics/by-cwe.json` | TP/FP/FN/TN, precision và recall theo CWE. |
| `metrics/comparison.md` | Báo cáo dễ đọc, gồm overall và breakdown theo category. |
| `logs/errors.jsonl` | Các case lỗi; rỗng khi run hoàn tất. |

`--limit 100` chọn mẫu deterministic, cân bằng vòng tròn theo category và nhãn
positive/negative; không lấy 100 file đầu. `--limit 0` chọn toàn bộ 2.740 test.

Một test chỉ được xem là scanner phát hiện khi model báo finding có CWE khớp
CWE mà OWASP Benchmark định nghĩa cho test đó. Case lỗi được loại khỏi phép
tính và làm run có trạng thái `incomplete`; không được công bố metric của run
chưa đủ coverage. Token của mọi response và retry có usage đều được cộng, kể
cả khi response không parse được; nếu attempt không trả usage thì
`total_tokens_exact` sẽ là `null`.
