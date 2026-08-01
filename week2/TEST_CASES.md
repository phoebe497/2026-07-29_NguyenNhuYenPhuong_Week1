# Manual test cases — Project Sentinel Week 2

**Live test:** https://search-feature-kb-w2.streamlit.app/

Chạy trước:

```powershell
python week2/indexer.py
streamlit run week2/app.py
```

| ID | Query / thao tác | Bộ lọc | Kết quả mong đợi |
|---|---|---|---|
| TC-01 | `SQL Injection` | all / all | Có knowledge document và ít nhất một scan finding. |
| TC-02 | `XSS` | all / all | Có knowledge document Cross-Site Scripting và scan findings. |
| TC-03 | `SQLi` | all / all | Alias trả về kết quả tương tự SQL Injection. |
| TC-04 | `CWE-89` | owasp-benchmark / all | Có finding Benchmark; card có tool, run và artifact. |
| TC-05 | `CWE-79` | owasp-benchmark / all | Có findings XSS thuộc OWASP Benchmark. |
| TC-06 | `XSS` | webgoat / high | Chỉ hiện finding WebGoat severity high. |
| TC-07 | `Path Traversal` | owasp-benchmark / all | Có knowledge document và findings path traversal. |
| TC-08 | `SSRF` | webgoat / all | Có knowledge document và WebGoat findings liên quan. |
| TC-09 | `qzxvplm norkblat` | all / all | Hiện thông báo không tìm thấy, không crash. |
| TC-10 | Để query trống rồi nhấn Tìm kiếm | bất kỳ | UI yêu cầu nhập từ khóa. |
| TC-11 | Mở một finding | query có kết quả | Hiện location, nội dung và provenance. |
| TC-12 | Nhấn tải JSON | query có finding | Tải được JSON hợp lệ. |
| TC-13 | Mở tab Overview | — | Tổng observations=493, có hai dataset. |
| TC-14 | Mở tab Hướng dẫn | — | Hiện quy trình demo và cách đọc kết quả. |

Kiểm thử tự động:

```powershell
python -m pytest week2/test_week2.py -q
```

## Kiểm tra bản deploy

Mở https://search-feature-kb-w2.streamlit.app/ và chạy lại TC-01, TC-04, TC-09 và TC-13. Lần mở đầu có thể chậm hơn vì ứng dụng tự build SQLite FTS5 index; các lần sau dùng cache của app.
