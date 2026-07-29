# BÁO CÁO KẾT QUẢ BENCHMARK THỬ NGHIỆM SAST (WEEK 1)

**Người thực hiện:** Nguyễn Như Yến Phương  
**Ngày báo cáo:** 29/07/2026  
**Dự án:** SAST Benchmark - Đánh giá công cụ kiểm thử an ninh mã nguồn dựa trên LLM  

---

### 1. Mục tiêu và Phạm vi Thực hiện

Trong tuần vừa rồi, em đã chạy bổ sung thử nghiệm trên repo có Ground Truth của OWASP (OWASP BenchmarkJava v1.2) và thiết lập môi trường để tiến hành quét so sánh thử nghiệm (comparative benchmark) giữa 2 công cụ SAST dựa trên LLM:
- **Phạm vi quét:** 100 file mã nguồn Java đầu tiên (`BenchmarkTest00001.java` đến `BenchmarkTest00100.java`).
- **Phân bố Ground Truth:** 75 file chứa lỗ hổng thực sự (Positive) và 25 file không chứa lỗ hổng (Negative).
- **Công cụ thử nghiệm (Candidate):** Alibaba OpenCodeReview (commit `69e68a9`).
- **Công cụ đối chiếu (External Baseline):** Vercel DeepSec với Pi backend (commit `f75a168`).
- **Cơ chế đánh giá:** Khởi chạy hai scanner qua Docker container, thu thập kết quả và đối chiếu trực tiếp với file `expectedresults-1.2.csv` của OWASP dựa trên mã CWE. Không sử dụng LLM để chấm điểm (chống thiên vị), ground truth chỉ được join sau khi kết thúc quá trình quét (chống rò rỉ đáp án vào prompt).

#### Phân biệt scanner và harness

- **Candidate cần đánh giá:** Alibaba OpenCodeReview.
- **External LLM baseline:** Vercel DeepSec chạy qua Pi backend. Đây là scanner được chọn làm mốc so sánh LLM bên ngoài.
- **Harness điều phối:** `sast-benchmark/harness/dual_scan.py`. File này không tự phát hiện lỗ hổng và không phải baseline; nó chỉ khóa manifest 100 file, gọi hai scanner độc lập, chuẩn hóa kết quả, rồi tính TP/FP/FN/TN.
- **Runner/adaptor DeepSec:** `harness/deepsec_benchmark.py`; `resume_dual_scan.py` chỉ dùng để retry/recovery khi một file lỗi.
- Hai scanner chạy độc lập và tuần tự trên cùng input. Kết quả không được truyền từ scanner này sang scanner kia.

Do đó, khi báo cáo nói “so sánh với external LLM baseline”, ý là so sánh **OpenCodeReview với DeepSec/Pi**, còn `dual_scan.py` chỉ là lớp chạy và chấm điểm chung.

---

### 2. Mô tả Mô hình và Vai trò của 9Router

Cả hai scanner đều được cấu hình để gửi yêu cầu phân tích qua **9Router** (đặt tại `http://127.0.0.1:20128/v1`), sử dụng chung model **`gc/gemini-2.5-flash`**.

**Vai trò của 9Router trong hệ thống:**
- **Thống nhất chuẩn API:** Cung cấp endpoint tương thích chuẩn OpenAI API cho cả 2 scanner chạy trong môi trường Docker cô lập.
- **Quản lý Gateway & Token:** Tự động điều phối kết nối, quản lý API key, xử lý retry khi gặp rate-limit hoặc ngắt kết nối mạng mà không cần lưu trữ cứng API key trong container hay chỉnh sửa source code của scanner.
- **Đảm bảo tính công bằng:** Đảm bảo cả hai công cụ đều truy cập cùng một hạ tầng LLM với tham số cấu hình tương đương.

---

### 3. Kết quả So sánh & Phân tích Metrics

Quá trình quét 100 file đã hoàn thành với độ bao phủ **100/100 files** cho cả 2 scanner (DeepSec gặp lỗi định dạng JSON tại `BenchmarkTest00043.java` đã được tự động retry và khôi phục thành công bằng script `resume_dual_scan.py`).

#### Bảng tổng hợp kết quả (Comparative Metrics)

| Chỉ số đánh giá | Alibaba OpenCodeReview (Candidate) | Vercel DeepSec / Pi (Baseline) | Ghi chú so sánh |
| :--- | :---: | :---: | :--- |
| **Số file quét (Coverage)** | 100 / 100 | 100 / 100 | Cả hai đạt 100% |
| **Tổng số phát hiện (Findings)** | 131 | 152 | DeepSec báo nhiều lỗi hơn |
| **Input Tokens** | 1,153,796 | 777,529 | OpenCodeReview gửi nhiều ngữ cảnh hơn |
| **Output Tokens** | 63,087 | 223,313 | DeepSec sinh phản hồi dài hơn |
| **Tổng Tokens** | **1,216,883** | **1,000,842** | OpenCodeReview tốn hơn **21.6%** token |
| **Thời gian quét (Runtime)** | **2,408.00 s** (~40m 08s) | **1,909.34 s** (~31m 49s) | OpenCodeReview chậm hơn **26.1%** |
| **True Positives (TP)** | **60** | **64** | DeepSec phát hiện thêm 4 lỗ hổng |
| **False Positives (FP)** | **6** | **10** | OpenCodeReview ít báo động giả hơn |
| **False Negatives (FN)** | **15** | **11** | DeepSec ít bỏ sót hơn |
| **True Negatives (TN)** | **19** | **15** | OpenCodeReview nhận biết file sạch tốt hơn |
| **Precision** | **90.91%** | **86.49%** | OpenCodeReview cao hơn **+4.42%** |
| **Recall** | **80.00%** | **85.33%** | DeepSec cao hơn **+5.33%** |
| **F1-Score** | **85.11%** | **85.91%** | Tương đương nhau (~85.5%) |
| **False Positive Rate (FPR)** | **24.00%** | **40.00%** | OpenCodeReview giảm **16.00%** FP |

#### Nhận xét chi tiết:
1. **Độ chính xác (Precision & FP):** OpenCodeReview thể hiện ưu thế rõ rệt ở chỉ số Precision (90.91%) và tỷ lệ báo động giả thấp hơn (FPR 24% so với 40% của DeepSec). Điều này giúp giảm nhiễu cho nhà phát triển khi kiểm thử mã nguồn.
2. **Độ bao phủ lỗ hổng (Recall):** DeepSec có Recall nhỉnh hơn (85.33% vs 80.00%) nhờ khả năng phát hiện tốt ở các nhóm lỗi mã hóa (CWE-327) và cấu hình Cookie (CWE-614).
3. **Chi phí tài nguyên:** OpenCodeReview dùng nhiều Input Token hơn do đưa thêm thông tin ngữ cảnh/rules, trong khi DeepSec sinh ra Output Token gấp 3.5 lần do viết giải thích chi tiết từng cảnh báo.

---

### 4. Bổ sung baseline và kế hoạch ablation

1. **Ablation Study trên OpenCodeReview:**
   - **Biến thể O0:** Cấu hình đầy đủ hiện tại (baseline nội bộ).
   - **Biến thể O1:** Bỏ bớt custom security rules/prompts.
   - **Biến thể O2:** Giảm lượng ngữ cảnh (context) gửi kèm trong prompt.
   - **Biến thể O3:** Thay đổi cơ chế gom nhóm (batching/chunking) và deduplicate findings.
   - Các biến thể này chưa được chạy trong run hiện tại; cần chạy độc lập trên cùng manifest trước khi kết luận nguyên nhân.
2. **Non-LLM Baseline bằng Semgrep:**
   - Semgrep 1.172.0 được chạy trực tiếp trên cùng 100 file Java, không dùng 9Router và không có token LLM.
   - Ground truth vẫn lấy từ `expectedresults-1.2.csv` sau khi scanner kết thúc.

| Biến thể | Ruleset | Findings | TP | FP | FN | TN | Precision | Recall | F1 | Thời gian |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| S0 | `p/java` | 75 | 43 | 4 | 32 | 21 | 91.49% | 57.33% | 70.49% | 17.04 s |
| S1 | `p/security-audit` | 89 | 57 | 4 | 18 | 21 | 93.44% | 76.00% | 83.82% | 18.01 s |
| S2 | `p/java` + `p/security-audit` | 89 | 57 | 4 | 18 | 21 | 93.44% | 76.00% | 83.82% | 17.93 s |
| S3 | `p/java`, chỉ `ERROR` | 23 | 15 | 4 | 60 | 21 | 78.95% | 20.00% | 31.91% | 12.13 s |

Semgrep A0 là baseline non-LLM chính. A1/A2 cho thấy ruleset `security-audit` bắt được nhiều CWE hơn mà không tăng FP trên tập 100 file. A3 giảm thời gian và số finding nhưng bỏ sót nhiều lỗi; đây là một trade-off về ngưỡng severity, không phải thay đổi thuật toán phân tích.

Kết quả được lưu tại:
`sast-benchmark/runs/20260729T040126Z-semgrep-first100/`.

Mỗi biến thể có `raw.json`, `terminal.log`, `findings.jsonl`, `predictions.jsonl` và `metrics.json`. Bảng tổng hợp nằm trong `results.json` và `comparison.md`.

Bảng đối chiếu chung giữa OpenCodeReview, DeepSec/Pi và các biến thể Semgrep nằm trong `sast-benchmark/runs/20260729T040126Z-semgrep-first100/comparison-all-scanners.md`.
