# OWASP Benchmark Java — 9Router results

- Run ID: `20260727T101916Z-gc-gemini-2.5-flash`
- Benchmark commit: `79b9bd6177e07991a9c11dc19e457c840e229931`
- Model: `gc/gemini-2.5-flash`
- Cases: 2/2 successful
- Wall-clock: 24.761 seconds
- Findings returned by model: 0
- API-reported tokens: 9474

## Ground-truth metrics

| TP | FP | FN | TN | Precision | Recall | F1 | FPR |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 0 | 1 | 1 | N/A | 0.00% | N/A | 0.00% |

A prediction counts as positive only when the model reports the CWE expected
for that Benchmark test. Ground truth was not included in model requests.

## By category

| Category | Cases | TP | FP | FN | TN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| cmdi | 2 | 0 | 0 | 1 | 1 | N/A | 0.00% |
