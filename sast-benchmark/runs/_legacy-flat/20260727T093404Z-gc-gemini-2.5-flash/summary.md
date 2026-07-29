# OWASP Benchmark Java — 9Router results

- Run ID: `20260727T093404Z-gc-gemini-2.5-flash`
- Benchmark commit: `79b9bd6177e07991a9c11dc19e457c840e229931`
- Model: `gc/gemini-2.5-flash`
- Cases: 4/4 successful
- Wall-clock: 53.195 seconds
- Findings returned by model: 1
- API-reported tokens: 21643

## Ground-truth metrics

| TP | FP | FN | TN | Precision | Recall | F1 | FPR |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0 | 1 | 2 | 100.00% | 50.00% | 66.67% | 0.00% |

A prediction counts as positive only when the model reports the CWE expected
for that Benchmark test. Ground truth was not included in model requests.

## By category

| Category | Cases | TP | FP | FN | TN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| cmdi | 2 | 0 | 0 | 1 | 1 | N/A | 0.00% |
| crypto | 2 | 1 | 0 | 0 | 1 | 100.00% | 100.00% |
