# Cross-scanner comparison — first 100 BenchmarkJava files

All scanners were scored against the same OWASP BenchmarkJava ground truth.
The two LLM scanners used 9Router and `gc/gemini-2.5-flash`; Semgrep is a
non-LLM baseline, so token usage is not applicable.

| Scanner / variant | Findings | Tokens | Time | TP | FP | FN | TN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Alibaba OpenCodeReview | 131 | 1,216,883 | 2,408.00 s | 60 | 6 | 15 | 19 | 90.91% | 80.00% | 85.11% |
| Vercel DeepSec/Pi | 152 | 1,000,842 | 1,909.34 s | 64 | 10 | 11 | 15 | 86.49% | 85.33% | 85.91% |
| Semgrep S0 `p/java` | 75 | N/A | 17.04 s | 43 | 4 | 32 | 21 | 91.49% | 57.33% | 70.49% |
| Semgrep S1 `p/security-audit` | 89 | N/A | 18.01 s | 57 | 4 | 18 | 21 | 93.44% | 76.00% | 83.82% |
| Semgrep S2 `p/java` + `p/security-audit` | 89 | N/A | 17.93 s | 57 | 4 | 18 | 21 | 93.44% | 76.00% | 83.82% |
| Semgrep S3 `p/java`, severity ERROR | 23 | N/A | 12.13 s | 15 | 4 | 60 | 21 | 78.95% | 20.00% | 31.91% |

Semgrep S0 is the primary non-LLM baseline. S1 and S2 are ruleset
configuration variants. S3 is a severity-threshold ablation that trades
runtime and finding volume for lower recall.
