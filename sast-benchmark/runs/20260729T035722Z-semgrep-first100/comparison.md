# Semgrep baseline and A/B results — 20260729T035722Z-semgrep-first100

Semgrep is a non-LLM scanner; token usage is not applicable and is recorded as zero.
Ground truth was joined after scanning from OWASP BenchmarkJava.

| Variant | Findings | TP | FP | FN | TN | Precision | Recall | F1 | Time (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A0-semgrep-java | 75 | 43 | 4 | 32 | 21 | 91.49% | 57.33% | 70.49% | 11.845 |
| A1-semgrep-security-audit | 89 | 57 | 4 | 18 | 21 | 93.44% | 76.00% | 83.82% | 11.043 |
| A2-semgrep-java-plus-audit | 89 | 57 | 4 | 18 | 21 | 93.44% | 76.00% | 83.82% | 13.790 |
| A3-semgrep-java-error-only | 23 | 15 | 4 | 60 | 21 | 78.95% | 20.00% | 31.91% | 9.844 |

## Interpretation

- A0 is the primary Semgrep Java baseline.
- A1 broadens the ruleset to `p/security-audit`.
- A2 unions both rulesets to measure coverage versus noise.
- A3 keeps `p/java` but reports only ERROR severity as a precision-oriented ablation.
