# Semgrep baseline and A/B results — 20260729T035336Z-semgrep-first100

Semgrep is a non-LLM scanner; token usage is not applicable and is recorded as zero.
Ground truth was joined after scanning from OWASP BenchmarkJava.

| Variant | Findings | TP | FP | FN | TN | Precision | Recall | F1 | Time (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A0-semgrep-java | 0 | 0 | 0 | 75 | 25 | 0.00% | 0.00% | 0.00% | 29.560 |
| A1-semgrep-security-audit | 0 | 0 | 0 | 75 | 25 | 0.00% | 0.00% | 0.00% | 10.032 |
| A2-semgrep-java-plus-audit | 0 | 0 | 0 | 75 | 25 | 0.00% | 0.00% | 0.00% | 6.196 |
| A3-semgrep-java-error-only | 0 | 0 | 0 | 75 | 25 | 0.00% | 0.00% | 0.00% | 7.289 |

## Interpretation

- A0 is the primary Semgrep Java baseline.
- A1 broadens the ruleset to `p/security-audit`.
- A2 unions both rulesets to measure coverage versus noise.
- A3 keeps `p/java` but reports only ERROR severity as a precision-oriented ablation.
