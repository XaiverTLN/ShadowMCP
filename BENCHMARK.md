# ShadowMCP synthetic benchmark

Run `python benchmarks/run_benchmark.py` with the checkout installed to reproduce this report.
The fixed split comes from the original synthetic regression cases. It is a small internal check.
It cannot establish production detection rates or independent generalization.

| Split | Cases | TP / FP / TN / FN | Recall (95% Wilson) | False positive rate (95% Wilson) |
|---|---:|---|---|---|
| dev | 10 | 4 / 1 / 5 / 0 | 1.0 [0.5101, 1.0] | 0.1667 [0.0301, 0.5635] |
| holdout | 14 | 8 / 1 / 5 / 0 | 1.0 [0.6756, 1.0] | 0.1667 [0.0301, 0.5635] |

## Latency in microseconds

Python 3.14.0 on Windows-11-10.0.26300-SP0. Three trials with 500 iterations per sample.
Stage 1 includes normalization. Times exclude database writes, models, approvals and child processes.
Each cell reports the maximum across the five sample percentiles. [Full measurements](benchmarks/results.json)

| Trial | Stage | p50 | p95 | p99 |
|---:|---|---:|---:|---:|
| 1 | stage0_us | 114.2 | 211.8 | 359.6 |
| 1 | stage1_us | 412.8 | 705.5 | 945.8 |
| 2 | stage0_us | 116.0 | 214.5 | 315.2 |
| 2 | stage1_us | 421.0 | 769.4 | 1029.1 |
| 3 | stage0_us | 137.4 | 245.9 | 655.2 |
| 3 | stage1_us | 462.85 | 886.3 | 1232.2 |
