"""Reproduce the synthetic classification and latency report."""
import hashlib
import json
from pathlib import Path

from shadowmcp.benchmark import classify, run_benchmark

HERE = Path(__file__).resolve().parent
LOCK = "99cd296e1eac507880a224035274ea0145157d6daef3c3ac0a5a90a5da86067a"


def main():
    datasets = {}
    for name in ("dev", "holdout"):
        raw = (HERE / f"{name}_corpus.jsonl").read_text(encoding="utf8").encode("utf8")
        if name == "holdout" and hashlib.sha256(raw).hexdigest() != LOCK:
            raise ValueError("Holdout changed. Version the corpus before evaluating.")
        datasets[name] = classify([json.loads(line) for line in raw.splitlines()], name, raw)
    trials = [run_benchmark(500) for _ in range(3)]
    report = {"datasets": datasets, "trials": trials}
    (HERE / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")
    lines = ["# ShadowMCP synthetic benchmark", "",
             "Run \x60python benchmarks/run_benchmark.py\x60 with the checkout installed to reproduce this report.",
             "The fixed split comes from the original synthetic regression cases. It is a small internal check.",
             "It cannot establish production detection rates or independent generalization.", "",
             "| Split | Cases | TP / FP / TN / FN | Recall (95% Wilson) | False positive rate (95% Wilson) |",
             "|---|---:|---|---|---|"]
    for name, data in datasets.items():
        c = data["confusion"]
        lines.append(f"| {name} | {data['cases']} | {c['true_positive']} / {c['false_positive']} / "
                     f"{c['true_negative']} / {c['false_negative']} | {data['recall']} {data['recall_wilson_95']} "
                     f"| {data['false_positive_rate']} {data['false_positive_rate_wilson_95']} |")
    lines += ["", "## Latency in microseconds", "",
              f"Python {trials[0]['python']} on {trials[0]['platform']}. Three trials with 500 iterations per sample.",
              "Stage 1 includes normalization. Times exclude database writes, models, approvals and child processes.",
              "Each cell reports the maximum across the five sample percentiles. [Full measurements](benchmarks/results.json)", "",
              "| Trial | Stage | p50 | p95 | p99 |", "|---:|---|---:|---:|---:|"]
    for index, trial in enumerate(trials, 1):
        for stage in ("stage0_us", "stage1_us"):
            values = [max(row[stage][p] for row in trial["results"]) for p in ("median", "p95", "p99")]
            lines.append(f"| {index} | {stage} | {values[0]} | {values[1]} | {values[2]} |")
    (HERE.parent / "BENCHMARK.md").write_text("\n".join(lines) + "\n", encoding="utf8")


if __name__ == "__main__":
    main()
