# Benchmark

Run the deterministic Stage 0 and Stage 1 timing check from the checkout or an installed package:

```shell
shadowmcp benchmark --iterations 5000
```

The command measures five fixed synthetic samples and reports median and p95 time for normalization and deterministic inspection. It does not call a provider or an MCP server. Results vary by Python, operating system, CPU, and background load; compare runs on the same machine.

The checked-in `src/shadowmcp/data/benchmark_v1.json` corpus is synthetic and versioned. It provides a repeatable security-classification smoke set. It is not a representative production dataset, and it must not be used as a substitute for a separately held-out evaluation set. No user payloads or real credentials belong in benchmark data.

For release evaluation, record Python version, OS, CPU, dependency lock, dataset hash, confusion counts, and latency percentiles. Review false positives and false negatives before changing a rule or threshold.
