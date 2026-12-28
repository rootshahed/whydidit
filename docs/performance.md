# Performance

Measured, not estimated. Reproduce with `npm run benchmark`
(`BENCH_LINES` and `BENCH_MAX_EVENTS` adjust the dataset/cap).

## Method

`scripts/benchmark.mjs` generates a synthetic application log (INFO request
lines with an ENOSPC error every 10,000 lines), then runs file-based
diagnosis end to end: streaming parse, classification, deduplication,
correlation, rules, report assembly. Note the benchmark process itself holds
the generated dataset in memory, which inflates RSS figures.

## Results (2026-12-28)

Environment: Node v24.22.1, Linux 7.0.0-58-generic x86_64,
AMD EPYC 9D25 (4 vCPUs visible), 8 GiB RAM.
Dataset: 200,000 lines, 16 MiB.

Default limits (`maxEvents=20000`, the small-VPS-safe default — reading
stops at the cap and truncation is flagged):

```text
run 1: 411 ms, events analyzed=20000, truncated=true
run 2: 311 ms, events analyzed=20000, truncated=true
run 3: 317 ms, events analyzed=20000, truncated=true
```

Raised cap (`BENCH_MAX_EVENTS=300000`, full 200,000-line file analyzed):

```text
run 1: 3867 ms, events analyzed=200000, truncated=false
run 2: 3362 ms, events analyzed=200000, truncated=false
run 3: 3272 ms, events analyzed=200000, truncated=false
```

## Interpretation

- With default limits, diagnosis of an arbitrarily large log is bounded:
  streaming reads stop at the event/byte caps.
- Full-file analysis costs roughly 17 microseconds per line on this
  hardware, dominated by pattern classification.
- Memory is bounded by the event cap, not the input size. Raise
  `maxEvents` only with the RAM to hold that many normalized events.
