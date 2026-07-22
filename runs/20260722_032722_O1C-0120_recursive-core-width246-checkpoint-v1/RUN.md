# O1C-0120 — recursive Full256 core reaches width 246

- **Time:** 2026-07-22 02:27–03:27 CEST.
- **Classification:** `EXACT_RECURSIVE_KEY_CORE_CHECKPOINT`.
- **Immutable transcript:** `research/O1C0120_FULL256_RECURSIVE_CORE_DISTILLATION_RESULT_20260722_TIMEOUT_PARTIAL.jsonl`, SHA-256 `1cacd7fbde275b19b5b685e2f7898b1841977fa81bcaab2ca28b83451a87eac2`.
- **Source:** runner `34a80818…`; native `3cbe8e51…`; exact A518B-K4,4 formula `7ee69899…`; CaDiCaL 3.0.0.

## Result

The public O1C-0119 width-254 failed-assumption core began with variables 143
and 256 free. At query 31, the frozen natural-order deletion schedule removed
the complete first key byte. CaDiCaL returned status 20 with the exact width-246
core

```text
00ffffffffffffffffffffffffffffffffbfffffffffffffffffffffffffff7f
```

and the immediate recursive feed at query 32 returned status 20 again with the
same mask. The exact clause therefore excludes the complete subcube with free
variables `1..8,143,256`: `2^10 = 1,024` keys, versus four keys for the
predecessor width-254 clause. This is a 256-fold exact-domain expansion. It is
not a recovered bit or key.

## Work and termination

The retained transcript contains 76 query rows: three status-20 rows, 73
UNKNOWN rows and one accepted shrink. It records 301,428 cumulative conflicts,
1,173,896 decisions, 20,491,325,749 propagations, 3,572.04735 summed query
seconds and 670,285,824 B peak RSS. No target reveal or irreversible Page was
opened.

The obsolete 3,600-second parent watchdog killed the native process during the
size-4 stage. That operational termination does not invalidate any preceding
status-20 core. No timed replay is permitted: continuation starts from the
width-246 mask, streams and fsyncs every row, and has no wall-clock timeout.

## Decision

H123 is supported. Continue exact recursive distillation from width 246 in
parallel deterministic orders and stream every accepted transition into the O1
provenance selector. Full key recovery remains the terminal objective.
