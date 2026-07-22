# O1C-0156 explicit-mask resident preflight

This isolated successor keeps the O1C-0149 injected-M244 transition and the
O1C-0132 one-process/one-CaDiCaL-instance lifecycle, but removes the native
fixed disjoint block hierarchy. At each safe boundary, the external O1
controller sends one newline-delimited canonical JSON `query` naming the exact
nonempty attempted-drop mask. The native query is exactly
`active & ~attempted_drop` and assumptions retain the immutable feed order.

The first supported real shape is immediately available after the header:
drop variables `{9,10}` (`000300...`) from injected M244 and solve the exact
M242 mask (`00fcffff...`). This is only a prepared command shape; this package
runs no Full-Round or scientific solve and makes no new exact-gain claim.

## Protocol invariants

- Every query seals the expected active generation/mask and the exact selector
  generation/order SHA-256. Sequence numbers are contiguous. A blind duplicate
  mask is rejected; a deliberate same-mask retry is legal only after that
  mask's prior status-0 receipt is ingested and ACKed, with a new sequence,
  incremented `mask_attempt_ordinal`, and exact `retry_of_sequence`. This lets
  `{9,10}` collect warmup observations in one PID without accepting replays.
  Nonidentical overlapping masks remain legal.
- `parent_id`, `child_index`, and `depth` let O1 split one status-0 parent into
  two exact local children. There is no global repartition schedule in native
  code.
- One resident PID retains learned clauses. Each solve has the frozen 4096
  conflict limit. Status 0 leaves active unchanged and returns to the command
  boundary; status 20 replaces active with exactly the failed-assumption core;
  SAT emits the 256-bit model for later public verification.
- A rejection emits an explicit rejection row and terminal footer. A canonical
  `stop` emits an append-only terminal footer without starting another solve.
- The Python controller forbids a next command until the preceding receipt is
  ingested and an advancing selector ACK `(generation, order_sha256)` is
  recorded. `receipt_ingested` and `order_changed` are separate fields.
- UNKNOWN telemetry uses 64 preallocated contexts: phase (4) × attempted-count
  bucket (4) × query-width bucket (4). Each has Welford moments; reward is zero
  for three warmup observations. Global moments are audit-only and no event
  history grows with the stream.

## Build and verify

From this directory:

```sh
make
make check
make test
python3 explicit_mask_preflight.py --validate-only
```

`make test` uses tiny temporary `p cnf 256 0` formulas. It proves two different
controller-selected masks (including an overlap) are echoed and solved in the same PID, enforces the
receipt→ACK→command boundary, and checks stale selector generation, mismatched
order hash, duplicate sequence, and uncontrolled duplicate mask rejection. It
also checks controlled status-0 M242 mask reuse, selector-ordered local
bisection, overlapping future masks, the bounded normalizer, and the
zero-Full-Round preflight artifact/hash gates.

The native CLI intentionally requires the proven-clause SHA and private
selector order/metadata paths:

```text
explicit-mask-resident --cnf PATH --candidate-hex HEX64 \
  --initial-mask-hex MASK64 --inject-proven-clause-sha256 SHA256 \
  --feed-order PATH --live-order PATH --order-metadata PATH \
  --conflict-limit 4096 --query-limit 512 --seed 0
```

Commands default to stdin; `--command-fd FD` may bind a dedicated inherited
descriptor. The generator writes only
`O1C0156_EXPLICIT_MASK_PREFLIGHT.json` in this directory when invoked with
`--write-preflight` and refuses an output outside this package.
