# O1C-0132 — persistent live-adaptive exact-core shrinker

O1C-0132 turns O1C-0128's changing 1-based 256-coordinate selector order into
a live scheduling input without restarting CaDiCaL. The native process retains
one solver instance, all learned clauses, its exact current failed-assumption
core, block-stage progress, and query counters for its entire lifetime.

## Soundness and reload contract

- Assumptions always use the separately frozen `--feed-order`. A changing
  selector order only chooses the next not-yet-scheduled active deletion chunk.
- A shrink is accepted only for CaDiCaL status 20 and only as the exact set of
  `failed()` assumptions returned for that query. SAT and bounded UNKNOWN never
  alter the active core.
- Before every core-feed or deletion query, the consumer reads selector
  metadata, the 256-line order, and selector metadata again. It activates the
  pair only if both metadata snapshots are byte-identical, schema-valid, the
  generation is monotone, the order is a complete permutation of 1..256, and
  the metadata SHA-256 equals the order bytes.
- Metadata is parsed as one complete JSON document, not searched for field
  substrings. The parser validates the entire nested object/array structure,
  JSON strings and Unicode escapes, JSON number grammar, duplicate keys,
  required field types, a strict unsigned-64-bit generation, bounded nesting,
  and EOF after optional whitespace.
- A partial file, mismatched atomic-replacement window, malformed permutation,
  stale generation, or generation collision leaves the last-good order active.
  The scientific process does not restart.
- Every query JSON row records `scheduler_generation`,
  `scheduler_local_epoch`, `scheduler_order_sha256`, and
  `scheduler_reload_status`; this makes the exact scheduling decision
  replayable from the transcript.
- No target key, reveal, historical key, or internal ChaCha state is read. The
  selector metadata parser consumes only `schema`, `generation`, and
  `order_sha256`. There is no wall-clock/scientific timeout.

The optional `--boundary-control-fd` is only a deterministic integration-test
handshake. It blocks after an emitted query until the byte `c` arrives, making
an order replacement at a safe query boundary exactly testable. It is omitted
from scientific launches.

## Build and toy proof

```sh
make
make test
```

The toy uses one 200-literal clause under an all-zero candidate. Query 0 returns
an exact status-20 core of width 200. While the same PID is blocked at the safe
boundary, the test atomically changes generation 1's natural order to
generation 2's reverse order. Query 1 records and activates that order. The
test then writes a two-line invalid order; query 2 records
`invalid_update_ignored` and schedules the reverse order's first 128 active
variables from the retained generation-2 order. The process then exits normally
with three queries and the same PID.

The suite additionally proves last-good behavior for a coherent stale
generation and a same-generation/different-SHA collision, accepts a generation
advance with an unchanged order as `metadata_advanced`, and rejects trailing
JSON garbage, malformed generation syntax, and metadata-only SHA corruption
before emitting any native header. The actual native rows are retained in
`toy_integration_transcript.jsonl`; the three transition/fallback scenarios
have their own JSONL transcripts, and `toy_integration_result.json` seals all
four transcripts.

## Paid/full launch contract (prepared, not launched)

The live selector must already have published a coherent pair. A future runner
may invoke:

```sh
./cadical-live-adaptive-core-shrinker \
  --cnf FULL256.cnf \
  --candidate-hex CANDIDATE_HEX64 \
  --initial-mask-hex EXACT_CURRENT_CORE_MASK64 \
  --feed-order feed_order_natural.txt \
  --live-order ../../research/O1C0128_LIVING_CORE_SELECTOR_ORDER_20260722.txt \
  --order-metadata ../../research/O1C0128_LIVING_CORE_SELECTOR_CURRENT_20260722.json \
  --conflict-limit 4096 --query-limit 512 --seed 0
```

Stdout must be appended row-by-row to a dedicated O1C-0132 JSONL transcript.
The external runner must validate any SAT model against the public ChaCha20
relation before promotion. No O1C-0132 full/paid run is launched by this
preflight package.
