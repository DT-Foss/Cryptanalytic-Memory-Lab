# O1C-0210 assumption-feed crossover actuator

This isolated package implements the actuator that the resident O1C path was
missing: a frozen command-sequence boundary can change the order of the
assumptions that actually reach `solver.assume()`.

The existing O1C-0156 native always iterates `feed_order_.variables`. It reloads,
authenticates, receipts, and ACKs `selector.variables`, but that selector does
not affect the assumption feed. O1C-0210 closes exactly that gap without
changing the query mask, candidate literals, selected variable set, conflict
limit, solver lifecycle, or current native files.

## Modes and exact boundary

The new CLI is opt-in:

```text
--assumption-feed-mode natural
--assumption-feed-mode selector-crossover \
--assumption-crossover-sequence 192
```

`natural` is the default and forbids a crossover sequence. Its assumption
semantics are the current O1C-0156 semantics at every command sequence.

`selector-crossover` requires a sequence. With the future-arm value `192`:

- command sequences `0..191` feed the query assumptions in immutable
  `feed_order_.variables` order;
- command sequence `192` and every later command feed them in the currently
  authenticated `selector.variables` order.

This implementation freezes that value in native code: any crossover value
other than `192` is rejected during argument validation. The CLI value remains
explicit so the launch envelope, header, and native guard all attest the same
boundary.

The crossover is `sequence >= 192`, not “after 192 completed calls.” A retry
keeps its normal command sequence and therefore obeys the same deterministic
boundary.

Both full orders are revalidated at the actuator boundary. Each must contain
exactly the unique variables `1..256`, and the sets must be identical. The
chosen order is filtered through the unchanged query mask, each selected
variable maps to the unchanged candidate literal, and the shared
`feed_solver_assumptions` implementation calls `solver.assume(literal)` in that
exact order. The result must still contain exactly `mask_width(query)`
assumptions.

Every receipt records:

- `assumption_order_source`: `natural-feed` or `selector`;
- `assumption_order_sha256`: the hash of the order that actuated the call;
- `assumption_count`: the exact number of calls issued.

The header records the mode and nullable crossover sequence. O1C-0210 uses new
wire-schema names so a future controller cannot silently mistake these
receipts for the non-actuating O1C-0156 contract.

## Implementation layout

- `assumption_feed_crossover.hpp` is the production actuator and the shared
  unit-test surface.
- `generate_native.py` transforms only the pinned, hash-checked O1C-0156 V2
  source into `explicit_mask_resident_crossover.cpp` inside this directory.
  Every source anchor must match exactly once or generation fails.
- `explicit_mask_resident_crossover.cpp` is generated native source.
- `explicit-mask-resident-crossover` is the isolated native binary.
- `test_assumption_feed_crossover.cpp` uses a recording solver to prove the
  order of the actual `assume()` calls before and after the crossover.
- `test_isolation.py` performs a clean build while fingerprinting the protected
  O1C-0156 source, binary, and embedded resident source before and after.
- `preflight_plan.py` emits or validates the zero-science future-arm plan.

The generator reads the pinned base source but writes only this directory. The
build never executes either the old or new scientific native.

## Build and deterministic tests

```sh
make all
make test
make isolation-test
make plan
make capsule
```

The focused native test proves:

1. sequence 191 reaches `solver.assume()` in natural selected-variable order;
2. sequence 192 reaches it in reversed fixture-selector order;
3. both calls use the identical mask, variable set, and literal mapping;
4. duplicate, missing, and out-of-range selector orders fail closed;
5. default mode remains natural;
6. the current source and binary fingerprints, metadata, and inode identity do
   not change across a clean isolated build.

No test reads the scientific CNF, mutable selector, existing private selector
order, current run output, command stream, ACK stream, checkpoint, PID, or
reveal. No test starts, stops, signals, or attaches to a scientific process.

## Future r192 arm preflight

This package is implementation only. It does **not** authorize or launch a
scientific call. The future arm should be constructed in a new directory after
the prior arm reaches its natural documented terminal:

1. freeze a public selector capture and its complete 256-row ASCII order into
   the new arm; never borrow an existing arm's private live-order path;
2. seal the natural feed-order, frozen selector, generated source, isolated
   binary, parent clause, candidate, CNF, limits, and seed;
3. update the controller to the O1C-0210 wire schemas and require the three
   assumption-order receipt fields;
4. seal the exact argv delta
   `--assumption-feed-mode selector-crossover
   --assumption-crossover-sequence 192`;
5. start a cold native PID and CaDiCaL instance with arm-private outputs;
6. require receipts `r0..r191` to name `natural-feed` and the natural-order
   hash;
7. require `r192+` to name `selector` and the frozen-selector hash;
8. reject any crossover that changes the query mask, selected set, candidate
   literals, or count.

Run `python3 preflight_plan.py --check` only after `make all`. It validates the
actuator and isolation contract without creating a GO envelope or consuming a
scientific page. `make capsule` reruns both test layers and exclusively creates
one canonical, timestamped, mode-`0444` implementation-preflight capsule. It
still creates no GO envelope and never launches the native; a second capsule
write is rejected.
