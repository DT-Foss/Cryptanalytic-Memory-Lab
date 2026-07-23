# O1C-0197 baseline-dominance envelope

O1C-0197 is a zero-science, discovery-only scaffold for one solver-native
trajectory breadcrumb. It does not inspect or signal a process, call a solver,
authorize routing, or claim endpoint-predictive validity.

Its classification is strictly
`DISCOVERY_ONLY_PROSPECTIVE_PILOT_FILTER`.

## Exact bounded sources

- committed O1C-0161 positive terminal trajectory/result;
- committed O1C-0162 natural status0-at-budget trajectory/result;
- only the O1C-0166 header plus receipts r0..431: exactly 678,004 bytes,
  433 newline-terminated rows and SHA-256
  `3c7dcabf691da7691a16004ffab6a6094bed90300c04d2c9c95f2b2d31661879`.

The O1C-0166 reader issues one `os.pread` for offsets `0..678003`. It never
requests offset `678004` or any later byte, so r432+ is outside this scaffold.

## Metric

For receipt `i`, let:

```text
p_i = delta_propagations_i / delta_conflicts_i
d_i = delta_decisions_i    / delta_conflicts_i
```

Receipts r0..7 define exact median baselines `BP` and `BD`. For `t >= 8`:

```text
L_t = min_{i=8..t}(p_i / BP)
U_t = max_{i=8..t}(d_i / BD)
```

`L_t` is nonincreasing and `U_t` is nondecreasing. The strict discovery filter
passes only when `L_t > 1` and `U_t < 1`. This retains joint, per-receipt
violations which O1C-0169's separate eight-receipt medians intentionally do not
retain.

The exact reconstruction finds:

- O1C-0161: r8..15 `8/8`, full preterminal r8..105 `98/98`, no violation;
- O1C-0162: r8..15 `6/8`, full r8..127 `112/120`, eight P violations;
- O1C-0166: r8..15 `6/8`; through r431 `413/424`, two D and nine P
  violations.

Cumulative propagation-per-decision efficiency is included only as a negative
control. O1C-0166 exceeds the positive reference by r431 while remaining
status0 throughout the bounded prefix, so cumulative efficiency is explicitly
rejected as an endpoint gate.

## Locked validation and possible later action

Nothing changes O1C-0166 while it runs.

- Any later O1C-0166 status20 exact core or SAT endpoint falsifies and discards
  this filter.
- A natural r511 status0 completion with its authoritative graceful footer and
  result is the first endpoint-consistent confirmation.
- Only after that confirmation may a separately frozen coordinate order be
  evaluated with natural 16-query pilots.
- A pilot uses r0..7 as baseline and r8..15 as evaluation. Only strict
  `L15 > 1` and `U15 < 1` may earn a long run. If several pass, the first in
  the previously frozen order is consumed.

This is a predeclared conditional experiment, not current routing authority.

## Two-phase publication

The O1C-0196 evidence parent is pinned at commit
`084281996291b8880edc99ef9d8b0c1c6a28ba3c` and tree
`c48f050ab38678ae9e98989a97edfd71816aac26`.

The immutable result is deliberately unpublishable until this four-file
scaffold itself has a clean commit. A later
`O1C0197_PUBLICATION_PINS.json` must pin that scaffold commit/tree and the
bytes, SHA-256 and Git blob of every scaffold file. Until then `--write` and
`--verify` fail closed and no final capsule exists.

```bash
make all
make status

# Expected to fail closed until the post-commit pin manifest exists:
make write
make verify
```
