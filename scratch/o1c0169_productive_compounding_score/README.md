# O1C-0169 productive-compounding score

O1C-0169 is a deterministic, zero-science analyzer for one retrospective routing
breadcrumb. It does not call a solver, inspect a process, signal a PID, or claim
predictive validity. Its sole classification is
`RETROSPECTIVE_ROUTING_BREADCRUMB`.

## Sealed references

Reference-only mode refuses unless all four archived sources have their exact
SHA-256 identities:

| Source | SHA-256 |
|---|---|
| O1C-0161 result | `d13bcbfc84f5a896b765910bb33164e80f122c3e09b4609d88d9b21a762c7259` |
| O1C-0161 LIVE | `dcd6dc5b3b142326232a36f66306758667d78fd6a6955d33fef607b071b68260` |
| O1C-0162 result | `dcf80f18aaf0d8b543c5e46091dcdc17fe0a16fc4132b49b12e8c7c9bc8b764b` |
| O1C-0162 LIVE | `ea06f62082aad738ea4ac56c4dcf4bc92eb14afe96a51701b0511afbe925c735` |

The analyzer also reconstructs header, receipt sequence, selector generation,
query identity, status trajectory, cumulative counters, active-mask transition,
and footer totals before scoring anything.

`--reference-only` and the default `make all` path remain read-only. The
explicit `--write-reference-capsule` mode wraps that same validated report as
`scientific_payload`, seals its canonical bytes with
`scientific_payload_sha256`, repeats the four exact source hashes, adds a local
`datetime.now().astimezone()` timestamp, and publishes the read-only file
`O1C0169_PRODUCTIVE_COMPOUNDING_REFERENCE_20260723.json` atomically without
replacement.

## Formula

Every statistic is an exact rational median over eight status-0 receipts. The
baseline is sequences `0..7`:

```text
RP = median8(delta_propagations / delta_conflicts) / baseline_P
RD = baseline_D / median8(delta_decisions / delta_conflicts)
RW = median8(wall_microseconds / delta_propagations) / baseline_W

structural_score = sqrt(RP * RD)
K                = structural_score / max(1, RW)
```

`structural_score` remains visible because `RW` is useful within a run but is
load-sensitive. A structurally green window that fails only the cost condition
is labeled `STRUCTURAL_GREEN_COST_CONTENDED`; it is not treated as evidence that
proof-state compounding is absent.

The primary conservative window is `GREEN` only when all four exact comparisons
pass:

- `K >= 1.75`
- `RP >= 1.5`
- `RD >= 2`
- `RW <= 1.25`

The retrospective double-block trigger requires two adjacent, disjoint green
windows. O1C-0161 first qualifies on `40..47` plus `48..55`, so the breadcrumb
was available after sequence 55, before status 20 at sequence 106. Its rolling
`K >= 1.75` run is `41..105`; the exact maximum is tied at sequences 92 and 93.
O1C-0162 never reaches rolling `K >= 1.5`, has maximum `K=1.4767898331877847`
at sequence 126, and never satisfies the double-block trigger.

## Candidate mode

Candidate mode takes one read-only byte snapshot of the O1C-0166 LIVE JSONL. It
does not lock, truncate, rewrite, inspect, or signal the producer. Before 24
leading status-0 receipts (`sequence 0..23`), including a header-only snapshot,
it exits with code 3 and creates no file. A present native footer is accepted
only when its initial width, SAT/UNSAT/UNKNOWN and adopted-core counts, terminal
detail, final state, sequence counters, cumulative counters, and injected-clause
seal all agree with the validated receipt trajectory.

At or after sequence 23 it writes one canonical JSON capsule through a
same-directory temporary file, file `fsync`, atomic no-replace hard-link
publication, directory `fsync`, and mode `0444`. The capsule contains hashes of
the exact source prefixes, baseline `0..7`, blocks `8..15` and `16..23`, exact
rational components, both scores, and one of these decisions:

- `GREEN`: both post-baseline blocks pass the complete four-part condition.
- `NOT_GREEN`: the early positive trigger did not fire.
- `TERMINAL_ALREADY_OCCURRED`: a terminal receipt or graceful terminal footer
  exists after the complete 24-status-0 prefix.

Sequence 23 is only the earliest point at which `GREEN` can be evaluated. A
`NOT_GREEN` capsule must carry `NOT_GREEN_YET_INCONCLUSIVE` and
`negative_routing_gate_authorized=false`. It does **not** authorize stopping or
switching: the positive O1C-0161 reference itself qualified only at sequences
40..55, and O1C-0169 intentionally defines no later negative horizon.

The default immutable output is
`O1C0169_O1C0166_PRODUCTIVE_COMPOUNDING_CANDIDATE.json`. Duplicate output is
refused.

## Commands

```bash
make check
make test
make reference-only
make write-reference-capsule
make candidate
```

Both write targets are intentionally outside `all`. `make
write-reference-capsule` is a one-time publication and refuses a duplicate.
While O1C-0166 has fewer than 24 status-0 receipts, `make candidate` must fail
closed and leave the candidate capsule absent.

The immutable reference envelope seals its scientific payload and the four
archived source files; it intentionally contains no analyzer implementation
hash. Receipt/footer validator hardening therefore does not invalidate or
authorize replacing the existing envelope when the freshly reconstructed
scientific payload remains byte-identical to its sealed payload.
