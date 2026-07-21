# O1C-0117 — chronological RUP recurrence design

## Hypothesis

O1C-0116 failed because its H16 `Counter` fields had already erased causal
event order. A bounded recurrence over the raw native H16 RUP chronology can
retain portable bit orientation that is absent from the identical event
inventory after deterministic order destruction.

This is a four-target BUILD-only representation decision. It reads no opened
DEVELOPMENT label, fresh target, Page, sibling repository, GPU or MPS device.
Page 23 remains unburned.

## One-pass source contract

For each of the four sealed public BUILD views:

1. regenerate the public one-block Full-Round ChaCha20 CNF;
2. compile the pinned CaDiCaL paired sensor;
3. stream exactly bit `0/value 0`, bit `0/value 1`, …, bit `255/value 1` at
   conflict horizon 16;
4. pass every pair once through the chronological observer and then yield the
   same `ProbeRecord` objects unchanged to `extract_parent_criticality_field`;
5. require the regenerated field bytes to equal the corresponding frozen
   O1C-0114 BUILD field exactly.

No `tee`, full-stream list, target key, target trace or solver-internal hidden
state enters the reader. The native stream is exhausted and closed through its
owned process lifecycle.

## Stable event semantics

Each non-conclusion `ProofEvent` emits two unit-complex tokens:

- **local semantic view:** redundancy, clause shape and signed variable classes,
  witness class, antecedent count, and every parent in exact RUP role order with
  namespace, pivot class/sign and public ChaCha operation metadata;
- **recursive lineage view:** the same local token plus ordered stable parent
  lineage digests.

Original parents use stable template/public class, round, add/xor kind, step,
lane, operation bit, clause length and self/other-key touch. Derived parents use
their prior local and lineage digests. Raw event/clause IDs, queried coordinate,
assumption polarity, public/target digest, ordinal and work snapshots are
excluded from phase tokens so phase identity can transfer across targets. They
remain fully committed in the lossless audit ledger.

For view `v`, let `u` be the first little-endian 64-bit word of
`SHA256(domain || v || canonical_token)`. The event input is

\[
e_v=\operatorname{complex64}\left(\cos(2\pi u/2^{64}),
\sin(2\pi u/2^{64})\right).
\]

## Bounded living state

For views `v∈{local,lineage}`, poles `γ∈{0.75,0.96875}`, assumption branches
`b∈{0,1}` and key coordinates `i∈[0,255]`:

\[
Z_{v,p,b,i}\leftarrow
\operatorname{complex64}(\gamma_p Z_{v,p,b,i}+e_v).
\]

No clip is needed: the two pole bounds are 4 and 32. Per-branch event count
`n_{b,i}` is retained. Query normalization is

\[
\hat Z=Z/\sqrt{(1-\gamma^{2n})/(1-\gamma^2)}.
\]

The eight fixed features are the real/imaginary parts of
`Zhat(branch 1)-Zhat(branch 0)` in `view × pole × Re/Im` order. Swapping complete
branch states and counts must negate every feature exactly within the frozen
floating-point tolerance.

The deployment carrier is exactly:

- magic: 16 B;
- semantic-basis SHA-256: 32 B;
- `complex64[2,2,2,256]`: 16,384 B;
- `uint32[2,256]`: 2,048 B;
- total carrier: **18,480 B**.

The effective residual readout is eight little-endian f64 values, 64 B. With
the fold-compatible 136-byte O1C-0114 backbone, composed deployment state is
**18,680 B**, independent of stream length. The separate lossless audit ledger
is not model state.

## Controls

- **Primary:** native event order.
- **Inventory:** derive the same events and ancestry in native order, then replay
  each branch sorted by `(local_digest,lineage_digest,occurrence_digest)`. Token
  multiset, event count and recurrence work are identical; only chronology is
  destroyed.
- **Coordinate rotation:** roll completed primary feature rows by `+1 mod 256`.
- **Branch-swap sentinel:** exchange complete branch states/counts and require
  exact feature negation before labels.

All three arms use independent nested target-LOO fitting with the exact
O1C-0116 identity-residual protocol: fold O1C-0114 base at `L2=0.1`, inner
target-OOF offsets, scale-invariant no-bias ridge with
`scale²=sum(X²)/8`, and alpha grid `0..2` in steps of `0.005`, with alpha zero
the exact identity and smallest tie.

## Freeze and decision

Before the first BUILD label is materialized, durably freeze source/config
seals, regenerated field bytes, carriers, feature matrices, framed ledgers,
offset indexes, branch-swap sentinel and all control identities. The ledger
uses `u32le(frame length) || canonical JSON frame` with a parallel `u64le`
offset index and contains every raw `ProofEvent` field plus derived semantic
metadata.

The unchanged operator may advance to sealed data only if all are true:

- primary target-balanced mean NLL improves by at least `0.002` nat/bit over
  fold-matched O1C-0114;
- at least three of four folds improve and independently select `alpha>0`;
- at least `305/491` bits are correct on the fixed O1C-0114 active masks;
- primary beats inventory and coordinate controls by at least `0.001` nat/bit
  each and has a positive paired fold margin in at least three folds each.

A smaller correctly directed result is recorded as a breadcrumb rather than
discarded. A null closes this exact two-view chronological recurrence without a
pole/token/sort sweep. No outcome in this BUILD-only run is an attacker-valid
recovered bit or permission to burn Page 23.
