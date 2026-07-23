# O1C-0216 — O1C-0167 fixed boundary r255

This zero-science package extends the committed O1C-0215 bounded-reader
contract to the fixed O1C-0167 boundary `r255`.

It reads only:

- the public LIVE header and receipts `r0..r255`;
- public ACKs `0..255`;
- checkpoint attempts `0..255`, stopping at attempt 255's closing brace.

It verifies parity, PID/status/core/model invariants, and computes the unchanged
public O1C-0169 blocks `r240..247` and `r248..255`. It never writes to the live
run, starts or signals a process, or opens private selector material.

Capsule emission was fail-closed until both:

1. `REQUIRED_PARENT_PIN` is replaced with the canonical documentation commit;
2. the exact r255 checkpoint physical-prefix pin is captured.

Both final pins are present in the sealed package; `make verify` rebuilds the
capsule byte-for-byte from the bounded public evidence.

```sh
make format-check
make check
make test
make capture
make summary
make verify
```
