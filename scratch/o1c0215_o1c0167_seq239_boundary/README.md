# O1C-0215 — O1C-0167 fixed boundary r239

This directory contains a deterministic, zero-science capsule builder for the
existing O1C-0167 resident run.

The builder:

- reads only the public LIVE header plus receipts `r0..r239`;
- reads only ACKs `0..239`;
- scans the checkpoint one byte at a time and stops at the closing brace of
  attempt `239`;
- verifies LIVE/ACK/checkpoint parity and the unchanged native PID;
- computes the public O1C-0169 blocks `r224..231` and `r232..239`;
- emits JSON to stdout and never writes, launches, stops, or signals a process.

The private selector order and metadata are neither opened nor referenced.

Commands:

```sh
make all
make check
make test
make summary
make emit
make verify
```

The final capsule is added with `apply_patch`, then `make verify` proves that it
is byte-for-byte identical to a fresh bounded rebuild.
