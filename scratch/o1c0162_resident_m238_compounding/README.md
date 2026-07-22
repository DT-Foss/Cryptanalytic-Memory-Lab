# O1C-0162 conditional resident M238 compounding

O1C-0162 is the prepared continuation from O1C-0161's exact M240 target to
M238. It is intentionally **not launchable yet**. The preflight can become `GO`
only after the canonical O1C-0161 result proves the exact M240 mask with status
20. Until then, validation reports `WAITING_FOR_PROVEN_M240_PARENT`, no launch
envelope is written, and the executor cannot reach `subprocess.Popen`.

Once that parent exists, the preflight seals its actual file SHA-256 and exact
result semantics, injects the proven M240 clause once, and submits the same
M238 query—M240 minus variables 251 and 252—to one resident CaDiCaL PID. Attempt
0 is the internal cold M238 observation in that eventual process. An identical
retry is authorized only after the immediately preceding receipt returned
status 0. There is no scientific wall timeout.

The identities are fixed:

- parent M240 mask: `00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f`;
- parent clause SHA-256: `609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558`;
- drop variables: `{251,252}`;
- drop mask: `000000000000000000000000000000000000000000000000000000000000000c`;
- target M238 mask: `00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd773`;
- target clause SHA-256: `75f3e342d9055f63fb961d351185b678fb2337e7bde8f3ad0e4cb1054517fda0`.

## O1 selection and exact projection

Candidate, Full-Round eight-block CNF, natural feed, and frozen selector order
are exactly the O1C-0161 inputs. The immutable order begins
`9,10,225,251,246,252`. Coordinates `9,10,225,246` are already free in M240,
so the next two eligible O1-ranked coordinates are `251,252` at ranks 4 and 6.
Execution never reads the mutable research selector.

Conditional on the exact M240 parent, the preflight reconstructs all 16 exact
Attic clauses and completely enumerates the 20-coordinate union (`2^20`
assignments). The sealed M238 projection is:

- current exact Attic after M240: 68,096 assignments;
- target M238 clause: 262,144 assignments;
- overlap: 65,536 assignments;
- target marginal: 196,608 assignments;
- projected combined Attic: 264,704 assignments.

Counts and ordered/full-key membership fingerprints are independently
recomputed and compared with pinned values during validation.

## Causal and durability contract

For every paid attempt, the future runner will:

1. append and `fsync` the command before native stdin receives it;
2. append and `fsync` the raw receipt before parsing or validation;
3. ingest through the O1C-0156 controller;
4. atomically publish a strictly advancing selector generation;
5. append and `fsync` the matching ACK;
6. only then construct an authorized identical retry.

Command, native, ACK, and stderr logs are append-only. PID manifest,
checkpoint, preflight, and result use exclusive creation or atomic replacement.
Any pre-existing owned output refuses a duplicate launch. SAT must independently
reproduce all eight public ChaCha20 blocks before recovery can be claimed.

## Zero-science verification

The test process is protocol-only and never opens a CNF. The normal preparation
commands are:

```sh
make check
make test
make validate-only
```

`make validate-only` currently succeeds with the explicit conditional
`WAITING` state. After O1C-0161 produces the required exact result,
`python3 o1c0162_preflight.py --write-preflight` may create the immutable `GO`
envelope once. It still does not launch anything. `execute_o1c0162.py` is the
only scientific entry point and must never be invoked by build, test, or
preflight validation.
