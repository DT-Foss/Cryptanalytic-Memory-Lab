# O1C-0189: O1C-0166 r255 fixed fallback

The natural r255 snapshot is now fully pinned and independently reproducible
with bounded current reads. Its committed final parent is O1C-0188 at commit
`f24b89f0355fedf2787dd1af166bed26097fac5d`; exact ancestry, trees, Git modes,
blob OIDs, payload sizes and hashes are validated before exact parent
regeneration.

O1C-0187 is retained only as an explicitly provisional committed ancestor:

- commit `6c3ac644020d289819fbb27b5ebc2e5afc4b5aa8`;
- capsule SHA-256
  `cbae452dc639a5ba40f73430ba47ffbf159ad57e5f9794c815b221297628373c`;
- generator SHA-256
  `5e88a93fba7aefe24bd3e72fd148de319b53b9cb6db94df2f7559ccf22138940`.

Offline validation additionally pins and verifies the exact ancestry, commit
trees, root-to-`scratch` path, capsule-directory tree, Git blob OIDs, and blob
payloads. It reads only the committed O1C-0187 capsule and generator; it never
executes that generator. These pins do **not** claim O1C-0187 as the final
parent. O1C-0188 is the final r247 parent, with capsule/generator SHA-256
`337a5c1e2cff495b37f25206d0a26112c9f350ed4b2cae1e3abe348b3fa2ff7e`
and `1b66793911e54de7ddddc608e112a11430f440b259fc35d042c1275f8f0e33b1`.

## Exact read-accounting contract

The already-audited provisional O1C-0187 ancestor cascade is fixed offline:

| Parent call | Kind | Bytes | Offset |
|---:|---|---:|---:|
| 1 | LIVE | 301,543 | 0 |
| 2 | ACK | 123,044 | 0 |
| 3 | LIVE | 314,079 | 0 |
| 4 | ACK | 128,180 | 0 |
| 5 | LIVE | 351,687 | 0 |
| 6 | ACK | 143,588 | 0 |

That is three LIVE reads totaling 967,309 bytes and three ACK reads totaling
394,812 bytes: six calls and 1,362,121 bytes combined. O1C-0188 adds one
389,301-byte LIVE and one 158,996-byte ACK read, making its exact regeneration
eight calls. O1C-0189 adds the pinned 401,853-byte
LIVE and 164,132-byte ACK prefixes: two calls and 565,985 bytes. Final
O1C-0189 regeneration must therefore expose exactly ten calls—five LIVE and
five ACK—totaling 1,758,463 LIVE bytes, 717,940 ACK bytes and 2,476,403 bytes
combined.

Instrumentation captures and compares every `(path, size, offset)` call.

## Natural r255 result

The exact 401,853-byte header+r0..255 prefix contains 256 contiguous status-0
receipts from native PID 42472. Receipt 255 observed selector generation 1953;
the exact 164,132-byte ACK0..255 prefix ends at generation 1954. The canonical
checkpoint projection through attempt 255 is 460,442 bytes. Later appends are
deliberately ignored: checkpoint validation reads at most a fixed 465,000-byte
prefix, incrementally decodes exactly attempts 0..255, and never parses the
post-r255 attempt tail. A separate bounded suffix check validates only the
launch-invariant checkpoint identity: schema, attempt ID, native PID 42472,
single-native-PID/same-solver flags, and selector-order hash. Current
`attempt_count`, selector generation, timestamp, normalizer state, active mask,
terminal field, and current active generation are not frozen or projected.
The projection's `active_generation=0` is derived and cross-validated from the
no-adoption attempts/receipts through r255; it is not a requirement on the
later current header.

The absolute r255 fixed fallback is the sole sealing trigger. There is no
terminal/SAT, core, recovery, stop, or switch event; the same PID continues.
The predeclared O1C-0169 branch scores only fixed adjacent blocks `240..247`
and `248..255`, using exact block medians relative to the exact `0..7`
baseline medians:

- `240..247`: K `2.376537093971352`, all K/RP/RD/RW guards true, GREEN;
- `248..255`: K `2.2368804157599635`, all K/RP/RD/RW guards true, GREEN,
  below the r247 maximum by exact K-squared delta
  `-4673098143724815220349044428800/7253046045086295641488349286771`.

Both blocks are `T/T/T/T`, so the descriptive co-event is exactly
`POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY`. This remains a breadcrumb,
not a recovery or routing authorization. The counterfactual false-guard branch
remains exactly `NOT_DOUBLE_GREEN_AT_R255_INCONCLUSIVE`.

The bounded validator recomputes all four exact score documents at blocks
224, 232, 240, and 248, checks block hashes, receipt/ACK continuity, checkpoint
projection, PID provenance, and the two fixed branch inputs without inspecting
or signaling the live process.

```sh
make all                     # checks plus bounded natural-r255 validation
make status                  # pure in-memory, no file/process access
make validate-provisional-ancestor-offline # O1C-0187 files + Git objects only
make validate-o1c0188-parent # committed identity + exact 8-read regeneration
make validate-natural-r255-bounded # exact fixed prefixes; later appends ignored
make write                   # exclusive one-time immutable seal
make verify                  # exact regeneration and byte equality
```

The immutable result is mode 0444. No scientific call, LIVE process
inspection, signal, restart, command, state mutation, stop/switch action,
stage, or commit is performed.
