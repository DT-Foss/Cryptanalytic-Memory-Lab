# O1C-0188: O1C-0166 r247 NEW-K-MAX

O1C-0188 seals the natural r247 predefined NEW-K-MAX event. The current
layer reads exactly the 389,301-byte LIVE prefix containing the header and
receipts `0..247`, SHA-256
`ed7a625ce15e62fab86f308d1134044fa87a644a303d63ec09453ff752355013`,
and the 158,996-byte ACK prefix containing ACKs `0..247`, SHA-256
`eb9c676f8b260acc79bec3db9f4d0466e7296ab4278224d1c5dd6a0b133fcc1b`.
Each is one bounded `os.pread(fd, pinned_size, 0)`. Later appends are ignored;
mutation, truncation, framing changes, file replacement, and symlinks fail
closed.

The direct parent is pinned at commit
`6c3ac644020d289819fbb27b5ebc2e5afc4b5aa8`, capsule SHA-256
`cbae452dc639a5ba40f73430ba47ffbf159ad57e5f9794c815b221297628373c`,
and generator SHA-256
`5e88a93fba7aefe24bd3e72fd148de319b53b9cb6db94df2f7559ccf22138940`.
Its complete ancestry, tree path, blob OIDs, local bytes, and byte-for-byte
regeneration are checked before the r247 layer is evaluated.

## Exact event

| Block | RP | RD | RW | K | State |
|---|---:|---:|---:|---:|---|
| `224..231` | 1.390953 | 2.956192 | 0.379296 | 2.0277878964 | NOT_GREEN |
| `232..239` | 1.496279 | 2.897797 | 0.378712 | 2.0822855797 | NOT_GREEN |
| `240..247` | 1.647231 | 3.428741 | 0.374847 | 2.3765370940 | GREEN |

The r247 exact score is
`343568826580407482880000/60830944122266382384983`; its binary64 value is
`0x1.30325e142b3e3p+1`. It exceeds the retained r199 exact maximum by
`8543779856291540150122374492160/7597106716675052011987166524533`.
Neither earlier new block crosses that maximum, so the chronological event
list contains exactly one `PREDEFINED_NEW_K_MAXIMUM_EVENT`, at r247.

GREEN is not the trigger and is only a repeat observation: first-GREEN was
consumed at r127. The absolute r223 fallback was also consumed. There is no
r247 fallback, terminal/SAT result, core, key model, recovery, stop, switch,
or process action. The next absolute fallback remains r255 and is not reset by
the maximum.

ACKs `0..247`, every receipt/ACK/checkpoint correspondence, and the canonical
checkpoint projection through its first 248 attempts are validated. This is a
semantically bounded checkpoint projection after a strict whole-current-file
JSON parse: valid later attempts do not enter the projection, while a malformed
tail fails closed. The exact projection is 446,013 bytes with SHA-256
`db6e85be262e4c5ee48c24ad9303d4398766e5088b32747ac5586c6bc7c5c899`.
Receipt 247's generation-1945 status-0/no-core/no-model state, ACK generation
1946, and the immutable PID manifest are also validated.

## Exact read accounting

The complete regeneration has the following ordered bounded calls:

| Ordinal | Stream | Bytes | Offset |
|---:|---|---:|---:|
| 1 | LIVE | 301,543 | 0 |
| 2 | ACK | 123,044 | 0 |
| 3 | LIVE | 314,079 | 0 |
| 4 | ACK | 128,180 | 0 |
| 5 | LIVE | 351,687 | 0 |
| 6 | ACK | 143,588 | 0 |
| 7 | LIVE | 389,301 | 0 |
| 8 | ACK | 158,996 | 0 |

The parent contributes 967,309 LIVE and 394,812 ACK bytes. The full result is
four LIVE calls / 1,356,610 bytes plus four ACK calls / 553,808 bytes:
1,910,418 bytes across eight calls. Unique ACK coverage is 248; exact
regeneration performs 616 nested plus 248 current ACK validation occurrences,
864 total.

## Verification

```sh
make all
make status
make verify
```

`make all` runs formatting, lint, Pyright, 18 adversarial and semantic tests,
full byte-for-byte eight-pread regeneration, and archive verification.
`make write` is the one-time atomic no-replace publisher; the result is mode
`0444`.

The sealed capsule is 15,683 bytes with SHA-256
`337a5c1e2cff495b37f25206d0a26112c9f350ed4b2cae1e3abe348b3fa2ff7e`.
The archive verifier pins both capsule and generator bytes, rejects symlinks,
accepts only Git materialization modes `0644`/`0664` or sealed mode `0444`,
then seals and rechecks the capsule through the retained descriptor:

```sh
make archive-verify
```

That target is self-contained in a fresh Git archive. Full scientific
regeneration intentionally remains a stronger checkout-only operation because
it also requires the pinned Git object database and the resident bounded
LIVE/ACK/checkpoint/PID evidence.

No scientific or solver call is made, and no live-process inspection, signal,
command, or state change is authorized.
