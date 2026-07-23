# O1C-0192: O1C-0166 r351 fixed fallback

O1C-0192 seals the naturally reached absolute fallback at r351. The current
layer reads one exact 552,480-byte LIVE prefix containing the header and
receipts `0..351`, SHA-256
`f8e9f1756f747254b79e14e4d26d7683e785c8f8bbb2c50e3c91d1d17a9fda41`,
and one exact 225,764-byte ACK prefix containing ACKs `0..351`, SHA-256
`7e238afc4261b0a2a72ab3142bf9fed924bda0ddcb30205fbfc82be2b921b056`.
Both are bounded `os.pread(fd, pinned_size, 0)` calls. Later appends are
outside the sealed stream prefixes.

The committed O1C-0191 parent is pinned at commit
`837026a03b6f3935829e8a7c02dc19d8d23c2ce0`, capsule SHA-256
`1b47f8855d1da666f72305dd8cfc30d47af919c26fa2396f309c77f12e08f1c5`,
and generator SHA-256
`d86a056c5e92326a6d5f4f42baf956802363c42b66257b84d3689d2d88be4381`.
The ancestry, root-to-`scratch` tree path, capsule-directory tree, Git blob
OIDs/modes, local sizes and hashes, and byte-exact parent regeneration are
validated before the r351 layer.

## Exact event

The fixed fallback is the sole sealing trigger. Receipt 351 is status 0 with
native PID 42472, no adopted core, zero result-core width, no public model, and
observed selector generation 2049. Its exact 1,569-byte line has SHA-256
`7ae73ecf3ed0f01424e79a1142540459323c3a535ca2817601737fa5d7f539c4`;
the exact 642-byte ACK line advances to generation 2050 and has SHA-256
`4ce9a4b282e92fcddaa3f8e4693f3600c91ff15c63dd7b5744cb51e9f44a7bc3`.

The final block `344..351` has:

- K² `36397841278599115571200/7960892025996236671817`;
- K `2.1382424469109433`, binary64 `0x1.11b1edb23364fp+1`;
- RP `1871580487680/1191070756951`;
- RD `525086535680/180462901509`;
- RW `130887527262300472830669427090/317527707913116435400762155787`;
- all K/RP/RD/RW guards true, hence GREEN.

It remains below the retained r247 maximum by exact K-squared delta
`-10322130730295827385305395200/9594415452333979751597363393`.
Every new disjoint block `320..327`, `328..335`, `336..343`, and `344..351`
is checked chronologically; none is a new maximum. Blocks `336..343` and
`344..351` are adjacent GREEN. Their adjacent-double-GREEN observation is a
descriptive breadcrumb only: it is not a sealing trigger, endpoint, causal or
recovery claim, or stop/switch authorization.

The r343 LIVE, ACK, checkpoint, block, receipt, ACK, and score identities are
checked independently. The r351 checkpoint is a semantically bounded
`attempts[:352]` projection after recursive duplicate-safe, non-finite-safe
strict whole-current-file JSON parsing: 633,661 canonical bytes, SHA-256
`4ddbe9cdafc1c162c71cc4ac2e7e8b4801005364e680180a761c57572f538cc2`.
Valid later attempts do not enter the projection; malformed JSON and duplicate
keys at any depth fail closed. The next absolute fallback is r383.

## Sixteen-read accounting

Exact O1C-0191 regeneration contributes the first fourteen calls:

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
| 9 | LIVE | 401,853 | 0 |
| 10 | ACK | 164,132 | 0 |
| 11 | LIVE | 452,061 | 0 |
| 12 | ACK | 184,676 | 0 |
| 13 | LIVE | 502,270 | 0 |
| 14 | ACK | 205,220 | 0 |
| 15 | LIVE | 552,480 | 0 |
| 16 | ACK | 225,764 | 0 |

The full regeneration is eight LIVE calls / 3,265,274 bytes plus eight ACK
calls / 1,333,600 bytes: 4,598,874 bytes across sixteen calls. Unique ACK
coverage is 352; validation performs 1,728 nested plus 352 current ACK
occurrences, 2,080 total.

```sh
make all
make status
make verify
```

`make all` runs formatting, lint, Pyright, semantic and exact-call tests, then
byte-for-byte immutable regeneration. `make write` is the exclusive one-time
publisher.

The sealed capsule is 23,503 bytes, mode `0444`, with SHA-256
`c8b9fa4e5c184b8d25cc784aaab527acb68611b080e5b8b00adfb8515b4840ed`.
No scientific or solver call, live-process inspection, signal, restart,
command, state mutation, stop/switch action, stage, or commit is performed.
