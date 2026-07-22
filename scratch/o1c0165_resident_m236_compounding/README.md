# O1C-0165 conditional resident M236 compounding

O1C-0165 is the fail-closed continuation from O1C-0162's exact M238 endpoint
to M236. It is not launchable while O1C-0162 is live or lacks its canonical
positive result. `--validate-only` reports `WAITING_FOR_PROVEN_M238_PARENT`,
and `--write-preflight` refuses without creating a file.

The parent gate accepts only a fully ended, canonical O1C-0162 status-20
result whose adopted terminal core is exactly M238—not merely an arbitrary
stronger core. It reconstructs the parent preflight, header, receipts,
commands, ACKs, footer, checkpoint, selector state, result hashes, and the
positive status sequence before sealing their actual hashes. A surviving
O1C-0162 run lock also keeps this rung ineligible.

The fixed identities are:

- parent M238 mask: `00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd773`;
- parent clause SHA-256: `75f3e342d9055f63fb961d351185b678fb2337e7bde8f3ad0e4cb1054517fda0`;
- frozen-order drop coordinates: `{25,235}` at ranks 7 and 8;
- drop mask: `0000000100000000000000000000000000000000000000000000000000040000`;
- target M236 mask: `00fcfffefdffffffffffffffffdffffffffffffffffffffffffffffffefbd773`;
- target clause SHA-256: `09007191a1e21b9f893e498cbc81bacf51cf3c6ec883655a3e6769b14d809287`.

## Exact conditional projection

The immutable selector begins `9,10,225,251,246,252,25,235`; its first six
coordinates are already free in exact M238, making `25,235` the next pair.
Execution reads only this frozen selector, never a mutable research order.

Conditional on the exact O1C-0162 parent, the preflight reconstructs the 16
pre-M238 Attic clauses, adds the exact M238 clause as the seventeenth current
clause, and enumerates the complete 22-coordinate universe (`2^22` keys). It
computes and verifies both ordinal and full-key membership fingerprints:

- current exact Attic after M238: 264,704 keys;
- M236 target coverage: 1,048,576 keys;
- current-Attic overlap: 262,144 keys;
- M236 marginal gain: 786,432 keys;
- projected exact union: 1,051,136 keys.

The overlap is reconstructed from the exact clause inventory; it is not copied
from a hardcoded parent-only assumption.

## Resident and durability contract

The eventual runner injects the proven M238 clause before any query and keeps
one native PID and one CaDiCaL instance for at most 128 controller attempts.
The native query limit remains 512, each attempt has a 4,096-conflict limit,
and there is no scientific wall timeout. An identical retry is legal only
after the immediately preceding status-0 receipt.

Every paid command is appended and fsynced before native stdin; every raw
receipt is appended and fsynced before parsing; selector metadata and its ACK
are durable before the next command. Runtime ownership is one-shot: any owned
output or run lock refuses a duplicate launch. SAT can be reported only after
independent reproduction of all eight public ChaCha20 blocks. That verifier
parses the exact path- and SHA-256-pinned publication format locally and loads
the independently sealed ChaCha20 source under an isolated package name; it
does not import either public screen module or its dependency chain.

## Zero-science verification

The toy process implements only the resident wire protocol and never opens a
CNF. Safe preparation commands are:

```sh
make check
make test
make validate-only
```

No O1C-0165 preflight is checked in while the parent is live. After O1C-0162
has fully ended with the exact required result,
`python3 o1c0165_preflight.py --write-preflight` may atomically create the
immutable `GO` envelope; it still launches nothing. `execute_o1c0165.py` is
the sole scientific entry point and is never called by the Makefile or tests.
