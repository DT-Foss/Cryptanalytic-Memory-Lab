# O1C-0140 bounded exact-operator router

This folder contains a no-solver preflight for choosing the next exact
Full256 contrast operator. It consumes only three receipt scopes:

- the immutable O1C-0131 result;
- the immutable O1C-0136 milestone result;
- line 1 of the sealed O1C-0136 DERIVED stream.

It does not open a CNF, LIVE stream, CHECKPOINT, target, reveal, or key-label
artifact. It does not launch, stop, or signal a process.

## Mechanism

`exact_operator_router.py` reconstructs the current exact 3,584-key clause
union in an external coverage index. Exact clauses stay outside the online
state. The online state has a fixed binary size independent of stream length:

- coordinate bank: `256 x 4` doubles;
- hashed polyphase bank: `4 x 32 x 2` doubles;
- counter and 32-byte receipt digest;
- total serialized size: 10,296 bytes.

The router exhaustively evaluates seven conditional successor operators:
four faces overlapping the proven P34 x P110 square, the independent
P159 x P244 square, and two three-pivot cubes. Every action retains nonzero
probability. The highest score deterministically selects one directly payable
native query; this is a launch specification, not launch authorization.

## Reproduce

From the repository root:

```sh
ruff check scratch/o1c0140_exact_operator_router/*.py
pyright scratch/o1c0140_exact_operator_router/*.py
PYTHONPYCACHEPREFIX=/tmp/o1c0140-pycache \
  python3 scratch/o1c0140_exact_operator_router/test_exact_operator_router.py
PYTHONPYCACHEPREFIX=/tmp/o1c0140-pycache \
  python3 scratch/o1c0140_exact_operator_router/exact_operator_router.py \
  --validate-only
```

Only after all checks pass, `--write-preflight` atomically creates the
immutable `research/O1C0140_EXACT_OPERATOR_ROUTER_PREFLIGHT_20260722.json`.
It refuses to overwrite an existing result.

## Claim boundary

`GO` means the receipt seals, exact resolution algebra, exhaustive union
accounting, bounded-state invariants, deterministic action distribution, and
one-query successor specification all passed. Projected gains remain
conditional until every listed new parent returns native status 20 with the
required exact M247 mask. O1C-0140 claims no new clause, recovered bit, key,
solver call, or consumed page.
