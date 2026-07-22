# O1C-0156 explicit-mask resident V2

V2 fixes one retry-identity bug without changing the immutable V1 package or
protocol wire schema. A controlled repeated mask is now authorized only when
all of these match its prior status-0 attempt:

- `retry_of_sequence` and `mask_attempt_ordinal`;
- active generation;
- exact active mask;
- exact `active & ~attempted_drop` query mask.

Thus an immediate `{9,10}` retry after status 0 remains legal in the same
resident PID, while an intervening status-20 shrink invalidates that retry even
when its strict core still contains variables 9 and 10.

V2 files are parallel artifacts:

- `explicit_mask_resident_v2.cpp` / `explicit-mask-resident-v2`;
- `explicit_mask_controller_v2.py`;
- `test_explicit_mask_resident_v2.py`;
- `explicit_mask_preflight_v2.py`;
- `Makefile.v2`;
- `O1C0156_EXPLICIT_MASK_PREFLIGHT_V2.json` after sealing.

Run:

```sh
make -f Makefile.v2 test
python3 explicit_mask_preflight_v2.py --validate-only
python3 explicit_mask_preflight_v2.py --write-preflight-v2
```

The V2 regression uses a small gated pigeonhole toy. In one PID it proves an
immediate status-0 retry is accepted, then obtains an intervening strict
status-20 core containing `{9,10}`, and verifies both controller and native
reject a subsequent same-drop retry because active/query identity changed.
It makes no scientific or Full-Round call.
