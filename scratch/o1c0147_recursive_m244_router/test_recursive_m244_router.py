#!/usr/bin/env python3
"""No-solver semantic checks for O1C-0147."""

from __future__ import annotations

import json
from typing import Mapping

import recursive_m244_router as target


def object_(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise AssertionError(f"{label} differs")
    return value


def main() -> int:
    payload = target.build_scientific_payload()
    state = object_(payload.get("bounded_state"), "state")
    attic = object_(payload.get("causal_attic"), "attic")
    current = object_(attic.get("current_coverage"), "coverage")
    action = object_(payload.get("next_action"), "action")
    launch = object_(action.get("launch_spec"), "launch")
    transaction = object_(launch.get("q0_transaction"), "transaction")
    outcomes = object_(transaction.get("expected_outcomes"), "outcomes")
    argv = launch.get("semantic_argv")
    if not isinstance(argv, list):
        raise AssertionError("argv differs")
    if (
        state.get("serialized_bytes") != 10_296
        or state.get("update_count") != 9
        or current.get("existing_union_keys") != 5120
        or current.get("existing_union_ordinals_sha256")
        != target.CURRENT_UNION_FINGERPRINT
        or action.get("action_id") != "RECURSIVE_DISTILL_M244"
        or action.get("initial_width") != 244
        or action.get("proven_clause_sha256") != target.M244_SHA256
        or launch.get("successor_attempt_id") != "O1C-0148"
        or argv[argv.index("--query-limit") + 1] != "512"
        or argv[argv.index("--boundary-control-fd") + 1]
        != "<BOUNDARY_CONTROL_FD>"
        or set(outcomes)
        != {"status20_strict_subset", "status20_same_M244", "status0", "status10"}
    ):
        raise AssertionError("recursive M244 invariant differs")
    print(
        json.dumps(
            {
                "schema": "o1c0147-recursive-m244-router-test-v1",
                "passed": True,
                "checks": 11,
                "state_bytes": 10_296,
                "state_update": 9,
                "exact_union": 5120,
                "selected_action": action["action_id"],
                "native_solver_calls": 0,
                "cnf_reads": 0,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
