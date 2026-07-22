#!/usr/bin/env python3
"""No-solver semantic checks for the O1C-0145 cube-closure router."""

from __future__ import annotations

import json
from typing import Mapping

import cube_closure_router as target


def mapping(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise AssertionError(f"{label} is not an object")
    return value


def main() -> int:
    payload = target.build_scientific_payload()
    state = mapping(payload.get("bounded_state"), "state")
    attic = mapping(payload.get("causal_attic"), "attic")
    current = mapping(attic.get("current_coverage"), "current")
    action = mapping(payload.get("next_action"), "action")
    projection = mapping(action.get("exact_projected_coverage"), "projection")
    resolution = mapping(action.get("resolution"), "resolution")
    final = mapping(resolution.get("expected_final"), "final")
    launch = mapping(action.get("launch_spec"), "launch")
    argv = launch.get("semantic_argv")
    if not isinstance(argv, list):
        raise AssertionError("semantic argv differs")
    if (
        state.get("serialized_bytes") != 10_296
        or state.get("update_count") != 8
        or current.get("existing_union_keys") != 4608
        or current.get("existing_union_ordinals_sha256")
        != target.CURRENT_UNION_FINGERPRINT
        or action.get("known_parent_count") != 7
        or action.get("required_new_status20_parent_count") != 1
        or final.get("width") != 244
        or final.get("clause_sha256") != target.CUBE_FINAL_SHA256
        or projection.get("marginal_new_keys") != 512
        or projection.get("projected_union_keys") != 5120
        or projection.get("projected_union_ordinals_sha256")
        != target.PROJECTED_UNION_FINGERPRINT
        or launch.get("successor_attempt_id") != "O1C-0146"
        or argv[argv.index("--query-limit") + 1] != "512"
        or argv[argv.index("--boundary-control-fd") + 1]
        != "<BOUNDARY_CONTROL_FD>"
    ):
        raise AssertionError("cube-closure semantic invariant differs")
    report = {
        "schema": "o1c0145-cube-closure-router-test-report-v1",
        "passed": True,
        "checks": 12,
        "native_solver_calls": 0,
        "cnf_reads": 0,
        "state_bytes": state["serialized_bytes"],
        "current_exact_union": current["existing_union_keys"],
        "projected_exact_union": projection["projected_union_keys"],
        "selected_action": action["action_id"],
    }
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
