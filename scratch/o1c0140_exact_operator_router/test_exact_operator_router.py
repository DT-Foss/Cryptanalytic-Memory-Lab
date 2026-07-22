#!/usr/bin/env python3
"""Deterministic, no-solver invariant tests for the O1C-0140 router."""

from __future__ import annotations

import copy
import itertools
import json
import math
from typing import Callable, Mapping

import exact_operator_router as target


class TestFailure(RuntimeError):
    """A bounded-state, exact-algebra, or receipt-boundary invariant differs."""


def expect_router_error(callback: Callable[[], object], label: str) -> None:
    try:
        callback()
    except target.RouterError:
        return
    raise TestFailure(f"{label} poison was accepted")


def sealed_objects() -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    return (
        target.strict_object(target.O1C0131_RESULT.read_bytes(), "test O1C-0131"),
        target.strict_object(target.O1C0136_RESULT.read_bytes(), "test O1C-0136"),
        target.strict_object(
            target.read_first_line(target.O1C0136_DERIVED),
            "test O1C-0136 derived line one",
        ),
    )


def test_bit_sign_and_receipt_permutation() -> dict[str, object]:
    anchor = bytes.fromhex(target.ANCHOR_KEY_HEX)
    expected_byte_transitions = {
        34: (4, 0x49, 0x4B),
        110: (13, 0x0B, 0x2B),
        159: (19, 0x7E, 0x3E),
        244: (30, 0xED, 0xE5),
    }
    for variable, (byte_index, before, after) in expected_byte_transitions.items():
        flipped = target.flip_key(anchor, variable)
        if anchor[byte_index] != before or flipped[byte_index] != after:
            raise TestFailure(
                f"LSB-first one-based bit transition differs for {variable}"
            )
        changed = [
            index
            for index, pair in enumerate(zip(anchor, flipped, strict=True))
            if pair[0] != pair[1]
        ]
        if changed != [byte_index]:
            raise TestFailure(f"flip touched multiple bytes for {variable}")

    o1c0131, o1c0136, derived = sealed_objects()
    canonical = target.extract_receipts(o1c0131, o1c0136, derived)
    permuted = copy.deepcopy(o1c0131)
    contrast = permuted.get("contrast_shrink")
    if not isinstance(contrast, dict) or not isinstance(contrast.get("arms"), list):
        raise TestFailure("test receipt arm inventory differs")
    contrast["arms"].reverse()
    reordered = target.extract_receipts(permuted, o1c0136, derived)
    if (
        canonical.events != reordered.events
        or canonical.existing_clauses != reordered.existing_clauses
        or canonical.single_wall_microseconds != reordered.single_wall_microseconds
    ):
        raise TestFailure("receipt-order permutation changed canonical state inputs")
    for pivot in target.PIVOTS:
        direct = canonical.direct_corner_clauses[(pivot,)]
        expected_literal = pivot if target.key_bit(anchor, pivot) else -pivot
        if expected_literal not in direct or -expected_literal in direct:
            # Flipping the anchor complements exactly the pivot literal: an
            # anchor one becomes a positive literal, an anchor zero negative.
            raise TestFailure(f"direct-corner sign convention differs for {pivot}")
        if not target.falsifies(direct, target.flip_key(anchor, pivot)):
            raise TestFailure(f"direct corner is not falsified by pivot {pivot}")
    return {
        "pivots_checked": len(target.PIVOTS),
        "permuted_receipt_order_invariant": True,
    }


def test_poison_and_read_boundary() -> dict[str, object]:
    o1c0131, o1c0136, derived = sealed_objects()
    poisoned_truth = copy.deepcopy(o1c0131)
    poisoned_truth["truth_key_hex"] = "00" * 32
    expect_router_error(
        lambda: target.extract_receipts(poisoned_truth, o1c0136, derived),
        "truth-key",
    )
    poisoned_reveal = copy.deepcopy(derived)
    poisoned_reveal["historical_reveal_read"] = True
    expect_router_error(
        lambda: target.extract_receipts(o1c0131, o1c0136, poisoned_reveal),
        "historical-reveal",
    )
    poisoned_target = copy.deepcopy(o1c0136)
    boundaries = poisoned_target.get("boundaries")
    if not isinstance(boundaries, dict):
        raise TestFailure("test boundary inventory differs")
    boundaries["target_or_reveal_consumed"] = True
    expect_router_error(
        lambda: target.extract_receipts(o1c0131, poisoned_target, derived),
        "target-or-reveal",
    )

    receipts = target.load_receipts()
    paths = [str(record["path"]) for record in receipts.read_audit]
    expected = {
        str(target.O1C0131_RESULT.relative_to(target.ROOT)),
        str(target.O1C0136_RESULT.relative_to(target.ROOT)),
        str(target.O1C0136_DERIVED.relative_to(target.ROOT)),
    }
    if set(paths) != expected or len(paths) != 3:
        raise TestFailure("read audit is not the exact three-source allowlist")
    if any("LIVE" in path or "CHECKPOINT" in path for path in paths):
        raise TestFailure("forbidden mutable source entered read audit")
    return {"poison_cases_rejected": 3, "read_allowlist_size": len(paths)}


def build_components() -> tuple[
    target.ReceiptSet,
    target.BoundedOperatorState,
    target.ExactCoverageIndex,
    list[dict[str, object]],
]:
    receipts = target.load_receipts()
    state = target.BoundedOperatorState()
    state.ingest_receipts(receipts.events)
    index = target.ExactCoverageIndex(receipts.anchor_key, receipts.existing_clauses)
    return receipts, state, index, target.build_actions(receipts, index, state)


def test_exact_enumeration_and_resolution() -> dict[str, object]:
    receipts, state, index, actions = build_components()
    del state
    current = index.project()
    if (
        current["existing_union_keys"] != 3584
        or current["projected_union_keys"] != 3584
        or current["existing_union_ordinals_sha256"]
        != target.O1C0136_COMBINED_FINGERPRINT
        or current["enumerated_assignments"] != 16384
    ):
        raise TestFailure("current exact-union exhaustive enumeration differs")

    category_counts = {
        "overlapping_face": 0,
        "second_independent_square": 0,
        "triple_cube": 0,
    }
    for action in actions:
        category = str(action["category"])
        category_counts[category] += 1
        pivots = tuple(
            target.require_int(value, "test action pivot", 1)
            for value in target.require_list(action.get("pivots"), "test action pivots")
        )
        expected_gain = 512 if len(pivots) == 2 else 1536
        expected_union = 3584 + expected_gain
        expected_required = 1 if len(pivots) == 2 else 3
        coverage = action.get("exact_projected_coverage")
        resolution = action.get("resolution")
        if not isinstance(coverage, Mapping) or not isinstance(resolution, Mapping):
            raise TestFailure("action proof payload differs")
        expected_final = resolution.get("expected_final")
        if not isinstance(expected_final, Mapping):
            raise TestFailure("action final proof payload differs")
        if (
            coverage.get("marginal_new_keys") != expected_gain
            or coverage.get("projected_union_keys") != expected_union
            or action.get("required_new_status20_parent_count") != expected_required
            or expected_final.get("width") != 247 - len(pivots)
            or expected_final.get("free_variables")
            != [*target.COMMON_FREE_VARIABLES[:-1], *pivots, 256]
        ):
            raise TestFailure(f"projected accounting differs for {action['action_id']}")

        corners = target.expected_corners(
            receipts.anchor_key, receipts.common_mask, pivots
        )
        by_flips = {
            tuple(pivot for pivot, bit in zip(pivots, bits, strict=True) if bit): clause
            for bits, clause in corners.items()
        }
        finals = {
            target.resolve_hypercube(by_flips, pivots, order)[0]
            for order in itertools.permutations(pivots)
        }
        if len(finals) != 1:
            raise TestFailure(f"resolution path is not confluent for {pivots}")
        final = next(iter(finals))
        if target.clause_sha256(final) != expected_final.get("clause_sha256"):
            raise TestFailure(f"final clause hash differs for {pivots}")
    if category_counts != {
        "overlapping_face": 4,
        "second_independent_square": 1,
        "triple_cube": 2,
    }:
        raise TestFailure("operator category inventory differs")
    return {
        "current_exact_union_keys": 3584,
        "actions_exhaustively_enumerated": len(actions),
        "resolution_orders_checked": sum(
            math.factorial(
                len(target.require_list(action.get("pivots"), "test action pivots"))
            )
            for action in actions
        ),
        "category_counts": category_counts,
    }


def test_bounded_state_replay_and_resume() -> dict[str, object]:
    receipts = target.load_receipts()
    empty = target.BoundedOperatorState()
    if len(empty.to_bytes()) != target.STATE_BYTES:
        raise TestFailure("empty bounded-state size differs")

    canonical = target.BoundedOperatorState()
    canonical.ingest_receipts(receipts.events)
    canonical_bytes = canonical.to_bytes()
    reversed_state = target.BoundedOperatorState()
    reversed_state.ingest_receipts(reversed(receipts.events))
    if reversed_state.to_bytes() != canonical_bytes:
        raise TestFailure("receipt permutation changed bounded state")

    split = len(receipts.events) // 2
    resumed = target.BoundedOperatorState()
    resumed.ingest_receipts(receipts.events[:split])
    resumed = target.BoundedOperatorState.from_bytes(resumed.to_bytes())
    resumed.ingest_receipts(receipts.events[split:])
    if resumed.to_bytes() != canonical_bytes:
        raise TestFailure("snapshot resume changed bounded state")

    long_stream = target.BoundedOperatorState()
    event = receipts.events[0]
    for _ in range(4096):
        long_stream.ingest(event)
    long_payload = long_stream.to_bytes()
    if (
        len(long_payload) != target.STATE_BYTES
        or len(long_payload) != len(canonical_bytes)
        or long_stream.update_count != 4096
        or target.BoundedOperatorState.from_bytes(long_payload).to_bytes()
        != long_payload
    ):
        raise TestFailure("state shape grew with stream length")
    return {
        "serialized_bytes": target.STATE_BYTES,
        "long_stream_updates": long_stream.update_count,
        "deterministic_replay": True,
        "deterministic_resume": True,
    }


def test_distribution_launch_and_replay() -> dict[str, object]:
    payload_a = target.build_scientific_payload()
    payload_b = target.build_scientific_payload()
    if target.canonical_json(payload_a) != target.canonical_json(payload_b):
        raise TestFailure("scientific payload replay is not deterministic")
    router = payload_a.get("router")
    next_action = payload_a.get("next_action")
    boundary = payload_a.get("claim_boundary")
    if (
        not isinstance(router, Mapping)
        or not isinstance(next_action, Mapping)
        or not isinstance(boundary, Mapping)
    ):
        raise TestFailure("router payload shape differs")
    distribution = router.get("action_distribution")
    launch = next_action.get("launch_spec")
    if not isinstance(distribution, list) or not isinstance(launch, Mapping):
        raise TestFailure("distribution/launch payload differs")
    probabilities = [float(action["probability"]) for action in distribution]
    argv = launch.get("argv")
    if not isinstance(argv, list):
        raise TestFailure("launch argv differs")
    launch_json = target.canonical_json(launch)
    if (
        len(probabilities) != 7
        or any(not math.isfinite(value) or value <= 0.0 for value in probabilities)
        or abs(sum(probabilities) - 1.0) > 1e-15
        or router.get("deterministic_next_action_id") != "OVERLAPPING_FACE_P110_P244"
        or next_action.get("required_new_status20_parent_count") != 1
        or launch.get("launch_authorized_by_preflight") is not False
        or launch.get("executed_by_o1c0140") is not False
        or launch.get("successor_attempt_id") != "O1C-0142"
        or b"O1C0142_" not in launch_json
        or b"O1C0141" in launch_json
        or "--query-limit" not in argv
        or argv[argv.index("--query-limit") + 1] != "1"
        or boundary.get("full_cnf_calls") != 0
        or boundary.get("native_solver_calls") != 0
        or boundary.get("target_or_reveal_reads") != 0
    ):
        raise TestFailure("complete nonzero distribution or direct launch differs")
    return {
        "action_count": len(probabilities),
        "probability_sum": sum(probabilities),
        "deterministic_next_action_id": router["deterministic_next_action_id"],
        "full_cnf_calls": boundary["full_cnf_calls"],
    }


def main() -> int:
    tests: list[tuple[str, Callable[[], dict[str, object]]]] = [
        ("bit_sign_receipt_permutation", test_bit_sign_and_receipt_permutation),
        ("poison_read_boundary", test_poison_and_read_boundary),
        ("exact_enumeration_resolution", test_exact_enumeration_and_resolution),
        ("bounded_state_replay_resume", test_bounded_state_replay_and_resume),
        ("distribution_launch_replay", test_distribution_launch_and_replay),
    ]
    results = []
    for name, test in tests:
        results.append({"name": name, "passed": True, "details": test()})
    report = {
        "schema": "o1-256-exact-operator-router-test-report-v1",
        "passed": True,
        "test_count": len(results),
        "full_cnf_calls": 0,
        "native_solver_calls": 0,
        "results": results,
    }
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
