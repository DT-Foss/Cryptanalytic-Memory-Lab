#!/usr/bin/env python3
"""Continue the bounded exact-operator state after the O1C-0142 gain.

This is deliberately a thin continuation of O1C-0140.  It rebuilds and seals
the previous 10,296-byte state from its exact receipts, ingests the one new
O1C-0142 semantic event, extends the external exact-clause attic, and chooses
one directly payable square-completion query.  It never opens a CNF or live
solver stream and never starts or signals a process.
"""

from __future__ import annotations

import argparse
import itertools
import json
import math
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
WORK = Path(__file__).resolve().parent
RESEARCH = ROOT / "research"
BASE_WORK = ROOT / "scratch" / "o1c0140_exact_operator_router"
sys.path.insert(0, str(BASE_WORK))
import exact_operator_router as base  # pyright: ignore[reportMissingImports]  # noqa: E402


ATTEMPT_ID = "O1C-0143"
SUCCESSOR_ID = "O1C-0144"
RUN_DATE = "20260722"
O1C0140_PREFLIGHT = RESEARCH / "O1C0140_EXACT_OPERATOR_ROUTER_PREFLIGHT_20260722.json"
O1C0142_RESULT = RESEARCH / "O1C0142_P110_P244_EXACT_GAIN_RESULT_20260722.json"
PREFLIGHT_RESULT = RESEARCH / "O1C0143_CONTINUAL_EXACT_ROUTER_PREFLIGHT_20260722.json"

O1C0140_PREFLIGHT_SHA256 = (
    "1ec18adaad98b2ac2dd5d90dbbc60079c1f089a87dc73b68bdc0c221dc91510e"
)
O1C0142_RESULT_SHA256 = (
    "406fb8c6a755987c9e03a1ff2e9caa00899849bda1649b044d7d8860b381bcd3"
)
O1C0140_STATE_SHA256 = (
    "54f93281acdceab09d7c48a27dd4003f319e474af255ccb8c8dc9f748f0f79f7"
)
O1C0142_DIRECT_SHA256 = (
    "60bb429ccafc7fb07a2b1c64b0cce303a01071c312e8b24567d5806d35ebb6cf"
)
O1C0142_FINAL_SHA256 = (
    "ef1938d5a69cf92d80e7f0965b655dda8a16a6a74735abc3897fbb5d02fbf722"
)
O1C0142_FINAL_MASK_HEX = (
    "00ffffffffffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
)
O1C0142_COMBINED_FINGERPRINT = (
    "bf61d8fea36e6e7302283a498d3540235a8906720ad2f7c51cb1b5bc48de780b"
)

PIVOTS = (34, 110, 159, 244)
COMPLETED_SQUARES = frozenset({(34, 110), (110, 244)})
KNOWN_DIRECT_FLIPS = frozenset(
    {(), (34,), (110,), (159,), (244,), (34, 110), (110, 244)}
)


class ContinuationError(RuntimeError):
    """An immutable receipt, exact-algebra, or routing invariant differs."""


def sealed_object(path: Path, expected_sha256: str, label: str) -> Mapping[str, object]:
    if base.sha256_file(path) != expected_sha256:
        raise ContinuationError(f"{label} seal differs")
    return base.strict_object(path.read_bytes(), label)


def require_mapping(value: object, label: str) -> Mapping[str, object]:
    try:
        return base.require_mapping(value, label)
    except base.RouterError as exc:
        raise ContinuationError(str(exc)) from exc


def require_number(value: object, label: str) -> float:
    try:
        return base.require_number(value, label)
    except base.RouterError as exc:
        raise ContinuationError(str(exc)) from exc


def reconstruct_o1c0142(
    receipts: base.ReceiptSet,
) -> tuple[tuple[int, ...], tuple[int, ...], Mapping[str, object]]:
    previous = sealed_object(
        O1C0140_PREFLIGHT, O1C0140_PREFLIGHT_SHA256, "O1C-0140 preflight"
    )
    previous_payload = require_mapping(
        previous.get("scientific_payload"), "O1C-0140 scientific payload"
    )
    previous_state = require_mapping(
        previous_payload.get("bounded_state"), "O1C-0140 bounded state"
    )
    previous_action = require_mapping(
        previous_payload.get("next_action"), "O1C-0140 next action"
    )
    if (
        previous.get("decision") != "GO"
        or previous_state.get("sha256") != O1C0140_STATE_SHA256
        or previous_action.get("action_id") != "OVERLAPPING_FACE_P110_P244"
    ):
        raise ContinuationError("O1C-0140 continuation contract differs")

    result = sealed_object(O1C0142_RESULT, O1C0142_RESULT_SHA256, "O1C-0142 result")
    exact_union = require_mapping(result.get("exact_union"), "O1C-0142 exact union")
    fingerprints = require_mapping(
        exact_union.get("membership_fingerprints"),
        "O1C-0142 membership fingerprints",
    )
    resolution = require_mapping(result.get("resolution"), "O1C-0142 resolution")
    boundaries = require_mapping(result.get("boundaries"), "O1C-0142 boundaries")
    native_q0 = require_mapping(result.get("native_q0"), "O1C-0142 native q0")
    if (
        result.get("attempt_id") != "O1C-0142"
        or result.get("scientific_gate") != "SUPPORTED"
        or exact_union.get("combined_exact_union_keys") != 4096
        or exact_union.get("marginal_new_keys") != 512
        or fingerprints.get("combined_union_ordinals_sha256")
        != O1C0142_COMBINED_FINGERPRINT
        or resolution.get("final_clause_sha256") != O1C0142_FINAL_SHA256
        or resolution.get("final_mask_hex") != O1C0142_FINAL_MASK_HEX
        or boundaries.get("recovered_bits") != 0
        or boundaries.get("recovered_keys") != 0
        or boundaries.get("target_or_reveal_consumed") is not False
    ):
        raise ContinuationError("O1C-0142 semantic receipt differs")

    direct = base.clause_from_mask(
        base.flip_key(receipts.anchor_key, 110, 244), receipts.common_mask
    )
    if base.clause_sha256(direct) != O1C0142_DIRECT_SHA256:
        raise ContinuationError("O1C-0142 direct parent reconstruction differs")

    corners: dict[tuple[int, ...], tuple[int, ...]] = {}
    for bits in itertools.product((0, 1), repeat=2):
        flips = tuple(
            pivot for pivot, bit in zip((110, 244), bits, strict=True) if bit
        )
        corners[flips] = base.clause_from_mask(
            base.flip_key(receipts.anchor_key, *flips), receipts.common_mask
        )
    first, _ = base.resolve_hypercube(corners, (110, 244), (110, 244))
    second, _ = base.resolve_hypercube(corners, (110, 244), (244, 110))
    if (
        first != second
        or len(first) != 245
        or base.clause_sha256(first) != O1C0142_FINAL_SHA256
        or base.mask_from_clause(first).hex() != O1C0142_FINAL_MASK_HEX
    ):
        raise ContinuationError("O1C-0142 exact resolution reconstruction differs")
    if native_q0.get("wall_microseconds") != 47_549_142:
        raise ContinuationError("O1C-0142 wall receipt differs")
    return direct, first, result


def future_reuse(pair: tuple[int, int]) -> tuple[float, dict[str, object]]:
    adjacent = sum(
        1 for square in COMPLETED_SQUARES if len(set(pair) & set(square)) == 1
    )
    completed_after = set(COMPLETED_SQUARES) | {pair}
    bridge_triples: list[list[int]] = []
    for triple in itertools.combinations(PIVOTS, 3):
        edges = {tuple(sorted(edge)) for edge in itertools.combinations(triple, 2)}
        if edges <= completed_after and not edges <= set(COMPLETED_SQUARES):
            bridge_triples.append(list(triple))
    value = 0.75 + 0.25 * adjacent + 0.35 * len(bridge_triples)
    return value, {
        "adjacent_completed_squares": adjacent,
        "newly_completed_pair_graph_triangles": bridge_triples,
        "one_remaining_direct_corner_per_completed_triangle": bool(bridge_triples),
    }


def build_action(
    receipts: base.ReceiptSet,
    index: base.ExactCoverageIndex,
    state: base.BoundedOperatorState,
    pair: tuple[int, int],
) -> dict[str, object]:
    corners: dict[tuple[int, ...], tuple[int, ...]] = {}
    parents: list[dict[str, object]] = []
    required: list[dict[str, object]] = []
    for bits in itertools.product((0, 1), repeat=2):
        flips = tuple(pivot for pivot, bit in zip(pair, bits, strict=True) if bit)
        clause = base.clause_from_mask(
            base.flip_key(receipts.anchor_key, *flips), receipts.common_mask
        )
        corners[flips] = clause
        record: dict[str, object] = {
            "corner": base.assignment_label(bits),
            "relative_bits": list(bits),
            "flipped_variables": list(flips),
            "candidate_key_hex": base.flip_key(receipts.anchor_key, *flips).hex(),
            "mask_hex": receipts.common_mask.hex(),
            "width": len(clause),
            "clause_sha256": base.clause_sha256(clause),
            "cnf_sha256": base.CNF_SHA256,
        }
        if flips in KNOWN_DIRECT_FLIPS:
            record["proof"] = "sealed_same_formula_direct_M247_parent"
        else:
            record.update(
                {
                    "proof": "required_new_status20_same_formula",
                    "required_native_status": 20,
                    "required_result_mask_hex": receipts.common_mask.hex(),
                    "required_result_width": 247,
                    "projection_is_conditional": True,
                }
            )
            required.append(record)
        parents.append(record)
    if len(required) != 1:
        raise ContinuationError(f"pair {pair} is not a one-query completion")

    finals: list[tuple[int, ...]] = []
    paths: list[dict[str, object]] = []
    for order in itertools.permutations(pair):
        final, steps = base.resolve_hypercube(corners, pair, order)
        finals.append(final)
        paths.append(
            {
                "pivot_order": list(order),
                "steps": steps,
                "final_clause_sha256": base.clause_sha256(final),
            }
        )
    if finals[0] != finals[1] or len(finals[0]) != 245:
        raise ContinuationError(f"pair {pair} resolution is not confluent M245")
    coverage = index.project(finals[0])
    if (
        coverage.get("existing_union_keys") != 4096
        or coverage.get("marginal_new_keys") != 512
        or coverage.get("projected_union_keys") != 4608
    ):
        raise ContinuationError(f"pair {pair} exact coverage differs")

    reuse, reuse_detail = future_reuse(pair)
    features = {
        "gain_efficiency_bits": math.log2(513.0),
        "known_parent_fraction": 0.75,
        "future_reuse": reuse,
        "directness": 1.0,
        "coordinate_affinity": state.coordinate_affinity(pair),
        "polyphase_affinity": state.polyphase_affinity(pair),
        "multi_parent_penalty": 0.0,
    }
    score = sum(base.SCORE_WEIGHTS[name] * value for name, value in features.items())
    return {
        "action_id": "COMPLETE_SQUARE_" + "_".join(f"P{pivot:03d}" for pivot in pair),
        "category": "one_query_square_completion",
        "pivots": list(pair),
        "score": score,
        "score_features": features,
        "score_weights": base.SCORE_WEIGHTS,
        "structural_reuse": reuse_detail,
        "known_parent_count": 3,
        "total_parent_count": 4,
        "required_new_status20_parent_count": 1,
        "required_new_status20_parents": required,
        "parent_inventory": parents,
        "resolution": {
            "rule": "same-formula complete-corner propositional square resolution",
            "all_pivot_orders_confluent": True,
            "paths": paths,
            "expected_final": {
                "mask_hex": base.mask_from_clause(finals[0]).hex(),
                "width": 245,
                "free_variables": list(base.free_variables_from_clause(finals[0])),
                "clause_sha256": base.clause_sha256(finals[0]),
                "excluded_subcube_keys": 2048,
            },
        },
        "exact_projected_coverage": coverage,
        "projection_boundary": {
            "conditional_on_required_parent_returning_exact_status20_M247": True,
            "strict_subset_requires_recomputation": True,
            "unknown_mutates_no_exact_clause_or_gain": True,
            "sat_requires_public_eight_block_verification": True,
        },
    }


def attach_probabilities(actions: list[dict[str, object]]) -> None:
    logits = [
        require_number(action.get("score"), "action score") / base.ACTION_TEMPERATURE
        for action in actions
    ]
    maximum = max(logits)
    values = [math.exp(value - maximum) for value in logits]
    floor = base.EPSILON_FLOOR_TOTAL / len(actions)
    probabilities = [
        (1.0 - base.EPSILON_FLOOR_TOTAL) * value / sum(values) + floor
        for value in values
    ]
    probabilities[-1] += 1.0 - sum(probabilities)
    for action, probability in zip(actions, probabilities, strict=True):
        if not math.isfinite(probability) or probability <= 0.0:
            raise ContinuationError("action distribution lost support")
        action["probability"] = probability
    if (
        abs(
            sum(
                require_number(action.get("probability"), "action probability")
                for action in actions
            )
            - 1.0
        )
        > 1e-15
    ):
        raise ContinuationError("action distribution differs from one")


def launch_spec(selected: Mapping[str, object]) -> dict[str, object]:
    required = base.require_list(
        selected.get("required_new_status20_parents"), "required parent"
    )
    parent = require_mapping(required[0], "required parent zero")
    pivots = [int(value) for value in base.require_list(selected.get("pivots"), "pivots")]
    label = "_".join(f"P{pivot:03d}" for pivot in pivots)
    stdout_path = f"research/O1C0144_{label}_Q0_20260722_LIVE.jsonl"
    stderr_path = f"research/O1C0144_{label}_Q0_STDERR_20260722.log"
    argv = [
        base.NATIVE,
        "--cnf",
        base.CNF,
        "--candidate-hex",
        str(parent["candidate_key_hex"]),
        "--initial-mask-hex",
        str(parent["mask_hex"]),
        "--feed-order",
        base.FEED_ORDER,
        "--live-order",
        base.LIVE_ORDER,
        "--order-metadata",
        base.ORDER_METADATA,
        "--conflict-limit",
        "4096",
        "--query-limit",
        "512",
        "--seed",
        "0",
        "--boundary-control-fd",
        "<BOUNDARY_CONTROL_FD>",
    ]
    specification: dict[str, object] = {
        "schema": "o1-256-boundary-compatible-exact-corner-launch-spec-v1",
        "successor_attempt_id": SUCCESSOR_ID,
        "selected_action_id": selected["action_id"],
        "launch_authorized_by_preflight": False,
        "executed_by_o1c0143": False,
        "working_directory": str(ROOT),
        "semantic_argv": argv,
        "proposed_stdout_path": stdout_path,
        "proposed_stderr_path": stderr_path,
        "executor_contract": {
            "replace_boundary_placeholder_with_inherited_pipe_fd": True,
            "native_query_limit": 512,
            "scientific_query_count": 1,
            "terminate_only_after_q0_emit_blocks_at_safe_boundary": True,
            "query_one_started": False,
        },
        "resource_contract": {
            "cpu_threads": 1,
            "gpu_or_mps": False,
            "conservative_additional_ram_bytes": 1 << 30,
            "scientific_wall_timeout_seconds": None,
            "native_conflict_limit": 4096,
        },
        "prelaunch_seals_to_verify": {
            "native_sha256": base.NATIVE_SHA256,
            "cnf_sha256": base.CNF_SHA256,
        },
        "q0_transaction": {
            "candidate_key_hex": parent["candidate_key_hex"],
            "pivots": pivots,
            "query_mask_hex": parent["mask_hex"],
            "query_width": parent["width"],
            "expected_status": 20,
            "expected_result_mask_hex": parent["required_result_mask_hex"],
            "expected_result_width": parent["required_result_width"],
            "expected_direct_clause_sha256": parent["clause_sha256"],
            "on_status20_exact_M247": (
                "seal q0, resolve both orders, enumerate exact union, ingest semantic gain"
            ),
            "on_status20_strict_subset": "seal parent and recompute exact projection",
            "on_status0": "ingest telemetry only; exact attic unchanged",
            "on_status10": "promote only after public eight-block verification",
        },
    }
    specification["launch_spec_sha256"] = base.sha256_bytes(
        base.canonical_json(specification)
    )
    return specification


def build_preflight() -> dict[str, object]:
    receipts = base.load_receipts()
    _, new_square, o1c0142 = reconstruct_o1c0142(receipts)

    state = base.BoundedOperatorState()
    state.ingest_receipts(receipts.events)
    if base.sha256_bytes(state.to_bytes()) != O1C0140_STATE_SHA256:
        raise ContinuationError("rebuilt O1C-0140 bounded state differs")
    event = base.ReceiptEvent(
        event_id="SQUARE_P110_P244_M245",
        family="two_pivot_square",
        variables=(110, 244),
        exact_incremental_keys=512,
        wall_microseconds=47_549_142,
        clause_sha256=O1C0142_FINAL_SHA256,
        proof_reuse=2.0,
    )
    state.ingest(event)
    if len(state.to_bytes()) != base.STATE_BYTES or state.update_count != 7:
        raise ContinuationError("continued bounded state shape differs")

    added_clause = base.ExactClause(
        clause_id="SQUARE_P110_P244_M245",
        clause=new_square,
        proof_kind="same_formula_two_pivot_resolution",
        source_receipt="O1C-0142",
    )
    index = base.ExactCoverageIndex(
        receipts.anchor_key, (*receipts.existing_clauses, added_clause)
    )
    current = index.project()
    if (
        current.get("existing_union_keys") != 4096
        or current.get("existing_union_ordinals_sha256")
        != O1C0142_COMBINED_FINGERPRINT
    ):
        raise ContinuationError("continued exact attic differs")

    actions = [
        build_action(receipts, index, state, pair)
        for pair in itertools.combinations(PIVOTS, 2)
        if pair not in COMPLETED_SQUARES
    ]
    actions.sort(key=lambda action: str(action["action_id"]))
    if len(actions) != 4:
        raise ContinuationError("remaining one-query action inventory differs")
    attach_probabilities(actions)
    selected = sorted(
        actions,
        key=lambda action: (
            -require_number(action.get("score"), "action score"),
            str(action["action_id"]),
        ),
    )[0]
    if selected.get("action_id") != "COMPLETE_SQUARE_P034_P244":
        raise ContinuationError("continued deterministic action selection differs")

    payload: dict[str, object] = {
        "schema": "o1-256-continual-exact-operator-router-preflight-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": "GO_CONTINUAL_EXACT_OPERATOR_ROUTER",
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "source_receipts": {
            "o1c0140_preflight_sha256": O1C0140_PREFLIGHT_SHA256,
            "o1c0142_exact_result_sha256": O1C0142_RESULT_SHA256,
            "o1c0142_result_attempt_id": o1c0142.get("attempt_id"),
        },
        "semantic_feedback": event.describe(),
        "bounded_state": state.describe(PIVOTS),
        "causal_attic": index.describe(),
        "router": {
            "remaining_one_query_action_count": len(actions),
            "completed_squares": [list(pair) for pair in sorted(COMPLETED_SQUARES)],
            "action_distribution": actions,
            "all_action_probabilities_nonzero": True,
            "probability_sum": sum(
                require_number(action.get("probability"), "action probability")
                for action in actions
            ),
            "deterministic_next_action_id": selected["action_id"],
            "temperature": base.ACTION_TEMPERATURE,
            "epsilon_floor_total": base.EPSILON_FLOOR_TOTAL,
        },
        "next_action": {**selected, "launch_spec": launch_spec(selected)},
        "gates": {
            "o1c0140_state_rebuilt_byte_identically": True,
            "o1c0142_exact_gain_ingested_once": True,
            "bounded_state_bytes_unchanged": True,
            "external_exact_union_reproduced": True,
            "every_remaining_action_is_one_query_and_nonzero_probability": True,
            "selected_launch_is_native_boundary_compatible": True,
        },
        "claim_boundary": {
            "native_solver_calls": 0,
            "cnf_reads": 0,
            "processes_started_stopped_or_signaled": [],
            "target_or_reveal_reads": 0,
            "new_exact_gain_claimed": False,
            "key_recovery_claimed": False,
            "recovered_bits": 0,
            "recovered_keys": 0,
            "selection_is_conditional_preflight": True,
        },
    }
    scientific_hash = base.sha256_bytes(base.canonical_json(payload))
    return {
        "schema": "o1-256-continual-exact-router-preflight-envelope-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": payload["classification"],
        "recorded_at": payload["recorded_at"],
        "scientific_payload_sha256": scientific_hash,
        "scientific_payload": payload,
    }


def atomic_create(path: Path, value: object) -> None:
    payload = base.canonical_json(value) + b"\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o444)
    try:
        offset = 0
        while offset < len(payload):
            offset += os.write(descriptor, payload[offset:])
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate-only", action="store_true")
    mode.add_argument("--write-preflight", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    result = build_preflight()
    if arguments.write_preflight:
        atomic_create(PREFLIGHT_RESULT, result)
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
