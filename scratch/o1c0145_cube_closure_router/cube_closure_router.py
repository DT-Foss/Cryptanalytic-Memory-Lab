#!/usr/bin/env python3
"""Promote O1C-0144 and route the one-query P34/P110/P244 cube closure.

This is a thin continuation of O1C-0140 and O1C-0143.  It reads only sealed
receipts, reconstructs every promoted clause, advances the fixed-size state by
one semantic event, exhaustively enumerates the exact clause union, and emits
an O1C-0146 boundary-adapter launch specification.  It never opens a CNF and
never starts or signals a process.
"""

from __future__ import annotations

import argparse
import itertools
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
WORK = Path(__file__).resolve().parent
RESEARCH = ROOT / "research"
BASE_WORK = ROOT / "scratch" / "o1c0140_exact_operator_router"
CONTINUAL_WORK = ROOT / "scratch" / "o1c0143_continual_exact_router"
sys.path.insert(0, str(BASE_WORK))
sys.path.insert(0, str(CONTINUAL_WORK))
import exact_operator_router as base  # pyright: ignore[reportMissingImports]  # noqa: E402
import continual_exact_router as prior  # pyright: ignore[reportMissingImports]  # noqa: E402


ATTEMPT_ID = "O1C-0145"
SUCCESSOR_ID = "O1C-0146"
RUN_DATE = "20260722"
PIVOTS = (34, 110, 244)

O1C0143_PREFLIGHT = RESEARCH / "O1C0143_CONTINUAL_EXACT_ROUTER_PREFLIGHT_20260722.json"
O1C0144_RESULT = RESEARCH / "O1C0144_P034_P244_Q0_RESULT_20260722.json"
O1C0144_TRANSCRIPT = RESEARCH / "O1C0144_P034_P244_Q0_20260722_LIVE.jsonl"
PREFLIGHT_RESULT = RESEARCH / "O1C0145_CUBE_CLOSURE_ROUTER_PREFLIGHT_20260722.json"
README_SOURCE = WORK / "README.md"
TEST_SOURCE = WORK / "test_cube_closure_router.py"

O1C0143_PREFLIGHT_SHA256 = "079651ca5c0917370af9f3a477070da554991dec6faa1de6b209269aee9f5ed0"
O1C0143_STATE_SHA256 = "858f0bf7f8af4942f6ccadbdc16b52d535426795006b4dc6d3c8019a7a6e96a6"
O1C0143_UNION_FINGERPRINT = "bf61d8fea36e6e7302283a498d3540235a8906720ad2f7c51cb1b5bc48de780b"
O1C0144_RESULT_SHA256 = "f2fe1b3edbffb899a9fc70bdbb049782508839dab79170437363ccfbd64d8708"
O1C0144_TRANSCRIPT_SHA256 = "a4f7d47dc677d31f0966199b1c87815fc601601d59cedcaf8f4c30341b937729"
O1C0144_DIRECT_SHA256 = "36e372d71ee148ffbd2e0f84ea94c3ceaff678820dd65972ce47f741744e3b31"
O1C0144_SQUARE_SHA256 = "419c83f7853e795f7f05526540dbcd541a99af35a26ca7d649876197f112239d"
O1C0144_SQUARE_MASK_HEX = "00fffffffdfffffffffffffffffffffffffffffffffffffffffffffffffff77f"
O1C0144_WALL_MICROSECONDS = 45_971_402
CURRENT_UNION_FINGERPRINT = "d8f1b4e1c03a70e0fecd13d7507d48da3e60a4ffb3110feb396d1065b4c56cd7"

MISSING_CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
MISSING_DIRECT_SHA256 = "819cebd72d50f3c338a01df10900dfcdbe56a6b8550e40b0f5762cd1767c6ee5"
CUBE_FINAL_MASK_HEX = "00fffffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
CUBE_FINAL_SHA256 = "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047"
PROJECTED_UNION_FINGERPRINT = "d6b4b7455067c53ebc210e3328d7e87fb559c32ceee9a3c03d0f8b5efe964ad2"


class ClosureError(RuntimeError):
    """A sealed receipt, exact proof, or continuation invariant differs."""


def mapping(value: object, label: str) -> Mapping[str, object]:
    try:
        return base.require_mapping(value, label)
    except base.RouterError as exc:
        raise ClosureError(str(exc)) from exc


def sealed_object(path: Path, expected_sha256: str, label: str) -> Mapping[str, object]:
    if not path.is_file() or path.is_symlink() or base.sha256_file(path) != expected_sha256:
        raise ClosureError(f"{label} seal differs")
    try:
        value = base.strict_object(path.read_bytes(), label)
    except base.RouterError as exc:
        raise ClosureError(str(exc)) from exc
    return value


def validate_prior_preflight() -> Mapping[str, object]:
    envelope = sealed_object(
        O1C0143_PREFLIGHT, O1C0143_PREFLIGHT_SHA256, "O1C-0143 preflight"
    )
    payload = mapping(envelope.get("scientific_payload"), "O1C-0143 payload")
    state = mapping(payload.get("bounded_state"), "O1C-0143 state")
    attic = mapping(payload.get("causal_attic"), "O1C-0143 attic")
    coverage = mapping(attic.get("current_coverage"), "O1C-0143 coverage")
    action = mapping(payload.get("next_action"), "O1C-0143 next action")
    launch = mapping(action.get("launch_spec"), "O1C-0143 launch")
    transaction = mapping(launch.get("q0_transaction"), "O1C-0143 transaction")
    claim = mapping(payload.get("claim_boundary"), "O1C-0143 claim boundary")
    if (
        envelope.get("decision") != "GO"
        or payload.get("attempt_id") != "O1C-0143"
        or state.get("serialized_bytes") != base.STATE_BYTES
        or state.get("update_count") != 7
        or state.get("sha256") != O1C0143_STATE_SHA256
        or coverage.get("existing_union_keys") != 4096
        or coverage.get("existing_union_ordinals_sha256")
        != O1C0143_UNION_FINGERPRINT
        or action.get("action_id") != "COMPLETE_SQUARE_P034_P244"
        or launch.get("successor_attempt_id") != "O1C-0144"
        or transaction.get("expected_direct_clause_sha256")
        != O1C0144_DIRECT_SHA256
        or claim.get("target_or_reveal_reads") != 0
        or claim.get("recovered_bits") != 0
        or claim.get("recovered_keys") != 0
        or claim.get("key_recovery_claimed") is not False
    ):
        raise ClosureError("O1C-0143 continuation contract differs")
    return envelope


def validate_o1c0144() -> Mapping[str, object]:
    if (
        not O1C0144_TRANSCRIPT.is_file()
        or O1C0144_TRANSCRIPT.is_symlink()
        or base.sha256_file(O1C0144_TRANSCRIPT) != O1C0144_TRANSCRIPT_SHA256
    ):
        raise ClosureError("O1C-0144 transcript seal differs")
    result = sealed_object(O1C0144_RESULT, O1C0144_RESULT_SHA256, "O1C-0144 result")
    query = mapping(result.get("query"), "O1C-0144 query")
    execution = mapping(result.get("execution"), "O1C-0144 execution")
    artifacts = mapping(result.get("artifacts"), "O1C-0144 artifacts")
    claim = mapping(result.get("claim_boundary"), "O1C-0144 claim boundary")
    selection = mapping(result.get("selection"), "O1C-0144 selection")
    if (
        result.get("schema") != "o1c0144-exact-q0-boundary-execution-result-v1"
        or result.get("attempt_id") != "O1C-0144"
        or result.get("status") != 20
        or result.get("exact_expected_parent") is not True
        or query.get("status") != 20
        or query.get("query_ordinal") != 0
        or query.get("query_width") != 247
        or query.get("result_core_width") != 247
        or query.get("query_mask_hex") != base.COMMON_MASK_HEX
        or query.get("result_core_mask_hex") != base.COMMON_MASK_HEX
        or query.get("wall_microseconds") != O1C0144_WALL_MICROSECONDS
        or execution.get("query_count_executed") != 1
        or execution.get("query_one_started") is not False
        or execution.get("native_return_code") != -15
        or execution.get("termination_point")
        != "native emit safe-boundary after query zero"
        or artifacts.get("preflight_sha256") != O1C0143_PREFLIGHT_SHA256
        or artifacts.get("transcript_sha256") != O1C0144_TRANSCRIPT_SHA256
        or artifacts.get("direct_clause_sha256") != O1C0144_DIRECT_SHA256
        or claim.get("conditional_plus_512_promotable") is not True
        or claim.get("new_exact_gain_claimed") is not False
        or claim.get("target_or_reveal_consumed") is not False
        or selection.get("source_attempt_id") != "O1C-0143"
        or selection.get("action_id") != "COMPLETE_SQUARE_P034_P244"
    ):
        raise ClosureError("O1C-0144 exact q0 contract differs")
    return result


def corners_for(
    anchor: bytes, mask: bytes, pivots: tuple[int, ...]
) -> dict[tuple[int, ...], tuple[int, ...]]:
    corners: dict[tuple[int, ...], tuple[int, ...]] = {}
    for bits in itertools.product((0, 1), repeat=len(pivots)):
        flips = tuple(pivot for pivot, bit in zip(pivots, bits, strict=True) if bit)
        corners[flips] = base.clause_from_mask(base.flip_key(anchor, *flips), mask)
    return corners


def reconstruct_o1c0144_square(
    receipts: base.ReceiptSet,
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    direct = base.clause_from_mask(
        base.flip_key(receipts.anchor_key, 34, 244), receipts.common_mask
    )
    if base.clause_sha256(direct) != O1C0144_DIRECT_SHA256:
        raise ClosureError("O1C-0144 direct C11 reconstruction differs")
    corners = corners_for(receipts.anchor_key, receipts.common_mask, (34, 244))
    first, _ = base.resolve_hypercube(corners, (34, 244), (34, 244))
    second, _ = base.resolve_hypercube(corners, (34, 244), (244, 34))
    if (
        first != second
        or len(first) != 245
        or base.clause_sha256(first) != O1C0144_SQUARE_SHA256
        or base.mask_from_clause(first).hex() != O1C0144_SQUARE_MASK_HEX
    ):
        raise ClosureError("O1C-0144 square resolution differs")
    return direct, first


def continue_state(receipts: base.ReceiptSet) -> tuple[base.BoundedOperatorState, base.ReceiptEvent]:
    state = base.BoundedOperatorState()
    state.ingest_receipts(receipts.events)
    state.ingest(
        base.ReceiptEvent(
            event_id="SQUARE_P110_P244_M245",
            family="two_pivot_square",
            variables=(110, 244),
            exact_incremental_keys=512,
            wall_microseconds=47_549_142,
            clause_sha256=prior.O1C0142_FINAL_SHA256,
            proof_reuse=2.0,
        )
    )
    if base.sha256_bytes(state.to_bytes()) != O1C0143_STATE_SHA256:
        raise ClosureError("reconstructed O1C-0143 state differs")
    event = base.ReceiptEvent(
        event_id="SQUARE_P034_P244_M245",
        family="two_pivot_square",
        variables=(34, 244),
        exact_incremental_keys=512,
        wall_microseconds=O1C0144_WALL_MICROSECONDS,
        clause_sha256=O1C0144_SQUARE_SHA256,
        proof_reuse=2.0,
    )
    state.ingest(event)
    if len(state.to_bytes()) != 10_296 or state.update_count != 8:
        raise ClosureError("continued bounded state is not 10,296 bytes/update 8")
    probe = base.BoundedOperatorState.from_bytes(state.to_bytes())
    for _ in range(256):
        probe.ingest(event)
    if len(probe.to_bytes()) != 10_296:
        raise ClosureError("bounded state grew with receipt stream length")
    return state, event


def build_cube_action(
    receipts: base.ReceiptSet,
    index: base.ExactCoverageIndex,
) -> dict[str, object]:
    corners = corners_for(receipts.anchor_key, receipts.common_mask, PIVOTS)
    known_sources = {
        (): "O1C-0136:C00 sound center weakening",
        (34,): "O1C-0131:P034 direct status20 M247",
        (110,): "O1C-0131:P110 direct status20 M247",
        (244,): "O1C-0131:P244 direct status20 M247",
        (34, 110): "O1C-0136:C11 direct status20 M247",
        (110, 244): "O1C-0142:C11 direct status20 M247",
        (34, 244): "O1C-0144:C11 direct status20 M247",
    }
    parents: list[dict[str, object]] = []
    required: list[dict[str, object]] = []
    for bits in itertools.product((0, 1), repeat=3):
        flips = tuple(pivot for pivot, bit in zip(PIVOTS, bits, strict=True) if bit)
        clause = corners[flips]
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
        source = known_sources.get(flips)
        if source is None:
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
        else:
            record["proof"] = source
        parents.append(record)
    if len(required) != 1:
        raise ClosureError("cube is not a seven-known/one-missing closure")
    missing = required[0]
    if (
        missing.get("flipped_variables") != [34, 110, 244]
        or missing.get("candidate_key_hex") != MISSING_CANDIDATE_HEX
        or missing.get("clause_sha256") != MISSING_DIRECT_SHA256
    ):
        raise ClosureError("cube missing-parent identity differs")

    finals: list[tuple[int, ...]] = []
    paths: list[dict[str, object]] = []
    for order in itertools.permutations(PIVOTS):
        final, steps = base.resolve_hypercube(corners, PIVOTS, order)
        finals.append(final)
        paths.append(
            {
                "pivot_order": list(order),
                "steps": steps,
                "final_clause_sha256": base.clause_sha256(final),
            }
        )
    final = finals[0]
    if (
        any(item != final for item in finals[1:])
        or len(final) != 244
        or base.clause_sha256(final) != CUBE_FINAL_SHA256
        or base.mask_from_clause(final).hex() != CUBE_FINAL_MASK_HEX
    ):
        raise ClosureError("six-path M244 cube resolution differs")
    coverage = index.project(final)
    if (
        coverage.get("existing_union_keys") != 4608
        or coverage.get("existing_union_ordinals_sha256")
        != CURRENT_UNION_FINGERPRINT
        or coverage.get("marginal_new_keys") != 512
        or coverage.get("projected_union_keys") != 5120
        or coverage.get("projected_union_ordinals_sha256")
        != PROJECTED_UNION_FINGERPRINT
    ):
        raise ClosureError("cube conditional exact-union projection differs")
    return {
        "action_id": "CLOSE_CUBE_P034_P110_P244",
        "category": "one_query_three_pivot_cube_closure",
        "pivots": list(PIVOTS),
        "known_parent_count": 7,
        "total_parent_count": 8,
        "required_new_status20_parent_count": 1,
        "required_new_status20_parents": required,
        "parent_inventory": parents,
        "resolution": {
            "rule": "same-formula complete-corner propositional cube resolution",
            "all_six_pivot_orders_confluent": True,
            "paths": paths,
            "expected_final": {
                "mask_hex": CUBE_FINAL_MASK_HEX,
                "width": 244,
                "free_variables": list(base.free_variables_from_clause(final)),
                "clause_sha256": CUBE_FINAL_SHA256,
                "excluded_subcube_keys": 4096,
            },
        },
        "exact_projected_coverage": coverage,
        "roi_selection": {
            "native_queries_required": 1,
            "conditional_marginal_exact_keys": 512,
            "gain_per_native_query": 512.0,
            "known_direct_parent_fraction": 0.875,
            "closes_all_three_proven_square_faces": True,
            "strictly_deeper_than_one_query_M245_square_completion": True,
            "deterministic_priority": 1,
        },
        "projection_boundary": {
            "conditional_on_missing_parent_returning_exact_status20_M247": True,
            "strict_subset_requires_recomputation": True,
            "unknown_mutates_no_exact_clause_or_gain": True,
            "sat_requires_public_eight_block_verification": True,
            "new_exact_gain_claimed_before_q0": False,
        },
    }


def launch_spec(action: Mapping[str, object]) -> dict[str, object]:
    required = base.require_list(action.get("required_new_status20_parents"), "required parents")
    if len(required) != 1:
        raise ClosureError("launch action is not one-query")
    parent = mapping(required[0], "required parent")
    stdout_path = "research/O1C0146_P034_P110_P244_Q0_20260722_LIVE.jsonl"
    stderr_path = "research/O1C0146_P034_P110_P244_Q0_STDERR_20260722.log"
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
    spec: dict[str, object] = {
        "schema": "o1-256-boundary-compatible-cube-corner-launch-spec-v1",
        "successor_attempt_id": SUCCESSOR_ID,
        "selected_action_id": action["action_id"],
        "launch_authorized_by_preflight": False,
        "executed_by_o1c0145": False,
        "working_directory": str(ROOT),
        "semantic_argv": argv,
        "proposed_stdout_path": stdout_path,
        "proposed_stderr_path": stderr_path,
        "executor_contract": {
            "replace_boundary_placeholder_with_inherited_pipe_fd": True,
            "native_query_limit": 512,
            "scientific_query_count": 1,
            "read_exactly_header_and_q0": True,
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
            "pivots": list(PIVOTS),
            "query_mask_hex": parent["mask_hex"],
            "query_width": parent["width"],
            "expected_status": 20,
            "expected_result_mask_hex": parent["required_result_mask_hex"],
            "expected_result_width": parent["required_result_width"],
            "expected_direct_clause_sha256": parent["clause_sha256"],
            "on_status20_exact_M247": (
                "seal q0, resolve all six orders, enumerate union, ingest semantic gain"
            ),
            "on_status20_strict_subset": "seal parent and recompute exact projection",
            "on_status0": "ingest telemetry only; exact attic unchanged",
            "on_status10": "promote only after public eight-block verification",
        },
    }
    spec["launch_spec_sha256"] = base.sha256_bytes(base.canonical_json(spec))
    return spec


def build_scientific_payload() -> dict[str, object]:
    validate_prior_preflight()
    validate_o1c0144()
    receipts = base.load_receipts()
    _, square_110_244, _ = prior.reconstruct_o1c0142(receipts)
    direct_34_244, square_34_244 = reconstruct_o1c0144_square(receipts)
    state, event = continue_state(receipts)

    index = base.ExactCoverageIndex(
        receipts.anchor_key,
        (
            *receipts.existing_clauses,
            base.ExactClause(
                "SQUARE_P110_P244_M245",
                square_110_244,
                "same_formula_two_pivot_resolution",
                "O1C-0142",
            ),
            base.ExactClause(
                "SQUARE_P034_P244_M245",
                square_34_244,
                "same_formula_two_pivot_resolution",
                "O1C-0144",
            ),
        ),
    )
    attic = index.describe()
    current = mapping(attic.get("current_coverage"), "current coverage")
    if (
        current.get("existing_union_keys") != 4608
        or current.get("existing_union_ordinals_sha256")
        != CURRENT_UNION_FINGERPRINT
    ):
        raise ClosureError("promoted O1C-0144 attic differs")
    action = build_cube_action(receipts, index)
    action["launch_spec"] = launch_spec(action)

    artifacts = {}
    for name, path in {"router": Path(__file__), "tests": TEST_SOURCE, "readme": README_SOURCE}.items():
        if not path.is_file() or path.is_symlink():
            raise ClosureError(f"implementation artifact differs: {path}")
        artifacts[name] = {
            "path": str(path.relative_to(ROOT)),
            "sha256": base.sha256_file(path),
            "bytes": path.stat().st_size,
        }
    return {
        "schema": "o1-256-continual-cube-closure-router-preflight-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": "GO_ONE_QUERY_EXACT_M244_CUBE_CLOSURE",
        "input_receipts": {
            "o1c0143_preflight_sha256": O1C0143_PREFLIGHT_SHA256,
            "o1c0144_q0_result_sha256": O1C0144_RESULT_SHA256,
            "o1c0144_q0_transcript_sha256": O1C0144_TRANSCRIPT_SHA256,
            "o1c0144_actual_direct_clause_sha256": base.clause_sha256(direct_34_244),
            "semantic_event": event.describe(),
        },
        "bounded_state": state.describe(PIVOTS),
        "causal_attic": attic,
        "next_action": action,
        "selection": {
            "deterministic_next_action_id": action["action_id"],
            "reason": (
                "unique one-query 7/8-known direct-parent cube closure; +512 exact keys "
                "and M244 depth after all three M245 square faces are proven"
            ),
        },
        "implementation": artifacts,
        "gates": {
            "sealed_receipts_only": True,
            "o1c0144_status20_exact_M247_reconstructed": True,
            "o1c0144_two_path_M245_reconstructed": True,
            "state_continued_not_restarted": True,
            "state_exactly_10296_bytes_update8": True,
            "state_shape_constant_under_256_more_receipts": True,
            "current_4608_union_exhaustively_reproduced": True,
            "seven_known_one_missing_direct_cube_parents": True,
            "all_six_M244_resolution_orders_confluent": True,
            "conditional_512_gain_exhaustively_enumerated": True,
            "boundary_adapter_query_limit512": True,
        },
        "claim_boundary": {
            "cnf_reads": 0,
            "native_solver_calls": 0,
            "processes_started_stopped_or_signaled": [],
            "target_or_reveal_reads": 0,
            "new_exact_gain_claimed_before_o1c0146": False,
            "recovered_bits": 0,
            "recovered_keys": 0,
            "key_recovery_claimed": False,
            "selection_is_conditional_preflight": True,
        },
    }


def build_preflight() -> dict[str, object]:
    payload = build_scientific_payload()
    return {
        "schema": "o1-256-cube-closure-router-preflight-envelope-v1",
        "attempt_id": ATTEMPT_ID,
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "decision": payload["decision"],
        "classification": payload["classification"],
        "scientific_payload_sha256": base.sha256_bytes(base.canonical_json(payload)),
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
