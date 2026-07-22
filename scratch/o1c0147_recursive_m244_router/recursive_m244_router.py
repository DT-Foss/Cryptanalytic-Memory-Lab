#!/usr/bin/env python3
"""Promote O1C-0146 and route one recursive M244 core-distillation query."""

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
CLOSURE_WORK = ROOT / "scratch" / "o1c0145_cube_closure_router"
for path in (BASE_WORK, CONTINUAL_WORK, CLOSURE_WORK):
    sys.path.insert(0, str(path))
import exact_operator_router as base  # pyright: ignore[reportMissingImports]  # noqa: E402
import continual_exact_router as continual  # pyright: ignore[reportMissingImports]  # noqa: E402
import cube_closure_router as closure  # pyright: ignore[reportMissingImports]  # noqa: E402


ATTEMPT_ID = "O1C-0147"
SUCCESSOR_ID = "O1C-0148"
PIVOTS = (34, 110, 244)
O1C0145_PREFLIGHT = RESEARCH / "O1C0145_CUBE_CLOSURE_ROUTER_PREFLIGHT_20260722.json"
O1C0146_RESULT = RESEARCH / "O1C0146_P034_P110_P244_Q0_RESULT_20260722.json"
O1C0146_TRANSCRIPT = RESEARCH / "O1C0146_P034_P110_P244_Q0_20260722_LIVE.jsonl"
PREFLIGHT_RESULT = RESEARCH / "O1C0147_RECURSIVE_M244_ROUTER_PREFLIGHT_20260722.json"
README_SOURCE = WORK / "README.md"
TEST_SOURCE = WORK / "test_recursive_m244_router.py"

O1C0145_PREFLIGHT_SHA256 = "9d15da6abab41bb3d8e872f6a38454de4183d39010e395f1dfb45cd9954832d9"
O1C0145_STATE_SHA256 = "b7bf7df41c390d774b57ae5f1a12e0ee42b9a4c41c9d2c66f718109224883316"
O1C0145_UNION_FINGERPRINT = "d8f1b4e1c03a70e0fecd13d7507d48da3e60a4ffb3110feb396d1065b4c56cd7"
O1C0146_RESULT_SHA256 = "bdbcf6348a643eaaf871e7aa86ce54dbacfe090f1ae8d831aac26fd1a44243b3"
O1C0146_TRANSCRIPT_SHA256 = "972ca839a0ad921689bf8248ed32536dcc1d1cc5352c90ae4c5ec570664034e0"
O1C0146_DIRECT_SHA256 = "819cebd72d50f3c338a01df10900dfcdbe56a6b8550e40b0f5762cd1767c6ee5"
O1C0146_WALL_MICROSECONDS = 43_961_938
CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
M244_MASK_HEX = "00fffffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
M244_SHA256 = "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047"
CURRENT_UNION_FINGERPRINT = "d6b4b7455067c53ebc210e3328d7e87fb559c32ceee9a3c03d0f8b5efe964ad2"


class RecursiveRouterError(RuntimeError):
    """A sealed input, exact proof, or recursive-query contract differs."""


def mapping(value: object, label: str) -> Mapping[str, object]:
    try:
        return base.require_mapping(value, label)
    except base.RouterError as exc:
        raise RecursiveRouterError(str(exc)) from exc


def sealed_object(path: Path, expected_sha256: str, label: str) -> Mapping[str, object]:
    if not path.is_file() or path.is_symlink() or base.sha256_file(path) != expected_sha256:
        raise RecursiveRouterError(f"{label} seal differs")
    try:
        return base.strict_object(path.read_bytes(), label)
    except base.RouterError as exc:
        raise RecursiveRouterError(str(exc)) from exc


def validate_o1c0145() -> Mapping[str, object]:
    envelope = sealed_object(
        O1C0145_PREFLIGHT, O1C0145_PREFLIGHT_SHA256, "O1C-0145 preflight"
    )
    payload = mapping(envelope.get("scientific_payload"), "O1C-0145 payload")
    state = mapping(payload.get("bounded_state"), "O1C-0145 state")
    attic = mapping(payload.get("causal_attic"), "O1C-0145 attic")
    coverage = mapping(attic.get("current_coverage"), "O1C-0145 coverage")
    action = mapping(payload.get("next_action"), "O1C-0145 action")
    launch = mapping(action.get("launch_spec"), "O1C-0145 launch")
    transaction = mapping(launch.get("q0_transaction"), "O1C-0145 transaction")
    boundary = mapping(payload.get("claim_boundary"), "O1C-0145 boundary")
    if (
        envelope.get("decision") != "GO"
        or payload.get("attempt_id") != "O1C-0145"
        or state.get("serialized_bytes") != 10_296
        or state.get("update_count") != 8
        or state.get("sha256") != O1C0145_STATE_SHA256
        or coverage.get("existing_union_keys") != 4608
        or coverage.get("existing_union_ordinals_sha256")
        != O1C0145_UNION_FINGERPRINT
        or action.get("action_id") != "CLOSE_CUBE_P034_P110_P244"
        or launch.get("successor_attempt_id") != "O1C-0146"
        or transaction.get("expected_direct_clause_sha256")
        != O1C0146_DIRECT_SHA256
        or boundary.get("native_solver_calls") != 0
        or boundary.get("target_or_reveal_reads") != 0
    ):
        raise RecursiveRouterError("O1C-0145 continuation contract differs")
    return envelope


def validate_o1c0146() -> Mapping[str, object]:
    if (
        not O1C0146_TRANSCRIPT.is_file()
        or O1C0146_TRANSCRIPT.is_symlink()
        or base.sha256_file(O1C0146_TRANSCRIPT) != O1C0146_TRANSCRIPT_SHA256
    ):
        raise RecursiveRouterError("O1C-0146 transcript seal differs")
    result = sealed_object(O1C0146_RESULT, O1C0146_RESULT_SHA256, "O1C-0146 result")
    query = mapping(result.get("query"), "O1C-0146 query")
    execution = mapping(result.get("execution"), "O1C-0146 execution")
    artifacts = mapping(result.get("artifacts"), "O1C-0146 artifacts")
    claim = mapping(result.get("claim_boundary"), "O1C-0146 claim")
    selection = mapping(result.get("selection"), "O1C-0146 selection")
    if (
        result.get("schema") != "o1c0146-exact-q0-boundary-execution-result-v1"
        or result.get("attempt_id") != "O1C-0146"
        or result.get("status") != 20
        or result.get("exact_expected_parent") is not True
        or query.get("status") != 20
        or query.get("query_ordinal") != 0
        or query.get("query_width") != 247
        or query.get("result_core_width") != 247
        or query.get("query_mask_hex") != base.COMMON_MASK_HEX
        or query.get("result_core_mask_hex") != base.COMMON_MASK_HEX
        or query.get("wall_microseconds") != O1C0146_WALL_MICROSECONDS
        or execution.get("query_count_executed") != 1
        or execution.get("query_one_started") is not False
        or execution.get("native_return_code") != -15
        or artifacts.get("preflight_sha256") != O1C0145_PREFLIGHT_SHA256
        or artifacts.get("transcript_sha256") != O1C0146_TRANSCRIPT_SHA256
        or artifacts.get("direct_clause_sha256") != O1C0146_DIRECT_SHA256
        or claim.get("conditional_plus_512_promotable") is not True
        or claim.get("new_exact_gain_claimed") is not False
        or claim.get("target_or_reveal_consumed") is not False
        or selection.get("source_attempt_id") != "O1C-0145"
        or selection.get("action_id") != "CLOSE_CUBE_P034_P110_P244"
    ):
        raise RecursiveRouterError("O1C-0146 exact q0 contract differs")
    return result


def reconstruct_cube(
    receipts: base.ReceiptSet,
) -> tuple[tuple[int, ...], tuple[int, ...], list[dict[str, object]]]:
    corners = closure.corners_for(receipts.anchor_key, receipts.common_mask, PIVOTS)
    direct = corners[PIVOTS]
    if (
        base.flip_key(receipts.anchor_key, *PIVOTS).hex() != CANDIDATE_HEX
        or base.clause_sha256(direct) != O1C0146_DIRECT_SHA256
    ):
        raise RecursiveRouterError("O1C-0146 direct C111 reconstruction differs")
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
        or base.clause_sha256(final) != M244_SHA256
        or base.mask_from_clause(final).hex() != M244_MASK_HEX
        or base.clause_from_mask(bytes.fromhex(CANDIDATE_HEX), bytes.fromhex(M244_MASK_HEX))
        != final
    ):
        raise RecursiveRouterError("six-path semantic M244 reconstruction differs")
    return direct, final, paths


def continue_state(
    receipts: base.ReceiptSet,
) -> tuple[base.BoundedOperatorState, base.ReceiptEvent]:
    state, _ = closure.continue_state(receipts)
    if base.sha256_bytes(state.to_bytes()) != O1C0145_STATE_SHA256:
        raise RecursiveRouterError("reconstructed O1C-0145 state differs")
    event = base.ReceiptEvent(
        event_id="CUBE_P034_P110_P244_M244",
        family="three_pivot_cube",
        variables=PIVOTS,
        exact_incremental_keys=512,
        wall_microseconds=O1C0146_WALL_MICROSECONDS,
        clause_sha256=M244_SHA256,
        proof_reuse=3.0,
    )
    state.ingest(event)
    if len(state.to_bytes()) != 10_296 or state.update_count != 9:
        raise RecursiveRouterError("continued state is not 10,296 bytes/update 9")
    probe = base.BoundedOperatorState.from_bytes(state.to_bytes())
    for _ in range(256):
        probe.ingest(event)
    if len(probe.to_bytes()) != 10_296:
        raise RecursiveRouterError("state shape grew with stream length")
    return state, event


def launch_spec() -> dict[str, object]:
    stdout_path = "research/O1C0148_RECURSIVE_M244_Q0_20260722_LIVE.jsonl"
    stderr_path = "research/O1C0148_RECURSIVE_M244_Q0_STDERR_20260722.log"
    argv = [
        base.NATIVE,
        "--cnf",
        base.CNF,
        "--candidate-hex",
        CANDIDATE_HEX,
        "--initial-mask-hex",
        M244_MASK_HEX,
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
        "schema": "o1-256-boundary-compatible-recursive-core-launch-spec-v1",
        "successor_attempt_id": SUCCESSOR_ID,
        "selected_action_id": "RECURSIVE_DISTILL_M244",
        "launch_authorized_by_preflight": False,
        "executed_by_o1c0147": False,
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
            "candidate_key_hex": CANDIDATE_HEX,
            "query_mask_hex": M244_MASK_HEX,
            "query_width": 244,
            "query_clause_sha256": M244_SHA256,
            "expected_outcomes": {
                "status20_strict_subset": {
                    "condition": "result_core_width < 244 and result mask is a strict subset",
                    "classification": "new direct same-formula exact core",
                    "raw_excluded_keys": "2^(256-result_core_width)",
                    "minimum_raw_subcube_keys": 8192,
                    "union_action": "enumerate exact marginal before promotion",
                },
                "status20_same_M244": {
                    "condition": "result_core_mask equals query mask and width equals 244",
                    "classification": "exact confirmation; zero new union",
                    "next": "continue persistent deletion from the confirmed core",
                },
                "status0": {
                    "classification": "telemetry only",
                    "next": "pivot to clause injection or persistent proof reuse",
                },
                "status10": {
                    "classification": "contradicts sealed M244 unless implementation bug",
                    "next": "require exact public eight-block verification before any claim",
                },
            },
        },
    }
    spec["launch_spec_sha256"] = base.sha256_bytes(base.canonical_json(spec))
    return spec


def build_scientific_payload() -> dict[str, object]:
    validate_o1c0145()
    validate_o1c0146()
    receipts = base.load_receipts()
    _, square_110_244, _ = continual.reconstruct_o1c0142(receipts)
    _, square_34_244 = closure.reconstruct_o1c0144_square(receipts)
    direct, cube, paths = reconstruct_cube(receipts)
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
            base.ExactClause(
                "CUBE_P034_P110_P244_M244",
                cube,
                "same_formula_three_pivot_resolution",
                "O1C-0146",
            ),
        ),
    )
    attic = index.describe()
    current = mapping(attic.get("current_coverage"), "current coverage")
    if (
        current.get("existing_union_keys") != 5120
        or current.get("existing_union_ordinals_sha256")
        != CURRENT_UNION_FINGERPRINT
    ):
        raise RecursiveRouterError("promoted M244 exact attic differs")

    action = {
        "action_id": "RECURSIVE_DISTILL_M244",
        "category": "one_query_recursive_exact_core_distillation",
        "candidate_key_hex": CANDIDATE_HEX,
        "initial_mask_hex": M244_MASK_HEX,
        "initial_width": 244,
        "proven_clause_sha256": M244_SHA256,
        "launch_spec": launch_spec(),
        "roi_comparison": {
            "recursive_distillation": {
                "native_calls": 1,
                "strict_subset_upside": (
                    "one removed assumption doubles the raw exact subcube from 4096 to 8192"
                ),
                "same_core_floor": "exact confirmation plus persistent-deletion continuation",
                "learns_from_status0": True,
            },
            "next_lattice_square": {
                "native_calls": 1,
                "fixed_conditional_marginal_keys": 512,
                "final_width": 245,
            },
            "deterministic_choice": "RECURSIVE_DISTILL_M244",
            "reason": (
                "same one-call cost, already-proven direct assumption, unbounded strict-subset "
                "upside, and no need to spend the call merely filling another lattice face"
            ),
        },
    }
    artifacts = {}
    for name, path in {"router": Path(__file__), "tests": TEST_SOURCE, "readme": README_SOURCE}.items():
        if not path.is_file() or path.is_symlink():
            raise RecursiveRouterError(f"implementation artifact differs: {path}")
        artifacts[name] = {
            "path": str(path.relative_to(ROOT)),
            "sha256": base.sha256_file(path),
            "bytes": path.stat().st_size,
        }
    return {
        "schema": "o1-256-recursive-m244-router-preflight-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": "GO_RECURSIVE_EXACT_M244_DISTILLATION",
        "input_receipts": {
            "o1c0145_preflight_sha256": O1C0145_PREFLIGHT_SHA256,
            "o1c0146_q0_result_sha256": O1C0146_RESULT_SHA256,
            "o1c0146_q0_transcript_sha256": O1C0146_TRANSCRIPT_SHA256,
            "o1c0146_actual_direct_clause_sha256": base.clause_sha256(direct),
            "semantic_event": event.describe(),
        },
        "cube_proof": {
            "all_six_paths_byte_identical": True,
            "paths": paths,
            "final_mask_hex": M244_MASK_HEX,
            "final_clause_sha256": M244_SHA256,
            "final_width": 244,
        },
        "bounded_state": state.describe(PIVOTS),
        "causal_attic": attic,
        "next_action": action,
        "implementation": artifacts,
        "gates": {
            "sealed_receipts_only": True,
            "o1c0146_status20_exact_M247_reconstructed": True,
            "all_six_M244_paths_reconstructed": True,
            "state_continued_update8_to_update9": True,
            "state_exactly_10296_bytes": True,
            "state_shape_constant_under_256_more_receipts": True,
            "current_5120_union_exhaustively_reproduced": True,
            "recursive_query_uses_proven_M244_assumption": True,
            "boundary_adapter_query_limit512": True,
            "no_lattice_fill_selected": True,
        },
        "claim_boundary": {
            "cnf_reads": 0,
            "native_solver_calls": 0,
            "processes_started_stopped_or_signaled": [],
            "target_or_reveal_reads": 0,
            "new_exact_gain_claimed_before_o1c0148": False,
            "recovered_bits": 0,
            "recovered_keys": 0,
            "key_recovery_claimed": False,
            "selection_is_preflight": True,
        },
    }


def build_preflight() -> dict[str, object]:
    payload = build_scientific_payload()
    return {
        "schema": "o1-256-recursive-m244-router-preflight-envelope-v1",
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
