#!/usr/bin/env python3
"""Route the first genuinely narrower persistent-M244 deletion query."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
WORK = Path(__file__).resolve().parent
RESEARCH = ROOT / "research"
for dependency in (
    "o1c0140_exact_operator_router",
    "o1c0143_continual_exact_router",
    "o1c0145_cube_closure_router",
    "o1c0147_recursive_m244_router",
    "o1c0149_persistent_m244_reuse",
):
    sys.path.insert(0, str(ROOT / "scratch" / dependency))
import exact_operator_router as base  # pyright: ignore[reportMissingImports]  # noqa: E402
import persistent_m244_reuse_preflight as prior  # pyright: ignore[reportMissingImports]  # noqa: E402


ATTEMPT_ID = "O1C-0151"
SUCCESSOR_ID = "O1C-0152"
PIVOTS = (34, 110, 244)
PREFLIGHT_RESULT = (
    RESEARCH / "O1C0151_PERSISTENT_M244_DELETION_PREFLIGHT_20260722.json"
)
O1C0149_PREFLIGHT = (
    RESEARCH / "O1C0149_PERSISTENT_M244_REUSE_PREFLIGHT_20260722.json"
)
O1C0150_RESULT = (
    RESEARCH / "O1C0150_PERSISTENT_M244_REUSE_Q0_RESULT_20260722.json"
)
O1C0150_TRANSCRIPT = (
    RESEARCH / "O1C0150_PERSISTENT_M244_REUSE_Q0_20260722_LIVE.jsonl"
)
REUSED_SOURCE = (
    ROOT / "scratch/o1c0149_persistent_m244_reuse/persistent_m244_clause_reuse.cpp"
)
REUSED_BINARY = (
    ROOT / "scratch/o1c0149_persistent_m244_reuse/persistent-m244-clause-reuse"
)
FROZEN_ORDER = WORK / "selector_order_gen887.txt"
FROZEN_METADATA = WORK / "selector_metadata_gen887.json"
EXECUTOR_SOURCE = WORK / "execute_o1c0152_q1.py"
TEST_SOURCE = WORK / "test_persistent_m244_deletion.py"
README_SOURCE = WORK / "README.md"

O1C0149_PREFLIGHT_SHA256 = (
    "33eec814624b0123320ab36deea5ea5656137e634c11523919b2f427cf157134"
)
O1C0149_STATE_SHA256 = (
    "4fc9a523aad4baac9ed043ca213fd6fc3f7e1b3afd6f4d0efeb80bdd25479cee"
)
O1C0150_RESULT_SHA256 = (
    "73529437e2a77ae9a1f15638e8e6589f923dece2e5ca3295463d6b24590892c6"
)
O1C0150_TRANSCRIPT_SHA256 = (
    "f09d49df88380d0a8dc02fdf5793ce9cfbd9316b9e963d208f42ec3923b40cd5"
)
REUSED_SOURCE_SHA256 = (
    "aa914033411420a2433ab8ed41936bfa74809e58bc566a2c20dbeb0575ea933b"
)
REUSED_BINARY_SHA256 = (
    "47ad805471f8d6fe5d69675094fb1278ee19a50096ef9978bbf20a3d6108b97c"
)
FROZEN_ORDER_SHA256 = (
    "4b00411e87340a8b227d7b8bab8ef2d3b0873d7c59820eca97f3fa15339b89b1"
)
FROZEN_METADATA_SHA256 = (
    "5214ed1b19b8f87f24888ed975371d1095731acfddb32c4154aa596400d5de40"
)
FEED_ORDER_SHA256 = (
    "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"
)
FROZEN_GENERATION = 887
Q0_SELECTOR_GENERATION = 871
Q0_SELECTOR_ORDER_SHA256 = (
    "9d1165805d5704946129ade2c25f1c7580970d0c49a1282f2fb78620b14b6371"
)
M244_MASK_HEX = prior.M244_MASK_HEX
M244_SHA256 = prior.M244_SHA256
CANDIDATE_HEX = prior.CANDIDATE_HEX
CURRENT_UNION_FINGERPRINT = prior.CURRENT_UNION_FINGERPRINT
Q1_BLOCK_SIZE = 128
Q1_DROP_MASK_HEX = (
    "00fb7ff9bdffffc36d259108d200a400bc80074080010c00b0dc4ffffffff72f"
)
Q1_QUERY_MASK_HEX = (
    "000480064000003c92da6ef72ddf5bff437ff8bf7ffef3ff4f23b00000000050"
)
Q1_QUERY_CLAUSE_SHA256 = (
    "199d949fc9ddfbd39d97b739a51317551a64cc4f0e427a8884b2e5c15c029e1d"
)
Q1_DROP_LIST_SHA256 = (
    "e988c16fc93eef1f7625323951373489e53bca16b38b04ae54ab70d23e421921"
)
Q1_QUERY_WIDTH = 116
O1C0148_METRICS = {
    "conflicts": 4_099,
    "decisions": 12_470,
    "propagations": 311_137_379,
    "wall_microseconds": 115_967_392,
}
O1C0150_METRICS = {
    "conflicts": 0,
    "decisions": 0,
    "propagations": 19_651,
    "wall_microseconds": 14_360,
}


class PreflightError(RuntimeError):
    """A receipt, state, exact-coverage, selector, or launch seal differs."""


def mapping(value: object, label: str) -> Mapping[str, object]:
    try:
        return base.require_mapping(value, label)
    except base.RouterError as exc:
        raise PreflightError(str(exc)) from exc


def sealed_object(path: Path, expected_sha256: str, label: str) -> Mapping[str, object]:
    if not path.is_file() or path.is_symlink():
        raise PreflightError(f"{label} path differs")
    if base.sha256_file(path) != expected_sha256:
        raise PreflightError(f"{label} seal differs")
    try:
        return base.strict_object(path.read_bytes(), label)
    except base.RouterError as exc:
        raise PreflightError(str(exc)) from exc


def validate_receipts() -> tuple[Mapping[str, object], Mapping[str, object]]:
    preflight = sealed_object(
        O1C0149_PREFLIGHT, O1C0149_PREFLIGHT_SHA256, "O1C-0149 preflight"
    )
    payload = mapping(preflight.get("scientific_payload"), "O1C-0149 payload")
    state = mapping(payload.get("bounded_state"), "O1C-0149 state")
    attic = mapping(payload.get("causal_attic"), "O1C-0149 attic")
    coverage = mapping(attic.get("current_coverage"), "O1C-0149 coverage")
    action = mapping(payload.get("next_action"), "O1C-0149 action")
    if (
        preflight.get("decision") != "GO"
        or state.get("serialized_bytes") != 10_296
        or state.get("update_count") != 10
        or state.get("sha256") != O1C0149_STATE_SHA256
        or coverage.get("existing_union_keys") != 5120
        or coverage.get("existing_union_ordinals_sha256")
        != CURRENT_UNION_FINGERPRINT
        or action.get("action_id") != "PERSISTENT_REUSE_INJECT_M244"
    ):
        raise PreflightError("O1C-0149 continuation contract differs")

    result = sealed_object(O1C0150_RESULT, O1C0150_RESULT_SHA256, "O1C-0150 result")
    query = mapping(result.get("query"), "O1C-0150 query")
    execution = mapping(result.get("execution"), "O1C-0150 execution")
    artifacts = mapping(result.get("artifacts"), "O1C-0150 artifacts")
    claim = mapping(result.get("claim_boundary"), "O1C-0150 claim")
    if (
        result.get("schema") != "o1c0150-persistent-m244-reuse-q0-result-v1"
        or result.get("attempt_id") != "O1C-0150"
        or result.get("status") != 20
        or result.get("same_m244_confirmed") is not True
        or result.get("strict_subset_promotable") is not False
        or query.get("query_ordinal") != 0
        or query.get("phase") != "core_feed"
        or query.get("status") != 20
        or query.get("query_mask_hex") != M244_MASK_HEX
        or query.get("query_width") != 244
        or query.get("result_core_mask_hex") != M244_MASK_HEX
        or query.get("result_core_width") != 244
        or query.get("accepted") is not False
        or query.get("scheduler_generation") != Q0_SELECTOR_GENERATION
        or query.get("scheduler_order_sha256") != Q0_SELECTOR_ORDER_SHA256
        or query.get("delta_conflicts") != O1C0150_METRICS["conflicts"]
        or query.get("delta_decisions") != O1C0150_METRICS["decisions"]
        or query.get("delta_propagations") != O1C0150_METRICS["propagations"]
        or query.get("wall_microseconds") != O1C0150_METRICS["wall_microseconds"]
        or execution.get("query_count_executed") != 1
        or execution.get("query_one_started") is not False
        or artifacts.get("preflight_sha256") != O1C0149_PREFLIGHT_SHA256
        or artifacts.get("binary_sha256") != REUSED_BINARY_SHA256
        or artifacts.get("transcript_sha256") != O1C0150_TRANSCRIPT_SHA256
        or artifacts.get("injected_clause_sha256") != M244_SHA256
        or artifacts.get("result_direct_clause_sha256") != M244_SHA256
        or claim.get("new_exact_gain_claimed") is not False
        or claim.get("proof_work_reduction_measured") is not True
        or claim.get("target_or_reveal_consumed") is not False
    ):
        raise PreflightError("O1C-0150 exact proof-reuse receipt differs")
    if (
        not O1C0150_TRANSCRIPT.is_file()
        or O1C0150_TRANSCRIPT.is_symlink()
        or base.sha256_file(O1C0150_TRANSCRIPT) != O1C0150_TRANSCRIPT_SHA256
    ):
        raise PreflightError("O1C-0150 transcript seal differs")
    lines = O1C0150_TRANSCRIPT.read_bytes().splitlines()
    if len(lines) != 2:
        raise PreflightError("O1C-0150 boundary transcript length differs")
    try:
        transcript_query = base.strict_object(lines[1], "O1C-0150 transcript q0")
    except base.RouterError as exc:
        raise PreflightError(str(exc)) from exc
    if transcript_query != query:
        raise PreflightError("O1C-0150 transcript/result query differs")
    return preflight, result


def validate_reused_native() -> dict[str, object]:
    if (
        base.sha256_file(REUSED_SOURCE) != REUSED_SOURCE_SHA256
        or base.sha256_file(REUSED_BINARY) != REUSED_BINARY_SHA256
    ):
        raise PreflightError("O1C-0149 native source/binary seal differs")
    source = REUSED_SOURCE.read_text(encoding="utf-8")
    if (
        "add(literal)" not in source
        or "add(0)" not in source
        or "#define Solver O1C0149InjectingSolver" not in source
        or "o1c0132_embedded_main" not in source
    ):
        raise PreflightError("same-solver native injection audit differs")
    return {
        "new_native_code_required": False,
        "reused_source_sha256": REUSED_SOURCE_SHA256,
        "reused_binary_sha256": REUSED_BINARY_SHA256,
        "same_solver_instance": True,
        "q0_then_q1_boundary_handshake_already_exposed": True,
    }


def _mask_from_variables(variables: Sequence[int]) -> bytes:
    result = bytearray(32)
    for variable in variables:
        if variable not in range(1, 257):
            raise PreflightError("selector variable is outside 1..256")
        bit = variable - 1
        result[bit // 8] |= 1 << (bit % 8)
    return bytes(result)


def derive_q1_semantics() -> dict[str, object]:
    if (
        not FROZEN_ORDER.is_file()
        or FROZEN_ORDER.is_symlink()
        or base.sha256_file(FROZEN_ORDER) != FROZEN_ORDER_SHA256
        or not FROZEN_METADATA.is_file()
        or FROZEN_METADATA.is_symlink()
        or base.sha256_file(FROZEN_METADATA) != FROZEN_METADATA_SHA256
    ):
        raise PreflightError("frozen selector pair seal differs")
    try:
        order = [int(line) for line in FROZEN_ORDER.read_text("ascii").splitlines()]
    except ValueError as exc:
        raise PreflightError("frozen selector order differs") from exc
    if len(order) != 256 or set(order) != set(range(1, 257)):
        raise PreflightError("frozen selector permutation differs")
    metadata = sealed_object(
        FROZEN_METADATA, FROZEN_METADATA_SHA256, "frozen selector metadata"
    )
    if (
        metadata.get("schema") != "o1-256-living-core-selector-order-v1"
        or metadata.get("generation") != FROZEN_GENERATION
        or metadata.get("order_sha256") != FROZEN_ORDER_SHA256
    ):
        raise PreflightError("frozen selector metadata contract differs")

    active_mask = bytes.fromhex(M244_MASK_HEX)
    active = {
        variable
        for variable in range(1, 257)
        if active_mask[(variable - 1) // 8] & (1 << ((variable - 1) % 8))
    }
    drop = [variable for variable in order if variable in active][:Q1_BLOCK_SIZE]
    drop_mask = _mask_from_variables(drop)
    query_mask = bytes(
        left & ~right for left, right in zip(active_mask, drop_mask, strict=True)
    )
    if (
        len(active) != 244
        or len(drop) != Q1_BLOCK_SIZE
        or drop_mask.hex() != Q1_DROP_MASK_HEX
        or query_mask.hex() != Q1_QUERY_MASK_HEX
        or sum(byte.bit_count() for byte in query_mask) != Q1_QUERY_WIDTH
        or base.sha256_bytes(base.canonical_json(drop)) != Q1_DROP_LIST_SHA256
        or base.clause_sha256(
            base.clause_from_mask(bytes.fromhex(CANDIDATE_HEX), query_mask)
        )
        != Q1_QUERY_CLAUSE_SHA256
    ):
        raise PreflightError("derived q1 drop/query semantics differ")
    return {
        "selector_generation": FROZEN_GENERATION,
        "selector_order_sha256": FROZEN_ORDER_SHA256,
        "block_size": Q1_BLOCK_SIZE,
        "attempted_drop_variables": drop,
        "attempted_drop_variables_sha256": Q1_DROP_LIST_SHA256,
        "attempted_drop_mask_hex": Q1_DROP_MASK_HEX,
        "attempted_drop_width": Q1_BLOCK_SIZE,
        "query_mask_hex": Q1_QUERY_MASK_HEX,
        "query_width": Q1_QUERY_WIDTH,
        "conditional_query_clause_sha256": Q1_QUERY_CLAUSE_SHA256,
    }


def measured_reward() -> dict[str, object]:
    dimensions: dict[str, dict[str, float | int]] = {}
    reductions: list[float] = []
    for name, baseline in O1C0148_METRICS.items():
        injected = O1C0150_METRICS[name]
        reduction = 1.0 - injected / baseline
        reductions.append(reduction)
        dimensions[name] = {
            "o1c0148": baseline,
            "o1c0150": injected,
            "ratio_o1c0150_over_o1c0148": injected / baseline,
            "reduction_fraction": reduction,
        }
    return {
        "schema": "o1c0150-measured-proof-reuse-reward-v1",
        "dimensions": dimensions,
        "mean_reduction_fraction": sum(reductions) / len(reductions),
        "conflicts_eliminated": O1C0148_METRICS["conflicts"],
        "decisions_eliminated": O1C0148_METRICS["decisions"],
        "same_M244_reactivated": True,
        "exact_incremental_keys": 0,
    }


def continue_state(
    receipts: base.ReceiptSet,
) -> tuple[base.BoundedOperatorState, base.ReceiptEvent, dict[str, float]]:
    state, _, _ = prior.continue_state(receipts)
    if base.sha256_bytes(state.to_bytes()) != O1C0149_STATE_SHA256:
        raise PreflightError("reconstructed update-10 state differs")
    before = {
        "coordinate_affinity": state.coordinate_affinity(PIVOTS),
        "polyphase_affinity": state.polyphase_affinity(PIVOTS),
    }
    event = base.ReceiptEvent(
        event_id="PERSISTENT_M244_REUSE_STATUS20",
        family="persistent_exact_proof_reuse",
        variables=PIVOTS,
        exact_incremental_keys=0,
        wall_microseconds=O1C0150_METRICS["wall_microseconds"],
        clause_sha256=M244_SHA256,
        proof_reuse=3.0,
    )
    state.ingest(event)
    if len(state.to_bytes()) != 10_296 or state.update_count != 11:
        raise PreflightError("proof-reuse state is not 10,296 bytes/update 11")
    after = {
        "coordinate_affinity": state.coordinate_affinity(PIVOTS),
        "polyphase_affinity": state.polyphase_affinity(PIVOTS),
    }
    if after["coordinate_affinity"] <= before["coordinate_affinity"]:
        raise PreflightError("measured proof reuse did not reward coordinate state")
    return state, event, {f"before_{key}": value for key, value in before.items()} | {
        f"after_{key}": value for key, value in after.items()
    }


def reconstruct_attic(receipts: base.ReceiptSet) -> base.ExactCoverageIndex:
    index = prior.reconstruct_attic(receipts)
    current = index.project()
    if (
        current.get("existing_union_keys") != 5120
        or current.get("existing_union_ordinals_sha256")
        != CURRENT_UNION_FINGERPRINT
    ):
        raise PreflightError("exact 5,120-key attic differs")
    return index


def exact_gain_against_attic(
    core_mask_hex: str, index: base.ExactCoverageIndex | None = None
) -> dict[str, object]:
    try:
        core_mask = bytes.fromhex(core_mask_hex)
    except ValueError as exc:
        raise PreflightError("status-20 core mask is malformed") from exc
    if len(core_mask) != 32:
        raise PreflightError("status-20 core mask length differs")
    width = sum(byte.bit_count() for byte in core_mask)
    if not width:
        raise PreflightError("status-20 core mask is empty")
    receipts = base.load_receipts()
    exact_index = reconstruct_attic(receipts) if index is None else index
    clauses = [item.clause for item in exact_index.clauses]
    universe = sorted(
        {
            variable
            for clause in clauses
            for variable in base.free_variables_from_clause(clause)
        }
    )
    old_keys: set[bytes] = set()
    for ordinal in range(1 << len(universe)):
        assignment = bytearray(receipts.anchor_key)
        for bit_index, variable in enumerate(universe):
            bit = variable - 1
            if (ordinal >> bit_index) & 1:
                assignment[bit // 8] |= 1 << (bit % 8)
            else:
                assignment[bit // 8] &= ~(1 << (bit % 8))
        encoded = bytes(assignment)
        if any(base.falsifies(clause, encoded) for clause in clauses):
            old_keys.add(encoded)
    if len(old_keys) != 5120:
        raise PreflightError("enumerated exact attic differs")
    new_clause = base.clause_from_mask(bytes.fromhex(CANDIDATE_HEX), core_mask)
    overlap = sum(base.falsifies(new_clause, key) for key in old_keys)
    projected = 1 << (256 - width)
    marginal = projected - overlap
    if marginal < 0:
        raise PreflightError("exact marginal gain is negative")
    return {
        "method": (
            "closed-form status20 subcube cardinality minus complete enumeration "
            "of the sealed 5120-key attic"
        ),
        "core_mask_hex": core_mask_hex,
        "core_width": width,
        "direct_clause_sha256": base.clause_sha256(new_clause),
        "projected_clause_keys": projected,
        "existing_union_keys": len(old_keys),
        "intersection_keys": overlap,
        "marginal_new_keys": marginal,
        "projected_union_keys": len(old_keys) + marginal,
        "existing_coordinate_universe": universe,
        "existing_assignments_enumerated": 1 << len(universe),
    }


def build_launch_spec(q1: Mapping[str, object]) -> dict[str, object]:
    semantic_argv = [
        str(REUSED_BINARY.relative_to(ROOT)),
        "--cnf",
        base.CNF,
        "--candidate-hex",
        CANDIDATE_HEX,
        "--initial-mask-hex",
        M244_MASK_HEX,
        "--inject-proven-clause-sha256",
        M244_SHA256,
        "--feed-order",
        base.FEED_ORDER,
        "--live-order",
        str(FROZEN_ORDER.relative_to(ROOT)),
        "--order-metadata",
        str(FROZEN_METADATA.relative_to(ROOT)),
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
        "schema": "o1-256-persistent-m244-first-deletion-launch-v1",
        "successor_attempt_id": SUCCESSOR_ID,
        "selected_action_id": "PERSISTENT_M244_FIRST_128_DELETION",
        "launch_authorized_by_preflight": False,
        "executed_by_o1c0151": False,
        "working_directory": str(ROOT),
        "semantic_argv": semantic_argv,
        "executor_path": str(EXECUTOR_SOURCE.relative_to(ROOT)),
        "executor_sha256": base.sha256_file(EXECUTOR_SOURCE),
        "proposed_stdout_path": (
            "research/O1C0152_PERSISTENT_M244_DELETION_Q1_20260722_LIVE.jsonl"
        ),
        "proposed_stderr_path": (
            "research/O1C0152_PERSISTENT_M244_DELETION_Q1_STDERR_20260722.log"
        ),
        "executor_contract": {
            "native_query_limit": 512,
            "scientific_query_count": 2,
            "q0_role": "reactivate injected exact M244 in the persistent solver",
            "q0_required_status": 20,
            "q0_required_result": "same M244",
            "boundary_commands_written": 1,
            "boundary_command": "c",
            "q1_role": "first genuinely narrower learned-order deletion",
            "q1_semantics": dict(q1),
            "terminate_only_after_q1_emit_blocks_at_safe_boundary": True,
            "query_two_started": False,
        },
        "resource_contract": {
            "cpu_threads": 1,
            "gpu_or_mps": False,
            "conservative_additional_ram_bytes": 1 << 30,
            "scientific_wall_timeout_seconds": None,
            "native_conflict_limit_per_query": 4096,
        },
        "prelaunch_seals_to_verify": {
            "reused_binary_sha256": REUSED_BINARY_SHA256,
            "reused_source_sha256": REUSED_SOURCE_SHA256,
            "cnf_sha256": base.CNF_SHA256,
            "feed_order_sha256": FEED_ORDER_SHA256,
            "injected_clause_sha256": M244_SHA256,
            "frozen_order_sha256": FROZEN_ORDER_SHA256,
            "frozen_metadata_sha256": FROZEN_METADATA_SHA256,
        },
        "q1_outcomes": {
            "status20": (
                "accept an exact core subset of the width-116 query, necessarily a "
                "strict subset of active M244, and compute exact marginal union gain "
                "against the 5120-key attic"
            ),
            "status0": (
                "preserve M244 unchanged and ingest conflicts/decisions/propagations/"
                "wall telemetry"
            ),
            "status10": (
                "verify the returned key against the public eight-block ChaCha20 "
                "relation before any recovery claim"
            ),
        },
    }
    spec["launch_spec_sha256"] = base.sha256_bytes(base.canonical_json(spec))
    return spec


def build_scientific_payload() -> dict[str, object]:
    validate_receipts()
    native_audit = validate_reused_native()
    q1 = derive_q1_semantics()
    receipts = base.load_receipts()
    state, event, state_condition = continue_state(receipts)
    index = reconstruct_attic(receipts)
    attic = index.describe()
    conditional_projection = exact_gain_against_attic(Q1_QUERY_MASK_HEX, index)
    reward = measured_reward()
    launch = build_launch_spec(q1)
    action: dict[str, object] = {
        "action_id": "PERSISTENT_M244_FIRST_128_DELETION",
        "category": "state_conditioned_persistent_exact_deletion",
        "candidate_key_hex": CANDIDATE_HEX,
        "initial_mask_hex": M244_MASK_HEX,
        "initial_width": 244,
        "injected_clause_sha256": M244_SHA256,
        "state_condition": {
            **state_condition,
            "trigger_event_id": event.event_id,
            "trigger_status": 20,
            "trigger_same_M244": True,
            "measured_reward": reward,
        },
        "q1_semantics": q1,
        "conditional_status20_projection": conditional_projection,
        "roi_reason": (
            "O1C-0150 eliminated all conflicts and decisions while reactivating the "
            "same exact M244; another q0-only call has zero gain, whereas the already "
            "available same-instance q1 tests a 128-variable deletion and preserves "
            "exact status20, telemetry status0, and publicly verified SAT upside"
        ),
        "launch_spec": launch,
    }
    action["action_sha256"] = base.sha256_bytes(base.canonical_json(action))

    paths = {
        "preflight": Path(__file__),
        "executor": EXECUTOR_SOURCE,
        "tests": TEST_SOURCE,
        "readme": README_SOURCE,
        "frozen_order": FROZEN_ORDER,
        "frozen_metadata": FROZEN_METADATA,
    }
    implementation: dict[str, object] = {}
    for name, path in paths.items():
        if not path.is_file() or path.is_symlink():
            raise PreflightError(f"implementation artifact differs: {path}")
        implementation[name] = {
            "path": str(path.relative_to(ROOT)),
            "sha256": base.sha256_file(path),
            "bytes": path.stat().st_size,
        }
    implementation["reused_native_source"] = {
        "path": str(REUSED_SOURCE.relative_to(ROOT)),
        "sha256": REUSED_SOURCE_SHA256,
        "bytes": REUSED_SOURCE.stat().st_size,
    }
    implementation["reused_native_binary"] = {
        "path": str(REUSED_BINARY.relative_to(ROOT)),
        "sha256": REUSED_BINARY_SHA256,
        "bytes": REUSED_BINARY.stat().st_size,
    }
    return {
        "schema": "o1-256-persistent-m244-first-deletion-preflight-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": "GO_PERSISTENT_M244_FIRST_NARROWER_Q1",
        "input_receipts": {
            "o1c0149_preflight_sha256": O1C0149_PREFLIGHT_SHA256,
            "o1c0150_result_sha256": O1C0150_RESULT_SHA256,
            "o1c0150_transcript_sha256": O1C0150_TRANSCRIPT_SHA256,
            "proof_reuse_semantic_event": event.describe(),
            "measured_reward": reward,
        },
        "native_api_audit": native_audit,
        "bounded_state": state.describe(PIVOTS),
        "causal_attic": attic,
        "next_action": action,
        "implementation": implementation,
        "gates": {
            "o1c0150_status20_same_M244_consumed": True,
            "measured_reward_consumed_into_bounded_state": True,
            "state_update11_exactly_10296_bytes": True,
            "exact_attic_remains_5120": True,
            "no_second_same_mask_q0_only_action": True,
            "actual_query_engine_q1_reused": True,
            "no_new_native_code": True,
            "selector_snapshot_frozen_and_sealed": True,
            "q1_is_genuinely_narrower_116_vs_244": True,
            "same_solver_q0_to_q1_boundary_command_count_is_one": True,
            "status20_is_strict_subset_of_active_M244": True,
            "status0_telemetry_path": True,
            "status10_public_verification_path": True,
            "no_artificial_scientific_timeout": True,
        },
        "claim_boundary": {
            "scientific_cnf_reads": 0,
            "scientific_native_solver_calls": 0,
            "scientific_processes_started_stopped_or_signaled": [],
            "toy_solver_calls_for_q1_boundary_test": 1,
            "target_or_reveal_reads": 0,
            "new_exact_gain_claimed": False,
            "recovered_bits": 0,
            "recovered_keys": 0,
            "key_recovery_claimed": False,
        },
    }


def build_preflight() -> dict[str, object]:
    payload = build_scientific_payload()
    return {
        "schema": "o1-256-persistent-m244-first-deletion-preflight-envelope-v1",
        "attempt_id": ATTEMPT_ID,
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "decision": payload["decision"],
        "classification": payload["classification"],
        "scientific_payload_sha256": base.sha256_bytes(base.canonical_json(payload)),
        "scientific_payload": payload,
    }


def atomic_create(path: Path, value: object) -> None:
    payload = base.canonical_json(value) + b"\n"
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o444,
    )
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
