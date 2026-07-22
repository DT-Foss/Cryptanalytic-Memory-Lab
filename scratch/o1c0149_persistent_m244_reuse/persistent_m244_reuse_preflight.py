#!/usr/bin/env python3
"""Preflight state-conditioned persistent reuse of the proven exact M244."""

from __future__ import annotations

import argparse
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
for dependency in (
    "o1c0140_exact_operator_router",
    "o1c0143_continual_exact_router",
    "o1c0145_cube_closure_router",
    "o1c0147_recursive_m244_router",
):
    sys.path.insert(0, str(ROOT / "scratch" / dependency))
import exact_operator_router as base  # pyright: ignore[reportMissingImports]  # noqa: E402
import continual_exact_router as continual  # pyright: ignore[reportMissingImports]  # noqa: E402
import cube_closure_router as closure  # pyright: ignore[reportMissingImports]  # noqa: E402
import recursive_m244_router as recursive  # pyright: ignore[reportMissingImports]  # noqa: E402


ATTEMPT_ID = "O1C-0149"
SUCCESSOR_ID = "O1C-0150"
PIVOTS = (34, 110, 244)
PREFLIGHT_RESULT = RESEARCH / "O1C0149_PERSISTENT_M244_REUSE_PREFLIGHT_20260722.json"
O1C0147_PREFLIGHT = RESEARCH / "O1C0147_RECURSIVE_M244_ROUTER_PREFLIGHT_20260722.json"
O1C0148_RESULT = RESEARCH / "O1C0148_RECURSIVE_M244_Q0_RESULT_20260722.json"
O1C0148_TRANSCRIPT = RESEARCH / "O1C0148_RECURSIVE_M244_Q0_20260722_LIVE.jsonl"
BASE_NATIVE_SOURCE = (
    ROOT
    / "scratch/o1c0132_live_adaptive_core/cadical_live_adaptive_core_shrinker.cpp"
)
EXTENSION_SOURCE = WORK / "persistent_m244_clause_reuse.cpp"
EXTENSION_BINARY = WORK / "persistent-m244-clause-reuse"
EXECUTOR_SOURCE = WORK / "execute_o1c0150_q0.py"
TEST_SOURCE = WORK / "test_persistent_m244_reuse.py"
README_SOURCE = WORK / "README.md"
MAKEFILE_SOURCE = WORK / "Makefile"

O1C0147_PREFLIGHT_SHA256 = "18be532d96203f9939507503a2a67ebd72117233df373aca11ce5dffdecbcb0e"
O1C0147_STATE_SHA256 = "873f571298efed7bde654868ab07725b181f5ccbb801d9d1170c644d767a0428"
O1C0148_RESULT_SHA256 = "3209caae59f78a385793e5bcef4de3ed3700d28de6ba8533b79e544040ea7932"
O1C0148_TRANSCRIPT_SHA256 = "b7a32800a991b092e47e626243c9ce9c7acfb69aa9b3dc449d4dcfab4a437c41"
O1C0148_WALL_MICROSECONDS = 115_967_392
BASE_NATIVE_SOURCE_SHA256 = "c78471c0f7d7871dbea397d4386cd389a21136317706f2d8136be199af19cb2c"
EXTENSION_SOURCE_SHA256 = "aa914033411420a2433ab8ed41936bfa74809e58bc566a2c20dbeb0575ea933b"
EXTENSION_BINARY_SHA256 = "47ad805471f8d6fe5d69675094fb1278ee19a50096ef9978bbf20a3d6108b97c"
M244_MASK_HEX = recursive.M244_MASK_HEX
M244_SHA256 = recursive.M244_SHA256
CANDIDATE_HEX = recursive.CANDIDATE_HEX
CURRENT_UNION_FINGERPRINT = recursive.CURRENT_UNION_FINGERPRINT


class PreflightError(RuntimeError):
    """A source, receipt, state, proof, or launch invariant differs."""


def mapping(value: object, label: str) -> Mapping[str, object]:
    try:
        return base.require_mapping(value, label)
    except base.RouterError as exc:
        raise PreflightError(str(exc)) from exc


def sealed_object(path: Path, expected_sha256: str, label: str) -> Mapping[str, object]:
    if not path.is_file() or path.is_symlink() or base.sha256_file(path) != expected_sha256:
        raise PreflightError(f"{label} seal differs")
    try:
        return base.strict_object(path.read_bytes(), label)
    except base.RouterError as exc:
        raise PreflightError(str(exc)) from exc


def validate_receipts() -> tuple[Mapping[str, object], Mapping[str, object]]:
    preflight = sealed_object(
        O1C0147_PREFLIGHT, O1C0147_PREFLIGHT_SHA256, "O1C-0147 preflight"
    )
    prior_payload = mapping(preflight.get("scientific_payload"), "O1C-0147 payload")
    prior_state = mapping(prior_payload.get("bounded_state"), "O1C-0147 state")
    prior_attic = mapping(prior_payload.get("causal_attic"), "O1C-0147 attic")
    prior_coverage = mapping(
        prior_attic.get("current_coverage"), "O1C-0147 coverage"
    )
    prior_action = mapping(prior_payload.get("next_action"), "O1C-0147 action")
    if (
        preflight.get("decision") != "GO"
        or prior_state.get("update_count") != 9
        or prior_state.get("serialized_bytes") != 10_296
        or prior_state.get("sha256") != O1C0147_STATE_SHA256
        or prior_coverage.get("existing_union_keys") != 5120
        or prior_coverage.get("existing_union_ordinals_sha256")
        != CURRENT_UNION_FINGERPRINT
        or prior_action.get("action_id") != "RECURSIVE_DISTILL_M244"
    ):
        raise PreflightError("O1C-0147 continuation contract differs")

    result = sealed_object(O1C0148_RESULT, O1C0148_RESULT_SHA256, "O1C-0148 result")
    query = mapping(result.get("query"), "O1C-0148 query")
    execution = mapping(result.get("execution"), "O1C-0148 execution")
    artifacts = mapping(result.get("artifacts"), "O1C-0148 artifacts")
    claim = mapping(result.get("claim_boundary"), "O1C-0148 claim")
    if (
        result.get("schema") != "o1c0148-recursive-m244-q0-boundary-execution-result-v1"
        or result.get("attempt_id") != "O1C-0148"
        or result.get("status") != 0
        or result.get("exact_status20_core") is not False
        or query.get("status") != 0
        or query.get("query_ordinal") != 0
        or query.get("query_mask_hex") != M244_MASK_HEX
        or query.get("query_width") != 244
        or query.get("delta_conflicts") != 4099
        or query.get("delta_decisions") != 12470
        or query.get("delta_propagations") != 311137379
        or query.get("wall_microseconds") != O1C0148_WALL_MICROSECONDS
        or execution.get("query_count_executed") != 1
        or execution.get("query_one_started") is not False
        or artifacts.get("preflight_sha256") != O1C0147_PREFLIGHT_SHA256
        or artifacts.get("transcript_sha256") != O1C0148_TRANSCRIPT_SHA256
        or claim.get("new_exact_gain_claimed") is not False
        or claim.get("target_or_reveal_consumed") is not False
    ):
        raise PreflightError("O1C-0148 status-0 receipt differs")
    if (
        not O1C0148_TRANSCRIPT.is_file()
        or O1C0148_TRANSCRIPT.is_symlink()
        or base.sha256_file(O1C0148_TRANSCRIPT) != O1C0148_TRANSCRIPT_SHA256
    ):
        raise PreflightError("O1C-0148 transcript seal differs")
    return preflight, result


def validate_native_extension() -> dict[str, object]:
    if (
        base.sha256_file(BASE_NATIVE_SOURCE) != BASE_NATIVE_SOURCE_SHA256
        or base.sha256_file(EXTENSION_SOURCE) != EXTENSION_SOURCE_SHA256
        or base.sha256_file(EXTENSION_BINARY) != EXTENSION_BINARY_SHA256
    ):
        raise PreflightError("native source or extension seal differs")
    base_text = BASE_NATIVE_SOURCE.read_text(encoding="utf-8")
    extension_text = EXTENSION_SOURCE.read_text(encoding="utf-8")
    if (
        "--inject-proven-clause-sha256" in base_text
        or "solver_.add(" in base_text
        or "--inject-proven-clause-sha256" not in extension_text
        or "Solver::read_dimacs" not in extension_text
        or "add(literal)" not in extension_text
        or "add(0)" not in extension_text
        or "#include \"../o1c0132_live_adaptive_core/" not in extension_text
    ):
        raise PreflightError("actual native injection-path audit differs")
    return {
        "base_cli_supports_clause_injection": False,
        "smallest_extension_selected": True,
        "same_solver_instance_transition": (
            "base read_dimacs -> add every sealed clause literal -> add(0) -> "
            "base root propagation -> base persistent QueryEngine"
        ),
        "injection_occurs_before_first_query": True,
        "base_source_sha256": BASE_NATIVE_SOURCE_SHA256,
        "extension_source_sha256": EXTENSION_SOURCE_SHA256,
        "extension_binary_sha256": EXTENSION_BINARY_SHA256,
    }


def continue_state(
    receipts: base.ReceiptSet,
) -> tuple[base.BoundedOperatorState, base.ReceiptEvent, dict[str, float]]:
    state, _ = recursive.continue_state(receipts)
    if base.sha256_bytes(state.to_bytes()) != O1C0147_STATE_SHA256:
        raise PreflightError("reconstructed update-9 state differs")
    before = {
        "coordinate_affinity": state.coordinate_affinity(PIVOTS),
        "polyphase_affinity": state.polyphase_affinity(PIVOTS),
    }
    status0 = base.ReceiptEvent(
        event_id="RECURSIVE_M244_STATUS0",
        family="recursive_core_status0",
        variables=PIVOTS,
        exact_incremental_keys=0,
        wall_microseconds=O1C0148_WALL_MICROSECONDS,
        clause_sha256=M244_SHA256,
        proof_reuse=0.0,
    )
    state.ingest(status0)
    if len(state.to_bytes()) != 10_296 or state.update_count != 10:
        raise PreflightError("status-0 state update is not 10,296 bytes/update 10")
    after = {
        "coordinate_affinity": state.coordinate_affinity(PIVOTS),
        "polyphase_affinity": state.polyphase_affinity(PIVOTS),
    }
    if after["coordinate_affinity"] <= before["coordinate_affinity"]:
        raise PreflightError("status-0 telemetry did not enter coordinate state")
    return state, status0, {f"before_{k}": v for k, v in before.items()} | {
        f"after_{k}": v for k, v in after.items()
    }


def reconstruct_attic(receipts: base.ReceiptSet) -> base.ExactCoverageIndex:
    _, square_110_244, _ = continual.reconstruct_o1c0142(receipts)
    _, square_34_244 = closure.reconstruct_o1c0144_square(receipts)
    _, cube, _ = recursive.reconstruct_cube(receipts)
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
    current = index.project()
    if (
        current.get("existing_union_keys") != 5120
        or current.get("existing_union_ordinals_sha256")
        != CURRENT_UNION_FINGERPRINT
    ):
        raise PreflightError("exact M244 attic differs")
    return index


def build_launch_spec() -> dict[str, object]:
    stdout_path = "research/O1C0150_PERSISTENT_M244_REUSE_Q0_20260722_LIVE.jsonl"
    stderr_path = "research/O1C0150_PERSISTENT_M244_REUSE_Q0_STDERR_20260722.log"
    argv = [
        str(EXTENSION_BINARY.relative_to(ROOT)),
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
        "schema": "o1-256-boundary-compatible-persistent-clause-reuse-launch-v1",
        "successor_attempt_id": SUCCESSOR_ID,
        "selected_action_id": "PERSISTENT_REUSE_INJECT_M244",
        "launch_authorized_by_preflight": False,
        "executed_by_o1c0149": False,
        "working_directory": str(ROOT),
        "semantic_argv": argv,
        "proposed_stdout_path": stdout_path,
        "proposed_stderr_path": stderr_path,
        "executor_path": str(EXECUTOR_SOURCE.relative_to(ROOT)),
        "executor_sha256": base.sha256_file(EXECUTOR_SOURCE),
        "executor_contract": {
            "native_query_limit": 512,
            "scientific_query_count": 1,
            "replace_boundary_placeholder_with_inherited_pipe_fd": True,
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
            "extension_binary_sha256": EXTENSION_BINARY_SHA256,
            "extension_source_sha256": EXTENSION_SOURCE_SHA256,
            "base_native_source_sha256": BASE_NATIVE_SOURCE_SHA256,
            "cnf_sha256": base.CNF_SHA256,
            "injected_clause_sha256": M244_SHA256,
        },
        "q0_transaction": {
            "candidate_key_hex": CANDIDATE_HEX,
            "query_mask_hex": M244_MASK_HEX,
            "query_width": 244,
            "injected_clause_sha256": M244_SHA256,
            "baseline_o1c0148": {
                "status": 0,
                "conflicts": 4099,
                "decisions": 12470,
                "propagations": 311137379,
                "wall_microseconds": O1C0148_WALL_MICROSECONDS,
            },
            "on_status20_strict_subset": (
                "new direct exact core; enumerate exact union before gain promotion"
            ),
            "on_status20_same_M244": (
                "zero union gain; report exact proof-work reduction and continue "
                "persistent deletion in a successor"
            ),
            "on_status0": (
                "report no proof-work closure; pivot to clause injection timing or "
                "persistent proof-state reuse"
            ),
            "on_status10": (
                "contradicts injected proven clause unless implementation bug; require "
                "public verification"
            ),
        },
    }
    spec["launch_spec_sha256"] = base.sha256_bytes(base.canonical_json(spec))
    return spec


def build_scientific_payload() -> dict[str, object]:
    validate_receipts()
    native_audit = validate_native_extension()
    receipts = base.load_receipts()
    state, status0_event, state_condition = continue_state(receipts)
    attic = reconstruct_attic(receipts).describe()
    launch = build_launch_spec()

    lattice_gain_bits = math.log2(513.0)
    recursive_raw_bits = 12.0
    action = {
        "action_id": "PERSISTENT_REUSE_INJECT_M244",
        "category": "state_conditioned_persistent_exact_proof_reuse",
        "candidate_key_hex": CANDIDATE_HEX,
        "initial_mask_hex": M244_MASK_HEX,
        "initial_width": 244,
        "injected_clause_sha256": M244_SHA256,
        "state_condition": {
            **state_condition,
            "trigger_event_id": status0_event.event_id,
            "trigger_status": 0,
            "trigger_conflict_budget_exhausted": True,
            "trigger_exact_gain": 0,
        },
        "roi_comparison": {
            "fixed_lattice_action": {
                "native_calls": 1,
                "conditional_exact_gain_keys": 512,
                "gain_efficiency_bits": lattice_gain_bits,
            },
            "persistent_injected_reuse": {
                "native_calls": 1,
                "proven_raw_subcube_keys_reused": 4096,
                "raw_subcube_bits": recursive_raw_bits,
                "measures_four_proof_work_dimensions": [
                    "conflicts",
                    "decisions",
                    "propagations",
                    "wall_microseconds",
                ],
                "strict_subset_preserves_new_exact_gain_upside": True,
                "same_core_still_yields_direct_reuse_measurement": True,
            },
            "deterministic_choice": "PERSISTENT_REUSE_INJECT_M244",
            "reason": (
                "the newly ingested bounded-UNKNOWN says another identical uninjected "
                "call is low ROI; the sealed clause makes the next equal-cost call a "
                "direct measurement of persistent proof reuse while retaining strict-"
                "subset exact-gain upside"
            ),
        },
        "launch_spec": launch,
    }
    implementation = {}
    paths = {
        "preflight": Path(__file__),
        "native_extension": EXTENSION_SOURCE,
        "native_binary": EXTENSION_BINARY,
        "executor": EXECUTOR_SOURCE,
        "tests": TEST_SOURCE,
        "makefile": MAKEFILE_SOURCE,
        "readme": README_SOURCE,
    }
    for name, path in paths.items():
        if not path.is_file() or path.is_symlink():
            raise PreflightError(f"implementation artifact differs: {path}")
        implementation[name] = {
            "path": str(path.relative_to(ROOT)),
            "sha256": base.sha256_file(path),
            "bytes": path.stat().st_size,
        }
    return {
        "schema": "o1-256-persistent-m244-proof-reuse-preflight-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": "GO_STATE_CONDITIONED_PERSISTENT_M244_REUSE",
        "input_receipts": {
            "o1c0147_preflight_sha256": O1C0147_PREFLIGHT_SHA256,
            "o1c0148_result_sha256": O1C0148_RESULT_SHA256,
            "o1c0148_transcript_sha256": O1C0148_TRANSCRIPT_SHA256,
            "status0_semantic_event": status0_event.describe(),
        },
        "native_api_audit": native_audit,
        "bounded_state": state.describe(PIVOTS),
        "causal_attic": attic,
        "next_action": action,
        "implementation": implementation,
        "gates": {
            "actual_base_native_api_inspected": True,
            "unsupported_base_injection_path_not_invented": True,
            "smallest_same_solver_native_extension_built": True,
            "sealed_M244_injected_before_root_propagation_and_q0": True,
            "status0_consumed_into_bounded_state": True,
            "state_update10_exactly_10296_bytes": True,
            "exact_attic_remains_5120": True,
            "state_conditioned_action_selected": True,
            "one_boundary_query_specified": True,
            "no_artificial_scientific_timeout": True,
        },
        "claim_boundary": {
            "scientific_cnf_reads": 0,
            "scientific_native_solver_calls": 0,
            "scientific_processes_started_stopped_or_signaled": [],
            "toy_solver_calls_for_extension_test": 1,
            "target_or_reveal_reads": 0,
            "new_exact_gain_claimed": False,
            "proof_work_reduction_claimed_before_o1c0150": False,
            "recovered_bits": 0,
            "recovered_keys": 0,
            "key_recovery_claimed": False,
        },
    }


def build_preflight() -> dict[str, object]:
    payload = build_scientific_payload()
    return {
        "schema": "o1-256-persistent-m244-reuse-preflight-envelope-v1",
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
