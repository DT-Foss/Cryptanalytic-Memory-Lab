#!/usr/bin/env python3
"""Preflight one-PID, receipt-before-command continual exact proof search."""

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
    "o1c0149_persistent_m244_reuse",
    "o1c0151_persistent_m244_deletion",
):
    sys.path.insert(0, str(ROOT / "scratch" / dependency))
import exact_operator_router as base  # pyright: ignore[reportMissingImports]  # noqa: E402
import persistent_m244_deletion_preflight as prior  # pyright: ignore[reportMissingImports]  # noqa: E402


ATTEMPT_ID = "O1C-0154"
SUCCESSOR_ID = "O1C-0155"
PREFLIGHT_RESULT = RESEARCH / "O1C0154_RESIDENT_PROOF_LOOP_PREFLIGHT_20260722.json"
O1C0151_PREFLIGHT = RESEARCH / "O1C0151_PERSISTENT_M244_DELETION_PREFLIGHT_20260722.json"
O1C0152_RESULT = RESEARCH / "O1C0152_PERSISTENT_M244_DELETION_Q1_RESULT_20260722.json"
O1C0152_TRANSCRIPT = RESEARCH / "O1C0152_PERSISTENT_M244_DELETION_Q1_20260722_LIVE.jsonl"
CONTROLLER = WORK / "run_o1c0155_resident_loop.py"
TEST_SOURCE = WORK / "test_resident_proof_loop.py"
README_SOURCE = WORK / "README.md"

REUSED_SOURCE = prior.REUSED_SOURCE
REUSED_BINARY = prior.REUSED_BINARY
CNF = ROOT / prior.base.CNF
FEED_ORDER = ROOT / prior.base.FEED_ORDER

O1C0151_PREFLIGHT_SHA256 = "a677584446c99462bc69013041f9cab78a190fb2cc27e05031c7674981df260a"
O1C0151_STATE_SHA256 = "f9e158bed54eb86baae11ecb0057ba4e7738a5eaecf12ada21fcc9edceafe66a"
O1C0152_RESULT_SHA256 = "81aa91016de9a4a5a47dee4296853348457d743e50a26f47657a1cff0604cfd7"
O1C0152_TRANSCRIPT_SHA256 = "d887471477daa34eb9c064f0b85c923715fa54b16a6f542d915dc2575e625398"
REUSED_SOURCE_SHA256 = prior.REUSED_SOURCE_SHA256
REUSED_BINARY_SHA256 = prior.REUSED_BINARY_SHA256
CNF_SHA256 = prior.base.CNF_SHA256
FEED_ORDER_SHA256 = prior.FEED_ORDER_SHA256
M244_MASK_HEX = prior.M244_MASK_HEX
M244_SHA256 = prior.M244_SHA256
CANDIDATE_HEX = prior.CANDIDATE_HEX
CURRENT_UNION_FINGERPRINT = prior.CURRENT_UNION_FINGERPRINT
Q1_DROP_MASK_HEX = prior.Q1_DROP_MASK_HEX
Q1_QUERY_MASK_HEX = prior.Q1_QUERY_MASK_HEX
Q1_QUERY_CLAUSE_SHA256 = prior.Q1_QUERY_CLAUSE_SHA256

LIVE_STREAM = "research/O1C0155_RESIDENT_PROOF_LOOP_20260722_LIVE.jsonl"
ACTIVE_ORDER = "research/O1C0155_RESIDENT_SELECTOR_ORDER_20260722.txt"
ACTIVE_METADATA = "research/O1C0155_RESIDENT_SELECTOR_CURRENT_20260722.json"

SEALED_INPUTS = (
    (REUSED_BINARY, REUSED_BINARY_SHA256, "injected native binary"),
    (REUSED_SOURCE, REUSED_SOURCE_SHA256, "injected native source"),
    (CNF, CNF_SHA256, "scientific CNF"),
    (FEED_ORDER, FEED_ORDER_SHA256, "feed order"),
    (O1C0151_PREFLIGHT, O1C0151_PREFLIGHT_SHA256, "O1C-0151 preflight"),
    (O1C0152_RESULT, O1C0152_RESULT_SHA256, "O1C-0152 result"),
    (O1C0152_TRANSCRIPT, O1C0152_TRANSCRIPT_SHA256, "O1C-0152 transcript"),
)


class PreflightError(RuntimeError):
    """A sealed receipt, bounded state, or resident transaction differs."""


def mapping(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise PreflightError(f"{label} is not an object")
    return value


def sealed_object(path: Path, expected: str, label: str) -> Mapping[str, object]:
    if not path.is_file() or path.is_symlink() or base.sha256_file(path) != expected:
        raise PreflightError(f"{label} seal differs")
    try:
        return base.strict_object(path.read_bytes(), label)
    except base.RouterError as exc:
        raise PreflightError(str(exc)) from exc


def variables(mask_hex: str) -> tuple[int, ...]:
    payload = bytes.fromhex(mask_hex)
    if len(payload) != 32:
        raise PreflightError("mask length differs")
    return tuple(
        bit + 1
        for bit in range(256)
        if payload[bit // 8] & (1 << (bit % 8))
    )


def validate_receipts() -> Mapping[str, object]:
    previous = sealed_object(
        O1C0151_PREFLIGHT, O1C0151_PREFLIGHT_SHA256, "O1C-0151 preflight"
    )
    previous_payload = mapping(previous.get("scientific_payload"), "O1C-0151 payload")
    previous_state = mapping(previous_payload.get("bounded_state"), "O1C-0151 state")
    if (
        previous.get("decision") != "GO"
        or previous_state.get("serialized_bytes") != 10_296
        or previous_state.get("update_count") != 11
        or previous_state.get("sha256") != O1C0151_STATE_SHA256
    ):
        raise PreflightError("O1C-0151 bounded-state contract differs")

    result = sealed_object(O1C0152_RESULT, O1C0152_RESULT_SHA256, "O1C-0152 result")
    q0 = mapping(mapping(result.get("q0_reactivation"), "q0 receipt").get("query"), "q0")
    q1 = mapping(result.get("q1"), "q1")
    execution = mapping(result.get("execution"), "execution")
    claim = mapping(result.get("claim_boundary"), "claim boundary")
    if (
        result.get("attempt_id") != "O1C-0152"
        or result.get("status") != 0
        or q0.get("status") != 20
        or q0.get("result_core_mask_hex") != M244_MASK_HEX
        or q0.get("result_core_width") != 244
        or q1.get("query_ordinal") != 1
        or q1.get("phase") != "chunk_deletion"
        or q1.get("block_size") != 128
        or q1.get("attempted_drop_mask_hex") != Q1_DROP_MASK_HEX
        or q1.get("query_mask_hex") != Q1_QUERY_MASK_HEX
        or q1.get("query_width") != 116
        or q1.get("status") != 0
        or q1.get("delta_conflicts") != 4096
        or q1.get("delta_decisions") != 49_560
        or q1.get("delta_propagations") != 12_219_113
        or q1.get("wall_microseconds") != 4_496_016
        or execution.get("same_solver_instance_q0_to_q1") is not True
        or execution.get("boundary_commands_written") != 1
        or claim.get("new_exact_gain_claimed") is not False
        or claim.get("new_exact_gain_keys") != 0
        or claim.get("key_recovery_claimed") is not False
    ):
        raise PreflightError("O1C-0152 resident-pivot receipt differs")
    if base.sha256_file(O1C0152_TRANSCRIPT) != O1C0152_TRANSCRIPT_SHA256:
        raise PreflightError("O1C-0152 transcript seal differs")
    return result


def continue_state() -> tuple[base.BoundedOperatorState, base.ReceiptEvent, dict[str, float]]:
    receipts = base.load_receipts()
    state, _, _ = prior.continue_state(receipts)
    if base.sha256_bytes(state.to_bytes()) != O1C0151_STATE_SHA256:
        raise PreflightError("reconstructed update-11 state differs")
    focus = variables(Q1_DROP_MASK_HEX)
    before = state.coordinate_affinity(focus)
    event = base.ReceiptEvent(
        event_id="PERSISTENT_M116_CHUNK_STATUS0",
        family="resident_hierarchical_deletion_status0",
        variables=focus,
        exact_incremental_keys=0,
        wall_microseconds=4_496_016,
        clause_sha256=Q1_QUERY_CLAUSE_SHA256,
        proof_reuse=0.0,
    )
    state.ingest(event)
    if len(state.to_bytes()) != 10_296 or state.update_count != 12:
        raise PreflightError("resident state is not 10,296 bytes/update 12")
    return state, event, {
        "before_coordinate_affinity": before,
        "after_coordinate_affinity": state.coordinate_affinity(focus),
    }


def derive_hierarchy() -> dict[str, object]:
    q1_drop = bytes.fromhex(Q1_DROP_MASK_HEX)
    q1_query = bytes.fromhex(Q1_QUERY_MASK_HEX)
    if any(left & right for left, right in zip(q1_drop, q1_query, strict=True)):
        raise PreflightError("q1 halves overlap")
    active = bytes(left | right for left, right in zip(q1_drop, q1_query, strict=True))
    if active.hex() != M244_MASK_HEX or sum(byte.bit_count() for byte in active) != 244:
        raise PreflightError("q1 halves do not reconstruct M244")
    return {
        "q2_conditional_on_q1_status0": {
            "phase": "chunk_deletion",
            "block_size": 128,
            "attempted_drop_mask_hex": Q1_QUERY_MASK_HEX,
            "attempted_drop_width": 116,
            "query_mask_hex": Q1_DROP_MASK_HEX,
            "query_width": 128,
            "authority": "native emitted row; this is the deterministic expected transition",
        },
        "after_q2_status0": {
            "next_block_size": 64,
            "exact_masks_depend_on_the_latest_O1_order": True,
            "native_row_is_authoritative": True,
        },
    }


def launch_spec() -> dict[str, object]:
    spec: dict[str, object] = {
        "schema": "o1c0155-resident-proof-loop-launch-v1",
        "successor_attempt_id": SUCCESSOR_ID,
        "controller_path": str(CONTROLLER.relative_to(ROOT)),
        "semantic_argv": [
            str(REUSED_BINARY.relative_to(ROOT)),
            "--cnf",
            str(CNF.relative_to(ROOT)),
            "--candidate-hex",
            CANDIDATE_HEX,
            "--initial-mask-hex",
            M244_MASK_HEX,
            "--inject-proven-clause-sha256",
            M244_SHA256,
            "--feed-order",
            str(FEED_ORDER.relative_to(ROOT)),
            "--live-order",
            ACTIVE_ORDER,
            "--order-metadata",
            ACTIVE_METADATA,
            "--conflict-limit",
            "4096",
            "--query-limit",
            "512",
            "--seed",
            "0",
            "--boundary-control-fd",
            "<BOUNDARY_CONTROL_FD>",
        ],
        "resident_contract": {
            "native_pids": 1,
            "scientific_wall_timeout_seconds": None,
            "status0_terminates": False,
            "receipt_fsync_before_selector_ack": True,
            "selector_ack_before_each_boundary_command": True,
            "boundary_commands_per_query": 1,
            "strict_status20_or_sat_holds_pid_alive": True,
            "graceful_stop_only_at_boundary": True,
            "live_stream": LIVE_STREAM,
        },
        "resource_contract": {
            "cpu_threads": 1,
            "gpu_or_mps": False,
            "conservative_additional_ram_bytes": 1_073_741_824,
        },
    }
    spec["launch_spec_sha256"] = base.sha256_bytes(base.canonical_json(spec))
    return spec


def build_payload() -> dict[str, object]:
    validate_receipts()
    for path, expected, label in SEALED_INPUTS:
        if not path.is_file() or path.is_symlink() or base.sha256_file(path) != expected:
            raise PreflightError(f"{label} seal differs")
    state, event, state_condition = continue_state()
    attic = prior.reconstruct_attic(base.load_receipts()).describe()
    coverage = mapping(attic.get("current_coverage"), "exact coverage")
    if (
        coverage.get("existing_union_keys") != 5120
        or coverage.get("existing_union_ordinals_sha256") != CURRENT_UNION_FINGERPRINT
    ):
        raise PreflightError("resident exact attic differs")
    artifacts: dict[str, object] = {}
    for name, path in (
        ("preflight_source", Path(__file__)),
        ("controller", CONTROLLER),
        ("tests", TEST_SOURCE),
        ("readme", README_SOURCE),
    ):
        if not path.is_file() or path.is_symlink():
            raise PreflightError(f"implementation artifact differs: {path}")
        artifacts[name] = {
            "path": str(path.relative_to(ROOT)),
            "sha256": base.sha256_file(path),
            "bytes": path.stat().st_size,
        }
    return {
        "schema": "o1c0154-resident-proof-loop-preflight-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": "GO_ONE_PID_RECEIPT_BEFORE_COMMAND_PROOF_LOOP",
        "bounded_state": state.describe(variables(Q1_DROP_MASK_HEX)),
        "state_condition": state_condition,
        "ingested_event": event.describe(),
        "causal_attic": attic,
        "hierarchy": derive_hierarchy(),
        "launch_spec": launch_spec(),
        "implementation": artifacts,
        "gates": {
            "o1c0152_status0_consumed_once": True,
            "state_update12_exactly_10296_bytes": True,
            "single_native_pid": True,
            "receipt_fsync_before_selector_ack": True,
            "selector_generation_before_next_command": True,
            "status0_continues": True,
            "gain_or_sat_holds_live_pid": True,
            "stop_only_at_boundary": True,
            "no_artificial_scientific_timeout": True,
            "exact_attic_remains_5120": True,
        },
        "claim_boundary": {
            "scientific_native_solver_calls": 0,
            "toy_resident_protocol_processes": 1,
            "target_or_reveal_reads": 0,
            "new_exact_gain_claimed": False,
            "recovered_bits": 0,
            "recovered_keys": 0,
            "key_recovery_claimed": False,
        },
    }


def build_preflight() -> dict[str, object]:
    payload = build_payload()
    return {
        "schema": "o1c0154-resident-proof-loop-preflight-envelope-v1",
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
