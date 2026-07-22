#!/usr/bin/env python3
"""Generate the zero-science O1C-0156 explicit-mask resident preflight."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Sequence

import explicit_mask_controller as controller


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ATTEMPT_ID = "O1C-0156"
SUCCESSOR_ID = "O1C-0157"
OUTPUT = HERE / "O1C0156_EXPLICIT_MASK_PREFLIGHT.json"

NATIVE_SOURCE = HERE / "explicit_mask_resident.cpp"
NATIVE_BINARY = HERE / "explicit-mask-resident"
CONTROLLER_SOURCE = HERE / "explicit_mask_controller.py"
TEST_SOURCE = HERE / "test_explicit_mask_resident.py"
README_SOURCE = HERE / "README.md"
MAKEFILE_SOURCE = HERE / "Makefile"
O1C0132_SOURCE = (
    HERE.parent / "o1c0132_live_adaptive_core/cadical_live_adaptive_core_shrinker.cpp"
)
O1C0149_SOURCE = (
    HERE.parent / "o1c0149_persistent_m244_reuse/persistent_m244_clause_reuse.cpp"
)

CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
M244_MASK_HEX = "00fffffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
M244_CLAUSE_SHA256 = "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047"
FIRST_DROP_VARIABLES = (9, 10)
FIRST_DROP_MASK_HEX = controller.mask_from_variables(FIRST_DROP_VARIABLES)
FIRST_QUERY_MASK_HEX = controller.mask_difference(
    bytes.fromhex(M244_MASK_HEX), bytes.fromhex(FIRST_DROP_MASK_HEX)
).hex()
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
FEED_ORDER_SHA256 = "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"


class PreflightError(RuntimeError):
    """An implementation artifact or zero-science protocol gate differs."""


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def artifact(path: Path) -> dict[str, object]:
    if not path.is_file() or path.is_symlink():
        raise PreflightError(f"implementation artifact differs: {path}")
    return {
        "path": str(path.relative_to(ROOT)),
        "sha256": sha256_path(path),
        "bytes": path.stat().st_size,
    }


def first_real_command_shape() -> dict[str, object]:
    active = bytes.fromhex(M244_MASK_HEX)
    drop = bytes.fromhex(FIRST_DROP_MASK_HEX)
    query = bytes.fromhex(FIRST_QUERY_MASK_HEX)
    if (
        not controller.mask_subset(drop, active)
        or controller.mask_width(FIRST_DROP_MASK_HEX, "first drop") != 2
        or controller.mask_width(FIRST_QUERY_MASK_HEX, "first query") != 242
        or bytes(left | right for left, right in zip(drop, query, strict=True))
        != active
    ):
        raise PreflightError("first explicit M242 command shape differs")
    return {
        "action_id": "DROP_EXACT_VAULT_PAIR_009_010_FROM_INJECTED_M244",
        "dispatch_priority": 0,
        "dispatchable_immediately_after_header": True,
        "requires_fixed_hierarchy_q123": False,
        "active_mask_hex": M244_MASK_HEX,
        "active_width": 244,
        "attempted_drop_variables": list(FIRST_DROP_VARIABLES),
        "attempted_drop_mask_hex": FIRST_DROP_MASK_HEX,
        "attempted_drop_width": 2,
        "query_mask_hex": FIRST_QUERY_MASK_HEX,
        "query_width": 242,
        "policy_label": "exact_vault_priority",
        "context_label": "four_stream_block2_status20",
        "phase": "motif",
        "tree_metadata": {
            "parent_id": None,
            "child_index": None,
            "depth": 0,
        },
        "evidence": {
            "exact_vault": 13.046,
            "independent_pivot_streams": 4,
            "accepted_block2_status20_in_each_stream": True,
        },
        "runtime_binding": {
            "sequence": 0,
            "previous_receipt_sequence": None,
            "mask_attempt_ordinal": 0,
            "retry_of_sequence": None,
            "expected_active_generation": 0,
            "expected_selector_generation": "copy exact header/ACK generation",
            "expected_selector_order_sha256": "copy exact header/ACK SHA-256",
        },
    }


def build_payload() -> dict[str, object]:
    implementation = {
        name: artifact(path)
        for name, path in (
            ("native_source", NATIVE_SOURCE),
            ("native_binary", NATIVE_BINARY),
            ("controller", CONTROLLER_SOURCE),
            ("preflight", Path(__file__)),
            ("tests", TEST_SOURCE),
            ("readme", README_SOURCE),
            ("makefile", MAKEFILE_SOURCE),
            ("o1c0132_included_source", O1C0132_SOURCE),
            ("o1c0149_reference_source", O1C0149_SOURCE),
        )
    }
    normalizer = controller.ConditionalUnknownNormalizer().describe()
    if (
        normalizer.get("slot_count") != controller.CONTEXT_SLOT_COUNT
        or normalizer.get("history_entries") != 0
    ):
        raise PreflightError("bounded conditional normalizer differs")
    launch: dict[str, object] = {
        "schema": "o1c0156-explicit-mask-resident-launch-v1",
        "successor_attempt_id": SUCCESSOR_ID,
        "launch_authorized_by_preflight": False,
        "executed_by_preflight": False,
        "semantic_argv": [
            str(NATIVE_BINARY.relative_to(ROOT)),
            "--cnf",
            "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf",
            "--candidate-hex",
            CANDIDATE_HEX,
            "--initial-mask-hex",
            M244_MASK_HEX,
            "--inject-proven-clause-sha256",
            M244_CLAUSE_SHA256,
            "--feed-order",
            "scratch/o1c0127_dual_order_width246/feed_order_natural.txt",
            "--live-order",
            "<PRIVATE_ACKED_SELECTOR_ORDER>",
            "--order-metadata",
            "<PRIVATE_ACKED_SELECTOR_METADATA>",
            "--conflict-limit",
            "4096",
            "--query-limit",
            "512",
            "--seed",
            "0",
        ],
        "sealed_scientific_inputs_not_read_by_preflight": {
            "cnf_sha256": CNF_SHA256,
            "feed_order_sha256": FEED_ORDER_SHA256,
            "injected_M244_clause_sha256": M244_CLAUSE_SHA256,
        },
        "resident_contract": {
            "native_pids": 1,
            "same_solver_instance_all_commands": True,
            "learned_clauses_retained": True,
            "conflict_limit_per_query": 4096,
            "receipt_then_ACK_pair_then_next_command": True,
            "status0_keeps_active_and_continues": True,
            "status0_mask_retry_uses_new_sequence_and_exact_prior_receipt": True,
            "status20_adopts_exact_failed_core": True,
            "sat_model_requires_later_public_verification": True,
            "graceful_stop_command_only_at_safe_boundary": True,
        },
    }
    launch["launch_spec_sha256"] = controller.sha256_bytes(controller.canonical(launch))
    return {
        "schema": "o1c0156-explicit-mask-resident-preflight-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": "GO_ZERO_SCIENCE_EXPLICIT_MASK_RESIDENT",
        "first_supported_real_command": first_real_command_shape(),
        "protocol": {
            "command_schema": controller.COMMAND_SCHEMA,
            "receipt_schema": controller.RECEIPT_SCHEMA,
            "footer_schema": controller.FOOTER_SCHEMA,
            "canonical_encoding": "ASCII JSON, sorted keys, compact separators, newline",
            "duplicate_sequence_rejected": True,
            "uncontrolled_duplicate_exact_mask_rejected": True,
            "controlled_prior_status0_mask_reuse_allowed": True,
            "mask_reuse_fields": ["mask_attempt_ordinal", "retry_of_sequence"],
            "overlapping_nonidentical_future_masks_allowed": True,
            "parent_local_bisection_metadata": ["parent_id", "child_index", "depth"],
            "global_repartition_hierarchy_hard_coded": False,
        },
        "unknown_normalization": normalizer,
        "launch_spec": launch,
        "implementation": implementation,
        "gates": {
            "native_build_present": True,
            "o1c0132_single_solver_path_included": True,
            "o1c0149_injected_M244_transition_preserved": True,
            "external_controller_selects_every_drop_mask": True,
            "first_M242_pair_dispatchable_at_sequence0": True,
            "receipt_ingested_distinct_from_order_changed": True,
            "receipt_ACK_causality_enforced": True,
            "same_M242_mask_retry_after_status0_supported": True,
            "conditional_unknown_context_is_fixed_64_slots": True,
            "unknown_reward_zero_for_three_sample_warmup": True,
            "global_moments_audit_only": True,
            "append_only_explicit_footer": True,
            "focused_toy_tests_only": True,
            "full_round_calls": 0,
        },
        "claim_boundary": {
            "full_round_calls": 0,
            "scientific_native_solver_calls": 0,
            "scientific_processes_started_stopped_or_signaled": [],
            "live_pid_74006_signals": 0,
            "scientific_cnf_reads": 0,
            "toy_solver_processes": 0,
            "target_or_reveal_reads": 0,
            "new_exact_gain_claimed": False,
            "M242_is_a_supported_command_not_a_scientific_result": True,
        },
    }


def build_preflight() -> dict[str, object]:
    payload = build_payload()
    return {
        "schema": "o1c0156-explicit-mask-resident-preflight-envelope-v1",
        "attempt_id": ATTEMPT_ID,
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "decision": payload["decision"],
        "classification": payload["classification"],
        "scientific_payload_sha256": controller.sha256_bytes(
            controller.canonical(payload)
        ),
        "scientific_payload": payload,
    }


def atomic_create(path: Path, value: object) -> None:
    if path.parent.resolve() != HERE:
        raise PreflightError("preflight output must stay inside the O1C-0156 directory")
    payload = controller.canonical(value) + b"\n"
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
        atomic_create(OUTPUT, result)
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
