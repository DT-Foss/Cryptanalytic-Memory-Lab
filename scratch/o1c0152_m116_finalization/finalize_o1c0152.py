#!/usr/bin/env python3
"""Verify and package the completed same-process O1C-0152 M116 attempt."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RESEARCH = ROOT / "research"
SOURCE_ROOT = ROOT / "scratch/o1c0151_persistent_m244_deletion"
PREFLIGHT = RESEARCH / "O1C0151_PERSISTENT_M244_DELETION_PREFLIGHT_20260722.json"
EXECUTOR = SOURCE_ROOT / "execute_o1c0152_q1.py"
SELECTOR_ORDER = SOURCE_ROOT / "selector_order_gen887.txt"
SELECTOR_METADATA = SOURCE_ROOT / "selector_metadata_gen887.json"
REUSED_SOURCE = (
    ROOT / "scratch/o1c0149_persistent_m244_reuse/persistent_m244_clause_reuse.cpp"
)
REUSED_BINARY = (
    ROOT / "scratch/o1c0149_persistent_m244_reuse/persistent-m244-clause-reuse"
)
CNF = ROOT / "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf"
TRANSCRIPT = RESEARCH / "O1C0152_PERSISTENT_M244_DELETION_Q1_20260722_LIVE.jsonl"
RESULT = RESEARCH / "O1C0152_PERSISTENT_M244_DELETION_Q1_RESULT_20260722.json"
STDERR = RESEARCH / "O1C0152_PERSISTENT_M244_DELETION_Q1_STDERR_20260722.log"

SEALS = {
    "preflight": "a677584446c99462bc69013041f9cab78a190fb2cc27e05031c7674981df260a",
    "executor": "b0ab05e443a1ce254e4e1383c98ec9aa24e92ef007c05375763e01ab65bd3a37",
    "selector_order": "4b00411e87340a8b227d7b8bab8ef2d3b0873d7c59820eca97f3fa15339b89b1",
    "selector_metadata": "5214ed1b19b8f87f24888ed975371d1095731acfddb32c4154aa596400d5de40",
    "reused_source": "aa914033411420a2433ab8ed41936bfa74809e58bc566a2c20dbeb0575ea933b",
    "reused_binary": "47ad805471f8d6fe5d69675094fb1278ee19a50096ef9978bbf20a3d6108b97c",
    "cnf": "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd",
    "transcript": "d887471477daa34eb9c064f0b85c923715fa54b16a6f542d915dc2575e625398",
    "result": "81aa91016de9a4a5a47dee4296853348457d743e50a26f47657a1cff0604cfd7",
    "stderr": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}

CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
M244_MASK_HEX = "00fffffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
M244_CLAUSE_SHA256 = (
    "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047"
)
DROP_MASK_HEX = "00fb7ff9bdffffc36d259108d200a400bc80074080010c00b0dc4ffffffff72f"
QUERY_MASK_HEX = "000480064000003c92da6ef72ddf5bff437ff8bf7ffef3ff4f23b00000000050"
DROP_VARIABLES_SHA256 = (
    "e988c16fc93eef1f7625323951373489e53bca16b38b04ae54ab70d23e421921"
)
M116_CONDITIONAL_CLAUSE_SHA256 = (
    "199d949fc9ddfbd39d97b739a51317551a64cc4f0e427a8884b2e5c15c029e1d"
)
ACTION_SHA256 = "1984340144a5abb7cbc63bc8f7a66db8562780e9f52a5a39cda8607a445e0e5a"
LAUNCH_SPEC_SHA256 = (
    "7952fc264249f937442eadb338f54e2033605fbb37ff3fa778abec3194b44101"
)
ZERO_MASK_HEX = "00" * 32


class FinalizationError(RuntimeError):
    """A sealed source, same-process transition, or result invariant differs."""


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def pretty(value: object) -> bytes:
    return (
        json.dumps(
            value,
            indent=2,
            sort_keys=True,
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
        + b"\n"
    )


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def file_digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            value.update(chunk)
    return value.hexdigest()


def sealed(path: Path, expected: str, label: str) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise FinalizationError(f"{label} is not a regular file")
    payload = path.read_bytes()
    if digest(payload) != expected:
        raise FinalizationError(f"{label} seal differs")
    return payload


def strict_object(payload: bytes, label: str) -> dict[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise FinalizationError(f"duplicate JSON key in {label}: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(payload, object_pairs_hook=reject_duplicates)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise FinalizationError(f"{label} is not strict JSON") from error
    if not isinstance(value, dict):
        raise FinalizationError(f"{label} is not an object")
    return value


def obj(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise FinalizationError(f"{label} is not an object")
    return value


def mask_width(mask_hex: str) -> int:
    try:
        mask = bytes.fromhex(mask_hex)
    except ValueError as error:
        raise FinalizationError("mask is not hexadecimal") from error
    if len(mask) != 32:
        raise FinalizationError("mask is not 256 bits")
    return sum(byte.bit_count() for byte in mask)


def clause_sha256(mask_hex: str) -> str:
    mask = bytes.fromhex(mask_hex)
    candidate = bytes.fromhex(CANDIDATE_HEX)
    literals: list[int] = []
    for bit in range(256):
        if (mask[bit // 8] >> (bit % 8)) & 1:
            value = (candidate[bit // 8] >> (bit % 8)) & 1
            literals.append(-(bit + 1) if value else bit + 1)
    return digest(canonical(literals))


def mask_from_variables(variables: Sequence[int]) -> bytes:
    result = bytearray(32)
    for variable in variables:
        if not 1 <= variable <= 256:
            raise FinalizationError("selector variable is outside 1..256")
        bit = variable - 1
        result[bit // 8] |= 1 << (bit % 8)
    return bytes(result)


def unhashed_sha(value: Mapping[str, Any], field: str, label: str) -> str:
    expected = value.get(field)
    if not isinstance(expected, str):
        raise FinalizationError(f"{label} hash is absent")
    payload = dict(value)
    del payload[field]
    if digest(canonical(payload)) != expected:
        raise FinalizationError(f"{label} hash differs")
    return expected


def parse_order(payload: bytes) -> list[int]:
    try:
        values = [int(line) for line in payload.decode("ascii").splitlines()]
    except (UnicodeError, ValueError) as error:
        raise FinalizationError("frozen selector order is malformed") from error
    if len(values) != 256 or set(values) != set(range(1, 257)):
        raise FinalizationError("frozen selector order is not a 256-permutation")
    return values


def derive_frozen_q1(order: Sequence[int]) -> dict[str, object]:
    initial = bytes.fromhex(M244_MASK_HEX)
    active_order = [
        variable
        for variable in order
        if initial[(variable - 1) // 8] & (1 << ((variable - 1) % 8))
    ]
    if len(active_order) != 244:
        raise FinalizationError("frozen active-order width differs")
    dropped = active_order[:128]
    drop_mask = mask_from_variables(dropped)
    query_mask = bytes(left & ~right for left, right in zip(initial, drop_mask, strict=True))
    if (
        drop_mask.hex() != DROP_MASK_HEX
        or query_mask.hex() != QUERY_MASK_HEX
        or len(dropped) != 128
        or mask_width(query_mask.hex()) != 116
        or digest(canonical(dropped)) != DROP_VARIABLES_SHA256
        or clause_sha256(query_mask.hex()) != M116_CONDITIONAL_CLAUSE_SHA256
    ):
        raise FinalizationError("frozen q1 derivation differs")
    return {
        "selector_active_width": len(active_order),
        "drop_variables": dropped,
        "drop_variables_sha256": DROP_VARIABLES_SHA256,
        "drop_width": len(dropped),
        "drop_mask_hex": drop_mask.hex(),
        "query_width": mask_width(query_mask.hex()),
        "query_mask_hex": query_mask.hex(),
        "conditional_query_clause_sha256": M116_CONDITIONAL_CLAUSE_SHA256,
    }


def load_sources() -> dict[str, Any]:
    paths = {
        "preflight": PREFLIGHT,
        "executor": EXECUTOR,
        "selector_order": SELECTOR_ORDER,
        "selector_metadata": SELECTOR_METADATA,
        "reused_source": REUSED_SOURCE,
        "reused_binary": REUSED_BINARY,
        "cnf": CNF,
        "transcript": TRANSCRIPT,
        "result": RESULT,
        "stderr": STDERR,
    }
    raw = {name: sealed(path, SEALS[name], name) for name, path in paths.items()}
    lines = raw["transcript"].splitlines(keepends=True)
    if len(lines) != 3 or any(not line.endswith(b"\n") for line in lines):
        raise FinalizationError("transcript is not exactly header, q0, q1")
    return {
        "raw": raw,
        "preflight": strict_object(raw["preflight"], "preflight"),
        "metadata": strict_object(raw["selector_metadata"], "selector metadata"),
        "result": strict_object(raw["result"], "result"),
        "header": strict_object(lines[0], "native header"),
        "q0": strict_object(lines[1], "native q0"),
        "q1": strict_object(lines[2], "native q1"),
        "raw_line_sha256s": [digest(line) for line in lines],
        "order": parse_order(raw["selector_order"]),
    }


def verify_preflight(sources: Mapping[str, Any]) -> Mapping[str, Any]:
    outer = obj(sources.get("preflight"), "preflight")
    scientific = obj(outer.get("scientific_payload"), "scientific payload")
    action = obj(scientific.get("next_action"), "next action")
    launch = obj(action.get("launch_spec"), "launch spec")
    executor_contract = obj(launch.get("executor_contract"), "executor contract")
    q1_semantics = obj(executor_contract.get("q1_semantics"), "q1 semantics")
    seals = obj(launch.get("prelaunch_seals_to_verify"), "prelaunch seals")
    resources = obj(launch.get("resource_contract"), "resource contract")
    if (
        outer.get("schema")
        != "o1-256-persistent-m244-first-deletion-preflight-envelope-v1"
        or outer.get("attempt_id") != "O1C-0151"
        or outer.get("decision") != "GO"
        or outer.get("classification") != "GO_PERSISTENT_M244_FIRST_NARROWER_Q1"
        or outer.get("scientific_payload_sha256") != digest(canonical(scientific))
        or scientific.get("schema")
        != "o1-256-persistent-m244-first-deletion-preflight-v1"
        or action.get("action_id") != "PERSISTENT_M244_FIRST_128_DELETION"
        or unhashed_sha(action, "action_sha256", "action") != ACTION_SHA256
        or action.get("candidate_key_hex") != CANDIDATE_HEX
        or action.get("initial_mask_hex") != M244_MASK_HEX
        or action.get("initial_width") != 244
        or action.get("injected_clause_sha256") != M244_CLAUSE_SHA256
        or unhashed_sha(launch, "launch_spec_sha256", "launch")
        != LAUNCH_SPEC_SHA256
        or launch.get("successor_attempt_id") != "O1C-0152"
        or executor_contract.get("boundary_command") != "c"
        or executor_contract.get("boundary_commands_written") != 1
        or executor_contract.get("scientific_query_count") != 2
        or executor_contract.get("query_two_started") is not False
        or executor_contract.get("q0_required_status") != 20
        or executor_contract.get("q0_required_result") != "same M244"
        or q1_semantics.get("attempted_drop_mask_hex") != DROP_MASK_HEX
        or q1_semantics.get("attempted_drop_width") != 128
        or q1_semantics.get("attempted_drop_variables_sha256")
        != DROP_VARIABLES_SHA256
        or q1_semantics.get("query_mask_hex") != QUERY_MASK_HEX
        or q1_semantics.get("query_width") != 116
        or q1_semantics.get("conditional_query_clause_sha256")
        != M116_CONDITIONAL_CLAUSE_SHA256
        or q1_semantics.get("selector_generation") != 887
        or q1_semantics.get("selector_order_sha256") != SEALS["selector_order"]
        or seals.get("frozen_order_sha256") != SEALS["selector_order"]
        or seals.get("frozen_metadata_sha256") != SEALS["selector_metadata"]
        or seals.get("reused_source_sha256") != SEALS["reused_source"]
        or seals.get("reused_binary_sha256") != SEALS["reused_binary"]
        or seals.get("cnf_sha256") != SEALS["cnf"]
        or resources.get("cpu_threads") != 1
        or resources.get("gpu_or_mps") is not False
        or resources.get("native_conflict_limit_per_query") != 4096
        or resources.get("scientific_wall_timeout_seconds") is not None
    ):
        raise FinalizationError("O1C-0151 frozen launch contract differs")
    raw_argv = launch.get("semantic_argv")
    if not isinstance(raw_argv, list) or not all(isinstance(value, str) for value in raw_argv):
        raise FinalizationError("launch semantic argv differs")
    recorded_q1 = action.get("q1_semantics")
    if recorded_q1 != q1_semantics:
        raise FinalizationError("duplicated preflight q1 semantics disagree")
    return launch


def verify_selector(sources: Mapping[str, Any]) -> dict[str, object]:
    metadata = obj(sources.get("metadata"), "selector metadata")
    order = sources.get("order")
    if not isinstance(order, list) or not all(isinstance(value, int) for value in order):
        raise FinalizationError("selector order differs")
    if (
        metadata.get("schema") != "o1-256-living-core-selector-order-v1"
        or metadata.get("generation") != 887
        or metadata.get("order_sha256") != SEALS["selector_order"]
    ):
        raise FinalizationError("frozen selector metadata differs")
    return derive_frozen_q1(order)


def verify_execution(
    sources: Mapping[str, Any], launch: Mapping[str, Any]
) -> dict[str, object]:
    raw = obj(sources.get("raw"), "raw sources")
    executor = raw.get("executor")
    if not isinstance(executor, bytes):
        raise FinalizationError("executor bytes differ")
    if (
        executor.count(b"subprocess.Popen(") != 1
        or executor.count(b'os.write(control_write, b"c")') != 1
    ):
        raise FinalizationError("executor single-process/boundary structure differs")
    header = obj(sources.get("header"), "header")
    q0 = obj(sources.get("q0"), "q0")
    q1 = obj(sources.get("q1"), "q1")
    result = obj(sources.get("result"), "result")
    execution = obj(result.get("execution"), "execution")
    artifacts = obj(result.get("artifacts"), "artifacts")
    boundary = obj(result.get("claim_boundary"), "claim boundary")
    selection = obj(result.get("selection"), "selection")
    q0_receipt = obj(result.get("q0_reactivation"), "q0 receipt")
    if (
        header.get("schema")
        != "o1-256-cadical-live-adaptive-core-shrinker-header-v1"
        or header.get("cadical_version") != "3.0.0"
        or header.get("variables") != 259_616
        or header.get("key_variables") != 256
        or header.get("conflict_limit_per_query") != 4096
        or header.get("query_limit") != 512
        or header.get("seed") != 0
        or header.get("candidate_hex") != CANDIDATE_HEX
        or header.get("initial_mask_hex") != M244_MASK_HEX
        or header.get("initial_width") != 244
        or header.get("initial_scheduler_order_sha256") != SEALS["selector_order"]
        or header.get("initial_scheduler_generation") != 887
        or header.get("state_lifecycle")
        != "single-process-persistent-core-and-learned-clauses"
        or header.get("target_or_reveal_consumed") is not False
        or header.get("scientific_timeout") is not None
    ):
        raise FinalizationError("O1C-0152 native header differs")
    if (
        q0.get("query_ordinal") != 0
        or q0.get("phase") != "core_feed"
        or q0.get("query_mask_hex") != M244_MASK_HEX
        or q0.get("query_width") != 244
        or q0.get("status") != 20
        or q0.get("result_core_mask_hex") != M244_MASK_HEX
        or q0.get("result_core_width") != 244
        or q0.get("active_width_after") != 244
        or q0.get("accepted") is not False
        or q0.get("delta_conflicts") != 0
        or q0.get("delta_decisions") != 0
        or q0.get("delta_propagations") != 19_651
        or q0.get("wall_microseconds") != 11_414
        or q0.get("key_model_hex") is not None
        or q0_receipt.get("query") != q0
        or q0_receipt.get("same_M244_confirmed") is not True
    ):
        raise FinalizationError("O1C-0152 q0 reactivation differs")
    if (
        q1.get("query_ordinal") != 1
        or q1.get("phase") != "chunk_deletion"
        or q1.get("block_size") != 128
        or q1.get("attempted_drop_mask_hex") != DROP_MASK_HEX
        or q1.get("query_mask_hex") != QUERY_MASK_HEX
        or q1.get("query_width") != 116
        or q1.get("status") != 0
        or q1.get("result_core_mask_hex") != ZERO_MASK_HEX
        or q1.get("result_core_width") != 0
        or q1.get("active_width_after") != 244
        or q1.get("accepted") is not False
        or q1.get("scheduler_generation") != 887
        or q1.get("scheduler_order_sha256") != SEALS["selector_order"]
        or q1.get("delta_conflicts") != 4096
        or q1.get("delta_decisions") != 49_560
        or q1.get("delta_propagations") != 12_219_113
        or q1.get("cumulative_conflicts") != 4096
        or q1.get("cumulative_decisions") != 49_560
        or q1.get("cumulative_propagations") != 12_238_764
        or q1.get("wall_microseconds") != 4_496_016
        or q1.get("peak_rss_bytes") != 412_729_344
        or q1.get("key_model_hex") is not None
        or result.get("q1") != q1
        or result.get("status") != 0
        or result.get("status0_telemetry") != result.get("q1_metrics")
        or result.get("status20_exact_gain") is not None
        or result.get("status10_public_verification") is not None
    ):
        raise FinalizationError("O1C-0152 M116 q1 telemetry differs")
    if (
        result.get("schema")
        != "o1c0152-persistent-m244-first-deletion-q1-result-v1"
        or result.get("attempt_id") != "O1C-0152"
        or execution.get("native_pid") != 39_824
        or execution.get("native_return_code") != -15
        or execution.get("query_count_executed") != 2
        or execution.get("boundary_commands_written") != 1
        or execution.get("query_two_started") is not False
        or execution.get("same_solver_instance_q0_to_q1") is not True
        or execution.get("termination_point") != "native q1 emit safe boundary"
        or execution.get("wall_seconds_including_load") != 5.09814691595966
        or execution.get("scientific_wall_timeout_seconds") is not None
        or execution.get("semantic_argv") != launch.get("semantic_argv")
        or selection.get("source_attempt_id") != "O1C-0151"
        or selection.get("action_id") != "PERSISTENT_M244_FIRST_128_DELETION"
        or selection.get("action_sha256") != ACTION_SHA256
        or selection.get("launch_spec_sha256") != LAUNCH_SPEC_SHA256
        or artifacts.get("preflight_sha256") != SEALS["preflight"]
        or artifacts.get("executor_sha256") != SEALS["executor"]
        or artifacts.get("frozen_order_sha256") != SEALS["selector_order"]
        or artifacts.get("frozen_metadata_sha256") != SEALS["selector_metadata"]
        or artifacts.get("binary_sha256") != SEALS["reused_binary"]
        or artifacts.get("cnf_sha256") != SEALS["cnf"]
        or artifacts.get("transcript_sha256") != SEALS["transcript"]
        or artifacts.get("stderr_sha256") != SEALS["stderr"]
        or artifacts.get("result_direct_clause_sha256") is not None
        or boundary.get("historical_target_or_reveal_consumed") is not False
        or boundary.get("new_exact_gain_claimed") is not False
        or boundary.get("new_exact_gain_keys") != 0
        or boundary.get("key_recovery_claimed") is not False
        or boundary.get("status0_is_telemetry_only") is not True
        or raw.get("stderr") != b""
    ):
        raise FinalizationError("O1C-0152 same-process result boundary differs")
    return {
        "native_pid": 39_824,
        "single_native_process_spawn_in_sealed_executor": True,
        "same_solver_instance_q0_to_q1": True,
        "boundary_commands_written": 1,
        "boundary_command": "c",
        "query_count_executed": 2,
        "query_two_started": False,
        "wall_seconds_including_load": 5.09814691595966,
        "peak_rss_bytes": 412_729_344,
    }


def verify() -> tuple[dict[str, Any], dict[str, object]]:
    sources = load_sources()
    launch = verify_preflight(sources)
    derivation = verify_selector(sources)
    continuity = verify_execution(sources, launch)
    assertions: dict[str, object] = {
        "schema": "o1c0152-independent-same-pid-m116-assertions-v1",
        "attempt_id": "O1C-0152",
        "classification": "PERSISTENT_M244_SAME_PID_M116_STATUS0",
        "scientific_gate": "NO_NEW_EXACT_GAIN_AT_FIXED_M116_Q1_HORIZON",
        "q0": {
            "status": 20,
            "same_exact_M244": True,
            "clause_sha256": M244_CLAUSE_SHA256,
            "conflicts": 0,
            "decisions": 0,
            "propagations": 19_651,
            "wall_microseconds": 11_414,
        },
        "persistent_transition": continuity,
        "frozen_selector_derivation": derivation,
        "q1": {
            "phase": "chunk_deletion",
            "block_size": 128,
            "query_width": 116,
            "status": 0,
            "interpretation": "telemetry only",
            "conflicts": 4096,
            "decisions": 49_560,
            "propagations": 12_219_113,
            "wall_microseconds": 4_496_016,
            "peak_rss_bytes": 412_729_344,
        },
        "independent_assertions": {
            "all_source_seals_match": True,
            "preflight_payload_action_and_launch_hashes_recomputed": True,
            "selector_is_exact_256_permutation": True,
            "selector_metadata_binds_order_and_generation_887": True,
            "first_128_active_selector_variables_rederived": True,
            "drop_and_query_masks_rederived_byte_exact": True,
            "M116_conditional_clause_sha256_recomputed": True,
            "transcript_is_exactly_header_q0_q1": True,
            "sealed_executor_contains_one_process_spawn": True,
            "sealed_executor_contains_one_boundary_write": True,
            "same_pid_q0_to_q1": True,
            "no_scientific_replay_during_finalization": True,
            "target_or_reveal_consumed": False,
        },
        "claim_boundary": {
            "q0_same_M244_is_reuse_not_new_gain": True,
            "q1_status0_is_not_unsat_or_sat": True,
            "new_exact_domain_gain": 0,
            "recovered_bits": 0,
            "recovered_keys": 0,
            "same_tuple_retry_authorized": False,
        },
        "raw_line_sha256s": sources["raw_line_sha256s"],
        "source_sha256s": dict(SEALS),
        "finalization_environment": {
            "cwd": str(ROOT),
            "python_executable": sys.executable,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "scientific_solver_calls": 0,
            "scientific_query_replays": 0,
            "process_signals": 0,
            "target_or_reveal_reads": 0,
        },
    }
    if mask_width(M244_MASK_HEX) != 244 or clause_sha256(M244_MASK_HEX) != M244_CLAUSE_SHA256:
        raise FinalizationError("independent M244 identity differs")
    return sources, assertions


def capsule(
    sources: Mapping[str, Any], assertions: Mapping[str, object]
) -> dict[str, object]:
    sys.path.insert(0, str(ROOT / "src"))
    from o1_crypto_lab.run_capsule import ClaimLevel, RunCapsuleManager

    raw = obj(sources.get("raw"), "raw sources")
    assertion_bytes = pretty(assertions)
    finalizer = Path(__file__).resolve()
    finalizer_sha = file_digest(finalizer)
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    manager = RunCapsuleManager(ROOT)
    run = manager.start(
        attempt_id="O1C-0152",
        slug="persistent-m244-same-pid-m116-status0-v1",
        commit=commit,
        hypothesis=(
            "After exact M244 reactivation, one same-process boundary continuation "
            "can test the frozen first 128-variable deletion as an M116 query."
        ),
        prediction=(
            "q0 must reproduce exact M244; q1 status0 is telemetry only, while "
            "status20 alone could support a new exact subset."
        ),
        controls=(
            "zero additional solver calls and zero scientific replay",
            "verify exactly one process spawn and one boundary command",
            "derive the first 128 active drops from the sealed selector order",
            "recompute M244 and conditional M116 clause identities",
            "claim zero gain, recovered bits, and recovered keys for status0",
        ),
        budgets={
            "maximum_additional_solver_calls": 0,
            "maximum_scientific_query_replays": 0,
            "maximum_process_signals": 0,
            "maximum_target_or_reveal_reads": 0,
            "expected_capsule_manifest_entries": 17,
        },
        source_hashes={
            **dict(SEALS),
            "finalizer": finalizer_sha,
            "independent_assertions": digest(assertion_bytes),
        },
        claim_level=ClaimLevel.VALIDATION,
        next_action=(
            "Retain the live M244 proof state and use the fixed M116 status0 "
            "telemetry to choose a materially changed deletion; do not retry it."
        ),
        config={
            "schema": "o1c0152-same-pid-m116-finalization-capsule-v1",
            "classification": "PERSISTENT_M244_SAME_PID_M116_STATUS0",
            "q0_status": 20,
            "q1_status": 0,
            "drop_width": 128,
            "q1_query_width": 116,
            "new_exact_domain_gain": 0,
            "expected_manifest_entries": 17,
        },
        command=[sys.executable, str(finalizer.relative_to(ROOT)), "--write-capsule"],
        environment={
            "scientific_solver_calls": 0,
            "scientific_query_replays": 0,
            "process_signals": 0,
            "target_or_reveal_reads": 0,
            "scientific_q0_status": 20,
            "scientific_q1_status": 0,
        },
    )
    run.append_stdout(
        "O1C-0152 verified: same PID; q0 exact M244 status20; one boundary; "
        "q1 M116 status0; new_gain=0; bits=0; keys=0.\n"
    )
    artifacts: tuple[tuple[str, bytes], ...] = (
        ("source/finalize_o1c0152.py", finalizer.read_bytes()),
        ("source/execute_o1c0152_q1.py", raw["executor"]),
        ("evidence/O1C0151_preflight.json", raw["preflight"]),
        ("evidence/selector_order_gen887.txt", raw["selector_order"]),
        ("evidence/selector_metadata_gen887.json", raw["selector_metadata"]),
        ("evidence/O1C0152_q0_q1_live.jsonl", raw["transcript"]),
        ("evidence/O1C0152_q1_result.json", raw["result"]),
        ("evidence/O1C0152_q1_stderr.log", raw["stderr"]),
        ("verification/same_pid_m116_assertions.json", assertion_bytes),
    )
    for relative, payload in artifacts:
        if not isinstance(payload, bytes):
            raise FinalizationError(f"capsule artifact {relative} is not bytes")
        run.write_artifact(relative, payload)
    finalized = run.finalize(
        metrics={
            "same_solver_instance_q0_to_q1": True,
            "boundary_commands_written": 1,
            "q0_status": 20,
            "q0_width": 244,
            "q0_conflicts": 0,
            "q0_decisions": 0,
            "q0_propagations": 19_651,
            "q0_wall_microseconds": 11_414,
            "q1_status": 0,
            "q1_drop_width": 128,
            "q1_query_width": 116,
            "q1_conflicts": 4096,
            "q1_decisions": 49_560,
            "q1_propagations": 12_219_113,
            "q1_wall_microseconds": 4_496_016,
            "wall_seconds_including_load": 5.09814691595966,
            "peak_rss_bytes": 412_729_344,
            "new_exact_domain_gain": 0,
            "recovered_bits": 0,
            "recovered_keys": 0,
            "additional_solver_calls": 0,
            "scientific_query_replays": 0,
        }
    )
    checked = manager.verify(finalized.path)
    if not checked.ok or checked.checked != 17:
        raise FinalizationError(f"capsule is not exact 17/17: {checked.describe()}")
    return {
        "capsule": str(finalized.path.relative_to(ROOT)),
        "manifest_sha256": finalized.manifest_sha256,
        "verification": checked.describe(),
        "manifest_entry_count": 17,
        "finalizer_sha256": finalizer_sha,
        "independent_assertions_sha256": digest(assertion_bytes),
        "scientific_solver_calls_during_finalization": 0,
        "scientific_query_replays": 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--verify-only", action="store_true")
    modes.add_argument("--write-capsule", action="store_true")
    arguments = parser.parse_args()
    sources, assertions = verify()
    if arguments.verify_only:
        print(json.dumps(assertions, indent=2, sort_keys=True))
    else:
        print(json.dumps(capsule(sources, assertions), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (FinalizationError, OSError, ValueError) as error:
        print(f"finalize_o1c0152: {error}", file=sys.stderr)
        raise SystemExit(1) from error
