#!/usr/bin/env python3
"""Recompute, seal, and capsule the exact O1C-0142 P110 x P244 gain.

The verifier consumes only immutable milestone receipts, the immutable router
preflight, and the already completed query-zero transaction.  It never starts
or signals a solver and it does not read a target, reveal, or key label.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RESEARCH = ROOT / "research"

O1C0131 = RESEARCH / "O1C0131_CONTRAST_CORE_TRANSFER_RESULT_20260722.json"
O1C0136 = RESEARCH / "O1C0136_EXACT_CONTRAST_SQUARE_MILESTONE_RESULT_20260722.json"
O1C0140 = RESEARCH / "O1C0140_EXACT_OPERATOR_ROUTER_PREFLIGHT_20260722.json"
Q0_RESULT = RESEARCH / "O1C0142_P110_P244_Q0_RESULT_20260722.json"
Q0_TRANSCRIPT = RESEARCH / "O1C0142_P110_P244_Q0_LIVE_20260722.jsonl"
Q0_STDERR = RESEARCH / "O1C0142_P110_P244_Q0_STDERR_20260722.log"
EXECUTOR = HERE / "execute_q0.py"
REJECTED_STDERR = HERE / "rejected_launch/query_limit_1_stderr.log"
REJECTED_STDOUT = HERE / "rejected_launch/query_limit_1_stdout.empty"
RESULT = RESEARCH / "O1C0142_P110_P244_EXACT_GAIN_RESULT_20260722.json"

O1C0131_SHA256 = "db658fa68f3391ef602d788467e7af3153fe3bf38f0dd6713bd300842cecda3d"
O1C0136_SHA256 = "8f3188bfe30fad5430f24e8792c50be716501ea7032822e3585bb963cedf6373"
O1C0140_SHA256 = "1ec18adaad98b2ac2dd5d90dbbc60079c1f089a87dc73b68bdc0c221dc91510e"
Q0_RESULT_SHA256 = "b84f075cd594a759a9564b08408aec1e0912268516e6aa12091948fe90c853f7"
Q0_TRANSCRIPT_SHA256 = "385c4669caf5fd0f7cd07ba6f2064bc94176a707b3b26c4f5c6ff835b62d6912"
Q0_STDERR_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
EXECUTOR_SHA256 = "b091bb26c2f45e0e7ccfb77976a03b2abdae551b960888c7efb5c0c5f1c56f0a"
REJECTED_STDERR_SHA256 = "944b0734cd4c1a26cd25823279508d6ecda366df1b41472eea669ed88a0b14c3"
REJECTED_STDOUT_SHA256 = Q0_STDERR_SHA256
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
NATIVE_SHA256 = "a9ee656ca02314f166fd3d4d87289bc025a6011fd756ff453a23093dbb6f0ade"

KEY_BITS = 256
PIVOTS = (110, 244)
COMMON_MASK_HEX = "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
FINAL_MASK_HEX = "00ffffffffffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
FINAL_FREE_VARIABLES = (*range(1, 9), *PIVOTS, 256)
FINAL_CLAUSE_SHA256 = "ef1938d5a69cf92d80e7f0965b655dda8a16a6a74735abc3897fbb5d02fbf722"
COORDINATE_UNION = (*range(1, 9), 34, 110, 143, 159, 244, 256)

CORNER_SHA256S = {
    "C00": "4b8a4c7a55f73ee71cbdacf4fd2539179110e8a02a55f2a469720c2945db1be2",
    "C01": "16eb25350546c4fea02557203ad36c4a00286e0a706756685ed2cff71bf04ee7",
    "C10": "479268c35659d11ed6c7c3724233c77c1a73df98ffd15a5cccb180a0354f91d9",
    "C11": "60bb429ccafc7fb07a2b1c64b0cce303a01071c312e8b24567d5806d35ebb6cf",
}
EDGE_SHA256S = {
    "R_110_0": "5458d1f126dc7e281739bd2072e0fb5281de780d387749ea20868165af204948",
    "R_110_1": "bc0a4673c5b1ae11c246c0207dd86a3d04bb7546ed8d7bd8e25214163bb7ef03",
    "R_244_0": "e47a82dd4a22c79b364654a1f4e0861e51f8b0b8c36571fa3c67585fc4dfa064",
    "R_244_1": "efb34f407da5e2e04bd334d3dc023b8d151a0543af384d540f22834c28b630ac",
}
OLD_UNION_SHA256 = "378bf88f15f2a2794964d34bec5a7c8adc10ece795875be1bd20bf53016feb01"
NEW_CLAUSE_SHA256 = "e2581af70f2148fd4640ce1266017aae1327d709f826f85f76fd23d6bacbb874"
COMBINED_UNION_SHA256 = "bf61d8fea36e6e7302283a498d3540235a8906720ad2f7c51cb1b5bc48de780b"


class VerificationError(RuntimeError):
    """An immutable seal, exact proof step, or enumerated count differs."""


def canonical(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError) as error:
        raise VerificationError("value is not canonical finite JSON") from error


def pretty_json(value: object) -> bytes:
    return (
        json.dumps(
            value,
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).encode()


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def assert_seal(path: Path, expected: str, label: str) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise VerificationError(f"{label} is absent or not a regular file")
    payload = path.read_bytes()
    if sha256_bytes(payload) != expected:
        raise VerificationError(f"{label} seal differs")
    return payload


def strict_object(raw: bytes, label: str) -> dict[str, object]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise VerificationError(f"duplicate key in {label}: {key}")
            result[key] = value
        return result

    def reject_constant(value: str) -> object:
        raise VerificationError(f"nonfinite value in {label}: {value}")

    try:
        value = json.loads(
            raw.decode("ascii"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"invalid JSON in {label}") from error
    if not isinstance(value, dict):
        raise VerificationError(f"{label} is not an object")
    return value


def mapping(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise VerificationError(f"{label} is not an object")
    return value


def integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise VerificationError(f"invalid integer {label}")
    return value


def hex_string(value: object, size: int, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != size * 2
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise VerificationError(f"invalid hexadecimal {label}")
    return value


def key_bit(key: bytes, variable: int) -> bool:
    bit = variable - 1
    return bool((key[bit // 8] >> (bit % 8)) & 1)


def mask_has(mask: bytes, variable: int) -> bool:
    bit = variable - 1
    return bool((mask[bit // 8] >> (bit % 8)) & 1)


def clause_from_mask(key: bytes, mask: bytes) -> tuple[int, ...]:
    return tuple(
        -variable if key_bit(key, variable) else variable
        for variable in range(1, KEY_BITS + 1)
        if mask_has(mask, variable)
    )


def mask_from_clause(clause: Sequence[int]) -> bytes:
    mask = bytearray(32)
    for literal in clause:
        bit = abs(literal) - 1
        mask[bit // 8] |= 1 << (bit % 8)
    return bytes(mask)


def mask_from_free(free_variables: Sequence[int]) -> bytes:
    free = set(free_variables)
    if len(free) != len(free_variables):
        raise VerificationError("free-variable inventory repeats")
    mask = bytearray(32)
    for variable in range(1, KEY_BITS + 1):
        if variable not in free:
            bit = variable - 1
            mask[bit // 8] |= 1 << (bit % 8)
    return bytes(mask)


def free_variables(clause: Sequence[int]) -> tuple[int, ...]:
    fixed = {abs(literal) for literal in clause}
    return tuple(variable for variable in range(1, KEY_BITS + 1) if variable not in fixed)


def clause_sha256(clause: Sequence[int]) -> str:
    return sha256_bytes(canonical(list(clause)))


def resolve(left: Sequence[int], right: Sequence[int], pivot: int) -> tuple[int, ...]:
    left_set = set(left)
    right_set = set(right)
    if not (
        (pivot in left_set and -pivot in right_set)
        or (-pivot in left_set and pivot in right_set)
    ):
        raise VerificationError(f"pivot {pivot} is not complementary")
    merged = (left_set | right_set) - {pivot, -pivot}
    if any(-literal in merged for literal in merged):
        raise VerificationError(f"pivot {pivot} produced a tautological resolvent")
    return tuple(sorted(merged, key=abs))


def falsifies(clause: Sequence[int], assignment: bytes) -> bool:
    return all(key_bit(assignment, abs(literal)) == (literal < 0) for literal in clause)


def read_sources() -> dict[str, Any]:
    payloads = {
        "o1c0131": assert_seal(O1C0131, O1C0131_SHA256, "O1C-0131 receipt"),
        "o1c0136": assert_seal(O1C0136, O1C0136_SHA256, "O1C-0136 receipt"),
        "o1c0140": assert_seal(O1C0140, O1C0140_SHA256, "O1C-0140 preflight"),
        "q0_result": assert_seal(Q0_RESULT, Q0_RESULT_SHA256, "O1C-0142 q0 result"),
        "q0_transcript": assert_seal(
            Q0_TRANSCRIPT, Q0_TRANSCRIPT_SHA256, "O1C-0142 q0 transcript"
        ),
        "q0_stderr": assert_seal(Q0_STDERR, Q0_STDERR_SHA256, "O1C-0142 q0 stderr"),
        "executor": assert_seal(EXECUTOR, EXECUTOR_SHA256, "O1C-0142 executor"),
        "rejected_stderr": assert_seal(
            REJECTED_STDERR, REJECTED_STDERR_SHA256, "rejected adapter stderr"
        ),
        "rejected_stdout": assert_seal(
            REJECTED_STDOUT, REJECTED_STDOUT_SHA256, "rejected adapter stdout"
        ),
    }
    return {
        "payloads": payloads,
        "o1c0131": strict_object(payloads["o1c0131"], "O1C-0131 receipt"),
        "o1c0136": strict_object(payloads["o1c0136"], "O1C-0136 receipt"),
        "o1c0140": strict_object(payloads["o1c0140"], "O1C-0140 preflight"),
        "q0_result": strict_object(payloads["q0_result"], "O1C-0142 q0 result"),
    }


def verify_q0(sources: Mapping[str, Any]) -> dict[str, object]:
    payloads = mapping(sources.get("payloads"), "source payloads")
    transcript = payloads.get("q0_transcript")
    if not isinstance(transcript, bytes):
        raise VerificationError("q0 transcript payload differs")
    lines = transcript.splitlines(keepends=True)
    if len(lines) != 2 or any(not line.endswith(b"\n") for line in lines):
        raise VerificationError("q0 transcript is not exactly header plus query zero")
    header = strict_object(lines[0], "q0 header")
    query = strict_object(lines[1], "q0 query")
    result = mapping(sources.get("q0_result"), "q0 result")
    result_query = mapping(result.get("query"), "q0 result query")
    execution = mapping(result.get("execution"), "q0 execution")
    artifacts = mapping(result.get("artifacts"), "q0 artifacts")
    correction = mapping(result.get("adapter_correction"), "adapter correction")
    boundary = mapping(result.get("claim_boundary"), "q0 boundary")
    if (
        header.get("schema")
        != "o1-256-cadical-live-adaptive-core-shrinker-header-v1"
        or header.get("candidate_hex")
        != "3f28ee4249f1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
        or header.get("initial_mask_hex") != COMMON_MASK_HEX
        or header.get("initial_width") != 247
        or header.get("query_limit") != 512
        or header.get("conflict_limit_per_query") != 4096
        or header.get("target_or_reveal_consumed") is not False
        or header.get("scientific_timeout") is not None
        or query != result_query
        or query.get("schema") != "o1-256-cadical-core-shrinker-query-v1"
        or query.get("query_ordinal") != 0
        or query.get("status") != 20
        or query.get("query_mask_hex") != COMMON_MASK_HEX
        or query.get("query_width") != 247
        or query.get("result_core_mask_hex") != COMMON_MASK_HEX
        or query.get("result_core_width") != 247
        or query.get("active_width_after") != 247
        or query.get("accepted") is not False
        or query.get("key_model_hex") is not None
        or integer(query.get("wall_microseconds"), "q0 wall") != 47_549_142
        or integer(query.get("peak_rss_bytes"), "q0 peak RSS") != 346_144_768
    ):
        raise VerificationError("native q0 exact-M247 contract differs")
    if (
        result.get("schema") != "o1c0142-exact-q0-boundary-execution-result-v1"
        or result.get("attempt_id") != "O1C-0142"
        or result.get("status") != 20
        or result.get("exact_expected_parent") is not True
        or execution.get("native_return_code") != -15
        or execution.get("query_count_executed") != 1
        or execution.get("query_one_started") is not False
        or execution.get("termination_point") != "native emit safe-boundary after query zero"
        or artifacts.get("cnf_sha256") != CNF_SHA256
        or artifacts.get("native_sha256") != NATIVE_SHA256
        or artifacts.get("executor_sha256") != EXECUTOR_SHA256
        or artifacts.get("transcript_sha256") != Q0_TRANSCRIPT_SHA256
        or artifacts.get("transcript_bytes") != len(transcript)
        or artifacts.get("stderr_sha256") != Q0_STDERR_SHA256
        or artifacts.get("direct_clause_sha256") != CORNER_SHA256S["C11"]
        or boundary.get("target_or_reveal_consumed") is not False
        or boundary.get("key_recovery_claimed") is not False
        or boundary.get("new_exact_gain_claimed") is not False
        or boundary.get("conditional_plus_512_promotable") is not True
    ):
        raise VerificationError("q0 execution receipt differs")
    rejected_stderr = payloads.get("rejected_stderr")
    rejected_stdout = payloads.get("rejected_stdout")
    q0_stderr = payloads.get("q0_stderr")
    if (
        correction.get("rejected_field") != "native --query-limit 1"
        or correction.get("native_frozen_value") != 512
        or correction.get("operator_candidate_mask_or_solver_budget_changed") is not False
        or correction.get("rejected_attempt_entered_solver") is not False
        or rejected_stderr
        != b"cadical_live_adaptive_core_shrinker: frozen conflict limit, query limit, or seed differs\n"
        or rejected_stdout != b""
        or q0_stderr != b""
    ):
        raise VerificationError("adapter correction provenance differs")
    return {
        "header_raw_sha256": sha256_bytes(lines[0]),
        "query_raw_sha256": sha256_bytes(lines[1]),
        "transcript_sha256": Q0_TRANSCRIPT_SHA256,
        "transcript_bytes": len(transcript),
        "scheduler_generation": query.get("scheduler_generation"),
        "scheduler_order_sha256": query.get("scheduler_order_sha256"),
        "wall_microseconds": query.get("wall_microseconds"),
        "wall_seconds": integer(query.get("wall_microseconds"), "q0 wall") / 1_000_000,
        "wall_seconds_including_native_load": execution.get("wall_seconds_including_native_load"),
        "delta_conflicts": query.get("delta_conflicts"),
        "delta_decisions": query.get("delta_decisions"),
        "delta_propagations": query.get("delta_propagations"),
        "peak_rss_bytes": query.get("peak_rss_bytes"),
    }


def verify_preflight(sources: Mapping[str, Any]) -> Mapping[str, object]:
    outer = mapping(sources.get("o1c0140"), "O1C-0140 outer preflight")
    scientific = mapping(outer.get("scientific_payload"), "O1C-0140 scientific payload")
    action = mapping(scientific.get("next_action"), "O1C-0140 selected action")
    launch = mapping(action.get("launch_spec"), "O1C-0140 launch spec")
    transaction = mapping(launch.get("q0_transaction"), "O1C-0140 q0 transaction")
    projected = mapping(action.get("exact_projected_coverage"), "projected coverage")
    if (
        outer.get("schema") != "o1-256-exact-operator-router-preflight-envelope-v1"
        or outer.get("decision") != "GO"
        or outer.get("classification") != "GO_BOUNDED_EXACT_OPERATOR_ROUTER"
        or outer.get("scientific_payload_sha256") != sha256_bytes(canonical(scientific))
        or action.get("action_id") != "OVERLAPPING_FACE_P110_P244"
        or action.get("pivots") != list(PIVOTS)
        or action.get("required_new_status20_parent_count") != 1
        or transaction.get("expected_status") != 20
        or transaction.get("expected_result_mask_hex") != COMMON_MASK_HEX
        or transaction.get("expected_result_width") != 247
        or transaction.get("expected_direct_clause_sha256") != CORNER_SHA256S["C11"]
        or projected.get("existing_union_keys") != 3584
        or projected.get("intersection_keys") != 1536
        or projected.get("marginal_new_keys") != 512
        or projected.get("projected_union_keys") != 4096
        or projected.get("existing_union_ordinals_sha256") != OLD_UNION_SHA256
        or projected.get("projected_clause_ordinals_sha256") != NEW_CLAUSE_SHA256
        or projected.get("projected_union_ordinals_sha256") != COMBINED_UNION_SHA256
    ):
        raise VerificationError("O1C-0140 selected-action contract differs")
    return action


def reconstruct_square(
    sources: Mapping[str, Any], action: Mapping[str, object]
) -> tuple[dict[str, tuple[int, ...]], tuple[int, ...], dict[str, object]]:
    receipt = mapping(sources.get("o1c0131"), "O1C-0131 receipt")
    center = mapping(receipt.get("center"), "O1C-0131 center")
    contrast = mapping(receipt.get("contrast_shrink"), "O1C-0131 contrast")
    resolution = mapping(receipt.get("resolution"), "O1C-0131 resolution")
    if (
        receipt.get("classification") != "EXACT_CONTRAST_CORE_TRANSFER"
        or mapping(receipt.get("formula"), "O1C-0131 formula").get("cnf_sha256")
        != CNF_SHA256
        or contrast.get("shared_exact_mask_hex") != COMMON_MASK_HEX
        or contrast.get("final_width_each") != 247
        or resolution.get("derived_width_each") != 246
    ):
        raise VerificationError("O1C-0131 exact contrast contract differs")

    center_key = bytes.fromhex(hex_string(center.get("candidate_key_hex"), 32, "center key"))
    center_mask = bytes.fromhex(hex_string(center.get("exact_mask_hex"), 32, "center mask"))
    common_mask = bytes.fromhex(COMMON_MASK_HEX)
    center_clause = clause_from_mask(center_key, center_mask)
    c00 = clause_from_mask(center_key, common_mask)
    if (
        center.get("width") != 246
        or center.get("free_variables") != list(free_variables(center_clause))
        or not set(center_clause).issubset(c00)
        or {abs(value) for value in set(c00) - set(center_clause)} != {143}
    ):
        raise VerificationError("C00 sound center specialization differs")

    arms_value = contrast.get("arms")
    if not isinstance(arms_value, list):
        raise VerificationError("O1C-0131 arm inventory differs")
    arms = {
        str(mapping(value, "contrast arm").get("id")): mapping(value, "contrast arm")
        for value in arms_value
    }
    p110 = mapping(arms.get("P110"), "P110 arm")
    p244 = mapping(arms.get("P244"), "P244 arm")
    c10_key = bytes.fromhex(hex_string(p110.get("candidate_key_hex"), 32, "P110 key"))
    c01_key = bytes.fromhex(hex_string(p244.get("candidate_key_hex"), 32, "P244 key"))
    c11_key = bytes.fromhex(
        "3f28ee4249f1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
    )
    clauses = {
        "C00": c00,
        "C01": clause_from_mask(c01_key, common_mask),
        "C10": clause_from_mask(c10_key, common_mask),
        "C11": clause_from_mask(c11_key, common_mask),
    }
    keys = {"C00": center_key, "C01": c01_key, "C10": c10_key, "C11": c11_key}
    differences = {
        name: [
            variable
            for variable in range(1, KEY_BITS + 1)
            if key_bit(center_key, variable) != key_bit(key, variable)
        ]
        for name, key in keys.items()
    }
    if differences != {"C00": [], "C01": [244], "C10": [110], "C11": [110, 244]}:
        raise VerificationError("four-corner coordinate square differs")
    for name, clause in clauses.items():
        if (
            len(clause) != 247
            or mask_from_clause(clause).hex() != COMMON_MASK_HEX
            or clause_sha256(clause) != CORNER_SHA256S[name]
        ):
            raise VerificationError(f"corner {name} exact clause differs")

    parents_value = action.get("parent_inventory")
    if not isinstance(parents_value, list):
        raise VerificationError("preflight parent inventory differs")
    parents = {
        str(mapping(value, "preflight parent").get("corner")): mapping(
            value, "preflight parent"
        )
        for value in parents_value
    }
    for name in clauses:
        parent = mapping(parents.get(name), f"preflight {name}")
        if (
            parent.get("candidate_key_hex") != keys[name].hex()
            or parent.get("clause_sha256") != CORNER_SHA256S[name]
            or parent.get("mask_hex") != COMMON_MASK_HEX
            or parent.get("width") != 247
            or parent.get("cnf_sha256") != CNF_SHA256
        ):
            raise VerificationError(f"preflight parent {name} differs")

    r_110_0 = resolve(clauses["C00"], clauses["C10"], 110)
    r_110_1 = resolve(clauses["C01"], clauses["C11"], 110)
    r_244_0 = resolve(clauses["C00"], clauses["C01"], 244)
    r_244_1 = resolve(clauses["C10"], clauses["C11"], 244)
    edges = {
        "R_110_0": r_110_0,
        "R_110_1": r_110_1,
        "R_244_0": r_244_0,
        "R_244_1": r_244_1,
    }
    for name, clause in edges.items():
        if len(clause) != 246 or clause_sha256(clause) != EDGE_SHA256S[name]:
            raise VerificationError(f"edge resolvent {name} differs")
    if (
        clause_sha256(r_110_0) != p110.get("derived_width246_clause_sha256")
        or clause_sha256(r_244_0) != p244.get("derived_width246_clause_sha256")
    ):
        raise VerificationError("known O1C-0131 edge provenance differs")

    path_110_244 = resolve(r_110_0, r_110_1, 244)
    path_244_110 = resolve(r_244_0, r_244_1, 110)
    if (
        path_110_244 != path_244_110
        or len(path_110_244) != 245
        or mask_from_clause(path_110_244).hex() != FINAL_MASK_HEX
        or free_variables(path_110_244) != FINAL_FREE_VARIABLES
        or clause_sha256(path_110_244) != FINAL_CLAUSE_SHA256
    ):
        raise VerificationError("confluent final M245 clause differs")
    expected = mapping(mapping(action.get("resolution"), "action resolution").get("expected_final"), "expected final")
    if (
        expected.get("clause_sha256") != FINAL_CLAUSE_SHA256
        or expected.get("mask_hex") != FINAL_MASK_HEX
        or expected.get("width") != 245
        or expected.get("free_variables") != list(FINAL_FREE_VARIABLES)
    ):
        raise VerificationError("router expected final differs")
    return clauses, path_110_244, {
        "corner_clause_sha256s": CORNER_SHA256S,
        "edge_clause_sha256s": EDGE_SHA256S,
        "paths": [
            {
                "pivot_order": [110, 244],
                "edge_clause_sha256s": [EDGE_SHA256S["R_110_0"], EDGE_SHA256S["R_110_1"]],
                "final_clause_sha256": clause_sha256(path_110_244),
            },
            {
                "pivot_order": [244, 110],
                "edge_clause_sha256s": [EDGE_SHA256S["R_244_0"], EDGE_SHA256S["R_244_1"]],
                "final_clause_sha256": clause_sha256(path_244_110),
            },
        ],
        "all_pivot_orders_byte_identical": True,
    }


def reconstruct_old_clauses(sources: Mapping[str, Any]) -> dict[str, tuple[int, ...]]:
    receipt = mapping(sources.get("o1c0131"), "O1C-0131 receipt")
    prior_square = mapping(sources.get("o1c0136"), "O1C-0136 receipt")
    center = mapping(receipt.get("center"), "O1C-0131 center")
    contrast = mapping(receipt.get("contrast_shrink"), "O1C-0131 contrast")
    resolution = mapping(receipt.get("resolution"), "O1C-0131 resolution")
    anchor = bytes.fromhex(hex_string(center.get("candidate_key_hex"), 32, "center key"))
    center_mask = bytes.fromhex(hex_string(center.get("exact_mask_hex"), 32, "center mask"))
    old = {"CENTER_M246": clause_from_mask(anchor, center_mask)}
    free_by_arm = mapping(resolution.get("derived_free_variables_by_arm"), "free variables by arm")
    arms_value = contrast.get("arms")
    if not isinstance(arms_value, list):
        raise VerificationError("old arm inventory differs")
    for value in arms_value:
        arm = mapping(value, "old contrast arm")
        arm_id = arm.get("id")
        if not isinstance(arm_id, str):
            raise VerificationError("old arm ID differs")
        free_value = free_by_arm.get(arm_id)
        if not isinstance(free_value, list) or any(
            isinstance(item, bool) or not isinstance(item, int) for item in free_value
        ):
            raise VerificationError(f"old {arm_id} free variables differ")
        candidate = bytes.fromhex(
            hex_string(arm.get("candidate_key_hex"), 32, f"old {arm_id} key")
        )
        clause = clause_from_mask(candidate, mask_from_free(free_value))
        if clause_sha256(clause) != arm.get("derived_width246_clause_sha256"):
            raise VerificationError(f"old {arm_id} clause differs")
        old[f"{arm_id}_M246"] = clause
    prior_resolution = mapping(prior_square.get("resolution"), "prior square resolution")
    prior_clause = clause_from_mask(
        anchor,
        bytes.fromhex(hex_string(prior_resolution.get("final_mask_hex"), 32, "prior square mask")),
    )
    if (
        prior_resolution.get("final_width") != 245
        or prior_resolution.get("final_free_variables") != [*range(1, 9), 34, 110, 256]
        or clause_sha256(prior_clause) != prior_resolution.get("final_clause_sha256")
        or clause_sha256(prior_clause)
        != "701ae0acffdbb8ed1d5075056a2d3b70f7e6504edfc03c50ade61f45c00cfb59"
        or mapping(prior_square.get("exact_union"), "prior exact union").get(
            "combined_exact_union_keys"
        )
        != 3584
    ):
        raise VerificationError("prior O1C-0136 square receipt differs")
    old["P034_P110_M245"] = prior_clause
    return old


def enumerate_union(
    old_clauses: Mapping[str, Sequence[int]], new_clause: Sequence[int], anchor: bytes
) -> dict[str, object]:
    coordinate_union = tuple(
        sorted(
            {
                variable
                for clause in (*old_clauses.values(), new_clause)
                for variable in free_variables(clause)
            }
        )
    )
    if coordinate_union != COORDINATE_UNION:
        raise VerificationError("exact coordinate union differs")
    old_members: list[int] = []
    new_members: list[int] = []
    combined_members: list[int] = []
    for ordinal in range(1 << len(coordinate_union)):
        assignment = bytearray(anchor)
        for offset, variable in enumerate(coordinate_union):
            bit = variable - 1
            if (ordinal >> offset) & 1:
                assignment[bit // 8] |= 1 << (bit % 8)
            else:
                assignment[bit // 8] &= ~(1 << (bit % 8))
        encoded = bytes(assignment)
        old = any(falsifies(clause, encoded) for clause in old_clauses.values())
        new = falsifies(new_clause, encoded)
        if old:
            old_members.append(ordinal)
        if new:
            new_members.append(ordinal)
        if old or new:
            combined_members.append(ordinal)
    old_set = set(old_members)
    new_set = set(new_members)
    combined_set = set(combined_members)
    fingerprints = {
        "old_union_ordinals_sha256": sha256_bytes(canonical(old_members)),
        "new_M245_ordinals_sha256": sha256_bytes(canonical(new_members)),
        "combined_union_ordinals_sha256": sha256_bytes(canonical(combined_members)),
    }
    if (
        len(old_set) != 3584
        or len(new_set) != 2048
        or len(old_set & new_set) != 1536
        or len(new_set - old_set) != 512
        or len(combined_set) != 4096
        or fingerprints["old_union_ordinals_sha256"] != OLD_UNION_SHA256
        or fingerprints["new_M245_ordinals_sha256"] != NEW_CLAUSE_SHA256
        or fingerprints["combined_union_ordinals_sha256"] != COMBINED_UNION_SHA256
    ):
        raise VerificationError("exact union accounting differs")
    return {
        "method": "complete enumeration over all 2^14 assignments to the union of exact clause-free coordinates",
        "coordinate_union": list(coordinate_union),
        "enumerated_assignments": 1 << len(coordinate_union),
        "old_exact_union_keys": len(old_set),
        "new_M245_subcube_keys": len(new_set),
        "overlap_keys": len(old_set & new_set),
        "marginal_new_keys": len(new_set - old_set),
        "combined_exact_union_keys": len(combined_set),
        "factor_vs_o1c0119_four_key_subcube": len(combined_set) // 4,
        "membership_fingerprints": fingerprints,
    }


def adapter_provenance(sources: Mapping[str, Any]) -> dict[str, object]:
    payloads = mapping(sources.get("payloads"), "source payloads")
    result = mapping(sources.get("q0_result"), "q0 result")
    correction = mapping(result.get("adapter_correction"), "adapter correction")
    rejected_stderr = payloads.get("rejected_stderr")
    rejected_stdout = payloads.get("rejected_stdout")
    q0_stderr = payloads.get("q0_stderr")
    if not all(isinstance(value, bytes) for value in (rejected_stderr, rejected_stdout, q0_stderr)):
        raise VerificationError("adapter byte evidence differs")
    return {
        "schema": "o1c0142-adapter-correction-provenance-v1",
        "correction": dict(correction),
        "rejected_pre_solver_launch": {
            "entered_solver": False,
            "stderr_path": str(REJECTED_STDERR.relative_to(ROOT)),
            "stderr_bytes": len(rejected_stderr),
            "stderr_sha256": sha256_bytes(rejected_stderr),
            "stderr_utf8": rejected_stderr.decode("utf-8"),
            "stdout_path": str(REJECTED_STDOUT.relative_to(ROOT)),
            "stdout_bytes": len(rejected_stdout),
            "stdout_sha256": sha256_bytes(rejected_stdout),
        },
        "accepted_q0_adapter": {
            "executor_path": str(EXECUTOR.relative_to(ROOT)),
            "executor_sha256": EXECUTOR_SHA256,
            "stderr_path": str(Q0_STDERR.relative_to(ROOT)),
            "stderr_bytes": len(q0_stderr),
            "stderr_sha256": sha256_bytes(q0_stderr),
            "query_count": 1,
            "query_one_started": False,
        },
    }


def verify() -> dict[str, object]:
    sources = read_sources()
    q0 = verify_q0(sources)
    action = verify_preflight(sources)
    _corners, final_clause, paths = reconstruct_square(sources, action)
    old_clauses = reconstruct_old_clauses(sources)
    center = mapping(mapping(sources.get("o1c0131"), "O1C-0131").get("center"), "center")
    anchor = bytes.fromhex(hex_string(center.get("candidate_key_hex"), 32, "anchor"))
    union = enumerate_union(old_clauses, final_clause, anchor)
    provenance = adapter_provenance(sources)
    return {
        "schema": "o1-256-exact-operator-gain-milestone-v1",
        "attempt_id": "O1C-0142",
        "recorded_at": mapping(sources.get("q0_result"), "q0 result").get("recorded_at"),
        "classification": "EXACT_P110_P244_TWO_PIVOT_M245_GAIN",
        "scientific_gate": "SUPPORTED",
        "formula": {
            "name": "full256-eight-block-a518b-k44",
            "cnf_sha256": CNF_SHA256,
            "same_formula_for_all_four_parents_and_both_resolution_paths": True,
        },
        "source_boundary": {
            "o1c0131_receipt_sha256": O1C0131_SHA256,
            "o1c0136_receipt_sha256": O1C0136_SHA256,
            "o1c0140_router_preflight_sha256": O1C0140_SHA256,
            "q0_result_sha256": Q0_RESULT_SHA256,
            "q0_transcript_sha256": Q0_TRANSCRIPT_SHA256,
            "q0_stderr_sha256": Q0_STDERR_SHA256,
            "executor_sha256": EXECUTOR_SHA256,
            "rejected_launch_stderr_sha256": REJECTED_STDERR_SHA256,
            "rejected_launch_stdout_sha256": REJECTED_STDOUT_SHA256,
        },
        "native_q0": q0,
        "adapter_correction": provenance,
        "resolution": {
            **paths,
            "final_mask_hex": FINAL_MASK_HEX,
            "final_width": 245,
            "final_free_variables": list(FINAL_FREE_VARIABLES),
            "final_clause_sha256": FINAL_CLAUSE_SHA256,
            "new_excluded_subcube_keys": 2048,
        },
        "exact_union": union,
        "boundaries": {
            "historical_reveal_read": False,
            "target_or_reveal_consumed": False,
            "page_consumed": False,
            "native_solver_queries_in_scientific_transaction": 1,
            "additional_solver_queries_during_verification_or_finalization": 0,
            "active_processes_stopped_or_signaled_during_verification_or_finalization": [],
            "recovered_bits": 0,
            "recovered_keys": 0,
            "key_recovery_claimed": False,
            "claim": "exact same-formula M245 clause and +512 exact complete-key domain pruning, not key or bit recovery",
        },
        "verifier": {
            "path": str(Path(__file__).relative_to(ROOT)),
            "sha256": sha256_path(Path(__file__)),
            "enumeration_uses_external_solver": False,
        },
    }


def atomic_create(path: Path, payload: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o444,
    )
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if path.exists():
            raise VerificationError(f"refusing to overwrite immutable output: {path}")
        os.rename(temporary, path)
        parent_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def result_payload(result: Mapping[str, object]) -> bytes:
    return canonical(result) + b"\n"


def verify_existing_result(result: Mapping[str, object]) -> str:
    payload = result_payload(result)
    sealed = assert_seal(RESULT, sha256_bytes(payload), "O1C-0142 exact-gain result")
    if sealed != payload:
        raise VerificationError("O1C-0142 exact-gain result bytes differ")
    return sha256_bytes(payload)


def build_capsule(result: Mapping[str, object]) -> dict[str, object]:
    result_sha = verify_existing_result(result)
    sources = read_sources()
    provenance = adapter_provenance(sources)
    sys.path.insert(0, str(ROOT / "src"))
    from o1_crypto_lab.run_capsule import ClaimLevel, RunCapsuleManager

    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    verifier_sha = sha256_path(Path(__file__))
    manager = RunCapsuleManager(ROOT)
    capsule = manager.start(
        attempt_id="O1C-0142",
        slug="exact-p110-p244-m245-gain-v1",
        commit=commit,
        hypothesis=(
            "The router-selected P110 x P244 fourth exact M247 corner closes a "
            "confluent M245 clause and increases the sealed exact union by 512 keys."
        ),
        prediction=(
            "Both pivot orders yield ef1938d5..., and exhaustive 2^14 enumeration "
            "reproduces old=3584, overlap=1536, marginal=512, combined=4096."
        ),
        controls=(
            "perform zero solver calls and zero process signals during verification and capsule finalization",
            "bind the immutable q0 result and exact two-line raw transcript byte-for-byte",
            "enumerate every assignment in the exact 14-coordinate union",
            "state explicitly that zero bits and zero keys were recovered",
            "retain the rejected pre-solver query-limit adapter correction as provenance",
        ),
        budgets={
            "maximum_additional_solver_calls": 0,
            "maximum_process_signals": 0,
            "maximum_target_or_reveal_reads": 0,
            "maximum_enumerated_assignments": 16_384,
        },
        source_hashes={
            "executor": EXECUTOR_SHA256,
            "o1c0131_receipt": O1C0131_SHA256,
            "o1c0136_receipt": O1C0136_SHA256,
            "o1c0140_preflight": O1C0140_SHA256,
            "q0_result": Q0_RESULT_SHA256,
            "q0_transcript": Q0_TRANSCRIPT_SHA256,
            "rejected_adapter_stderr": REJECTED_STDERR_SHA256,
            "result": result_sha,
            "verifier": verifier_sha,
        },
        claim_level=ClaimLevel.VALIDATION,
        next_action=(
            "Feed the new exact M245 clause and measured +512 gain into the bounded "
            "operator state; continue the 256-bit moonshot without treating pruning as recovery."
        ),
        config={
            "schema": "o1c0142-exact-gain-capsule-finalization-v1",
            "scientific_attempt_id": "O1C-0142",
            "result": str(RESULT.relative_to(ROOT)),
            "final_clause_sha256": FINAL_CLAUSE_SHA256,
            "old_union_keys": 3584,
            "marginal_new_keys": 512,
            "combined_union_keys": 4096,
            "expected_capsule_manifest_entries": 17,
        },
        command=[sys.executable, str(Path(__file__).relative_to(ROOT)), "--write-capsule"],
        environment={
            "scientific_solver_calls": 0,
            "process_signals": 0,
            "target_or_reveal_reads": 0,
            "enumeration_external_solver": False,
        },
    )
    capsule.append_stdout(
        "O1C-0142 exact gain verified: M245, old=3584, overlap=1536, "
        "marginal=512, combined=4096; recovered_bits=0; recovered_keys=0.\n"
    )
    capsule.write_artifact("results/O1C0142_P110_P244_EXACT_GAIN_RESULT_20260722.json", RESULT.read_bytes())
    capsule.write_artifact("source/verify_exact_gain.py", Path(__file__).read_bytes())
    capsule.write_artifact("source/execute_q0.py", EXECUTOR.read_bytes())
    capsule.write_artifact("evidence/O1C0142_q0_result.json", Q0_RESULT.read_bytes())
    capsule.write_artifact("evidence/O1C0142_q0_transcript.jsonl", Q0_TRANSCRIPT.read_bytes())
    capsule.write_artifact("evidence/adapter_correction_provenance.json", pretty_json(provenance))
    capsule.write_artifact("evidence/O1C0140_router_preflight.json", O1C0140.read_bytes())
    capsule.write_artifact("evidence/O1C0131_exact_receipt.json", O1C0131.read_bytes())
    capsule.write_artifact("evidence/O1C0136_exact_receipt.json", O1C0136.read_bytes())
    finalized = capsule.finalize(
        metrics={
            "final_width": 245,
            "new_subcube_keys": 2048,
            "old_exact_union_keys": 3584,
            "overlap_keys": 1536,
            "marginal_new_keys": 512,
            "combined_exact_union_keys": 4096,
            "enumerated_assignments": 16_384,
            "q0_wall_microseconds": 47_549_142,
            "q0_peak_rss_bytes": 346_144_768,
            "additional_solver_calls": 0,
            "process_signals": 0,
            "recovered_bits": 0,
            "recovered_keys": 0,
        }
    )
    verification = manager.verify(finalized.path)
    if not verification.ok or verification.checked != 17:
        raise VerificationError(
            f"capsule verification differs from 17/17: {verification.describe()}"
        )
    return {
        "schema": "o1c0142-exact-gain-capsule-finalization-result-v1",
        "capsule": str(finalized.path.relative_to(ROOT)),
        "manifest_sha256": finalized.manifest_sha256,
        "verification": verification.describe(),
        "result_sha256": result_sha,
        "verifier_sha256": verifier_sha,
        "artifact_count": 9,
        "manifest_entry_count": 17,
        "scientific_solver_calls": 0,
        "process_signals": 0,
    }


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    mode = result.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify-only", action="store_true")
    mode.add_argument("--write-result", action="store_true")
    mode.add_argument("--verify-result", action="store_true")
    mode.add_argument("--write-capsule", action="store_true")
    return result


def main() -> int:
    args = parser().parse_args()
    verified = verify()
    if args.verify_only:
        print(canonical(verified).decode("ascii"))
        return 0
    if args.write_result:
        payload = result_payload(verified)
        atomic_create(RESULT, payload)
        print(f"{RESULT.relative_to(ROOT)} {sha256_bytes(payload)}")
        return 0
    if args.verify_result:
        print(f"{RESULT.relative_to(ROOT)} {verify_existing_result(verified)} PASS")
        return 0
    print(json.dumps(build_capsule(verified), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except VerificationError as error:
        print(f"verify_exact_gain: {error}", file=sys.stderr)
        raise SystemExit(1) from error
