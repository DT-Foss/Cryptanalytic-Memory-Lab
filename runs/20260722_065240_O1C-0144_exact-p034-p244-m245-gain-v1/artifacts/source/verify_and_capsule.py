#!/usr/bin/env python3
"""Verify and seal O1C-0144's exact P34 x P244 M245 gain."""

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
R0131 = RESEARCH / "O1C0131_CONTRAST_CORE_TRANSFER_RESULT_20260722.json"
R0136 = RESEARCH / "O1C0136_EXACT_CONTRAST_SQUARE_MILESTONE_RESULT_20260722.json"
R0142 = RESEARCH / "O1C0142_P110_P244_EXACT_GAIN_RESULT_20260722.json"
PREFLIGHT = RESEARCH / "O1C0143_CONTINUAL_EXACT_ROUTER_PREFLIGHT_20260722.json"
Q0_RESULT = RESEARCH / "O1C0144_P034_P244_Q0_RESULT_20260722.json"
TRANSCRIPT = RESEARCH / "O1C0144_P034_P244_Q0_20260722_LIVE.jsonl"
Q0_STDERR = RESEARCH / "O1C0144_P034_P244_Q0_STDERR_20260722.log"
EXECUTOR = ROOT / "scratch/o1c0143_continual_exact_router/execute_o1c0144_q0.py"
RESULT = RESEARCH / "O1C0144_P034_P244_EXACT_GAIN_RESULT_20260722.json"

SEALS = {
    "r0131": "db658fa68f3391ef602d788467e7af3153fe3bf38f0dd6713bd300842cecda3d",
    "r0136": "8f3188bfe30fad5430f24e8792c50be716501ea7032822e3585bb963cedf6373",
    "r0142": "406fb8c6a755987c9e03a1ff2e9caa00899849bda1649b044d7d8860b381bcd3",
    "preflight": "079651ca5c0917370af9f3a477070da554991dec6faa1de6b209269aee9f5ed0",
    "q0_result": "f2fe1b3edbffb899a9fc70bdbb049782508839dab79170437363ccfbd64d8708",
    "transcript": "a4f7d47dc677d31f0966199b1c87815fc601601d59cedcaf8f4c30341b937729",
    "stderr": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "executor": "93d987887a6cca85a9a59ff88b3f68c8811c906139bc7497fcdd4e8f259e1e02",
}
CNF_SHA = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
NATIVE_SHA = "a9ee656ca02314f166fd3d4d87289bc025a6011fd756ff453a23093dbb6f0ade"
COMMON_MASK = "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
FINAL_MASK = "00fffffffdfffffffffffffffffffffffffffffffffffffffffffffffffff77f"
FINAL_SHA = "419c83f7853e795f7f05526540dbcd541a99af35a26ca7d649876197f112239d"
FINAL_FREE = (*range(1, 9), 34, 244, 256)
COORDINATES = (*range(1, 9), 34, 110, 143, 159, 244, 256)
CORNER_SHAS = {
    "C00": "4b8a4c7a55f73ee71cbdacf4fd2539179110e8a02a55f2a469720c2945db1be2",
    "C01": "16eb25350546c4fea02557203ad36c4a00286e0a706756685ed2cff71bf04ee7",
    "C10": "da97a24df6357b59579f20992dba1e0c374f228522d5e80586542a0b2d94ee60",
    "C11": "36e372d71ee148ffbd2e0f84ea94c3ceaff678820dd65972ce47f741744e3b31",
}
EDGE_SHAS = {
    "R34_0": "a5cd502b3fd5b66b19fa45c0607fe215a69901a3d161617dd44f1afb9d1a9300",
    "R34_1": "00c6303f7b34905aef388ae159df68148480b7d6b887d85c5e6f777749408f7f",
    "R244_0": "e47a82dd4a22c79b364654a1f4e0861e51f8b0b8c36571fa3c67585fc4dfa064",
    "R244_1": "2488669e27ab82a17c179bf2a4d240a1bec316b31b9e7c78e5937ec05165e1d8",
}
OLD_FP = "bf61d8fea36e6e7302283a498d3540235a8906720ad2f7c51cb1b5bc48de780b"
NEW_FP = "56d4efebea3b2d5c9c906b72c62ba262f46e327b86a439aebe739b5c81125ff4"
COMBINED_FP = "d8f1b4e1c03a70e0fecd13d7507d48da3e60a4ffb3110feb396d1065b4c56cd7"


class VerificationError(RuntimeError):
    """A source seal, exact proof, or complete enumeration differs."""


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
        raise VerificationError("noncanonical JSON value") from error


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def file_digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            value.update(block)
    return value.hexdigest()


def sealed(path: Path, expected: str, label: str) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise VerificationError(f"{label} is not a regular file")
    payload = path.read_bytes()
    if digest(payload) != expected:
        raise VerificationError(f"{label} seal differs")
    return payload


def strict_object(payload: bytes, label: str) -> dict[str, object]:
    def pairs_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise VerificationError(f"duplicate {label} key: {key}")
            result[key] = value
        return result

    def constant(value: str) -> object:
        raise VerificationError(f"nonfinite {label} value: {value}")

    try:
        value = json.loads(
            payload.decode("ascii"),
            object_pairs_hook=pairs_hook,
            parse_constant=constant,
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"invalid {label} JSON") from error
    if not isinstance(value, dict):
        raise VerificationError(f"{label} is not an object")
    return value


def obj(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise VerificationError(f"{label} is not an object")
    return value


def integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise VerificationError(f"invalid {label}")
    return value


def hex32(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise VerificationError(f"invalid {label}")
    return value


def bit(key: bytes, variable: int) -> bool:
    index = variable - 1
    return bool((key[index // 8] >> (index % 8)) & 1)


def mask_has(mask: bytes, variable: int) -> bool:
    index = variable - 1
    return bool((mask[index // 8] >> (index % 8)) & 1)


def clause(key: bytes, mask: bytes) -> tuple[int, ...]:
    return tuple(
        -variable if bit(key, variable) else variable
        for variable in range(1, 257)
        if mask_has(mask, variable)
    )


def clause_digest(value: Sequence[int]) -> str:
    return digest(canonical(list(value)))


def free(value: Sequence[int]) -> tuple[int, ...]:
    fixed = {abs(literal) for literal in value}
    return tuple(variable for variable in range(1, 257) if variable not in fixed)


def mask_from_free(values: Sequence[int]) -> bytes:
    inventory = set(values)
    if len(inventory) != len(values):
        raise VerificationError("repeated free variable")
    output = bytearray(32)
    for variable in range(1, 257):
        if variable not in inventory:
            index = variable - 1
            output[index // 8] |= 1 << (index % 8)
    return bytes(output)


def mask_from_clause(value: Sequence[int]) -> bytes:
    output = bytearray(32)
    for literal in value:
        index = abs(literal) - 1
        output[index // 8] |= 1 << (index % 8)
    return bytes(output)


def resolve(left: Sequence[int], right: Sequence[int], pivot: int) -> tuple[int, ...]:
    first, second = set(left), set(right)
    if not (
        (pivot in first and -pivot in second)
        or (-pivot in first and pivot in second)
    ):
        raise VerificationError(f"noncomplementary pivot {pivot}")
    result = (first | second) - {pivot, -pivot}
    if any(-literal in result for literal in result):
        raise VerificationError(f"tautological pivot {pivot}")
    return tuple(sorted(result, key=abs))


def falsifies(value: Sequence[int], assignment: bytes) -> bool:
    return all(bit(assignment, abs(literal)) == (literal < 0) for literal in value)


def load() -> dict[str, Any]:
    paths = {
        "r0131": R0131,
        "r0136": R0136,
        "r0142": R0142,
        "preflight": PREFLIGHT,
        "q0_result": Q0_RESULT,
        "transcript": TRANSCRIPT,
        "stderr": Q0_STDERR,
        "executor": EXECUTOR,
    }
    raw = {name: sealed(path, SEALS[name], name) for name, path in paths.items()}
    return {
        "raw": raw,
        **{
            name: strict_object(raw[name], name)
            for name in ("r0131", "r0136", "r0142", "preflight", "q0_result")
        },
    }


def verify_q0(sources: Mapping[str, Any]) -> dict[str, object]:
    raw = obj(sources.get("raw"), "raw inputs")
    transcript = raw.get("transcript")
    if not isinstance(transcript, bytes):
        raise VerificationError("transcript bytes differ")
    lines = transcript.splitlines(keepends=True)
    if len(lines) != 2 or any(not line.endswith(b"\n") for line in lines):
        raise VerificationError("transcript is not exactly header plus q0")
    header = strict_object(lines[0], "header")
    query = strict_object(lines[1], "q0")
    result = obj(sources.get("q0_result"), "q0 result")
    artifacts = obj(result.get("artifacts"), "q0 artifacts")
    execution = obj(result.get("execution"), "q0 execution")
    selection = obj(result.get("selection"), "q0 selection")
    boundary = obj(result.get("claim_boundary"), "q0 boundary")
    expected_candidate = "3f28ee424bf1c1b82f71187b480b06937381897e553919b0a3600d746880e592"
    if (
        header.get("schema")
        != "o1-256-cadical-live-adaptive-core-shrinker-header-v1"
        or header.get("candidate_hex") != expected_candidate
        or header.get("initial_mask_hex") != COMMON_MASK
        or header.get("initial_width") != 247
        or header.get("query_limit") != 512
        or header.get("conflict_limit_per_query") != 4096
        or header.get("target_or_reveal_consumed") is not False
        or header.get("scientific_timeout") is not None
        or query != result.get("query")
        or query.get("query_ordinal") != 0
        or query.get("status") != 20
        or query.get("query_mask_hex") != COMMON_MASK
        or query.get("query_width") != 247
        or query.get("result_core_mask_hex") != COMMON_MASK
        or query.get("result_core_width") != 247
        or query.get("active_width_after") != 247
        or query.get("accepted") is not False
        or query.get("key_model_hex") is not None
        or integer(query.get("wall_microseconds"), "q0 wall") != 45_971_402
        or integer(query.get("peak_rss_bytes"), "q0 RSS") != 319_963_136
    ):
        raise VerificationError("exact q0 M247 contract differs")
    if (
        result.get("schema") != "o1c0144-exact-q0-boundary-execution-result-v1"
        or result.get("attempt_id") != "O1C-0144"
        or result.get("exact_expected_parent") is not True
        or execution.get("native_return_code") != -15
        or execution.get("query_count_executed") != 1
        or execution.get("query_one_started") is not False
        or artifacts.get("cnf_sha256") != CNF_SHA
        or artifacts.get("native_sha256") != NATIVE_SHA
        or artifacts.get("executor_sha256") != SEALS["executor"]
        or artifacts.get("transcript_sha256") != SEALS["transcript"]
        or artifacts.get("direct_clause_sha256") != CORNER_SHAS["C11"]
        or selection.get("action_id") != "COMPLETE_SQUARE_P034_P244"
        or selection.get("source_attempt_id") != "O1C-0143"
        or boundary.get("target_or_reveal_consumed") is not False
        or boundary.get("key_recovery_claimed") is not False
        or boundary.get("new_exact_gain_claimed") is not False
        or boundary.get("conditional_plus_512_promotable") is not True
        or raw.get("stderr") != b""
    ):
        raise VerificationError("q0 execution receipt differs")
    return {
        "header_raw_sha256": digest(lines[0]),
        "q0_raw_sha256": digest(lines[1]),
        "transcript_sha256": SEALS["transcript"],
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


def selected_action(sources: Mapping[str, Any]) -> Mapping[str, object]:
    outer = obj(sources.get("preflight"), "preflight")
    scientific = obj(outer.get("scientific_payload"), "scientific preflight")
    action = obj(scientific.get("next_action"), "selected action")
    projected = obj(action.get("exact_projected_coverage"), "projected coverage")
    transaction = obj(
        obj(action.get("launch_spec"), "launch spec").get("q0_transaction"),
        "q0 transaction",
    )
    if (
        outer.get("schema") != "o1-256-continual-exact-router-preflight-envelope-v1"
        or outer.get("decision") != "GO"
        or outer.get("scientific_payload_sha256") != digest(canonical(scientific))
        or action.get("action_id") != "COMPLETE_SQUARE_P034_P244"
        or action.get("pivots") != [34, 244]
        or action.get("required_new_status20_parent_count") != 1
        or transaction.get("expected_status") != 20
        or transaction.get("expected_result_mask_hex") != COMMON_MASK
        or transaction.get("expected_direct_clause_sha256") != CORNER_SHAS["C11"]
        or projected.get("existing_union_keys") != 4096
        or projected.get("intersection_keys") != 1536
        or projected.get("marginal_new_keys") != 512
        or projected.get("projected_union_keys") != 4608
        or projected.get("existing_union_ordinals_sha256") != OLD_FP
        or projected.get("projected_clause_ordinals_sha256") != NEW_FP
        or projected.get("projected_union_ordinals_sha256") != COMBINED_FP
    ):
        raise VerificationError("selected preflight action differs")
    return action


def reconstruct(
    sources: Mapping[str, Any], action: Mapping[str, object]
) -> tuple[bytes, tuple[int, ...], dict[str, tuple[int, ...]], dict[str, object]]:
    r0131 = obj(sources.get("r0131"), "R0131")
    center = obj(r0131.get("center"), "center")
    contrast = obj(r0131.get("contrast_shrink"), "contrast")
    resolution = obj(r0131.get("resolution"), "resolution")
    if (
        r0131.get("classification") != "EXACT_CONTRAST_CORE_TRANSFER"
        or obj(r0131.get("formula"), "formula").get("cnf_sha256") != CNF_SHA
        or contrast.get("shared_exact_mask_hex") != COMMON_MASK
        or contrast.get("final_width_each") != 247
    ):
        raise VerificationError("R0131 exact contract differs")
    anchor = bytes.fromhex(hex32(center.get("candidate_key_hex"), "center key"))
    center_clause = clause(anchor, bytes.fromhex(hex32(center.get("exact_mask_hex"), "center mask")))
    if len(center_clause) != 246 or center.get("free_variables") != list(free(center_clause)):
        raise VerificationError("center clause differs")
    arms_value = contrast.get("arms")
    if not isinstance(arms_value, list):
        raise VerificationError("arm inventory differs")
    arms = {
        str(obj(value, "arm").get("id")): obj(value, "arm") for value in arms_value
    }
    p034, p244 = obj(arms.get("P034"), "P034"), obj(arms.get("P244"), "P244")
    keys = {
        "C00": anchor,
        "C01": bytes.fromhex(hex32(p244.get("candidate_key_hex"), "P244 key")),
        "C10": bytes.fromhex(hex32(p034.get("candidate_key_hex"), "P034 key")),
        "C11": bytes.fromhex(
            "3f28ee424bf1c1b82f71187b480b06937381897e553919b0a3600d746880e592"
        ),
    }
    common = bytes.fromhex(COMMON_MASK)
    corners = {name: clause(key, common) for name, key in keys.items()}
    differences = {
        name: [variable for variable in range(1, 257) if bit(anchor, variable) != bit(key, variable)]
        for name, key in keys.items()
    }
    if differences != {"C00": [], "C01": [244], "C10": [34], "C11": [34, 244]}:
        raise VerificationError("corner geometry differs")
    for name, value in corners.items():
        if len(value) != 247 or clause_digest(value) != CORNER_SHAS[name]:
            raise VerificationError(f"corner {name} differs")
    parents_value = action.get("parent_inventory")
    if not isinstance(parents_value, list):
        raise VerificationError("parent inventory differs")
    parents = {
        str(obj(value, "parent").get("corner")): obj(value, "parent")
        for value in parents_value
    }
    for name in corners:
        parent = obj(parents.get(name), name)
        if (
            parent.get("candidate_key_hex") != keys[name].hex()
            or parent.get("clause_sha256") != CORNER_SHAS[name]
            or parent.get("mask_hex") != COMMON_MASK
            or parent.get("width") != 247
            or parent.get("cnf_sha256") != CNF_SHA
        ):
            raise VerificationError(f"preflight parent {name} differs")
    edges = {
        "R34_0": resolve(corners["C00"], corners["C10"], 34),
        "R34_1": resolve(corners["C01"], corners["C11"], 34),
        "R244_0": resolve(corners["C00"], corners["C01"], 244),
        "R244_1": resolve(corners["C10"], corners["C11"], 244),
    }
    for name, value in edges.items():
        if len(value) != 246 or clause_digest(value) != EDGE_SHAS[name]:
            raise VerificationError(f"edge {name} differs")
    if (
        clause_digest(edges["R34_0"]) != p034.get("derived_width246_clause_sha256")
        or clause_digest(edges["R244_0"]) != p244.get("derived_width246_clause_sha256")
    ):
        raise VerificationError("known edge receipt differs")
    path_a = resolve(edges["R34_0"], edges["R34_1"], 244)
    path_b = resolve(edges["R244_0"], edges["R244_1"], 34)
    expected = obj(obj(action.get("resolution"), "action resolution").get("expected_final"), "expected final")
    if (
        path_a != path_b
        or len(path_a) != 245
        or mask_from_clause(path_a).hex() != FINAL_MASK
        or free(path_a) != FINAL_FREE
        or clause_digest(path_a) != FINAL_SHA
        or expected.get("clause_sha256") != FINAL_SHA
        or expected.get("mask_hex") != FINAL_MASK
        or expected.get("free_variables") != list(FINAL_FREE)
    ):
        raise VerificationError("final confluent M245 clause differs")

    old: dict[str, tuple[int, ...]] = {"CENTER_M246": center_clause}
    free_by_arm = obj(resolution.get("derived_free_variables_by_arm"), "arm free variables")
    for value in arms_value:
        arm = obj(value, "old arm")
        arm_id = arm.get("id")
        if not isinstance(arm_id, str):
            raise VerificationError("arm ID differs")
        free_value = free_by_arm.get(arm_id)
        if not isinstance(free_value, list) or any(
            isinstance(item, bool) or not isinstance(item, int) for item in free_value
        ):
            raise VerificationError(f"{arm_id} free variables differ")
        key = bytes.fromhex(hex32(arm.get("candidate_key_hex"), f"{arm_id} key"))
        value_clause = clause(key, mask_from_free(free_value))
        if clause_digest(value_clause) != arm.get("derived_width246_clause_sha256"):
            raise VerificationError(f"{arm_id} old clause differs")
        old[f"{arm_id}_M246"] = value_clause
    for label, receipt, expected_sha in (
        (
            "P034_P110_M245",
            obj(sources.get("r0136"), "R0136"),
            "701ae0acffdbb8ed1d5075056a2d3b70f7e6504edfc03c50ade61f45c00cfb59",
        ),
        ("P110_P244_M245", obj(sources.get("r0142"), "R0142"), "ef1938d5a69cf92d80e7f0965b655dda8a16a6a74735abc3897fbb5d02fbf722"),
    ):
        prior = obj(receipt.get("resolution"), f"{label} resolution")
        value_clause = clause(anchor, bytes.fromhex(hex32(prior.get("final_mask_hex"), label)))
        if prior.get("final_width") != 245 or clause_digest(value_clause) != expected_sha:
            raise VerificationError(f"{label} prior clause differs")
        old[label] = value_clause
    if obj(obj(sources.get("r0142"), "R0142").get("exact_union"), "R0142 union").get(
        "combined_exact_union_keys"
    ) != 4096:
        raise VerificationError("R0142 prior union differs")
    proof = {
        "corner_clause_sha256s": CORNER_SHAS,
        "edge_clause_sha256s": EDGE_SHAS,
        "paths": [
            {
                "pivot_order": [34, 244],
                "edge_clause_sha256s": [EDGE_SHAS["R34_0"], EDGE_SHAS["R34_1"]],
                "final_clause_sha256": clause_digest(path_a),
            },
            {
                "pivot_order": [244, 34],
                "edge_clause_sha256s": [EDGE_SHAS["R244_0"], EDGE_SHAS["R244_1"]],
                "final_clause_sha256": clause_digest(path_b),
            },
        ],
        "all_pivot_orders_byte_identical": True,
    }
    return anchor, path_a, old, proof


def enumerate_union(
    anchor: bytes, old: Mapping[str, Sequence[int]], new: Sequence[int]
) -> dict[str, object]:
    coordinates = tuple(
        sorted(
            {
                variable
                for value in (*old.values(), new)
                for variable in free(value)
            }
        )
    )
    if coordinates != COORDINATES:
        raise VerificationError("coordinate union differs")
    old_members: list[int] = []
    new_members: list[int] = []
    combined_members: list[int] = []
    for ordinal in range(1 << len(coordinates)):
        assignment = bytearray(anchor)
        for offset, variable in enumerate(coordinates):
            index = variable - 1
            if (ordinal >> offset) & 1:
                assignment[index // 8] |= 1 << (index % 8)
            else:
                assignment[index // 8] &= ~(1 << (index % 8))
        encoded = bytes(assignment)
        old_hit = any(falsifies(value, encoded) for value in old.values())
        new_hit = falsifies(new, encoded)
        if old_hit:
            old_members.append(ordinal)
        if new_hit:
            new_members.append(ordinal)
        if old_hit or new_hit:
            combined_members.append(ordinal)
    old_set, new_set, combined_set = set(old_members), set(new_members), set(combined_members)
    fingerprints = {
        "old_union_ordinals_sha256": digest(canonical(old_members)),
        "new_M245_ordinals_sha256": digest(canonical(new_members)),
        "combined_union_ordinals_sha256": digest(canonical(combined_members)),
    }
    if (
        len(old_set) != 4096
        or len(new_set) != 2048
        or len(old_set & new_set) != 1536
        or len(new_set - old_set) != 512
        or len(combined_set) != 4608
        or fingerprints
        != {
            "old_union_ordinals_sha256": OLD_FP,
            "new_M245_ordinals_sha256": NEW_FP,
            "combined_union_ordinals_sha256": COMBINED_FP,
        }
    ):
        raise VerificationError("complete union enumeration differs")
    return {
        "method": "complete enumeration of all 2^14 assignments to the exact coordinate union",
        "coordinate_union": list(coordinates),
        "enumerated_assignments": 1 << len(coordinates),
        "old_exact_union_keys": len(old_set),
        "new_M245_subcube_keys": len(new_set),
        "overlap_keys": len(old_set & new_set),
        "marginal_new_keys": len(new_set - old_set),
        "combined_exact_union_keys": len(combined_set),
        "factor_vs_o1c0119_four_key_subcube": len(combined_set) // 4,
        "membership_fingerprints": fingerprints,
    }


def verify() -> dict[str, object]:
    sources = load()
    q0 = verify_q0(sources)
    action = selected_action(sources)
    anchor, final_clause, old, proof = reconstruct(sources, action)
    union = enumerate_union(anchor, old, final_clause)
    return {
        "schema": "o1-256-exact-operator-gain-milestone-v1",
        "attempt_id": "O1C-0144",
        "recorded_at": obj(sources.get("q0_result"), "q0 result").get("recorded_at"),
        "classification": "EXACT_P034_P244_TWO_PIVOT_M245_GAIN",
        "scientific_gate": "SUPPORTED",
        "formula": {
            "name": "full256-eight-block-a518b-k44",
            "cnf_sha256": CNF_SHA,
            "same_formula_for_all_four_parents_and_both_resolution_paths": True,
        },
        "source_boundary": {
            "o1c0131_receipt_sha256": SEALS["r0131"],
            "o1c0136_receipt_sha256": SEALS["r0136"],
            "o1c0142_receipt_sha256": SEALS["r0142"],
            "o1c0143_preflight_sha256": SEALS["preflight"],
            "q0_result_sha256": SEALS["q0_result"],
            "q0_transcript_sha256": SEALS["transcript"],
            "q0_stderr_sha256": SEALS["stderr"],
            "executor_sha256": SEALS["executor"],
        },
        "native_q0": q0,
        "resolution": {
            **proof,
            "final_mask_hex": FINAL_MASK,
            "final_width": 245,
            "final_free_variables": list(FINAL_FREE),
            "final_clause_sha256": FINAL_SHA,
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
            "claim": "exact same-formula M245 clause and +512 complete-key domain pruning, not key or bit recovery",
        },
        "verifier": {
            "path": str(Path(__file__).relative_to(ROOT)),
            "sha256": file_digest(Path(__file__)),
            "enumeration_uses_external_solver": False,
        },
    }


def result_bytes(value: Mapping[str, object]) -> bytes:
    return canonical(value) + b"\n"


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
            raise VerificationError(f"refusing to overwrite {path}")
        os.rename(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def verify_result(value: Mapping[str, object]) -> str:
    expected = result_bytes(value)
    actual = sealed(RESULT, digest(expected), "exact result")
    if actual != expected:
        raise VerificationError("exact result bytes differ")
    return digest(actual)


def capsule(value: Mapping[str, object]) -> dict[str, object]:
    result_sha = verify_result(value)
    sys.path.insert(0, str(ROOT / "src"))
    from o1_crypto_lab.run_capsule import ClaimLevel, RunCapsuleManager

    verifier_sha = file_digest(Path(__file__))
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    manager = RunCapsuleManager(ROOT)
    run = manager.start(
        attempt_id="O1C-0144",
        slug="exact-p034-p244-m245-gain-v1",
        commit=commit,
        hypothesis=(
            "The selected P34 x P244 fourth exact M247 corner closes a confluent "
            "M245 clause and grows the exact union by 512 complete keys."
        ),
        prediction=(
            "Both pivot orders yield 419c83f7..., with exact enumeration "
            "old=4096, overlap=1536, marginal=512, combined=4608."
        ),
        controls=(
            "zero solver calls and zero process signals during verification and finalization",
            "byte-bind the immutable two-line q0 transcript and result",
            "enumerate every assignment in the exact 14-coordinate union",
            "claim zero recovered bits and zero recovered keys",
        ),
        budgets={
            "maximum_additional_solver_calls": 0,
            "maximum_process_signals": 0,
            "maximum_target_or_reveal_reads": 0,
            "maximum_enumerated_assignments": 16_384,
        },
        source_hashes={
            "executor": SEALS["executor"],
            "o1c0131_receipt": SEALS["r0131"],
            "o1c0136_receipt": SEALS["r0136"],
            "o1c0142_receipt": SEALS["r0142"],
            "o1c0143_preflight": SEALS["preflight"],
            "q0_result": SEALS["q0_result"],
            "q0_transcript": SEALS["transcript"],
            "result": result_sha,
            "verifier": verifier_sha,
        },
        claim_level=ClaimLevel.VALIDATION,
        next_action=(
            "Ingest the new exact M245 clause and measured +512 semantic reward into "
            "the continual bounded router; do not reinterpret pruning as recovery."
        ),
        config={
            "schema": "o1c0144-exact-gain-capsule-finalization-v1",
            "result": str(RESULT.relative_to(ROOT)),
            "final_clause_sha256": FINAL_SHA,
            "old_union_keys": 4096,
            "marginal_new_keys": 512,
            "combined_union_keys": 4608,
            "expected_manifest_entries": 17,
        },
        command=[sys.executable, str(Path(__file__).relative_to(ROOT)), "--write-capsule"],
        environment={
            "scientific_solver_calls": 0,
            "process_signals": 0,
            "target_or_reveal_reads": 0,
            "enumeration_external_solver": False,
        },
    )
    run.append_stdout(
        "O1C-0144 exact gain verified: M245, old=4096, overlap=1536, "
        "marginal=512, combined=4608; recovered_bits=0; recovered_keys=0.\n"
    )
    artifacts = (
        ("results/O1C0144_P034_P244_EXACT_GAIN_RESULT_20260722.json", RESULT),
        ("source/verify_and_capsule.py", Path(__file__)),
        ("source/execute_o1c0144_q0.py", EXECUTOR),
        ("evidence/O1C0144_q0_result.json", Q0_RESULT),
        ("evidence/O1C0144_q0_transcript.jsonl", TRANSCRIPT),
        ("evidence/O1C0143_router_preflight.json", PREFLIGHT),
        ("evidence/O1C0142_exact_receipt.json", R0142),
        ("evidence/O1C0136_exact_receipt.json", R0136),
        ("evidence/O1C0131_exact_receipt.json", R0131),
    )
    for relative, path in artifacts:
        run.write_artifact(relative, path.read_bytes())
    finalized = run.finalize(
        metrics={
            "final_width": 245,
            "new_subcube_keys": 2048,
            "old_exact_union_keys": 4096,
            "overlap_keys": 1536,
            "marginal_new_keys": 512,
            "combined_exact_union_keys": 4608,
            "enumerated_assignments": 16_384,
            "q0_wall_microseconds": 45_971_402,
            "q0_peak_rss_bytes": 319_963_136,
            "additional_solver_calls": 0,
            "process_signals": 0,
            "recovered_bits": 0,
            "recovered_keys": 0,
        }
    )
    checked = manager.verify(finalized.path)
    if not checked.ok or checked.checked != 17:
        raise VerificationError(f"capsule is not exact 17/17: {checked.describe()}")
    return {
        "schema": "o1c0144-exact-gain-capsule-finalization-result-v1",
        "capsule": str(finalized.path.relative_to(ROOT)),
        "manifest_sha256": finalized.manifest_sha256,
        "verification": checked.describe(),
        "result_sha256": result_sha,
        "verifier_sha256": verifier_sha,
        "artifact_count": 9,
        "manifest_entry_count": 17,
        "scientific_solver_calls": 0,
        "process_signals": 0,
    }


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    modes = result.add_mutually_exclusive_group(required=True)
    modes.add_argument("--verify-only", action="store_true")
    modes.add_argument("--write-result", action="store_true")
    modes.add_argument("--verify-result", action="store_true")
    modes.add_argument("--write-capsule", action="store_true")
    return result


def main() -> int:
    args = parser().parse_args()
    value = verify()
    if args.verify_only:
        print(canonical(value).decode("ascii"))
    elif args.write_result:
        payload = result_bytes(value)
        atomic_create(RESULT, payload)
        print(f"{RESULT.relative_to(ROOT)} {digest(payload)}")
    elif args.verify_result:
        print(f"{RESULT.relative_to(ROOT)} {verify_result(value)} PASS")
    else:
        print(json.dumps(capsule(value), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except VerificationError as error:
        print(f"verify_and_capsule: {error}", file=sys.stderr)
        raise SystemExit(1) from error
