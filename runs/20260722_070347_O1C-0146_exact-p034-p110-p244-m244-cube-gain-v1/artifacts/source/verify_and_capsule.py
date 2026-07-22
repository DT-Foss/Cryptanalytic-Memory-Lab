#!/usr/bin/env python3
"""Verify all six O1C-0146 cube paths, enumerate the gain, and seal it."""

from __future__ import annotations

import argparse
import importlib.util
import itertools
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RESEARCH = ROOT / "research"
BASE = ROOT / "scratch/o1c0144_exact_gain/verify_and_capsule.py"
R0131 = RESEARCH / "O1C0131_CONTRAST_CORE_TRANSFER_RESULT_20260722.json"
R0136 = RESEARCH / "O1C0136_EXACT_CONTRAST_SQUARE_MILESTONE_RESULT_20260722.json"
R0142 = RESEARCH / "O1C0142_P110_P244_EXACT_GAIN_RESULT_20260722.json"
R0144 = RESEARCH / "O1C0144_P034_P244_EXACT_GAIN_RESULT_20260722.json"
PREFLIGHT = RESEARCH / "O1C0145_CUBE_CLOSURE_ROUTER_PREFLIGHT_20260722.json"
Q0_RESULT = RESEARCH / "O1C0146_P034_P110_P244_Q0_RESULT_20260722.json"
TRANSCRIPT = RESEARCH / "O1C0146_P034_P110_P244_Q0_20260722_LIVE.jsonl"
Q0_STDERR = RESEARCH / "O1C0146_P034_P110_P244_Q0_STDERR_20260722.log"
EXECUTOR = ROOT / "scratch/o1c0145_cube_closure_router/execute_o1c0146_q0.py"
RESULT = RESEARCH / "O1C0146_P034_P110_P244_EXACT_GAIN_RESULT_20260722.json"

SEALS = {
    "base": "45e4cc357d2715f98183fc78f932d53ffc0ebb49492b8471f7ea58b6190e58a0",
    "r0131": "db658fa68f3391ef602d788467e7af3153fe3bf38f0dd6713bd300842cecda3d",
    "r0136": "8f3188bfe30fad5430f24e8792c50be716501ea7032822e3585bb963cedf6373",
    "r0142": "406fb8c6a755987c9e03a1ff2e9caa00899849bda1649b044d7d8860b381bcd3",
    "r0144": "f9bec3dd495eabd393eff0888d209a9629487d0cc4ccde8db1a743d7d8216599",
    "preflight": "9d15da6abab41bb3d8e872f6a38454de4183d39010e395f1dfb45cd9954832d9",
    "q0_result": "bdbcf6348a643eaaf871e7aa86ce54dbacfe090f1ae8d831aac26fd1a44243b3",
    "transcript": "972ca839a0ad921689bf8248ed32536dcc1d1cc5352c90ae4c5ec570664034e0",
    "stderr": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "executor": "2cb5a5a0908124903ce244ccde96bdeb534863c5b9528a80173fa9bbbc4a9b92",
}
CNF_SHA = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
NATIVE_SHA = "a9ee656ca02314f166fd3d4d87289bc025a6011fd756ff453a23093dbb6f0ade"
COMMON_MASK = "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
FINAL_MASK = "00fffffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
FINAL_SHA = "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047"
FINAL_FREE = (*range(1, 9), 34, 110, 244, 256)
PIVOTS = (34, 110, 244)
COORDINATES = (*range(1, 9), 34, 110, 143, 159, 244, 256)
OLD_FP = "d8f1b4e1c03a70e0fecd13d7507d48da3e60a4ffb3110feb396d1065b4c56cd7"
NEW_FP = "ec5b9aa5eeb577d8b206fb1cb31f681bbeecac6e6e34a1fe7322a9a89a7a444f"
COMBINED_FP = "d6b4b7455067c53ebc210e3328d7e87fb559c32ceee9a3c03d0f8b5efe964ad2"
CORNER_SHAS = {
    "C000": "4b8a4c7a55f73ee71cbdacf4fd2539179110e8a02a55f2a469720c2945db1be2",
    "C001": "16eb25350546c4fea02557203ad36c4a00286e0a706756685ed2cff71bf04ee7",
    "C010": "479268c35659d11ed6c7c3724233c77c1a73df98ffd15a5cccb180a0354f91d9",
    "C011": "60bb429ccafc7fb07a2b1c64b0cce303a01071c312e8b24567d5806d35ebb6cf",
    "C100": "da97a24df6357b59579f20992dba1e0c374f228522d5e80586542a0b2d94ee60",
    "C101": "36e372d71ee148ffbd2e0f84ea94c3ceaff678820dd65972ce47f741744e3b31",
    "C110": "942acc7eb3a13d773aa4c8caf7d0aefc8d00e89cc4c1366e2665f54f0018cdf9",
    "C111": "819cebd72d50f3c338a01df10900dfcdbe56a6b8550e40b0f5762cd1767c6ee5",
}


def load_base() -> Any:
    payload = BASE.read_bytes()
    if not BASE.is_file() or BASE.is_symlink():
        raise RuntimeError("base verifier is not a regular file")
    if __import__("hashlib").sha256(payload).hexdigest() != SEALS["base"]:
        raise RuntimeError("base verifier seal differs")
    spec = importlib.util.spec_from_file_location("o1c0144_exact_base", BASE)
    if spec is None or spec.loader is None:
        raise RuntimeError("base verifier loader unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load_base()
VerificationError = B.VerificationError
canonical = B.canonical
digest = B.digest
file_digest = B.file_digest
sealed = B.sealed
strict_object = B.strict_object
obj = B.obj
integer = B.integer
hex32 = B.hex32
bit = B.bit
clause = B.clause
clause_digest = B.clause_digest
free = B.free
mask_from_free = B.mask_from_free
mask_from_clause = B.mask_from_clause
resolve = B.resolve
falsifies = B.falsifies


def load() -> dict[str, Any]:
    paths = {
        "r0131": R0131,
        "r0136": R0136,
        "r0142": R0142,
        "r0144": R0144,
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
            for name in ("r0131", "r0136", "r0142", "r0144", "preflight", "q0_result")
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
    expected_key = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
    if (
        header.get("candidate_hex") != expected_key
        or header.get("initial_mask_hex") != COMMON_MASK
        or header.get("initial_width") != 247
        or header.get("query_limit") != 512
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
        or integer(query.get("wall_microseconds"), "q0 wall") != 43_961_938
        or integer(query.get("peak_rss_bytes"), "q0 RSS") != 351_043_584
    ):
        raise VerificationError("q0 exact M247 contract differs")
    if (
        result.get("schema") != "o1c0146-exact-q0-boundary-execution-result-v1"
        or result.get("exact_expected_parent") is not True
        or execution.get("native_return_code") != -15
        or execution.get("query_count_executed") != 1
        or execution.get("query_one_started") is not False
        or artifacts.get("cnf_sha256") != CNF_SHA
        or artifacts.get("native_sha256") != NATIVE_SHA
        or artifacts.get("executor_sha256") != SEALS["executor"]
        or artifacts.get("transcript_sha256") != SEALS["transcript"]
        or artifacts.get("direct_clause_sha256") != CORNER_SHAS["C111"]
        or selection.get("action_id") != "CLOSE_CUBE_P034_P110_P244"
        or selection.get("source_attempt_id") != "O1C-0145"
        or boundary.get("target_or_reveal_consumed") is not False
        or boundary.get("key_recovery_claimed") is not False
        or boundary.get("new_exact_gain_claimed") is not False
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


def action(sources: Mapping[str, Any]) -> Mapping[str, object]:
    outer = obj(sources.get("preflight"), "preflight")
    scientific = obj(outer.get("scientific_payload"), "scientific preflight")
    selected = obj(scientific.get("next_action"), "selected action")
    projected = obj(selected.get("exact_projected_coverage"), "projection")
    transaction = obj(
        obj(selected.get("launch_spec"), "launch spec").get("q0_transaction"),
        "q0 transaction",
    )
    if (
        outer.get("decision") != "GO"
        or outer.get("scientific_payload_sha256") != digest(canonical(scientific))
        or selected.get("action_id") != "CLOSE_CUBE_P034_P110_P244"
        or selected.get("pivots") != list(PIVOTS)
        or selected.get("known_parent_count") != 7
        or selected.get("required_new_status20_parent_count") != 1
        or transaction.get("expected_status") != 20
        or transaction.get("expected_direct_clause_sha256") != CORNER_SHAS["C111"]
        or projected.get("existing_union_keys") != 4608
        or projected.get("projected_clause_keys") != 4096
        or projected.get("intersection_keys") != 3584
        or projected.get("marginal_new_keys") != 512
        or projected.get("projected_union_keys") != 5120
        or projected.get("existing_union_ordinals_sha256") != OLD_FP
        or projected.get("projected_clause_ordinals_sha256") != NEW_FP
        or projected.get("projected_union_ordinals_sha256") != COMBINED_FP
    ):
        raise VerificationError("selected cube projection differs")
    return selected


def flipped(anchor: bytes, variables: Sequence[int]) -> bytes:
    value = bytearray(anchor)
    for variable in variables:
        index = variable - 1
        value[index // 8] ^= 1 << (index % 8)
    return bytes(value)


def resolve_order(
    corners: Mapping[tuple[int, ...], Sequence[int]], order: Sequence[int]
) -> tuple[tuple[int, ...], list[dict[str, object]]]:
    current = {key: tuple(value) for key, value in corners.items()}
    dimensions = list(PIVOTS)
    levels: list[dict[str, object]] = []
    for pivot in order:
        index = dimensions.index(pivot)
        grouped: dict[tuple[int, ...], dict[int, tuple[int, ...]]] = {}
        for coordinates, value in current.items():
            reduced = coordinates[:index] + coordinates[index + 1 :]
            grouped.setdefault(reduced, {})[coordinates[index]] = value
        next_level: dict[tuple[int, ...], tuple[int, ...]] = {}
        hashes: list[str] = []
        for reduced in sorted(grouped):
            pair = grouped[reduced]
            if set(pair) != {0, 1}:
                raise VerificationError("incomplete cube resolution pair")
            value = resolve(pair[0], pair[1], pivot)
            next_level[reduced] = value
            hashes.append(clause_digest(value))
        levels.append(
            {"pivot": pivot, "result_width": len(next(iter(next_level.values()))), "result_clause_sha256s": hashes}
        )
        current = next_level
        dimensions.pop(index)
    if set(current) != {()}:
        raise VerificationError("cube path did not terminate")
    return current[()], levels


def reconstruct(
    sources: Mapping[str, Any], selected: Mapping[str, object]
) -> tuple[bytes, tuple[int, ...], dict[str, tuple[int, ...]], dict[str, object]]:
    r0131 = obj(sources.get("r0131"), "R0131")
    center = obj(r0131.get("center"), "center")
    contrast = obj(r0131.get("contrast_shrink"), "contrast")
    resolution = obj(r0131.get("resolution"), "resolution")
    anchor = bytes.fromhex(hex32(center.get("candidate_key_hex"), "center key"))
    center_clause = clause(anchor, bytes.fromhex(hex32(center.get("exact_mask_hex"), "center mask")))
    if len(center_clause) != 246:
        raise VerificationError("center clause differs")
    common = bytes.fromhex(COMMON_MASK)
    corner_keys = {
        bits: flipped(anchor, [pivot for pivot, enabled in zip(PIVOTS, bits, strict=True) if enabled])
        for bits in itertools.product((0, 1), repeat=3)
    }
    corners = {bits: clause(key, common) for bits, key in corner_keys.items()}
    for bits, value in corners.items():
        name = "C" + "".join(str(bit_value) for bit_value in bits)
        if len(value) != 247 or clause_digest(value) != CORNER_SHAS[name]:
            raise VerificationError(f"corner {name} differs")
    parents_value = selected.get("parent_inventory")
    if not isinstance(parents_value, list):
        raise VerificationError("parent inventory differs")
    parents = {
        str(obj(value, "parent").get("corner")): obj(value, "parent")
        for value in parents_value
    }
    for bits, key in corner_keys.items():
        name = "C" + "".join(str(bit_value) for bit_value in bits)
        parent = obj(parents.get(name), name)
        if (
            parent.get("candidate_key_hex") != key.hex()
            or parent.get("clause_sha256") != CORNER_SHAS[name]
            or parent.get("mask_hex") != COMMON_MASK
            or parent.get("width") != 247
        ):
            raise VerificationError(f"preflight {name} differs")
    receipt_corner_checks = (
        ("r0136", "C11", "C110"),
        ("r0142", "C11", "C011"),
        ("r0144", "C11", "C101"),
    )
    for source_name, local_name, cube_name in receipt_corner_checks:
        receipt = obj(sources.get(source_name), source_name)
        receipt_corners = obj(
            obj(receipt.get("resolution"), f"{source_name} resolution").get(
                "corner_clause_sha256s"
            ),
            f"{source_name} corners",
        )
        if receipt_corners.get(local_name) != CORNER_SHAS[cube_name]:
            raise VerificationError(f"{source_name} direct corner differs")
    path_results: list[dict[str, object]] = []
    finals: list[tuple[int, ...]] = []
    for order in itertools.permutations(PIVOTS):
        final, levels = resolve_order(corners, order)
        finals.append(final)
        path_results.append(
            {
                "pivot_order": list(order),
                "levels": levels,
                "final_clause_sha256": clause_digest(final),
            }
        )
    if (
        any(value != finals[0] for value in finals[1:])
        or len(finals[0]) != 244
        or mask_from_clause(finals[0]).hex() != FINAL_MASK
        or free(finals[0]) != FINAL_FREE
        or clause_digest(finals[0]) != FINAL_SHA
    ):
        raise VerificationError("six-way M244 confluence differs")
    recorded_paths = obj(selected.get("resolution"), "recorded resolution").get("paths")
    if not isinstance(recorded_paths, list):
        raise VerificationError("recorded paths differ")
    if {
        tuple(obj(value, "recorded path").get("pivot_order", [])) for value in recorded_paths
    } != set(itertools.permutations(PIVOTS)) or any(
        obj(value, "recorded path").get("final_clause_sha256") != FINAL_SHA
        for value in recorded_paths
    ):
        raise VerificationError("recorded six-path contract differs")

    arms_value = contrast.get("arms")
    free_by_arm = obj(resolution.get("derived_free_variables_by_arm"), "arm free variables")
    if not isinstance(arms_value, list):
        raise VerificationError("arm inventory differs")
    old: dict[str, tuple[int, ...]] = {"CENTER_M246": center_clause}
    for item in arms_value:
        arm = obj(item, "arm")
        arm_id = arm.get("id")
        free_values = free_by_arm.get(arm_id) if isinstance(arm_id, str) else None
        if not isinstance(arm_id, str) or not isinstance(free_values, list):
            raise VerificationError("arm exact data differs")
        key = bytes.fromhex(hex32(arm.get("candidate_key_hex"), f"{arm_id} key"))
        value = clause(key, mask_from_free(free_values))
        if clause_digest(value) != arm.get("derived_width246_clause_sha256"):
            raise VerificationError(f"{arm_id} clause differs")
        old[f"{arm_id}_M246"] = value
    prior_squares = (
        ("P034_P110_M245", "r0136", "701ae0acffdbb8ed1d5075056a2d3b70f7e6504edfc03c50ade61f45c00cfb59"),
        ("P110_P244_M245", "r0142", "ef1938d5a69cf92d80e7f0965b655dda8a16a6a74735abc3897fbb5d02fbf722"),
        ("P034_P244_M245", "r0144", "419c83f7853e795f7f05526540dbcd541a99af35a26ca7d649876197f112239d"),
    )
    for label, source_name, expected in prior_squares:
        receipt = obj(sources.get(source_name), source_name)
        prior = obj(receipt.get("resolution"), f"{label} resolution")
        value = clause(anchor, bytes.fromhex(hex32(prior.get("final_mask_hex"), label)))
        if clause_digest(value) != expected:
            raise VerificationError(f"{label} differs")
        old[label] = value
    if obj(obj(sources.get("r0144"), "R0144").get("exact_union"), "R0144 union").get(
        "combined_exact_union_keys"
    ) != 4608:
        raise VerificationError("prior union differs")
    return anchor, finals[0], old, {
        "corner_clause_sha256s": CORNER_SHAS,
        "paths": path_results,
        "pivot_order_count": len(path_results),
        "all_six_pivot_orders_byte_identical": True,
    }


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
        "new_M244_ordinals_sha256": digest(canonical(new_members)),
        "combined_union_ordinals_sha256": digest(canonical(combined_members)),
    }
    if (
        (len(old_set), len(new_set), len(old_set & new_set), len(new_set - old_set), len(combined_set))
        != (4608, 4096, 3584, 512, 5120)
        or fingerprints
        != {
            "old_union_ordinals_sha256": OLD_FP,
            "new_M244_ordinals_sha256": NEW_FP,
            "combined_union_ordinals_sha256": COMBINED_FP,
        }
    ):
        raise VerificationError("complete union enumeration differs")
    return {
        "method": "complete enumeration of all 2^14 assignments to the exact coordinate union",
        "coordinate_union": list(coordinates),
        "enumerated_assignments": 1 << len(coordinates),
        "old_exact_union_keys": len(old_set),
        "new_M244_subcube_keys": len(new_set),
        "overlap_keys": len(old_set & new_set),
        "marginal_new_keys": len(new_set - old_set),
        "combined_exact_union_keys": len(combined_set),
        "factor_vs_o1c0119_four_key_subcube": len(combined_set) // 4,
        "membership_fingerprints": fingerprints,
    }


def verify() -> dict[str, object]:
    sources = load()
    q0 = verify_q0(sources)
    selected = action(sources)
    anchor, final, old, proof = reconstruct(sources, selected)
    union = enumerate_union(anchor, old, final)
    return {
        "schema": "o1-256-exact-cube-gain-milestone-v1",
        "attempt_id": "O1C-0146",
        "recorded_at": obj(sources.get("q0_result"), "q0 result").get("recorded_at"),
        "classification": "EXACT_P034_P110_P244_THREE_PIVOT_M244_GAIN",
        "scientific_gate": "SUPPORTED",
        "formula": {
            "name": "full256-eight-block-a518b-k44",
            "cnf_sha256": CNF_SHA,
            "same_formula_for_all_eight_parents_and_six_resolution_paths": True,
        },
        "source_boundary": {f"{name}_sha256": value for name, value in SEALS.items()},
        "native_q0": q0,
        "resolution": {
            **proof,
            "final_mask_hex": FINAL_MASK,
            "final_width": 244,
            "final_free_variables": list(FINAL_FREE),
            "final_clause_sha256": FINAL_SHA,
            "new_excluded_subcube_keys": 4096,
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
            "claim": "exact same-formula M244 cube and +512 complete-key domain pruning, not key or bit recovery",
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
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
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


def receipt_bundle() -> bytes:
    receipts = {
        "schema": "o1c0146-predecessor-exact-receipt-bundle-v1",
        "receipts": {
            "O1C-0131": strict_object(R0131.read_bytes(), "R0131"),
            "O1C-0136": strict_object(R0136.read_bytes(), "R0136"),
            "O1C-0142": strict_object(R0142.read_bytes(), "R0142"),
            "O1C-0144": strict_object(R0144.read_bytes(), "R0144"),
        },
        "source_sha256s": {name: SEALS[name] for name in ("r0131", "r0136", "r0142", "r0144")},
    }
    return json.dumps(receipts, indent=2, sort_keys=True).encode() + b"\n"


def capsule(value: Mapping[str, object]) -> dict[str, object]:
    result_sha = verify_result(value)
    sys.path.insert(0, str(ROOT / "src"))
    from o1_crypto_lab.run_capsule import ClaimLevel, RunCapsuleManager

    verifier_sha = file_digest(Path(__file__))
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    manager = RunCapsuleManager(ROOT)
    run = manager.start(
        attempt_id="O1C-0146",
        slug="exact-p034-p110-p244-m244-cube-gain-v1",
        commit=commit,
        hypothesis="The eighth exact M247 corner closes a confluent M244 cube and adds 512 exact complete keys.",
        prediction="All six pivot orders yield e2470369..., with exact union 4608/3584/+512/5120.",
        controls=(
            "zero solver calls and zero process signals during verification and finalization",
            "verify all eight corners and all six pivot orders",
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
            "base_verifier": SEALS["base"],
            "executor": SEALS["executor"],
            "o1c0145_preflight": SEALS["preflight"],
            "q0_result": SEALS["q0_result"],
            "q0_transcript": SEALS["transcript"],
            "result": result_sha,
            "verifier": verifier_sha,
        },
        claim_level=ClaimLevel.VALIDATION,
        next_action="Ingest the exact M244 cube and +512 reward into the continual router; pruning is not recovery.",
        config={
            "schema": "o1c0146-exact-cube-gain-capsule-v1",
            "result": str(RESULT.relative_to(ROOT)),
            "final_clause_sha256": FINAL_SHA,
            "pivot_order_count": 6,
            "old_union_keys": 4608,
            "marginal_new_keys": 512,
            "combined_union_keys": 5120,
            "expected_manifest_entries": 17,
        },
        command=[sys.executable, str(Path(__file__).relative_to(ROOT)), "--write-capsule"],
        environment={"scientific_solver_calls": 0, "process_signals": 0, "target_or_reveal_reads": 0},
    )
    run.append_stdout(
        "O1C-0146 exact M244 cube verified across 6/6 orders: old=4608, overlap=3584, "
        "marginal=512, combined=5120; recovered_bits=0; recovered_keys=0.\n"
    )
    artifacts: tuple[tuple[str, bytes], ...] = (
        ("results/O1C0146_P034_P110_P244_EXACT_GAIN_RESULT_20260722.json", RESULT.read_bytes()),
        ("source/verify_and_capsule.py", Path(__file__).read_bytes()),
        ("source/o1c0144_exact_base.py", BASE.read_bytes()),
        ("source/execute_o1c0146_q0.py", EXECUTOR.read_bytes()),
        ("evidence/O1C0146_q0_result.json", Q0_RESULT.read_bytes()),
        ("evidence/O1C0146_q0_transcript.jsonl", TRANSCRIPT.read_bytes()),
        ("evidence/O1C0146_q0_stderr.log", Q0_STDERR.read_bytes()),
        ("evidence/O1C0145_cube_preflight.json", PREFLIGHT.read_bytes()),
        ("evidence/predecessor_exact_receipts.json", receipt_bundle()),
    )
    for relative, payload in artifacts:
        run.write_artifact(relative, payload)
    finalized = run.finalize(
        metrics={
            "final_width": 244,
            "pivot_orders_verified": 6,
            "new_subcube_keys": 4096,
            "old_exact_union_keys": 4608,
            "overlap_keys": 3584,
            "marginal_new_keys": 512,
            "combined_exact_union_keys": 5120,
            "enumerated_assignments": 16_384,
            "q0_wall_microseconds": 43_961_938,
            "q0_peak_rss_bytes": 351_043_584,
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
        "capsule": str(finalized.path.relative_to(ROOT)),
        "manifest_sha256": finalized.manifest_sha256,
        "verification": checked.describe(),
        "result_sha256": result_sha,
        "verifier_sha256": verifier_sha,
        "manifest_entry_count": 17,
        "scientific_solver_calls": 0,
        "process_signals": 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--verify-only", action="store_true")
    modes.add_argument("--write-result", action="store_true")
    modes.add_argument("--verify-result", action="store_true")
    modes.add_argument("--write-capsule", action="store_true")
    args = parser.parse_args()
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
    except (VerificationError, RuntimeError) as error:
        print(f"verify_and_capsule: {error}", file=sys.stderr)
        raise SystemExit(1) from error
