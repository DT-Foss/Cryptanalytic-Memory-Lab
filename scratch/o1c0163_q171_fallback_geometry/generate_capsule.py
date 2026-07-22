#!/usr/bin/env python3
"""Build the zero-science O1C-0163 exact conditional Q171 geometry capsule."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import types
from pathlib import Path
from typing import Any, Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RESULT = HERE / "O1C0163_Q171_FALLBACK_GEOMETRY_20260722.json"

RECORDED_AT = "2026-07-22T14:59:37+02:00"
ATTEMPT_ID = "O1C-0163"
FORMULA_NAME = "full256-eight-block-a518b-k44"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
INITIAL_M244_MASK_HEX = (
    "00fffffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
)
Q171_DROP_VARIABLES = (158, 187)
Q171_DROP_MASK_HEX = "0000000000000000000000000000000000000020000000040000000000000000"
Q171_MASK_HEX = "00fffffffdffffffffffffffffdfffffffffffdffffffffbfffffffffffff77f"
Q171_CLAUSE_SHA256 = "1632b21e046756fd99b17b5b8f2f469c683c60959f294700b0471ced43ee02b0"
Q171_FREE = (*range(1, 9), 34, 110, 158, 187, 244, 256)
ZERO_MASK_HEX = "00" * 32

O1C0155_LIVE = ROOT / "research/O1C0155_RESIDENT_PROOF_LOOP_20260722_LIVE.jsonl"
LIVE_PREFIX_LINES = 173
LIVE_PREFIX_BYTES = 157_103
LIVE_PREFIX_SHA256 = "4d5f9c2bafb37c15b3d7b4f938a0faf8d86c60c9692a09aa1f55796783fd5849"
HEADER_LINE = 1
HEADER_BYTES = 1_039
HEADER_RAW_SHA256 = "52651a9abe7c5879f6d593379a1fd2a4683ec57a0f128263c2ca12a984620a2a"
Q171_LINE = 173
Q171_BYTE_START = 156_194
Q171_BYTES = 909
Q171_RAW_SHA256 = "b0f5e5d56f3232269129763ab268feabc0b15572e59102422e5f21ff42f46ed8"

O1C0154_PREFLIGHT = (
    ROOT / "research/O1C0154_RESIDENT_PROOF_LOOP_PREFLIGHT_20260722.json"
)
O1C0154_PREFLIGHT_SHA256 = (
    "1ed2cbeb8c112ece251fd81403161356ea7db198f146882dd4841aee8164359c"
)
O1C0154_PAYLOAD_SHA256 = (
    "fd02ac4cbb6900fa809e7638a69858cac8c1b72e4ea51158beeb5f891e9dc64a"
)

O1C0159_DIR = ROOT / "scratch/o1c0159_m245_union_promotion"
O1C0159_CAPSULE = O1C0159_DIR / "O1C0159_M245_UNION_PROMOTION_20260722.json"
O1C0159_CAPSULE_SHA256 = (
    "f2ebb17b6fe87e87dcc4ec0ae0bba0a73c115dfc8ef0ba06ac0550d4937f9206"
)
O1C0159_GENERATOR = O1C0159_DIR / "generate_capsule.py"
O1C0159_GENERATOR_SHA256 = (
    "f49a53b4bf76a09e2522998cbaacf48c86b0807876ccfc622b88807b824b625b"
)

O1C0160_DIR = ROOT / "scratch/o1c0160_m242_union_promotion"
O1C0160_CAPSULE = O1C0160_DIR / "O1C0160_M242_UNION_PROMOTION_20260722.json"
O1C0160_CAPSULE_SHA256 = (
    "7cb942c3cb55274294d5098a9db249552dd7cafd05b8e889b67f66473e4ec2bb"
)
O1C0160_GENERATOR = O1C0160_DIR / "generate_capsule.py"
O1C0160_GENERATOR_SHA256 = (
    "fd2ff6e3fd8736075c7b6c661ac7c2f2adfe1c562c27ae0b38131b0f7ef675f4"
)

EXPECTED_MEMBERSHIP_FINGERPRINTS = {
    "q171_ordinals_sha256": "8b241a35fe3c9e6d42cfcf3ff7d9b6d8be3ba9b1c94dadf85071960d7ef9fa13",
    "q171_full_keys_sha256": "35ccfdc443935e7008bb40fac4ffadf1fa8384f21b66c3125c2e32e05928a5ed",
    "attic_overlap_ordinals_sha256": "697a2b6380b5819db6705d3ce6e94eb70d7863dc2765df911f8b0faaef0fdeb7",
    "attic_overlap_full_keys_sha256": "03027fe1a1538beeafe6e4ba1d4ffd98438427926ff560d022ffd19b806e84ef",
    "conditional_marginal_ordinals_sha256": "1c84d91a9853e3f01f6ac111c0018cf70e652fda96d50c763b2623b10a00b190",
    "conditional_marginal_full_keys_sha256": "cb8a95971ffb3bc9becf14b6fde0f0758308277de83dff36998238ec72f2ac8e",
}


class VerificationError(RuntimeError):
    """A sealed source, semantic boundary, or exact geometry differs."""


class ImplementationDefect(VerificationError):
    """The independently reconstructed conditional geometry differs."""


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def file_digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            hasher.update(block)
    return hasher.hexdigest()


def strict_json(payload: bytes, label: str) -> dict[str, Any]:
    def pairs(values: list[tuple[str, Any]]) -> dict[str, Any]:
        output: dict[str, Any] = {}
        for key, value in values:
            if key in output:
                raise VerificationError(f"{label}: duplicate JSON key {key}")
            output[key] = value
        return output

    try:
        value = json.loads(payload, object_pairs_hook=pairs)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"{label}: invalid JSON") from error
    if not isinstance(value, dict):
        raise VerificationError(f"{label}: expected object")
    return value


def mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise VerificationError(f"{label}: expected mapping")
    return value


def artifact(path: Path) -> dict[str, object]:
    if not path.is_file() or path.is_symlink():
        raise VerificationError(f"artifact is not a regular non-symlink file: {path}")
    return {
        "path": str(path.relative_to(ROOT)),
        "bytes": path.stat().st_size,
        "sha256": file_digest(path),
    }


def sealed_bytes(path: Path, expected_sha256: str, label: str) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise VerificationError(f"{label}: not a regular non-symlink file")
    payload = path.read_bytes()
    actual = digest(payload)
    if actual != expected_sha256:
        raise VerificationError(f"{label}: sha256 {actual} != {expected_sha256}")
    return payload


def sealed_json(path: Path, expected_sha256: str, label: str) -> dict[str, Any]:
    return strict_json(sealed_bytes(path, expected_sha256, label), label)


def bit(value: bytes, variable: int) -> bool:
    index = variable - 1
    return bool((value[index // 8] >> (index % 8)) & 1)


def variables_from_mask(mask_hex: str) -> tuple[int, ...]:
    try:
        mask = bytes.fromhex(mask_hex)
    except ValueError as error:
        raise VerificationError("invalid mask encoding") from error
    if len(mask) != 32:
        raise VerificationError("mask is not 256 bits")
    return tuple(variable for variable in range(1, 257) if bit(mask, variable))


def clause_from_key(candidate_hex: str, mask_hex: str) -> tuple[int, ...]:
    try:
        candidate = bytes.fromhex(candidate_hex)
        mask = bytes.fromhex(mask_hex)
    except ValueError as error:
        raise VerificationError("candidate or mask encoding differs") from error
    if len(candidate) != 32 or len(mask) != 32:
        raise VerificationError("candidate or mask is not 256 bits")
    return tuple(
        -variable if bit(candidate, variable) else variable
        for variable in range(1, 257)
        if bit(mask, variable)
    )


def free_variables(clause: Sequence[int]) -> tuple[int, ...]:
    fixed = {abs(literal) for literal in clause}
    if len(fixed) != len(clause):
        raise VerificationError("clause repeats a variable")
    return tuple(variable for variable in range(1, 257) if variable not in fixed)


def member_fingerprints(
    members: set[int], ordinal_keys: Sequence[str]
) -> tuple[str, str]:
    ordered = sorted(members)
    return (
        digest(canonical(ordered)),
        digest(canonical(sorted(ordinal_keys[ordinal] for ordinal in ordered))),
    )


def load_q171_prefix(path: Path = O1C0155_LIVE) -> dict[str, object]:
    if not path.is_file() or path.is_symlink():
        raise VerificationError("O1C-0155 live source is not a regular file")
    with path.open("rb") as handle:
        prefix = handle.read(LIVE_PREFIX_BYTES)
    if len(prefix) != LIVE_PREFIX_BYTES or digest(prefix) != LIVE_PREFIX_SHA256:
        raise VerificationError("O1C-0155 immutable Q171 live prefix differs")
    raw_lines = prefix.splitlines(keepends=True)
    if (
        len(raw_lines) != LIVE_PREFIX_LINES
        or any(not raw.endswith(b"\n") for raw in raw_lines)
        or sum(map(len, raw_lines)) != LIVE_PREFIX_BYTES
    ):
        raise VerificationError("O1C-0155 Q171 live-prefix framing differs")
    records = [
        strict_json(raw, f"O1C-0155 prefix line {line_number}")
        for line_number, raw in enumerate(raw_lines, 1)
    ]
    header = records[0]
    queries = records[1:]
    if any(row.get("query_ordinal") != ordinal for ordinal, row in enumerate(queries)):
        raise VerificationError("O1C-0155 prefix query ordinals are not contiguous")
    q171 = records[Q171_LINE - 1]
    raw_header = raw_lines[HEADER_LINE - 1]
    raw_q171 = raw_lines[Q171_LINE - 1]
    if (
        len(raw_header) != HEADER_BYTES
        or digest(raw_header) != HEADER_RAW_SHA256
        or len(raw_q171) != Q171_BYTES
        or digest(raw_q171) != Q171_RAW_SHA256
        or sum(len(raw) for raw in raw_lines[: Q171_LINE - 1]) != Q171_BYTE_START
    ):
        raise VerificationError("O1C-0155 Q171 raw row boundary differs")
    if (
        header.get("schema") != "o1-256-cadical-live-adaptive-core-shrinker-header-v1"
        or header.get("candidate_hex") != CANDIDATE_HEX
        or header.get("initial_mask_hex") != INITIAL_M244_MASK_HEX
        or header.get("initial_width") != 244
        or header.get("conflict_limit_per_query") != 4096
        or header.get("state_lifecycle")
        != "single-process-persistent-core-and-learned-clauses"
        or header.get("core_semantics")
        != "status-20-negated-failed-assumptions-exact-clause-no-projection"
        or header.get("target_or_reveal_consumed") is not False
        or header.get("scientific_timeout") is not None
    ):
        raise VerificationError("O1C-0155 sealed header semantics differ")
    if (
        q171.get("schema") != "o1-256-cadical-core-shrinker-query-v1"
        or q171.get("query_ordinal") != 171
        or q171.get("phase") != "chunk_deletion"
        or q171.get("block_size") != 2
        or q171.get("attempted_drop_mask_hex") != Q171_DROP_MASK_HEX
        or q171.get("query_mask_hex") != Q171_MASK_HEX
        or q171.get("query_width") != 242
        or q171.get("status") != 0
        or q171.get("result_core_mask_hex") != ZERO_MASK_HEX
        or q171.get("result_core_width") != 0
        or q171.get("active_width_after") != 244
        or q171.get("accepted") is not False
        or q171.get("delta_conflicts") != 4097
        or q171.get("key_model_hex") is not None
    ):
        raise VerificationError("O1C-0155 Q171 UNKNOWN receipt semantics differ")
    return {
        "path": str(path.relative_to(ROOT)),
        "prefix_lines": LIVE_PREFIX_LINES,
        "prefix_bytes": LIVE_PREFIX_BYTES,
        "prefix_end_exclusive": LIVE_PREFIX_BYTES,
        "prefix_sha256": LIVE_PREFIX_SHA256,
        "suffix_bytes_read": 0,
        "suffix_affects_result": False,
        "header_line": HEADER_LINE,
        "header_bytes": HEADER_BYTES,
        "header_raw_sha256": HEADER_RAW_SHA256,
        "q171_line": Q171_LINE,
        "q171_byte_start": Q171_BYTE_START,
        "q171_byte_end_exclusive": LIVE_PREFIX_BYTES,
        "q171_bytes": Q171_BYTES,
        "q171_raw_sha256": Q171_RAW_SHA256,
        "q171": q171,
    }


def validate_o1c0154_preflight() -> dict[str, object]:
    envelope = sealed_json(
        O1C0154_PREFLIGHT,
        O1C0154_PREFLIGHT_SHA256,
        "O1C-0154 preflight",
    )
    payload = mapping(envelope.get("scientific_payload"), "O1C-0154 payload")
    launch = mapping(payload.get("launch_spec"), "O1C-0154 launch")
    resident = mapping(launch.get("resident_contract"), "O1C-0154 resident")
    argv = launch.get("semantic_argv")
    if (
        envelope.get("schema") != "o1c0154-resident-proof-loop-preflight-envelope-v1"
        or envelope.get("attempt_id") != "O1C-0154"
        or envelope.get("decision") != "GO"
        or envelope.get("scientific_payload_sha256") != O1C0154_PAYLOAD_SHA256
        or digest(canonical(payload)) != O1C0154_PAYLOAD_SHA256
        or not isinstance(argv, list)
        or "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf"
        not in argv
        or CANDIDATE_HEX not in argv
        or INITIAL_M244_MASK_HEX not in argv
        or resident.get("native_pids") != 1
        or resident.get("scientific_wall_timeout_seconds") is not None
        or resident.get("live_stream")
        != "research/O1C0155_RESIDENT_PROOF_LOOP_20260722_LIVE.jsonl"
    ):
        raise VerificationError("O1C-0154/O1C-0155 launch provenance differs")
    return artifact(O1C0154_PREFLIGHT)


def load_o1c0160_module() -> types.ModuleType:
    payload = sealed_bytes(
        O1C0160_GENERATOR,
        O1C0160_GENERATOR_SHA256,
        "O1C-0160 generator",
    )
    name = "_o1c0163_pinned_o1c0160_generator"
    module = types.ModuleType(name)
    module.__file__ = str(O1C0160_GENERATOR)
    module.__package__ = ""
    sys.modules[name] = module
    try:
        exec(compile(payload, str(O1C0160_GENERATOR), "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def reconstruct_exact_attic() -> tuple[
    dict[str, tuple[int, ...]], dict[str, Any], types.ModuleType
]:
    capsule = sealed_json(
        O1C0160_CAPSULE,
        O1C0160_CAPSULE_SHA256,
        "O1C-0160 capsule",
    )
    exact = mapping(capsule.get("exact_union"), "O1C-0160 exact union")
    formula = mapping(capsule.get("formula"), "O1C-0160 formula")
    promotion = mapping(capsule.get("promotion"), "O1C-0160 promotion")
    if (
        capsule.get("schema") != "o1-256-exact-m242-union-promotion-v1"
        or capsule.get("attempt_id") != "O1C-0160"
        or capsule.get("classification") != "PROVEN"
        or capsule.get("scientific_gate") != "SUPPORTED"
        or formula.get("name") != FORMULA_NAME
        or formula.get("cnf_sha256") != CNF_SHA256
        or exact.get("enumerated_complete_keys") != 65_536
        or exact.get("combined_exact_union_keys") != 18_944
        or promotion.get("clause_sha256")
        != "5a7566818d50b77a20880eaf0074168c9c86cfa40b02b6f62aefaab78c85e71f"
    ):
        raise VerificationError("O1C-0160 exact Attic contract differs")
    module = load_o1c0160_module()
    try:
        current, _capsule159, _generator159 = module.load_current_attic()
        m242, _m242_provenance = module.load_m242_clause()
    except module.VerificationError as error:
        raise VerificationError(
            "sealed O1C-0159/O1C-0160 reconstruction failed"
        ) from error
    clauses = {**current, "O1C0158_M242": tuple(m242)}
    source_rows = exact.get("per_clause_source_accounting")
    if not isinstance(source_rows, list):
        raise VerificationError("O1C-0160 clause source accounting differs")
    expected_shas = {
        str(mapping(row, "O1C-0160 clause row")["label"]): mapping(
            row, "O1C-0160 clause row"
        )["clause_sha256"]
        for row in source_rows
    }
    expected_shas["O1C0158_M242"] = promotion["clause_sha256"]
    actual_shas = {
        label: digest(canonical(list(clause))) for label, clause in clauses.items()
    }
    if (
        len(clauses) != 15
        or len(set(clauses.values())) != 15
        or actual_shas != expected_shas
    ):
        raise VerificationError("reconstructed 15-clause exact Attic differs")
    return clauses, capsule, module


def enumerate_conditional_geometry(
    clauses: Mapping[str, Sequence[int]],
    module: types.ModuleType,
) -> dict[str, object]:
    q171_clause = clause_from_key(CANDIDATE_HEX, Q171_MASK_HEX)
    if (
        len(q171_clause) != 242
        or free_variables(q171_clause) != Q171_FREE
        or digest(canonical(list(q171_clause))) != Q171_CLAUSE_SHA256
    ):
        raise ImplementationDefect("Q171 clause identity differs")
    coordinates = Q171_FREE
    compiled = {label: module.compile_clause(value) for label, value in clauses.items()}
    members: dict[str, set[int]] = {label: set() for label in clauses}
    ordinal_keys: list[str] = []
    anchor = bytes.fromhex(CANDIDATE_HEX)
    for ordinal in range(1 << len(coordinates)):
        key = module.key_for_ordinal(anchor, coordinates, ordinal)
        ordinal_keys.append(key.hex())
        for label, clause in compiled.items():
            if module.falsifies_compiled(clause, key):
                members[label].add(ordinal)
    q171_set = set(range(1 << len(coordinates)))
    overlap = set().union(*members.values())
    marginal = q171_set - overlap
    counts = (len(q171_set), len(overlap), len(marginal), 18_944 + len(marginal))
    if counts != (16_384, 4_096, 12_288, 31_232):
        raise ImplementationDefect(f"Q171 conditional counts differ: {counts}")
    if (
        members.get("P034_P110_P244_M244") != overlap
        or members.get("O1C0158_M242") != overlap
    ):
        raise ImplementationDefect("Q171 overlap witness sets differ")
    fingerprints: dict[str, str] = {}
    for label, values in (
        ("q171", q171_set),
        ("attic_overlap", overlap),
        ("conditional_marginal", marginal),
    ):
        ordinal_sha, key_sha = member_fingerprints(values, ordinal_keys)
        fingerprints[f"{label}_ordinals_sha256"] = ordinal_sha
        fingerprints[f"{label}_full_keys_sha256"] = key_sha
    if fingerprints != EXPECTED_MEMBERSHIP_FINGERPRINTS:
        raise ImplementationDefect("Q171 exact membership fingerprints differ")
    accumulated: set[int] = set()
    per_clause: list[dict[str, object]] = []
    for label, clause in clauses.items():
        own = members[label]
        incremental = own - accumulated
        ordinal_sha, key_sha = member_fingerprints(own, ordinal_keys)
        per_clause.append(
            {
                "label": label,
                "clause_sha256": digest(canonical(list(clause))),
                "width": len(clause),
                "q171_overlap_keys": len(own),
                "overlap_with_prior_sources": len(own) - len(incremental),
                "incremental_q171_overlap_keys": len(incremental),
                "accumulated_q171_overlap_after_source": len(accumulated | own),
                "q171_member_ordinals_sha256": ordinal_sha,
                "q171_member_full_keys_sha256": key_sha,
            }
        )
        accumulated |= own
    if accumulated != overlap:
        raise ImplementationDefect("per-clause Q171 accounting does not close")
    return {
        "classification": "EXACT_CONDITIONAL_GEOMETRY_NOT_CORE_PROOF",
        "condition": "counts apply only if the Q171 status-0 assumption clause is later proven exact",
        "method": "complete enumeration of all 2^14 full 256-bit assignments falsifying the Q171 assumption clause against all 15 reconstructed exact O1C-0160 Attic clauses",
        "enumeration_uses_external_solver": False,
        "coordinate_union": list(coordinates),
        "enumerated_complete_keys": 1 << len(coordinates),
        "current_exact_attic_keys": 18_944,
        "conditional_q171_clause_keys": len(q171_set),
        "exact_attic_overlap_keys": len(overlap),
        "conditional_marginal_new_keys": len(marginal),
        "conditional_resulting_union_keys": 18_944 + len(marginal),
        "membership_fingerprints": fingerprints,
        "overlap_witness_equal_sets": [
            "P034_P110_P244_M244",
            "O1C0158_M242",
        ],
        "per_exact_clause_q171_accounting": per_clause,
    }


def build_capsule() -> dict[str, object]:
    q171_provenance = load_q171_prefix()
    launch_preflight = validate_o1c0154_preflight()
    clauses, o1c0160_capsule, module = reconstruct_exact_attic()
    geometry = enumerate_conditional_geometry(clauses, module)
    exact_union = mapping(o1c0160_capsule.get("exact_union"), "O1C-0160 exact union")
    q171 = mapping(q171_provenance.get("q171"), "Q171 receipt")
    return {
        "schema": "o1-256-q171-fallback-conditional-geometry-v1",
        "attempt_id": ATTEMPT_ID,
        "recorded_at": RECORDED_AT,
        "classification": "EXACT_CONDITIONAL_GEOMETRY_FALLBACK_BREADCRUMB",
        "result": "Q171_STATUS0_UNKNOWN_AT_BUDGET_WITH_EXACT_FALLBACK_GEOMETRY",
        "scientific_gate": "NOT_PROVEN_AS_CORE",
        "formula": {
            "name": FORMULA_NAME,
            "cnf_sha256": CNF_SHA256,
            "candidate_hex": CANDIDATE_HEX,
            "same_formula_as_o1c0159_o1c0160": True,
        },
        "q171_observation": {
            "query_ordinal": 171,
            "status": q171["status"],
            "classification": "UNKNOWN_AT_BUDGET",
            "query_mask_hex": Q171_MASK_HEX,
            "query_width": 242,
            "query_clause_sha256": Q171_CLAUSE_SHA256,
            "free_variables": list(Q171_FREE),
            "attempted_drop_variables": list(Q171_DROP_VARIABLES),
            "attempted_drop_mask_hex": Q171_DROP_MASK_HEX,
            "result_core_width": 0,
            "accepted": False,
            "delta_conflicts": q171["delta_conflicts"],
            "exact_core_claimed": False,
            "conditional_clause_promoted": False,
        },
        "exact_conditional_geometry": geometry,
        "current_attic": {
            "sealed_by": "O1C-0160",
            "exact_clause_count": len(clauses),
            "exact_complete_keys": exact_union["combined_exact_union_keys"],
            "membership_fingerprints": exact_union["membership_fingerprints"],
            "unchanged_by_this_capsule": True,
        },
        "source_boundary": {
            "o1c0155_q171_live_prefix": q171_provenance,
            "o1c0154_launch_preflight": launch_preflight,
            "o1c0159_capsule": artifact(O1C0159_CAPSULE),
            "o1c0159_generator": artifact(O1C0159_GENERATOR),
            "o1c0160_capsule": artifact(O1C0160_CAPSULE),
            "o1c0160_generator": artifact(O1C0160_GENERATOR),
            "mutable_o1c0155_suffix_consumed": False,
        },
        "fallback_contract": {
            "role": "deterministic next-geometry breadcrumb if the active path needs a fallback",
            "promotion_requires_future_exact_status20": True,
            "status0_must_not_be_reinterpreted_as_exact": True,
            "rerun_or_new_proof_required_before_attic_gain": True,
        },
        "boundaries": {
            "scientific_native_solver_calls": 0,
            "full_round_calls": 0,
            "processes_started_stopped_or_signaled": 0,
            "running_pids_or_logs_modified": False,
            "target_or_reveal_consumed": False,
            "key_recovery_claimed": False,
            "new_exact_gain_claimed": False,
            "q171_exact_core_claimed": False,
            "conditional_geometry_only": True,
        },
        "generator": {
            **artifact(Path(__file__)),
            "standard_library_only": True,
        },
    }


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_once(path: Path, payload: bytes) -> None:
    if path.parent.resolve() != HERE:
        raise VerificationError("capsule output escaped owned directory")
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o444,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        fsync_directory(path.parent)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--stdout", action="store_true")
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    payload = canonical(build_capsule()) + b"\n"
    if arguments.write:
        write_once(RESULT, payload)
    elif arguments.check:
        if (
            not RESULT.is_file()
            or RESULT.is_symlink()
            or RESULT.read_bytes() != payload
        ):
            raise VerificationError("immutable O1C-0163 capsule differs")
    else:
        sys.stdout.buffer.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
