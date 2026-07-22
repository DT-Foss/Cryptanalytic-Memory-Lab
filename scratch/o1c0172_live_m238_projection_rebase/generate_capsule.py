#!/usr/bin/env python3
"""Rebase the live O1C-0166 M238 projection onto the proven O1C-0171 Attic.

This is a fail-closed, zero-science accounting operation.  It reads only
sealed immutable inputs, reconstructs all 24 current exact clauses, enumerates
their complete 256-bit key union, and independently enumerates the unchanged
O1C-0166 target subcube.  It never reads or signals the live O1C-0166 run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

O1C0171_DIR = ROOT / "scratch/o1c0171_live_m244_union_promotion"
O1C0171_CAPSULE = (
    O1C0171_DIR / "O1C0171_LIVE_M244_UNION_PROMOTION_20260723.json"
)
O1C0171_GENERATOR = O1C0171_DIR / "generate_capsule.py"
O1C0170_CAPSULE = (
    ROOT
    / "scratch/o1c0170_natural_m244_union_promotion"
    / "O1C0170_NATURAL_M244_UNION_PROMOTION_20260723.json"
)
O1C0166_PREFLIGHT = (
    ROOT
    / "scratch/o1c0166_resident_m238_extended"
    / "O1C0166_RESIDENT_M238_EXTENDED_20260722_PREFLIGHT.json"
)
RESULT = HERE / "O1C0172_LIVE_M238_PROJECTION_REBASE_20260723.json"

RECORDED_AT = "2026-07-23T01:25:03+02:00"
FORMULA_NAME = "full256-eight-block-a518b-k44"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"

O1C0171_CAPSULE_SHA256 = (
    "60baa5ef6769ba6e6ac07da0dca191cb5a677d6b68e7e34c0135807769cc078f"
)
O1C0171_GENERATOR_SHA256 = (
    "621ea61f9b200d82aa439df23a4548dbe333906b169cc1f01c428313ee9b5c03"
)
O1C0171_SOURCE_COMMIT = "2628e53be92a6b5b368f424cb80388b39a6d3372"
O1C0170_CAPSULE_SHA256 = (
    "71bd4fa1e5110e684edde26945abf8c6aef34b21c6d48a90d4f474a42e58a211"
)
O1C0166_PREFLIGHT_SHA256 = (
    "5e978393ece0017007f0275287530b605972b768cdb5a08a96c4cc29a8a32018"
)
O1C0166_PAYLOAD_SHA256 = (
    "006abcc85d6e8d34781851fd71a5fb9125eb893e6ddbf92c0a9f245d322dbe69"
)

CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
TARGET_MASK_HEX = "00fcfffefdffffffffffffffffdffffffffffffffffffffffffffffffefbd77f"
TARGET_CLAUSE_SHA256 = (
    "a79dd7b20e4ef232df1baa9b9b94692850f7af0fb7a9721ea64705812d68592d"
)
PARENT_MASK_HEX = "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"
PARENT_CLAUSE_SHA256 = (
    "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558"
)
DROP_MASK_HEX = "0000000100000000000000000000000000000000000000000000000000040000"

OLD_ATTIC_KEYS = 68_096
OLD_ATTIC_FULL_KEYS_SHA256 = (
    "4c22815082e5e42d9d12893312d81d6f503bad7cf94f0da49d332adbace294a0"
)
OLD_PROJECTED_UNION_KEYS = 264_704
OLD_PROJECTED_UNION_FULL_KEYS_SHA256 = (
    "16a52cf11c0d5212657ba03aa6d5121ca501b63eaf96124c619818d9812839fd"
)

CURRENT_CLAUSES = 24
CURRENT_KEYS = 85_504
CURRENT_FULL_KEYS_SHA256 = (
    "b806410c6392d19f2c092b8e7a3bbdbe3cbabdce3140dd124631f82e1036b25b"
)
TARGET_KEYS = 262_144
TARGET_FULL_KEYS_SHA256 = (
    "5ef275dc456bdf8fe8069c5af64dc28771a2504d283de067a64fa8733144e620"
)
OVERLAP_KEYS = 65_536
OVERLAP_FULL_KEYS_SHA256 = (
    "4984a1440268823653ad2f51baca206dfaca542a2b917bb3c4930754ac2e3e23"
)
MARGINAL_KEYS = 196_608
MARGINAL_FULL_KEYS_SHA256 = (
    "6fbd663dafbebc006976f1f01d59b1c444cf8c1528e8b890f16b70227e2c7152"
)
PROJECTED_UNION_KEYS = 282_112
PROJECTED_UNION_FULL_KEYS_SHA256 = (
    "25ecda69e1bf559935e53ec53a33f96847906630149a6f261b63421d8de6fda1"
)

PROMOTION_IDENTITIES = (
    ("O1C0127_CORE_HASH_Q249", "O1C-0127", "CORE_HASH"),
    ("O1C0127_WORD_BITPLANE_Q249", "O1C-0127", "WORD_BITPLANE"),
    ("O1C0130_LIVING_ORDER_Q249", "O1C-0130", "LIVING_ORDER"),
    ("O1C0131_P034_Q250", "O1C-0131", "P034"),
    ("O1C0131_P110_Q250", "O1C-0131", "P110"),
    ("O1C0131_P244_Q251", "O1C-0131", "P244"),
)


class VerificationError(RuntimeError):
    """An immutable identity or source contract differs."""


class ImplementationDefect(VerificationError):
    """Exact enumeration failed to reproduce a hard-gated result."""


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def file_digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            hasher.update(chunk)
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
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"{label}: invalid JSON") from error
    if not isinstance(value, dict):
        raise VerificationError(f"{label}: expected object")
    return value


def mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise VerificationError(f"{label}: expected mapping")
    return value


def object_list(value: object, label: str) -> list[Mapping[str, Any]]:
    if not isinstance(value, list):
        raise VerificationError(f"{label}: expected list")
    output: list[Mapping[str, Any]] = []
    for index, item in enumerate(value):
        output.append(mapping(item, f"{label}[{index}]"))
    return output


def sealed_bytes(
    path: Path, expected_sha256: str, label: str, *, read_only: bool = False
) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise VerificationError(f"{label}: not a regular non-symlink file")
    if read_only and stat.S_IMODE(path.stat().st_mode) & 0o222:
        raise VerificationError(f"{label}: immutable source has write bits set")
    payload = path.read_bytes()
    actual = digest(payload)
    if actual != expected_sha256:
        raise VerificationError(f"{label}: sha256 {actual} != {expected_sha256}")
    return payload


def sealed_json(
    path: Path, expected_sha256: str, label: str, *, read_only: bool = False
) -> dict[str, Any]:
    return strict_json(
        sealed_bytes(path, expected_sha256, label, read_only=read_only), label
    )


def bit(value: bytes, variable: int) -> bool:
    if len(value) != 32 or not 1 <= variable <= 256:
        raise VerificationError("invalid 256-bit value or variable")
    index = variable - 1
    return bool((value[index // 8] >> (index % 8)) & 1)


def decode_hex256(value: object, label: str) -> bytes:
    if not isinstance(value, str) or len(value) != 64:
        raise VerificationError(f"{label}: expected 64 lowercase hex characters")
    try:
        decoded = bytes.fromhex(value)
    except ValueError as error:
        raise VerificationError(f"{label}: invalid hex") from error
    if decoded.hex() != value:
        raise VerificationError(f"{label}: hex must be canonical lowercase")
    return decoded


def clause_from_key(candidate: bytes, mask: bytes) -> tuple[int, ...]:
    if len(candidate) != 32 or len(mask) != 32:
        raise VerificationError("candidate and mask must be 256 bits")
    return tuple(
        -variable if bit(candidate, variable) else variable
        for variable in range(1, 257)
        if bit(mask, variable)
    )


def clause_digest(value: Sequence[int]) -> str:
    return digest(canonical(list(value)))


def free_variables(value: Sequence[int]) -> tuple[int, ...]:
    fixed = {abs(literal) for literal in value}
    if (
        len(fixed) != len(value)
        or any(literal == 0 or abs(literal) > 256 for literal in value)
    ):
        raise VerificationError("invalid exact clause")
    return tuple(variable for variable in range(1, 257) if variable not in fixed)


def complete_key_set(value: Sequence[int]) -> set[bytes]:
    """Enumerate the complete 256-bit subcube falsifying one clause."""
    free = free_variables(value)
    fixed_bits = 0
    for literal in value:
        if literal < 0:
            fixed_bits |= 1 << (-literal - 1)
    output: set[bytes] = set()
    for ordinal in range(1 << len(free)):
        key_bits = fixed_bits
        for offset, variable in enumerate(free):
            if (ordinal >> offset) & 1:
                key_bits |= 1 << (variable - 1)
        output.add(key_bits.to_bytes(32, "little"))
    if len(output) != 1 << len(free):
        raise ImplementationDefect("complete-key enumeration is not injective")
    return output


def union_complete_keys(clauses: Sequence[Sequence[int]]) -> set[bytes]:
    output: set[bytes] = set()
    for clause in clauses:
        output.update(complete_key_set(clause))
    return output


def full_key_fingerprint(values: set[bytes]) -> str:
    return digest(canonical(sorted(value.hex() for value in values)))


def validate_o1c0171(capsule: Mapping[str, Any]) -> None:
    formula = mapping(capsule.get("formula"), "O1C-0171 formula")
    exact = mapping(capsule.get("exact_union"), "O1C-0171 exact union")
    generator = mapping(capsule.get("generator"), "O1C-0171 generator")
    promotion = mapping(capsule.get("promotion"), "O1C-0171 promotion")
    source = mapping(capsule.get("source_boundary"), "O1C-0171 sources")
    baseline = mapping(
        source.get("baseline_o1c0170_capsule"), "O1C-0171 baseline reference"
    )
    if (
        capsule.get("schema") != "o1-256-live-m244-union-promotion-v1"
        or capsule.get("attempt_id") != "O1C-0171"
        or capsule.get("classification") != "PROVEN"
        or capsule.get("scientific_gate") != "SUPPORTED"
        or formula.get("name") != FORMULA_NAME
        or formula.get("cnf_sha256") != CNF_SHA256
        or exact.get("combined_exact_union_keys") != CURRENT_KEYS
        or exact.get("combined_full_keys_sha256") != CURRENT_FULL_KEYS_SHA256
        or exact.get("baseline_exact_clause_count") != 18
        or exact.get("promoted_exact_clause_count") != 6
        or generator.get("path")
        != "scratch/o1c0171_live_m244_union_promotion/generate_capsule.py"
        or generator.get("sha256") != O1C0171_GENERATOR_SHA256
        or generator.get("standard_library_only") is not True
        or promotion.get("paid_status20_rows") != 6
        or promotion.get("width") != 244
        or baseline.get("path")
        != (
            "scratch/o1c0170_natural_m244_union_promotion/"
            "O1C0170_NATURAL_M244_UNION_PROMOTION_20260723.json"
        )
        or baseline.get("sha256") != O1C0170_CAPSULE_SHA256
    ):
        raise VerificationError("O1C-0171 capsule contract differs")


def load_o1c0171() -> dict[str, Any]:
    capsule = sealed_json(
        O1C0171_CAPSULE,
        O1C0171_CAPSULE_SHA256,
        "O1C-0171 capsule",
        read_only=True,
    )
    sealed_bytes(
        O1C0171_GENERATOR,
        O1C0171_GENERATOR_SHA256,
        "O1C-0171 generator",
    )
    validate_o1c0171(capsule)
    return capsule


def clause_record(
    raw: Mapping[str, Any],
    *,
    label: str,
    origin: str,
    mask_field: str,
) -> tuple[tuple[int, ...], dict[str, object]]:
    candidate_hex = raw.get("candidate_hex")
    mask_hex = raw.get(mask_field)
    candidate = decode_hex256(candidate_hex, f"{label} candidate")
    mask = decode_hex256(mask_hex, f"{label} mask")
    value = clause_from_key(candidate, mask)
    expected_digest = raw.get("clause_sha256")
    expected_width = raw.get("width", raw.get("result_core_width"))
    if expected_width != len(value) or expected_digest != clause_digest(value):
        raise VerificationError(f"{label}: clause identity differs")
    if origin == "O1C-0170 baseline":
        free = raw.get("free_variables")
        if free != list(free_variables(value)) or not isinstance(raw.get("group"), str):
            raise VerificationError(f"{label}: baseline clause semantics differ")
    assert isinstance(candidate_hex, str)
    assert isinstance(mask_hex, str)
    assert isinstance(expected_digest, str)
    return value, {
        "source": label,
        "origin": origin,
        "candidate_hex": candidate_hex,
        "mask_hex": mask_hex,
        "width": len(value),
        "free_variables": list(free_variables(value)),
        "complete_key_coverage": 1 << len(free_variables(value)),
        "clause_sha256": expected_digest,
    }


def reconstruct_current_clauses(
    o1c0171: Mapping[str, Any],
) -> tuple[list[tuple[int, ...]], list[dict[str, object]], dict[str, object]]:
    baseline_capsule = sealed_json(
        O1C0170_CAPSULE,
        O1C0170_CAPSULE_SHA256,
        "O1C-0170 inventory capsule",
        read_only=True,
    )
    baseline_exact = mapping(
        baseline_capsule.get("exact_union"), "O1C-0170 exact union"
    )
    baseline_fingerprints = mapping(
        baseline_exact.get("membership_fingerprints"),
        "O1C-0170 membership fingerprints",
    )
    if (
        baseline_capsule.get("schema")
        != "o1-256-natural-m244-union-promotion-v1"
        or baseline_capsule.get("attempt_id") != "O1C-0170"
        or baseline_capsule.get("classification") != "PROVEN"
        or baseline_capsule.get("scientific_gate") != "SUPPORTED"
        or baseline_exact.get("combined_exact_union_keys") != 71_680
        or baseline_fingerprints.get("combined_full_keys_sha256")
        != "029071f1285da6bd5e5d7cce5739c71b0a2468e46cb5e55cb47565a333ec7709"
    ):
        raise VerificationError("O1C-0170 inventory capsule contract differs")

    clauses: list[tuple[int, ...]] = []
    inventory: list[dict[str, object]] = []
    baseline_rows = object_list(
        baseline_capsule.get("exact_clause_inventory"), "O1C-0170 inventory"
    )
    if len(baseline_rows) != 18:
        raise VerificationError("O1C-0170 exact clause count differs")
    for index, raw in enumerate(baseline_rows):
        label = raw.get("source")
        if not isinstance(label, str):
            raise VerificationError(f"O1C-0170 inventory[{index}]: source missing")
        clause, record = clause_record(
            raw,
            label=label,
            origin="O1C-0170 baseline",
            mask_field="mask_hex",
        )
        clauses.append(clause)
        inventory.append(record)

    source = mapping(o1c0171.get("source_boundary"), "O1C-0171 sources")
    paid_rows = object_list(source.get("paid_live_prefixes"), "O1C-0171 paid rows")
    promotion = mapping(o1c0171.get("promotion"), "O1C-0171 promotion")
    sequential_order = promotion.get("sequential_order")
    digests = mapping(promotion.get("clause_sha256s"), "promotion clause digests")
    expected_order = [identity[0] for identity in PROMOTION_IDENTITIES]
    if len(paid_rows) != 6 or sequential_order != expected_order:
        raise VerificationError("O1C-0171 promotion order differs")
    for raw, (label, attempt_id, arm) in zip(
        paid_rows, PROMOTION_IDENTITIES, strict=True
    ):
        if (
            raw.get("attempt_id") != attempt_id
            or raw.get("arm") != arm
            or raw.get("status") != 20
            or raw.get("accepted") is not True
            or raw.get("result_core_width") != 244
            or raw.get("clause_sha256") != digests.get(label)
        ):
            raise VerificationError(f"{label}: paid promotion identity differs")
        clause, record = clause_record(
            raw,
            label=label,
            origin="O1C-0171 paid exact promotion",
            mask_field="query_mask_hex",
        )
        clauses.append(clause)
        inventory.append(record)

    if len(clauses) != CURRENT_CLAUSES or len(set(clauses)) != CURRENT_CLAUSES:
        raise ImplementationDefect("24-clause current inventory is not exact and unique")
    current = union_complete_keys(clauses)
    current_fp = full_key_fingerprint(current)
    if len(current) != CURRENT_KEYS or current_fp != CURRENT_FULL_KEYS_SHA256:
        raise ImplementationDefect("current 85,504-key Attic reconstruction differs")
    return clauses, inventory, {
        "exact_clause_count": len(clauses),
        "complete_keys": len(current),
        "full_keys_sha256": current_fp,
        "inventory_sha256": digest(canonical(inventory)),
    }


def validate_o1c0166(preflight: Mapping[str, Any]) -> Mapping[str, Any]:
    payload = mapping(preflight.get("scientific_payload"), "O1C-0166 payload")
    payload_sha = digest(canonical(payload))
    query = mapping(payload.get("query"), "O1C-0166 query")
    formula = mapping(payload.get("formula"), "O1C-0166 formula")
    continuation = mapping(
        payload.get("direct_continuation"), "O1C-0166 continuation"
    )
    projection = mapping(
        continuation.get("conditional_exact_M238_projection"),
        "O1C-0166 launch projection",
    )
    fingerprints = mapping(
        projection.get("membership_fingerprints"),
        "O1C-0166 launch fingerprints",
    )
    claim = mapping(payload.get("claim_boundary"), "O1C-0166 claim boundary")
    if (
        preflight.get("schema")
        != "o1c0166-resident-m238-extended-preflight-envelope-v1"
        or preflight.get("attempt_id") != "O1C-0166"
        or preflight.get("classification")
        != "GO_ALTERNATIVE_COORDINATE_M238_COLD_SUCCESSOR"
        or preflight.get("scientific_payload_sha256") != O1C0166_PAYLOAD_SHA256
        or payload_sha != O1C0166_PAYLOAD_SHA256
        or payload.get("schema") != "o1c0166-resident-m238-extended-preflight-v1"
        or payload.get("attempt_id") != "O1C-0166"
        or payload.get("decision") != "GO"
        or formula.get("candidate_hex") != CANDIDATE_HEX
        or formula.get("name") not in (None, FORMULA_NAME)
        or formula.get("sha256") != CNF_SHA256
        or formula.get("seed") != 0
        or query.get("query_mask_hex") != TARGET_MASK_HEX
        or query.get("query_clause_sha256") != TARGET_CLAUSE_SHA256
        or query.get("query_width") != 238
        or query.get("attempted_drop_mask_hex") != DROP_MASK_HEX
        or query.get("attempted_drop_variables") != [25, 235]
        or query.get("injected_exact_clause_mask_hex") != PARENT_MASK_HEX
        or query.get("injected_exact_clause_sha256") != PARENT_CLAUSE_SHA256
        or query.get("injected_exact_clause_width") != 240
        or query.get("seed") != 0
        or continuation.get("conditional_current_exact_attic_keys") != OLD_ATTIC_KEYS
        or projection.get("core_mask_hex") != TARGET_MASK_HEX
        or projection.get("direct_clause_sha256") != TARGET_CLAUSE_SHA256
        or projection.get("core_width") != 238
        or projection.get("current_attic_keys") != OLD_ATTIC_KEYS
        or projection.get("projected_clause_keys") != TARGET_KEYS
        or projection.get("intersection_keys") != OVERLAP_KEYS
        or projection.get("marginal_new_keys") != MARGINAL_KEYS
        or projection.get("projected_union_keys") != OLD_PROJECTED_UNION_KEYS
        or fingerprints.get("current_attic_full_keys_sha256")
        != OLD_ATTIC_FULL_KEYS_SHA256
        or fingerprints.get("target_clause_full_keys_sha256")
        != TARGET_FULL_KEYS_SHA256
        or fingerprints.get("intersection_full_keys_sha256")
        != OVERLAP_FULL_KEYS_SHA256
        or fingerprints.get("marginal_full_keys_sha256")
        != MARGINAL_FULL_KEYS_SHA256
        or fingerprints.get("combined_full_keys_sha256")
        != OLD_PROJECTED_UNION_FULL_KEYS_SHA256
        or claim.get("full_round_calls") != 0
        or claim.get("scientific_native_solver_calls") != 0
        or claim.get("target_or_reveal_reads") != 0
        or claim.get("new_exact_gain_claimed") is not False
        or claim.get("key_recovery_claimed") is not False
    ):
        raise VerificationError("O1C-0166 immutable launch/query contract differs")
    return payload


def load_o1c0166_preflight() -> tuple[dict[str, Any], Mapping[str, Any]]:
    preflight = sealed_json(
        O1C0166_PREFLIGHT,
        O1C0166_PREFLIGHT_SHA256,
        "O1C-0166 immutable preflight",
        read_only=True,
    )
    payload = validate_o1c0166(preflight)
    return preflight, payload


def reconstruct_projection(
    clauses: Sequence[Sequence[int]], payload: Mapping[str, Any]
) -> dict[str, object]:
    formula = mapping(payload.get("formula"), "O1C-0166 formula")
    candidate = decode_hex256(formula.get("candidate_hex"), "target candidate")
    target_mask = decode_hex256(TARGET_MASK_HEX, "target mask")
    target_clause = clause_from_key(candidate, target_mask)
    if (
        len(target_clause) != 238
        or clause_digest(target_clause) != TARGET_CLAUSE_SHA256
        or set(free_variables(target_clause))
        != {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 25, 34, 110, 225, 235, 244, 246, 256}
    ):
        raise ImplementationDefect("unchanged O1C-0166 target clause differs")

    current = union_complete_keys(clauses)
    target = complete_key_set(target_clause)
    overlap = current & target
    marginal = target - current
    projected_union = current | target
    actual = (
        len(current),
        full_key_fingerprint(current),
        len(target),
        full_key_fingerprint(target),
        len(overlap),
        full_key_fingerprint(overlap),
        len(marginal),
        full_key_fingerprint(marginal),
        len(projected_union),
        full_key_fingerprint(projected_union),
    )
    expected = (
        CURRENT_KEYS,
        CURRENT_FULL_KEYS_SHA256,
        TARGET_KEYS,
        TARGET_FULL_KEYS_SHA256,
        OVERLAP_KEYS,
        OVERLAP_FULL_KEYS_SHA256,
        MARGINAL_KEYS,
        MARGINAL_FULL_KEYS_SHA256,
        PROJECTED_UNION_KEYS,
        PROJECTED_UNION_FULL_KEYS_SHA256,
    )
    if actual != expected:
        raise ImplementationDefect("rebased exact-set projection hard gates differ")
    return {
        "method": (
            "explicit enumeration of every complete 256-bit key in all 24 exact "
            "current clauses and in the full M238 target subcube, followed by "
            "literal Python set intersection, difference, and union"
        ),
        "external_solver_used": False,
        "fingerprint_contract": (
            "sha256(canonical JSON of lexicographically sorted lowercase "
            "64-hex complete-key set)"
        ),
        "current_attic": {
            "exact_clause_count": CURRENT_CLAUSES,
            "complete_keys": len(current),
            "full_keys_sha256": full_key_fingerprint(current),
        },
        "unchanged_target_subcube": {
            "mask_hex": TARGET_MASK_HEX,
            "clause_sha256": TARGET_CLAUSE_SHA256,
            "width": len(target_clause),
            "free_variables": list(free_variables(target_clause)),
            "complete_keys": len(target),
            "full_keys_sha256": full_key_fingerprint(target),
        },
        "intersection": {
            "complete_keys": len(overlap),
            "full_keys_sha256": full_key_fingerprint(overlap),
        },
        "target_marginal_if_proven": {
            "complete_keys": len(marginal),
            "full_keys_sha256": full_key_fingerprint(marginal),
        },
        "projected_union_if_proven": {
            "complete_keys": len(projected_union),
            "full_keys_sha256": full_key_fingerprint(projected_union),
        },
    }


def build_capsule() -> dict[str, object]:
    o1c0171 = load_o1c0171()
    clauses, inventory, current_summary = reconstruct_current_clauses(o1c0171)
    _, payload = load_o1c0166_preflight()
    projection = reconstruct_projection(clauses, payload)
    return {
        "schema": "o1-256-live-m238-projection-rebase-v1",
        "attempt_id": "O1C-0172",
        "recorded_at": RECORDED_AT,
        "classification": "PROVEN_ZERO_SCIENCE_REPROJECTION",
        "scientific_gate": "CONDITIONAL_ON_O1C0166_EXACT_STATUS20",
        "result": "O1C0166_UNCHANGED_M238_TARGET_REBASED_TO_O1C0171_ATTIC",
        "formula": {
            "name": FORMULA_NAME,
            "cnf_sha256": CNF_SHA256,
            "candidate_hex": CANDIDATE_HEX,
        },
        "source_boundary": {
            "o1c0171_capsule": {
                "path": str(O1C0171_CAPSULE.relative_to(ROOT)),
                "sha256": O1C0171_CAPSULE_SHA256,
                "source_commit": O1C0171_SOURCE_COMMIT,
                "source_commit_short": "2628e53",
            },
            "o1c0171_generator": {
                "path": str(O1C0171_GENERATOR.relative_to(ROOT)),
                "sha256": O1C0171_GENERATOR_SHA256,
            },
            "o1c0170_inventory_capsule_indirectly_pinned_by_o1c0171": {
                "path": str(O1C0170_CAPSULE.relative_to(ROOT)),
                "sha256": O1C0170_CAPSULE_SHA256,
            },
            "o1c0166_immutable_preflight": {
                "path": str(O1C0166_PREFLIGHT.relative_to(ROOT)),
                "sha256": O1C0166_PREFLIGHT_SHA256,
                "scientific_payload_sha256": O1C0166_PAYLOAD_SHA256,
            },
            "only_immutable_files_read": True,
            "live_o1c0166_mutable_outputs_read": [],
        },
        "current_o1c0171_attic": {
            "sealed_by": "O1C-0171",
            **current_summary,
            "exact_clause_inventory": inventory,
        },
        "unchanged_o1c0166_scientific_target": {
            "candidate_hex": CANDIDATE_HEX,
            "target_mask_hex": TARGET_MASK_HEX,
            "target_clause_sha256": TARGET_CLAUSE_SHA256,
            "target_width": 238,
            "attempted_drop_variables": [25, 235],
            "parent_mask_hex": PARENT_MASK_HEX,
            "parent_clause_sha256": PARENT_CLAUSE_SHA256,
            "seed": 0,
            "scientific_target_changed_by_o1c0172": False,
            "target_clause_exactness_claimed_by_o1c0172": False,
        },
        "launch_time_projection_artifact": {
            "source": "immutable O1C-0166 preflight",
            "launch_time_attic_complete_keys": OLD_ATTIC_KEYS,
            "launch_time_attic_full_keys_sha256": OLD_ATTIC_FULL_KEYS_SHA256,
            "launch_time_projected_union_complete_keys": OLD_PROJECTED_UNION_KEYS,
            "launch_time_projected_union_full_keys_sha256": (
                OLD_PROJECTED_UNION_FULL_KEYS_SHA256
            ),
            "status": (
                "preserved exactly as launch-time provenance; not rewritten, "
                "invalidated, or treated as the current Attic"
            ),
        },
        "post_terminal_conditional_exact_union_accounting": projection,
        "supersession_contract": {
            "supersedes": (
                "only post-terminal exact-union accounting for the unchanged "
                "O1C-0166 target after O1C-0171 enlarged the proven Attic"
            ),
            "does_not_supersede": [
                "O1C-0166 launch-time 68,096/264,704 preflight artifact",
                "O1C-0166 query, candidate, mask, seed, or scientific target",
                "O1C-0166 live resident state, receipts, or terminal outcome",
            ],
            "conditional_gain_requires": "O1C-0166 terminal exact status20",
        },
        "boundaries": {
            "new_scientific_full_round_calls": 0,
            "new_solver_calls": 0,
            "processes_started_stopped_or_signaled": [],
            "live_mutable_outputs_read_or_modified": [],
            "target_or_reveal_consumed": False,
            "historical_reveal_read": False,
            "page_consumed": False,
            "new_exact_clause_claimed": False,
            "key_recovery_claimed": False,
            "recovered_bits": 0,
            "recovered_keys": 0,
            "claim": (
                "exact conditional set accounting only: current 85,504-key "
                "Attic plus unchanged O1C-0166 M238 subcube would be 282,112 "
                "keys if and only if O1C-0166 proves that clause exact"
            ),
        },
        "generator": {
            "path": str(Path(__file__).relative_to(ROOT)),
            "sha256": file_digest(Path(__file__)),
            "standard_library_only": True,
        },
    }


def result_bytes(value: Mapping[str, object]) -> bytes:
    return json.dumps(value, indent=2, sort_keys=True).encode() + b"\n"


def atomic_create(path: Path, payload: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o444, follow_symlinks=False)
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError as error:
            raise VerificationError(
                f"refusing to overwrite immutable result {path}"
            ) from error
        temporary.unlink()
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def verify_result(value: Mapping[str, object]) -> str:
    if not RESULT.is_file() or RESULT.is_symlink():
        raise VerificationError("immutable result is missing or not a regular file")
    if stat.S_IMODE(RESULT.stat().st_mode) != 0o444:
        raise VerificationError("immutable result mode is not exactly 0444")
    expected = result_bytes(value)
    actual = RESULT.read_bytes()
    if actual != expected:
        raise VerificationError("immutable result bytes differ from exact regeneration")
    return digest(actual)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="atomically create capsule")
    mode.add_argument("--verify", action="store_true", help="regenerate and verify")
    mode.add_argument("--print", action="store_true", dest="print_result")
    arguments = parser.parse_args(argv)
    try:
        value = build_capsule()
        payload = result_bytes(value)
        if arguments.write:
            atomic_create(RESULT, payload)
            print(f"PROVEN O1C-0172 {digest(payload)}")
        elif arguments.verify:
            print(f"PROVEN O1C-0172 {verify_result(value)}")
        else:
            sys.stdout.buffer.write(payload)
        return 0
    except ImplementationDefect as error:
        print(f"IMPLEMENTATION-DEFECT: {error}", file=sys.stderr)
        return 2
    except VerificationError as error:
        print(f"VERIFICATION-ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
