#!/usr/bin/env python3
"""Seal the direct M244-minus-{9,10} one-shot query without running it."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
WORK = Path(__file__).resolve().parent
RESEARCH = ROOT / "research"

ATTEMPT_ID = "O1C-0157"
CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
M244_MASK_HEX = "00fffffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
DROP_MASK_HEX = "0003000000000000000000000000000000000000000000000000000000000000"
M242_MASK_HEX = "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
M244_CLAUSE_SHA256 = "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047"
M242_CLAUSE_SHA256 = "5a7566818d50b77a20880eaf0074168c9c86cfa40b02b6f62aefaab78c85e71f"
CNF = ROOT / "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
NATIVE_SOURCE = WORK / "cadical_o1c0157_m244_p009_p010.cpp"
NATIVE_BINARY = WORK / "cadical-o1c0157-m244-p009-p010"
MAKEFILE = WORK / "Makefile"
EXECUTOR = WORK / "execute_o1c0157.py"
TEST_SOURCE = WORK / "test_o1c0157_pair_probe.py"
README = WORK / "README.md"
PREFLIGHT_RESULT = WORK / "O1C0157_M244_P009_P010_PREFLIGHT_20260722.json"
LIVE_RESULT = WORK / "O1C0157_M244_P009_P010_LIVE_20260722.jsonl"
STDERR_RESULT = WORK / "O1C0157_M244_P009_P010_STDERR_20260722.log"
FINAL_RESULT = WORK / "O1C0157_M244_P009_P010_RESULT_20260722.json"
CADICAL_HEADER = Path("/opt/homebrew/opt/cadical/include/cadical.hpp")
CADICAL_ARCHIVE = Path("/opt/homebrew/opt/cadical/lib/libcadical.a")
CADICAL_HEADER_SHA256 = (
    "b7111690c61935b9c096d3701be59b3c3d26c555eab8e070f19eb2a97dc5d38c"
)
CADICAL_ARCHIVE_SHA256 = (
    "44cae3728485b4fd5736ce7cb986021236652daeda9cca227a2c4ac17d3a8a7f"
)

ANTECEDENT_QUERY_MASK_HEX = (
    "00fcffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
)
NATURAL_ORDER_SHA256 = (
    "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"
)
ANTECEDENTS = {
    "P034": {
        "path": RESEARCH / "O1C0131_P034_20260722_LIVE.jsonl",
        "row_sha256": (
            "b8151ddd80c163b7821c991d402edc1e36cea641619b6a30ad5992947ecd3bf5"
        ),
        "prefix_bytes": 92_514,
        "prefix_sha256": (
            "35c52074a2a912b71db027d29e547051567b2439259a064fd4bcb3ba87c86ec4"
        ),
        "candidate_hex": (
            "3f28ee424bf1c1b82f71187b480b06937381897e553919b0a3600d746880ed92"
        ),
    },
    "P110": {
        "path": RESEARCH / "O1C0131_P110_20260722_LIVE.jsonl",
        "row_sha256": (
            "3f51ac089f5836ddd9b9c29291ae70f558b74f1d258b1b62ced9a81b757c2583"
        ),
        "prefix_bytes": 92_486,
        "prefix_sha256": (
            "55dfc55b0769d588677b9a9a0917a99cd4e702ac8517a472e91fb0b2b234ae38"
        ),
        "candidate_hex": (
            "3f28ee4249f1c1b82f71187b482b06937381897e553919b0a3600d746880ed92"
        ),
    },
    "P159": {
        "path": RESEARCH / "O1C0131_P159_20260722_LIVE.jsonl",
        "row_sha256": (
            "cf9aa6e34c0e1ee8ce93a66ee850c4d16665368751e30001dcd1c2d58121e8ab"
        ),
        "prefix_bytes": 92_474,
        "prefix_sha256": (
            "d2f167846e652113f6bb0d4d9647c69b31f51fc9140f6b66c7eafbecf104f7c9"
        ),
        "candidate_hex": (
            "3f28ee4249f1c1b82f71187b480b06937381893e553919b0a3600d746880ed92"
        ),
    },
    "P244": {
        "path": RESEARCH / "O1C0131_P244_20260722_LIVE.jsonl",
        "row_sha256": (
            "e4966c4a084227c035d76af3275dc63cafb8ab9b2ba1bb6d1b3d0f2f812c71ef"
        ),
        "prefix_bytes": 92_486,
        "prefix_sha256": (
            "f86cb6653a449fcc383133fe04a9b47e8aff624cb94ebf1d70ae5628ae09e9d0"
        ),
        "candidate_hex": (
            "3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880e592"
        ),
    },
}

# The nine exact clauses that constitute the sealed 5,120-key attic.  Each is
# the candidate-blocking clause selected by its mask, so its literal signs are
# independently reconstructed below rather than copied from another preflight.
ATTIC_MASKS = {
    "CENTER_M246": ("00ffffffffffffffffffffffffffffffffbfffffffffffffffffffffffffff7f"),
    "CUBE_P034_P110_P244_M244": M244_MASK_HEX,
    "P034_M246": ("00fffffffdffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    "P110_M246": ("00ffffffffffffffffffffffffdfffffffffffffffffffffffffffffffffff7f"),
    "P159_M246": ("00ffffffffffffffffffffffffffffffffffffbfffffffffffffffffffffff7f"),
    "P244_M246": ("00fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff77f"),
    "SQUARE_P034_P110_M245": (
        "00fffffffdffffffffffffffffdfffffffffffffffffffffffffffffffffff7f"
    ),
    "SQUARE_P034_P244_M245": (
        "00fffffffdfffffffffffffffffffffffffffffffffffffffffffffffffff77f"
    ),
    "SQUARE_P110_P244_M245": (
        "00ffffffffffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
    ),
}
ATTIC_CLAUSE_SHA256 = {
    "CENTER_M246": ("ccad4924f4a5d0dbca20a925cf71121cad2fa46e85f0a82acbcfeb829a8fd3e4"),
    "CUBE_P034_P110_P244_M244": M244_CLAUSE_SHA256,
    "P034_M246": ("a5cd502b3fd5b66b19fa45c0607fe215a69901a3d161617dd44f1afb9d1a9300"),
    "P110_M246": ("5458d1f126dc7e281739bd2072e0fb5281de780d387749ea20868165af204948"),
    "P159_M246": ("4f2ed1da1da79f158aeb3e417e7209de3bed87cca9f21eaff18a6eeb847bb60f"),
    "P244_M246": ("e47a82dd4a22c79b364654a1f4e0861e51f8b0b8c36571fa3c67585fc4dfa064"),
    "SQUARE_P034_P110_M245": (
        "701ae0acffdbb8ed1d5075056a2d3b70f7e6504edfc03c50ade61f45c00cfb59"
    ),
    "SQUARE_P034_P244_M245": (
        "419c83f7853e795f7f05526540dbcd541a99af35a26ca7d649876197f112239d"
    ),
    "SQUARE_P110_P244_M245": (
        "ef1938d5a69cf92d80e7f0965b655dda8a16a6a74735abc3897fbb5d02fbf722"
    ),
}
ATTIC_CANDIDATE_HEX = {
    "CENTER_M246": ("3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880ed92"),
    "CUBE_P034_P110_P244_M244": CANDIDATE_HEX,
    "P034_M246": ("3f28ee424bf1c1b82f71187b480b06937381897e553919b0a3600d746880ed92"),
    "P110_M246": ("3f28ee4249f1c1b82f71187b482b06937381897e553919b0a3600d746880ed92"),
    "P159_M246": ("3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880ed92"),
    "P244_M246": ("3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880e592"),
    "SQUARE_P034_P110_M245": (
        "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880ed92"
    ),
    "SQUARE_P034_P244_M245": (
        "3f28ee424bf1c1b82f71187b480b06937381897e553919b0a3600d746880e592"
    ),
    "SQUARE_P110_P244_M245": (
        "3f28ee4249f1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
    ),
}
ATTIC_COORDINATE_UNIVERSE = (1, 2, 3, 4, 5, 6, 7, 8, 34, 110, 143, 159, 244, 256)


class PreflightError(RuntimeError):
    """A formula, clause, receipt, implementation, or projection differs."""


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def object_(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise PreflightError(f"{label} is not an object")
    return value


def mask_bytes(mask_hex: str, label: str = "mask") -> bytes:
    try:
        value = bytes.fromhex(mask_hex)
    except ValueError as exc:
        raise PreflightError(f"{label} is malformed") from exc
    if len(value) != 32 or value.hex() != mask_hex:
        raise PreflightError(f"{label} length or encoding differs")
    return value


def mask_width(mask_hex: str) -> int:
    return sum(byte.bit_count() for byte in mask_bytes(mask_hex))


def mask_variables(mask_hex: str) -> tuple[int, ...]:
    value = mask_bytes(mask_hex)
    return tuple(bit + 1 for bit in range(256) if value[bit // 8] & (1 << (bit % 8)))


def mask_subset(child_hex: str, parent_hex: str) -> bool:
    child = mask_bytes(child_hex, "child mask")
    parent = mask_bytes(parent_hex, "parent mask")
    return all(left & ~right == 0 for left, right in zip(child, parent, strict=True))


def clause_from_mask(candidate_hex: str, mask_hex: str) -> list[int]:
    candidate = mask_bytes(candidate_hex, "candidate")
    mask = mask_bytes(mask_hex)
    result: list[int] = []
    for bit in range(256):
        if not mask[bit // 8] & (1 << (bit % 8)):
            continue
        variable = bit + 1
        result.append(-variable if candidate[bit // 8] & (1 << (bit % 8)) else variable)
    return result


def clause_sha256(candidate_hex: str, mask_hex: str) -> str:
    return sha256_bytes(canonical(clause_from_mask(candidate_hex, mask_hex)))


def _matches_candidate_on_mask(key: bytes, candidate: bytes, mask: bytes) -> bool:
    return all(
        not ((left ^ right) & selected)
        for left, right, selected in zip(key, candidate, mask, strict=True)
    )


def enumerate_attic_keys() -> tuple[list[bytes], list[int]]:
    candidate = mask_bytes(CANDIDATE_HEX, "candidate")
    clauses = [
        (
            mask_bytes(ATTIC_CANDIDATE_HEX[clause_id], f"{clause_id} candidate"),
            mask_bytes(mask_hex, f"{clause_id} mask"),
        )
        for clause_id, mask_hex in ATTIC_MASKS.items()
    ]
    masks = [mask for _clause_candidate, mask in clauses]
    derived_universe = tuple(
        variable
        for variable in range(1, 257)
        if any(
            not (mask[(variable - 1) // 8] & (1 << ((variable - 1) % 8)))
            for mask in masks
        )
    )
    if derived_universe != ATTIC_COORDINATE_UNIVERSE:
        raise PreflightError("exact attic coordinate universe differs")
    keys: list[bytes] = []
    ordinals: list[int] = []
    for ordinal in range(1 << len(derived_universe)):
        key = bytearray(candidate)
        for offset, variable in enumerate(derived_universe):
            bit = variable - 1
            if ordinal & (1 << offset):
                key[bit // 8] |= 1 << (bit % 8)
            else:
                key[bit // 8] &= ~(1 << (bit % 8))
        encoded = bytes(key)
        if any(
            _matches_candidate_on_mask(encoded, clause_candidate, mask)
            for clause_candidate, mask in clauses
        ):
            keys.append(encoded)
            ordinals.append(ordinal)
    if len(keys) != 5120:
        raise PreflightError("sealed exact attic does not contain 5,120 keys")
    return keys, ordinals


def exact_projection(core_mask_hex: str) -> dict[str, object]:
    width = mask_width(core_mask_hex)
    if width <= 0 or width > 242 or not mask_subset(core_mask_hex, M242_MASK_HEX):
        raise PreflightError("status-20 core is empty, too wide, or outside M242")
    old_keys, ordinals = enumerate_attic_keys()
    candidate = mask_bytes(CANDIDATE_HEX, "candidate")
    core_mask = mask_bytes(core_mask_hex, "core mask")
    overlap = sum(
        _matches_candidate_on_mask(key, candidate, core_mask) for key in old_keys
    )
    projected_clause_keys = 1 << (256 - width)
    marginal = projected_clause_keys - overlap
    if marginal < 0:
        raise PreflightError("exact marginal gain is negative")
    return {
        "method": (
            "closed-form status20 subcube cardinality minus complete enumeration "
            "of the sealed 5120-key attic"
        ),
        "core_mask_hex": core_mask_hex,
        "core_width": width,
        "direct_clause_sha256": clause_sha256(CANDIDATE_HEX, core_mask_hex),
        "projected_clause_keys": projected_clause_keys,
        "existing_union_keys": len(old_keys),
        "intersection_keys": overlap,
        "marginal_new_keys": marginal,
        "projected_union_keys": len(old_keys) + marginal,
        "existing_coordinate_universe": list(ATTIC_COORDINATE_UNIVERSE),
        "existing_assignments_enumerated": 1 << len(ATTIC_COORDINATE_UNIVERSE),
        "local_existing_union_ordinals_sha256": sha256_bytes(canonical(ordinals)),
    }


def validate_exact_inputs() -> dict[str, object]:
    if not CNF.is_file() or CNF.is_symlink() or sha256_path(CNF) != CNF_SHA256:
        raise PreflightError("immutable A518B K4,4 Full-Round CNF seal differs")
    m244 = mask_bytes(M244_MASK_HEX, "M244 mask")
    drop = mask_bytes(DROP_MASK_HEX, "drop mask")
    mask_bytes(M242_MASK_HEX, "M242 mask")
    derived = bytes(left & ~right for left, right in zip(m244, drop, strict=True))
    if (
        len(mask_bytes(CANDIDATE_HEX, "candidate")) != 32
        or mask_width(M244_MASK_HEX) != 244
        or mask_width(DROP_MASK_HEX) != 2
        or mask_variables(DROP_MASK_HEX) != (9, 10)
        or derived.hex() != M242_MASK_HEX
        or mask_width(M242_MASK_HEX) != 242
        or clause_sha256(CANDIDATE_HEX, M244_MASK_HEX) != M244_CLAUSE_SHA256
        or clause_sha256(CANDIDATE_HEX, M242_MASK_HEX) != M242_CLAUSE_SHA256
    ):
        raise PreflightError("candidate, masks, or blocking-clause SHA differs")
    for clause_id, mask_hex in ATTIC_MASKS.items():
        if (
            clause_sha256(ATTIC_CANDIDATE_HEX[clause_id], mask_hex)
            != ATTIC_CLAUSE_SHA256[clause_id]
        ):
            raise PreflightError(f"sealed attic clause differs: {clause_id}")
    projection = exact_projection(M242_MASK_HEX)
    if (
        projection["projected_clause_keys"] != 16_384
        or projection["existing_union_keys"] != 5_120
        or projection["intersection_keys"] != 4_096
        or projection["marginal_new_keys"] != 12_288
        or projection["projected_union_keys"] != 17_408
        or projection["direct_clause_sha256"] != M242_CLAUSE_SHA256
    ):
        raise PreflightError("prospective M242 exact projection differs")
    return projection


def validate_antecedents() -> dict[str, object]:
    result: dict[str, object] = {}
    for receipt_id, spec in ANTECEDENTS.items():
        path = spec["path"]
        if not isinstance(path, Path) or not path.is_file() or path.is_symlink():
            raise PreflightError(f"{receipt_id} antecedent source differs")
        header: Mapping[str, object] | None = None
        row: Mapping[str, object] | None = None
        raw_row: bytes | None = None
        prefix = bytearray()
        with path.open("rb") as handle:
            for line_number, raw in enumerate(handle, start=1):
                if len(raw) > (1 << 20) or not raw.endswith(b"\n"):
                    raise PreflightError(f"{receipt_id} contains an invalid JSONL row")
                try:
                    parsed = object_(json.loads(raw), f"{receipt_id} row")
                except (UnicodeError, json.JSONDecodeError) as exc:
                    raise PreflightError(f"{receipt_id} JSONL differs") from exc
                if line_number == 1:
                    header = parsed
                prefix.extend(raw)
                if parsed.get("query_ordinal") == 126:
                    if row is not None:
                        raise PreflightError(f"{receipt_id} q126 is duplicated")
                    row = parsed
                    raw_row = raw
                    break
        if header is None or row is None or raw_row is None:
            raise PreflightError(f"{receipt_id} q126 is absent")
        if (
            header.get("schema") != "o1-256-cadical-core-shrinker-header-v1"
            or header.get("cadical_version") != "3.0.0"
            or header.get("variables") != 259_616
            or header.get("key_variables") != 256
            or header.get("conflict_limit_per_query") != 4096
            or header.get("query_limit") != 512
            or header.get("seed") != 0
            or header.get("candidate_hex") != spec["candidate_hex"]
            or header.get("order_sha256") != NATURAL_ORDER_SHA256
            or row.get("schema") != "o1-256-cadical-core-shrinker-query-v1"
            or row.get("query_ordinal") != 126
            or row.get("phase") != "chunk_deletion"
            or row.get("block_size") != 2
            or row.get("attempted_drop_mask_hex") != DROP_MASK_HEX
            or row.get("query_mask_hex") != ANTECEDENT_QUERY_MASK_HEX
            or row.get("query_width") != 245
            or row.get("status") != 20
            or row.get("result_core_mask_hex") != ANTECEDENT_QUERY_MASK_HEX
            or row.get("result_core_width") != 245
            or row.get("active_width_after") != 245
            or row.get("accepted") is not True
            or row.get("key_model_hex") is not None
            or sha256_bytes(raw_row) != spec["row_sha256"]
            or len(prefix) != spec["prefix_bytes"]
            or sha256_bytes(bytes(prefix)) != spec["prefix_sha256"]
            or any("target" in key.lower() or "reveal" in key.lower() for key in row)
        ):
            raise PreflightError(f"{receipt_id} independent q126 receipt differs")
        result[receipt_id] = {
            "path": str(path.relative_to(ROOT)),
            "q126_line_sha256": spec["row_sha256"],
            "prefix_through_q126_bytes": spec["prefix_bytes"],
            "prefix_through_q126_sha256": spec["prefix_sha256"],
            "pivot_candidate_hex": spec["candidate_hex"],
            "status": 20,
            "attempted_drop_mask_hex": DROP_MASK_HEX,
            "result_core_width": 245,
            "delta_conflicts": row.get("delta_conflicts"),
            "delta_decisions": row.get("delta_decisions"),
            "delta_propagations": row.get("delta_propagations"),
            "wall_microseconds": row.get("wall_microseconds"),
            "target_or_reveal_fields": [],
        }
    return result


def implementation_seals() -> dict[str, object]:
    paths = {
        "native_source": NATIVE_SOURCE,
        "native_binary": NATIVE_BINARY,
        "makefile": MAKEFILE,
        "preflight_source": Path(__file__),
        "executor_source": EXECUTOR,
        "test_source": TEST_SOURCE,
        "readme": README,
    }
    result: dict[str, object] = {}
    for name, path in paths.items():
        if not path.is_file() or path.is_symlink():
            raise PreflightError(f"implementation artifact differs: {path}")
        result[name] = {
            "path": str(path.relative_to(ROOT)),
            "bytes": path.stat().st_size,
            "sha256": sha256_path(path),
        }
    return result


def validate_toolchain() -> dict[str, object]:
    result: dict[str, object] = {"cadical_version": "3.0.0"}
    for name, path, expected in (
        ("cadical_header", CADICAL_HEADER, CADICAL_HEADER_SHA256),
        ("cadical_static_archive", CADICAL_ARCHIVE, CADICAL_ARCHIVE_SHA256),
    ):
        if not path.is_file() or path.is_symlink() or sha256_path(path) != expected:
            raise PreflightError(f"CaDiCaL 3.0.0 toolchain seal differs: {name}")
        result[name] = {
            "path": str(path),
            "bytes": path.stat().st_size,
            "sha256": expected,
        }
    return result


def semantic_argv() -> list[str]:
    return [
        str(NATIVE_BINARY.relative_to(ROOT)),
        "--cnf",
        str(CNF.relative_to(ROOT)),
        "--candidate-hex",
        CANDIDATE_HEX,
        "--m244-mask-hex",
        M244_MASK_HEX,
        "--query-mask-hex",
        M242_MASK_HEX,
        "--inject-proven-clause-sha256",
        M244_CLAUSE_SHA256,
        "--conflict-limit",
        "4096",
        "--seed",
        "0",
    ]


def build_payload() -> dict[str, object]:
    prospective = validate_exact_inputs()
    antecedents = validate_antecedents()
    implementation = implementation_seals()
    toolchain = validate_toolchain()
    return {
        "schema": "o1c0157-m244-p009-p010-preflight-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": "GO_DIRECT_M244_MINUS_P009_P010_ONE_SHOT",
        "formula": {
            "identity": "immutable A518B K4,4 Full-Round eight-block CNF",
            "path": str(CNF.relative_to(ROOT)),
            "sha256": CNF_SHA256,
            "candidate_hex": CANDIDATE_HEX,
        },
        "query": {
            "injected_clause_mask_hex": M244_MASK_HEX,
            "injected_clause_width": 244,
            "injected_clause_sha256": M244_CLAUSE_SHA256,
            "injection_point": "after read_dimacs and before root propagation",
            "attempted_drop_variables": [9, 10],
            "attempted_drop_mask_hex": DROP_MASK_HEX,
            "query_mask_hex": M242_MASK_HEX,
            "query_width": 242,
            "query_clause_sha256": M242_CLAUSE_SHA256,
            "conflict_limit": 4096,
            "seed": 0,
            "scientific_query_count": 1,
        },
        "prospective_selection_evidence": {
            "four_independent_o1c0131_q126_receipts": antecedents,
            "logical_resolution_antecedents_for_m242": False,
            "derived_m242_proven_before_run": False,
            "role": "replicated pair-drop routing evidence only",
        },
        "sealed_exact_attic": {
            "clause_masks": ATTIC_MASKS,
            "clause_candidate_hex": ATTIC_CANDIDATE_HEX,
            "clause_sha256": ATTIC_CLAUSE_SHA256,
            "coordinate_universe": list(ATTIC_COORDINATE_UNIVERSE),
            "existing_union_keys": 5120,
        },
        "conditional_status20_exact_m242_projection": prospective,
        "implementation": implementation,
        "toolchain": toolchain,
        "launch": {
            "working_directory": str(ROOT),
            "semantic_argv": semantic_argv(),
            "executor_path": str(EXECUTOR.relative_to(ROOT)),
            "live_path": str(LIVE_RESULT.relative_to(ROOT)),
            "stderr_path": str(STDERR_RESULT.relative_to(ROOT)),
            "result_path": str(FINAL_RESULT.relative_to(ROOT)),
            "overwrite_policy": "O_EXCL refusal for preflight/live/stderr/result",
            "scientific_wall_timeout_seconds": None,
        },
        "outcome_contract": {
            "20": (
                "require a nonempty returned core subset of M242 with width <=242; "
                "compute its blocking-clause SHA and exact attic marginal"
            ),
            "10": (
                "preserve the full 256-bit key model and require later independent "
                "public eight-block verification before a recovery claim"
            ),
            "0": "record bounded telemetry only; claim no exact gain",
        },
        "claim_boundary": {
            "scientific_cnf_hash_reads": 1,
            "scientific_native_solver_calls": 0,
            "full_round_calls": 0,
            "target_or_reveal_reads": 0,
            "live_pid_74006_touched_or_signaled": False,
            "new_exact_gain_claimed": False,
            "key_recovery_claimed": False,
        },
    }


def build_preflight() -> dict[str, object]:
    payload = build_payload()
    return {
        "schema": "o1c0157-m244-p009-p010-preflight-envelope-v1",
        "attempt_id": ATTEMPT_ID,
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "decision": payload["decision"],
        "classification": payload["classification"],
        "scientific_payload_sha256": sha256_bytes(canonical(payload)),
        "scientific_payload": payload,
    }


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_create(path: Path, payload: bytes, mode: int = 0o444) -> None:
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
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
    mode.add_argument("--validate-only", action="store_true")
    mode.add_argument("--write-preflight", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    result = build_preflight()
    if arguments.write_preflight:
        atomic_create(PREFLIGHT_RESULT, canonical(result) + b"\n")
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
