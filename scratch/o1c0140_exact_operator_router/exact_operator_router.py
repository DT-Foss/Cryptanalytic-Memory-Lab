#!/usr/bin/env python3
"""Bounded exact-receipt router for the next Full256 contrast operator.

The router reads only two immutable result receipts and line one of the sealed
O1C-0136 DERIVED stream.  It never opens a CNF, LIVE stream, CHECKPOINT,
target, reveal, or key-label artifact and never launches a solver.  Exact
clauses live in a separate coverage index (the causal attic); the online state
is a fixed 256-coordinate bank plus fixed hashed polyphase slots.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import math
import os
import shlex
import struct
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
WORK = Path(__file__).resolve().parent
RESEARCH = ROOT / "research"

ATTEMPT_ID = "O1C-0140"
RUN_DATE = "20260722"
KEY_BITS = 256
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
O1C0131_SHA256 = "db658fa68f3391ef602d788467e7af3153fe3bf38f0dd6713bd300842cecda3d"
O1C0136_SHA256 = "8f3188bfe30fad5430f24e8792c50be716501ea7032822e3585bb963cedf6373"
O1C0136_DERIVED_LINE1_SHA256 = (
    "4c7343d0ffde198b1f958222c70ebf1bd6d975d75eb33d4d342917262df8e2fa"
)
O1C0136_COMBINED_FINGERPRINT = (
    "378bf88f15f2a2794964d34bec5a7c8adc10ece795875be1bd20bf53016feb01"
)

O1C0131_RESULT = RESEARCH / "O1C0131_CONTRAST_CORE_TRANSFER_RESULT_20260722.json"
O1C0136_RESULT = (
    RESEARCH / "O1C0136_EXACT_CONTRAST_SQUARE_MILESTONE_RESULT_20260722.json"
)
O1C0136_DERIVED = RESEARCH / "O1C0136_ADAPTIVE_CONTRAST_SQUARE_20260722_DERIVED.jsonl"
PREFLIGHT_RESULT = RESEARCH / "O1C0140_EXACT_OPERATOR_ROUTER_PREFLIGHT_20260722.json"
TEST_SOURCE = WORK / "test_exact_operator_router.py"
README_SOURCE = WORK / "README.md"
PRE_RENAME_TEST_REPORT = WORK / "semantic_test_report_pre_successor_rename.json"
PRE_RENAME_SOURCE_SHA256 = (
    "9a5f7e628706935669f35769f2726ecd99ef2bdecd6ea3ca298a3a14ee42c671"
)
PRE_RENAME_TEST_REPORT_SHA256 = (
    "782591bf3206c99d2d77a1b591149080f555ac7a79e0c7d6dfaea6a83dc2bf8d"
)

ANCHOR_KEY_HEX = "3f28ee4249f1c1b82f71187b480b06937381897e553919b0a3600d746880ed92"
CENTER_MASK_HEX = "00ffffffffffffffffffffffffffffffffbfffffffffffffffffffffffffff7f"
COMMON_MASK_HEX = "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
PIVOTS = (34, 110, 159, 244)
COMPLETED_SQUARE = (34, 110)
COMMON_FREE_VARIABLES = (*range(1, 9), 256)

NATIVE = "scratch/o1c0132_live_adaptive_core/cadical-live-adaptive-core-shrinker"
CNF = "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf"
FEED_ORDER = "scratch/o1c0127_dual_order_width246/feed_order_natural.txt"
LIVE_ORDER = "research/O1C0128_LIVING_CORE_SELECTOR_ORDER_20260722.txt"
ORDER_METADATA = "research/O1C0128_LIVING_CORE_SELECTOR_CURRENT_20260722.json"
NATIVE_SHA256 = "a9ee656ca02314f166fd3d4d87289bc025a6011fd756ff453a23093dbb6f0ade"

COORDINATE_CHANNELS = 4
POLYPHASES = 4
INTERACTION_SLOTS = 32
STATE_MAGIC = b"O1OPSTATEV1\x00\x00\x00\x00\x00"
STATE_HEADER = struct.Struct("<16sQ32s")
STATE_DOUBLE_COUNT = KEY_BITS * COORDINATE_CHANNELS + POLYPHASES * INTERACTION_SLOTS * 2
STATE_BYTES = STATE_HEADER.size + 8 * STATE_DOUBLE_COUNT
STATE_LIMIT = 1_000_000.0
EPSILON_FLOOR_TOTAL = 0.07
ACTION_TEMPERATURE = 0.55

SCORE_WEIGHTS = {
    "gain_efficiency_bits": 1.0,
    "known_parent_fraction": 1.2,
    "future_reuse": 0.9,
    "directness": 0.6,
    "coordinate_affinity": 0.18,
    "polyphase_affinity": 0.04,
    "multi_parent_penalty": -0.25,
}


class RouterError(RuntimeError):
    """A source seal, exact algebra, state, or routing invariant differs."""


def canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError) as exc:
        raise RouterError("value is not canonical finite JSON") from exc


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def strict_object(raw: bytes, label: str) -> dict[str, object]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise RouterError(f"duplicate JSON key in {label}: {key}")
            result[key] = value
        return result

    def reject_constant(value: str) -> object:
        raise RouterError(f"nonfinite JSON in {label}: {value}")

    try:
        value = json.loads(
            raw.decode("ascii"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise RouterError(f"invalid JSON in {label}") from exc
    if not isinstance(value, dict):
        raise RouterError(f"{label} is not a JSON object")
    return value


def require_mapping(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise RouterError(f"{label} is not an object")
    return value


def require_list(value: object, label: str) -> list[object]:
    if not isinstance(value, list):
        raise RouterError(f"{label} is not a list")
    return value


def require_int(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise RouterError(f"invalid integer {label}")
    return value


def require_number(value: object, label: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
    ):
        raise RouterError(f"invalid finite number {label}")
    return float(value)


def require_literal(value: object, label: str) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value == 0
        or abs(value) > KEY_BITS
    ):
        raise RouterError(f"invalid literal {label}")
    return value


def require_hex(value: object, size: int, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 2 * size
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise RouterError(f"invalid hexadecimal {label}")
    return value


def read_first_line(path: Path, maximum_bytes: int = 1 << 20) -> bytes:
    """Read one newline-terminated row without sealing the mutable whole file."""

    if not path.is_file() or path.is_symlink():
        raise RouterError(f"first-line source is not a regular file: {path}")
    output = bytearray()
    with path.open("rb") as handle:
        while len(output) < maximum_bytes:
            byte = handle.read(1)
            if not byte:
                break
            output += byte
            if byte == b"\n":
                break
    if not output or output[-1:] != b"\n":
        raise RouterError(f"first-line source is incomplete: {path}")
    return bytes(output)


def key_bit(key: bytes, variable: int) -> bool:
    if len(key) != 32 or not 1 <= variable <= KEY_BITS:
        raise RouterError("key bit coordinate is invalid")
    bit = variable - 1
    return bool((key[bit // 8] >> (bit % 8)) & 1)


def flip_key(key: bytes, *variables: int) -> bytes:
    result = bytearray(key)
    for variable in variables:
        if not 1 <= variable <= KEY_BITS:
            raise RouterError("flip coordinate is invalid")
        bit = variable - 1
        result[bit // 8] ^= 1 << (bit % 8)
    return bytes(result)


def mask_has(mask: bytes, variable: int) -> bool:
    if len(mask) != 32 or not 1 <= variable <= KEY_BITS:
        raise RouterError("mask coordinate is invalid")
    bit = variable - 1
    return bool((mask[bit // 8] >> (bit % 8)) & 1)


def mask_width(mask: bytes) -> int:
    if len(mask) != 32:
        raise RouterError("mask length differs")
    return sum(byte.bit_count() for byte in mask)


def mask_from_free_variables(free_variables: Iterable[int]) -> bytes:
    free = set(free_variables)
    if any(not 1 <= variable <= KEY_BITS for variable in free):
        raise RouterError("free variable is out of range")
    result = bytearray(b"\xff" * 32)
    for variable in free:
        bit = variable - 1
        result[bit // 8] &= ~(1 << (bit % 8))
    return bytes(result)


def free_variables_from_mask(mask: bytes) -> tuple[int, ...]:
    return tuple(
        variable for variable in range(1, KEY_BITS + 1) if not mask_has(mask, variable)
    )


def clause_from_mask(key: bytes, mask: bytes) -> tuple[int, ...]:
    if len(key) != 32 or len(mask) != 32:
        raise RouterError("key/mask length differs")
    return tuple(
        -variable if key_bit(key, variable) else variable
        for variable in range(1, KEY_BITS + 1)
        if mask_has(mask, variable)
    )


def normalize_clause(value: Sequence[int]) -> tuple[int, ...]:
    result: list[int] = []
    seen: set[int] = set()
    for literal in value:
        if (
            isinstance(literal, bool)
            or not isinstance(literal, int)
            or literal == 0
            or abs(literal) > KEY_BITS
            or abs(literal) in seen
        ):
            raise RouterError("clause inventory differs")
        seen.add(abs(literal))
        result.append(literal)
    return tuple(sorted(result, key=abs))


def clause_sha256(clause: Sequence[int]) -> str:
    return sha256_bytes(canonical_json(list(normalize_clause(clause))))


def mask_from_clause(clause: Sequence[int]) -> bytes:
    normalized = normalize_clause(clause)
    result = bytearray(32)
    for literal in normalized:
        bit = abs(literal) - 1
        result[bit // 8] |= 1 << (bit % 8)
    return bytes(result)


def free_variables_from_clause(clause: Sequence[int]) -> tuple[int, ...]:
    return free_variables_from_mask(mask_from_clause(clause))


def resolve(left: Sequence[int], right: Sequence[int], pivot: int) -> tuple[int, ...]:
    left_set = set(normalize_clause(left))
    right_set = set(normalize_clause(right))
    if not (
        (pivot in left_set and -pivot in right_set)
        or (-pivot in left_set and pivot in right_set)
    ):
        raise RouterError(f"pivot {pivot} is not complementary")
    merged = (left_set | right_set) - {pivot, -pivot}
    if any(-literal in merged for literal in merged):
        raise RouterError("resolution produced a tautology")
    return tuple(sorted(merged, key=abs))


def falsifies(clause: Sequence[int], assignment: bytes) -> bool:
    if len(assignment) != 32:
        raise RouterError("assignment length differs")
    for literal in normalize_clause(clause):
        bit = key_bit(assignment, abs(literal))
        literal_true = bit if literal > 0 else not bit
        if literal_true:
            return False
    return True


def validate_no_secret_payload(value: object, label: str = "receipt") -> None:
    """Reject secret-bearing poison while accepting explicit false boundaries."""

    if isinstance(value, Mapping):
        for raw_key, child in value.items():
            if not isinstance(raw_key, str):
                raise RouterError(f"non-string key in {label}")
            key = raw_key.lower()
            if any(
                fragment in key
                for fragment in ("truth_key", "target_key", "secret_key", "reveal_key")
            ):
                raise RouterError(f"secret-bearing field in {label}: {raw_key}")
            if "reveal" in key or key in {
                "target_or_reveal_consumed",
                "reveal_or_target_key_read",
            }:
                if child is not False:
                    raise RouterError(
                        f"reveal boundary is not false in {label}: {raw_key}"
                    )
                continue
            if key in {"recovered_bits", "recovered_keys"}:
                if child != 0:
                    raise RouterError(
                        f"recovery boundary is not zero in {label}: {raw_key}"
                    )
                continue
            if key in {"key_recovery_claimed", "page_consumed"}:
                if child is not False:
                    raise RouterError(
                        f"claim boundary is not false in {label}: {raw_key}"
                    )
                continue
            validate_no_secret_payload(child, f"{label}.{raw_key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            validate_no_secret_payload(child, f"{label}[{index}]")


@dataclass(frozen=True)
class ReceiptEvent:
    event_id: str
    family: str
    variables: tuple[int, ...]
    exact_incremental_keys: int
    wall_microseconds: int
    clause_sha256: str
    proof_reuse: float

    def describe(self) -> dict[str, object]:
        return {
            "event_id": self.event_id,
            "family": self.family,
            "variables": list(self.variables),
            "exact_incremental_keys": self.exact_incremental_keys,
            "wall_microseconds": self.wall_microseconds,
            "clause_sha256": self.clause_sha256,
            "proof_reuse": self.proof_reuse,
        }


@dataclass(frozen=True)
class ExactClause:
    clause_id: str
    clause: tuple[int, ...]
    proof_kind: str
    source_receipt: str

    @property
    def sha256(self) -> str:
        return clause_sha256(self.clause)

    @property
    def width(self) -> int:
        return len(self.clause)


@dataclass(frozen=True)
class ReceiptSet:
    anchor_key: bytes
    center_mask: bytes
    common_mask: bytes
    single_wall_microseconds: Mapping[int, int]
    direct_corner_clauses: Mapping[tuple[int, ...], tuple[int, ...]]
    existing_clauses: tuple[ExactClause, ...]
    events: tuple[ReceiptEvent, ...]
    read_audit: tuple[dict[str, object], ...]
    source_hashes: Mapping[str, str]
    completed_square_clause: tuple[int, ...]


def _arm_map(o1c0131: Mapping[str, object]) -> dict[int, Mapping[str, object]]:
    contrast = require_mapping(o1c0131.get("contrast_shrink"), "O1C-0131 contrast")
    arms = require_list(contrast.get("arms"), "O1C-0131 arms")
    result: dict[int, Mapping[str, object]] = {}
    for raw_arm in arms:
        arm = require_mapping(raw_arm, "O1C-0131 arm")
        pivot = require_int(arm.get("pivot_variable"), "arm pivot", 1)
        if pivot in result:
            raise RouterError("duplicate O1C-0131 pivot")
        result[pivot] = arm
    if set(result) != set(PIVOTS):
        raise RouterError("O1C-0131 pivot inventory differs")
    return result


def _validate_result_headers(
    o1c0131: Mapping[str, object],
    o1c0136: Mapping[str, object],
    derived: Mapping[str, object],
) -> None:
    validate_no_secret_payload(o1c0131, "O1C-0131")
    validate_no_secret_payload(o1c0136, "O1C-0136")
    validate_no_secret_payload(derived, "O1C-0136-derived")
    formula31 = require_mapping(o1c0131.get("formula"), "O1C-0131 formula")
    formula36 = require_mapping(o1c0136.get("formula"), "O1C-0136 formula")
    derived_formula = require_mapping(
        derived.get("formula"), "O1C-0136 derived formula"
    )
    boundaries31 = require_mapping(o1c0131.get("boundaries"), "O1C-0131 boundaries")
    boundaries36 = require_mapping(o1c0136.get("boundaries"), "O1C-0136 boundaries")
    if (
        o1c0131.get("schema") != "o1-256-exact-contrast-core-transfer-v1"
        or o1c0131.get("classification") != "EXACT_CONTRAST_CORE_TRANSFER"
        or formula31.get("cnf_sha256") != CNF_SHA256
        or boundaries31.get("historical_reveal_read") is not False
        or boundaries31.get("recovered_bits") != 0
        or boundaries31.get("recovered_keys") != 0
        or o1c0136.get("schema") != "o1-256-exact-contrast-square-milestone-v1"
        or o1c0136.get("classification") != "EXACT_TWO_PIVOT_CONTRAST_SQUARE_M245"
        or o1c0136.get("scientific_gate") != "SUPPORTED"
        or formula36.get("cnf_sha256") != CNF_SHA256
        or boundaries36.get("historical_reveal_read") is not False
        or boundaries36.get("key_recovery_claimed") is not False
        or boundaries36.get("recovered_bits") != 0
        or boundaries36.get("recovered_keys") != 0
        or derived.get("schema") != "o1-256-same-formula-two-pivot-resolution-square-v1"
        or derived.get("attempt_id") != "O1C-0136"
        or derived.get("historical_reveal_read") is not False
        or derived_formula.get("cnf_sha256") != CNF_SHA256
    ):
        raise RouterError("exact receipt header/boundary differs")


def extract_receipts(
    o1c0131: Mapping[str, object],
    o1c0136: Mapping[str, object],
    derived: Mapping[str, object],
    *,
    read_audit: tuple[dict[str, object], ...] = (),
) -> ReceiptSet:
    """Validate already sealed objects and canonicalize their receipt order."""

    _validate_result_headers(o1c0131, o1c0136, derived)
    center = require_mapping(o1c0131.get("center"), "O1C-0131 center")
    contrast = require_mapping(o1c0131.get("contrast_shrink"), "O1C-0131 contrast")
    resolution31 = require_mapping(o1c0131.get("resolution"), "O1C-0131 resolution")
    exact_union31 = require_mapping(o1c0131.get("exact_union"), "O1C-0131 union")
    exact_union36 = require_mapping(o1c0136.get("exact_union"), "O1C-0136 union")
    resolution36 = require_mapping(o1c0136.get("resolution"), "O1C-0136 resolution")
    source_boundary = require_mapping(o1c0136.get("source_boundary"), "O1C-0136 source")
    derived_source = require_mapping(
        source_boundary.get("derived_square"), "derived source"
    )

    anchor_hex = require_hex(center.get("candidate_key_hex"), 32, "anchor key")
    center_mask_hex = require_hex(center.get("exact_mask_hex"), 32, "center mask")
    common_mask_hex = require_hex(
        contrast.get("shared_exact_mask_hex"), 32, "common mask"
    )
    if (
        anchor_hex != ANCHOR_KEY_HEX
        or center_mask_hex != CENTER_MASK_HEX
        or common_mask_hex != COMMON_MASK_HEX
        or center.get("width") != 246
        or contrast.get("final_width_each") != 247
        or contrast.get("immediate_status20_refeed_each") is not True
        or exact_union31.get("excluded_complete_keys") != 3072
        or exact_union36.get("combined_exact_union_keys") != 3584
        or exact_union36.get("incremental_new_keys") != 512
        or derived_source.get("raw_sha256") != O1C0136_DERIVED_LINE1_SHA256
        or source_boundary.get("o1c0131_result_sha256") != O1C0131_SHA256
    ):
        raise RouterError("exact receipt geometry differs")

    anchor = bytes.fromhex(anchor_hex)
    center_mask = bytes.fromhex(center_mask_hex)
    common_mask = bytes.fromhex(common_mask_hex)
    center_clause = clause_from_mask(anchor, center_mask)
    if free_variables_from_clause(center_clause) != (*range(1, 9), 143, 256):
        raise RouterError("center free-variable convention differs")

    arms = _arm_map(o1c0131)
    free_by_arm = require_mapping(
        resolution31.get("derived_free_variables_by_arm"), "derived free variables"
    )
    direct_corners: dict[tuple[int, ...], tuple[int, ...]] = {
        (): clause_from_mask(anchor, common_mask)
    }
    existing: list[ExactClause] = [
        ExactClause("CENTER_M246", center_clause, "direct_status20", "O1C-0131")
    ]
    events: list[ReceiptEvent] = [
        ReceiptEvent(
            "CENTER_M246",
            "center_core",
            (143,),
            1024,
            0,
            clause_sha256(center_clause),
            1.0,
        )
    ]
    wall_by_pivot: dict[int, int] = {}
    arm_id_by_pivot = {34: "P034", 110: "P110", 159: "P159", 244: "P244"}
    for pivot in PIVOTS:
        arm = arms[pivot]
        arm_id = arm_id_by_pivot[pivot]
        candidate = bytes.fromhex(require_hex(arm.get("candidate_key_hex"), 32, arm_id))
        expected_candidate = flip_key(anchor, pivot)
        free_raw = require_list(free_by_arm.get(arm_id), f"{arm_id} free variables")
        if any(
            isinstance(value, bool) or not isinstance(value, int) for value in free_raw
        ):
            raise RouterError(f"{arm_id} free-variable type differs")
        free = tuple(
            require_int(value, f"{arm_id} free variable", 1) for value in free_raw
        )
        expected_free = (*range(1, 9), pivot, 256)
        derived_mask = mask_from_free_variables(expected_free)
        derived_clause = clause_from_mask(candidate, derived_mask)
        direct_clause = clause_from_mask(candidate, common_mask)
        wall = require_int(arm.get("wall_microseconds"), f"{arm_id} wall")
        if (
            candidate != expected_candidate
            or free != expected_free
            or arm.get("derived_width246_clause_sha256")
            != clause_sha256(derived_clause)
        ):
            raise RouterError(f"{arm_id} sign/bit/resolvent convention differs")
        direct_corners[(pivot,)] = direct_clause
        existing.append(
            ExactClause(
                f"{arm_id}_M246",
                derived_clause,
                "same_formula_one_pivot_resolution",
                "O1C-0131",
            )
        )
        wall_by_pivot[pivot] = wall
        events.append(
            ReceiptEvent(
                f"{arm_id}_M246",
                "single_contrast",
                (pivot,),
                512,
                wall,
                clause_sha256(derived_clause),
                1.0,
            )
        )

    corners = require_mapping(derived.get("corners"), "O1C-0136 corners")
    expected_corner_flips = {
        "C00": (),
        "C10": (34,),
        "C01": (110,),
        "C11": (34, 110),
    }
    square_corners: dict[tuple[int, ...], tuple[int, ...]] = {}
    for name, flips in expected_corner_flips.items():
        corner = require_mapping(corners.get(name), name)
        candidate = flip_key(anchor, *flips)
        expected_clause = clause_from_mask(candidate, common_mask)
        raw_clause = require_list(corner.get("clause"), f"{name} clause")
        if any(
            isinstance(value, bool) or not isinstance(value, int)
            for value in raw_clause
        ):
            raise RouterError(f"{name} clause type differs")
        actual_clause = normalize_clause(
            [require_literal(value, f"{name} literal") for value in raw_clause]
        )
        if (
            corner.get("candidate_key_hex") != candidate.hex()
            or corner.get("mask_hex") != COMMON_MASK_HEX
            or corner.get("width") != 247
            or corner.get("cnf_sha256") != CNF_SHA256
            or actual_clause != expected_clause
            or corner.get("clause_sha256") != clause_sha256(expected_clause)
        ):
            raise RouterError(f"{name} exact corner differs")
        square_corners[flips] = actual_clause
    if square_corners[()] != direct_corners[()] or any(
        square_corners[(pivot,)] != direct_corners[(pivot,)]
        for pivot in COMPLETED_SQUARE
    ):
        raise RouterError("O1C-0131/O1C-0136 direct-corner transfer differs")
    direct_corners[(34, 110)] = square_corners[(34, 110)]

    final_a, _ = resolve_hypercube(square_corners, COMPLETED_SQUARE, COMPLETED_SQUARE)
    final_b, _ = resolve_hypercube(
        square_corners, COMPLETED_SQUARE, tuple(reversed(COMPLETED_SQUARE))
    )
    final_record = require_mapping(
        require_mapping(derived.get("algebra"), "O1C-0136 algebra").get("final"),
        "O1C-0136 final",
    )
    if (
        final_a != final_b
        or clause_sha256(final_a) != resolution36.get("final_clause_sha256")
        or clause_sha256(final_a) != final_record.get("clause_sha256")
        or mask_from_clause(final_a).hex() != resolution36.get("final_mask_hex")
        or list(free_variables_from_clause(final_a))
        != resolution36.get("final_free_variables")
        or len(final_a) != 245
    ):
        raise RouterError("O1C-0136 two-path final differs")
    existing.append(
        ExactClause(
            "SQUARE_P034_P110_M245",
            final_a,
            "same_formula_two_pivot_resolution",
            "O1C-0136",
        )
    )
    q0 = require_mapping(o1c0136.get("native_q0"), "O1C-0136 q0")
    q0_wall = require_int(q0.get("wall_microseconds"), "O1C-0136 q0 wall")
    events.append(
        ReceiptEvent(
            "SQUARE_P034_P110_M245",
            "two_pivot_square",
            COMPLETED_SQUARE,
            512,
            q0_wall,
            clause_sha256(final_a),
            2.0,
        )
    )
    events.sort(key=lambda event: event.event_id)
    existing.sort(key=lambda item: item.clause_id)
    return ReceiptSet(
        anchor_key=anchor,
        center_mask=center_mask,
        common_mask=common_mask,
        single_wall_microseconds=wall_by_pivot,
        direct_corner_clauses=direct_corners,
        existing_clauses=tuple(existing),
        events=tuple(events),
        read_audit=read_audit,
        source_hashes={
            "o1c0131_result_sha256": O1C0131_SHA256,
            "o1c0136_result_sha256": O1C0136_SHA256,
            "o1c0136_derived_line1_sha256": O1C0136_DERIVED_LINE1_SHA256,
        },
        completed_square_clause=final_a,
    )


def load_receipts() -> ReceiptSet:
    if (
        not O1C0131_RESULT.is_file()
        or O1C0131_RESULT.is_symlink()
        or sha256_file(O1C0131_RESULT) != O1C0131_SHA256
        or not O1C0136_RESULT.is_file()
        or O1C0136_RESULT.is_symlink()
        or sha256_file(O1C0136_RESULT) != O1C0136_SHA256
    ):
        raise RouterError("immutable result seal differs")
    derived_raw = read_first_line(O1C0136_DERIVED)
    if sha256_bytes(derived_raw) != O1C0136_DERIVED_LINE1_SHA256:
        raise RouterError("sealed O1C-0136 DERIVED line one differs")
    read_audit: tuple[dict[str, object], ...] = (
        {
            "path": str(O1C0131_RESULT.relative_to(ROOT)),
            "scope": "immutable whole result",
            "sha256": O1C0131_SHA256,
        },
        {
            "path": str(O1C0136_RESULT.relative_to(ROOT)),
            "scope": "immutable whole result",
            "sha256": O1C0136_SHA256,
        },
        {
            "path": str(O1C0136_DERIVED.relative_to(ROOT)),
            "scope": "line 1 only; mutable whole file not sealed",
            "sha256": O1C0136_DERIVED_LINE1_SHA256,
        },
    )
    return extract_receipts(
        strict_object(O1C0131_RESULT.read_bytes(), "O1C-0131 result"),
        strict_object(O1C0136_RESULT.read_bytes(), "O1C-0136 result"),
        strict_object(derived_raw, "O1C-0136 DERIVED line 1"),
        read_audit=read_audit,
    )


class ExactCoverageIndex:
    """External exact clause/coverage attic, deliberately outside live state."""

    def __init__(self, anchor_key: bytes, clauses: Iterable[ExactClause]) -> None:
        if len(anchor_key) != 32:
            raise RouterError("coverage anchor differs")
        self.anchor_key = bytes(anchor_key)
        self._clauses: dict[str, ExactClause] = {}
        for clause in clauses:
            if clause.clause_id in self._clauses:
                raise RouterError(f"duplicate exact clause id: {clause.clause_id}")
            self._clauses[clause.clause_id] = clause

    @property
    def clauses(self) -> tuple[ExactClause, ...]:
        return tuple(self._clauses[key] for key in sorted(self._clauses))

    def _members(
        self, clauses: Sequence[Sequence[int]], universe: Sequence[int]
    ) -> list[int]:
        members: list[int] = []
        for ordinal in range(1 << len(universe)):
            assignment = bytearray(self.anchor_key)
            for index, variable in enumerate(universe):
                bit = variable - 1
                if (ordinal >> index) & 1:
                    assignment[bit // 8] |= 1 << (bit % 8)
                else:
                    assignment[bit // 8] &= ~(1 << (bit % 8))
            encoded = bytes(assignment)
            if any(falsifies(clause, encoded) for clause in clauses):
                members.append(ordinal)
        return members

    def project(self, extra_clause: Sequence[int] | None = None) -> dict[str, object]:
        existing = [item.clause for item in self.clauses]
        all_clauses = existing + (
            [] if extra_clause is None else [normalize_clause(extra_clause)]
        )
        universe = sorted(
            {
                variable
                for clause in all_clauses
                for variable in free_variables_from_clause(clause)
            }
        )
        old_members = self._members(existing, universe)
        if extra_clause is None:
            new_members: list[int] = []
            combined_members = old_members
        else:
            new_members = self._members([normalize_clause(extra_clause)], universe)
            combined_members = sorted(set(old_members) | set(new_members))
        old_set = set(old_members)
        new_set = set(new_members)
        return {
            "method": "complete enumeration over the union of exact clause-free coordinates",
            "coordinate_union": universe,
            "enumerated_assignments": 1 << len(universe),
            "existing_union_keys": len(old_set),
            "projected_clause_keys": len(new_set),
            "intersection_keys": len(old_set & new_set),
            "marginal_new_keys": len(new_set - old_set),
            "projected_union_keys": len(combined_members),
            "existing_union_ordinals_sha256": sha256_bytes(canonical_json(old_members)),
            "projected_clause_ordinals_sha256": sha256_bytes(
                canonical_json(new_members)
            ),
            "projected_union_ordinals_sha256": sha256_bytes(
                canonical_json(combined_members)
            ),
        }

    def describe(self) -> dict[str, object]:
        current = self.project()
        return {
            "schema": "o1-256-external-exact-clause-coverage-attic-v1",
            "external_to_bounded_state": True,
            "clause_count": len(self._clauses),
            "clause_inventory": [
                {
                    "clause_id": item.clause_id,
                    "sha256": item.sha256,
                    "width": item.width,
                    "proof_kind": item.proof_kind,
                    "source_receipt": item.source_receipt,
                }
                for item in self.clauses
            ],
            "current_coverage": current,
        }


class BoundedOperatorState:
    """Fixed 256x4 bank and 4x32xcomplex128 hashed interaction state."""

    def __init__(self) -> None:
        self.update_count = 0
        self.attic_digest = bytes(32)
        self.coordinate_bank = [
            [0.0 for _ in range(COORDINATE_CHANNELS)] for _ in range(KEY_BITS)
        ]
        self.polyphase_slots = [
            [[0.0, 0.0] for _ in range(INTERACTION_SLOTS)] for _ in range(POLYPHASES)
        ]

    @staticmethod
    def _clip(value: float) -> float:
        if not math.isfinite(value):
            raise RouterError("nonfinite bounded-state update")
        return max(-STATE_LIMIT, min(STATE_LIMIT, value))

    @staticmethod
    def _slot_phase(variables: Sequence[int], phase: int) -> tuple[int, float]:
        payload = canonical_json(
            {"family": "exact-operator", "phase": phase, "variables": list(variables)}
        )
        digest = hashlib.sha256(payload).digest()
        slot = int.from_bytes(digest[:4], "little") % INTERACTION_SLOTS
        fraction = int.from_bytes(digest[4:12], "little") / float(1 << 64)
        angle = 2.0 * math.pi * fraction + phase * math.pi / 2.0
        return slot, angle

    def ingest(self, event: ReceiptEvent) -> None:
        if not event.variables or any(
            variable not in range(1, KEY_BITS + 1) for variable in event.variables
        ):
            raise RouterError("receipt event coordinate differs")
        if tuple(sorted(set(event.variables))) != event.variables:
            raise RouterError("receipt event variables are not canonical")
        weight = math.log2(1.0 + event.exact_incremental_keys)
        speed = (
            0.0
            if event.wall_microseconds <= 0
            else 1_000_000.0 / event.wall_microseconds
        )
        share = 1.0 / len(event.variables)
        for variable in event.variables:
            row = self.coordinate_bank[variable - 1]
            updates = (share, share * weight, share * speed, share * event.proof_reuse)
            for channel, delta in enumerate(updates):
                row[channel] = self._clip(row[channel] + delta)
        interaction_weight = weight * event.proof_reuse / len(event.variables)
        for phase in range(POLYPHASES):
            slot, angle = self._slot_phase(event.variables, phase)
            cell = self.polyphase_slots[phase][slot]
            cell[0] = self._clip(cell[0] + interaction_weight * math.cos(angle))
            cell[1] = self._clip(cell[1] + interaction_weight * math.sin(angle))
        event_digest = hashlib.sha256(canonical_json(event.describe())).digest()
        self.attic_digest = hashlib.sha256(self.attic_digest + event_digest).digest()
        self.update_count = min((1 << 64) - 1, self.update_count + 1)

    def ingest_receipts(self, events: Iterable[ReceiptEvent]) -> None:
        ordered = sorted(events, key=lambda event: event.event_id)
        if len({event.event_id for event in ordered}) != len(ordered):
            raise RouterError("duplicate receipt event id")
        for event in ordered:
            self.ingest(event)

    def to_bytes(self) -> bytes:
        values: list[float] = []
        for row in self.coordinate_bank:
            if len(row) != COORDINATE_CHANNELS:
                raise RouterError("coordinate bank shape differs")
            values.extend(row)
        for phase in self.polyphase_slots:
            if len(phase) != INTERACTION_SLOTS:
                raise RouterError("polyphase slot shape differs")
            for cell in phase:
                if len(cell) != 2:
                    raise RouterError("complex slot shape differs")
                values.extend(cell)
        if len(values) != STATE_DOUBLE_COUNT or any(
            not math.isfinite(value) for value in values
        ):
            raise RouterError("bounded state payload differs")
        payload = STATE_HEADER.pack(STATE_MAGIC, self.update_count, self.attic_digest)
        payload += struct.pack(f"<{len(values)}d", *values)
        if len(payload) != STATE_BYTES:
            raise RouterError("bounded state byte size differs")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "BoundedOperatorState":
        if len(payload) != STATE_BYTES:
            raise RouterError("bounded state snapshot length differs")
        magic, update_count, attic_digest = STATE_HEADER.unpack_from(payload)
        if magic != STATE_MAGIC:
            raise RouterError("bounded state magic differs")
        values = list(
            struct.unpack_from(f"<{STATE_DOUBLE_COUNT}d", payload, STATE_HEADER.size)
        )
        if any(not math.isfinite(value) for value in values):
            raise RouterError("bounded state snapshot is nonfinite")
        state = cls()
        state.update_count = update_count
        state.attic_digest = attic_digest
        offset = 0
        for variable in range(KEY_BITS):
            state.coordinate_bank[variable] = values[
                offset : offset + COORDINATE_CHANNELS
            ]
            offset += COORDINATE_CHANNELS
        for phase in range(POLYPHASES):
            for slot in range(INTERACTION_SLOTS):
                state.polyphase_slots[phase][slot] = values[offset : offset + 2]
                offset += 2
        if offset != len(values) or state.to_bytes() != payload:
            raise RouterError("bounded state snapshot round-trip differs")
        return state

    def coordinate_affinity(self, variables: Sequence[int]) -> float:
        values: list[float] = []
        for variable in variables:
            support, gain, speed, reuse = self.coordinate_bank[variable - 1]
            values.append(
                0.30 * math.tanh(support / 2.0)
                + 0.30 * math.tanh(gain / 12.0)
                + 0.15 * math.tanh(speed * 20.0)
                + 0.25 * math.tanh(reuse / 2.0)
            )
        return sum(values) / len(values)

    def polyphase_affinity(self, variables: Sequence[int]) -> float:
        pair_values: list[float] = []
        subsets = list(itertools.combinations(variables, 2)) or [tuple(variables)]
        for subset in subsets:
            readings: list[float] = []
            for phase in range(POLYPHASES):
                slot, angle = self._slot_phase(subset, phase)
                real, imag = self.polyphase_slots[phase][slot]
                readings.append(real * math.cos(angle) + imag * math.sin(angle))
            pair_values.append(math.tanh(sum(readings) / (POLYPHASES * 16.0)))
        return sum(pair_values) / len(pair_values)

    def describe(self, focus_variables: Sequence[int]) -> dict[str, object]:
        payload = self.to_bytes()
        return {
            "schema": "o1-256-bounded-exact-operator-state-v1",
            "serialized_bytes": len(payload),
            "sha256": sha256_bytes(payload),
            "coordinate_bank_shape": [KEY_BITS, COORDINATE_CHANNELS],
            "polyphase_hashed_interaction_shape": [POLYPHASES, INTERACTION_SLOTS, 2],
            "update_count": self.update_count,
            "attic_digest_sha256": self.attic_digest.hex(),
            "stream_length_dependent_shape": False,
            "clause_payloads_stored": 0,
            "candidate_keys_stored": 0,
            "focused_coordinate_readout": {
                str(variable): {
                    "channels": self.coordinate_bank[variable - 1],
                    "affinity": self.coordinate_affinity((variable,)),
                }
                for variable in focus_variables
            },
        }


def assignment_label(bits: Sequence[int]) -> str:
    return "C" + "".join(str(bit) for bit in bits)


def expected_corners(
    anchor: bytes, common_mask: bytes, pivots: Sequence[int]
) -> dict[tuple[int, ...], tuple[int, ...]]:
    result: dict[tuple[int, ...], tuple[int, ...]] = {}
    for bits in itertools.product((0, 1), repeat=len(pivots)):
        flipped = tuple(pivot for pivot, bit in zip(pivots, bits, strict=True) if bit)
        result[bits] = clause_from_mask(flip_key(anchor, *flipped), common_mask)
    return result


def resolve_hypercube(
    corners_by_flips: Mapping[tuple[int, ...], Sequence[int]],
    pivots: Sequence[int],
    order: Sequence[int],
) -> tuple[tuple[int, ...], list[dict[str, object]]]:
    """Resolve a 2D/3D corner cube in the requested pivot order."""

    pivot_tuple = tuple(pivots)
    if tuple(sorted(pivot_tuple)) != pivot_tuple or set(order) != set(pivot_tuple):
        raise RouterError("hypercube pivot/order inventory differs")
    expected_flips = {
        tuple(pivot for pivot, bit in zip(pivot_tuple, bits, strict=True) if bit)
        for bits in itertools.product((0, 1), repeat=len(pivot_tuple))
    }
    if set(corners_by_flips) != expected_flips:
        raise RouterError("hypercube corner inventory differs")
    state: dict[tuple[int | None, ...], tuple[tuple[int, ...], str]] = {}
    for bits in itertools.product((0, 1), repeat=len(pivot_tuple)):
        flips = tuple(
            pivot for pivot, bit in zip(pivot_tuple, bits, strict=True) if bit
        )
        state[tuple(bits)] = (
            normalize_clause(corners_by_flips[flips]),
            assignment_label(bits),
        )
    steps: list[dict[str, object]] = []
    for level, pivot in enumerate(order, start=1):
        index = pivot_tuple.index(pivot)
        next_state: dict[tuple[int | None, ...], tuple[tuple[int, ...], str]] = {}
        groups: dict[
            tuple[int | None, ...], dict[int, tuple[tuple[int, ...], str]]
        ] = {}
        for key, value in state.items():
            bit_value = key[index]
            if bit_value not in (0, 1):
                raise RouterError("resolved pivot reappeared")
            group_key = tuple(
                None if item_index == index else item
                for item_index, item in enumerate(key)
            )
            groups.setdefault(group_key, {})[int(bit_value)] = value
        for group_key in sorted(
            groups,
            key=lambda key: tuple(-1 if value is None else value for value in key),
        ):
            group = groups[group_key]
            if set(group) != {0, 1}:
                raise RouterError("hypercube resolution pair is incomplete")
            left, left_label = group[0]
            right, right_label = group[1]
            result = resolve(left, right, pivot)
            result_label = f"R{level}_{pivot}_" + "".join(
                "x" if value is None else str(value) for value in group_key
            )
            steps.append(
                {
                    "level": level,
                    "pivot": pivot,
                    "parents": [left_label, right_label],
                    "result": result_label,
                    "result_width": len(result),
                    "result_clause_sha256": clause_sha256(result),
                    "result_free_variables": list(free_variables_from_clause(result)),
                }
            )
            next_state[group_key] = (result, result_label)
        state = next_state
    if len(state) != 1:
        raise RouterError("hypercube did not resolve to one clause")
    return next(iter(state.values()))[0], steps


def _known_corner_source(pivots: Sequence[int], bits: Sequence[int]) -> str | None:
    flipped = tuple(pivot for pivot, bit in zip(pivots, bits, strict=True) if bit)
    if not flipped:
        return "O1C-0136:C00 sound center weakening"
    if len(flipped) == 1 and flipped[0] in PIVOTS:
        return f"O1C-0131:P{flipped[0]:03d} direct status20 M247"
    if flipped == COMPLETED_SQUARE:
        return "O1C-0136:C11 direct status20 M247"
    return None


def _future_reuse(category: str) -> float:
    if category == "overlapping_face":
        return 1.0
    if category == "second_independent_square":
        return 0.55
    if category == "triple_cube":
        return 1.15
    raise RouterError(f"unknown action category: {category}")


def _operator_projection(
    receipts: ReceiptSet,
    index: ExactCoverageIndex,
    state: BoundedOperatorState,
    pivots: tuple[int, ...],
    category: str,
) -> dict[str, object]:
    corners_by_bits = expected_corners(
        receipts.anchor_key, receipts.common_mask, pivots
    )
    corners_by_flips: dict[tuple[int, ...], tuple[int, ...]] = {}
    parent_inventory: list[dict[str, object]] = []
    required: list[dict[str, object]] = []
    for bits in itertools.product((0, 1), repeat=len(pivots)):
        flips = tuple(pivot for pivot, bit in zip(pivots, bits, strict=True) if bit)
        clause = corners_by_bits[bits]
        corners_by_flips[flips] = clause
        source = _known_corner_source(pivots, bits)
        record = {
            "corner": assignment_label(bits),
            "relative_bits": list(bits),
            "flipped_variables": list(flips),
            "candidate_key_hex": flip_key(receipts.anchor_key, *flips).hex(),
            "mask_hex": receipts.common_mask.hex(),
            "width": len(clause),
            "clause_sha256": clause_sha256(clause),
            "cnf_sha256": CNF_SHA256,
        }
        if source is None:
            required_record = dict(record)
            required_record.update(
                {
                    "required_native_status": 20,
                    "required_result_mask_hex": receipts.common_mask.hex(),
                    "required_result_width": 247,
                    "projection_is_conditional": True,
                }
            )
            required.append(required_record)
            record["proof"] = "required_new_status20_same_formula"
        else:
            record["proof"] = source
        parent_inventory.append(record)
    if not required:
        raise RouterError("candidate action requires no new exact parent")

    final_clauses: list[tuple[int, ...]] = []
    paths: list[dict[str, object]] = []
    for order in itertools.permutations(pivots):
        final, steps = resolve_hypercube(corners_by_flips, pivots, order)
        final_clauses.append(final)
        paths.append(
            {
                "pivot_order": list(order),
                "steps": steps,
                "final_clause_sha256": clause_sha256(final),
            }
        )
    if any(clause != final_clauses[0] for clause in final_clauses[1:]):
        raise RouterError("projected hypercube paths are not confluent")
    final_clause = final_clauses[0]
    coverage = index.project(final_clause)
    required_count = len(required)
    marginal = require_int(coverage["marginal_new_keys"], "marginal gain")
    expected_marginal = 512 if len(pivots) == 2 else 1536
    if (
        len(final_clause) != 247 - len(pivots)
        or marginal != expected_marginal
        or coverage["existing_union_keys"] != 3584
        or coverage["projected_union_keys"] != 3584 + expected_marginal
    ):
        raise RouterError("projected exact union accounting differs")

    gain_efficiency = math.log2(1.0 + marginal / required_count)
    known_fraction = (len(parent_inventory) - required_count) / len(parent_inventory)
    directness = 1.0 / required_count
    coordinate_affinity = state.coordinate_affinity(pivots)
    polyphase_affinity = state.polyphase_affinity(pivots)
    future_reuse = _future_reuse(category)
    multi_parent_penalty = math.log2(required_count)
    features = {
        "gain_efficiency_bits": gain_efficiency,
        "known_parent_fraction": known_fraction,
        "future_reuse": future_reuse,
        "directness": directness,
        "coordinate_affinity": coordinate_affinity,
        "polyphase_affinity": polyphase_affinity,
        "multi_parent_penalty": multi_parent_penalty,
    }
    score = sum(SCORE_WEIGHTS[name] * value for name, value in features.items())
    action_id = f"{category.upper()}_" + "_".join(f"P{pivot:03d}" for pivot in pivots)
    return {
        "action_id": action_id,
        "category": category,
        "pivots": list(pivots),
        "score": score,
        "score_features": features,
        "score_weights": SCORE_WEIGHTS,
        "known_parent_count": len(parent_inventory) - required_count,
        "total_parent_count": len(parent_inventory),
        "required_new_status20_parent_count": required_count,
        "required_new_status20_parents": required,
        "parent_inventory": parent_inventory,
        "resolution": {
            "rule": "same-formula complete-corner propositional hypercube resolution",
            "all_pivot_orders_confluent": True,
            "paths": paths,
            "expected_final": {
                "mask_hex": mask_from_clause(final_clause).hex(),
                "width": len(final_clause),
                "free_variables": list(free_variables_from_clause(final_clause)),
                "clause_sha256": clause_sha256(final_clause),
                "excluded_subcube_keys": 1 << (KEY_BITS - len(final_clause)),
            },
        },
        "exact_projected_coverage": coverage,
        "reusability": {
            "completed_square_pivots_shared": len(set(pivots) & set(COMPLETED_SQUARE)),
            "creates_second_disjoint_square": category == "second_independent_square",
            "feeds_existing_square_into_triple_cube": category == "overlapping_face",
            "closes_three_pivot_cube_if_all_new_parents_land": category
            == "triple_cube",
            "conditional_exact_gain_per_required_parent": marginal / required_count,
        },
        "projection_boundary": {
            "conditional_on_every_required_parent_returning_exact_status20_M247": True,
            "strict_subset_requires_recomputation": True,
            "unknown_mutates_no_exact_clause_or_gain": True,
            "sat_requires_public_eight_block_verification": True,
            "new_exact_gain_claimed_before_native_result": False,
        },
    }


def build_actions(
    receipts: ReceiptSet, index: ExactCoverageIndex, state: BoundedOperatorState
) -> list[dict[str, object]]:
    actions: list[dict[str, object]] = []
    for pair in itertools.combinations(PIVOTS, 2):
        if pair == COMPLETED_SQUARE:
            continue
        category = (
            "second_independent_square"
            if set(pair).isdisjoint(COMPLETED_SQUARE)
            else "overlapping_face"
        )
        actions.append(_operator_projection(receipts, index, state, pair, category))
    for extension in sorted(set(PIVOTS) - set(COMPLETED_SQUARE)):
        triple = tuple(sorted((*COMPLETED_SQUARE, extension)))
        actions.append(
            _operator_projection(receipts, index, state, triple, "triple_cube")
        )
    actions.sort(key=lambda action: str(action["action_id"]))
    if len(actions) != 7 or {str(action["category"]) for action in actions} != {
        "second_independent_square",
        "overlapping_face",
        "triple_cube",
    }:
        raise RouterError("complete action inventory differs")
    logits = [
        require_number(action.get("score"), "action score") / ACTION_TEMPERATURE
        for action in actions
    ]
    maximum = max(logits)
    exponentials = [math.exp(logit - maximum) for logit in logits]
    denominator = sum(exponentials)
    floor = EPSILON_FLOOR_TOTAL / len(actions)
    probabilities = [
        (1.0 - EPSILON_FLOOR_TOTAL) * value / denominator + floor
        for value in exponentials
    ]
    probabilities[-1] += 1.0 - sum(probabilities)
    for action, probability in zip(actions, probabilities, strict=True):
        if not math.isfinite(probability) or probability <= 0.0:
            raise RouterError("action distribution lost nonzero support")
        action["probability"] = probability
    if (
        abs(
            sum(
                require_number(action.get("probability"), "action probability")
                for action in actions
            )
            - 1.0
        )
        > 1e-15
    ):
        raise RouterError("action distribution does not sum to one")
    return actions


def select_action(actions: Sequence[Mapping[str, object]]) -> Mapping[str, object]:
    if not actions:
        raise RouterError("action inventory is empty")
    ordered = sorted(
        actions,
        key=lambda action: (
            -require_number(action.get("score"), "action score"),
            str(action["action_id"]),
        ),
    )
    return ordered[0]


def build_launch_spec(selected: Mapping[str, object]) -> dict[str, object]:
    required = require_list(
        selected.get("required_new_status20_parents"), "selected required parents"
    )
    if len(required) != 1:
        raise RouterError("selected action is not a one-query exact-square completion")
    parent = require_mapping(required[0], "selected next parent")
    pivots_raw = require_list(selected.get("pivots"), "selected pivots")
    pivots = [require_int(value, "selected pivot", 1) for value in pivots_raw]
    label = "_".join(f"P{pivot:03d}" for pivot in pivots)
    successor_attempt_id = "O1C-0142"
    stdout_path = f"research/O1C0142_{label}_Q0_LIVE_20260722.jsonl"
    stderr_path = f"research/O1C0142_{label}_Q0_STDERR_20260722.log"
    argv = [
        NATIVE,
        "--cnf",
        CNF,
        "--candidate-hex",
        str(parent["candidate_key_hex"]),
        "--initial-mask-hex",
        str(parent["mask_hex"]),
        "--feed-order",
        FEED_ORDER,
        "--live-order",
        LIVE_ORDER,
        "--order-metadata",
        ORDER_METADATA,
        "--conflict-limit",
        "4096",
        "--query-limit",
        "1",
        "--seed",
        "0",
    ]
    specification = {
        "schema": "o1-256-direct-native-exact-corner-launch-spec-v1",
        "successor_attempt_id": successor_attempt_id,
        "launch_authorized_by_preflight": False,
        "executed_by_o1c0140": False,
        "working_directory": str(ROOT),
        "argv": argv,
        "shell_preview": shlex.join(argv)
        + f" > {shlex.quote(stdout_path)} 2> {shlex.quote(stderr_path)}",
        "proposed_stdout_path": stdout_path,
        "proposed_stderr_path": stderr_path,
        "resource_contract": {
            "cpu_threads": 1,
            "gpu_or_mps": False,
            "conservative_additional_ram_bytes": 1 << 30,
            "scientific_wall_timeout_seconds": None,
            "native_query_limit": 1,
            "native_conflict_limit": 4096,
        },
        "prelaunch_seals_to_verify": {
            "native_sha256": NATIVE_SHA256,
            "cnf_sha256": CNF_SHA256,
            "note": "These are receipt-bound launch requirements; O1C-0140 did not open the native binary or CNF.",
        },
        "q0_transaction": {
            "candidate_key_hex": parent["candidate_key_hex"],
            "pivots": pivots,
            "query_mask_hex": parent["mask_hex"],
            "query_width": parent["width"],
            "expected_status": 20,
            "expected_result_mask_hex": parent["required_result_mask_hex"],
            "expected_result_width": parent["required_result_width"],
            "expected_direct_clause_sha256": parent["clause_sha256"],
            "on_status20_exact_M247": "seal raw row, compose both resolution orders, then re-enumerate union",
            "on_status20_strict_subset": "seal parent but recompute projection before any gain claim",
            "on_status0": "telemetry only; no exact state mutation",
            "on_status10": "promote only after exact public eight-block ChaCha20 verification",
        },
    }
    specification["launch_spec_sha256"] = sha256_bytes(canonical_json(specification))
    return specification


def category_summary(
    actions: Sequence[Mapping[str, object]],
) -> list[dict[str, object]]:
    output: list[dict[str, object]] = []
    for category in sorted({str(action["category"]) for action in actions}):
        members = [action for action in actions if action["category"] == category]
        best = sorted(
            members,
            key=lambda action: (
                -require_number(action.get("score"), "action score"),
                str(action["action_id"]),
            ),
        )[0]
        output.append(
            {
                "category": category,
                "action_count": len(members),
                "probability_mass": sum(
                    require_number(action.get("probability"), "action probability")
                    for action in members
                ),
                "best_action_id": best["action_id"],
                "best_score": best["score"],
                "best_marginal_exact_union_gain": require_mapping(
                    best["exact_projected_coverage"], "best coverage"
                )["marginal_new_keys"],
                "best_required_new_status20_parents": best[
                    "required_new_status20_parent_count"
                ],
            }
        )
    return output


def implementation_provenance() -> dict[str, object]:
    inventory = {
        "router": Path(__file__).resolve(),
        "tests": TEST_SOURCE,
        "readme": README_SOURCE,
        "pre_rename_semantic_test_report": PRE_RENAME_TEST_REPORT,
    }
    records: dict[str, dict[str, object]] = {}
    for name, path in inventory.items():
        if not path.is_file() or path.is_symlink():
            raise RouterError(f"implementation artifact differs: {path}")
        records[name] = {
            "path": str(path.relative_to(ROOT)),
            "sha256": sha256_file(path),
            "bytes": path.stat().st_size,
        }
    if (
        records["pre_rename_semantic_test_report"]["sha256"]
        != PRE_RENAME_TEST_REPORT_SHA256
    ):
        raise RouterError("preserved pre-rename semantic test report differs")
    return {
        "artifacts": records,
        "successor_id_collision_patch": {
            "reason": "O1C-0141 was already allocated to the immutable MPS anchor-transfer result",
            "pre_patch_router_sha256": PRE_RENAME_SOURCE_SHA256,
            "pre_patch_full_semantic_test_report_sha256": PRE_RENAME_TEST_REPORT_SHA256,
            "exact_field_diff": [
                {
                    "field": "next_action.launch_spec.successor_attempt_id",
                    "before": "absent",
                    "after": "O1C-0142",
                },
                {
                    "field": "next_action.launch_spec.proposed_stdout_path",
                    "before": "research/O1C0141_{PIVOT_LABEL}_Q0_LIVE_20260722.jsonl",
                    "after": "research/O1C0142_{PIVOT_LABEL}_Q0_LIVE_20260722.jsonl",
                },
                {
                    "field": "next_action.launch_spec.proposed_stderr_path",
                    "before": "research/O1C0141_{PIVOT_LABEL}_Q0_STDERR_20260722.log",
                    "after": "research/O1C0142_{PIVOT_LABEL}_Q0_STDERR_20260722.log",
                },
            ],
            "receipt_algebra_state_scores_or_action_selection_changed": False,
            "full_semantic_suite_rerun_required": False,
            "post_patch_static_and_targeted_launch_name_checks_required": True,
        },
    }


def build_scientific_payload() -> dict[str, object]:
    receipts = load_receipts()
    state = BoundedOperatorState()
    state.ingest_receipts(receipts.events)
    index = ExactCoverageIndex(receipts.anchor_key, receipts.existing_clauses)
    attic = index.describe()
    current_coverage = require_mapping(
        attic.get("current_coverage"), "current coverage"
    )
    if (
        current_coverage.get("existing_union_keys") != 3584
        or current_coverage.get("existing_union_ordinals_sha256")
        != O1C0136_COMBINED_FINGERPRINT
    ):
        raise RouterError("current exact-union reconstruction differs")
    actions = build_actions(receipts, index, state)
    selected = select_action(actions)
    launch_spec = build_launch_spec(selected)
    selected_detail = json.loads(canonical_json(selected).decode("ascii"))
    selected_detail["launch_spec"] = launch_spec
    payload = {
        "schema": "o1-256-bounded-exact-operator-router-preflight-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": "GO_BOUNDED_EXACT_OPERATOR_ROUTER",
        "implementation_provenance": implementation_provenance(),
        "claim_boundary": {
            "mechanism_preflight_only": True,
            "full_cnf_calls": 0,
            "native_solver_calls": 0,
            "target_or_reveal_reads": 0,
            "page_consumed": False,
            "processes_started_stopped_or_signaled": [],
            "new_exact_clause_claimed": False,
            "new_exact_union_gain_claimed": False,
            "recovered_bits": 0,
            "recovered_keys": 0,
            "key_recovery_claimed": False,
            "conditional_projection_not_result": True,
        },
        "receipt_inputs": {
            "source_hashes": receipts.source_hashes,
            "read_audit": list(receipts.read_audit),
            "explicitly_unread": [
                "all CNF files",
                "all LIVE streams",
                "all CHECKPOINT files",
                "all target/reveal/key-label artifacts",
            ],
            "event_count": len(receipts.events),
            "events": [event.describe() for event in receipts.events],
        },
        "bounded_state": state.describe(PIVOTS),
        "causal_attic": attic,
        "router": {
            "action_count": len(actions),
            "all_action_probabilities_nonzero": all(
                require_number(action.get("probability"), "action probability") > 0.0
                for action in actions
            ),
            "probability_sum": sum(
                require_number(action.get("probability"), "action probability")
                for action in actions
            ),
            "epsilon_floor_total": EPSILON_FLOOR_TOTAL,
            "temperature": ACTION_TEMPERATURE,
            "category_comparison": category_summary(actions),
            "action_distribution": [
                {
                    "action_id": action["action_id"],
                    "category": action["category"],
                    "pivots": action["pivots"],
                    "score": action["score"],
                    "probability": action["probability"],
                    "required_new_status20_parent_count": action[
                        "required_new_status20_parent_count"
                    ],
                    "marginal_exact_union_gain": require_mapping(
                        action["exact_projected_coverage"], "action coverage"
                    )["marginal_new_keys"],
                    "projected_exact_union_keys": require_mapping(
                        action["exact_projected_coverage"], "action coverage"
                    )["projected_union_keys"],
                    "expected_final_mask_hex": require_mapping(
                        require_mapping(action["resolution"], "action resolution").get(
                            "expected_final"
                        ),
                        "action expected final",
                    )["mask_hex"],
                    "expected_final_clause_sha256": require_mapping(
                        require_mapping(action["resolution"], "action resolution").get(
                            "expected_final"
                        ),
                        "action expected final",
                    )["clause_sha256"],
                    "reusability": action["reusability"],
                }
                for action in actions
            ],
            "deterministic_next_action_id": selected["action_id"],
        },
        "next_action": selected_detail,
        "gates": {
            "receipt_seals_and_no_secret_boundary": True,
            "lsb_first_one_based_bit_convention": True,
            "same_formula_sign_and_resolution_convention": True,
            "current_exact_union_reproduced": True,
            "all_projected_unions_exhaustively_enumerated": True,
            "bounded_state_shape_independent_of_stream_length": True,
            "clauses_external_to_bounded_state": True,
            "deterministic_nonzero_complete_action_distribution": True,
            "direct_one-query_launch_spec_emitted": True,
        },
    }
    return payload


def build_preflight() -> dict[str, object]:
    payload = build_scientific_payload()
    return {
        "schema": "o1-256-exact-operator-router-preflight-envelope-v1",
        "attempt_id": ATTEMPT_ID,
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "decision": payload["decision"],
        "classification": payload["classification"],
        "scientific_payload_sha256": sha256_bytes(canonical_json(payload)),
        "scientific_payload": payload,
    }


def atomic_create(path: Path, value: object) -> None:
    payload = canonical_json(value) + b"\n"
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if path.exists():
            raise RouterError(f"refusing to overwrite preflight: {path}")
        os.rename(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate-only", action="store_true")
    mode.add_argument("--write-preflight", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    result = build_preflight()
    if args.write_preflight:
        atomic_create(PREFLIGHT_RESULT, result)
    print(canonical_json(result).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
