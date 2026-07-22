#!/usr/bin/env python3
"""Seal the already-paid O1C-0166 status-0 prefix through sequence 31.

The generator performs no scientific or solver call.  It reads exactly the
pinned LIVE byte prefix ending at receipt 31 with ``pread`` and never reads,
hashes, or interprets later appends.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import stat
import sys
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any, Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LIVE = (
    ROOT
    / "scratch/o1c0166_resident_m238_extended"
    / "O1C0166_RESIDENT_M238_EXTENDED_20260722_LIVE.jsonl"
)
O1C0169_DIR = ROOT / "scratch/o1c0169_productive_compounding_score"
O1C0169_CANDIDATE = (
    O1C0169_DIR / "O1C0169_O1C0166_PRODUCTIVE_COMPOUNDING_CANDIDATE.json"
)
O1C0169_ANALYZER = O1C0169_DIR / "analyze_o1c0169.py"
RESULT = HERE / "O1C0173_O1C0166_SEQ31_CHECKPOINT_20260723.json"

RECORDED_AT = "2026-07-23T01:34:38+02:00"
ATTEMPT_ID = "O1C-0173"
SCHEMA = "o1c0173-o1c0166-seq31-prefix-checkpoint-v1"

O1C0169_CANDIDATE_SHA256 = (
    "6570c0ec0d44664bd3983862dcb8e933f78030b7b8156dd91ac0fa7e66523992"
)
O1C0169_ANALYZER_SHA256 = (
    "55e7f80b2a5b009c0f0a10855e0d84029aea07b9b02f3bb06581780d0260f72b"
)

PREFIX_LINE_COUNT = 33
PREFIX_BYTES = 51_202
PREFIX_SHA256 = "13117cb48dbd99f0b277f76d474f727eb82f082348cb53462822435fe07dfa31"
HEADER_BYTES = 1_304
HEADER_SHA256 = "4dd16fa58a8ad41951197b4fa4c745167070bb682766f5423fc0e0bb04a0a8a3"
RECEIPTS_BYTES = 49_898
RECEIPTS_SHA256 = "61e7c4db75f302607100e9fbe4dc67540cf7fa00d114d21a34326103a693ac0f"
WINDOW_PREFIXES = {
    "baseline_0_7": (
        12_433,
        "3d5f4a47dce909d8e4f0efd61f03603e5080a0d3c9954a3eedd5516c92881247",
    ),
    "first_block_8_15": (
        12_476,
        "fc6f3a5e0b914b83ad4a48e21728dc11773fbc0c5656e44f9fee04c94ea6fa42",
    ),
    "second_block_16_23": (
        12_488,
        "eb1c209c9850292b889d4cbff398b108f26abf88e38bbb9ba5c2cfe581327a19",
    ),
    "third_block_24_31": (
        12_501,
        "ea0685954917acb448153367a89544f83ddd395fa05aafed0113b116acedeff6",
    ),
}
THROUGH_23_BYTES = 38_701
THROUGH_23_SHA256 = "6e8cfe76ba95a4694185942a46ec961d12b362a5195ae9fa72544ca12daadb71"
RECEIPT_31_BYTES = 1_563
RECEIPT_31_SHA256 = "7f6b85d19e25b2a329edb50f947d4e75c18d3971f6b12bb00c4e9d88c31e7bac"

HEADER_SCHEMA = "o1c0156-explicit-mask-resident-header-v1"
RECEIPT_SCHEMA = "o1c0156-explicit-mask-resident-receipt-v1"
CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
FEED_ORDER_SHA256 = "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"
FROZEN_ORDER_SHA256 = "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
INITIAL_SELECTOR_GENERATION = 1_698
INITIAL_MASK_HEX = "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"
INJECTED_CLAUSE_SHA256 = (
    "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558"
)
ATTEMPTED_DROP_MASK_HEX = (
    "0000000100000000000000000000000000000000000000000000000000040000"
)
QUERY_MASK_HEX = "00fcfffefdffffffffffffffffdffffffffffffffffffffffffffffffefbd77f"
ZERO_MASK_HEX = "00" * 32

WINDOW_SIZE = 8
K_THRESHOLD = Fraction(7, 4)
RP_THRESHOLD = Fraction(3, 2)
RD_THRESHOLD = Fraction(2, 1)
RW_MAXIMUM = Fraction(5, 4)

EXPECTED_BASELINE = (
    Fraction(290_717_783, 4_096),
    Fraction(128_194_955, 33_603_594),
    Fraction(7_747_619_302_067_099, 16_235_605_074_689_256),
)
EXPECTED_THIRD_MEDIANS = (
    Fraction(218_390_603, 2_048),
    Fraction(13_429, 4_096),
    Fraction(160_546_878_446_647_631, 384_438_214_903_830_604),
)
EXPECTED_THIRD_RP = Fraction(436_781_206, 290_717_783)
EXPECTED_THIRD_RD = Fraction(262_543_267_840, 225_631_331_913)
EXPECTED_THIRD_RW = Fraction(
    651_643_928_608_477_853_851_075_563_388_134,
    744_620_233_560_284_370_267_637_634_424_449,
)
EXPECTED_THIRD_K_SQUARED = Fraction(
    114_673_965_154_336_215_040, 65_595_040_589_084_508_879
)
EXPECTED_THIRD_FLOATS = (
    1.5024234207234581,
    1.1635940169037902,
    0.8751359407637166,
    1.3221992675878858,
)


class CheckpointError(RuntimeError):
    """A source byte identity, protocol invariant, or metric differs."""


class ImplementationDefect(CheckpointError):
    """The exact implementation failed a fixed mathematical hard gate."""


@dataclass(frozen=True, slots=True)
class PrefixSnapshot:
    raw: bytes
    lines: tuple[bytes, ...]
    header: Mapping[str, Any]
    receipts: tuple[Mapping[str, Any], ...]


@dataclass(frozen=True, slots=True)
class WindowScore:
    sequence_start: int
    sequence_end: int
    selector_generation_end: int
    propagations_per_conflict: Fraction
    decisions_per_conflict: Fraction
    wall_us_per_propagation: Fraction
    rp: Fraction
    rd: Fraction
    rw: Fraction
    score_squared: Fraction
    qualifies: bool

    @property
    def structural_score(self) -> float:
        return math.sqrt(float(self.rp * self.rd))

    @property
    def k(self) -> float:
        return math.sqrt(float(self.score_squared))

    @property
    def structural_green(self) -> bool:
        return (
            self.rp * self.rd >= K_THRESHOLD * K_THRESHOLD
            and self.rp >= RP_THRESHOLD
            and self.rd >= RD_THRESHOLD
        )

    @property
    def routing_state(self) -> str:
        if self.qualifies:
            return "GREEN"
        if self.structural_green:
            return "STRUCTURAL_GREEN_COST_CONTENDED"
        return "NOT_GREEN"

    def document(self) -> dict[str, object]:
        return {
            "sequence_start": self.sequence_start,
            "sequence_end": self.sequence_end,
            "selector_generation_end": self.selector_generation_end,
            "medians": {
                "propagations_per_conflict": fraction_document(
                    self.propagations_per_conflict
                ),
                "decisions_per_conflict": fraction_document(
                    self.decisions_per_conflict
                ),
                "wall_microseconds_per_propagation": fraction_document(
                    self.wall_us_per_propagation
                ),
            },
            "relative": {
                "RP": fraction_document(self.rp),
                "RD": fraction_document(self.rd),
                "RW": fraction_document(self.rw),
                "structural_score_squared": fraction_document(self.rp * self.rd),
                "structural_score": self.structural_score,
                "structural_score_float_hex": self.structural_score.hex(),
                "K_squared": fraction_document(self.score_squared),
                "K": self.k,
                "K_float_hex": self.k.hex(),
            },
            "thresholds": {
                "K_at_least_1_75": score_at_least(self, K_THRESHOLD),
                "RP_at_least_1_5": self.rp >= RP_THRESHOLD,
                "RD_at_least_2": self.rd >= RD_THRESHOLD,
                "RW_at_most_1_25": self.rw <= RW_MAXIMUM,
            },
            "structural_green": self.structural_green,
            "routing_state": self.routing_state,
            "qualifies": self.qualifies,
        }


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
                raise CheckpointError(f"{label}: duplicate JSON key {key}")
            output[key] = value
        return output

    try:
        value = json.loads(payload, object_pairs_hook=pairs)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise CheckpointError(f"{label}: invalid JSON") from error
    if not isinstance(value, dict):
        raise CheckpointError(f"{label}: expected object")
    return value


def mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise CheckpointError(f"{label}: expected object")
    return value


def integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise CheckpointError(f"{label}: expected integer >= {minimum}")
    return value


def sealed_bytes(
    path: Path, expected_sha256: str, label: str, *, read_only: bool = False
) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise CheckpointError(f"{label}: absent, symlink, or non-file")
    if read_only and stat.S_IMODE(path.stat().st_mode) & 0o222:
        raise CheckpointError(f"{label}: immutable source has write bits")
    payload = path.read_bytes()
    if sha256_bytes(payload) != expected_sha256:
        raise CheckpointError(f"{label}: SHA-256 differs")
    return payload


def sealed_json(
    path: Path, expected_sha256: str, label: str, *, read_only: bool = False
) -> dict[str, Any]:
    return strict_json(
        sealed_bytes(path, expected_sha256, label, read_only=read_only), label
    )


def prefix_document(payload: bytes, line_count: int) -> dict[str, object]:
    return {
        "line_count": line_count,
        "bytes": len(payload),
        "sha256": sha256_bytes(payload),
    }


def mask_width(mask_hex: str, label: str) -> int:
    try:
        raw = bytes.fromhex(mask_hex)
    except ValueError as error:
        raise CheckpointError(f"{label}: invalid hex") from error
    if len(raw) != 32 or raw.hex() != mask_hex:
        raise CheckpointError(f"{label}: not canonical 256-bit lowercase hex")
    return sum(byte.bit_count() for byte in raw)


def read_exact_prefix(path: Path = LIVE) -> PrefixSnapshot:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise CheckpointError(
            "LIVE prefix source cannot be opened read-only"
        ) from error
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise CheckpointError("LIVE prefix source is not a regular file")
        raw = os.pread(descriptor, PREFIX_BYTES, 0)
    finally:
        os.close(descriptor)
    if len(raw) != PREFIX_BYTES or sha256_bytes(raw) != PREFIX_SHA256:
        raise CheckpointError("header+receipts0..31 byte prefix differs")
    if not raw.endswith(b"\n"):
        raise CheckpointError("receipt31 boundary is incomplete")
    lines = tuple(raw.splitlines(keepends=True))
    if len(lines) != PREFIX_LINE_COUNT or any(
        not line.endswith(b"\n") for line in lines
    ):
        raise CheckpointError("header+receipts0..31 framing differs")
    if len(lines[0]) != HEADER_BYTES or sha256_bytes(lines[0]) != HEADER_SHA256:
        raise CheckpointError("header raw identity differs")
    receipt_raw = b"".join(lines[1:])
    if (
        len(receipt_raw) != RECEIPTS_BYTES
        or sha256_bytes(receipt_raw) != RECEIPTS_SHA256
    ):
        raise CheckpointError("receipts0..31 raw identity differs")
    if (
        len(lines[-1]) != RECEIPT_31_BYTES
        or sha256_bytes(lines[-1]) != RECEIPT_31_SHA256
    ):
        raise CheckpointError("receipt31 raw identity differs")
    objects = tuple(
        strict_json(line, f"LIVE prefix line {index + 1}")
        for index, line in enumerate(lines)
    )
    snapshot = PrefixSnapshot(raw, lines, objects[0], objects[1:])
    validate_trace(snapshot)
    validate_window_prefixes(snapshot)
    return snapshot


def validate_header(header: Mapping[str, Any]) -> int:
    native_pid = integer(header.get("native_pid"), "header native_pid", 1)
    if (
        header.get("schema") != HEADER_SCHEMA
        or header.get("cadical_version") != "3.0.0"
        or integer(header.get("variables"), "formula variables", 256) < 256
        or header.get("key_variables") != 256
        or header.get("conflict_limit_per_query") != 4096
        or header.get("query_limit") != 512
        or header.get("seed") != 0
        or header.get("candidate_hex") != CANDIDATE_HEX
        or header.get("initial_mask_hex") != INITIAL_MASK_HEX
        or header.get("initial_width") != 240
        or header.get("active_generation") != 0
        or header.get("feed_order_sha256") != FEED_ORDER_SHA256
        or header.get("initial_selector_generation") != INITIAL_SELECTOR_GENERATION
        or header.get("initial_selector_order_sha256") != FROZEN_ORDER_SHA256
        or header.get("injected_clause_sha256") != INJECTED_CLAUSE_SHA256
        or header.get("command_schema") != "o1c0156-explicit-mask-resident-command-v1"
        or header.get("receipt_schema") != RECEIPT_SCHEMA
        or header.get("target_or_reveal_consumed") is not False
        or header.get("scientific_timeout") is not None
        or mask_width(INITIAL_MASK_HEX, "initial mask") != 240
        or mask_width(QUERY_MASK_HEX, "query mask") != 238
    ):
        raise CheckpointError("O1C-0166 header invariant differs")
    return native_pid


def validate_receipt(
    receipt: Mapping[str, Any],
    *,
    native_pid: int,
    sequence: int,
    cumulative: dict[str, int],
) -> None:
    previous = None if sequence == 0 else sequence - 1
    reload_status = "unchanged" if sequence == 0 else "metadata_advanced"
    if (
        receipt.get("schema") != RECEIPT_SCHEMA
        or receipt.get("native_pid") != native_pid
        or receipt.get("command_sequence") != sequence
        or receipt.get("command_id") != f"O1C0166_M238_{sequence:03d}"
        or receipt.get("previous_receipt_sequence") != previous
        or receipt.get("policy_label") != "alternative_coordinate_cold_successor"
        or receipt.get("context_label") != "m238_p25_p235"
        or receipt.get("phase") != "motif"
        or receipt.get("attempted_count") != sequence
        or receipt.get("mask_attempt_ordinal") != sequence
        or receipt.get("retry_of_sequence") != previous
        or receipt.get("expected_selector_generation")
        != INITIAL_SELECTOR_GENERATION + sequence
        or receipt.get("observed_selector_generation")
        != INITIAL_SELECTOR_GENERATION + sequence
        or receipt.get("expected_selector_order_sha256") != FROZEN_ORDER_SHA256
        or receipt.get("observed_selector_order_sha256") != FROZEN_ORDER_SHA256
        or receipt.get("selector_reload_status") != reload_status
        or receipt.get("active_generation_before") != 0
        or receipt.get("active_mask_before_hex") != INITIAL_MASK_HEX
        or receipt.get("attempted_drop_mask_hex") != ATTEMPTED_DROP_MASK_HEX
        or receipt.get("query_mask_hex") != QUERY_MASK_HEX
        or receipt.get("query_width") != 238
        or receipt.get("status") != 0
        or receipt.get("result_core_mask_hex") != ZERO_MASK_HEX
        or receipt.get("result_core_width") != 0
        or receipt.get("active_generation_after") != 0
        or receipt.get("active_mask_after_hex") != INITIAL_MASK_HEX
        or receipt.get("active_width_after") != 240
        or receipt.get("adopted_core") is not False
        or receipt.get("key_model_hex") is not None
        or receipt.get("public_verification_required") is not False
    ):
        raise CheckpointError(f"O1C-0166 receipt {sequence} invariant differs")
    for stem in ("conflicts", "decisions", "propagations"):
        delta = integer(receipt.get(f"delta_{stem}"), f"receipt{sequence} delta {stem}")
        total = integer(
            receipt.get(f"cumulative_{stem}"), f"receipt{sequence} total {stem}"
        )
        if total != cumulative[stem] + delta:
            raise CheckpointError(f"receipt {sequence} cumulative {stem} differs")
        cumulative[stem] = total
    integer(receipt.get("wall_microseconds"), f"receipt{sequence} wall", 1)


def validate_trace(snapshot: PrefixSnapshot) -> None:
    if len(snapshot.receipts) != 32:
        raise CheckpointError("exactly 32 receipts through sequence31 are required")
    native_pid = validate_header(snapshot.header)
    cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
    for sequence, receipt in enumerate(snapshot.receipts):
        validate_receipt(
            receipt,
            native_pid=native_pid,
            sequence=sequence,
            cumulative=cumulative,
        )


def window_raw(snapshot: PrefixSnapshot, start: int) -> bytes:
    return b"".join(snapshot.lines[start + 1 : start + 1 + WINDOW_SIZE])


def validate_window_prefixes(snapshot: PrefixSnapshot) -> None:
    for label, start in (
        ("baseline_0_7", 0),
        ("first_block_8_15", 8),
        ("second_block_16_23", 16),
        ("third_block_24_31", 24),
    ):
        raw = window_raw(snapshot, start)
        expected_bytes, expected_sha = WINDOW_PREFIXES[label]
        if len(raw) != expected_bytes or sha256_bytes(raw) != expected_sha:
            raise CheckpointError(f"{label} raw prefix identity differs")
    through_23 = b"".join(snapshot.lines[:25])
    if (
        len(through_23) != THROUGH_23_BYTES
        or sha256_bytes(through_23) != THROUGH_23_SHA256
    ):
        raise CheckpointError("preserved O1C-0169 through23 prefix differs")


def fraction_document(value: Fraction) -> dict[str, object]:
    return {
        "fraction": f"{value.numerator}/{value.denominator}",
        "decimal": float(value),
    }


def median_fraction(values: Sequence[Fraction]) -> Fraction:
    if not values:
        raise CheckpointError("cannot take median of empty sequence")
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def receipt_fraction(
    receipt: Mapping[str, Any], numerator: str, denominator: str
) -> Fraction:
    return Fraction(
        integer(receipt.get(numerator), numerator),
        integer(receipt.get(denominator), denominator, 1),
    )


def raw_window_medians(
    receipts: Sequence[Mapping[str, Any]], start: int
) -> tuple[Fraction, Fraction, Fraction]:
    window = receipts[start : start + WINDOW_SIZE]
    if len(window) != WINDOW_SIZE:
        raise CheckpointError(f"window {start}..{start + 7} incomplete")
    values = (
        median_fraction(
            [
                receipt_fraction(row, "delta_propagations", "delta_conflicts")
                for row in window
            ]
        ),
        median_fraction(
            [
                receipt_fraction(row, "delta_decisions", "delta_conflicts")
                for row in window
            ]
        ),
        median_fraction(
            [
                receipt_fraction(row, "wall_microseconds", "delta_propagations")
                for row in window
            ]
        ),
    )
    if any(value <= 0 for value in values):
        raise CheckpointError(f"window {start} contains non-positive component")
    return values


def score_at_least(window: WindowScore, threshold: Fraction) -> bool:
    return window.score_squared >= threshold * threshold


def window_score(
    receipts: Sequence[Mapping[str, Any]],
    start: int,
    baseline: tuple[Fraction, Fraction, Fraction],
) -> WindowScore:
    p_value, d_value, w_value = raw_window_medians(receipts, start)
    p_base, d_base, w_base = baseline
    rp = p_value / p_base
    rd = d_base / d_value
    rw = w_value / w_base
    penalty = max(Fraction(1), rw)
    score_squared = rp * rd / (penalty * penalty)
    qualifies = (
        score_squared >= K_THRESHOLD * K_THRESHOLD
        and rp >= RP_THRESHOLD
        and rd >= RD_THRESHOLD
        and rw <= RW_MAXIMUM
    )
    end = start + WINDOW_SIZE - 1
    generation = integer(
        receipts[end].get("observed_selector_generation"),
        f"window {start} generation",
    )
    return WindowScore(
        start,
        end,
        generation,
        p_value,
        d_value,
        w_value,
        rp,
        rd,
        rw,
        score_squared,
        qualifies,
    )


def score_blocks(snapshot: PrefixSnapshot) -> tuple[WindowScore, ...]:
    baseline = raw_window_medians(snapshot.receipts, 0)
    if baseline != EXPECTED_BASELINE:
        raise ImplementationDefect("baseline exact rational medians differ")
    blocks = tuple(
        window_score(snapshot.receipts, start, baseline) for start in (0, 8, 16, 24)
    )
    third = blocks[3]
    if (
        (
            third.propagations_per_conflict,
            third.decisions_per_conflict,
            third.wall_us_per_propagation,
        )
        != EXPECTED_THIRD_MEDIANS
        or third.rp != EXPECTED_THIRD_RP
        or third.rd != EXPECTED_THIRD_RD
        or third.rw != EXPECTED_THIRD_RW
        or third.score_squared != EXPECTED_THIRD_K_SQUARED
        or (
            float(third.rp),
            float(third.rd),
            float(third.rw),
            third.k,
        )
        != EXPECTED_THIRD_FLOATS
        or third.k.hex() != "0x1.527ba6b515ca9p+0"
        or third.qualifies
        or third.structural_green
        or third.routing_state != "NOT_GREEN"
    ):
        raise ImplementationDefect("block24..31 score hard gates differ")
    return blocks


def load_o1c0169_decision() -> Mapping[str, Any]:
    previous = sealed_json(
        O1C0169_CANDIDATE,
        O1C0169_CANDIDATE_SHA256,
        "sealed O1C-0169 through23 capsule",
        read_only=True,
    )
    sealed_bytes(
        O1C0169_ANALYZER,
        O1C0169_ANALYZER_SHA256,
        "pinned O1C-0169 analyzer",
    )
    boundary = mapping(previous.get("receipt_boundary"), "O1C-0169 boundary")
    source = mapping(previous.get("source"), "O1C-0169 source")
    hashes = mapping(source.get("source_prefix_hashes"), "O1C-0169 prefix hashes")
    if (
        previous.get("schema") != "o1c0169-productive-compounding-candidate-v1"
        or previous.get("attempt_id") != "O1C-0169"
        or previous.get("classification") != "RETROSPECTIVE_ROUTING_BREADCRUMB"
        or previous.get("mode") != "candidate"
        or previous.get("candidate") != "O1C-0166"
        or previous.get("decision") != "NOT_GREEN"
        or previous.get("routing_interpretation") != "NOT_GREEN_YET_INCONCLUSIVE"
        or previous.get("negative_routing_gate_authorized") is not False
        or previous.get("terminal") is not None
        or boundary.get("evaluated_through_command_sequence") != 23
        or boundary.get("available_status0_prefix_receipts") != 24
        or mapping(hashes.get("header"), "O1C-0169 header hash").get("sha256")
        != HEADER_SHA256
        or mapping(
            hashes.get("header_and_receipts_0_23"), "O1C-0169 through23 hash"
        ).get("sha256")
        != THROUGH_23_SHA256
        or mapping(hashes.get("baseline_0_7"), "O1C-0169 baseline hash").get("sha256")
        != WINDOW_PREFIXES["baseline_0_7"][1]
        or mapping(hashes.get("first_block_8_15"), "O1C-0169 block8 hash").get("sha256")
        != WINDOW_PREFIXES["first_block_8_15"][1]
        or mapping(hashes.get("second_block_16_23"), "O1C-0169 block16 hash").get(
            "sha256"
        )
        != WINDOW_PREFIXES["second_block_16_23"][1]
    ):
        raise CheckpointError("sealed O1C-0169 through23 decision differs")
    return previous


def validate_previous_windows(
    previous: Mapping[str, Any], blocks: Sequence[WindowScore]
) -> None:
    windows = mapping(previous.get("windows"), "O1C-0169 windows")
    names = ("baseline_0_7", "first_block_8_15", "second_block_16_23")
    for name, block in zip(names, blocks[:3], strict=True):
        if windows.get(name) != block.document():
            raise ImplementationDefect(f"{name} differs from sealed O1C-0169 score")


def source_prefix_documents(snapshot: PrefixSnapshot) -> dict[str, object]:
    documents: dict[str, object] = {
        "header": prefix_document(snapshot.lines[0], 1),
        "header_and_receipts_0_31": prefix_document(snapshot.raw, 33),
        "receipt_rows_0_31": prefix_document(b"".join(snapshot.lines[1:]), 32),
        "header_and_receipts_0_23_preserved": prefix_document(
            b"".join(snapshot.lines[:25]), 25
        ),
        "receipt_31_boundary_line": prefix_document(snapshot.lines[-1], 1),
    }
    for name, start in (
        ("baseline_0_7", 0),
        ("first_block_8_15", 8),
        ("second_block_16_23", 16),
        ("third_block_24_31", 24),
    ):
        documents[name] = prefix_document(window_raw(snapshot, start), 8)
    return documents


def build_capsule() -> dict[str, object]:
    snapshot = read_exact_prefix()
    blocks = score_blocks(snapshot)
    previous = load_o1c0169_decision()
    validate_previous_windows(previous, blocks)
    baseline, first, second, third = blocks
    formula = mapping(previous.get("formula"), "O1C-0169 formula")
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": RECORDED_AT,
        "classification": "IMMUTABLE_ZERO_SCIENCE_PREFIX_CHECKPOINT",
        "mode": "descriptive_checkpoint",
        "candidate": "O1C-0166",
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": (
                "single os.pread of exactly 51,202 pinned bytes at offset zero"
            ),
            "source_prefix_hashes": source_prefix_documents(snapshot),
            "full_live_file_size_or_sha256_recorded": False,
            "bytes_after_receipt31_read_hashed_or_interpreted": False,
            "later_appends_permitted": True,
            "prefix_mutation_or_truncation_permitted": False,
        },
        "sealed_o1c0169_through23_decision": {
            "capsule_path": str(O1C0169_CANDIDATE.relative_to(ROOT)),
            "capsule_sha256": O1C0169_CANDIDATE_SHA256,
            "analyzer_path": str(O1C0169_ANALYZER.relative_to(ROOT)),
            "analyzer_sha256": O1C0169_ANALYZER_SHA256,
            "decision": previous["decision"],
            "routing_interpretation": previous["routing_interpretation"],
            "negative_routing_gate_authorized": False,
            "preserved_without_reinterpretation": True,
        },
        "receipt_boundary": {
            "validated_status0_receipts": 32,
            "first_command_sequence": 0,
            "last_command_sequence": 31,
            "contiguous": True,
            "status_trajectory": "32 x status0",
            "selector_generation_at_sequence31": (
                snapshot.receipts[-1]["observed_selector_generation"]
            ),
            "terminal_state_after_sequence31_inspected": False,
        },
        "formula": dict(formula),
        "windows": {
            "baseline_0_7": baseline.document(),
            "first_block_8_15": first.document(),
            "second_block_16_23": second.document(),
            "third_block_24_31": third.document(),
        },
        "sequence31_checkpoint": {
            "decision": "NOT_GREEN",
            "routing_interpretation": "DESCRIPTIVE_NOT_GREEN_YET_INCONCLUSIVE",
            "block24_31_qualifies": False,
            "productive_evidence_thresholds_passed": ["RP_at_least_1_5"],
            "productive_evidence_thresholds_failed": [
                "K_at_least_1_75",
                "RD_at_least_2",
            ],
            "load_sensitive_cost_guard_RW_at_most_1_25": True,
            "negative_routing_gate_authorized": False,
            "stop_authorized": False,
            "switch_authorized": False,
            "positive_reference_first_double_green_available_after_sequence": 55,
        },
        "claim_boundary": {
            "scientific_calls": 0,
            "solver_calls": 0,
            "full_round_calls": 0,
            "process_inspection_or_signals": 0,
            "commands_or_ACKs_read_or_written": 0,
            "selector_artifacts_read_or_written": 0,
            "live_files_read": [str(LIVE.relative_to(ROOT))],
            "live_bytes_read": PREFIX_BYTES,
            "live_bytes_beyond_receipt31_read": 0,
            "predictive_validity_claimed": False,
            "causal_proof_claimed": False,
            "scientific_result_claimed": False,
            "key_or_bit_recovery_claimed": False,
            "stop_or_switch_authorized": False,
            "checkpoint_is_descriptive_only": True,
        },
        "generator": {
            "path": str(Path(__file__).relative_to(ROOT)),
            "sha256": sha256_path(Path(__file__)),
            "standard_library_only": True,
        },
    }


def result_bytes(value: Mapping[str, object]) -> bytes:
    return json.dumps(value, indent=2, sort_keys=True).encode() + b"\n"


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_create(path: Path, payload: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(payload)
            handle.flush()
            os.fchmod(handle.fileno(), 0o444)
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError as error:
            raise CheckpointError(f"refusing duplicate or overwrite: {path}") from error
        temporary.unlink()
        fsync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def verify_result(value: Mapping[str, object]) -> str:
    if not RESULT.is_file() or RESULT.is_symlink():
        raise CheckpointError("immutable checkpoint missing or not a regular file")
    if stat.S_IMODE(RESULT.stat().st_mode) != 0o444:
        raise CheckpointError("immutable checkpoint mode is not exactly 0444")
    actual = RESULT.read_bytes()
    expected = result_bytes(value)
    if actual != expected:
        raise CheckpointError("immutable checkpoint differs from regeneration")
    return sha256_bytes(actual)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--write", action="store_true", help="atomically create checkpoint"
    )
    mode.add_argument("--verify", action="store_true", help="regenerate and verify")
    mode.add_argument("--print", action="store_true", dest="print_result")
    arguments = parser.parse_args(argv)
    try:
        value = build_capsule()
        payload = result_bytes(value)
        if arguments.write:
            atomic_create(RESULT, payload)
            print(f"SEALED O1C-0173 {sha256_bytes(payload)}")
        elif arguments.verify:
            print(f"SEALED O1C-0173 {verify_result(value)}")
        else:
            sys.stdout.buffer.write(payload)
        return 0
    except ImplementationDefect as error:
        print(f"IMPLEMENTATION-DEFECT: {error}", file=sys.stderr)
        return 2
    except CheckpointError as error:
        print(f"CHECKPOINT-ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
