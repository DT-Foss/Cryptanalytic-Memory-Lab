#!/usr/bin/env python3
"""Compute the sealed O1C-0169 retrospective productive-compounding score."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime
from fractions import Fraction
from pathlib import Path
from typing import Any, Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

ATTEMPT_ID = "O1C-0169"
CLASSIFICATION = "RETROSPECTIVE_ROUTING_BREADCRUMB"
SCHEMA = "o1c0169-productive-compounding-score-v1"
CANDIDATE_SCHEMA = "o1c0169-productive-compounding-candidate-v1"
REFERENCE_CAPSULE_SCHEMA = "o1c0169-productive-compounding-reference-capsule-v1"

HEADER_SCHEMA = "o1c0156-explicit-mask-resident-header-v1"
RECEIPT_SCHEMA = "o1c0156-explicit-mask-resident-receipt-v1"
FOOTER_SCHEMA = "o1c0156-explicit-mask-resident-footer-v1"
CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
FEED_ORDER_SHA256 = "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"
FROZEN_ORDER_SHA256 = "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
INITIAL_SELECTOR_GENERATION = 1698
ZERO_MASK_HEX = "00" * 32

O1C0161_DIR = ROOT / "scratch/o1c0161_resident_m240_compounding"
O1C0161_RESULT = O1C0161_DIR / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_RESULT.json"
O1C0161_LIVE = O1C0161_DIR / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_LIVE.jsonl"
O1C0161_RESULT_SHA256 = (
    "d13bcbfc84f5a896b765910bb33164e80f122c3e09b4609d88d9b21a762c7259"
)
O1C0161_LIVE_SHA256 = "dcd6dc5b3b142326232a36f66306758667d78fd6a6955d33fef607b071b68260"

O1C0162_DIR = ROOT / "scratch/o1c0162_resident_m238_compounding"
O1C0162_RESULT = O1C0162_DIR / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_RESULT.json"
O1C0162_LIVE = O1C0162_DIR / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_LIVE.jsonl"
O1C0162_RESULT_SHA256 = (
    "dcf80f18aaf0d8b543c5e46091dcdc17fe0a16fc4132b49b12e8c7c9bc8b764b"
)
O1C0162_LIVE_SHA256 = "ea06f62082aad738ea4ac56c4dcf4bc92eb14afe96a51701b0511afbe925c735"

O1C0166_DIR = ROOT / "scratch/o1c0166_resident_m238_extended"
O1C0166_LIVE = O1C0166_DIR / "O1C0166_RESIDENT_M238_EXTENDED_20260722_LIVE.jsonl"
CANDIDATE_CAPSULE = HERE / "O1C0169_O1C0166_PRODUCTIVE_COMPOUNDING_CANDIDATE.json"
REFERENCE_CAPSULE = HERE / "O1C0169_PRODUCTIVE_COMPOUNDING_REFERENCE_20260723.json"

WINDOW_SIZE = 8
MINIMUM_CANDIDATE_STATUS0_RECEIPTS = 24
K_THRESHOLD = Fraction(7, 4)
RP_THRESHOLD = Fraction(3, 2)
RD_THRESHOLD = Fraction(2, 1)
RW_MAXIMUM = Fraction(5, 4)


class AnalysisError(RuntimeError):
    """A source seal, receipt invariant, or deterministic metric differs."""


class InsufficientCandidateReceipts(AnalysisError):
    """The candidate has not durably reached sequence 23 with status 0."""


@dataclass(frozen=True, slots=True)
class JsonlSnapshot:
    path: Path
    raw: bytes
    lines: tuple[bytes, ...]
    objects: tuple[Mapping[str, Any], ...]
    sha256: str


@dataclass(frozen=True, slots=True)
class ProtocolIdentity:
    label: str
    command_prefix: str
    policy_label: str
    context_label: str
    initial_mask_hex: str
    initial_width: int
    injected_clause_sha256: str
    attempted_drop_mask_hex: str
    query_mask_hex: str
    query_width: int


@dataclass(frozen=True, slots=True)
class ProtocolTrace:
    snapshot: JsonlSnapshot
    header: Mapping[str, Any]
    receipts: tuple[Mapping[str, Any], ...]
    receipt_lines: tuple[bytes, ...]
    footer: Mapping[str, Any] | None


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


O1C0161_IDENTITY = ProtocolIdentity(
    label="O1C-0161",
    command_prefix="O1C0161_M240_",
    policy_label="resident_same_query_compounding",
    context_label="m240_p225_p246",
    initial_mask_hex=(
        "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
    ),
    initial_width=242,
    injected_clause_sha256=(
        "5a7566818d50b77a20880eaf0074168c9c86cfa40b02b6f62aefaab78c85e71f"
    ),
    attempted_drop_mask_hex=(
        "0000000000000000000000000000000000000000000000000000000001002000"
    ),
    query_mask_hex=("00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"),
    query_width=240,
)

O1C0162_IDENTITY = ProtocolIdentity(
    label="O1C-0162",
    command_prefix="O1C0162_M238_",
    policy_label="resident_same_query_compounding",
    context_label="m238_p251_p252",
    initial_mask_hex=(
        "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"
    ),
    initial_width=240,
    injected_clause_sha256=(
        "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558"
    ),
    attempted_drop_mask_hex=(
        "000000000000000000000000000000000000000000000000000000000000000c"
    ),
    query_mask_hex=("00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd773"),
    query_width=238,
)

O1C0166_IDENTITY = ProtocolIdentity(
    label="O1C-0166",
    command_prefix="O1C0166_M238_",
    policy_label="alternative_coordinate_cold_successor",
    context_label="m238_p25_p235",
    initial_mask_hex=(
        "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"
    ),
    initial_width=240,
    injected_clause_sha256=(
        "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558"
    ),
    attempted_drop_mask_hex=(
        "0000000100000000000000000000000000000000000000000000000000040000"
    ),
    query_mask_hex=("00fcfffefdffffffffffffffffdffffffffffffffffffffffffffffffefbd77f"),
    query_width=238,
)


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


def object_(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise AnalysisError(f"{label} is not an object")
    return value


def integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise AnalysisError(f"{label} is not an integer >= {minimum}")
    return value


def sealed_json(path: Path, expected_sha256: str, label: str) -> Mapping[str, Any]:
    if not path.is_file() or path.is_symlink():
        raise AnalysisError(f"{label} is absent, a symlink, or not a file")
    raw = path.read_bytes()
    if sha256_bytes(raw) != expected_sha256:
        raise AnalysisError(f"{label} SHA-256 differs")
    try:
        return object_(json.loads(raw), label)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise AnalysisError(f"{label} is not JSON") from exc


def jsonl_snapshot(
    path: Path, label: str, expected_sha256: str | None = None
) -> JsonlSnapshot:
    if not path.is_file() or path.is_symlink():
        raise AnalysisError(f"{label} is absent, a symlink, or not a file")
    raw = path.read_bytes()
    digest = sha256_bytes(raw)
    if expected_sha256 is not None and digest != expected_sha256:
        raise AnalysisError(f"{label} SHA-256 differs")
    if not raw or not raw.endswith(b"\n"):
        raise AnalysisError(f"{label} is empty or has an incomplete final row")
    lines = tuple(raw.splitlines(keepends=True))
    objects: list[Mapping[str, Any]] = []
    for index, line in enumerate(lines):
        if not line.endswith(b"\n"):
            raise AnalysisError(f"{label} row {index} is incomplete")
        try:
            objects.append(object_(json.loads(line), f"{label} row {index}"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise AnalysisError(f"{label} row {index} is not JSON") from exc
    return JsonlSnapshot(path, raw, lines, tuple(objects), digest)


def fraction_document(value: Fraction) -> dict[str, object]:
    return {
        "fraction": f"{value.numerator}/{value.denominator}",
        "decimal": float(value),
    }


def median_fraction(values: Sequence[Fraction]) -> Fraction:
    if not values:
        raise AnalysisError("cannot take the median of an empty sequence")
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def mask_width(mask_hex: str, label: str) -> int:
    try:
        raw = bytes.fromhex(mask_hex)
    except ValueError as exc:
        raise AnalysisError(f"{label} is not hexadecimal") from exc
    if len(raw) != 32:
        raise AnalysisError(f"{label} is not 256 bits")
    return sum(byte.bit_count() for byte in raw)


def mask_subset(left_hex: str, right_hex: str, label: str) -> bool:
    try:
        left = bytes.fromhex(left_hex)
        right = bytes.fromhex(right_hex)
    except ValueError as exc:
        raise AnalysisError(f"{label} is not hexadecimal") from exc
    if len(left) != 32 or len(right) != 32:
        raise AnalysisError(f"{label} is not 256 bits")
    return all(
        (left_byte & ~right_byte) == 0
        for left_byte, right_byte in zip(left, right, strict=True)
    )


def validate_header(header: Mapping[str, Any], identity: ProtocolIdentity) -> int:
    native_pid = integer(header.get("native_pid"), f"{identity.label} native PID", 1)
    if (
        header.get("schema") != HEADER_SCHEMA
        or header.get("cadical_version") != "3.0.0"
        or integer(header.get("variables"), "formula variables", 256) < 256
        or header.get("key_variables") != 256
        or header.get("conflict_limit_per_query") != 4096
        or header.get("query_limit") != 512
        or header.get("seed") != 0
        or header.get("candidate_hex") != CANDIDATE_HEX
        or header.get("initial_mask_hex") != identity.initial_mask_hex
        or header.get("initial_width") != identity.initial_width
        or header.get("active_generation") != 0
        or header.get("feed_order_sha256") != FEED_ORDER_SHA256
        or header.get("initial_selector_generation") != INITIAL_SELECTOR_GENERATION
        or header.get("initial_selector_order_sha256") != FROZEN_ORDER_SHA256
        or header.get("injected_clause_sha256") != identity.injected_clause_sha256
        or header.get("command_schema") != "o1c0156-explicit-mask-resident-command-v1"
        or header.get("receipt_schema") != RECEIPT_SCHEMA
        or header.get("target_or_reveal_consumed") is not False
        or header.get("scientific_timeout") is not None
    ):
        raise AnalysisError(f"{identity.label} header invariant differs")
    if mask_width(identity.initial_mask_hex, "initial mask") != identity.initial_width:
        raise AnalysisError(f"{identity.label} initial mask width differs")
    if mask_width(identity.query_mask_hex, "query mask") != identity.query_width:
        raise AnalysisError(f"{identity.label} query mask width differs")
    return native_pid


def validate_receipt(
    receipt: Mapping[str, Any],
    *,
    identity: ProtocolIdentity,
    native_pid: int,
    sequence: int,
    cumulative: dict[str, int],
) -> int:
    status = integer(receipt.get("status"), f"receipt {sequence} status")
    if status not in (0, 10, 20):
        raise AnalysisError(f"receipt {sequence} status differs")
    previous = None if sequence == 0 else sequence - 1
    reload_status = "unchanged" if sequence == 0 else "metadata_advanced"
    if (
        receipt.get("schema") != RECEIPT_SCHEMA
        or receipt.get("native_pid") != native_pid
        or receipt.get("command_sequence") != sequence
        or receipt.get("command_id") != f"{identity.command_prefix}{sequence:03d}"
        or receipt.get("previous_receipt_sequence") != previous
        or receipt.get("policy_label") != identity.policy_label
        or receipt.get("context_label") != identity.context_label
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
        or receipt.get("active_mask_before_hex") != identity.initial_mask_hex
        or receipt.get("attempted_drop_mask_hex") != identity.attempted_drop_mask_hex
        or receipt.get("query_mask_hex") != identity.query_mask_hex
        or receipt.get("query_width") != identity.query_width
    ):
        raise AnalysisError(f"{identity.label} receipt {sequence} identity differs")

    for stem in ("conflicts", "decisions", "propagations"):
        delta = integer(
            receipt.get(f"delta_{stem}"), f"receipt {sequence} delta {stem}"
        )
        total = integer(
            receipt.get(f"cumulative_{stem}"),
            f"receipt {sequence} cumulative {stem}",
        )
        if total != cumulative[stem] + delta:
            raise AnalysisError(
                f"{identity.label} receipt {sequence} cumulative {stem} differs"
            )
        cumulative[stem] = total
    integer(receipt.get("wall_microseconds"), f"receipt {sequence} wall", 1)

    if status == 0:
        if (
            receipt.get("result_core_mask_hex") != ZERO_MASK_HEX
            or receipt.get("result_core_width") != 0
            or receipt.get("active_generation_after") != 0
            or receipt.get("active_mask_after_hex") != identity.initial_mask_hex
            or receipt.get("active_width_after") != identity.initial_width
            or receipt.get("adopted_core") is not False
            or receipt.get("key_model_hex") is not None
            or receipt.get("public_verification_required") is not False
        ):
            raise AnalysisError(
                f"{identity.label} status0 receipt {sequence} invariant differs"
            )
    elif status == 20:
        core_hex = receipt.get("result_core_mask_hex")
        core_width = receipt.get("result_core_width")
        if (
            not isinstance(core_hex, str)
            or not isinstance(core_width, int)
            or isinstance(core_width, bool)
            or mask_width(core_hex, "status20 core") != core_width
            or not mask_subset(core_hex, identity.query_mask_hex, "status20 core")
            or core_width > identity.query_width
            or receipt.get("active_generation_after") != 1
            or receipt.get("active_mask_after_hex") != core_hex
            or receipt.get("active_width_after") != core_width
            or receipt.get("adopted_core") is not True
            or receipt.get("key_model_hex") is not None
            or receipt.get("public_verification_required") is not False
        ):
            raise AnalysisError(
                f"{identity.label} status20 receipt {sequence} invariant differs"
            )
    else:
        model = receipt.get("key_model_hex")
        if (
            not isinstance(model, str)
            or len(model) != 64
            or any(character not in "0123456789abcdef" for character in model)
            or receipt.get("result_core_mask_hex") != ZERO_MASK_HEX
            or receipt.get("result_core_width") != 0
            or receipt.get("active_generation_after") != 0
            or receipt.get("active_mask_after_hex") != identity.initial_mask_hex
            or receipt.get("active_width_after") != identity.initial_width
            or receipt.get("adopted_core") is not False
            or receipt.get("public_verification_required") is not True
        ):
            raise AnalysisError(
                f"{identity.label} status10 receipt {sequence} invariant differs"
            )
    return status


def validate_footer(
    footer: Mapping[str, Any],
    *,
    identity: ProtocolIdentity,
    native_pid: int,
    receipts: Sequence[Mapping[str, Any]],
    cumulative: Mapping[str, int],
) -> None:
    last = receipts[-1]
    status = last.get("status")
    status_counts = {
        10: sum(receipt.get("status") == 10 for receipt in receipts),
        20: sum(receipt.get("status") == 20 for receipt in receipts),
        0: sum(receipt.get("status") == 0 for receipt in receipts),
    }
    adopted_core_count = sum(
        receipt.get("adopted_core") is True for receipt in receipts
    )
    terminal_detail = footer.get("terminal_detail")
    safe_characters = set(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:/-"
    )
    if (
        not isinstance(terminal_detail, str)
        or not terminal_detail
        or len(terminal_detail) > 128
        or any(character not in safe_characters for character in terminal_detail)
    ):
        raise AnalysisError(f"{identity.label} footer terminal detail differs")
    if status == 20:
        expected_terminal_detail = (
            "status20_exact_M240_core"
            if identity.label == "O1C-0161"
            else "status20_exact_M238_or_stronger_core"
        )
    elif status == 10:
        expected_terminal_detail = "sat_public_verified"
    else:
        expected_terminal_detail = f"attempt_limit_{len(receipts)}_status0"

    initial_width = integer(
        footer.get("initial_width"), f"{identity.label} footer initial width"
    )
    sat_count = integer(footer.get("sat_count"), f"{identity.label} footer SAT count")
    unsat_count = integer(
        footer.get("unsat_count"), f"{identity.label} footer UNSAT count"
    )
    unknown_count = integer(
        footer.get("unknown_count"), f"{identity.label} footer UNKNOWN count"
    )
    recorded_adopted_core_count = integer(
        footer.get("adopted_core_count"),
        f"{identity.label} footer adopted-core count",
    )
    final_mask = (
        last.get("result_core_mask_hex") if status == 20 else identity.initial_mask_hex
    )
    final_width = (
        last.get("result_core_width") if status == 20 else identity.initial_width
    )
    final_generation = 1 if status == 20 else 0
    if (
        footer.get("schema") != FOOTER_SCHEMA
        or footer.get("native_pid") != native_pid
        or footer.get("append_only") is not True
        or footer.get("explicit_terminal") is not True
        or footer.get("terminal_reason") != "controller_stop"
        or terminal_detail != expected_terminal_detail
        or initial_width != identity.initial_width
        or footer.get("query_count") != len(receipts)
        or footer.get("next_sequence") != len(receipts) + 1
        or footer.get("active_generation") != final_generation
        or footer.get("final_active_mask_hex") != final_mask
        or footer.get("final_width") != final_width
        or sat_count != status_counts[10]
        or unsat_count != status_counts[20]
        or unknown_count != status_counts[0]
        or recorded_adopted_core_count != adopted_core_count
        or footer.get("total_conflicts") != cumulative["conflicts"]
        or footer.get("total_decisions") != cumulative["decisions"]
        or footer.get("total_propagations") != cumulative["propagations"]
        or footer.get("injected_clause_sha256") != identity.injected_clause_sha256
    ):
        raise AnalysisError(f"{identity.label} footer invariant differs")


def validate_trace(
    snapshot: JsonlSnapshot,
    identity: ProtocolIdentity,
    *,
    require_footer: bool,
    expected_statuses: Sequence[int] | None = None,
    allow_empty_receipts: bool = False,
) -> ProtocolTrace:
    header = snapshot.objects[0]
    native_pid = validate_header(header, identity)
    receipts: list[Mapping[str, Any]] = []
    receipt_lines: list[bytes] = []
    footer: Mapping[str, Any] | None = None
    cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
    terminal_seen = False
    for row_index, (row, raw_line) in enumerate(
        zip(snapshot.objects[1:], snapshot.lines[1:], strict=True), start=1
    ):
        schema = row.get("schema")
        if schema == FOOTER_SCHEMA:
            if footer is not None or row_index != len(snapshot.objects) - 1:
                raise AnalysisError(f"{identity.label} footer position differs")
            footer = row
            continue
        if schema != RECEIPT_SCHEMA or footer is not None or terminal_seen:
            raise AnalysisError(f"{identity.label} JSONL row {row_index} differs")
        status = validate_receipt(
            row,
            identity=identity,
            native_pid=native_pid,
            sequence=len(receipts),
            cumulative=cumulative,
        )
        receipts.append(row)
        receipt_lines.append(raw_line)
        terminal_seen = status in (10, 20)
    if not receipts and (not allow_empty_receipts or footer is not None):
        raise AnalysisError(f"{identity.label} has no receipts")
    if expected_statuses is not None:
        actual = [integer(row.get("status"), "receipt status") for row in receipts]
        if actual != list(expected_statuses):
            raise AnalysisError(f"{identity.label} status trajectory differs")
    if require_footer and footer is None:
        raise AnalysisError(f"{identity.label} footer is absent")
    if footer is not None:
        validate_footer(
            footer,
            identity=identity,
            native_pid=native_pid,
            receipts=receipts,
            cumulative=cumulative,
        )
    return ProtocolTrace(
        snapshot,
        header,
        tuple(receipts),
        tuple(receipt_lines),
        footer,
    )


def receipt_fraction(
    receipt: Mapping[str, Any], numerator: str, denominator: str
) -> Fraction:
    top = integer(receipt.get(numerator), numerator)
    bottom = integer(receipt.get(denominator), denominator, 1)
    return Fraction(top, bottom)


def raw_window_medians(
    receipts: Sequence[Mapping[str, Any]], start: int
) -> tuple[Fraction, Fraction, Fraction]:
    window = receipts[start : start + WINDOW_SIZE]
    if len(window) != WINDOW_SIZE:
        raise AnalysisError(f"window {start}..{start + WINDOW_SIZE - 1} is incomplete")
    propagations_per_conflict = median_fraction(
        [
            receipt_fraction(row, "delta_propagations", "delta_conflicts")
            for row in window
        ]
    )
    decisions_per_conflict = median_fraction(
        [receipt_fraction(row, "delta_decisions", "delta_conflicts") for row in window]
    )
    wall_per_propagation = median_fraction(
        [
            receipt_fraction(row, "wall_microseconds", "delta_propagations")
            for row in window
        ]
    )
    if (
        propagations_per_conflict <= 0
        or decisions_per_conflict <= 0
        or wall_per_propagation <= 0
    ):
        raise AnalysisError(f"window {start} has a non-positive score component")
    return (
        propagations_per_conflict,
        decisions_per_conflict,
        wall_per_propagation,
    )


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
        f"window {start} selector generation",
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


def status0_prefix(trace: ProtocolTrace) -> tuple[Mapping[str, Any], ...]:
    result: list[Mapping[str, Any]] = []
    for receipt in trace.receipts:
        if receipt.get("status") != 0:
            break
        result.append(receipt)
    return tuple(result)


def score_windows(
    receipts: Sequence[Mapping[str, Any]],
) -> tuple[list[WindowScore], list[WindowScore]]:
    if len(receipts) < WINDOW_SIZE:
        raise AnalysisError(
            "fewer than eight status0 receipts cannot establish baseline"
        )
    baseline = raw_window_medians(receipts, 0)
    rolling = [
        window_score(receipts, end - WINDOW_SIZE + 1, baseline)
        for end in range(WINDOW_SIZE - 1, len(receipts))
    ]
    blocks = [
        window_score(receipts, start, baseline)
        for start in range(0, len(receipts) - WINDOW_SIZE + 1, WINDOW_SIZE)
    ]
    return rolling, blocks


REFERENCE_WINDOWS: dict[str, tuple[tuple[int, int], ...]] = {
    "O1C-0161": ((40, 47), (48, 55), (88, 95), (98, 105)),
    "O1C-0162": ((64, 71), (72, 79), (80, 87), (120, 127)),
}

REFERENCE_WINDOW_FLOATS: dict[str, dict[str, tuple[float, float, float, float]]] = {
    "O1C-0161": {
        "40-47": (
            1.6853249271931168,
            2.101944809624658,
            0.935853694904942,
            1.8821423918621638,
        ),
        "48-55": (
            1.724419906752823,
            2.370142957250008,
            0.9686348540211157,
            2.0216631018376723,
        ),
        "88-95": (
            1.8126636207289084,
            3.401770184414299,
            1.0178056712029042,
            2.439755064136579,
        ),
        "98-105": (
            1.5447234492442488,
            2.55293922599057,
            0.9185238092807103,
            1.98584618913024,
        ),
    },
    "O1C-0162": {
        "64-71": (
            1.454055618960456,
            1.4646897470601554,
            1.0684715908339384,
            1.3658416465427559,
        ),
        "72-79": (
            1.4095130335881365,
            1.5787372148112615,
            1.7556091887001268,
            0.8496921892848764,
        ),
        "80-87": (
            1.1845316973504232,
            2.0480447099016303,
            1.960276169208429,
            0.7945583567289309,
        ),
        "120-127": (
            1.3016906683042042,
            2.1134166674688633,
            1.1337714457678554,
            1.4629212378539764,
        ),
    },
}


def validate_result(
    result: Mapping[str, Any],
    *,
    label: str,
    result_schema: str,
    result_classification: str,
    status: int,
    attempt_index: int,
    attempt_count: int,
    live_sha256: str,
) -> None:
    terminal = object_(result.get("terminal_outcome"), f"{label} terminal")
    artifacts = object_(result.get("artifacts"), f"{label} artifacts")
    claims = object_(result.get("claim_boundary"), f"{label} claims")
    if (
        result.get("schema") != result_schema
        or result.get("attempt_id") != label
        or result.get("classification") != result_classification
        or result.get("status") != status
        or terminal.get("classification") != result_classification
        or terminal.get("status") != status
        or terminal.get("attempt_index") != attempt_index
        or terminal.get("attempt_count") != attempt_count
        or artifacts.get("live_sha256") != live_sha256
        or claims.get("cross_query_transfer_claimed") is not False
        or claims.get("key_recovery_claimed") is not False
        or claims.get("target_or_reveal_consumed") is not False
    ):
        raise AnalysisError(f"{label} result invariant differs")


def threshold_runs(
    windows: Sequence[WindowScore], threshold: Fraction
) -> list[list[int]]:
    runs: list[list[int]] = []
    start: int | None = None
    previous: int | None = None
    for window in windows:
        passed = score_at_least(window, threshold)
        if passed and start is None:
            start = window.sequence_end
        if not passed and start is not None and previous is not None:
            runs.append([start, previous])
            start = None
        previous = window.sequence_end
    if start is not None and previous is not None:
        runs.append([start, previous])
    return runs


def first_double_block_trigger(
    blocks: Sequence[WindowScore],
) -> tuple[WindowScore, WindowScore] | None:
    for left, right in zip(blocks[1:], blocks[2:], strict=False):
        if left.sequence_end + 1 != right.sequence_start:
            raise AnalysisError("non-overlapping score blocks are not contiguous")
        if left.qualifies and right.qualifies:
            return left, right
    return None


def verify_close(actual: float, expected: float, label: str) -> None:
    if not math.isclose(actual, expected, rel_tol=0.0, abs_tol=1e-12):
        raise AnalysisError(f"{label} differs: {actual!r} != {expected!r}")


def verify_reference_windows(
    label: str, blocks: Sequence[WindowScore]
) -> dict[str, object]:
    by_range = {
        (window.sequence_start, window.sequence_end): window for window in blocks
    }
    result: dict[str, object] = {}
    for start, end in REFERENCE_WINDOWS[label]:
        window = by_range.get((start, end))
        if window is None:
            raise AnalysisError(f"{label} reference window {start}-{end} is absent")
        key = f"{start}-{end}"
        expected = REFERENCE_WINDOW_FLOATS[label][key]
        for name, actual, wanted in zip(
            ("RP", "RD", "RW", "K"),
            (float(window.rp), float(window.rd), float(window.rw), window.k),
            expected,
            strict=True,
        ):
            verify_close(actual, wanted, f"{label} {key} {name}")
        result[key] = window.document()
    return result


def reference_summary(
    trace: ProtocolTrace,
    *,
    result_path: Path,
    result_sha256: str,
    live_sha256: str,
) -> dict[str, object]:
    label = "O1C-0161" if trace.snapshot.path == O1C0161_LIVE else "O1C-0162"
    status0 = status0_prefix(trace)
    rolling, blocks = score_windows(status0)
    maximum_squared = max(window.score_squared for window in rolling)
    maximum_windows = [
        window for window in rolling if window.score_squared == maximum_squared
    ]
    minimum_squared = min(window.score_squared for window in rolling)
    minimum_windows = [
        window for window in rolling if window.score_squared == minimum_squared
    ]
    trigger = first_double_block_trigger(blocks)
    first_1_5 = next(
        (
            window.sequence_end
            for window in rolling
            if score_at_least(window, Fraction(3, 2))
        ),
        None,
    )
    runs_1_75 = threshold_runs(rolling, K_THRESHOLD)
    references = verify_reference_windows(label, rolling)

    if label == "O1C-0161":
        if (
            first_1_5 != 26
            or runs_1_75 != [[41, 105]]
            or [window.sequence_end for window in maximum_windows] != [92, 93]
            or maximum_windows[-1].k.hex() != "0x1.3ecbf26f37ce6p+1"
            or trigger is None
            or trigger[0].sequence_start != 40
            or trigger[1].sequence_end != 55
        ):
            raise AnalysisError("O1C-0161 change-point or maximum differs")
    else:
        if (
            first_1_5 is not None
            or runs_1_75
            or [window.sequence_end for window in maximum_windows] != [126]
            or maximum_windows[0].k.hex() != "0x1.7a0ee6049b594p+0"
            or [window.sequence_end for window in minimum_windows] != [83]
            or minimum_windows[0].k.hex() != "0x1.713ef8ae147b1p-1"
            or trigger is not None
        ):
            raise AnalysisError("O1C-0162 change-point or maximum differs")

    terminal_receipt = next(
        (receipt for receipt in trace.receipts if receipt.get("status") in (10, 20)),
        None,
    )
    if terminal_receipt is not None:
        terminal = {
            "kind": "terminal_receipt",
            "status": terminal_receipt.get("status"),
            "command_sequence": terminal_receipt.get("command_sequence"),
            "selector_generation": terminal_receipt.get("observed_selector_generation"),
        }
    elif trace.footer is not None:
        last_receipt = trace.receipts[-1]
        terminal = {
            "kind": "graceful_footer_status0_limit",
            "status": last_receipt.get("status"),
            "command_sequence": last_receipt.get("command_sequence"),
            "selector_generation": last_receipt.get("observed_selector_generation"),
        }
    else:
        terminal = None
    return {
        "source": {
            "result_path": str(result_path.relative_to(ROOT)),
            "result_sha256": result_sha256,
            "live_path": str(trace.snapshot.path.relative_to(ROOT)),
            "live_sha256": live_sha256,
        },
        "receipt_count": len(trace.receipts),
        "status0_prefix_count": len(status0),
        "terminal": terminal,
        "change_points": {
            "first_rolling_K_at_least_1_5": first_1_5,
            "rolling_K_at_least_1_75_runs": runs_1_75,
        },
        "maximum": {
            "command_sequences": [window.sequence_end for window in maximum_windows],
            "latest_selector_generation": maximum_windows[-1].selector_generation_end,
            "K": maximum_windows[-1].k,
            "K_float_hex": maximum_windows[-1].k.hex(),
            "K_squared": fraction_document(maximum_squared),
        },
        "minimum": {
            "command_sequences": [window.sequence_end for window in minimum_windows],
            "K": minimum_windows[-1].k,
            "K_float_hex": minimum_windows[-1].k.hex(),
        },
        "double_block_trigger": (
            {
                "decision": "GREEN",
                "first_block": trigger[0].document(),
                "second_block": trigger[1].document(),
                "available_after_sequence": trigger[1].sequence_end,
            }
            if trigger is not None
            else {
                "decision": "NOT_GREEN",
                "available_after_sequence": blocks[-1].sequence_end,
            }
        ),
        "reference_windows": references,
    }


def build_reference_analysis() -> dict[str, object]:
    result_161 = sealed_json(O1C0161_RESULT, O1C0161_RESULT_SHA256, "O1C-0161 result")
    snapshot_161 = jsonl_snapshot(O1C0161_LIVE, "O1C-0161 LIVE", O1C0161_LIVE_SHA256)
    trace_161 = validate_trace(
        snapshot_161,
        O1C0161_IDENTITY,
        require_footer=True,
        expected_statuses=[0] * 106 + [20],
    )
    validate_result(
        result_161,
        label="O1C-0161",
        result_schema="o1c0161-resident-m240-compounding-result-v1",
        result_classification="RESIDENT_EXACT_M240_AFTER_STATUS0_RETRIES",
        status=20,
        attempt_index=106,
        attempt_count=107,
        live_sha256=O1C0161_LIVE_SHA256,
    )

    result_162 = sealed_json(O1C0162_RESULT, O1C0162_RESULT_SHA256, "O1C-0162 result")
    snapshot_162 = jsonl_snapshot(O1C0162_LIVE, "O1C-0162 LIVE", O1C0162_LIVE_SHA256)
    trace_162 = validate_trace(
        snapshot_162,
        O1C0162_IDENTITY,
        require_footer=True,
        expected_statuses=[0] * 128,
    )
    validate_result(
        result_162,
        label="O1C-0162",
        result_schema="o1c0162-resident-m238-compounding-result-v1",
        result_classification="RESIDENT_128_ATTEMPTS_STATUS0",
        status=0,
        attempt_index=127,
        attempt_count=128,
        live_sha256=O1C0162_LIVE_SHA256,
    )

    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "classification": CLASSIFICATION,
        "mode": "reference_only",
        "formula": {
            "window_size": WINDOW_SIZE,
            "aggregation": "exact median of per-receipt rational ratios",
            "RP": "median8(delta_propagations/delta_conflicts) / baseline0_7",
            "RD": "baseline0_7 / median8(delta_decisions/delta_conflicts)",
            "RW": "median8(wall_microseconds/delta_propagations) / baseline0_7",
            "structural_score": "sqrt(RP*RD)",
            "K": "sqrt(RP*RD) / max(1,RW)",
            "trigger": {
                "consecutive_disjoint_qualifying_blocks": 2,
                "K_minimum": fraction_document(K_THRESHOLD),
                "RP_minimum": fraction_document(RP_THRESHOLD),
                "RD_minimum": fraction_document(RD_THRESHOLD),
                "RW_maximum": fraction_document(RW_MAXIMUM),
            },
            "terminal_receipts_excluded_from_score": True,
            "selector_generation_is_causal_clock_only": True,
            "wall_cost_is_load_sensitive": True,
            "structural_green_cost_contended_is_preserved": True,
        },
        "references": {
            "O1C-0161": reference_summary(
                trace_161,
                result_path=O1C0161_RESULT,
                result_sha256=O1C0161_RESULT_SHA256,
                live_sha256=O1C0161_LIVE_SHA256,
            ),
            "O1C-0162": reference_summary(
                trace_162,
                result_path=O1C0162_RESULT,
                result_sha256=O1C0162_RESULT_SHA256,
                live_sha256=O1C0162_LIVE_SHA256,
            ),
        },
        "claim_boundary": {
            "scientific_calls": 0,
            "solver_calls": 0,
            "process_inspection_or_signals": 0,
            "retrospective_routing_breadcrumb_only": True,
            "predictive_validity_claimed": False,
            "causal_proof_claimed": False,
            "scientific_result_claimed": False,
        },
    }


def reference_source_hashes() -> dict[str, dict[str, str]]:
    return {
        "O1C-0161": {
            "result_sha256": O1C0161_RESULT_SHA256,
            "live_sha256": O1C0161_LIVE_SHA256,
        },
        "O1C-0162": {
            "result_sha256": O1C0162_RESULT_SHA256,
            "live_sha256": O1C0162_LIVE_SHA256,
        },
    }


def validate_reference_capsule_payload(payload: Mapping[str, Any]) -> None:
    if (
        payload.get("schema") != SCHEMA
        or payload.get("attempt_id") != ATTEMPT_ID
        or payload.get("classification") != CLASSIFICATION
        or payload.get("mode") != "reference_only"
    ):
        raise AnalysisError("reference capsule scientific payload identity differs")

    claims = object_(payload.get("claim_boundary"), "reference claim boundary")
    if (
        claims.get("retrospective_routing_breadcrumb_only") is not True
        or claims.get("scientific_calls") != 0
        or claims.get("solver_calls") != 0
        or claims.get("process_inspection_or_signals") != 0
        or claims.get("predictive_validity_claimed") is not False
        or claims.get("causal_proof_claimed") is not False
        or claims.get("scientific_result_claimed") is not False
    ):
        raise AnalysisError("reference capsule zero-science gate differs")

    references = object_(payload.get("references"), "reference reports")
    for label, expected in reference_source_hashes().items():
        reference = object_(references.get(label), f"{label} reference report")
        source = object_(reference.get("source"), f"{label} reference source")
        if any(source.get(key) != value for key, value in expected.items()):
            raise AnalysisError(f"{label} reference source hash differs")


def build_reference_capsule() -> dict[str, object]:
    payload = build_reference_analysis()
    validate_reference_capsule_payload(payload)
    return {
        "schema": REFERENCE_CAPSULE_SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "classification": CLASSIFICATION,
        "exact_source_sha256": reference_source_hashes(),
        "scientific_payload_sha256": sha256_bytes(canonical(payload)),
        "scientific_payload": payload,
    }


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_create(path: Path, payload: bytes) -> None:
    if not path.parent.is_dir() or path.parent.is_symlink():
        raise AnalysisError("candidate output parent is absent or a symlink")
    if path.exists() or path.is_symlink():
        raise AnalysisError(f"refusing overwrite or duplicate capsule: {path}")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=path.parent,
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fchmod(handle.fileno(), 0o444)
            os.fsync(handle.fileno())
        try:
            os.link(temporary_path, path, follow_symlinks=False)
        except FileExistsError as exc:
            raise AnalysisError(
                f"refusing overwrite or duplicate capsule: {path}"
            ) from exc
        temporary_path.unlink()
        fsync_directory(path.parent)
    finally:
        temporary_path.unlink(missing_ok=True)


def prefix_document(payload: bytes, *, line_count: int) -> dict[str, object]:
    return {
        "line_count": line_count,
        "bytes": len(payload),
        "sha256": sha256_bytes(payload),
    }


def build_candidate_capsule(live_path: Path = O1C0166_LIVE) -> dict[str, object]:
    snapshot = jsonl_snapshot(live_path, "O1C-0166 candidate LIVE")
    trace = validate_trace(
        snapshot,
        O1C0166_IDENTITY,
        require_footer=False,
        allow_empty_receipts=True,
    )
    status0 = status0_prefix(trace)
    if len(status0) < MINIMUM_CANDIDATE_STATUS0_RECEIPTS:
        raise InsufficientCandidateReceipts(
            "O1C-0166 candidate has "
            f"{len(status0)} status0 receipts; 24 through sequence 23 are required"
        )
    if any(
        receipt.get("command_sequence") != index
        for index, receipt in enumerate(status0)
    ):
        raise AnalysisError("candidate status0 prefix is not sequence 0..N")

    first_24 = status0[:MINIMUM_CANDIDATE_STATUS0_RECEIPTS]
    rolling, blocks = score_windows(first_24)
    if len(blocks) != 3:
        raise AnalysisError("candidate did not produce exactly three score blocks")
    baseline, first, second = blocks
    if (
        baseline.sequence_start != 0
        or baseline.sequence_end != 7
        or first.sequence_start != 8
        or first.sequence_end != 15
        or second.sequence_start != 16
        or second.sequence_end != 23
        or rolling[-1].sequence_end != 23
    ):
        raise AnalysisError("candidate score block boundaries differ")

    terminal_index = next(
        (
            index
            for index, receipt in enumerate(trace.receipts)
            if receipt.get("status") in (10, 20)
        ),
        None,
    )
    green = first.qualifies and second.qualifies
    structural_double = first.structural_green and second.structural_green
    terminal_occurred = terminal_index is not None or trace.footer is not None
    if terminal_occurred:
        decision = "TERMINAL_ALREADY_OCCURRED"
        interpretation = "TERMINAL_ALREADY_OCCURRED"
        negative_gate = False
    elif green:
        decision = "GREEN"
        interpretation = "POSITIVE_ROUTING_BREADCRUMB_CONTINUE_SAME_IDENTITY"
        negative_gate = False
    elif structural_double:
        decision = "NOT_GREEN"
        interpretation = "STRUCTURAL_GREEN_COST_CONTENDED_YET_INCONCLUSIVE"
        negative_gate = False
    else:
        decision = "NOT_GREEN"
        interpretation = "NOT_GREEN_YET_INCONCLUSIVE"
        negative_gate = False

    header_line = snapshot.lines[0]
    receipt_prefix = b"".join(trace.receipt_lines[:24])
    through_23 = header_line + receipt_prefix
    source_prefixes: dict[str, object] = {
        "header": prefix_document(header_line, line_count=1),
        "header_and_receipts_0_23": prefix_document(through_23, line_count=25),
        "receipt_rows_0_23": prefix_document(receipt_prefix, line_count=24),
        "baseline_0_7": prefix_document(
            b"".join(trace.receipt_lines[0:8]), line_count=8
        ),
        "first_block_8_15": prefix_document(
            b"".join(trace.receipt_lines[8:16]), line_count=8
        ),
        "second_block_16_23": prefix_document(
            b"".join(trace.receipt_lines[16:24]), line_count=8
        ),
    }
    terminal: dict[str, object] | None = None
    if terminal_occurred:
        effective_terminal_index = (
            terminal_index if terminal_index is not None else len(trace.receipts) - 1
        )
        terminal_receipt = trace.receipts[effective_terminal_index]
        through_terminal = (
            snapshot.raw
            if trace.footer is not None
            else header_line
            + b"".join(trace.receipt_lines[: effective_terminal_index + 1])
        )
        source_prefixes["header_through_terminal"] = prefix_document(
            through_terminal,
            line_count=(
                len(snapshot.lines)
                if trace.footer is not None
                else effective_terminal_index + 2
            ),
        )
        terminal = {
            "kind": (
                "terminal_receipt"
                if terminal_index is not None
                else "graceful_footer_status0_limit"
            ),
            "status": terminal_receipt.get("status"),
            "command_sequence": terminal_receipt.get("command_sequence"),
            "selector_generation": terminal_receipt.get("observed_selector_generation"),
            "receipt_sha256": sha256_bytes(
                trace.receipt_lines[effective_terminal_index]
            ),
        }

    return {
        "schema": CANDIDATE_SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "classification": CLASSIFICATION,
        "mode": "candidate",
        "candidate": "O1C-0166",
        "source": {
            "path": str(live_path.relative_to(ROOT))
            if live_path.is_relative_to(ROOT)
            else str(live_path),
            "read_only_snapshot_sha256": snapshot.sha256,
            "read_only_snapshot_bytes": len(snapshot.raw),
            "read_only_snapshot_lines": len(snapshot.lines),
            "source_prefix_hashes": source_prefixes,
        },
        "receipt_boundary": {
            "required_status0_receipts": MINIMUM_CANDIDATE_STATUS0_RECEIPTS,
            "available_status0_prefix_receipts": len(status0),
            "evaluated_through_command_sequence": 23,
            "earliest_positive_evaluation_point": 23,
        },
        "formula": {
            "window_size": WINDOW_SIZE,
            "structural_score": "sqrt(RP*RD)",
            "K": "sqrt(RP*RD) / max(1,RW)",
            "K_minimum": fraction_document(K_THRESHOLD),
            "RP_minimum": fraction_document(RP_THRESHOLD),
            "RD_minimum": fraction_document(RD_THRESHOLD),
            "RW_maximum": fraction_document(RW_MAXIMUM),
        },
        "windows": {
            "baseline_0_7": baseline.document(),
            "first_block_8_15": first.document(),
            "second_block_16_23": second.document(),
        },
        "decision": decision,
        "routing_interpretation": interpretation,
        "negative_routing_gate_authorized": negative_gate,
        "terminal": terminal,
        "claim_boundary": {
            "retrospective_routing_breadcrumb_only": True,
            "scientific_calls": 0,
            "solver_calls": 0,
            "process_inspection_or_signals": 0,
            "predictive_validity_claimed": False,
            "causal_proof_claimed": False,
            "scientific_result_claimed": False,
            "wall_cost_is_load_sensitive": True,
            "structural_green_cost_contended_is_not_negative_evidence": True,
            "NOT_GREEN_at_sequence_23_authorizes_stop_or_switch": False,
            "later_negative_horizon_defined": False,
        },
    }


def write_candidate_capsule(
    live_path: Path = O1C0166_LIVE,
    output_path: Path = CANDIDATE_CAPSULE,
) -> Mapping[str, object]:
    if output_path.exists() or output_path.is_symlink():
        raise AnalysisError(f"refusing overwrite or duplicate capsule: {output_path}")
    capsule = build_candidate_capsule(live_path)
    atomic_create(output_path, canonical(capsule) + b"\n")
    return capsule


def write_reference_capsule(
    output_path: Path = REFERENCE_CAPSULE,
) -> Mapping[str, object]:
    if output_path.exists() or output_path.is_symlink():
        raise AnalysisError(f"refusing overwrite or duplicate capsule: {output_path}")
    capsule = build_reference_capsule()
    atomic_create(output_path, canonical(capsule) + b"\n")
    return capsule


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--reference-only", action="store_true")
    mode.add_argument("--write-reference-capsule", action="store_true")
    mode.add_argument("--candidate", action="store_true")
    parser.add_argument("--candidate-live", type=Path, default=O1C0166_LIVE)
    parser.add_argument("--output", type=Path, default=CANDIDATE_CAPSULE)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    try:
        if arguments.reference_only or arguments.write_reference_capsule:
            if (
                arguments.candidate_live != O1C0166_LIVE
                or arguments.output != CANDIDATE_CAPSULE
            ):
                raise AnalysisError(
                    "candidate paths are not accepted in reference-only mode"
                )
            value = (
                write_reference_capsule()
                if arguments.write_reference_capsule
                else build_reference_analysis()
            )
        else:
            value = write_candidate_capsule(
                arguments.candidate_live,
                arguments.output,
            )
    except InsufficientCandidateReceipts as exc:
        error = {
            "error": "INSUFFICIENT_CANDIDATE_STATUS0_RECEIPTS",
            "detail": str(exc),
            "capsule_written": False,
        }
        print(canonical(error).decode("ascii"), file=sys.stderr)
        return 3
    except (AnalysisError, OSError) as exc:
        error = {
            "error": "O1C0169_ANALYSIS_REFUSED",
            "detail": str(exc),
            "capsule_written": False,
        }
        print(canonical(error).decode("ascii"), file=sys.stderr)
        return 2
    print(canonical(value).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
