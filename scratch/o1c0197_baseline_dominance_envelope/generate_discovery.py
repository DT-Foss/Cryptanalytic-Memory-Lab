#!/usr/bin/env python3
"""Build the fail-closed O1C-0197 baseline-dominance discovery capsule."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime
from fractions import Fraction
from pathlib import Path
from typing import Any, Mapping, Sequence, cast


ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent

ATTEMPT_ID = "O1C-0197"
SCHEMA = "o1c0197-baseline-dominance-envelope-discovery-v1"
CLASSIFICATION = "DISCOVERY_ONLY_PROSPECTIVE_PILOT_FILTER"
PINS_SCHEMA = "o1c0197-publication-pins-v1"
RESULT = HERE / "O1C0197_BASELINE_DOMINANCE_ENVELOPE_20260723.json"
PUBLICATION_PINS = HERE / "O1C0197_PUBLICATION_PINS.json"

SOURCE_COMMIT = "084281996291b8880edc99ef9d8b0c1c6a28ba3c"
SOURCE_TREE = "c48f050ab38678ae9e98989a97edfd71816aac26"
SOURCE_SUBJECT = "Seal O1C0166 sequence447 fallback K maximum"

LIVE_HEADER_SCHEMA = "o1c0156-explicit-mask-resident-header-v1"
LIVE_RECEIPT_SCHEMA = "o1c0156-explicit-mask-resident-receipt-v1"
LIVE_FOOTER_SCHEMA = "o1c0156-explicit-mask-resident-footer-v1"
INITIAL_SELECTOR_GENERATION = 1_698
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
ZERO_MASK_HEX = "0" * 64

O1C0161_DIR = ROOT / "scratch/o1c0161_resident_m240_compounding"
O1C0161_LIVE = O1C0161_DIR / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_LIVE.jsonl"
O1C0161_RESULT = O1C0161_DIR / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_RESULT.json"
O1C0161_LIVE_SHA256 = "dcd6dc5b3b142326232a36f66306758667d78fd6a6955d33fef607b071b68260"
O1C0161_RESULT_SHA256 = (
    "d13bcbfc84f5a896b765910bb33164e80f122c3e09b4609d88d9b21a762c7259"
)

O1C0162_DIR = ROOT / "scratch/o1c0162_resident_m238_compounding"
O1C0162_LIVE = O1C0162_DIR / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_LIVE.jsonl"
O1C0162_RESULT = O1C0162_DIR / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_RESULT.json"
O1C0162_LIVE_SHA256 = "ea06f62082aad738ea4ac56c4dcf4bc92eb14afe96a51701b0511afbe925c735"
O1C0162_RESULT_SHA256 = (
    "dcf80f18aaf0d8b543c5e46091dcdc17fe0a16fc4132b49b12e8c7c9bc8b764b"
)

O1C0166_DIR = ROOT / "scratch/o1c0166_resident_m238_extended"
O1C0166_LIVE = O1C0166_DIR / "O1C0166_RESIDENT_M238_EXTENDED_20260722_LIVE.jsonl"
O1C0166_PREFIX_BYTES = 678_004
O1C0166_PREFIX_LINES = 433
O1C0166_PREFIX_RECEIPTS = 432
O1C0166_PREFIX_LAST_SEQUENCE = 431
O1C0166_PREFIX_SHA256 = (
    "3c7dcabf691da7691a16004ffab6a6094bed90300c04d2c9c95f2b2d31661879"
)

SCAFFOLD_PATHS = (
    "scratch/o1c0197_baseline_dominance_envelope/Makefile",
    "scratch/o1c0197_baseline_dominance_envelope/README.md",
    "scratch/o1c0197_baseline_dominance_envelope/generate_discovery.py",
    "scratch/o1c0197_baseline_dominance_envelope/test_o1c0197_discovery.py",
)


class AnalysisError(RuntimeError):
    """An evidence seal, receipt invariant, or exact result differs."""


class PendingPublicationPins(AnalysisError):
    """The scaffold has not yet received its post-commit publication pins."""


@dataclass(frozen=True, slots=True)
class TraceIdentity:
    label: str
    native_pid: int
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
class ValidatedTrace:
    raw: bytes
    sha256: str
    header: Mapping[str, Any]
    receipts: tuple[Mapping[str, Any], ...]
    footer: Mapping[str, Any] | None


O1C0161_IDENTITY = TraceIdentity(
    label="O1C-0161",
    native_pid=82_070,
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

O1C0162_IDENTITY = TraceIdentity(
    label="O1C-0162",
    native_pid=33_637,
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

O1C0166_IDENTITY = TraceIdentity(
    label="O1C-0166",
    native_pid=42_472,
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


def git_blob_oid(payload: bytes) -> str:
    header = f"blob {len(payload)}\0".encode("ascii")
    return hashlib.sha1(header + payload, usedforsecurity=False).hexdigest()


def fraction_document(value: Fraction) -> dict[str, object]:
    decimal = float(value)
    return {
        "fraction": f"{value.numerator}/{value.denominator}",
        "decimal": decimal,
        "binary64": decimal.hex(),
    }


def strict_object(raw: bytes, label: str) -> Mapping[str, Any]:
    def reject_constant(value: str) -> None:
        raise ValueError(f"non-finite number {value}")

    def pairs(values: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in values:
            if key in result:
                raise ValueError(f"duplicate key {key!r}")
            result[key] = value
        return result

    try:
        value = json.loads(
            raw,
            object_pairs_hook=pairs,
            parse_constant=reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise AnalysisError(f"{label} is not strict JSON: {exc}") from exc
    if not isinstance(value, Mapping):
        raise AnalysisError(f"{label} is not a JSON object")
    return cast(Mapping[str, Any], value)


def integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise AnalysisError(f"{label} is not an integer >= {minimum}")
    return value


def sealed_bytes(path: Path, expected_sha256: str, label: str) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise AnalysisError(f"{label} is absent, a symlink, or not a file")
    raw = path.read_bytes()
    actual = sha256_bytes(raw)
    if actual != expected_sha256:
        raise AnalysisError(f"{label} SHA-256 {actual} != {expected_sha256}")
    return raw


def bounded_prefix(
    path: Path,
    *,
    byte_count: int,
    line_count: int,
    expected_sha256: str,
) -> bytes:
    """Read exactly the frozen prefix; never request a byte beyond it."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise AnalysisError(f"cannot open bounded source {path}: {exc}") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise AnalysisError(f"bounded source {path} is not a regular file")
        if metadata.st_size < byte_count:
            raise AnalysisError(
                f"bounded source {path} is shorter than {byte_count} bytes"
            )
        raw = os.pread(descriptor, byte_count, 0)
    finally:
        os.close(descriptor)
    if len(raw) != byte_count:
        raise AnalysisError(f"bounded source returned {len(raw)} bytes")
    if not raw.endswith(b"\n") or len(raw.splitlines()) != line_count:
        raise AnalysisError("bounded source line boundary differs")
    actual = sha256_bytes(raw)
    if actual != expected_sha256:
        raise AnalysisError(f"bounded source SHA-256 {actual} != {expected_sha256}")
    return raw


def parse_jsonl(raw: bytes, label: str) -> tuple[Mapping[str, Any], ...]:
    if not raw or not raw.endswith(b"\n"):
        raise AnalysisError(f"{label} is empty or not newline terminated")
    return tuple(
        strict_object(line, f"{label} line {index}")
        for index, line in enumerate(raw.splitlines(), 1)
    )


def validate_header(header: Mapping[str, Any], identity: TraceIdentity) -> None:
    expected: dict[str, object] = {
        "schema": LIVE_HEADER_SCHEMA,
        "cadical_version": "3.0.0",
        "native_pid": identity.native_pid,
        "key_variables": 256,
        "conflict_limit_per_query": 4096,
        "query_limit": 512,
        "seed": 0,
        "candidate_hex": CANDIDATE_HEX,
        "initial_mask_hex": identity.initial_mask_hex,
        "initial_width": identity.initial_width,
        "active_generation": 0,
        "initial_selector_generation": INITIAL_SELECTOR_GENERATION,
        "initial_selector_order_sha256": SELECTOR_ORDER_SHA256,
        "injected_clause_sha256": identity.injected_clause_sha256,
        "target_or_reveal_consumed": False,
        "scientific_timeout": None,
    }
    for key, wanted in expected.items():
        if header.get(key) != wanted:
            raise AnalysisError(f"{identity.label} header {key} differs")


def validate_receipts(
    receipts: Sequence[Mapping[str, Any]],
    identity: TraceIdentity,
    expected_statuses: Sequence[int],
) -> None:
    if len(receipts) != len(expected_statuses):
        raise AnalysisError(f"{identity.label} receipt count differs")
    cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
    for sequence, (receipt, status_value) in enumerate(
        zip(receipts, expected_statuses, strict=True)
    ):
        expected_generation = INITIAL_SELECTOR_GENERATION + sequence
        fixed: dict[str, object] = {
            "schema": LIVE_RECEIPT_SCHEMA,
            "native_pid": identity.native_pid,
            "command_sequence": sequence,
            "command_id": f"{identity.command_prefix}{sequence:03d}",
            "previous_receipt_sequence": None if sequence == 0 else sequence - 1,
            "policy_label": identity.policy_label,
            "context_label": identity.context_label,
            "phase": "motif",
            "attempted_count": sequence,
            "mask_attempt_ordinal": sequence,
            "retry_of_sequence": None if sequence == 0 else sequence - 1,
            "parent_id": None,
            "child_index": None,
            "depth": 0,
            "expected_selector_generation": expected_generation,
            "expected_selector_order_sha256": SELECTOR_ORDER_SHA256,
            "observed_selector_generation": expected_generation,
            "observed_selector_order_sha256": SELECTOR_ORDER_SHA256,
            "selector_reload_status": (
                "unchanged" if sequence == 0 else "metadata_advanced"
            ),
            "active_generation_before": 0,
            "active_mask_before_hex": identity.initial_mask_hex,
            "attempted_drop_mask_hex": identity.attempted_drop_mask_hex,
            "query_mask_hex": identity.query_mask_hex,
            "query_width": identity.query_width,
            "status": status_value,
            "key_model_hex": None,
            "public_verification_required": False,
        }
        for key, wanted in fixed.items():
            if receipt.get(key) != wanted:
                raise AnalysisError(
                    f"{identity.label} receipt {sequence} field {key} differs"
                )

        if status_value == 0:
            status_fields: dict[str, object] = {
                "active_generation_after": 0,
                "result_core_mask_hex": ZERO_MASK_HEX,
                "result_core_width": 0,
                "active_mask_after_hex": identity.initial_mask_hex,
                "active_width_after": identity.initial_width,
                "adopted_core": False,
            }
        elif status_value == 20:
            status_fields = {
                "active_generation_after": 1,
                "result_core_mask_hex": identity.query_mask_hex,
                "result_core_width": identity.query_width,
                "active_mask_after_hex": identity.query_mask_hex,
                "active_width_after": identity.query_width,
                "adopted_core": True,
            }
        else:
            raise AnalysisError(f"unsupported expected status {status_value}")
        for key, wanted in status_fields.items():
            if receipt.get(key) != wanted:
                raise AnalysisError(
                    f"{identity.label} receipt {sequence} status field {key} differs"
                )

        for stem in cumulative:
            delta = integer(
                receipt.get(f"delta_{stem}"),
                f"{identity.label} receipt {sequence} delta {stem}",
                1,
            )
            cumulative[stem] += delta
            if receipt.get(f"cumulative_{stem}") != cumulative[stem]:
                raise AnalysisError(
                    f"{identity.label} receipt {sequence} cumulative {stem} differs"
                )
        integer(
            receipt.get("wall_microseconds"),
            f"{identity.label} receipt {sequence} wall",
            1,
        )


def validate_footer(
    footer: Mapping[str, Any],
    identity: TraceIdentity,
    receipts: Sequence[Mapping[str, Any]],
    terminal_detail: str,
) -> None:
    statuses = [integer(row.get("status"), "footer status") for row in receipts]
    final = receipts[-1]
    expected: dict[str, object] = {
        "schema": LIVE_FOOTER_SCHEMA,
        "native_pid": identity.native_pid,
        "append_only": True,
        "explicit_terminal": True,
        "terminal_reason": "controller_stop",
        "terminal_detail": terminal_detail,
        "initial_width": identity.initial_width,
        "final_active_mask_hex": final.get("active_mask_after_hex"),
        "final_width": final.get("active_width_after"),
        "query_count": len(receipts),
        "next_sequence": len(receipts) + 1,
        "active_generation": final.get("active_generation_after"),
        "sat_count": statuses.count(10),
        "unsat_count": statuses.count(20),
        "unknown_count": statuses.count(0),
        "adopted_core_count": sum(bool(row.get("adopted_core")) for row in receipts),
        "total_conflicts": final.get("cumulative_conflicts"),
        "total_decisions": final.get("cumulative_decisions"),
        "total_propagations": final.get("cumulative_propagations"),
        "injected_clause_sha256": identity.injected_clause_sha256,
    }
    for key, wanted in expected.items():
        if footer.get(key) != wanted:
            raise AnalysisError(f"{identity.label} footer {key} differs")


def archived_trace(
    path: Path,
    expected_sha256: str,
    identity: TraceIdentity,
    expected_statuses: Sequence[int],
    terminal_detail: str,
) -> ValidatedTrace:
    raw = sealed_bytes(path, expected_sha256, f"{identity.label} LIVE")
    rows = parse_jsonl(raw, f"{identity.label} LIVE")
    if len(rows) != len(expected_statuses) + 2:
        raise AnalysisError(f"{identity.label} JSONL row count differs")
    header, receipt_rows, footer = rows[0], rows[1:-1], rows[-1]
    validate_header(header, identity)
    validate_receipts(receipt_rows, identity, expected_statuses)
    validate_footer(footer, identity, receipt_rows, terminal_detail)
    return ValidatedTrace(raw, expected_sha256, header, receipt_rows, footer)


def bounded_o1c0166_trace() -> ValidatedTrace:
    raw = bounded_prefix(
        O1C0166_LIVE,
        byte_count=O1C0166_PREFIX_BYTES,
        line_count=O1C0166_PREFIX_LINES,
        expected_sha256=O1C0166_PREFIX_SHA256,
    )
    rows = parse_jsonl(raw, "O1C-0166 bounded LIVE")
    if len(rows) != 1 + O1C0166_PREFIX_RECEIPTS:
        raise AnalysisError("O1C-0166 bounded row count differs")
    header, receipt_rows = rows[0], rows[1:]
    validate_header(header, O1C0166_IDENTITY)
    validate_receipts(
        receipt_rows,
        O1C0166_IDENTITY,
        [0] * O1C0166_PREFIX_RECEIPTS,
    )
    if receipt_rows[-1].get("command_sequence") != O1C0166_PREFIX_LAST_SEQUENCE:
        raise AnalysisError("O1C-0166 bounded last sequence differs")
    return ValidatedTrace(
        raw,
        O1C0166_PREFIX_SHA256,
        header,
        receipt_rows,
        None,
    )


def validate_result(
    path: Path,
    expected_sha256: str,
    *,
    live_sha256: str,
    attempt_id: str,
    schema: str,
    classification: str,
    status_value: int,
    attempt_index: int,
    attempt_count: int,
    graceful_stop_reason: str,
    new_exact_gain: bool,
) -> Mapping[str, Any]:
    raw = sealed_bytes(path, expected_sha256, f"{attempt_id} result")
    result = strict_object(raw, f"{attempt_id} result")
    terminal = result.get("terminal_outcome")
    artifacts = result.get("artifacts")
    claims = result.get("claim_boundary")
    if not all(isinstance(value, Mapping) for value in (terminal, artifacts, claims)):
        raise AnalysisError(f"{attempt_id} result nested object differs")
    terminal = cast(Mapping[str, Any], terminal)
    artifacts = cast(Mapping[str, Any], artifacts)
    claims = cast(Mapping[str, Any], claims)
    expected_top: dict[str, object] = {
        "schema": schema,
        "attempt_id": attempt_id,
        "classification": classification,
        "status": status_value,
    }
    for key, wanted in expected_top.items():
        if result.get(key) != wanted:
            raise AnalysisError(f"{attempt_id} result {key} differs")
    expected_terminal: dict[str, object] = {
        "classification": classification,
        "status": status_value,
        "attempt_index": attempt_index,
        "attempt_count": attempt_count,
        "graceful_stop_reason": graceful_stop_reason,
    }
    for key, wanted in expected_terminal.items():
        if terminal.get(key) != wanted:
            raise AnalysisError(f"{attempt_id} terminal {key} differs")
    if (
        artifacts.get("live_sha256") != live_sha256
        or claims.get("new_exact_gain_claimed") is not new_exact_gain
        or claims.get("key_recovery_claimed") is not False
        or claims.get("cross_query_transfer_claimed") is not False
        or claims.get("target_or_reveal_consumed") is not False
    ):
        raise AnalysisError(f"{attempt_id} result claim/source boundary differs")
    return result


def median_fraction(values: Sequence[Fraction]) -> Fraction:
    if not values:
        raise AnalysisError("cannot take the median of no values")
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def ratio(receipt: Mapping[str, Any], numerator: str, denominator: str) -> Fraction:
    return Fraction(
        integer(receipt.get(numerator), numerator, 1),
        integer(receipt.get(denominator), denominator, 1),
    )


def cumulative_efficiency(
    receipts: Sequence[Mapping[str, Any]], end_sequence: int
) -> Fraction:
    selected = receipts[: end_sequence + 1]
    baseline = receipts[:8]
    total_ratio = Fraction(
        sum(
            integer(row.get("delta_propagations"), "propagations", 1)
            for row in selected
        ),
        sum(integer(row.get("delta_decisions"), "decisions", 1) for row in selected),
    )
    baseline_ratio = Fraction(
        sum(
            integer(row.get("delta_propagations"), "propagations", 1)
            for row in baseline
        ),
        sum(integer(row.get("delta_decisions"), "decisions", 1) for row in baseline),
    )
    return total_ratio / baseline_ratio


def envelope(
    receipts: Sequence[Mapping[str, Any]], end_sequence: int
) -> dict[str, object]:
    if end_sequence < 8 or end_sequence >= len(receipts):
        raise AnalysisError(f"invalid envelope horizon {end_sequence}")
    baseline = receipts[:8]
    post_baseline = receipts[8 : end_sequence + 1]
    baseline_p = median_fraction(
        [ratio(row, "delta_propagations", "delta_conflicts") for row in baseline]
    )
    baseline_d = median_fraction(
        [ratio(row, "delta_decisions", "delta_conflicts") for row in baseline]
    )
    p_relative = [
        ratio(row, "delta_propagations", "delta_conflicts") / baseline_p
        for row in post_baseline
    ]
    d_relative = [
        ratio(row, "delta_decisions", "delta_conflicts") / baseline_d
        for row in post_baseline
    ]
    p_violation_indices = [
        index + 8 for index, value in enumerate(p_relative) if value <= 1
    ]
    d_violation_indices = [
        index + 8 for index, value in enumerate(d_relative) if value >= 1
    ]
    paired_dominant = [
        value_p > 1 and value_d < 1
        for value_p, value_d in zip(p_relative, d_relative, strict=True)
    ]
    lower_index = min(range(len(p_relative)), key=p_relative.__getitem__)
    upper_index = max(range(len(d_relative)), key=d_relative.__getitem__)
    lower = p_relative[lower_index]
    upper = d_relative[upper_index]
    paired_count = sum(paired_dominant)
    return {
        "end_sequence": end_sequence,
        "baseline": {
            "receipt_range": [0, 7],
            "BP_median_propagations_per_conflict": fraction_document(baseline_p),
            "BD_median_decisions_per_conflict": fraction_document(baseline_d),
        },
        "post_baseline_range": [8, end_sequence],
        "L_running_minimum_relative_P": fraction_document(lower),
        "L_first_sequence": lower_index + 8,
        "U_running_maximum_relative_D": fraction_document(upper),
        "U_first_sequence": upper_index + 8,
        "strict_envelope_pass": lower > 1 and upper < 1,
        "P_violation_indices": p_violation_indices,
        "D_violation_indices": d_violation_indices,
        "paired_dominant_count": paired_count,
        "paired_observation_count": len(paired_dominant),
        "paired_dominant_fraction": fraction_document(
            Fraction(paired_count, len(paired_dominant))
        ),
        "cumulative_efficiency_relative_to_baseline": fraction_document(
            cumulative_efficiency(receipts, end_sequence)
        ),
    }


def fraction_at(document: Mapping[str, Any], key: str) -> Fraction:
    value = document.get(key)
    if not isinstance(value, Mapping) or not isinstance(value.get("fraction"), str):
        raise AnalysisError(f"missing fraction document {key}")
    return Fraction(cast(str, value["fraction"]))


def assert_expected_analysis(
    positive_15: Mapping[str, Any],
    positive_final: Mapping[str, Any],
    negative_15: Mapping[str, Any],
    negative_final: Mapping[str, Any],
    candidate_15: Mapping[str, Any],
    candidate_final: Mapping[str, Any],
) -> None:
    expected: tuple[tuple[Mapping[str, Any], str, str, str, int, int], ...] = (
        (
            positive_15,
            "3189725274112/2636137491199",
            "6751232/7478887",
            "1/1",
            8,
            8,
        ),
        (
            positive_final,
            "3189725274112/2636137491199",
            "6751232/7478887",
            "1/1",
            98,
            98,
        ),
        (
            negative_15,
            "689019609572/913748820065",
            "82192547840/88148548733",
            "3/4",
            6,
            8,
        ),
        (
            negative_final,
            "689019609572/913748820065",
            "82192547840/88148548733",
            "14/15",
            112,
            120,
        ),
        (
            candidate_15,
            "1262524448768/1191070756951",
            "272911588671/262543267840",
            "3/4",
            6,
            8,
        ),
        (
            candidate_final,
            "629374996480/1191070756951",
            "272911588671/262543267840",
            "413/424",
            413,
            424,
        ),
    )
    for document, wanted_l, wanted_u, wanted_rate, count, observations in expected:
        if (
            fraction_at(document, "L_running_minimum_relative_P") != Fraction(wanted_l)
            or fraction_at(document, "U_running_maximum_relative_D")
            != Fraction(wanted_u)
            or fraction_at(document, "paired_dominant_fraction")
            != Fraction(wanted_rate)
            or document.get("paired_dominant_count") != count
            or document.get("paired_observation_count") != observations
        ):
            raise AnalysisError("baseline-dominance exact fixture differs")
    if (
        positive_final.get("P_violation_indices") != []
        or positive_final.get("D_violation_indices") != []
    ):
        raise AnalysisError("O1C-0161 dominance violations differ")
    if (
        negative_final.get("P_violation_indices")
        != [
            11,
            14,
            21,
            25,
            78,
            98,
            100,
            117,
        ]
        or negative_final.get("D_violation_indices") != []
    ):
        raise AnalysisError("O1C-0162 dominance violations differ")
    if candidate_final.get("P_violation_indices") != [
        67,
        68,
        110,
        125,
        148,
        247,
        267,
        296,
        352,
    ] or candidate_final.get("D_violation_indices") != [8, 10]:
        raise AnalysisError("O1C-0166 dominance violations differ")


def git_output(arguments: Sequence[str]) -> str:
    completed = subprocess.run(
        ["git", *arguments],
        cwd=ROOT,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if completed.returncode != 0:
        raise AnalysisError(
            f"git {' '.join(arguments)} failed: {completed.stderr.strip()}"
        )
    return completed.stdout.strip()


def verify_source_commit() -> None:
    if git_output(["cat-file", "-t", SOURCE_COMMIT]) != "commit":
        raise AnalysisError("O1C-0196 source pin is not a commit")
    if git_output(["show", "-s", "--format=%T", SOURCE_COMMIT]) != SOURCE_TREE:
        raise AnalysisError("O1C-0196 source tree pin differs")
    if git_output(["show", "-s", "--format=%s", SOURCE_COMMIT]) != SOURCE_SUBJECT:
        raise AnalysisError("O1C-0196 source subject pin differs")
    completed = subprocess.run(
        ["git", "merge-base", "--is-ancestor", SOURCE_COMMIT, "HEAD"],
        cwd=ROOT,
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if completed.returncode != 0:
        raise AnalysisError("O1C-0196 source commit is not an ancestor of HEAD")


def build_analysis() -> dict[str, object]:
    verify_source_commit()
    positive_trace = archived_trace(
        O1C0161_LIVE,
        O1C0161_LIVE_SHA256,
        O1C0161_IDENTITY,
        [0] * 106 + [20],
        "status20_exact_M240_core",
    )
    negative_trace = archived_trace(
        O1C0162_LIVE,
        O1C0162_LIVE_SHA256,
        O1C0162_IDENTITY,
        [0] * 128,
        "attempt_limit_128_status0",
    )
    candidate_trace = bounded_o1c0166_trace()

    validate_result(
        O1C0161_RESULT,
        O1C0161_RESULT_SHA256,
        live_sha256=O1C0161_LIVE_SHA256,
        attempt_id="O1C-0161",
        schema="o1c0161-resident-m240-compounding-result-v1",
        classification="RESIDENT_EXACT_M240_AFTER_STATUS0_RETRIES",
        status_value=20,
        attempt_index=106,
        attempt_count=107,
        graceful_stop_reason="status20_exact_M240_core",
        new_exact_gain=True,
    )
    validate_result(
        O1C0162_RESULT,
        O1C0162_RESULT_SHA256,
        live_sha256=O1C0162_LIVE_SHA256,
        attempt_id="O1C-0162",
        schema="o1c0162-resident-m238-compounding-result-v1",
        classification="RESIDENT_128_ATTEMPTS_STATUS0",
        status_value=0,
        attempt_index=127,
        attempt_count=128,
        graceful_stop_reason="attempt_limit_128_status0",
        new_exact_gain=False,
    )

    positive_status0 = positive_trace.receipts[:-1]
    negative_status0 = negative_trace.receipts
    candidate_status0 = candidate_trace.receipts
    positive_15 = envelope(positive_status0, 15)
    positive_final = envelope(positive_status0, 105)
    negative_15 = envelope(negative_status0, 15)
    negative_final = envelope(negative_status0, 127)
    candidate_15 = envelope(candidate_status0, 15)
    candidate_final = envelope(candidate_status0, 431)
    assert_expected_analysis(
        positive_15,
        positive_final,
        negative_15,
        negative_final,
        candidate_15,
        candidate_final,
    )

    positive_efficiency = fraction_at(
        positive_final, "cumulative_efficiency_relative_to_baseline"
    )
    negative_efficiency = fraction_at(
        negative_final, "cumulative_efficiency_relative_to_baseline"
    )
    candidate_efficiency = fraction_at(
        candidate_final, "cumulative_efficiency_relative_to_baseline"
    )
    if (
        positive_efficiency != Fraction(296_751_560_122_335, 93_532_400_875_172)
        or negative_efficiency != Fraction(6_763_440_711_615_784, 3_215_986_411_600_989)
        or candidate_efficiency != Fraction(2_588_239_792_215_369, 722_500_289_815_462)
        or candidate_efficiency <= positive_efficiency
    ):
        raise AnalysisError("cumulative-efficiency negative control differs")

    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "classification": CLASSIFICATION,
        "source_commit": {
            "commit": SOURCE_COMMIT,
            "tree": SOURCE_TREE,
            "subject": SOURCE_SUBJECT,
        },
        "formula": {
            "baseline_range": [0, 7],
            "post_baseline_start": 8,
            "BP": "exact median8(delta_propagations / delta_conflicts)",
            "BD": "exact median8(delta_decisions / delta_conflicts)",
            "L_t": "running min over i=8..t of (P_i/C_i)/BP",
            "U_t": "running max over i=8..t of (D_i/C_i)/BD",
            "strict_pass": "L_t > 1 and U_t < 1",
            "monotonicity": {
                "L_t": "nonincreasing by construction",
                "U_t": "nondecreasing by construction",
            },
            "difference_from_O1C0169": (
                "joint per-receipt worst-case envelope; separate window medians "
                "cannot preserve sparse paired violations"
            ),
        },
        "sources": {
            "O1C-0161": {
                "role": "retrospective_discovery_positive",
                "live_path": str(O1C0161_LIVE.relative_to(ROOT)),
                "live_sha256": O1C0161_LIVE_SHA256,
                "result_path": str(O1C0161_RESULT.relative_to(ROOT)),
                "result_sha256": O1C0161_RESULT_SHA256,
                "endpoint": {
                    "preterminal_status0_range": [0, 105],
                    "terminal_sequence": 106,
                    "status": 20,
                    "classification": "RESIDENT_EXACT_M240_AFTER_STATUS0_RETRIES",
                },
                "horizon_15": positive_15,
                "preterminal_horizon_105": positive_final,
            },
            "O1C-0162": {
                "role": "retrospective_discovery_unknown_at_budget",
                "live_path": str(O1C0162_LIVE.relative_to(ROOT)),
                "live_sha256": O1C0162_LIVE_SHA256,
                "result_path": str(O1C0162_RESULT.relative_to(ROOT)),
                "result_sha256": O1C0162_RESULT_SHA256,
                "endpoint": {
                    "status0_range": [0, 127],
                    "natural_budget_sequence": 127,
                    "status": 0,
                    "classification": "RESIDENT_128_ATTEMPTS_STATUS0",
                },
                "horizon_15": negative_15,
                "budget_horizon_127": negative_final,
            },
            "O1C-0166": {
                "role": "open_locked_endpoint_validation_candidate",
                "live_path": str(O1C0166_LIVE.relative_to(ROOT)),
                "bounded_prefix": {
                    "bytes": O1C0166_PREFIX_BYTES,
                    "lines": O1C0166_PREFIX_LINES,
                    "receipt_count": O1C0166_PREFIX_RECEIPTS,
                    "last_sequence": O1C0166_PREFIX_LAST_SEQUENCE,
                    "sha256": O1C0166_PREFIX_SHA256,
                    "read_contract": (
                        "one exact os.pread of bytes 0..678003; no byte at or "
                        "after offset 678004 is requested"
                    ),
                },
                "observed_boundary": {
                    "status0_range": [0, 431],
                    "status": 0,
                    "terminal_present_within_prefix": False,
                },
                "horizon_15": candidate_15,
                "bounded_horizon_431": candidate_final,
            },
        },
        "cumulative_efficiency_negative_control": {
            "formula": (
                "((sum P / sum D) through horizon) / "
                "((sum P / sum D) over receipts 0..7)"
            ),
            "O1C0161_preterminal_105": fraction_document(positive_efficiency),
            "O1C0162_budget_127": fraction_document(negative_efficiency),
            "O1C0166_bounded_431": fraction_document(candidate_efficiency),
            "O1C0166_minus_O1C0161": fraction_document(
                candidate_efficiency - positive_efficiency
            ),
            "decision": "REJECT_AS_ENDPOINT_GATE",
            "reason": (
                "O1C-0166 exceeds the positive reference by r431 while its "
                "audited prefix still contains only status0 receipts"
            ),
        },
        "prospective_validation_contract": {
            "locked_before_O1C0166_endpoint": True,
            "no_action_on_live_O1C0166": True,
            "falsifier": (
                "any O1C-0166 status20 exact core or SAT result by its natural "
                "endpoint discards the envelope pilot filter"
            ),
            "first_endpoint_consistent_confirmation": (
                "natural r511 status0 completion with its authoritative graceful "
                "status0 footer/result"
            ),
            "future_pilot_only_after_confirmation": {
                "coordinate_order": (
                    "must be separately frozen before any pilot receipt exists"
                ),
                "pilot_query_limit": 16,
                "baseline_receipts": [0, 7],
                "evaluation_receipts": [8, 15],
                "eligibility": "only strict L15 > 1 and U15 < 1 may earn a long run",
                "multiple_passes": "consume the first pass in the frozen order",
                "failed_pilot_long_run_authorized": False,
            },
        },
        "claim_boundary": {
            "discovery_only": True,
            "routing_authorized": False,
            "process_action_authorized": False,
            "live_process_inspection_or_signal": False,
            "causal_or_endpoint_predictive_validity_claimed": False,
            "key_or_bit_recovery_claimed": False,
            "new_exact_clause_claimed": False,
            "scientific_solver_calls": 0,
        },
    }


def publication_status() -> dict[str, object]:
    if not PUBLICATION_PINS.exists():
        return {
            "publishable": False,
            "unresolved": [str(PUBLICATION_PINS.relative_to(ROOT))],
            "reason": "awaiting post-scaffold-commit publication pins",
        }
    try:
        pins = load_publication_pins()
    except AnalysisError as exc:
        return {
            "publishable": False,
            "unresolved": [str(PUBLICATION_PINS.relative_to(ROOT))],
            "reason": str(exc),
        }
    return {"publishable": True, "pins": pins}


def commit_file(commit: str, relative_path: str) -> tuple[str, str]:
    output = git_output(["ls-tree", commit, "--", relative_path])
    fields = output.split(maxsplit=3)
    if len(fields) != 4 or fields[0] != "100644" or fields[1] != "blob":
        raise AnalysisError(f"{relative_path} is not a committed mode-100644 blob")
    return fields[2], fields[3].split("\t")[-1]


def load_publication_pins() -> Mapping[str, Any]:
    if not PUBLICATION_PINS.is_file() or PUBLICATION_PINS.is_symlink():
        raise PendingPublicationPins(
            "publication pin manifest is absent, a symlink, or not a file"
        )
    pins = strict_object(PUBLICATION_PINS.read_bytes(), "publication pins")
    if (
        pins.get("schema") != PINS_SCHEMA
        or pins.get("source_commit") != SOURCE_COMMIT
        or pins.get("source_tree") != SOURCE_TREE
    ):
        raise AnalysisError("publication source pins differ")
    scaffold_commit = pins.get("scaffold_commit")
    scaffold_tree = pins.get("scaffold_tree")
    recorded_at = pins.get("recorded_at")
    files = pins.get("files")
    if (
        not isinstance(scaffold_commit, str)
        or len(scaffold_commit) != 40
        or not isinstance(scaffold_tree, str)
        or len(scaffold_tree) != 40
        or not isinstance(recorded_at, str)
        or not isinstance(files, Mapping)
    ):
        raise AnalysisError("publication pins have unresolved scalar fields")
    try:
        parsed_time = datetime.fromisoformat(recorded_at)
    except ValueError as exc:
        raise AnalysisError("publication recorded_at is not ISO-8601") from exc
    if parsed_time.tzinfo is None or parsed_time.utcoffset() is None:
        raise AnalysisError("publication recorded_at has no timezone")
    if git_output(["cat-file", "-t", scaffold_commit]) != "commit":
        raise AnalysisError("scaffold pin is not a commit")
    if git_output(["show", "-s", "--format=%T", scaffold_commit]) != scaffold_tree:
        raise AnalysisError("scaffold tree pin differs")
    ancestry = subprocess.run(
        ["git", "merge-base", "--is-ancestor", SOURCE_COMMIT, scaffold_commit],
        cwd=ROOT,
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if ancestry.returncode != 0:
        raise AnalysisError("scaffold commit does not descend from O1C-0196")

    for relative_path in SCAFFOLD_PATHS:
        entry = files.get(relative_path)
        if not isinstance(entry, Mapping):
            raise AnalysisError(f"publication pin missing {relative_path}")
        path = ROOT / relative_path
        if not path.is_file() or path.is_symlink():
            raise AnalysisError(f"current scaffold file invalid: {relative_path}")
        raw = path.read_bytes()
        blob_oid, committed_path = commit_file(scaffold_commit, relative_path)
        if committed_path != relative_path:
            raise AnalysisError(f"committed path differs for {relative_path}")
        if git_blob_oid(raw) != blob_oid:
            raise AnalysisError(
                f"current bytes differ from scaffold commit for {relative_path}"
            )
        expected: dict[str, object] = {
            "bytes": len(raw),
            "sha256": sha256_bytes(raw),
            "git_blob_oid": blob_oid,
        }
        for key, wanted in expected.items():
            if entry.get(key) != wanted:
                raise AnalysisError(f"{relative_path} publication {key} differs")
    return pins


def build_capsule(pins: Mapping[str, Any]) -> dict[str, object]:
    analysis = build_analysis()
    return {
        "schema": f"{SCHEMA}-capsule",
        "recorded_at": pins["recorded_at"],
        "publication_pins": pins,
        "scientific_payload": analysis,
        "scientific_payload_sha256": sha256_bytes(canonical(analysis)),
    }


def atomic_publish(path: Path, payload: bytes) -> None:
    if path.exists() or path.is_symlink():
        raise AnalysisError(f"refusing to replace {path}")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        dir=path.parent,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o444)
        try:
            os.link(temporary, path)
        except FileExistsError as exc:
            raise AnalysisError(
                f"refusing to replace publication destination {path}"
            ) from exc
        except OSError as exc:
            raise AnalysisError(
                f"atomic no-replace publication failed for {path}: {exc}"
            ) from exc
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def write_capsule() -> dict[str, object]:
    pins = load_publication_pins()
    capsule = build_capsule(pins)
    atomic_publish(RESULT, canonical(capsule) + b"\n")
    return capsule


def verify_capsule() -> Mapping[str, Any]:
    pins = load_publication_pins()
    if not RESULT.is_file() or RESULT.is_symlink():
        raise AnalysisError("immutable result is absent, a symlink, or not a file")
    mode = stat.S_IMODE(RESULT.stat().st_mode)
    if mode != 0o444:
        raise AnalysisError(f"immutable result mode {mode:o} != 444")
    raw = RESULT.read_bytes()
    expected = canonical(build_capsule(pins)) + b"\n"
    if raw != expected:
        raise AnalysisError("immutable result bytes differ from regeneration")
    return strict_object(raw, "immutable result")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--status", action="store_true")
    group.add_argument("--write", action="store_true")
    group.add_argument("--verify", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    try:
        if arguments.write:
            document: object = write_capsule()
        elif arguments.verify:
            document = verify_capsule()
        else:
            analysis = build_analysis()
            document = {
                "analysis": analysis,
                "analysis_sha256": sha256_bytes(canonical(analysis)),
                "publication": publication_status(),
            }
    except PendingPublicationPins as exc:
        print(f"PENDING_PUBLICATION_PINS: {exc}", file=sys.stderr)
        return 3
    except AnalysisError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(document, indent=2, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
