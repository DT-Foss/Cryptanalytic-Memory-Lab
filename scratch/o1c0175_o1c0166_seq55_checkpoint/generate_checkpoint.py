#!/usr/bin/env python3
"""Seal the paid O1C-0166 prefix through receipt 55 without controlling it."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import types
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
LIVE = (
    ROOT
    / "scratch/o1c0166_resident_m238_extended"
    / "O1C0166_RESIDENT_M238_EXTENDED_20260722_LIVE.jsonl"
)
O1C0174_DIR = ROOT / "scratch/o1c0174_o1c0166_seq39_checkpoint"
O1C0174_CAPSULE = O1C0174_DIR / "O1C0174_O1C0166_SEQ39_CHECKPOINT_20260723.json"
O1C0174_GENERATOR = O1C0174_DIR / "generate_checkpoint.py"
O1C0161_LIVE = (
    ROOT
    / "scratch/o1c0161_resident_m240_compounding"
    / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_LIVE.jsonl"
)
O1C0162_LIVE = (
    ROOT
    / "scratch/o1c0162_resident_m238_compounding"
    / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_LIVE.jsonl"
)
RESULT = HERE / "O1C0175_O1C0166_SEQ55_CHECKPOINT_20260723.json"

SCHEMA = "o1c0175-o1c0166-seq55-prefix-checkpoint-v1"
ATTEMPT_ID = "O1C-0175"
RECORDED_AT = "2026-07-23T02:21:30+02:00"
O1C0174_SOURCE_COMMIT = "4a6093c536b7f701679a6cf730533a097eb8ac38"
O1C0174_CAPSULE_SHA256 = (
    "91465e7665e291204a876c40317cf74c2f0be3fcbd7e08d91c244e20cc5f2793"
)
O1C0174_GENERATOR_SHA256 = (
    "22ea13204ff548f038a38a524f5acf2ca36a7a9b4efd897521655db1ff671022"
)
O1C0169_ANALYZER_SHA256 = (
    "55e7f80b2a5b009c0f0a10855e0d84029aea07b9b02f3bb06581780d0260f72b"
)
O1C0169_REFERENCE_SHA256 = (
    "0f4a282223ca1f0d19f22d31511b929479b4ca1a9329c42896d63a3d0235df12"
)
O1C0169_REFERENCE_PAYLOAD_SHA256 = (
    "ec96bd582354d7edabc454fdb795d83b8c724f93c76ab578da3a05ad050e20ae"
)

PREFIX_BYTES = 88_693
PREFIX_LINES = 57
PREFIX_SHA256 = "121ac63765852bf0ecd12e37bc4d878d22448807035eedb377a4163379f90b46"
THROUGH_39_BYTES = 63_703
THROUGH_39_SHA256 = "dd22003742a6ada4f316ab3c8cb2a2478ce32dd172c31ab9f063ff20de2913d9"
THROUGH_47_BYTES = 76_200
THROUGH_47_SHA256 = "6c23c1b3d4dee8b79c254efa9424a1fb60b61f155ef0335f2043d058a687b920"
BLOCK_40_47_BYTES = 12_497
BLOCK_40_47_SHA256 = "ee4dc3561485c1cc9cb0dfc85578dbc626dbfcaeff199aaaf5de5a255e6bc60f"
BLOCK_48_55_BYTES = 12_493
BLOCK_48_55_SHA256 = "32aec547951f4d3ff77fc1f342d55ccc78c935840d30b8f117f31fba89564523"


class CheckpointError(RuntimeError):
    """Fail-closed checkpoint error."""


class ImplementationDefect(CheckpointError):
    """Pinned arithmetic or implementation differs from the sealed contract."""


@dataclass(frozen=True)
class PrefixSnapshot:
    raw: bytes
    lines: tuple[bytes, ...]
    objects: tuple[dict[str, Any], ...]
    trace: Any


@dataclass(frozen=True)
class ReferenceSpec:
    label: str
    path: Path
    prefix_bytes: int
    prefix_sha256: str
    block40_bytes: int
    block40_sha256: str
    block48_bytes: int
    block48_sha256: str
    block40_values: tuple[float, float, float, float, bool]
    block48_values: tuple[float, float, float, float, bool]


O1C0161_SPEC = ReferenceSpec(
    "O1C-0161",
    O1C0161_LIVE,
    88_401,
    "fbb5f1d1f67517fe4dba2d8ad681a824252387c850c4992a8080267f98d67ae9",
    12_456,
    "72ffe08e35631f6c0a5871d959c9fd4f523e682b64a0ebc39d4d1f4ee6ee0ea9",
    12_456,
    "0349b0a71957e5f5da83340d1c8e632a55dfecf744b253abd64f91e508e2c4be",
    (
        1.6853249271931168,
        2.101944809624658,
        0.935853694904942,
        1.8821423918621638,
        True,
    ),
    (
        1.724419906752823,
        2.370142957250008,
        0.9686348540211157,
        2.0216631018376723,
        True,
    ),
)
O1C0162_SPEC = ReferenceSpec(
    "O1C-0162",
    O1C0162_LIVE,
    88_432,
    "23e0154d86534df6a51248e1b3c06026911654eda0951e6753556a72dd4b5163",
    12_464,
    "18cff9b2c9cce42b7208828ebe7c313d01e23d0a9348735a1743184c86886476",
    12_463,
    "4cbbbcca7a3c4390025592f537bba853e72779a0b2b9a446469629b76cad41fe",
    (
        1.2738436710106462,
        1.3645196920446039,
        1.0067657035109243,
        1.3095423810360298,
        False,
    ),
    (
        1.3451500494424018,
        1.4300402232327523,
        1.009334738658325,
        1.3741187693605204,
        False,
    ),
)


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_path(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def strict_json(payload: bytes, label: str) -> dict[str, Any]:
    def pairs(values: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in values:
            if key in result:
                raise CheckpointError(f"{label}: duplicate JSON key {key}")
            result[key] = value
        return result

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


def sealed_bytes(
    path: Path, expected_sha256: str, label: str, *, read_only: bool = True
) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise CheckpointError(f"{label}: absent, symlink, or non-file")
    if read_only and stat.S_IMODE(path.stat().st_mode) & 0o222:
        raise CheckpointError(f"{label}: immutable source has write bits")
    payload = path.read_bytes()
    if sha256_bytes(payload) != expected_sha256:
        raise CheckpointError(f"{label}: SHA-256 differs")
    return payload


_BASE: Any | None = None


def load_o1c0174() -> tuple[Mapping[str, Any], Any, Any]:
    global _BASE
    capsule_payload = sealed_bytes(
        O1C0174_CAPSULE, O1C0174_CAPSULE_SHA256, "O1C-0174 capsule"
    )
    capsule = strict_json(capsule_payload, "O1C-0174 capsule")
    source = sealed_bytes(
        O1C0174_GENERATOR,
        O1C0174_GENERATOR_SHA256,
        "O1C-0174 generator",
        read_only=False,
    )
    source_info = mapping(capsule.get("source"), "O1C-0174 source")
    source_hashes = mapping(
        source_info.get("source_prefix_hashes"), "O1C-0174 source hashes"
    )
    through39 = mapping(
        source_hashes.get("header_and_receipts_0_39"), "O1C-0174 through39"
    )
    generator = mapping(capsule.get("generator"), "O1C-0174 generator envelope")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0174 claims")
    if (
        capsule.get("schema") != "o1c0174-o1c0166-seq39-prefix-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0174"
        or capsule.get("classification") != "IMMUTABLE_ZERO_SCIENCE_PREFIX_CHECKPOINT"
        or through39.get("bytes") != THROUGH_39_BYTES
        or through39.get("line_count") != 41
        or through39.get("sha256") != THROUGH_39_SHA256
        or generator.get("sha256") != O1C0174_GENERATOR_SHA256
        or claims.get("scientific_calls") != 0
        or claims.get("solver_calls") != 0
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0174 pinned contract differs")
    if _BASE is None:
        name = "_o1c0174_pinned_22ea1320"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0174_GENERATOR)
        sys.modules[name] = module
        try:
            exec(compile(source, str(O1C0174_GENERATOR), "exec"), module.__dict__)
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _BASE = module
    analyzer = _BASE.load_pinned_o1c0169_module()
    if sha256_path(_BASE.O1C0169_ANALYZER) != O1C0169_ANALYZER_SHA256:
        raise CheckpointError("O1C-0169 analyzer identity differs")
    reference = mapping(
        capsule.get("sealed_o1c0169_identities"), "O1C-0174 O1C-0169 pins"
    )
    if (
        reference.get("reference_capsule_sha256") != O1C0169_REFERENCE_SHA256
        or reference.get("reference_scientific_payload_sha256")
        != O1C0169_REFERENCE_PAYLOAD_SHA256
    ):
        raise CheckpointError("O1C-0169 reference pins differ")
    return capsule, _BASE, analyzer


def pread_exact(path: Path, size: int, label: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise CheckpointError(f"{label}: cannot open read-only") from error
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise CheckpointError(f"{label}: not a regular file")
        return os.pread(descriptor, size, 0)
    finally:
        os.close(descriptor)


def parse_trace(
    path: Path,
    raw: bytes,
    expected_sha256: str,
    receipt_count: int,
    identity: Any,
    analyzer: Any,
    label: str,
) -> PrefixSnapshot:
    if len(raw) == 0 or sha256_bytes(raw) != expected_sha256 or not raw.endswith(b"\n"):
        raise CheckpointError(f"{label}: exact prefix identity differs")
    lines = tuple(raw.splitlines(keepends=True))
    if len(lines) != receipt_count + 1 or any(
        not line.endswith(b"\n") for line in lines
    ):
        raise CheckpointError(f"{label}: JSONL framing differs")
    objects = tuple(
        strict_json(line, f"{label} line {index}") for index, line in enumerate(lines)
    )
    snapshot = analyzer.JsonlSnapshot(path, raw, lines, objects, sha256_bytes(raw))
    try:
        trace = analyzer.validate_trace(
            snapshot,
            identity,
            require_footer=False,
            expected_statuses=[0] * receipt_count,
        )
    except analyzer.AnalysisError as error:
        raise CheckpointError(f"{label}: pinned validation failed: {error}") from error
    return PrefixSnapshot(raw, lines, objects, trace)


def block_bytes(snapshot: PrefixSnapshot, start: int) -> bytes:
    return b"".join(snapshot.trace.receipt_lines[start : start + 8])


def prefix_document(payload: bytes, line_count: int) -> dict[str, object]:
    return {
        "line_count": line_count,
        "bytes": len(payload),
        "sha256": sha256_bytes(payload),
    }


def score_values(score: Any) -> tuple[float, float, float, float, bool]:
    return (float(score.rp), float(score.rd), float(score.rw), score.k, score.qualifies)


def validate_candidate_score(score: Any, start: int) -> None:
    if start == 40:
        medians = (
            Fraction(873283946909, 8390656),
            Fraction(18153, 8192),
            Fraction(2273718896019155, 7947886674823386),
        )
        relatives = (
            Fraction(1746567893818, 1191070756951),
            Fraction(525086535680, 305003020941),
            Fraction(473271821110582637315218573060, 789451284775686641828083927913),
            Fraction(917099284694807708426240, 363280179024538574310891),
        )
        floats = (
            1.4663846657515183,
            1.7215781471934113,
            0.5994946493057609,
            1.588866198248716,
        )
        k_hex = "0x1.96bfef6732b5ep+0"
    elif start == 48:
        medians = (
            Fraction(1732471884313, 16781312),
            Fraction(36334343, 16785408),
            Fraction(47036875742742825, 204024084493753766),
        )
        relatives = (
            Fraction(1732471884313, 1191070756951),
            Fraction(358634103869440, 203494085071457),
            Fraction(
                381836069253201688537016999294100, 790350467555187693971118857972417
            ),
            Fraction(621323501709592881336094720, 242375853941111477914447607),
        )
        floats = (
            1.4545499284592653,
            1.7623809740882912,
            0.48312246899068134,
            1.6010843574834195,
        )
        k_hex = "0x1.99e0aa1987492p+0"
    else:
        raise ImplementationDefect("unexpected candidate block")
    observed_medians = (
        score.propagations_per_conflict,
        score.decisions_per_conflict,
        score.wall_us_per_propagation,
    )
    observed_relatives = (score.rp, score.rd, score.rw, score.score_squared)
    if (
        observed_medians != medians
        or observed_relatives != relatives
        or (float(score.rp), float(score.rd), float(score.rw), score.k) != floats
        or score.k.hex() != k_hex
        or score.qualifies
        or score.structural_green
        or score.routing_state != "NOT_GREEN"
    ):
        raise ImplementationDefect(f"candidate block {start} exact score differs")
    thresholds = mapping(score.document().get("thresholds"), "candidate thresholds")
    if thresholds != {
        "K_at_least_1_75": False,
        "RP_at_least_1_5": False,
        "RD_at_least_2": False,
        "RW_at_most_1_25": True,
    }:
        raise ImplementationDefect(f"candidate block {start} guards differ")


def read_candidate(analyzer: Any, path: Path = LIVE) -> PrefixSnapshot:
    raw = pread_exact(path, PREFIX_BYTES, "O1C-0166 prefix")
    snapshot = parse_trace(
        path,
        raw,
        PREFIX_SHA256,
        56,
        analyzer.O1C0166_IDENTITY,
        analyzer,
        "O1C-0166 prefix",
    )
    if (
        len(b"".join(snapshot.lines[:41])) != THROUGH_39_BYTES
        or sha256_bytes(b"".join(snapshot.lines[:41])) != THROUGH_39_SHA256
        or len(b"".join(snapshot.lines[:49])) != THROUGH_47_BYTES
        or sha256_bytes(b"".join(snapshot.lines[:49])) != THROUGH_47_SHA256
        or len(block_bytes(snapshot, 40)) != BLOCK_40_47_BYTES
        or sha256_bytes(block_bytes(snapshot, 40)) != BLOCK_40_47_SHA256
        or len(block_bytes(snapshot, 48)) != BLOCK_48_55_BYTES
        or sha256_bytes(block_bytes(snapshot, 48)) != BLOCK_48_55_SHA256
    ):
        raise CheckpointError("O1C-0166 nested prefix or block identity differs")
    return snapshot


def score_candidate(
    snapshot: PrefixSnapshot, capsule: Mapping[str, Any], analyzer: Any
) -> tuple[Any, ...]:
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    scores = tuple(
        analyzer.window_score(snapshot.trace.receipts, start, baseline)
        for start in (0, 8, 16, 24, 32, 40, 48)
    )
    old_windows = mapping(capsule.get("windows"), "O1C-0174 windows")
    for key, score in zip(
        (
            "baseline_0_7",
            "first_block_8_15",
            "second_block_16_23",
            "third_block_24_31",
            "fourth_block_32_39",
        ),
        scores[:5],
        strict=True,
    ):
        if old_windows.get(key) != score.document():
            raise ImplementationDefect(f"committed O1C-0174 window {key} differs")
    validate_candidate_score(scores[5], 40)
    validate_candidate_score(scores[6], 48)
    path = tuple(score.k for score in scores[1:])
    expected = (
        0.8990342510485012,
        1.244822190748582,
        1.3221992675878858,
        1.474080827214843,
        1.588866198248716,
        1.6010843574834195,
    )
    if path != expected or not all(
        left < right for left, right in zip(path, path[1:], strict=False)
    ):
        raise ImplementationDefect("six-block K trajectory is not exact monotone")
    return scores


def read_reference(
    spec: ReferenceSpec, analyzer: Any
) -> tuple[PrefixSnapshot, Any, Any]:
    raw = pread_exact(spec.path, spec.prefix_bytes, f"{spec.label} prefix")
    identity = (
        analyzer.O1C0161_IDENTITY
        if spec.label == "O1C-0161"
        else analyzer.O1C0162_IDENTITY
    )
    snapshot = parse_trace(
        spec.path,
        raw,
        spec.prefix_sha256,
        56,
        identity,
        analyzer,
        f"{spec.label} prefix",
    )
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    score40 = analyzer.window_score(snapshot.trace.receipts, 40, baseline)
    score48 = analyzer.window_score(snapshot.trace.receipts, 48, baseline)
    if (
        len(block_bytes(snapshot, 40)) != spec.block40_bytes
        or sha256_bytes(block_bytes(snapshot, 40)) != spec.block40_sha256
        or len(block_bytes(snapshot, 48)) != spec.block48_bytes
        or sha256_bytes(block_bytes(snapshot, 48)) != spec.block48_sha256
        or score_values(score40) != spec.block40_values
        or score_values(score48) != spec.block48_values
    ):
        raise ImplementationDefect(f"{spec.label} same-horizon reference differs")
    return snapshot, score40, score48


def metric_document(score: Any) -> dict[str, float | bool]:
    return {
        "RP": float(score.rp),
        "RD": float(score.rd),
        "RW": float(score.rw),
        "K": score.k,
        "qualifies": score.qualifies,
    }


def reference_source_document(
    spec: ReferenceSpec, snapshot: PrefixSnapshot
) -> dict[str, object]:
    return {
        "path": str(spec.path.relative_to(ROOT)),
        "header_and_receipts_0_55": prefix_document(snapshot.raw, 57),
        "block_40_47": prefix_document(block_bytes(snapshot, 40), 8),
        "block_48_55": prefix_document(block_bytes(snapshot, 48), 8),
        "later_rows_read": False,
    }


def build_comparator(
    candidate40: Any, candidate48: Any, analyzer: Any
) -> dict[str, object]:
    positive_snapshot, positive40, positive48 = read_reference(O1C0161_SPEC, analyzer)
    negative_snapshot, negative40, negative48 = read_reference(O1C0162_SPEC, analyzer)
    for candidate, negative, positive in (
        (candidate40, negative40, positive40),
        (candidate48, negative48, positive48),
    ):
        if not (
            negative.k < candidate.k < positive.k
            and negative.rp < candidate.rp < positive.rp
            and negative.rd < candidate.rd < positive.rd
        ):
            raise ImplementationDefect("same-horizon descriptive ordering differs")
    return {
        "horizons": ["40..47", "48..55"],
        "sources": {
            "successful_O1C0161": reference_source_document(
                O1C0161_SPEC, positive_snapshot
            ),
            "terminal_negative_O1C0162": reference_source_document(
                O1C0162_SPEC, negative_snapshot
            ),
        },
        "metrics": {
            "40..47": {
                "successful_O1C0161": metric_document(positive40),
                "live_O1C0166": metric_document(candidate40),
                "terminal_negative_O1C0162": metric_document(negative40),
            },
            "48..55": {
                "successful_O1C0161": metric_document(positive48),
                "live_O1C0166": metric_document(candidate48),
                "terminal_negative_O1C0162": metric_document(negative48),
            },
        },
        "descriptive_ordering": {
            "O1C0162_lt_O1C0166_lt_O1C0161_on_K_RP_RD_at_both_horizons": True,
            "O1C0166_RW_lower_than_both_references_at_both_horizons": True,
            "RW_is_load_sensitive_and_not_a_causal_rank": True,
        },
        "claim_boundary": {
            "descriptive_only": True,
            "prediction_claimed": False,
            "causal_guarantee_claimed": False,
            "routing_action_authorized": False,
        },
    }


def build_capsule() -> dict[str, object]:
    previous, base, analyzer = load_o1c0174()
    snapshot = read_candidate(analyzer)
    scores = score_candidate(snapshot, previous, analyzer)
    baseline, first, second, third, fourth, fifth, sixth = scores
    comparator = build_comparator(fifth, sixth, analyzer)
    formula = mapping(previous.get("formula"), "O1C-0174 formula")
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": RECORDED_AT,
        "classification": "IMMUTABLE_ZERO_SCIENCE_PREFIX_CHECKPOINT",
        "mode": "descriptive_checkpoint",
        "candidate": "O1C-0166",
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": "single os.pread of exactly 88,693 pinned bytes at offset zero",
            "source_prefix_hashes": {
                "header_and_receipts_0_39_preserved": prefix_document(
                    b"".join(snapshot.lines[:41]), 41
                ),
                "header_and_receipts_0_47": prefix_document(
                    b"".join(snapshot.lines[:49]), 49
                ),
                "header_and_receipts_0_55": prefix_document(snapshot.raw, 57),
                "block_40_47": prefix_document(block_bytes(snapshot, 40), 8),
                "block_48_55": prefix_document(block_bytes(snapshot, 48), 8),
                "receipt_55_boundary_line": prefix_document(snapshot.lines[-1], 1),
            },
            "full_live_file_size_or_sha256_recorded": False,
            "bytes_after_receipt55_read_hashed_or_interpreted": False,
            "later_appends_permitted": True,
            "prefix_mutation_or_truncation_permitted": False,
        },
        "pinned_shared_implementation": {
            "o1c0174_capsule_path": str(O1C0174_CAPSULE.relative_to(ROOT)),
            "o1c0174_capsule_sha256": O1C0174_CAPSULE_SHA256,
            "o1c0174_generator_path": str(O1C0174_GENERATOR.relative_to(ROOT)),
            "o1c0174_generator_sha256": O1C0174_GENERATOR_SHA256,
            "o1c0174_source_commit": O1C0174_SOURCE_COMMIT,
            "load_method": "SHA-verified source compiled and executed in memory",
            "shared_protocol_and_score_logic_reused": True,
        },
        "sealed_o1c0169_identities": {
            "analyzer_sha256": O1C0169_ANALYZER_SHA256,
            "reference_capsule_sha256": O1C0169_REFERENCE_SHA256,
            "reference_scientific_payload_sha256": O1C0169_REFERENCE_PAYLOAD_SHA256,
        },
        "receipt_boundary": {
            "validated_status0_receipts": 56,
            "first_command_sequence": 0,
            "last_command_sequence": 55,
            "contiguous": True,
            "status_trajectory": "56 x status0",
            "selector_generation_at_sequence55": snapshot.trace.receipts[-1][
                "observed_selector_generation"
            ],
            "terminal_state_after_sequence55_inspected": False,
        },
        "formula": dict(formula),
        "windows": {
            "baseline_0_7": baseline.document(),
            "block_8_15": first.document(),
            "block_16_23": second.document(),
            "block_24_31": third.document(),
            "block_32_39": fourth.document(),
            "block_40_47": fifth.document(),
            "block_48_55": sixth.document(),
        },
        "trajectory": {
            "disjoint_post_baseline_ranges": [
                "8-15",
                "16-23",
                "24-31",
                "32-39",
                "40-47",
                "48-55",
            ],
            "disjoint_K": [first.k, second.k, third.k, fourth.k, fifth.k, sixth.k],
            "strictly_monotone_increasing": True,
            "latest_two_blocks_green": [False, False],
            "adjacent_double_green_triggered": False,
            "interpretation": "absolute K and RD continue rising, but both new blocks remain below RP, RD, and K gates",
        },
        "sequence55_checkpoint": {
            "decision": "NOT_GREEN",
            "routing_interpretation": "DESCRIPTIVE_NOT_GREEN_YET_INCONCLUSIVE",
            "block40_47_qualifies": False,
            "block48_55_qualifies": False,
            "productive_evidence_thresholds_passed_by_latest_block": [],
            "productive_evidence_thresholds_failed_by_latest_block": [
                "K_at_least_1_75",
                "RP_at_least_1_5",
                "RD_at_least_2",
            ],
            "load_sensitive_cost_guard_RW_at_most_1_25": True,
            "next_descriptive_disjoint_block_ends_at_sequence": 63,
            "next_possible_adjacent_double_green_ends_at_sequence": 71,
            "negative_routing_gate_authorized": False,
            "stop_authorized": False,
            "switch_authorized": False,
            "causal_claim_authorized": False,
            "predictive_claim_authorized": False,
        },
        "same_horizon_comparator": comparator,
        "claim_boundary": {
            "scientific_calls": 0,
            "solver_calls": 0,
            "full_round_calls": 0,
            "process_inspection_or_signals": 0,
            "commands_or_ACKs_read_or_written": 0,
            "selector_artifacts_read_or_written": 0,
            "live_files_read": [str(LIVE.relative_to(ROOT))],
            "live_bytes_read": PREFIX_BYTES,
            "live_bytes_beyond_receipt55_read": 0,
            "archived_reference_prefix_files_read": [
                str(O1C0161_LIVE.relative_to(ROOT)),
                str(O1C0162_LIVE.relative_to(ROOT)),
            ],
            "archived_reference_prefix_bytes_read": O1C0161_SPEC.prefix_bytes
            + O1C0162_SPEC.prefix_bytes,
            "archived_reference_bytes_beyond_receipt55_read": 0,
            "predictive_validity_claimed": False,
            "causal_proof_claimed": False,
            "scientific_result_claimed": False,
            "key_or_bit_recovery_claimed": False,
            "negative_routing_claimed": False,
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
        raise CheckpointError("immutable checkpoint missing or not regular")
    if stat.S_IMODE(RESULT.stat().st_mode) != 0o444:
        raise CheckpointError("immutable checkpoint mode is not exactly 0444")
    expected = result_bytes(value)
    actual = RESULT.read_bytes()
    if actual != expected:
        raise CheckpointError("immutable checkpoint differs from regeneration")
    return sha256_bytes(actual)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument(
        "--write", action="store_true", help="atomically create capsule"
    )
    action.add_argument("--verify", action="store_true", help="verify sealed capsule")
    arguments = parser.parse_args(argv)
    try:
        capsule = build_capsule()
        payload = result_bytes(capsule)
        if arguments.write:
            atomic_create(RESULT, payload)
            print(f"SEALED {ATTEMPT_ID} {sha256_bytes(payload)}")
        elif arguments.verify:
            print(f"SEALED {ATTEMPT_ID} {verify_result(capsule)}")
        else:
            sys.stdout.buffer.write(payload)
    except CheckpointError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
