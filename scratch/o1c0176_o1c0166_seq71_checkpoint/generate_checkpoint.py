#!/usr/bin/env python3
"""Seal O1C-0166 receipts 0..71 and the r63/r71 mechanism transition."""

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
O1C0175_DIR = ROOT / "scratch/o1c0175_o1c0166_seq55_checkpoint"
O1C0175_CAPSULE = O1C0175_DIR / "O1C0175_O1C0166_SEQ55_CHECKPOINT_20260723.json"
O1C0175_GENERATOR = O1C0175_DIR / "generate_checkpoint.py"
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
RESULT = HERE / "O1C0176_O1C0166_SEQ71_CHECKPOINT_20260723.json"

SCHEMA = "o1c0176-o1c0166-seq71-prefix-checkpoint-v1"
ATTEMPT_ID = "O1C-0176"
RECORDED_AT = "2026-07-23T02:39:00+02:00"
O1C0175_SOURCE_COMMIT = "21069f70371145987b3f1e7551ec55a2c6207e61"
O1C0175_CAPSULE_SHA256 = (
    "136b118e5a5393389c3b3236bf1e6288ad091103b7b764ea509ca553d0fb0975"
)
O1C0175_GENERATOR_SHA256 = (
    "818d01f74f126e98e268d24c4818d183b94582a1fdc7bd7bac6669ea30b9b3f0"
)

PREFIX_BYTES = 113_671
PREFIX_LINES = 73
PREFIX_SHA256 = "069d2938e7e0d7150ddefc55736a7fe85ab65fa823a6170537b7b1ec8591c66c"
THROUGH_55_BYTES = 88_693
THROUGH_55_SHA256 = "121ac63765852bf0ecd12e37bc4d878d22448807035eedb377a4163379f90b46"
THROUGH_63_BYTES = 101_182
THROUGH_63_SHA256 = "47b517a3fd38a263f6e41cd29473360264a1bd27760bcac7f2bb72ba136ff445"
BLOCK_56_63_BYTES = 12_489
BLOCK_56_63_SHA256 = "8659650b86a0ec8de634832f5d1ae82fb0e5fdbe3af399187570eee2e0f792d0"
BLOCK_64_71_BYTES = 12_489
BLOCK_64_71_SHA256 = "95904e2f92cc7584b145b1463839d3de9e321363200b8bbcda2f65440f5c0e0f"
PRIOR_K_MAXIMUM = 1.7499074456632


class CheckpointError(RuntimeError):
    """Fail-closed checkpoint error."""


class ImplementationDefect(CheckpointError):
    """Pinned arithmetic or implementation differs."""


@dataclass(frozen=True)
class ReferenceSpec:
    label: str
    path: Path
    prefix_bytes: int
    prefix_sha256: str
    through63_bytes: int
    through63_sha256: str
    block56_bytes: int
    block56_sha256: str
    block64_bytes: int
    block64_sha256: str
    values56: tuple[float, float, float, float, bool]
    values64: tuple[float, float, float, float, bool]


O1C0161_SPEC = ReferenceSpec(
    "O1C-0161",
    O1C0161_LIVE,
    113_313,
    "1cff787d604e600f4fe484cb4241fdf2114f2730b95d78e4ce28cef86b1d99f5",
    100_857,
    "7a9b454c400cb4f22479861e8d9cbef44c7dfcd0d3e835402439c66039a943be",
    12_456,
    "5dde48e1defcced8eb9996d79ed2c0b62ca6fa9b3866f529517fdee02f616d2e",
    12_456,
    "4d10f425349aca12b29e800b904527ddbe86926b226816d99b1832d2c7be1c3e",
    (
        1.695490467281017,
        2.4404471642874204,
        1.020281143154181,
        1.9937124500132841,
        True,
    ),
    (
        1.759726358819808,
        2.7327869321189624,
        0.947791558751224,
        2.1929334685503012,
        True,
    ),
)
O1C0162_SPEC = ReferenceSpec(
    "O1C-0162",
    O1C0162_LIVE,
    113_356,
    "95c5f991599195a9231a91411aadb2f41f40eec29d22138631936de054b07623",
    100_893,
    "2ad91df8656b699627f39a3dc37b5ce6eb9f9a6b6e5c086c31702b3b363f9c4b",
    12_461,
    "f472d41f03433e93a6f313e3f1c2a0b066ba7ee4637a4ac600e9bac4aabc02a7",
    12_463,
    "f79b8628f7bccf6100c2a46516a07a76e7c5212fd340c8c8c4a13fc4b16bd6dc",
    (
        1.3505359948719549,
        1.4933713280665442,
        1.0026803327622846,
        1.416362728324635,
        False,
    ),
    (
        1.454055618960456,
        1.4646897470601554,
        1.0684715908339384,
        1.3658416465427559,
        False,
    ),
)


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_path(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def strict_json(payload: bytes, label: str) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise CheckpointError(f"{label}: duplicate key {key}")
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


def pinned_bytes(
    path: Path, expected_sha256: str, label: str, *, read_only: bool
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


def load_o1c0175() -> tuple[Mapping[str, Any], Any, Any]:
    global _BASE
    capsule = strict_json(
        pinned_bytes(
            O1C0175_CAPSULE,
            O1C0175_CAPSULE_SHA256,
            "O1C-0175 capsule",
            read_only=True,
        ),
        "O1C-0175 capsule",
    )
    source = pinned_bytes(
        O1C0175_GENERATOR,
        O1C0175_GENERATOR_SHA256,
        "O1C-0175 generator",
        read_only=False,
    )
    source_info = mapping(capsule.get("source"), "O1C-0175 source")
    hashes = mapping(source_info.get("source_prefix_hashes"), "O1C-0175 hashes")
    through55 = mapping(hashes.get("header_and_receipts_0_55"), "through55")
    generator = mapping(capsule.get("generator"), "O1C-0175 generator envelope")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0175 claims")
    if (
        capsule.get("schema") != "o1c0175-o1c0166-seq55-prefix-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0175"
        or through55.get("bytes") != THROUGH_55_BYTES
        or through55.get("line_count") != 57
        or through55.get("sha256") != THROUGH_55_SHA256
        or generator.get("sha256") != O1C0175_GENERATOR_SHA256
        or claims.get("scientific_calls") != 0
        or claims.get("solver_calls") != 0
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0175 pinned contract differs")
    if _BASE is None:
        name = "_o1c0175_pinned_818d01f7"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0175_GENERATOR)
        sys.modules[name] = module
        try:
            exec(compile(source, str(O1C0175_GENERATOR), "exec"), module.__dict__)
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _BASE = module
    _, _, analyzer = _BASE.load_o1c0174()
    return capsule, _BASE, analyzer


def score_values(score: Any) -> tuple[float, float, float, float, bool]:
    return (float(score.rp), float(score.rd), float(score.rw), score.k, score.qualifies)


def validate_new_score(score: Any, start: int) -> None:
    if start == 56:
        medians = (
            Fraction(568246326199, 5595136),
            Fraction(59860081, 33579012),
            Fraction(35037423114964681, 162435156299804580),
        )
        relatives = (
            Fraction(568246326199, 397120491578),
            Fraction(175114308530, 81828730727),
            Fraction(
                47404480377446267856743290847278, 104873812690221008282380312292785
            ),
            Fraction(72846312215996126045, 23789067182657418241),
        )
        floats = (
            1.4309166569093765,
            2.140010079274268,
            0.4520144653982482,
            1.7499074456632,
        )
        k_hex = "0x1.bff9ef32267ccp+0"
    elif start == 64:
        medians = (
            Fraction(374959169, 4097),
            Fraction(6786, 4097),
            Fraction(34735393812375331, 159951529545804080),
        )
        relatives = (
            Fraction(1535832756224, 1191070756951),
            Fraction(128194955, 55658772),
            Fraction(
                70493767006441338321696508142967, 154905444713028446374918258495490
            ),
            Fraction(3786269443685800960, 1274875686480829311),
        )
        floats = (
            1.2894555149314133,
            2.303230028143632,
            0.45507610876451265,
            1.7233434544354298,
        )
        k_hex = "0x1.b92d0960936a1p+0"
    else:
        raise ImplementationDefect("unexpected block")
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
        or score.routing_state != "NOT_GREEN"
    ):
        raise ImplementationDefect(f"candidate block {start} differs")
    thresholds = mapping(score.document().get("thresholds"), "thresholds")
    if thresholds != {
        "K_at_least_1_75": False,
        "RP_at_least_1_5": False,
        "RD_at_least_2": True,
        "RW_at_most_1_25": True,
    }:
        raise ImplementationDefect(f"candidate guards {start} differ")


def read_candidate(base: Any, analyzer: Any, path: Path = LIVE) -> Any:
    raw = base.pread_exact(path, PREFIX_BYTES, "O1C-0166 prefix")
    try:
        snapshot = base.parse_trace(
            path,
            raw,
            PREFIX_SHA256,
            72,
            analyzer.O1C0166_IDENTITY,
            analyzer,
            "O1C-0166 prefix",
        )
    except base.CheckpointError as error:
        raise CheckpointError(f"pinned O1C-0175 candidate reader: {error}") from error
    through55 = b"".join(snapshot.lines[:57])
    through63 = b"".join(snapshot.lines[:65])
    block56 = base.block_bytes(snapshot, 56)
    block64 = base.block_bytes(snapshot, 64)
    if (
        len(through55) != THROUGH_55_BYTES
        or sha256_bytes(through55) != THROUGH_55_SHA256
        or len(through63) != THROUGH_63_BYTES
        or sha256_bytes(through63) != THROUGH_63_SHA256
        or len(block56) != BLOCK_56_63_BYTES
        or sha256_bytes(block56) != BLOCK_56_63_SHA256
        or len(block64) != BLOCK_64_71_BYTES
        or sha256_bytes(block64) != BLOCK_64_71_SHA256
    ):
        raise CheckpointError("candidate nested prefix or block differs")
    return snapshot


def score_candidate(
    snapshot: Any, previous: Mapping[str, Any], analyzer: Any
) -> tuple[Any, ...]:
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    scores = tuple(
        analyzer.window_score(snapshot.trace.receipts, start, baseline)
        for start in range(0, 65, 8)
    )
    old = mapping(previous.get("windows"), "O1C-0175 windows")
    old_keys = (
        "baseline_0_7",
        "block_8_15",
        "block_16_23",
        "block_24_31",
        "block_32_39",
        "block_40_47",
        "block_48_55",
    )
    for key, score in zip(old_keys, scores[:7], strict=True):
        if old.get(key) != score.document():
            raise ImplementationDefect(f"old window {key} differs")
    validate_new_score(scores[7], 56)
    validate_new_score(scores[8], 64)
    path = tuple(score.k for score in scores[1:])
    if not all(left < right for left, right in zip(path[:6], path[1:7], strict=True)):
        raise ImplementationDefect("trajectory is not monotone through r63")
    if not path[7] < path[6] or path[6] != PRIOR_K_MAXIMUM:
        raise ImplementationDefect("r71 first decline or r63 maximum differs")
    return scores


def read_reference(
    spec: ReferenceSpec, base: Any, analyzer: Any
) -> tuple[Any, Any, Any]:
    raw = base.pread_exact(spec.path, spec.prefix_bytes, f"{spec.label} prefix")
    identity = (
        analyzer.O1C0161_IDENTITY
        if spec.label == "O1C-0161"
        else analyzer.O1C0162_IDENTITY
    )
    try:
        snapshot = base.parse_trace(
            spec.path,
            raw,
            spec.prefix_sha256,
            72,
            identity,
            analyzer,
            f"{spec.label} prefix",
        )
    except base.CheckpointError as error:
        raise CheckpointError(
            f"pinned O1C-0175 {spec.label} reader: {error}"
        ) from error
    block56 = base.block_bytes(snapshot, 56)
    block64 = base.block_bytes(snapshot, 64)
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    score56 = analyzer.window_score(snapshot.trace.receipts, 56, baseline)
    score64 = analyzer.window_score(snapshot.trace.receipts, 64, baseline)
    if (
        len(b"".join(snapshot.lines[:65])) != spec.through63_bytes
        or sha256_bytes(b"".join(snapshot.lines[:65])) != spec.through63_sha256
        or len(block56) != spec.block56_bytes
        or sha256_bytes(block56) != spec.block56_sha256
        or len(block64) != spec.block64_bytes
        or sha256_bytes(block64) != spec.block64_sha256
        or score_values(score56) != spec.values56
        or score_values(score64) != spec.values64
    ):
        raise ImplementationDefect(f"{spec.label} reference differs")
    return snapshot, score56, score64


def metric(score: Any) -> dict[str, float | bool]:
    return {
        "RP": float(score.rp),
        "RD": float(score.rd),
        "RW": float(score.rw),
        "K": score.k,
        "qualifies": score.qualifies,
    }


def source_doc(spec: ReferenceSpec, snapshot: Any, base: Any) -> dict[str, object]:
    return {
        "path": str(spec.path.relative_to(ROOT)),
        "header_and_receipts_0_63": base.prefix_document(
            b"".join(snapshot.lines[:65]), 65
        ),
        "header_and_receipts_0_71": base.prefix_document(snapshot.raw, 73),
        "block_56_63": base.prefix_document(base.block_bytes(snapshot, 56), 8),
        "block_64_71": base.prefix_document(base.block_bytes(snapshot, 64), 8),
        "later_rows_read": False,
    }


def build_comparator(
    candidate56: Any, candidate64: Any, base: Any, analyzer: Any
) -> dict[str, object]:
    positive_snapshot, positive56, positive64 = read_reference(
        O1C0161_SPEC, base, analyzer
    )
    negative_snapshot, negative56, negative64 = read_reference(
        O1C0162_SPEC, base, analyzer
    )
    if not (
        negative56.k < candidate56.k < positive56.k
        and negative56.rp < candidate56.rp < positive56.rp
        and negative56.rd < candidate56.rd < positive56.rd
        and negative64.k < candidate64.k < positive64.k
        and negative64.rd < candidate64.rd < positive64.rd
        and candidate64.rp < negative64.rp < positive64.rp
    ):
        raise ImplementationDefect("same-horizon ordering differs")
    return {
        "sources": {
            "successful_O1C0161": source_doc(O1C0161_SPEC, positive_snapshot, base),
            "terminal_negative_O1C0162": source_doc(
                O1C0162_SPEC, negative_snapshot, base
            ),
        },
        "metrics": {
            "56..63": {
                "successful_O1C0161": metric(positive56),
                "live_O1C0166": metric(candidate56),
                "terminal_negative_O1C0162": metric(negative56),
            },
            "64..71": {
                "successful_O1C0161": metric(positive64),
                "live_O1C0166": metric(candidate64),
                "terminal_negative_O1C0162": metric(negative64),
            },
        },
        "ordering": {
            "r63_candidate_between_references_on_K_RP_RD": True,
            "r71_candidate_between_references_on_K_RD": True,
            "r71_candidate_RP_below_terminal_negative_reference": True,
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
    previous, base, analyzer = load_o1c0175()
    snapshot = read_candidate(base, analyzer)
    scores = score_candidate(snapshot, previous, analyzer)
    candidate56, candidate64 = scores[7], scores[8]
    comparator = build_comparator(candidate56, candidate64, base, analyzer)
    gap_squared = Fraction(49, 16) - candidate56.score_squared
    expected_gap = Fraction(123296494275477089, 380625074922518691856)
    if gap_squared != expected_gap:
        raise ImplementationDefect("r63 exact K-squared gap differs")
    formula = mapping(previous.get("formula"), "O1C-0175 formula")
    path = [score.k for score in scores[1:]]
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": RECORDED_AT,
        "classification": "IMMUTABLE_ZERO_SCIENCE_PREFIX_CHECKPOINT",
        "candidate": "O1C-0166",
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": "single os.pread of exactly 113,671 pinned bytes at offset zero",
            "prefixes": {
                "header_and_receipts_0_55_preserved": base.prefix_document(
                    b"".join(snapshot.lines[:57]), 57
                ),
                "header_and_receipts_0_63": base.prefix_document(
                    b"".join(snapshot.lines[:65]), 65
                ),
                "header_and_receipts_0_71": base.prefix_document(snapshot.raw, 73),
                "block_56_63": base.prefix_document(base.block_bytes(snapshot, 56), 8),
                "block_64_71": base.prefix_document(base.block_bytes(snapshot, 64), 8),
            },
            "later_appends_permitted": True,
            "bytes_after_receipt71_read_hashed_or_interpreted": False,
            "prefix_mutation_or_truncation_permitted": False,
        },
        "pinned_o1c0175": {
            "capsule_path": str(O1C0175_CAPSULE.relative_to(ROOT)),
            "capsule_sha256": O1C0175_CAPSULE_SHA256,
            "generator_path": str(O1C0175_GENERATOR.relative_to(ROOT)),
            "generator_sha256": O1C0175_GENERATOR_SHA256,
            "source_commit": O1C0175_SOURCE_COMMIT,
            "load_method": "SHA-verified source compiled and executed in memory",
        },
        "receipt_boundary": {
            "validated_status0_receipts": 72,
            "first_command_sequence": 0,
            "last_command_sequence": 71,
            "contiguous": True,
            "status_trajectory": "72 x status0",
            "terminal_state_after_sequence71_inspected": False,
        },
        "formula": dict(formula),
        "windows": {
            **{
                key: value
                for key, value in mapping(
                    previous.get("windows"), "old windows"
                ).items()
            },
            "block_56_63": candidate56.document(),
            "block_64_71": candidate64.document(),
        },
        "trajectory": {
            "disjoint_post_baseline_ranges": [
                f"{start}-{start + 7}" for start in range(8, 65, 8)
            ],
            "disjoint_K": path,
            "strictly_monotone_through_r63": True,
            "r63_is_current_K_maximum": True,
            "first_K_decline_at_r71": True,
            "r63_K": candidate56.k,
            "r71_K": candidate64.k,
            "interpretation": "RD gate closes at r63 and remains closed; falling RP becomes the clear bottleneck and prevents a false-positive GREEN",
        },
        "r63_near_threshold": {
            "K": candidate56.k,
            "K_threshold": 1.75,
            "absolute_K_gap": 1.75 - candidate56.k,
            "K_squared_gap": {
                "fraction": f"{gap_squared.numerator}/{gap_squared.denominator}",
                "decimal": float(gap_squared),
                "relative_percent_of_threshold": float(
                    gap_squared / Fraction(49, 16) * 100
                ),
            },
            "RD_gate_passed_first_time": True,
            "RP_is_remaining_clear_gate_failure": True,
        },
        "same_horizon_comparator": comparator,
        "event_driven_next_observation": {
            "rigid_eight_receipt_sealing_disabled": True,
            "seal_on": [
                "natural nonzero/terminal status or public SAT model",
                "first GREEN disjoint block",
                "new K maximum above 1.7499074456632",
                "fixed fallback sequence 95",
            ],
            "fixed_fallback_sequence": 95,
            "no_background_process_created": True,
            "process_continues_unchanged": True,
            "policy_is_descriptive_monitoring_only": True,
        },
        "decision": {
            "block56_63_qualifies": False,
            "block64_71_qualifies": False,
            "adjacent_double_green_triggered": False,
            "routing_interpretation": "DESCRIPTIVE_NOT_GREEN_YET_INCONCLUSIVE",
            "negative_routing_gate_authorized": False,
            "stop_authorized": False,
            "switch_authorized": False,
        },
        "claim_boundary": {
            "scientific_calls": 0,
            "solver_calls": 0,
            "full_round_calls": 0,
            "process_inspection_or_signals": 0,
            "commands_or_ACKs_read_or_written": 0,
            "selector_artifacts_read_or_written": 0,
            "live_bytes_read": PREFIX_BYTES,
            "live_bytes_beyond_receipt71_read": 0,
            "archived_reference_prefix_bytes_read": O1C0161_SPEC.prefix_bytes
            + O1C0162_SPEC.prefix_bytes,
            "archived_reference_bytes_beyond_receipt71_read": 0,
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
        descriptor = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        temporary.unlink(missing_ok=True)


def verify_result(value: Mapping[str, object]) -> str:
    if not RESULT.is_file() or RESULT.is_symlink():
        raise CheckpointError("immutable checkpoint missing or not regular")
    if stat.S_IMODE(RESULT.stat().st_mode) != 0o444:
        raise CheckpointError("immutable checkpoint mode is not 0444")
    actual = RESULT.read_bytes()
    if actual != result_bytes(value):
        raise CheckpointError("immutable checkpoint differs from regeneration")
    return sha256_bytes(actual)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--write", action="store_true")
    actions.add_argument("--verify", action="store_true")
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
