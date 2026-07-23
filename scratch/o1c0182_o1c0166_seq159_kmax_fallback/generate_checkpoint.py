#!/usr/bin/env python3
"""Seal the O1C-0166 r151 K-maximum event and r159 fallback."""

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
LIVE_DIR = ROOT / "scratch/o1c0166_resident_m238_extended"
LIVE = LIVE_DIR / "O1C0166_RESIDENT_M238_EXTENDED_20260722_LIVE.jsonl"
ACKS = LIVE_DIR / "O1C0166_RESIDENT_M238_EXTENDED_20260722_ACKS.jsonl"
CHECKPOINT = LIVE_DIR / "O1C0166_RESIDENT_M238_EXTENDED_20260722_CHECKPOINT.json"
PID_MANIFEST = LIVE_DIR / "O1C0166_RESIDENT_M238_EXTENDED_20260722_PID.json"
O1C0181_DIR = ROOT / "scratch/o1c0181_o1c0166_seq143_kmax_chain"
O1C0181_CAPSULE = O1C0181_DIR / "O1C0181_O1C0166_SEQ143_KMAX_CHAIN_20260723.json"
O1C0181_GENERATOR = O1C0181_DIR / "generate_checkpoint.py"
RESULT = HERE / "O1C0182_O1C0166_SEQ159_KMAX_FALLBACK_20260723.json"

SCHEMA = "o1c0182-o1c0166-seq159-kmax-fallback-checkpoint-v1"
ATTEMPT_ID = "O1C-0182"
RECORDED_AT = "2026-07-23T04:27:30+02:00"

O1C0181_SOURCE_COMMIT = "39129961a8668c6a4cc305574536c666435250cb"
O1C0181_CAPSULE_SHA256 = (
    "5f2e3f548d68d9fdbeca2f61f21fd8a462801f389a85503d98dc4fe87cc452b8"
)
O1C0181_GENERATOR_SHA256 = (
    "980b2f344a1365843188353240ea4fe77502772df14cd2e487cd8c8c28b0f1ee"
)
O1C0181_CAPSULE_GIT_BLOB = "779d3f92f49643b3141604d59c46845dea682b23"
O1C0181_GENERATOR_GIT_BLOB = "5d71e8605acfc488b9428c385d15506188dec9a9"

PREFIX_BYTES = 251_399
PREFIX_LINES = 161
PREFIX_SHA256 = "886bedd189d2196a6d30d66629dee555b474e0838b11931725b9bbb947d2921a"
THROUGH_143_BYTES = 226_327
THROUGH_143_SHA256 = "913f11348081bde0069ec496903bc92efe15554219f01833847a34d1a7ad9e9a"
THROUGH_151_BYTES = 238_863
THROUGH_151_SHA256 = "5908446756da02b9d4f81b98d1e712afc8f4cdcc2d4d33f6434d695634ec9508"
BLOCK_PINS = {
    144: (12_536, "9d40cd74459e50513215a7a682aba4eb10f6abd542a4199465cb85c423d902f3"),
    152: (12_536, "a2b08028d75b9f93a6c97a3439e67698013b58827562c0eb4d305966f7bb6179"),
}

ACK_PREFIX_BYTES = 102_500
ACK_PREFIX_LINES = 160
ACK_PREFIX_SHA256 = "7fd84ac29f4b2103ed7a2c60d3df62992e63bc469b4d4bedce42007b23ba90d0"
ACK_SCHEMA = "o1c0166-resident-m238-extended-selector-ack-v1"
CHECKPOINT_PROJECTION_BYTES = 287_461
CHECKPOINT_PROJECTION_SHA256 = (
    "7882f4ca7baf199920836ba032e8fe8c588c9f6a7dc74834742f5afe3b5c0459"
)
PID_MANIFEST_SHA256 = "2b5c446a543c066a335f7c51f7b9c4889d28b9a7999ce4dc2e0ed3348a73dffa"
NATIVE_PID = 42_472
CONTROLLER_PID = 42_165
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
SELECTOR_GENERATION_AFTER_159 = 1_858

PINNED_K_MAXIMUM = 1.8852913363595016
PINNED_K_MAXIMUM_HEX = "0x1.e2a273f918a04p+0"
PINNED_K_MAXIMUM_SQUARED = Fraction(
    5_077_881_251_752_040_202_240, 1_428_649_182_277_956_329_197
)
R151_K_MAXIMUM = 2.008140884457963
R151_K_MAXIMUM_HEX = "0x1.010ac2b040f4ap+1"
R151_K_MAXIMUM_SQUARED = Fraction(
    123_395_807_334_692_056_190_681_088,
    30_599_339_163_900_592_380_587_231,
)
R159_K = 1.9148575347639079
R159_K_HEX = "0x1.ea341a784f672p+0"
R159_K_SQUARED = Fraction(
    47_066_826_081_168_141_571_850_240,
    12_836_362_611_329_756_990_405_177,
)
R151_OVER_PINNED = Fraction(
    398_106_660_405_834_390_635_259_182_972_928,
    832_325_617_348_591_480_108_698_115_955_101,
)
R159_BELOW_R151 = Fraction(
    -88_281_603_629_075_209_780_859_500_660_523_008,
    241_239_237_815_337_447_549_220_449_756_413_111,
)

O1C0162_FINAL_SEQUENCE = 127
O1C0161_TERMINAL_SEQUENCE = 106


class CheckpointError(RuntimeError):
    """Fail-closed checkpoint error."""


class ImplementationDefect(CheckpointError):
    """Pinned arithmetic or implementation differs."""


@dataclass(frozen=True)
class ScorePin:
    document_sha256: str
    values: tuple[float, float, float, float, bool]
    k_hex: str
    thresholds: tuple[bool, bool, bool, bool]


SCORE_PINS = {
    144: ScorePin(
        "733834d9de9635fe8d07769b30c132dc22c61773d7a2c4fda16d775e371e039d",
        (
            1.444379314777161,
            2.7919465271861528,
            0.37153862812244015,
            R151_K_MAXIMUM,
            False,
        ),
        R151_K_MAXIMUM_HEX,
        (True, False, True, True),
    ),
    152: ScorePin(
        "29208a0f9fe83e850f03c055455edd7cd89b5bc8812363acc55e83ed55e401b4",
        (
            1.3222300135912106,
            2.7731025167726417,
            0.3826272036069778,
            R159_K,
            False,
        ),
        R159_K_HEX,
        (True, False, True, True),
    ),
}

EXACT_SCORES = {
    144: (
        (
            Fraction(840_018_537, 8_194),
            Fraction(22_935_595, 16_785_408),
            Fraction(17_660_569_492_928_237, 99_609_540_583_399_134),
        ),
        (
            Fraction(1_720_357_963_776, 1_191_070_756_951),
            Fraction(71_726_820_773_888, 25_690_614_084_281),
            Fraction(
                47_788_338_613_547_990_873_582_047_153_612,
                128_622_799_882_329_861_985_348_327_748_711,
            ),
            R151_K_MAXIMUM_SQUARED,
        ),
    ),
    152: (
        (
            Fraction(525_212_827_467, 5_596_502),
            Fraction(11_542_907, 8_390_656),
            Fraction(455_004_791_523_098, 2_491_955_786_442_045),
        ),
        (
            Fraction(1_075_635_870_652_416, 813_501_326_997_533),
            Fraction(131_271_633_920, 47_337_461_607),
            Fraction(
                2_462_426_034_086_778_953_195_098_811_696,
                6_435_574_916_978_728_495_889_021_592_485,
            ),
            R159_K_SQUARED,
        ),
    ),
}


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def git_blob_oid(payload: bytes) -> str:
    header = f"blob {len(payload)}\0".encode()
    return hashlib.sha1(header + payload, usedforsecurity=False).hexdigest()


def canonical_bytes(value: object) -> bytes:
    return (
        json.dumps(
            value, allow_nan=False, separators=(",", ":"), sort_keys=True
        ).encode()
        + b"\n"
    )


def fraction_document(value: Fraction) -> dict[str, object]:
    return {
        "fraction": f"{value.numerator}/{value.denominator}",
        "decimal": float(value),
    }


def strict_json(payload: bytes, label: str) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise CheckpointError(f"{label}: duplicate key {key}")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ValueError(f"non-finite number {value}")

    try:
        value = json.loads(
            payload, object_pairs_hook=pairs, parse_constant=reject_constant
        )
    except (UnicodeError, ValueError, json.JSONDecodeError) as error:
        raise CheckpointError(f"{label}: invalid JSON") from error
    if not isinstance(value, dict):
        raise CheckpointError(f"{label}: expected object")
    return value


def mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise CheckpointError(f"{label}: expected object")
    return value


def integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CheckpointError(f"{label}: expected integer")
    return value


def regular_bytes(path: Path, label: str, *, require_0444: bool) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise CheckpointError(f"{label}: cannot open read-only") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise CheckpointError(f"{label}: not a regular file")
        if require_0444 and stat.S_IMODE(info.st_mode) != 0o444:
            raise CheckpointError(f"{label}: mode is not 0444")
        chunks: list[bytes] = []
        while chunk := os.read(descriptor, 65_536):
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def pinned_bytes(
    path: Path, expected_sha256: str, label: str, *, require_0444: bool
) -> bytes:
    payload = regular_bytes(path, label, require_0444=require_0444)
    if sha256_bytes(payload) != expected_sha256:
        raise CheckpointError(f"{label}: SHA-256 differs")
    return payload


def pread_exact(path: Path, size: int, label: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise CheckpointError(f"{label}: cannot open read-only") from error
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise CheckpointError(f"{label}: not a regular file")
        payload = os.pread(descriptor, size, 0)
        if len(payload) != size:
            raise CheckpointError(f"{label}: truncated bounded prefix")
        return payload
    finally:
        os.close(descriptor)


_PARENT: Any | None = None


def load_o1c0181() -> tuple[Mapping[str, Any], Any, Any, Any]:
    global _PARENT
    capsule_payload = pinned_bytes(
        O1C0181_CAPSULE,
        O1C0181_CAPSULE_SHA256,
        "O1C-0181 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0181_GENERATOR,
        O1C0181_GENERATOR_SHA256,
        "O1C-0181 generator",
        require_0444=False,
    )
    if (
        git_blob_oid(capsule_payload) != O1C0181_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0181_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0181 committed blob identity differs")
    capsule = strict_json(capsule_payload, "O1C-0181 capsule")
    source = mapping(capsule.get("source"), "O1C-0181 source")
    prefixes = mapping(source.get("prefixes"), "O1C-0181 prefixes")
    through143 = mapping(
        prefixes.get("header_and_receipts_0_143"), "O1C-0181 through143"
    )
    generator = mapping(capsule.get("generator"), "O1C-0181 generator envelope")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0181 policy")
    trajectory = mapping(capsule.get("trajectory"), "O1C-0181 trajectory")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0181 claims")
    if (
        capsule.get("schema") != "o1c0181-o1c0166-seq143-kmax-chain-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0181"
        or capsule.get("classification")
        != "IMMUTABLE_ZERO_SCIENCE_R135_R143_NEW_K_MAXIMUM_CHAIN"
        or through143
        != {
            "bytes": THROUGH_143_BYTES,
            "line_count": 145,
            "sha256": THROUGH_143_SHA256,
        }
        or generator.get("sha256") != O1C0181_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != 159
        or trajectory.get("r143_K_maximum") != PINNED_K_MAXIMUM
        or claims.get("scientific_calls") != 0
        or claims.get("solver_calls") != 0
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0181 pinned contract differs")
    if _PARENT is None:
        name = "_o1c0181_pinned_980b2f34"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0181_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0181_GENERATOR), "exec"),
                module.__dict__,
            )
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _PARENT = module
    _, _, base, analyzer = _PARENT.load_o1c0180()
    return capsule, _PARENT, base, analyzer


def prefix_document(payload: bytes, line_count: int) -> dict[str, object]:
    return {
        "bytes": len(payload),
        "line_count": line_count,
        "sha256": sha256_bytes(payload),
    }


def read_candidate(base: Any, analyzer: Any, path: Path = LIVE) -> Any:
    raw = pread_exact(path, PREFIX_BYTES, "O1C-0166 r159 prefix")
    try:
        snapshot = base.parse_trace(
            path,
            raw,
            PREFIX_SHA256,
            160,
            analyzer.O1C0166_IDENTITY,
            analyzer,
            "O1C-0166 r159 prefix",
        )
    except base.CheckpointError as error:
        raise CheckpointError(
            f"O1C-0166 r159 prefix: pinned validation failed: {error}"
        ) from error
    nested = {
        143: (b"".join(snapshot.lines[:145]), THROUGH_143_BYTES, THROUGH_143_SHA256),
        151: (b"".join(snapshot.lines[:153]), THROUGH_151_BYTES, THROUGH_151_SHA256),
        159: (snapshot.raw, PREFIX_BYTES, PREFIX_SHA256),
    }
    for end, (payload, expected_bytes, expected_sha256) in nested.items():
        if len(payload) != expected_bytes or sha256_bytes(payload) != expected_sha256:
            raise CheckpointError(f"candidate nested prefix through r{end} differs")
    for start, pin in BLOCK_PINS.items():
        block = base.block_bytes(snapshot, start)
        if (len(block), sha256_bytes(block)) != pin:
            raise CheckpointError(f"candidate block {start}..{start + 7} differs")
    return snapshot


def validate_score(score: Any, start: int) -> None:
    pin = SCORE_PINS[start]
    medians, relatives = EXACT_SCORES[start]
    document = score.document()
    expected_thresholds = {
        "K_at_least_1_75": pin.thresholds[0],
        "RP_at_least_1_5": pin.thresholds[1],
        "RD_at_least_2": pin.thresholds[2],
        "RW_at_most_1_25": pin.thresholds[3],
    }
    if (
        sha256_bytes(canonical_bytes(document)) != pin.document_sha256
        or (float(score.rp), float(score.rd), float(score.rw), score.k, score.qualifies)
        != pin.values
        or score.k.hex() != pin.k_hex
        or document.get("thresholds") != expected_thresholds
        or score.routing_state != "NOT_GREEN"
        or (
            score.propagations_per_conflict,
            score.decisions_per_conflict,
            score.wall_us_per_propagation,
        )
        != medians
        or (score.rp, score.rd, score.rw, score.score_squared) != relatives
    ):
        raise ImplementationDefect(
            f"candidate exact score {start}..{start + 7} differs"
        )


def score_candidate(
    snapshot: Any, parent_capsule: Mapping[str, Any], parent: Any, analyzer: Any
) -> tuple[dict[int, Any], dict[int, Any], dict[int, Any]]:
    grandparent = parent._PARENT
    if grandparent is None:
        raise ImplementationDefect("O1C-0181 pinned parent module was not loaded")
    prior_scores, parent_new_scores = parent.score_candidate(
        snapshot, parent_capsule, grandparent, analyzer
    )
    if (
        parent_new_scores[136].score_squared != PINNED_K_MAXIMUM_SQUARED
        or not parent_new_scores[136].qualifies
    ):
        raise ImplementationDefect("O1C-0181 r143 K maximum differs")
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    new_scores = {
        start: analyzer.window_score(snapshot.trace.receipts, start, baseline)
        for start in (144, 152)
    }
    for start, score in new_scores.items():
        validate_score(score, start)
    if not (
        new_scores[144].score_squared
        == R151_K_MAXIMUM_SQUARED
        > PINNED_K_MAXIMUM_SQUARED
        and not new_scores[144].qualifies
        and new_scores[144].rp < Fraction(3, 2)
        and new_scores[144].rd >= 2
        and new_scores[144].rw <= Fraction(5, 4)
        and R151_K_MAXIMUM_SQUARED - PINNED_K_MAXIMUM_SQUARED == R151_OVER_PINNED
        and new_scores[152].score_squared == R159_K_SQUARED < R151_K_MAXIMUM_SQUARED
        and not new_scores[152].qualifies
        and R159_K_SQUARED - R151_K_MAXIMUM_SQUARED == R159_BELOW_R151
    ):
        raise ImplementationDefect("r151 K maximum or r159 fallback block differs")
    return prior_scores, parent_new_scores, new_scores


def read_ack_prefix(
    snapshot: Any, path: Path = ACKS
) -> tuple[bytes, tuple[Mapping[str, Any], ...]]:
    raw = pread_exact(path, ACK_PREFIX_BYTES, "O1C-0166 ACK0..159 prefix")
    if sha256_bytes(raw) != ACK_PREFIX_SHA256 or not raw.endswith(b"\n"):
        raise CheckpointError("O1C-0166 ACK0..159 exact prefix identity differs")
    lines = tuple(raw.splitlines(keepends=True))
    if len(lines) != ACK_PREFIX_LINES or any(
        not line.endswith(b"\n") for line in lines
    ):
        raise CheckpointError("O1C-0166 ACK0..159 framing differs")
    objects = tuple(
        strict_json(line, f"O1C-0166 ACK line {index}")
        for index, line in enumerate(lines)
    )
    for sequence, (ack, receipt) in enumerate(
        zip(objects, snapshot.trace.receipts, strict=True)
    ):
        controller = mapping(ack.get("controller_ack"), f"ACK {sequence} controller")
        observed = integer(
            receipt.get("observed_selector_generation"),
            f"receipt {sequence} generation",
        )
        generation = integer(
            ack.get("selector_generation"), f"ACK {sequence} generation"
        )
        if (
            ack.get("schema") != ACK_SCHEMA
            or integer(ack.get("receipt_sequence"), f"ACK {sequence} sequence")
            != sequence
            or ack.get("receipt_ingested") is not True
            or ack.get("receipt_fsynced_before_ingest") is not True
            or ack.get("metadata_fsynced_before_ACK") is not True
            or ack.get("ACK_fsynced_before_next_command") is not True
            or ack.get("order_changed") is not False
            or ack.get("selector_order_sha256") != SELECTOR_ORDER_SHA256
            or generation != observed + 1
            or integer(
                controller.get("receipt_sequence"),
                f"ACK {sequence} controller sequence",
            )
            != sequence
            or controller.get("receipt_ingested") is not True
            or controller.get("order_changed") is not False
            or integer(
                controller.get("previous_selector_generation"),
                f"ACK {sequence} previous generation",
            )
            != observed
            or integer(
                controller.get("selector_generation"),
                f"ACK {sequence} controller generation",
            )
            != generation
            or controller.get("selector_order_sha256") != SELECTOR_ORDER_SHA256
        ):
            raise CheckpointError(f"O1C-0166 ACK {sequence} provenance differs")
    if (
        integer(objects[-1].get("selector_generation"), "ACK159 generation")
        != SELECTOR_GENERATION_AFTER_159
    ):
        raise CheckpointError("O1C-0166 ACK159 selector generation differs")
    return raw, objects


def read_provenance(
    snapshot: Any,
    ack_raw: bytes,
    ack_objects: Sequence[Mapping[str, Any]],
    checkpoint_path: Path = CHECKPOINT,
    pid_path: Path = PID_MANIFEST,
) -> dict[str, object]:
    pid_payload = pinned_bytes(
        pid_path,
        PID_MANIFEST_SHA256,
        "O1C-0166 PID manifest",
        require_0444=True,
    )
    pid = strict_json(pid_payload, "O1C-0166 PID manifest")
    if (
        pid.get("schema") != "o1c0166-resident-m238-extended-pid-manifest-v1"
        or pid.get("attempt_id") != "O1C-0166"
        or integer(pid.get("native_pid"), "PID native") != NATIVE_PID
        or integer(pid.get("controller_pid"), "PID controller") != CONTROLLER_PID
        or pid.get("single_native_pid") is not True
        or pid.get("one_cadical_instance") is not True
        or pid.get("scientific_wall_timeout_seconds") is not None
    ):
        raise CheckpointError("O1C-0166 PID manifest identity differs")
    checkpoint = strict_json(
        regular_bytes(checkpoint_path, "O1C-0166 checkpoint", require_0444=True),
        "O1C-0166 checkpoint",
    )
    attempts_value = checkpoint.get("attempts")
    if not isinstance(attempts_value, list) or len(attempts_value) < 160:
        raise CheckpointError("O1C-0166 checkpoint does not reach sequence159")
    attempts = attempts_value[:160]
    if (
        checkpoint.get("schema") != "o1c0166-resident-m238-extended-checkpoint-v1"
        or checkpoint.get("attempt_id") != "O1C-0166"
        or integer(checkpoint.get("native_pid"), "checkpoint native PID") != NATIVE_PID
        or checkpoint.get("single_native_pid") is not True
        or checkpoint.get("same_solver_instance") is not True
        or integer(checkpoint.get("active_generation"), "checkpoint generation") != 0
        or integer(checkpoint.get("attempt_count"), "checkpoint count") < 160
    ):
        raise CheckpointError("O1C-0166 checkpoint identity differs")
    projection = {
        key: checkpoint[key]
        for key in (
            "schema",
            "attempt_id",
            "native_pid",
            "single_native_pid",
            "same_solver_instance",
            "active_generation",
        )
    }
    projection["attempts"] = attempts
    projection_payload = canonical_bytes(projection)
    if (
        len(projection_payload) != CHECKPOINT_PROJECTION_BYTES
        or sha256_bytes(projection_payload) != CHECKPOINT_PROJECTION_SHA256
    ):
        raise CheckpointError("O1C-0166 checkpoint attempts0..159 projection differs")
    if len(ack_objects) != 160:
        raise ImplementationDefect("ACK projection length differs")
    for sequence, (attempt_value, ack, receipt_line) in enumerate(
        zip(attempts, ack_objects, snapshot.trace.receipt_lines, strict=True)
    ):
        attempt = mapping(attempt_value, f"checkpoint attempt {sequence}")
        if (
            integer(attempt.get("attempt_index"), f"attempt {sequence} index")
            != sequence
            or attempt.get("status") != 0
            or integer(attempt.get("native_pid"), f"attempt {sequence} native")
            != NATIVE_PID
            or attempt.get("same_native_pid") is not True
            or attempt.get("receipt_sha256") != sha256_bytes(receipt_line)
            or attempt.get("selector_ACK") != ack
        ):
            raise CheckpointError(f"checkpoint attempt {sequence} provenance differs")
    if snapshot.trace.header.get("native_pid") != NATIVE_PID:
        raise CheckpointError("live header native PID differs")
    return {
        "ACK_path": str(ACKS.relative_to(ROOT)),
        "ACK_headerless_prefix_0_159": prefix_document(ack_raw, ACK_PREFIX_LINES),
        "ACK_sequences": {"first": 0, "last": 159, "contiguous": True},
        "all_receipt_ingested": True,
        "checkpoint_path": str(CHECKPOINT.relative_to(ROOT)),
        "checkpoint_projection_0_159_bytes": CHECKPOINT_PROJECTION_BYTES,
        "checkpoint_projection_0_159_sha256": CHECKPOINT_PROJECTION_SHA256,
        "checkpoint_validated_at_least_through_sequence": 159,
        "checkpoint_later_attempt_semantics_excluded_from_classification": True,
        "PID_manifest_path": str(PID_MANIFEST.relative_to(ROOT)),
        "PID_manifest_sha256": PID_MANIFEST_SHA256,
        "controller_pid": CONTROLLER_PID,
        "native_pid": NATIVE_PID,
        "single_native_pid_through_sequence159": True,
        "same_solver_instance_through_sequence159": True,
        "PID_identity_unchanged_through_sequence159": True,
        "access_mode": "read-only validation; no writes or process signals",
    }


def no_same_horizon_comparator(parent_capsule: Mapping[str, Any]) -> dict[str, object]:
    comparator = mapping(
        parent_capsule.get("same_horizon_comparator"), "O1C-0181 comparator"
    )
    if (
        comparator.get("O1C0161_terminal_sequence") != O1C0161_TERMINAL_SEQUENCE
        or comparator.get("O1C0162_final_sequence") != O1C0162_FINAL_SEQUENCE
        or comparator.get("O1C0161_files_opened") != 0
        or comparator.get("O1C0162_files_opened") != 0
        or comparator.get("same_horizon_scores_fabricated") is not False
    ):
        raise CheckpointError("pinned reference endpoint contract differs")
    return {
        "coverage": {
            "144..151": {
                "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
                "O1C0162": "NOT_COVERED_ARCHIVED_TRACE_ENDS_AT_SEQUENCE_127",
            },
            "152..159": {
                "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
                "O1C0162": "NOT_COVERED_ARCHIVED_TRACE_ENDS_AT_SEQUENCE_127",
            },
        },
        "source_of_boundaries": "SHA/Git-blob-pinned O1C-0181 capsule and inherited immutable chain",
        "O1C0161_terminal_sequence": O1C0161_TERMINAL_SEQUENCE,
        "O1C0162_final_sequence": O1C0162_FINAL_SEQUENCE,
        "O1C0161_files_opened": 0,
        "O1C0162_files_opened": 0,
        "same_horizon_scores_fabricated": False,
        "metrics": {},
        "claim_boundary": {
            "no_same_horizon_comparator_available": True,
            "prediction_claimed": False,
            "causal_guarantee_claimed": False,
            "recovery_claimed": False,
            "routing_action_authorized": False,
        },
    }


def build_capsule() -> dict[str, object]:
    parent_capsule, parent, base, analyzer = load_o1c0181()
    snapshot = read_candidate(base, analyzer)
    ack_raw, ack_objects = read_ack_prefix(snapshot)
    provenance = read_provenance(snapshot, ack_raw, ack_objects)
    prior_scores, parent_scores, new_scores = score_candidate(
        snapshot, parent_capsule, parent, analyzer
    )
    comparator = no_same_horizon_comparator(parent_capsule)
    parent_formula = mapping(parent_capsule.get("formula"), "O1C-0181 formula")
    parent_trajectory = mapping(parent_capsule.get("trajectory"), "O1C-0181 trajectory")
    old_k = parent_trajectory.get("disjoint_K_through_r143")
    if not isinstance(old_k, list):
        raise ImplementationDefect("O1C-0181 disjoint K trajectory differs")
    all_k = [*old_k, new_scores[144].k, new_scores[152].k]
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": RECORDED_AT,
        "classification": "IMMUTABLE_ZERO_SCIENCE_R151_NEW_K_MAX_R159_FIXED_FALLBACK",
        "candidate": "O1C-0166",
        "classification_events": [
            {
                "receipt_horizon": 151,
                "trigger": "PREDEFINED_NEW_K_MAXIMUM_EVENT",
                "K": R151_K_MAXIMUM,
                "prior_K_maximum": PINNED_K_MAXIMUM,
            },
            {
                "receipt_horizon": 159,
                "trigger": "FIXED_FALLBACK_SEQUENCE",
                "fixed_fallback_sequence": 159,
                "fires_independently_of_block_metric_state": True,
            },
        ],
        "non_event_observations": {
            "block_152_159_routing_state": "NOT_GREEN",
            "block_152_159_new_K_maximum": False,
            "block_152_159_below_r151_maximum": True,
            "first_GREEN_already_consumed_at_r127": True,
            "natural_nonzero_terminal_or_public_SAT_observed": False,
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": "one bounded os.pread of exactly 251,399 bytes at offset zero; ends at the receipt159 newline",
            "prefixes": {
                "header_and_receipts_0_143_nested_O1C0181": prefix_document(
                    b"".join(snapshot.lines[:145]), 145
                ),
                "header_and_receipts_0_151": prefix_document(
                    b"".join(snapshot.lines[:153]), 153
                ),
                "header_and_receipts_0_159": prefix_document(snapshot.raw, 161),
                **{
                    f"block_{start}_{start + 7}": prefix_document(
                        base.block_bytes(snapshot, start), 8
                    )
                    for start in (144, 152)
                },
            },
            "later_appends_permitted_and_ignored": True,
            "bytes_after_receipt159_read_hashed_or_interpreted": False,
            "prefix_mutation_or_truncation_permitted": False,
        },
        "pinned_O1C0181": {
            "capsule_path": str(O1C0181_CAPSULE.relative_to(ROOT)),
            "capsule_sha256": O1C0181_CAPSULE_SHA256,
            "capsule_git_blob_oid": O1C0181_CAPSULE_GIT_BLOB,
            "generator_path": str(O1C0181_GENERATOR.relative_to(ROOT)),
            "generator_sha256": O1C0181_GENERATOR_SHA256,
            "generator_git_blob_oid": O1C0181_GENERATOR_GIT_BLOB,
            "source_commit": O1C0181_SOURCE_COMMIT,
            "nested_r143_prefix_sha256": THROUGH_143_SHA256,
            "load_method": "SHA/Git-blob-verified source compiled and executed in memory",
        },
        "receipt_and_process_provenance": provenance,
        "receipt_boundary": {
            "validated_status0_receipts": 160,
            "first_command_sequence": 0,
            "last_command_sequence": 159,
            "contiguous": True,
            "status_trajectory": "160 x status0",
            "terminal_or_SAT_at_or_before_sequence159": False,
            "receipt159_ACKed_and_ingested": True,
            "native_pid_unchanged": True,
        },
        "formula": dict(parent_formula),
        "windows": {
            **dict(mapping(parent_capsule.get("windows"), "O1C-0181 windows")),
            "block_144_151": new_scores[144].document(),
            "block_152_159": new_scores[152].document(),
        },
        "trajectory": {
            "disjoint_post_baseline_ranges": [
                f"{start}-{start + 7}" for start in range(8, 153, 8)
            ],
            "disjoint_K_through_r159": all_k,
            "checkpoint_K": [new_scores[144].k, new_scores[152].k],
            "pinned_K_maximum_at_r143": PINNED_K_MAXIMUM,
            "pinned_K_maximum_float_hex": PINNED_K_MAXIMUM_HEX,
            "pinned_K_maximum_squared": fraction_document(PINNED_K_MAXIMUM_SQUARED),
            "r151_K_maximum": R151_K_MAXIMUM,
            "r151_K_maximum_float_hex": R151_K_MAXIMUM_HEX,
            "r151_K_maximum_squared": fraction_document(R151_K_MAXIMUM_SQUARED),
            "r151_K_squared_improvement_over_pinned": fraction_document(
                R151_OVER_PINNED
            ),
            "r159_K": R159_K,
            "r159_K_float_hex": R159_K_HEX,
            "r159_K_squared": fraction_document(R159_K_SQUARED),
            "r159_K_squared_delta_from_r151_maximum": fraction_document(
                R159_BELOW_R151
            ),
            "block_144_151_NOT_GREEN_solely_due_to_RP": True,
            "block_152_159_NOT_GREEN_solely_due_to_RP": True,
            "r151_maximum_retained_at_r159": True,
            "first_GREEN_remains_block_120_127": prior_scores[120].qualifies,
            "r143_was_repeat_GREEN": parent_scores[136].qualifies,
            "interpretation": "r151 raises K above 2 while failing only RP; r159 is the fixed fallback and its block is below the r151 maximum. Descriptive only.",
        },
        "same_horizon_comparator": comparator,
        "next_sparse_observation": {
            "seal_on": [
                "natural nonzero/terminal status or public SAT model",
                "new K maximum above 2.008140884457963",
                "fixed fallback sequence 191",
            ],
            "resolved_event_triggers": {
                "first_GREEN_disjoint_block": "SATISFIED_AND_SEALED_AT_R127",
                "repeat_GREEN_is_not_a_new_first_GREEN_event": True,
            },
            "fixed_fallback_sequence": 191,
            "fallback_spacing_receipts": 32,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
            "policy_is_descriptive_monitoring_only": True,
        },
        "decision": {
            "block144_151_qualifies": False,
            "block152_159_qualifies": False,
            "new_K_maximum_triggered_at_r151": True,
            "new_K_maximum_triggered_at_r159": False,
            "first_GREEN_triggered": False,
            "fixed_fallback_r159_triggered": True,
            "classification": "R151_NEW_K_MAX_R159_FIXED_FALLBACK_DESCRIPTIVE_ONLY",
            "negative_routing_gate_authorized": False,
            "stop_authorized": False,
            "switch_authorized": False,
            "process_action_authorized": False,
        },
        "timing_and_resources": {
            "scientific_call_wall_seconds": 0,
            "solver_calls": 0,
            "new_processes": 0,
            "live_prefix_bytes_read": PREFIX_BYTES,
            "ACK_prefix_bytes_read": ACK_PREFIX_BYTES,
            "same_horizon_reference_bytes_read": 0,
            "generator_runtime_is_environment_dependent_and_not_a_scientific_metric": True,
            "measurement_command_documented_in_README": "/usr/bin/time -l make all",
        },
        "claim_boundary": {
            "scientific_calls": 0,
            "solver_calls": 0,
            "full_round_calls": 0,
            "process_table_inspections_or_signals": 0,
            "commands_read_or_written": 0,
            "ACK_prefix_bytes_read": len(ack_raw),
            "ACKs_validated": 160,
            "ACKs_written": 0,
            "checkpoint_and_PID_files_opened_read_only": True,
            "selector_artifacts_written": 0,
            "live_bytes_read": PREFIX_BYTES,
            "live_bytes_beyond_receipt159_read": 0,
            "archived_O1C0161_files_opened": 0,
            "archived_O1C0162_files_opened": 0,
            "same_horizon_scores_fabricated": False,
            "classification_is_fixed_r159_descriptive_only": True,
            "predictive_validity_claimed": False,
            "causal_proof_claimed": False,
            "scientific_result_claimed": False,
            "key_or_bit_recovery_claimed": False,
            "recovery_claimed": False,
            "negative_routing_claimed": False,
            "stop_or_switch_authorized": False,
        },
        "generator": {
            "path": str(Path(__file__).relative_to(ROOT)),
            "sha256": sha256_bytes(
                regular_bytes(Path(__file__), "generator", require_0444=False)
            ),
            "standard_library_only": True,
        },
    }


def result_bytes(value: Mapping[str, object]) -> bytes:
    return json.dumps(value, allow_nan=False, indent=2, sort_keys=True).encode() + b"\n"


def atomic_create(path: Path, payload: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o444,
        )
    except OSError as error:
        raise CheckpointError(
            f"cannot create exclusive temporary: {temporary}"
        ) from error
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
        directory_descriptor = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    finally:
        temporary.unlink(missing_ok=True)


def verify_result(value: Mapping[str, object]) -> str:
    actual = regular_bytes(RESULT, "immutable checkpoint", require_0444=True)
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
