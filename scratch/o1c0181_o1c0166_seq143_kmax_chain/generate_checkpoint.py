#!/usr/bin/env python3
"""Seal the O1C-0166 r135/r143 new-K-maximum chain."""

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
O1C0180_DIR = ROOT / "scratch/o1c0180_o1c0166_seq127_fallback"
O1C0180_CAPSULE = O1C0180_DIR / "O1C0180_O1C0166_SEQ127_FALLBACK_20260723.json"
O1C0180_GENERATOR = O1C0180_DIR / "generate_checkpoint.py"
RESULT = HERE / "O1C0181_O1C0166_SEQ143_KMAX_CHAIN_20260723.json"

SCHEMA = "o1c0181-o1c0166-seq143-kmax-chain-checkpoint-v1"
ATTEMPT_ID = "O1C-0181"
RECORDED_AT = "2026-07-23T04:24:00+02:00"

O1C0180_SOURCE_COMMIT = "b4dfcd6f0f221a2e08044ad3c3de3aa72750cd3b"
O1C0180_CAPSULE_SHA256 = (
    "db3c40558cda0c2408fc08587de3aa86b96872f86ef083c0bab9bb7a5c64ae36"
)
O1C0180_GENERATOR_SHA256 = (
    "a91ccf093fda008523f393dfe4ecfcbbc69bd594d8aadf9e2bbeb081293a5833"
)
O1C0180_CAPSULE_GIT_BLOB = "5a5a71b3695912bbef0439ca4724d07d84186fac"
O1C0180_GENERATOR_GIT_BLOB = "2eccda37c63cc00f82ab902576cb60068c56c02c"

PREFIX_BYTES = 226_327
PREFIX_LINES = 145
PREFIX_SHA256 = "913f11348081bde0069ec496903bc92efe15554219f01833847a34d1a7ad9e9a"
THROUGH_127_BYTES = 201_255
THROUGH_127_SHA256 = "bc586cb17108de3df1886c98f777e5d35c541f67346f436487a8a6bfe82d97ef"
THROUGH_135_BYTES = 213_791
THROUGH_135_SHA256 = "4955cb74fb7eeb79ce3daea0badf342ec69df8790426cc5e8c6c3e0a7f072f8f"
BLOCK_PINS = {
    128: (12_536, "3f8342386b2b6f0de556dd7586360247c226009062823cbb8603766bf242c4f1"),
    136: (12_536, "492303991ed47549b1d9b7221c49a1c14d5594a15ee8aaa4756faa12735dffb5"),
}

ACK_PREFIX_BYTES = 92_228
ACK_PREFIX_LINES = 144
ACK_PREFIX_SHA256 = "8ccd9f8915918573d0326df506bde8f5ea377602856f287fcb51007902f87130"
ACK_SCHEMA = "o1c0166-resident-m238-extended-selector-ack-v1"
CHECKPOINT_PROJECTION_BYTES = 258_637
CHECKPOINT_PROJECTION_SHA256 = (
    "8c42cc0afd7ddfc4fc1a6c79b1018490feb2d286f1a109ea18493d350fb69058"
)
PID_MANIFEST_SHA256 = "2b5c446a543c066a335f7c51f7b9c4889d28b9a7999ce4dc2e0ed3348a73dffa"
NATIVE_PID = 42_472
CONTROLLER_PID = 42_165
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
SELECTOR_GENERATION_AFTER_143 = 1_842

PINNED_K_MAXIMUM = 1.8010307030625372
PINNED_K_MAXIMUM_HEX = "0x1.cd105920bed81p+0"
PINNED_K_MAXIMUM_SQUARED = Fraction(
    101_133_353_601_823_690_735, 31_178_281_635_276_373_533
)
R135_K_MAXIMUM = 1.8844277276868444
R135_K_MAXIMUM_HEX = "0x1.e269db061730fp+0"
R135_K_MAXIMUM_SQUARED = Fraction(
    229_467_039_211_416_465_428_480, 64_619_164_770_023_415_217_863
)
R143_K_MAXIMUM = 1.8852913363595016
R143_K_MAXIMUM_HEX = "0x1.e2a273f918a04p+0"
R143_K_MAXIMUM_SQUARED = Fraction(
    5_077_881_251_752_040_202_240, 1_428_649_182_277_956_329_197
)
R135_OVER_PINNED = Fraction(
    126_773_435_083_628_505_650_546_285,
    412_464_128_727_059_459_335_619_529,
)
R143_OVER_PINNED = Fraction(
    20_263_199_922_966_381_442_765_375,
    65_236_407_610_358_319_860_122_611,
)
R143_OVER_R135 = Fraction(
    5_722_272_498_735_899_110_130_094_080,
    1_757_691_103_120_674_581_979_006_572_373,
)

O1C0162_FINAL_SEQUENCE = 127
O1C0162_PREFIX_SHA256 = (
    "e87be31cbabab70db95cfd8668c5e2c8480559470ba426291cc51f7f2305d114"
)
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
    128: ScorePin(
        "d4d2331dd8ab5a03072980a6a7d5b70837089c66dc9c2968079c5d748563dd62",
        (
            1.467614044457573,
            2.419619704707494,
            0.3934162297271725,
            R135_K_MAXIMUM,
            False,
        ),
        R135_K_MAXIMUM_HEX,
        (True, False, True, True),
    ),
    136: ScorePin(
        "09c0e0f92e025e2a390e97b3043e559434145941e7fe72adaf29f51975b9e774",
        (
            1.5101741792842946,
            2.353585084229601,
            0.38728685366634935,
            R143_K_MAXIMUM,
            True,
        ),
        R143_K_MAXIMUM_HEX,
        (True, True, True, True),
    ),
}

EXACT_SCORES = {
    128: (
        (
            Fraction(437_008_042_711, 4_195_328),
            Fraction(3_229, 2_048),
            Fraction(79_004_151_885_078_399, 420_821_431_598_186_320),
        ),
        (
            Fraction(1_748_032_170_844, 1_191_070_756_951),
            Fraction(131_271_633_920, 54_253_002_513),
            Fraction(
                22_905_003_736_908_921_525_069_609_338_949,
                58_220_790_110_243_173_897_556_345_426_530,
            ),
            R135_K_MAXIMUM_SQUARED,
        ),
    ),
    136: (
        (
            Fraction(878_283_351, 8_194),
            Fraction(27_200_771, 16_781_312),
            Fraction(27_910_638_637_878_692, 151_020_959_405_977_661),
        ),
        (
            Fraction(58_023_364_608, 38_421_637_321),
            Fraction(262_543_267_840, 111_550_361_871),
            Fraction(
                453_146_106_306_961_315_576_672_923_733_152,
                1_170_052_900_110_444_335_899_594_317_075_439,
            ),
            R143_K_MAXIMUM_SQUARED,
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


def load_o1c0180() -> tuple[Mapping[str, Any], Any, Any, Any]:
    global _PARENT
    capsule_payload = pinned_bytes(
        O1C0180_CAPSULE,
        O1C0180_CAPSULE_SHA256,
        "O1C-0180 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0180_GENERATOR,
        O1C0180_GENERATOR_SHA256,
        "O1C-0180 generator",
        require_0444=False,
    )
    if (
        git_blob_oid(capsule_payload) != O1C0180_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0180_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0180 committed blob identity differs")
    capsule = strict_json(capsule_payload, "O1C-0180 capsule")
    source = mapping(capsule.get("source"), "O1C-0180 source")
    prefixes = mapping(source.get("prefixes"), "O1C-0180 prefixes")
    through127 = mapping(
        prefixes.get("header_and_receipts_0_127"), "O1C-0180 through127"
    )
    generator = mapping(capsule.get("generator"), "O1C-0180 generator envelope")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0180 policy")
    resolved = mapping(policy.get("resolved_event_triggers"), "O1C-0180 resolved")
    trajectory = mapping(capsule.get("trajectory"), "O1C-0180 trajectory")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0180 claims")
    if (
        capsule.get("schema") != "o1c0180-o1c0166-seq127-fallback-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0180"
        or capsule.get("classification")
        != "IMMUTABLE_ZERO_SCIENCE_R119_KMAX_R127_FIRST_GREEN_AND_FIXED_FALLBACK"
        or through127
        != {
            "bytes": THROUGH_127_BYTES,
            "line_count": 129,
            "sha256": THROUGH_127_SHA256,
        }
        or generator.get("sha256") != O1C0180_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != 159
        or resolved.get("first_GREEN_disjoint_block") != "SATISFIED_AND_SEALED_AT_R127"
        or trajectory.get("new_K_maximum") != PINNED_K_MAXIMUM
        or claims.get("scientific_calls") != 0
        or claims.get("solver_calls") != 0
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0180 pinned contract differs")
    if _PARENT is None:
        name = "_o1c0180_pinned_a91ccf09"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0180_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0180_GENERATOR), "exec"),
                module.__dict__,
            )
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _PARENT = module
    _, _, base, analyzer = _PARENT.load_o1c0179()
    return capsule, _PARENT, base, analyzer


def prefix_document(payload: bytes, line_count: int) -> dict[str, object]:
    return {
        "bytes": len(payload),
        "line_count": line_count,
        "sha256": sha256_bytes(payload),
    }


def read_candidate(base: Any, analyzer: Any, path: Path = LIVE) -> Any:
    raw = pread_exact(path, PREFIX_BYTES, "O1C-0166 r143 prefix")
    try:
        snapshot = base.parse_trace(
            path,
            raw,
            PREFIX_SHA256,
            144,
            analyzer.O1C0166_IDENTITY,
            analyzer,
            "O1C-0166 r143 prefix",
        )
    except base.CheckpointError as error:
        raise CheckpointError(
            f"O1C-0166 r143 prefix: pinned validation failed: {error}"
        ) from error
    nested = {
        127: (b"".join(snapshot.lines[:129]), THROUGH_127_BYTES, THROUGH_127_SHA256),
        135: (b"".join(snapshot.lines[:137]), THROUGH_135_BYTES, THROUGH_135_SHA256),
        143: (snapshot.raw, PREFIX_BYTES, PREFIX_SHA256),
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
        or score.routing_state != ("GREEN" if pin.values[4] else "NOT_GREEN")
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
) -> tuple[dict[int, Any], dict[int, Any]]:
    prior_scores = parent.score_candidate(snapshot, parent_capsule, analyzer)
    if not prior_scores[120].qualifies:
        raise ImplementationDefect("O1C-0180 first GREEN at r127 differs")
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    new_scores = {
        start: analyzer.window_score(snapshot.trace.receipts, start, baseline)
        for start in (128, 136)
    }
    for start, score in new_scores.items():
        validate_score(score, start)
    if not (
        new_scores[128].score_squared
        == R135_K_MAXIMUM_SQUARED
        > PINNED_K_MAXIMUM_SQUARED
        and not new_scores[128].qualifies
        and new_scores[128].rp < Fraction(3, 2)
        and new_scores[128].rd >= 2
        and new_scores[128].rw <= Fraction(5, 4)
        and new_scores[136].score_squared
        == R143_K_MAXIMUM_SQUARED
        > R135_K_MAXIMUM_SQUARED
        and new_scores[136].qualifies
        and R135_K_MAXIMUM_SQUARED - PINNED_K_MAXIMUM_SQUARED == R135_OVER_PINNED
        and R143_K_MAXIMUM_SQUARED - PINNED_K_MAXIMUM_SQUARED == R143_OVER_PINNED
        and R143_K_MAXIMUM_SQUARED - R135_K_MAXIMUM_SQUARED == R143_OVER_R135
    ):
        raise ImplementationDefect("r135/r143 new-K-maximum chain differs")
    return prior_scores, new_scores


def read_ack_prefix(
    snapshot: Any, path: Path = ACKS
) -> tuple[bytes, tuple[Mapping[str, Any], ...]]:
    raw = pread_exact(path, ACK_PREFIX_BYTES, "O1C-0166 ACK0..143 prefix")
    if sha256_bytes(raw) != ACK_PREFIX_SHA256 or not raw.endswith(b"\n"):
        raise CheckpointError("O1C-0166 ACK0..143 exact prefix identity differs")
    lines = tuple(raw.splitlines(keepends=True))
    if len(lines) != ACK_PREFIX_LINES or any(
        not line.endswith(b"\n") for line in lines
    ):
        raise CheckpointError("O1C-0166 ACK0..143 framing differs")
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
        integer(objects[-1].get("selector_generation"), "ACK143 generation")
        != SELECTOR_GENERATION_AFTER_143
    ):
        raise CheckpointError("O1C-0166 ACK143 selector generation differs")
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
    if not isinstance(attempts_value, list) or len(attempts_value) < 144:
        raise CheckpointError("O1C-0166 checkpoint does not reach sequence143")
    attempts = attempts_value[:144]
    if (
        checkpoint.get("schema") != "o1c0166-resident-m238-extended-checkpoint-v1"
        or checkpoint.get("attempt_id") != "O1C-0166"
        or integer(checkpoint.get("native_pid"), "checkpoint native PID") != NATIVE_PID
        or checkpoint.get("single_native_pid") is not True
        or checkpoint.get("same_solver_instance") is not True
        or integer(checkpoint.get("active_generation"), "checkpoint generation") != 0
        or integer(checkpoint.get("attempt_count"), "checkpoint count") < 144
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
        raise CheckpointError("O1C-0166 checkpoint attempts0..143 projection differs")
    if len(ack_objects) != 144:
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
        "ACK_headerless_prefix_0_143": prefix_document(ack_raw, ACK_PREFIX_LINES),
        "ACK_sequences": {"first": 0, "last": 143, "contiguous": True},
        "all_receipt_ingested": True,
        "checkpoint_path": str(CHECKPOINT.relative_to(ROOT)),
        "checkpoint_projection_0_143_bytes": CHECKPOINT_PROJECTION_BYTES,
        "checkpoint_projection_0_143_sha256": CHECKPOINT_PROJECTION_SHA256,
        "checkpoint_validated_at_least_through_sequence": 143,
        "checkpoint_later_attempt_semantics_excluded_from_classification": True,
        "PID_manifest_path": str(PID_MANIFEST.relative_to(ROOT)),
        "PID_manifest_sha256": PID_MANIFEST_SHA256,
        "controller_pid": CONTROLLER_PID,
        "native_pid": NATIVE_PID,
        "single_native_pid_through_sequence143": True,
        "same_solver_instance_through_sequence143": True,
        "PID_identity_unchanged_through_sequence143": True,
        "access_mode": "read-only validation; no writes or process signals",
    }


def no_same_horizon_comparator(parent_capsule: Mapping[str, Any]) -> dict[str, object]:
    comparator = mapping(
        parent_capsule.get("same_horizon_comparator"), "O1C-0180 comparator"
    )
    sources = mapping(comparator.get("sources"), "O1C-0180 comparator sources")
    o1c0162 = mapping(
        sources.get("later_terminal_O1C0162_prefix"), "O1C-0180 O1C-0162 source"
    )
    ref_prefix = mapping(
        o1c0162.get("header_and_receipts_0_127"), "O1C-0180 O1C-0162 prefix"
    )
    o1c0161 = mapping(sources.get("successful_O1C0161"), "O1C-0180 O1C-0161 source")
    if (
        ref_prefix.get("sha256") != O1C0162_PREFIX_SHA256
        or o1c0161.get("coverage") != "NOT_COVERED_TERMINAL_AT_SEQUENCE_106"
        or o1c0161.get("files_opened_by_O1C0180") != 0
    ):
        raise CheckpointError("pinned reference endpoint contract differs")
    return {
        "coverage": {
            "128..135": {
                "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
                "O1C0162": "NOT_COVERED_ARCHIVED_TRACE_ENDS_AT_SEQUENCE_127",
            },
            "136..143": {
                "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
                "O1C0162": "NOT_COVERED_ARCHIVED_TRACE_ENDS_AT_SEQUENCE_127",
            },
        },
        "source_of_boundaries": "SHA/Git-blob-pinned O1C-0180 capsule and inherited immutable chain",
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
    parent_capsule, parent, base, analyzer = load_o1c0180()
    snapshot = read_candidate(base, analyzer)
    ack_raw, ack_objects = read_ack_prefix(snapshot)
    provenance = read_provenance(snapshot, ack_raw, ack_objects)
    prior_scores, new_scores = score_candidate(
        snapshot, parent_capsule, parent, analyzer
    )
    comparator = no_same_horizon_comparator(parent_capsule)
    parent_formula = mapping(parent_capsule.get("formula"), "O1C-0180 formula")
    parent_trajectory = mapping(parent_capsule.get("trajectory"), "O1C-0180 trajectory")
    old_k = parent_trajectory.get("disjoint_K_through_r127")
    if not isinstance(old_k, list):
        raise ImplementationDefect("O1C-0180 disjoint K trajectory differs")
    all_k = [*old_k, new_scores[128].k, new_scores[136].k]
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": RECORDED_AT,
        "classification": "IMMUTABLE_ZERO_SCIENCE_R135_R143_NEW_K_MAXIMUM_CHAIN",
        "candidate": "O1C-0166",
        "classification_events": [
            {
                "receipt_horizon": 135,
                "trigger": "PREDEFINED_NEW_K_MAXIMUM_EVENT",
                "K": R135_K_MAXIMUM,
                "prior_K_maximum": PINNED_K_MAXIMUM,
                "earliest_predefined_event_in_bounded_snapshot": True,
            },
            {
                "receipt_horizon": 143,
                "trigger": "PREDEFINED_NEW_K_MAXIMUM_EVENT",
                "K": R143_K_MAXIMUM,
                "prior_K_maximum": R135_K_MAXIMUM,
                "raises_same_snapshot_K_maximum_again": True,
            },
        ],
        "non_event_observations": {
            "block_136_143_routing_state": "GREEN",
            "repeat_GREEN_after_first_at_r127": True,
            "repeat_GREEN_is_not_a_new_first_GREEN_event": True,
            "fixed_fallback_r159_reached": False,
            "natural_nonzero_terminal_or_public_SAT_observed": False,
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": "one bounded os.pread of exactly 226,327 bytes at offset zero; ends at the receipt143 newline",
            "prefixes": {
                "header_and_receipts_0_127_nested_O1C0180": prefix_document(
                    b"".join(snapshot.lines[:129]), 129
                ),
                "header_and_receipts_0_135": prefix_document(
                    b"".join(snapshot.lines[:137]), 137
                ),
                "header_and_receipts_0_143": prefix_document(snapshot.raw, 145),
                **{
                    f"block_{start}_{start + 7}": prefix_document(
                        base.block_bytes(snapshot, start), 8
                    )
                    for start in (128, 136)
                },
            },
            "later_appends_permitted_and_ignored": True,
            "bytes_after_receipt143_read_hashed_or_interpreted": False,
            "prefix_mutation_or_truncation_permitted": False,
        },
        "pinned_O1C0180": {
            "capsule_path": str(O1C0180_CAPSULE.relative_to(ROOT)),
            "capsule_sha256": O1C0180_CAPSULE_SHA256,
            "capsule_git_blob_oid": O1C0180_CAPSULE_GIT_BLOB,
            "generator_path": str(O1C0180_GENERATOR.relative_to(ROOT)),
            "generator_sha256": O1C0180_GENERATOR_SHA256,
            "generator_git_blob_oid": O1C0180_GENERATOR_GIT_BLOB,
            "source_commit": O1C0180_SOURCE_COMMIT,
            "nested_r127_prefix_sha256": THROUGH_127_SHA256,
            "load_method": "SHA/Git-blob-verified source compiled and executed in memory",
        },
        "receipt_and_process_provenance": provenance,
        "receipt_boundary": {
            "validated_status0_receipts": 144,
            "first_command_sequence": 0,
            "last_command_sequence": 143,
            "contiguous": True,
            "status_trajectory": "144 x status0",
            "terminal_or_SAT_at_or_before_sequence143": False,
            "receipt143_ACKed_and_ingested": True,
            "native_pid_unchanged": True,
        },
        "formula": dict(parent_formula),
        "windows": {
            **dict(mapping(parent_capsule.get("windows"), "O1C-0180 windows")),
            "block_128_135": new_scores[128].document(),
            "block_136_143": new_scores[136].document(),
        },
        "trajectory": {
            "disjoint_post_baseline_ranges": [
                f"{start}-{start + 7}" for start in range(8, 137, 8)
            ],
            "disjoint_K_through_r143": all_k,
            "checkpoint_K": [new_scores[128].k, new_scores[136].k],
            "pinned_K_maximum_at_r127": PINNED_K_MAXIMUM,
            "pinned_K_maximum_float_hex": PINNED_K_MAXIMUM_HEX,
            "pinned_K_maximum_squared": fraction_document(PINNED_K_MAXIMUM_SQUARED),
            "r135_K_maximum": R135_K_MAXIMUM,
            "r135_K_maximum_float_hex": R135_K_MAXIMUM_HEX,
            "r135_K_maximum_squared": fraction_document(R135_K_MAXIMUM_SQUARED),
            "r135_K_squared_improvement_over_pinned": fraction_document(
                R135_OVER_PINNED
            ),
            "r143_K_maximum": R143_K_MAXIMUM,
            "r143_K_maximum_float_hex": R143_K_MAXIMUM_HEX,
            "r143_K_maximum_squared": fraction_document(R143_K_MAXIMUM_SQUARED),
            "r143_K_squared_improvement_over_pinned": fraction_document(
                R143_OVER_PINNED
            ),
            "r143_K_squared_improvement_over_r135": fraction_document(R143_OVER_R135),
            "block_128_135_NOT_GREEN_solely_due_to_RP": True,
            "block_136_143_repeat_GREEN": True,
            "first_GREEN_remains_block_120_127": prior_scores[120].qualifies,
            "interpretation": "r135 raises the pinned K maximum while failing only RP; r143 is repeat GREEN and raises the K maximum again. Descriptive only.",
        },
        "same_horizon_comparator": comparator,
        "next_sparse_observation": {
            "seal_on": [
                "natural nonzero/terminal status or public SAT model",
                "new K maximum above 1.8852913363595016",
                "fixed fallback sequence 159",
            ],
            "resolved_event_triggers": {
                "first_GREEN_disjoint_block": "SATISFIED_AND_SEALED_AT_R127",
                "repeat_GREEN_is_not_a_new_first_GREEN_event": True,
            },
            "fixed_fallback_sequence": 159,
            "absolute_fallback_unchanged_from_O1C0180": True,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
            "policy_is_descriptive_monitoring_only": True,
        },
        "decision": {
            "block128_135_qualifies": False,
            "block136_143_qualifies": True,
            "new_K_maximum_triggered_at_r135": True,
            "new_K_maximum_triggered_again_at_r143": True,
            "first_GREEN_triggered": False,
            "repeat_GREEN_observed": True,
            "fixed_fallback_r159_triggered": False,
            "classification": "R135_R143_NEW_K_MAXIMUM_CHAIN_DESCRIPTIVE_ONLY",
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
            "ACKs_validated": 144,
            "ACKs_written": 0,
            "checkpoint_and_PID_files_opened_read_only": True,
            "selector_artifacts_written": 0,
            "live_bytes_read": PREFIX_BYTES,
            "live_bytes_beyond_receipt143_read": 0,
            "archived_O1C0161_files_opened": 0,
            "archived_O1C0162_files_opened": 0,
            "same_horizon_scores_fabricated": False,
            "classification_is_fixed_r143_descriptive_only": True,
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
