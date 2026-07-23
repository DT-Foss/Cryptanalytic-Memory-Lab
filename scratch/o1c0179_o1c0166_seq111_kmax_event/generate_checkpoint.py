#!/usr/bin/env python3
"""Seal the predefined O1C-0166 r111 new-K-maximum event."""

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
O1C0177_DIR = ROOT / "scratch/o1c0177_o1c0166_seq95_fallback"
O1C0177_CAPSULE = O1C0177_DIR / "O1C0177_O1C0166_SEQ95_FALLBACK_20260723.json"
O1C0177_GENERATOR = O1C0177_DIR / "generate_checkpoint.py"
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
RESULT = HERE / "O1C0179_O1C0166_SEQ111_KMAX_EVENT_20260723.json"

SCHEMA = "o1c0179-o1c0166-seq111-kmax-event-checkpoint-v1"
ATTEMPT_ID = "O1C-0179"
RECORDED_AT = "2026-07-23T03:32:00+02:00"
O1C0177_SOURCE_COMMIT = "3a2607f86b18dbf7033a6d126f992d03ad92a390"
O1C0177_CAPSULE_SHA256 = (
    "c41926b207f9a0188a09fc5c011224699ea1ab7536cea59fc71ac8e9bb893a38"
)
O1C0177_GENERATOR_SHA256 = (
    "2b8154b21897a9c53e02c6522c31d91c7e680a645261eea8db89867bb50a677d"
)
O1C0177_CAPSULE_GIT_BLOB = "3412504c50c9c6c11bba4fd7c1944c755925ae43"
O1C0177_GENERATOR_GIT_BLOB = "172644076b089225317bd895a8b82a7c8df04071"

PREFIX_BYTES = 176_183
PREFIX_LINES = 113
PREFIX_SHA256 = "e3aa4348a1ef827b314fd99e688a9c9fc6ddf6da559532a45d3a6a86f4f982a1"
THROUGH_95_BYTES = 151_135
THROUGH_95_SHA256 = "8d5d35e9429c06fcc20fa4126b3351770c90826b858447d02c59c91765f37893"
THROUGH_103_BYTES = 163_647
THROUGH_103_SHA256 = "27fb7440c1c9b67eace3eee9b7f2adda6bc2f145d7522813c114a65939ca3638"
BLOCK_PINS = {
    96: (12_512, "12de17f0100314faaeadf6951aeca0f35bc6c8ba701d5730a049d46126e75843"),
    104: (12_536, "719c77dadf65ec392f84ad09329ef3959aee06674de444817afa17ae2eedf5a8"),
}

ACK_PREFIX_BYTES = 71_684
ACK_PREFIX_LINES = 112
ACK_PREFIX_SHA256 = "092d6e8a5ee8b0b7b7efdfa6387f849db437a0f478de43ea16ff97338d6a7941"
ACK_SCHEMA = "o1c0166-resident-m238-extended-selector-ack-v1"
CHECKPOINT_PROJECTION_SHA256 = (
    "ef8ef1062f2c0aa5369337298899bd3410db6ce18e94f158b51f3dfecb666c1b"
)
PID_MANIFEST_SHA256 = "2b5c446a543c066a335f7c51f7b9c4889d28b9a7999ce4dc2e0ed3348a73dffa"
NATIVE_PID = 42_472
CONTROLLER_PID = 42_165
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
SELECTOR_GENERATION_AFTER_111 = 1_810

PRIOR_K_MAXIMUM = 1.7499074456632
PRIOR_K_MAXIMUM_HEX = "0x1.bff9ef32267ccp+0"
PRIOR_K_MAXIMUM_SQUARED = Fraction(
    72_846_312_215_996_126_045, 23_789_067_182_657_418_241
)
NEW_K_MAXIMUM = 1.7712969013969997
NEW_K_MAXIMUM_HEX = "0x1.c573b6b70199ap+0"
NEW_K_MAXIMUM_SQUARED = Fraction(12_856_155_466_661_570_560, 4_097_588_948_592_090_783)
K_SQUARED_IMPROVEMENT = Fraction(
    18_473_817_678_546_508_508_255_725,
    245_282_006_367_427_390_229_733_423,
)

O1C0161_FULL_BYTES = 168_478
O1C0161_FULL_LINES = 109
O1C0161_FULL_SHA256 = "dcd6dc5b3b142326232a36f66306758667d78fd6a6955d33fef607b071b68260"
O1C0161_BLOCK_96_PIN = (
    12_474,
    "a11a77435af122a770cb900c610458c349c4426d50b7578dd209213acbee56fe",
)
O1C0161_PARTIAL_104_106_PIN = (
    4_688,
    "7fdc7667c970c88146c5fb1abdbe9e941a406b2cdd4a6e48ff2c3a30ee2b33f5",
)
O1C0161_TERMINAL_RECEIPT_PIN = (
    1_564,
    "416b4053f702528401a4801b0e8560f66a8e0888c80c3c01d47c2f1fd7ed9f40",
)
O1C0161_FOOTER_PIN = (
    635,
    "54ffe77db025f4cb7bd9c4a9a4ba41bd58ac3344fe62560f02c44a8ffd57759c",
)

O1C0162_PREFIX_BYTES = 175_726
O1C0162_PREFIX_SHA256 = (
    "13678beb137d83139f2bece1ba8677b0206fc87385962e800f11a83392f24be7"
)
O1C0162_BLOCK_PINS = {
    96: (12_482, "06f067718bdf5ef5dc21cde6a7a50658f8ed8a73014e5f76758e786694d2325a"),
    104: (12_504, "aee32b35ee1155db98b5521eeac8479690cef0e7c6a841b6e04ce5b929583de5"),
}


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


SCORE_PINS: dict[tuple[str, int], ScorePin] = {
    ("candidate", 96): ScorePin(
        "ba31af902f0c2965e0aef05bb598f34a5166f227f2044f9a0b0f34eaa59c6472",
        (
            1.3321227807381841,
            2.053203344458445,
            0.39457798298923025,
            1.653819503041648,
            False,
        ),
        "0x1.a760b7070d049p+0",
        (False, False, True, True),
    ),
    ("candidate", 104): ScorePin(
        "d1980724f62c787479e57b92a6b5457eefcf7039b6492c59b04727d77af52656",
        (
            1.4317182361699559,
            2.191417720075871,
            0.38491069253079135,
            1.7712969013969997,
            False,
        ),
        NEW_K_MAXIMUM_HEX,
        (True, False, True, True),
    ),
    ("O1C-0161", 96): ScorePin(
        "5cf3cab32e0425ca60910175ebb94aed941a028e8f4ec35c2b6fa316b7a70bba",
        (
            1.6581281972621633,
            2.897834275443184,
            0.9117384285151453,
            2.1920266246341793,
            True,
        ),
        "0x1.1894541461edcp+1",
        (True, True, True, True),
    ),
    ("O1C-0162", 96): ScorePin(
        "07cd1199ce08912d9270f006d75f55c6ffbc3e2924e6dd096bfde5b9d6950569",
        (
            1.2953271317326964,
            2.6235630606165894,
            1.3701166405523575,
            1.3454821603559408,
            False,
        ),
        "0x1.587184d414879p+0",
        (False, False, True, False),
    ),
    ("O1C-0162", 104): ScorePin(
        "c3f4cbf1ac180209e6761f0325be90f1911606e30110363da327edd230ebbee0",
        (
            1.2820742861089716,
            2.3093661945181205,
            1.294334776071285,
            1.3294021508343217,
            False,
        ),
        "0x1.5453b30910c2bp+0",
        (False, False, True, False),
    ),
}

CANDIDATE_EXACT: dict[
    int,
    tuple[
        tuple[Fraction, Fraction, Fraction],
        tuple[Fraction, Fraction, Fraction, Fraction],
    ],
] = {
    96: (
        (
            Fraction(774_543_563, 8_192),
            Fraction(15_221, 8_192),
            Fraction(6_191_222_617_344_507, 32_880_906_182_934_208),
        ),
        (
            Fraction(774_543_563, 581_435_566),
            Fraction(525_086_535_680, 255_740_152_137),
            Fraction(
                12_564_780_668_086_171_948_946_115_439_599,
                31_843_592_926_544_811_102_606_439_802_824,
            ),
            Fraction(203_351_198_114_456_913_920, 74_348_210_053_351_352_271),
        ),
    ),
    104: (
        (
            Fraction(832_451_903, 8_192),
            Fraction(14_261, 8_192),
            Fraction(5_572_531_029_076_919, 30_338_403_700_866_290),
        ),
        (
            Fraction(832_451_903, 581_435_566),
            Fraction(525_086_535_680, 239_610_427_017),
            Fraction(
                45_236_706_527_272_284_049_832_223_441_132,
                117_525_201_053_367_789_537_527_003_596_355,
            ),
            NEW_K_MAXIMUM_SQUARED,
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
        while True:
            chunk = os.read(descriptor, 65_536)
            if not chunk:
                break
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
        return os.pread(descriptor, size, 0)
    finally:
        os.close(descriptor)


_PREVIOUS: Any | None = None


def load_o1c0177() -> tuple[Mapping[str, Any], Any, Any, Any]:
    global _PREVIOUS
    capsule_payload = pinned_bytes(
        O1C0177_CAPSULE,
        O1C0177_CAPSULE_SHA256,
        "O1C-0177 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0177_GENERATOR,
        O1C0177_GENERATOR_SHA256,
        "O1C-0177 generator",
        require_0444=False,
    )
    if (
        git_blob_oid(capsule_payload) != O1C0177_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0177_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0177 committed blob identity differs")
    capsule = strict_json(capsule_payload, "O1C-0177 capsule")
    source = mapping(capsule.get("source"), "O1C-0177 source")
    prefixes = mapping(source.get("prefixes"), "O1C-0177 prefixes")
    through95 = mapping(prefixes.get("header_and_receipts_0_95"), "O1C-0177 through95")
    generator = mapping(capsule.get("generator"), "O1C-0177 generator envelope")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0177 policy")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0177 claims")
    if (
        capsule.get("schema") != "o1c0177-o1c0166-seq95-fallback-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0177"
        or capsule.get("classification")
        != "IMMUTABLE_ZERO_SCIENCE_FIXED_R95_FALLBACK_CHECKPOINT"
        or through95
        != {
            "bytes": THROUGH_95_BYTES,
            "line_count": 97,
            "sha256": THROUGH_95_SHA256,
        }
        or generator.get("sha256") != O1C0177_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != 127
        or claims.get("scientific_calls") != 0
        or claims.get("solver_calls") != 0
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0177 pinned contract differs")
    if _PREVIOUS is None:
        name = "_o1c0177_pinned_2b8154b2"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0177_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0177_GENERATOR), "exec"),
                module.__dict__,
            )
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _PREVIOUS = module
    _, _, base, analyzer = _PREVIOUS.load_o1c0176()
    return capsule, _PREVIOUS, base, analyzer


def parse_prefix(
    base: Any,
    analyzer: Any,
    path: Path,
    raw: bytes,
    expected_sha256: str,
    identity: Any,
    label: str,
) -> Any:
    try:
        return base.parse_trace(
            path, raw, expected_sha256, 112, identity, analyzer, label
        )
    except base.CheckpointError as error:
        raise CheckpointError(
            f"{label}: pinned trace validation failed: {error}"
        ) from error


def prefix_document(payload: bytes, line_count: int) -> dict[str, object]:
    return {
        "bytes": len(payload),
        "line_count": line_count,
        "sha256": sha256_bytes(payload),
    }


def read_candidate(base: Any, analyzer: Any, path: Path = LIVE) -> Any:
    raw = pread_exact(path, PREFIX_BYTES, "O1C-0166 r111 prefix")
    snapshot = parse_prefix(
        base,
        analyzer,
        path,
        raw,
        PREFIX_SHA256,
        analyzer.O1C0166_IDENTITY,
        "O1C-0166 r111 prefix",
    )
    prefixes = {
        95: (b"".join(snapshot.lines[:97]), THROUGH_95_BYTES, THROUGH_95_SHA256),
        103: (
            b"".join(snapshot.lines[:105]),
            THROUGH_103_BYTES,
            THROUGH_103_SHA256,
        ),
        111: (snapshot.raw, PREFIX_BYTES, PREFIX_SHA256),
    }
    for end, (payload, expected_bytes, expected_sha256) in prefixes.items():
        if len(payload) != expected_bytes or sha256_bytes(payload) != expected_sha256:
            raise CheckpointError(f"candidate nested prefix through r{end} differs")
    for start, (expected_bytes, expected_sha256) in BLOCK_PINS.items():
        payload = base.block_bytes(snapshot, start)
        if len(payload) != expected_bytes or sha256_bytes(payload) != expected_sha256:
            raise CheckpointError(f"candidate block {start}..{start + 7} differs")
    return snapshot


def validate_score_pin(score: Any, label: str, start: int) -> None:
    pin = SCORE_PINS[(label, start)]
    document = score.document()
    thresholds = mapping(document.get("thresholds"), f"{label} {start} thresholds")
    expected_thresholds = {
        "K_at_least_1_75": pin.thresholds[0],
        "RP_at_least_1_5": pin.thresholds[1],
        "RD_at_least_2": pin.thresholds[2],
        "RW_at_most_1_25": pin.thresholds[3],
    }
    expected_state = "GREEN" if pin.values[4] else "NOT_GREEN"
    if (
        sha256_bytes(canonical_bytes(document)) != pin.document_sha256
        or (
            float(score.rp),
            float(score.rd),
            float(score.rw),
            score.k,
            score.qualifies,
        )
        != pin.values
        or score.k.hex() != pin.k_hex
        or thresholds != expected_thresholds
        or score.routing_state != expected_state
    ):
        raise ImplementationDefect(f"{label} exact score {start}..{start + 7} differs")


def validate_candidate_exact(score: Any, start: int) -> None:
    medians, relatives = CANDIDATE_EXACT[start]
    if (
        score.propagations_per_conflict,
        score.decisions_per_conflict,
        score.wall_us_per_propagation,
    ) != medians or (score.rp, score.rd, score.rw, score.score_squared) != relatives:
        raise ImplementationDefect(
            f"candidate Fraction metrics {start}..{start + 7} differ"
        )
    validate_score_pin(score, "candidate", start)


def score_candidate(
    snapshot: Any, previous: Mapping[str, Any], analyzer: Any
) -> tuple[Any, ...]:
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    scores = tuple(
        analyzer.window_score(snapshot.trace.receipts, start, baseline)
        for start in range(0, 105, 8)
    )
    old_windows = mapping(previous.get("windows"), "O1C-0177 windows")
    old_keys = (
        "baseline_0_7",
        "block_8_15",
        "block_16_23",
        "block_24_31",
        "block_32_39",
        "block_40_47",
        "block_48_55",
        "block_56_63",
        "block_64_71",
        "block_72_79",
        "block_80_87",
        "block_88_95",
    )
    for key, score in zip(old_keys, scores[:12], strict=True):
        if old_windows.get(key) != score.document():
            raise ImplementationDefect(f"O1C-0177 window {key} differs")
    score96, score104 = scores[12:]
    validate_candidate_exact(score96, 96)
    validate_candidate_exact(score104, 104)
    if not (
        score96.score_squared
        < PRIOR_K_MAXIMUM_SQUARED
        < score104.score_squared
        == NEW_K_MAXIMUM_SQUARED
        and score104.k == NEW_K_MAXIMUM
        and score104.rp < Fraction(3, 2)
        and score104.rd >= Fraction(2)
        and score104.rw <= Fraction(5, 4)
        and not score104.qualifies
    ):
        raise ImplementationDefect("predefined new-K-maximum event differs")
    if score104.score_squared - PRIOR_K_MAXIMUM_SQUARED != K_SQUARED_IMPROVEMENT:
        raise ImplementationDefect("exact K-squared improvement differs")
    return scores


def read_ack_prefix(
    snapshot: Any, path: Path = ACKS
) -> tuple[bytes, tuple[Mapping[str, Any], ...]]:
    raw = pread_exact(path, ACK_PREFIX_BYTES, "O1C-0166 ACK0..111 prefix")
    if (
        len(raw) != ACK_PREFIX_BYTES
        or sha256_bytes(raw) != ACK_PREFIX_SHA256
        or not raw.endswith(b"\n")
    ):
        raise CheckpointError("O1C-0166 ACK0..111 exact prefix identity differs")
    lines = tuple(raw.splitlines(keepends=True))
    if len(lines) != ACK_PREFIX_LINES or any(
        not line.endswith(b"\n") for line in lines
    ):
        raise CheckpointError("O1C-0166 ACK0..111 framing differs")
    objects = tuple(
        strict_json(line, f"O1C-0166 ACK line {index}")
        for index, line in enumerate(lines)
    )
    for sequence, (ack, receipt) in enumerate(
        zip(objects, snapshot.trace.receipts, strict=True)
    ):
        controller = mapping(ack.get("controller_ack"), f"ACK {sequence} controller")
        observed_generation = integer(
            receipt.get("observed_selector_generation"),
            f"receipt {sequence} observed generation",
        )
        selector_generation = integer(
            ack.get("selector_generation"), f"ACK {sequence} selector generation"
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
            or selector_generation != observed_generation + 1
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
            != observed_generation
            or integer(
                controller.get("selector_generation"),
                f"ACK {sequence} controller generation",
            )
            != selector_generation
            or controller.get("selector_order_sha256") != SELECTOR_ORDER_SHA256
        ):
            raise CheckpointError(f"O1C-0166 ACK {sequence} provenance differs")
    if integer(objects[-1].get("selector_generation"), "ACK111 generation") != (
        SELECTOR_GENERATION_AFTER_111
    ):
        raise CheckpointError("O1C-0166 ACK111 selector generation differs")
    return raw, objects


def read_provenance(
    snapshot: Any,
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
        or integer(pid.get("native_pid"), "PID manifest native PID") != NATIVE_PID
        or integer(pid.get("controller_pid"), "PID manifest controller PID")
        != CONTROLLER_PID
        or pid.get("single_native_pid") is not True
        or pid.get("one_cadical_instance") is not True
        or pid.get("scientific_wall_timeout_seconds") is not None
    ):
        raise CheckpointError("O1C-0166 PID manifest identity differs")
    checkpoint_payload = regular_bytes(
        checkpoint_path, "O1C-0166 checkpoint", require_0444=True
    )
    checkpoint = strict_json(checkpoint_payload, "O1C-0166 checkpoint")
    attempts_value = checkpoint.get("attempts")
    if not isinstance(attempts_value, list) or len(attempts_value) < 112:
        raise CheckpointError("O1C-0166 checkpoint does not reach sequence111")
    attempts = attempts_value[:112]
    if (
        checkpoint.get("schema") != "o1c0166-resident-m238-extended-checkpoint-v1"
        or checkpoint.get("attempt_id") != "O1C-0166"
        or integer(checkpoint.get("native_pid"), "checkpoint native PID") != NATIVE_PID
        or checkpoint.get("single_native_pid") is not True
        or checkpoint.get("same_solver_instance") is not True
        or integer(checkpoint.get("active_generation"), "checkpoint generation") != 0
        or integer(checkpoint.get("attempt_count"), "checkpoint attempt count") < 112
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
    if sha256_bytes(canonical_bytes(projection)) != CHECKPOINT_PROJECTION_SHA256:
        raise CheckpointError("O1C-0166 checkpoint attempts0..111 projection differs")
    if len(ack_objects) != 112:
        raise ImplementationDefect("ACK projection length differs")
    for sequence, (attempt_value, ack, receipt_line) in enumerate(
        zip(attempts, ack_objects, snapshot.trace.receipt_lines, strict=True)
    ):
        attempt = mapping(attempt_value, f"checkpoint attempt {sequence}")
        if (
            integer(attempt.get("attempt_index"), f"attempt {sequence} index")
            != sequence
            or attempt.get("status") != 0
            or integer(attempt.get("native_pid"), f"attempt {sequence} native PID")
            != NATIVE_PID
            or attempt.get("same_native_pid") is not True
            or attempt.get("receipt_sha256") != sha256_bytes(receipt_line)
            or attempt.get("selector_ACK") != ack
        ):
            raise CheckpointError(f"checkpoint attempt {sequence} provenance differs")
    if snapshot.trace.header.get("native_pid") != NATIVE_PID:
        raise CheckpointError("live header native PID differs from manifest")
    return {
        "ACK_path": str(ACKS.relative_to(ROOT)),
        "ACK_headerless_prefix_0_111": {
            "bytes": ACK_PREFIX_BYTES,
            "line_count": ACK_PREFIX_LINES,
            "sha256": ACK_PREFIX_SHA256,
        },
        "ACK_sequences": {"first": 0, "last": 111, "contiguous": True},
        "all_receipt_ingested": True,
        "checkpoint_path": str(CHECKPOINT.relative_to(ROOT)),
        "checkpoint_projection_0_111_sha256": CHECKPOINT_PROJECTION_SHA256,
        "checkpoint_validated_at_least_through_sequence": 111,
        "checkpoint_later_attempt_semantics_excluded_from_classification": True,
        "PID_manifest_path": str(PID_MANIFEST.relative_to(ROOT)),
        "PID_manifest_sha256": PID_MANIFEST_SHA256,
        "controller_pid": CONTROLLER_PID,
        "native_pid": NATIVE_PID,
        "single_native_pid_through_sequence111": True,
        "same_solver_instance_through_sequence111": True,
        "PID_identity_unchanged_through_sequence111": True,
        "access_mode": "read-only validation; no writes or process signals",
    }


def validate_o1c0161_terminal_reference(
    analyzer: Any,
) -> tuple[bytes, tuple[bytes, ...], Any, Any]:
    raw = pinned_bytes(
        O1C0161_LIVE,
        O1C0161_FULL_SHA256,
        "O1C-0161 complete terminal trace",
        require_0444=True,
    )
    if len(raw) != O1C0161_FULL_BYTES or not raw.endswith(b"\n"):
        raise CheckpointError("O1C-0161 complete terminal framing differs")
    lines = tuple(raw.splitlines(keepends=True))
    if len(lines) != O1C0161_FULL_LINES or any(
        not line.endswith(b"\n") for line in lines
    ):
        raise CheckpointError("O1C-0161 complete terminal line count differs")
    objects = tuple(
        strict_json(line, f"O1C-0161 terminal line {index}")
        for index, line in enumerate(lines)
    )
    snapshot = analyzer.JsonlSnapshot(
        O1C0161_LIVE, raw, lines, objects, sha256_bytes(raw)
    )
    try:
        trace = analyzer.validate_trace(
            snapshot,
            analyzer.O1C0161_IDENTITY,
            require_footer=True,
            expected_statuses=[0] * 106 + [20],
        )
    except analyzer.AnalysisError as error:
        raise CheckpointError(
            f"O1C-0161 complete terminal validation failed: {error}"
        ) from error
    block96 = b"".join(trace.receipt_lines[96:104])
    partial104 = b"".join(trace.receipt_lines[104:107])
    terminal_line = trace.receipt_lines[106]
    footer_line = lines[-1]
    if (
        (len(block96), sha256_bytes(block96)) != O1C0161_BLOCK_96_PIN
        or (len(partial104), sha256_bytes(partial104)) != O1C0161_PARTIAL_104_106_PIN
        or (len(terminal_line), sha256_bytes(terminal_line))
        != O1C0161_TERMINAL_RECEIPT_PIN
        or (len(footer_line), sha256_bytes(footer_line)) != O1C0161_FOOTER_PIN
    ):
        raise CheckpointError("O1C-0161 covered/terminal byte projection differs")
    terminal = trace.receipts[106]
    footer = mapping(trace.footer, "O1C-0161 footer")
    if (
        terminal.get("command_sequence") != 106
        or terminal.get("status") != 20
        or terminal.get("adopted_core") is not True
        or terminal.get("result_core_width") != 240
        or footer.get("terminal_detail") != "status20_exact_M240_core"
        or footer.get("query_count") != 107
    ):
        raise CheckpointError("O1C-0161 terminal context differs")
    baseline = analyzer.raw_window_medians(trace.receipts, 0)
    score96 = analyzer.window_score(trace.receipts, 96, baseline)
    validate_score_pin(score96, "O1C-0161", 96)
    return raw, lines, trace, score96


def read_o1c0162_reference(base: Any, analyzer: Any) -> tuple[Any, dict[int, Any]]:
    raw = pread_exact(O1C0162_LIVE, O1C0162_PREFIX_BYTES, "O1C-0162 r111 prefix")
    snapshot = parse_prefix(
        base,
        analyzer,
        O1C0162_LIVE,
        raw,
        O1C0162_PREFIX_SHA256,
        analyzer.O1C0162_IDENTITY,
        "O1C-0162 r111 prefix",
    )
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    scores: dict[int, Any] = {}
    for start in (96, 104):
        block = base.block_bytes(snapshot, start)
        if (len(block), sha256_bytes(block)) != O1C0162_BLOCK_PINS[start]:
            raise CheckpointError(f"O1C-0162 block {start}..{start + 7} differs")
        score = analyzer.window_score(snapshot.trace.receipts, start, baseline)
        validate_score_pin(score, "O1C-0162", start)
        scores[start] = score
    return snapshot, scores


def comparison_metric(score: Any) -> dict[str, object]:
    document = score.document()
    relative = mapping(document.get("relative"), "comparison relative metrics")
    return {
        "RP": relative["RP"],
        "RD": relative["RD"],
        "RW": relative["RW"],
        "K_squared": relative["K_squared"],
        "K": relative["K"],
        "K_float_hex": relative["K_float_hex"],
        "guards": document["thresholds"],
        "routing_state": document["routing_state"],
        "qualifies": document["qualifies"],
    }


def build_comparator(
    candidate: Mapping[int, Any], base: Any, analyzer: Any
) -> dict[str, object]:
    positive_raw, positive_lines, positive_trace, positive96 = (
        validate_o1c0161_terminal_reference(analyzer)
    )
    negative_snapshot, negative = read_o1c0162_reference(base, analyzer)
    if not (
        negative[96].k < candidate[96].k < positive96.k
        and negative[96].rp < candidate[96].rp < positive96.rp
        and candidate[96].rd < negative[96].rd < positive96.rd
        and candidate[96].rw < positive96.rw < negative[96].rw
        and candidate[104].k > negative[104].k
        and candidate[104].rp > negative[104].rp
        and candidate[104].rd < negative[104].rd
        and candidate[104].rw < negative[104].rw
    ):
        raise ImplementationDefect("same-horizon reference ordering differs")
    partial104 = b"".join(positive_trace.receipt_lines[104:107])
    terminal_line = positive_trace.receipt_lines[106]
    footer_line = positive_lines[-1]
    return {
        "sources": {
            "successful_O1C0161_complete_terminal_trace": {
                "path": str(O1C0161_LIVE.relative_to(ROOT)),
                "full_trace": prefix_document(positive_raw, O1C0161_FULL_LINES),
                "complete_block_96_103": prefix_document(
                    b"".join(positive_trace.receipt_lines[96:104]), 8
                ),
                "partial_104_106_before_terminal": prefix_document(partial104, 3),
                "terminal_receipt_106": {
                    **prefix_document(terminal_line, 1),
                    "status": 20,
                    "adopted_core": True,
                    "result_core_width": 240,
                },
                "footer": {
                    **prefix_document(footer_line, 1),
                    "terminal_detail": "status20_exact_M240_core",
                    "query_count": 107,
                },
            },
            "later_terminal_O1C0162_prefix": {
                "path": str(O1C0162_LIVE.relative_to(ROOT)),
                "header_and_receipts_0_111": prefix_document(
                    negative_snapshot.raw, 113
                ),
                "blocks": {
                    f"{start}..{start + 7}": prefix_document(
                        base.block_bytes(negative_snapshot, start), 8
                    )
                    for start in (96, 104)
                },
                "bytes_after_receipt111_read_hashed_or_interpreted": False,
            },
        },
        "coverage": {
            "96..103": {
                "O1C0161": "COMPLETE_EIGHT_RECEIPT_WINDOW_SCORED",
                "O1C0162": "COMPLETE_EIGHT_RECEIPT_WINDOW_SCORED",
            },
            "104..111": {
                "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
                "O1C0161_available_receipts": [104, 105, 106],
                "O1C0161_terminal_status": 20,
                "O1C0161_score_fabricated": False,
                "O1C0162": "COMPLETE_EIGHT_RECEIPT_WINDOW_SCORED",
            },
        },
        "metrics": {
            "96..103": {
                "successful_O1C0161": comparison_metric(positive96),
                "event_O1C0166": comparison_metric(candidate[96]),
                "later_terminal_O1C0162": comparison_metric(negative[96]),
            },
            "104..111": {
                "event_O1C0166": comparison_metric(candidate[104]),
                "later_terminal_O1C0162": comparison_metric(negative[104]),
            },
        },
        "ordering": {
            "r103_candidate_between_references_on_K_RP": True,
            "r103_candidate_RD_below_both_references": True,
            "r111_candidate_above_O1C0162_on_K_RP": True,
            "r111_candidate_below_O1C0162_on_RD_RW": True,
            "O1C0161_r111_comparison_omitted_due_to_r106_terminal": True,
            "RW_is_load_sensitive_and_not_a_causal_rank": True,
        },
        "claim_boundary": {
            "same_horizon_descriptive_only": True,
            "prediction_claimed": False,
            "causal_guarantee_claimed": False,
            "recovery_claimed": False,
            "routing_action_authorized": False,
        },
    }


def build_capsule() -> dict[str, object]:
    previous, _, base, analyzer = load_o1c0177()
    snapshot = read_candidate(base, analyzer)
    ack_raw, ack_objects = read_ack_prefix(snapshot)
    provenance = read_provenance(snapshot, ack_objects)
    scores = score_candidate(snapshot, previous, analyzer)
    new_scores = {96: scores[12], 104: scores[13]}
    comparator = build_comparator(new_scores, base, analyzer)
    previous_formula = mapping(previous.get("formula"), "O1C-0177 formula")
    expected_formula = {
        "K": "sqrt(RP*RD) / max(1,RW)",
        "K_minimum": {"decimal": 1.75, "fraction": "7/4"},
        "RD_minimum": {"decimal": 2.0, "fraction": "2/1"},
        "RP_minimum": {"decimal": 1.5, "fraction": "3/2"},
        "RW_maximum": {"decimal": 1.25, "fraction": "5/4"},
        "structural_score": "sqrt(RP*RD)",
        "window_size": 8,
    }
    if previous_formula != expected_formula:
        raise ImplementationDefect("O1C-0169 exact Fraction formula differs")
    old_trajectory = mapping(previous.get("trajectory"), "O1C-0177 trajectory")
    old_k = old_trajectory.get("disjoint_K_through_r95")
    if (
        not isinstance(old_k, list)
        or old_trajectory.get("prior_K_maximum") != PRIOR_K_MAXIMUM
        or old_trajectory.get("new_K_maximum_observed") is not False
    ):
        raise ImplementationDefect("O1C-0177 prior K trajectory differs")
    all_k = [*old_k, new_scores[96].k, new_scores[104].k]
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": RECORDED_AT,
        "classification": "IMMUTABLE_ZERO_SCIENCE_PREDEFINED_NEW_K_MAXIMUM_EVENT",
        "candidate": "O1C-0166",
        "classification_event": {
            "fixed_receipt_horizon": 111,
            "trigger": "PREDEFINED_NEW_K_MAXIMUM_EVENT",
            "natural_nonzero_or_terminal_observed": False,
            "public_SAT_model_observed": False,
            "first_GREEN_observed": False,
            "new_K_maximum_above_1_7499074456632_observed": True,
            "fallback_r127_observed": False,
            "descriptive_event_only": True,
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": (
                "one bounded os.pread of exactly 176,183 bytes at offset zero; "
                "ends at the receipt111 newline"
            ),
            "prefixes": {
                "header_and_receipts_0_95_nested_O1C0177": prefix_document(
                    b"".join(snapshot.lines[:97]), 97
                ),
                "header_and_receipts_0_103": prefix_document(
                    b"".join(snapshot.lines[:105]), 105
                ),
                "header_and_receipts_0_111": prefix_document(snapshot.raw, 113),
                **{
                    f"block_{start}_{start + 7}": prefix_document(
                        base.block_bytes(snapshot, start), 8
                    )
                    for start in (96, 104)
                },
            },
            "later_appends_permitted_and_ignored": True,
            "bytes_after_receipt111_read_hashed_or_interpreted": False,
            "prefix_mutation_or_truncation_permitted": False,
        },
        "pinned_O1C0177": {
            "capsule_path": str(O1C0177_CAPSULE.relative_to(ROOT)),
            "capsule_sha256": O1C0177_CAPSULE_SHA256,
            "capsule_git_blob_oid": O1C0177_CAPSULE_GIT_BLOB,
            "generator_path": str(O1C0177_GENERATOR.relative_to(ROOT)),
            "generator_sha256": O1C0177_GENERATOR_SHA256,
            "generator_git_blob_oid": O1C0177_GENERATOR_GIT_BLOB,
            "source_commit": O1C0177_SOURCE_COMMIT,
            "nested_r95_prefix_sha256": THROUGH_95_SHA256,
            "load_method": "SHA/Git-blob-verified source compiled and executed in memory",
        },
        "receipt_and_process_provenance": provenance,
        "receipt_boundary": {
            "validated_status0_receipts": 112,
            "first_command_sequence": 0,
            "last_command_sequence": 111,
            "contiguous": True,
            "status_trajectory": "112 x status0",
            "terminal_or_SAT_at_or_before_sequence111": False,
            "receipt111_ACKed_and_ingested": True,
            "native_pid_unchanged": True,
        },
        "formula": dict(previous_formula),
        "windows": {
            **dict(mapping(previous.get("windows"), "O1C-0177 windows")),
            "block_96_103": new_scores[96].document(),
            "block_104_111": new_scores[104].document(),
        },
        "trajectory": {
            "disjoint_post_baseline_ranges": [
                f"{start}-{start + 7}" for start in range(8, 105, 8)
            ],
            "disjoint_K_through_r111": all_k,
            "new_event_horizon_K": [new_scores[96].k, new_scores[104].k],
            "prior_K_maximum": PRIOR_K_MAXIMUM,
            "prior_K_maximum_float_hex": PRIOR_K_MAXIMUM_HEX,
            "prior_K_maximum_squared": {
                "fraction": (
                    f"{PRIOR_K_MAXIMUM_SQUARED.numerator}/"
                    f"{PRIOR_K_MAXIMUM_SQUARED.denominator}"
                ),
                "decimal": float(PRIOR_K_MAXIMUM_SQUARED),
            },
            "new_K_maximum": NEW_K_MAXIMUM,
            "new_K_maximum_float_hex": NEW_K_MAXIMUM_HEX,
            "new_K_maximum_squared": {
                "fraction": (
                    f"{NEW_K_MAXIMUM_SQUARED.numerator}/"
                    f"{NEW_K_MAXIMUM_SQUARED.denominator}"
                ),
                "decimal": float(NEW_K_MAXIMUM_SQUARED),
            },
            "K_squared_improvement_over_prior_maximum": {
                "fraction": (
                    f"{K_SQUARED_IMPROVEMENT.numerator}/"
                    f"{K_SQUARED_IMPROVEMENT.denominator}"
                ),
                "decimal": float(K_SQUARED_IMPROVEMENT),
            },
            "new_K_maximum_observed": True,
            "new_K_maximum_block": "104..111",
            "block_104_111_is_NOT_GREEN_solely_due_to_RP": True,
            "interpretation": (
                "At the predefined r111 event horizon, block 104..111 sets a new "
                "pinned K maximum while remaining NOT_GREEN solely because RP fails; "
                "descriptive only."
            ),
        },
        "same_horizon_comparator": comparator,
        "next_sparse_observation": {
            "seal_on": [
                "natural nonzero/terminal status or public SAT model",
                "first GREEN disjoint block",
                "new K maximum above 1.7712969013969997",
                "fixed fallback sequence 127",
            ],
            "fixed_fallback_sequence": 127,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
            "policy_is_descriptive_monitoring_only": True,
        },
        "decision": {
            "block96_103_qualifies": False,
            "block104_111_qualifies": False,
            "first_GREEN_triggered": False,
            "new_K_maximum_triggered": True,
            "fallback_r127_triggered": False,
            "classification": "PREDEFINED_NEW_K_MAXIMUM_DESCRIPTIVE_EVENT_ONLY",
            "negative_routing_gate_authorized": False,
            "stop_authorized": False,
            "switch_authorized": False,
            "process_action_authorized": False,
        },
        "claim_boundary": {
            "scientific_calls": 0,
            "solver_calls": 0,
            "full_round_calls": 0,
            "process_table_inspections_or_signals": 0,
            "commands_read_or_written": 0,
            "ACK_prefix_bytes_read": len(ack_raw),
            "ACKs_validated": 112,
            "ACKs_written": 0,
            "checkpoint_and_PID_files_opened_read_only": True,
            "selector_artifacts_written": 0,
            "live_bytes_read": PREFIX_BYTES,
            "live_bytes_beyond_receipt111_read": 0,
            "archived_O1C0161_terminal_bytes_read": O1C0161_FULL_BYTES,
            "archived_O1C0162_prefix_bytes_read": O1C0162_PREFIX_BYTES,
            "archived_reference_bytes_beyond_declared_boundaries_read": 0,
            "classification_is_fixed_r111_descriptive_only": True,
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
