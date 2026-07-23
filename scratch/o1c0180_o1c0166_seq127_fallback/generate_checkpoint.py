#!/usr/bin/env python3
"""Seal the O1C-0166 r127 fixed fallback and its earlier event triggers."""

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
O1C0179_DIR = ROOT / "scratch/o1c0179_o1c0166_seq111_kmax_event"
O1C0179_CAPSULE = O1C0179_DIR / "O1C0179_O1C0166_SEQ111_KMAX_EVENT_20260723.json"
O1C0179_GENERATOR = O1C0179_DIR / "generate_checkpoint.py"
O1C0162_LIVE = (
    ROOT
    / "scratch/o1c0162_resident_m238_compounding"
    / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_LIVE.jsonl"
)
RESULT = HERE / "O1C0180_O1C0166_SEQ127_FALLBACK_20260723.json"

SCHEMA = "o1c0180-o1c0166-seq127-fallback-checkpoint-v1"
ATTEMPT_ID = "O1C-0180"
RECORDED_AT = "2026-07-23T04:00:00+02:00"

O1C0179_SOURCE_COMMIT = "276325189dbb1e4c15cbdcabcb4f5742672b8c6b"
O1C0179_CAPSULE_SHA256 = (
    "40ff702512162a377306ea984bd85ad030176d12781b978ae008b5e0afd12a7d"
)
O1C0179_GENERATOR_SHA256 = (
    "a5c86b2bce4455831b32626fdee0e645de9fc1e24c9feb4718b61b1f22c240e5"
)
O1C0179_CAPSULE_GIT_BLOB = "ec78e87455691b9c62ca60a3dcd7d3cb502047c4"
O1C0179_GENERATOR_GIT_BLOB = "03c2f5b6af8eb77c3fddb8a7544685213f23556e"

PREFIX_BYTES = 201_255
PREFIX_LINES = 129
PREFIX_SHA256 = "bc586cb17108de3df1886c98f777e5d35c541f67346f436487a8a6bfe82d97ef"
THROUGH_111_BYTES = 176_183
THROUGH_111_SHA256 = "e3aa4348a1ef827b314fd99e688a9c9fc6ddf6da559532a45d3a6a86f4f982a1"
THROUGH_119_BYTES = 188_719
THROUGH_119_SHA256 = "259f2c9777f40ad8da5d194fb6432eedb37e8a0651ab3e47da7af5f795303de9"
BLOCK_PINS = {
    112: (12_536, "4a1e76e751da987f65088e852a2484676a124491651a1d745b971ad65696efb4"),
    120: (12_536, "7722beef7b5544973f075c5f9c5527d7c44ea81f04ea2173db035e6ac6985da1"),
}

ACK_PREFIX_BYTES = 81_956
ACK_PREFIX_LINES = 128
ACK_PREFIX_SHA256 = "9e272c68af54be5838fa9a9300c16609ef815d1a089dd08f8281de3510c00e44"
ACK_SCHEMA = "o1c0166-resident-m238-extended-selector-ack-v1"
CHECKPOINT_PROJECTION_SHA256 = (
    "eba6bd37d7be8b82451de2e6bda7fe1f81e6eab762dcd5b8c74a8175b51f54ad"
)
PID_MANIFEST_SHA256 = "2b5c446a543c066a335f7c51f7b9c4889d28b9a7999ce4dc2e0ed3348a73dffa"
NATIVE_PID = 42_472
CONTROLLER_PID = 42_165
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
SELECTOR_GENERATION_AFTER_127 = 1_826

PRIOR_K_MAXIMUM = 1.7712969013969997
PRIOR_K_MAXIMUM_HEX = "0x1.c573b6b70199ap+0"
PRIOR_K_MAXIMUM_SQUARED = Fraction(
    12_856_155_466_661_570_560, 4_097_588_948_592_090_783
)
NEW_K_MAXIMUM = 1.8010307030625372
NEW_K_MAXIMUM_HEX = "0x1.cd105920bed81p+0"
NEW_K_MAXIMUM_SQUARED = Fraction(
    101_133_353_601_823_690_735, 31_178_281_635_276_373_533
)
K_SQUARED_IMPROVEMENT = NEW_K_MAXIMUM_SQUARED - PRIOR_K_MAXIMUM_SQUARED

O1C0162_PREFIX_BYTES = 200_734
O1C0162_PREFIX_SHA256 = (
    "e87be31cbabab70db95cfd8668c5e2c8480559470ba426291cc51f7f2305d114"
)
O1C0162_THROUGH_119_BYTES = 188_230
O1C0162_THROUGH_119_SHA256 = (
    "10435a180c651221b2d87420b02b8aef8763964e5be689bb45f2850231cfb3fb"
)
O1C0162_BLOCK_PINS = {
    112: (12_504, "e441788f75f15b50cd6c42f0c8d043204d6f257163bcd30ad1a157e767505530"),
    120: (12_504, "f53109b4ab3614730e912786ccca81928ccf5620578566896ec8dd1321c23db6"),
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
    ("candidate", 112): ScorePin(
        "e7be022aeb3d9523a2c3185e3cb7d61d044b56c32cc994418fe5ccc260cf01a2",
        (
            1.3246950337971484,
            2.4486478099612543,
            0.38033071961409703,
            NEW_K_MAXIMUM,
            False,
        ),
        NEW_K_MAXIMUM_HEX,
        (True, False, True, True),
    ),
    ("candidate", 120): ScorePin(
        "1912723ecec2b6d229e1fd3f3ced21e25aa66920046d5a1be34392a7d1544a4c",
        (
            1.5177997792127578,
            2.038072786357245,
            0.4001840333688134,
            1.7588025543399,
            True,
        ),
        "0x1.c240e25b02d9ap+0",
        (True, True, True, True),
    ),
    ("O1C-0162", 112): ScorePin(
        "a9ad7358f66cfe964d3d4fdc8cc91ce50be31ed2fed1b270c39220a32465cf92",
        (
            1.2149047301257059,
            2.692385914552272,
            1.4372954888807676,
            1.2583275462015073,
            False,
        ),
        "0x1.4221c10a97663p+0",
        (False, False, True, False),
    ),
    ("O1C-0162", 120): ScorePin(
        "defdf21a20096724b1e99f1359af65d29e3535659d3c9e4241984119e8081257",
        (
            1.3016906683042042,
            2.1134166674688633,
            1.1337714457678554,
            1.4629212378539764,
            False,
        ),
        "0x1.7682019934e81p+0",
        (False, False, True, True),
    ),
}

CANDIDATE_EXACT = {
    112: (
        (
            Fraction(788_902_758_317, 8_390_656),
            Fraction(6_383, 4_097),
            Fraction(6_987_343_773_462_050, 38_499_129_687_028_131),
        ),
        (
            Fraction(1_577_805_516_634, 1_191_070_756_951),
            Fraction(128_194_955, 52_353_366),
            Fraction(
                37_814_584_675_672_944_715_454_352_911_600,
                99_425_533_425_334_539_951_818_154_187_323,
            ),
            NEW_K_MAXIMUM_SQUARED,
        ),
    ),
    120: (
        (
            Fraction(106_341_584_231, 987_136),
            Fraction(7_667, 4_096),
            Fraction(1_142_352_426_795_839, 5_981_919_410_204_046),
        ),
        (
            Fraction(106_341_584_231, 70_062_985_703),
            Fraction(262_543_267_840, 128_819_377_599),
            Fraction(
                441_590_068_037_383_583_208_825_685_852,
                1_103_467_482_997_778_651_395_266_030_537,
            ),
            Fraction(27_919_267_031_289_353_431_040, 9_025_470_210_988_095_467_097),
        ),
    ),
}

REFERENCE_EXACT = {
    112: (
        (
            Fraction(1_664_363_967_747, 16_781_312),
            Fraction(11_703, 8_194),
            Fraction(7_422_567_479_537_041, 14_093_054_012_530_650),
        ),
        (
            Fraction(1_136_760_589_971_201, 935_678_791_746_560),
            Fraction(88_148_548_733, 32_739_938_304),
            Fraction(
                56_652_637_195_055_624_053_027_380_915_777,
                39_416_137_901_588_656_699_817_718_081_325,
            ),
            Fraction(
                692_886_205_293_982_774_234_909_534_658_117_228_646_845_747_199_715_209_621_340_083_139_440_725_402_007_875,
                437_597_172_552_826_332_944_530_230_043_373_686_532_598_273_717_376_354_953_908_636_810_380_106_916_691_968,
            ),
        ),
    ),
    120: (
        (
            Fraction(217_629_575, 2_048),
            Fraction(5_090_191, 2_797_568),
            Fraction(78_696_457_302_117_517, 189_420_374_721_735_939),
        ),
        (
            Fraction(121_796_435_174_665, 93_567_879_174_656),
            Fraction(21_515_389, 10_180_382),
            Fraction(
                1_201_299_107_448_768_045_019_368_936_885_498,
                1_059_560_206_718_011_978_700_731_328_401_859,
            ),
            Fraction(
                24_722_255_882_928_506_008_961_531_687_139_901_794_806_201_853_645_819_109_708_672_178_428_451_554_611_129_020_315,
                11_551_708_137_837_621_616_502_893_803_353_315_219_074_010_455_404_517_174_465_083_263_458_147_193_514_210_742_272,
            ),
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


def load_o1c0179() -> tuple[Mapping[str, Any], Any, Any, Any]:
    global _PARENT
    capsule_payload = pinned_bytes(
        O1C0179_CAPSULE, O1C0179_CAPSULE_SHA256, "O1C-0179 capsule", require_0444=True
    )
    generator_payload = pinned_bytes(
        O1C0179_GENERATOR,
        O1C0179_GENERATOR_SHA256,
        "O1C-0179 generator",
        require_0444=False,
    )
    if (
        git_blob_oid(capsule_payload) != O1C0179_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0179_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0179 committed blob identity differs")
    capsule = strict_json(capsule_payload, "O1C-0179 capsule")
    source = mapping(capsule.get("source"), "O1C-0179 source")
    prefixes = mapping(source.get("prefixes"), "O1C-0179 prefixes")
    through111 = mapping(
        prefixes.get("header_and_receipts_0_111"), "O1C-0179 through111"
    )
    generator = mapping(capsule.get("generator"), "O1C-0179 generator envelope")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0179 policy")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0179 claims")
    if (
        capsule.get("schema") != "o1c0179-o1c0166-seq111-kmax-event-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0179"
        or capsule.get("classification")
        != "IMMUTABLE_ZERO_SCIENCE_PREDEFINED_NEW_K_MAXIMUM_EVENT"
        or through111
        != {"bytes": THROUGH_111_BYTES, "line_count": 113, "sha256": THROUGH_111_SHA256}
        or generator.get("sha256") != O1C0179_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != 127
        or claims.get("scientific_calls") != 0
        or claims.get("solver_calls") != 0
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0179 pinned contract differs")
    if _PARENT is None:
        name = "_o1c0179_pinned_a5c86b2b"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0179_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0179_GENERATOR), "exec"),
                module.__dict__,
            )
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _PARENT = module
    _, _, base, analyzer = _PARENT.load_o1c0177()
    return capsule, _PARENT, base, analyzer


def prefix_document(payload: bytes, line_count: int) -> dict[str, object]:
    return {
        "bytes": len(payload),
        "line_count": line_count,
        "sha256": sha256_bytes(payload),
    }


def parse_trace(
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
            path, raw, expected_sha256, 128, identity, analyzer, label
        )
    except base.CheckpointError as error:
        raise CheckpointError(
            f"{label}: pinned trace validation failed: {error}"
        ) from error


def read_candidate(base: Any, analyzer: Any, path: Path = LIVE) -> Any:
    raw = pread_exact(path, PREFIX_BYTES, "O1C-0166 r127 prefix")
    snapshot = parse_trace(
        base,
        analyzer,
        path,
        raw,
        PREFIX_SHA256,
        analyzer.O1C0166_IDENTITY,
        "O1C-0166 r127 prefix",
    )
    nested = {
        111: (b"".join(snapshot.lines[:113]), THROUGH_111_BYTES, THROUGH_111_SHA256),
        119: (b"".join(snapshot.lines[:121]), THROUGH_119_BYTES, THROUGH_119_SHA256),
        127: (snapshot.raw, PREFIX_BYTES, PREFIX_SHA256),
    }
    for end, (payload, expected_bytes, expected_sha256) in nested.items():
        if len(payload) != expected_bytes or sha256_bytes(payload) != expected_sha256:
            raise CheckpointError(f"candidate nested prefix through r{end} differs")
    for start, pin in BLOCK_PINS.items():
        block = base.block_bytes(snapshot, start)
        if (len(block), sha256_bytes(block)) != pin:
            raise CheckpointError(f"candidate block {start}..{start + 7} differs")
    return snapshot


def validate_score(
    score: Any, label: str, start: int, exact: Mapping[int, Any]
) -> None:
    pin = SCORE_PINS[(label, start)]
    medians, relatives = exact[start]
    thresholds = mapping(
        score.document().get("thresholds"), f"{label} {start} thresholds"
    )
    expected_thresholds = {
        "K_at_least_1_75": pin.thresholds[0],
        "RP_at_least_1_5": pin.thresholds[1],
        "RD_at_least_2": pin.thresholds[2],
        "RW_at_most_1_25": pin.thresholds[3],
    }
    if (
        sha256_bytes(canonical_bytes(score.document())) != pin.document_sha256
        or (float(score.rp), float(score.rd), float(score.rw), score.k, score.qualifies)
        != pin.values
        or score.k.hex() != pin.k_hex
        or thresholds != expected_thresholds
        or score.routing_state != ("GREEN" if pin.values[4] else "NOT_GREEN")
        or (
            score.propagations_per_conflict,
            score.decisions_per_conflict,
            score.wall_us_per_propagation,
        )
        != medians
        or (score.rp, score.rd, score.rw, score.score_squared) != relatives
    ):
        raise ImplementationDefect(f"{label} exact score {start}..{start + 7} differs")


def score_candidate(
    snapshot: Any, parent: Mapping[str, Any], analyzer: Any
) -> dict[int, Any]:
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    scores = {
        start: analyzer.window_score(snapshot.trace.receipts, start, baseline)
        for start in range(0, 121, 8)
    }
    parent_windows = mapping(parent.get("windows"), "O1C-0179 windows")
    parent_keys = [
        "baseline_0_7",
        *[f"block_{start}_{start + 7}" for start in range(8, 105, 8)],
    ]
    for key, start in zip(parent_keys, range(0, 105, 8), strict=True):
        if parent_windows.get(key) != scores[start].document():
            raise ImplementationDefect(f"O1C-0179 window {key} differs")
        if start and scores[start].qualifies:
            raise ImplementationDefect(f"unexpected GREEN before block 120 at {start}")
    validate_score(scores[112], "candidate", 112, CANDIDATE_EXACT)
    validate_score(scores[120], "candidate", 120, CANDIDATE_EXACT)
    if not (
        scores[112].score_squared == NEW_K_MAXIMUM_SQUARED > PRIOR_K_MAXIMUM_SQUARED
        and not scores[112].qualifies
        and scores[112].rp < Fraction(3, 2)
        and scores[112].rd >= 2
        and scores[112].rw <= Fraction(5, 4)
        and scores[120].qualifies
        and scores[120].score_squared < NEW_K_MAXIMUM_SQUARED
    ):
        raise ImplementationDefect("r119 K-maximum or r127 first-GREEN event differs")
    return scores


def read_ack_prefix(
    snapshot: Any, path: Path = ACKS
) -> tuple[bytes, tuple[Mapping[str, Any], ...]]:
    raw = pread_exact(path, ACK_PREFIX_BYTES, "O1C-0166 ACK0..127 prefix")
    if sha256_bytes(raw) != ACK_PREFIX_SHA256 or not raw.endswith(b"\n"):
        raise CheckpointError("O1C-0166 ACK0..127 exact prefix identity differs")
    lines = tuple(raw.splitlines(keepends=True))
    if len(lines) != ACK_PREFIX_LINES or any(
        not line.endswith(b"\n") for line in lines
    ):
        raise CheckpointError("O1C-0166 ACK0..127 framing differs")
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
        integer(objects[-1].get("selector_generation"), "ACK127 generation")
        != SELECTOR_GENERATION_AFTER_127
    ):
        raise CheckpointError("O1C-0166 ACK127 selector generation differs")
    return raw, objects


def read_provenance(
    snapshot: Any,
    ack_raw: bytes,
    ack_objects: Sequence[Mapping[str, Any]],
    checkpoint_path: Path = CHECKPOINT,
    pid_path: Path = PID_MANIFEST,
) -> dict[str, object]:
    pid_payload = pinned_bytes(
        pid_path, PID_MANIFEST_SHA256, "O1C-0166 PID manifest", require_0444=True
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
    if not isinstance(attempts_value, list) or len(attempts_value) < 128:
        raise CheckpointError("O1C-0166 checkpoint does not reach sequence127")
    attempts = attempts_value[:128]
    if (
        checkpoint.get("schema") != "o1c0166-resident-m238-extended-checkpoint-v1"
        or checkpoint.get("attempt_id") != "O1C-0166"
        or integer(checkpoint.get("native_pid"), "checkpoint native PID") != NATIVE_PID
        or checkpoint.get("single_native_pid") is not True
        or checkpoint.get("same_solver_instance") is not True
        or integer(checkpoint.get("active_generation"), "checkpoint generation") != 0
        or integer(checkpoint.get("attempt_count"), "checkpoint count") < 128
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
        raise CheckpointError("O1C-0166 checkpoint attempts0..127 projection differs")
    if len(ack_objects) != 128:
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
        "ACK_headerless_prefix_0_127": prefix_document(ack_raw, ACK_PREFIX_LINES),
        "ACK_sequences": {"first": 0, "last": 127, "contiguous": True},
        "all_receipt_ingested": True,
        "checkpoint_path": str(CHECKPOINT.relative_to(ROOT)),
        "checkpoint_projection_0_127_sha256": CHECKPOINT_PROJECTION_SHA256,
        "checkpoint_validated_at_least_through_sequence": 127,
        "checkpoint_later_attempt_semantics_excluded_from_classification": True,
        "PID_manifest_path": str(PID_MANIFEST.relative_to(ROOT)),
        "PID_manifest_sha256": PID_MANIFEST_SHA256,
        "controller_pid": CONTROLLER_PID,
        "native_pid": NATIVE_PID,
        "single_native_pid_through_sequence127": True,
        "same_solver_instance_through_sequence127": True,
        "PID_identity_unchanged_through_sequence127": True,
        "access_mode": "read-only validation; no writes or process signals",
    }


def read_o1c0162_reference(
    base: Any, analyzer: Any, path: Path = O1C0162_LIVE
) -> tuple[Any, dict[int, Any]]:
    raw = pread_exact(path, O1C0162_PREFIX_BYTES, "O1C-0162 r127 prefix")
    snapshot = parse_trace(
        base,
        analyzer,
        path,
        raw,
        O1C0162_PREFIX_SHA256,
        analyzer.O1C0162_IDENTITY,
        "O1C-0162 r127 prefix",
    )
    through119 = b"".join(snapshot.lines[:121])
    if (
        len(through119) != O1C0162_THROUGH_119_BYTES
        or sha256_bytes(through119) != O1C0162_THROUGH_119_SHA256
    ):
        raise CheckpointError("O1C-0162 nested prefix through r119 differs")
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    scores: dict[int, Any] = {}
    for start, pin in O1C0162_BLOCK_PINS.items():
        block = base.block_bytes(snapshot, start)
        if (len(block), sha256_bytes(block)) != pin:
            raise CheckpointError(f"O1C-0162 block {start}..{start + 7} differs")
        score = analyzer.window_score(snapshot.trace.receipts, start, baseline)
        validate_score(score, "O1C-0162", start, REFERENCE_EXACT)
        scores[start] = score
    return snapshot, scores


def comparison_metric(score: Any) -> dict[str, object]:
    document = score.document()
    relative = mapping(document.get("relative"), "comparison relative")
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
    candidate: Mapping[int, Any], parent: Mapping[str, Any], base: Any, analyzer: Any
) -> dict[str, object]:
    reference_snapshot, reference = read_o1c0162_reference(base, analyzer)
    parent_comparator = mapping(
        parent.get("same_horizon_comparator"), "O1C-0179 comparator"
    )
    parent_coverage = mapping(parent_comparator.get("coverage"), "O1C-0179 coverage")
    late_coverage = mapping(parent_coverage.get("104..111"), "O1C-0179 late coverage")
    if (
        late_coverage.get("O1C0161") != "NOT_COVERED_TERMINAL_AT_SEQUENCE_106"
        or late_coverage.get("O1C0161_score_fabricated") is not False
    ):
        raise CheckpointError("pinned O1C-0161 terminal boundary differs")
    for start in (112, 120):
        if not (
            candidate[start].k > reference[start].k
            and candidate[start].rp > reference[start].rp
            and candidate[start].rd < reference[start].rd
            and candidate[start].rw < reference[start].rw
        ):
            raise ImplementationDefect(f"same-horizon ordering {start} differs")
    return {
        "sources": {
            "later_terminal_O1C0162_prefix": {
                "path": str(O1C0162_LIVE.relative_to(ROOT)),
                "header_and_receipts_0_127": prefix_document(
                    reference_snapshot.raw, 129
                ),
                "blocks": {
                    f"{start}..{start + 7}": prefix_document(
                        base.block_bytes(reference_snapshot, start), 8
                    )
                    for start in (112, 120)
                },
                "bytes_after_receipt127_read_hashed_or_interpreted": False,
            },
            "successful_O1C0161": {
                "coverage": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
                "source_of_boundary": "SHA/Git-blob-pinned O1C-0179 capsule",
                "files_opened_by_O1C0180": 0,
                "scores_112_119_or_120_127_fabricated": False,
            },
        },
        "coverage": {
            "112..119": {
                "O1C0162": "COMPLETE_EIGHT_RECEIPT_WINDOW_SCORED",
                "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
            },
            "120..127": {
                "O1C0162": "COMPLETE_EIGHT_RECEIPT_WINDOW_SCORED",
                "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
            },
        },
        "metrics": {
            f"{start}..{start + 7}": {
                "candidate_O1C0166": comparison_metric(candidate[start]),
                "later_terminal_O1C0162": comparison_metric(reference[start]),
            }
            for start in (112, 120)
        },
        "ordering": {
            "candidate_above_O1C0162_on_K_RP_both_blocks": True,
            "candidate_below_O1C0162_on_RD_RW_both_blocks": True,
            "candidate_first_GREEN_at_120_127_while_O1C0162_NOT_GREEN": True,
            "O1C0161_post_r106_scores_omitted": True,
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
    parent, _, base, analyzer = load_o1c0179()
    snapshot = read_candidate(base, analyzer)
    ack_raw, ack_objects = read_ack_prefix(snapshot)
    provenance = read_provenance(snapshot, ack_raw, ack_objects)
    scores = score_candidate(snapshot, parent, analyzer)
    candidate = {112: scores[112], 120: scores[120]}
    comparator = build_comparator(candidate, parent, base, analyzer)
    parent_formula = mapping(parent.get("formula"), "O1C-0179 formula")
    expected_formula = {
        "K": "sqrt(RP*RD) / max(1,RW)",
        "K_minimum": {"decimal": 1.75, "fraction": "7/4"},
        "RD_minimum": {"decimal": 2.0, "fraction": "2/1"},
        "RP_minimum": {"decimal": 1.5, "fraction": "3/2"},
        "RW_maximum": {"decimal": 1.25, "fraction": "5/4"},
        "structural_score": "sqrt(RP*RD)",
        "window_size": 8,
    }
    if parent_formula != expected_formula:
        raise ImplementationDefect("O1C-0169 exact Fraction formula differs")
    parent_trajectory = mapping(parent.get("trajectory"), "O1C-0179 trajectory")
    old_k = parent_trajectory.get("disjoint_K_through_r111")
    if (
        not isinstance(old_k, list)
        or parent_trajectory.get("new_K_maximum") != PRIOR_K_MAXIMUM
    ):
        raise ImplementationDefect("O1C-0179 K trajectory differs")
    all_k = [*old_k, candidate[112].k, candidate[120].k]
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": RECORDED_AT,
        "classification": "IMMUTABLE_ZERO_SCIENCE_R119_KMAX_R127_FIRST_GREEN_AND_FIXED_FALLBACK",
        "candidate": "O1C-0166",
        "classification_events": [
            {
                "receipt_horizon": 119,
                "trigger": "PREDEFINED_NEW_K_MAXIMUM_EVENT",
                "K": NEW_K_MAXIMUM,
                "prior_K_maximum": PRIOR_K_MAXIMUM,
            },
            {
                "receipt_horizon": 127,
                "trigger": "FIRST_GREEN_DISJOINT_BLOCK",
                "block": "120..127",
            },
            {
                "receipt_horizon": 127,
                "trigger": "FIXED_FALLBACK_SEQUENCE",
                "fixed_fallback_sequence": 127,
            },
        ],
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": "one bounded os.pread of exactly 201,255 bytes at offset zero; ends at the receipt127 newline",
            "prefixes": {
                "header_and_receipts_0_111_nested_O1C0179": prefix_document(
                    b"".join(snapshot.lines[:113]), 113
                ),
                "header_and_receipts_0_119": prefix_document(
                    b"".join(snapshot.lines[:121]), 121
                ),
                "header_and_receipts_0_127": prefix_document(snapshot.raw, 129),
                **{
                    f"block_{start}_{start + 7}": prefix_document(
                        base.block_bytes(snapshot, start), 8
                    )
                    for start in (112, 120)
                },
            },
            "later_appends_permitted_and_ignored": True,
            "bytes_after_receipt127_read_hashed_or_interpreted": False,
            "prefix_mutation_or_truncation_permitted": False,
        },
        "pinned_O1C0179": {
            "capsule_path": str(O1C0179_CAPSULE.relative_to(ROOT)),
            "capsule_sha256": O1C0179_CAPSULE_SHA256,
            "capsule_git_blob_oid": O1C0179_CAPSULE_GIT_BLOB,
            "generator_path": str(O1C0179_GENERATOR.relative_to(ROOT)),
            "generator_sha256": O1C0179_GENERATOR_SHA256,
            "generator_git_blob_oid": O1C0179_GENERATOR_GIT_BLOB,
            "source_commit": O1C0179_SOURCE_COMMIT,
            "nested_r111_prefix_sha256": THROUGH_111_SHA256,
            "load_method": "SHA/Git-blob-verified source compiled and executed in memory",
        },
        "receipt_and_process_provenance": provenance,
        "receipt_boundary": {
            "validated_status0_receipts": 128,
            "first_command_sequence": 0,
            "last_command_sequence": 127,
            "contiguous": True,
            "status_trajectory": "128 x status0",
            "terminal_or_SAT_at_or_before_sequence127": False,
            "receipt127_ACKed_and_ingested": True,
            "native_pid_unchanged": True,
        },
        "formula": dict(parent_formula),
        "windows": {
            **dict(mapping(parent.get("windows"), "O1C-0179 windows")),
            "block_112_119": candidate[112].document(),
            "block_120_127": candidate[120].document(),
        },
        "trajectory": {
            "disjoint_post_baseline_ranges": [
                f"{start}-{start + 7}" for start in range(8, 121, 8)
            ],
            "disjoint_K_through_r127": all_k,
            "new_checkpoint_K": [candidate[112].k, candidate[120].k],
            "prior_K_maximum": PRIOR_K_MAXIMUM,
            "prior_K_maximum_float_hex": PRIOR_K_MAXIMUM_HEX,
            "prior_K_maximum_squared": fraction_document(PRIOR_K_MAXIMUM_SQUARED),
            "new_K_maximum": NEW_K_MAXIMUM,
            "new_K_maximum_float_hex": NEW_K_MAXIMUM_HEX,
            "new_K_maximum_squared": fraction_document(NEW_K_MAXIMUM_SQUARED),
            "K_squared_improvement_over_prior_maximum": fraction_document(
                K_SQUARED_IMPROVEMENT
            ),
            "new_K_maximum_observed_at_block_112_119": True,
            "block_112_119_NOT_GREEN_solely_due_to_RP": True,
            "first_GREEN_observed_at_block_120_127": True,
            "fixed_fallback_r127_reached_independently_of_metric_state": True,
            "interpretation": "r119 raises the pinned K maximum but fails RP; r127 is the first GREEN disjoint block and also the predefined fallback. Descriptive only.",
        },
        "same_horizon_comparator": comparator,
        "next_sparse_observation": {
            "seal_on": [
                "natural nonzero/terminal status or public SAT model",
                "new K maximum above 1.8010307030625372",
                "fixed fallback sequence 159",
            ],
            "resolved_event_triggers": {
                "first_GREEN_disjoint_block": "SATISFIED_AND_SEALED_AT_R127",
                "repeat_GREEN_is_not_a_new_first_GREEN_event": True,
            },
            "fixed_fallback_sequence": 159,
            "fallback_spacing_receipts": 32,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
            "policy_is_descriptive_monitoring_only": True,
        },
        "decision": {
            "block112_119_qualifies": False,
            "block120_127_qualifies": True,
            "new_K_maximum_triggered_at_r119": True,
            "first_GREEN_triggered_at_r127": True,
            "fixed_fallback_r127_triggered": True,
            "classification": "R119_NEW_K_MAX_R127_FIRST_GREEN_AND_FIXED_FALLBACK_DESCRIPTIVE_ONLY",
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
            "reference_prefix_bytes_read": O1C0162_PREFIX_BYTES,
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
            "ACKs_validated": 128,
            "ACKs_written": 0,
            "checkpoint_and_PID_files_opened_read_only": True,
            "selector_artifacts_written": 0,
            "live_bytes_read": PREFIX_BYTES,
            "live_bytes_beyond_receipt127_read": 0,
            "archived_O1C0162_prefix_bytes_read": O1C0162_PREFIX_BYTES,
            "archived_O1C0161_files_opened": 0,
            "archived_reference_bytes_beyond_declared_boundaries_read": 0,
            "classification_is_fixed_r127_descriptive_only": True,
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
