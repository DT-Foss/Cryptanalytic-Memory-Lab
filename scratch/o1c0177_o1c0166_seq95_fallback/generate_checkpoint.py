#!/usr/bin/env python3
"""Seal the fixed-r95 O1C-0166 fallback as a zero-science checkpoint."""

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
ACKS = (
    ROOT
    / "scratch/o1c0166_resident_m238_extended"
    / "O1C0166_RESIDENT_M238_EXTENDED_20260722_ACKS.jsonl"
)
CHECKPOINT = (
    ROOT
    / "scratch/o1c0166_resident_m238_extended"
    / "O1C0166_RESIDENT_M238_EXTENDED_20260722_CHECKPOINT.json"
)
PID_MANIFEST = (
    ROOT
    / "scratch/o1c0166_resident_m238_extended"
    / "O1C0166_RESIDENT_M238_EXTENDED_20260722_PID.json"
)
O1C0176_DIR = ROOT / "scratch/o1c0176_o1c0166_seq71_checkpoint"
O1C0176_CAPSULE = O1C0176_DIR / "O1C0176_O1C0166_SEQ71_CHECKPOINT_20260723.json"
O1C0176_GENERATOR = O1C0176_DIR / "generate_checkpoint.py"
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
RESULT = HERE / "O1C0177_O1C0166_SEQ95_FALLBACK_20260723.json"

SCHEMA = "o1c0177-o1c0166-seq95-fallback-checkpoint-v1"
ATTEMPT_ID = "O1C-0177"
RECORDED_AT = "2026-07-23T03:14:00+02:00"
O1C0176_SOURCE_COMMIT = "bc9dd2dd969efad3d9c94d6adcc02aa04dd01ffc"
O1C0176_CAPSULE_SHA256 = (
    "87e82b7ad7891b832e0e50e1a05a9dcf574cd6110b9c13beeda00d107d89e677"
)
O1C0176_GENERATOR_SHA256 = (
    "1e6474bd4daa6c34c576766776a84df8ac2de10ab45bba6ca4468115d1928269"
)
O1C0176_CAPSULE_GIT_BLOB = "c56721ca94567b4a8c3219c57ec996c9eb2a787a"
O1C0176_GENERATOR_GIT_BLOB = "8f30819f6405b1cca82d51292836097d72e83e90"

PREFIX_BYTES = 151_135
PREFIX_LINES = 97
PREFIX_SHA256 = "8d5d35e9429c06fcc20fa4126b3351770c90826b858447d02c59c91765f37893"
THROUGH_71_BYTES = 113_671
THROUGH_71_SHA256 = "069d2938e7e0d7150ddefc55736a7fe85ab65fa823a6170537b7b1ec8591c66c"
THROUGH_79_BYTES = 126_159
THROUGH_79_SHA256 = "307cf144a616c97dd6304d164fe57abe40d70fbff3777f39accb6f6b67d97ddf"
THROUGH_87_BYTES = 138_647
THROUGH_87_SHA256 = "34519d00ca35f1e761c0809c41eb949a35e93ad7dd4248aa7373fd07c3283819"
BLOCK_PINS = {
    72: (12_488, "9cd6ad8cfe20ecfc3f3e1d7905c24466f408ec77c2b94eaa28173851e2bbf51b"),
    80: (12_488, "fc243909c46a7bcd4218d128149781bc33eca3b6d40ceed6781629af2db066e0"),
    88: (12_488, "3dea073fdbf8c9e63259cb020d190c23173191a82751fe65be70d8cd24408968"),
}

ACK_PREFIX_BYTES = 61_420
ACK_PREFIX_LINES = 96
ACK_PREFIX_SHA256 = "35ef5ddc702e03ddf64ad717016e5f73c74e5b346baa01fa3448bf7528e7c534"
ACK_SCHEMA = "o1c0166-resident-m238-extended-selector-ack-v1"
CHECKPOINT_PROJECTION_SHA256 = (
    "2f38844e2f5b6f1dfdb96f79fc02b8663812f4f802051a43c3cf117d5900f842"
)
PID_MANIFEST_SHA256 = "2b5c446a543c066a335f7c51f7b9c4889d28b9a7999ce4dc2e0ed3348a73dffa"
NATIVE_PID = 42_472
CONTROLLER_PID = 42_165
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
SELECTOR_GENERATION_AFTER_95 = 1_794

PRIOR_K_MAXIMUM = 1.7499074456632
PRIOR_K_MAXIMUM_HEX = "0x1.bff9ef32267ccp+0"
PRIOR_K_MAXIMUM_SQUARED = Fraction(
    72_846_312_215_996_126_045, 23_789_067_182_657_418_241
)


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


@dataclass(frozen=True)
class ReferenceSpec:
    label: str
    path: Path
    prefix_bytes: int
    prefix_sha256: str
    blocks: Mapping[int, tuple[int, str]]


SCORE_PINS: dict[tuple[str, int], ScorePin] = {
    ("candidate", 72): ScorePin(
        "7c9aebbcfeadc938fd06be6331fd51bd1d6c0ae63f04baa14a0ea1a8686331a2",
        (
            1.4391579497022864,
            2.05303835344583,
            0.4382957509215003,
            1.718908510481363,
            False,
        ),
        "0x1.b80a635d55621p+0",
        (False, False, True, True),
    ),
    ("candidate", 80): ScorePin(
        "71a09b9f14bb50ebbbe9dc0c5174cc9393fa0d43ccdc1c57587da8157afe5a4e",
        (
            1.2269655112379871,
            2.373637538874488,
            0.4380355335136014,
            1.7065671379640515,
            False,
        ),
        "0x1.b4e1957dfbe24p+0",
        (False, False, True, True),
    ),
    ("candidate", 88): ScorePin(
        "fd17662cde0e776e0ee03595c559c501710f2b12995dcd3394dd114c9c35c30b",
        (
            1.3929906366719376,
            1.9353408570214192,
            0.39216969011704184,
            1.641923168908789,
            False,
        ),
        "0x1.a45513a90207ep+0",
        (False, False, False, True),
    ),
    ("O1C-0161", 72): ScorePin(
        "16957d23b438a99eb5d5a80c0a0ca880045891e347f3a3a33d69dd80c9117c7f",
        (
            1.605244856705221,
            2.5450302590600224,
            0.9673818368988677,
            2.0212364368166473,
            True,
        ),
        "0x1.02b7e024ce379p+1",
        (True, True, True, True),
    ),
    ("O1C-0161", 80): ScorePin(
        "33519ec261f69264e6d65b77149796cc2171e5cfe59a031ebc3777830845dce3",
        (
            1.7152917923950592,
            2.4137971911511755,
            1.0356288337163955,
            1.9647860234648014,
            True,
        ),
        "0x1.f6fc37826b516p+0",
        (True, True, True, True),
    ),
    ("O1C-0161", 88): ScorePin(
        "e41f6c21aeac65ec3b10bbf09a4440cab4153f255f5f1f04107d838d86fe28e7",
        (
            1.8126636207289084,
            3.401770184414299,
            1.0178056712029042,
            2.439755064136579,
            True,
        ),
        "0x1.3849e4d95bc65p+1",
        (True, True, True, True),
    ),
    ("O1C-0162", 72): ScorePin(
        "8df0ed78e4dce540817d29af9c93fe62f995076b6a0faf5de4fbe04629a557b1",
        (
            1.4095130335881365,
            1.5787372148112615,
            1.7556091887001268,
            0.8496921892848764,
            False,
        ),
        "0x1.b30adac94a55dp-1",
        (False, False, False, False),
    ),
    ("O1C-0162", 80): ScorePin(
        "e9a885076429d44fe9411008a175e4a4f59d44a47fdbdc0bac376f3ec2ccd893",
        (
            1.1845316973504232,
            2.0480447099016303,
            1.960276169208429,
            0.7945583567289309,
            False,
        ),
        "0x1.96d05a59d419ep-1",
        (False, False, True, False),
    ),
    ("O1C-0162", 88): ScorePin(
        "bd433ddd81e31f184cad3548cd1a6cf96c95718dbbfda02265e356c177eb7dbe",
        (
            1.3230020615227769,
            2.066163433311819,
            1.3194935319462797,
            1.2530122889455346,
            False,
        ),
        "0x1.40c569d281d62p+0",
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
    72: (
        (
            Fraction(1_714_975_726_141, 16_789_504),
            Fraction(62_395_893, 33_579_008),
            Fraction(2_866_152_798_673_457, 13_703_524_651_652_925),
        ),
        (
            Fraction(1_714_975_726_141, 1_191_652_192_517),
            Fraction(307_475_672_821_760, 149_766_161_117_103),
            Fraction(
                15_511_241_640_992_530_650_574_430_092_664,
                35_389_897_365_832_840_245_119_869_871_525,
            ),
            Fraction(128_644_380_402_095_729_315_840, 43_539_686_328_384_987_542_649),
        ),
    ),
    80: (
        (
            Fraction(1_461_402_740_223, 16_781_312),
            Fraction(53_968_291, 33_579_008),
            Fraction(29_841_868_961_633_017, 142_763_400_291_414_994),
        ),
        (
            Fraction(1_461_402_740_223, 1_191_070_756_951),
            Fraction(2_152_329_709_752_320, 906_764_269_818_927),
            Fraction(
                242_250_399_575_850_404_682_073_792_382_676,
                553_038_237_863_249_256_901_383_921_341_203,
            ),
            Fraction(
                1_048_473_511_898_471_564_877_189_120,
                360_006_801_743_116_728_532_203_859,
            ),
        ),
    ),
    88: (
        (
            Fraction(3_318_300_824_093, 33_562_624),
            Fraction(66_158_195, 33_562_624),
            Fraction(20_004_710_508_079_801, 106_895_261_055_619_936),
        ),
        (
            Fraction(3_318_300_824_093, 2_382_141_513_902),
            Fraction(105_017_307_136, 54_262_951_539),
            Fraction(
                5_799_796_061_476_248_247_472_630_809_251,
                14_788_996_211_678_972_800_913_852_037_244,
            ),
            Fraction(174_239_508_406_708_244_813_824, 64_631_014_763_952_160_397_589),
        ),
    ),
}

O1C0161_SPEC = ReferenceSpec(
    "O1C-0161",
    O1C0161_LIVE,
    150_681,
    "1bcb79e6455efeab507ec1917aa223bbd8f0572bb039635ae44e8027952371cb",
    {
        72: (
            12_456,
            "1ba18797888c86dfb36188860b40e54dfd6bb919bc66c1ec37e923b1d540a76c",
        ),
        80: (
            12_456,
            "742a293ce39472e781ef6f46d3a71ebdf62811c2c6bd8a0c091505236c995857",
        ),
        88: (
            12_456,
            "d6c7682bd05837c34296082bef0f57578dc29b73c6769e9fffa2e10ba6053b12",
        ),
    },
)
O1C0162_SPEC = ReferenceSpec(
    "O1C-0162",
    O1C0162_LIVE,
    150_740,
    "447fbff7e261d108b431c94722d832fbf49503bc812228bba7eaa4352cf59c5f",
    {
        72: (
            12_460,
            "5a0dde144dc4f6389acfb4aeb6633bc9854eace5e64c9336dd23719bc68257e6",
        ),
        80: (
            12_460,
            "2497ebc062a7ce52149cdc1c5186fcb4a85d1387040ae9ad2d5de99287fe4470",
        ),
        88: (
            12_464,
            "75fff40e34b654d6cb0467ce2abc50f01fd8836c89218fdfad56c8a8e92691a0",
        ),
    },
)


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


def load_o1c0176() -> tuple[Mapping[str, Any], Any, Any, Any]:
    global _PREVIOUS
    capsule_payload = pinned_bytes(
        O1C0176_CAPSULE,
        O1C0176_CAPSULE_SHA256,
        "O1C-0176 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0176_GENERATOR,
        O1C0176_GENERATOR_SHA256,
        "O1C-0176 generator",
        require_0444=False,
    )
    if (
        git_blob_oid(capsule_payload) != O1C0176_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0176_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0176 committed blob identity differs")
    capsule = strict_json(capsule_payload, "O1C-0176 capsule")
    source = mapping(capsule.get("source"), "O1C-0176 source")
    prefixes = mapping(source.get("prefixes"), "O1C-0176 prefixes")
    through71 = mapping(prefixes.get("header_and_receipts_0_71"), "O1C-0176 through71")
    generator = mapping(capsule.get("generator"), "O1C-0176 generator envelope")
    policy = mapping(capsule.get("event_driven_next_observation"), "O1C-0176 policy")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0176 claims")
    if (
        capsule.get("schema") != "o1c0176-o1c0166-seq71-prefix-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0176"
        or capsule.get("classification") != "IMMUTABLE_ZERO_SCIENCE_PREFIX_CHECKPOINT"
        or through71
        != {
            "bytes": THROUGH_71_BYTES,
            "line_count": 73,
            "sha256": THROUGH_71_SHA256,
        }
        or generator.get("sha256") != O1C0176_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != 95
        or claims.get("scientific_calls") != 0
        or claims.get("solver_calls") != 0
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0176 pinned contract differs")
    if _PREVIOUS is None:
        name = "_o1c0176_pinned_1e6474bd"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0176_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0176_GENERATOR), "exec"),
                module.__dict__,
            )
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _PREVIOUS = module
    _, base, analyzer = _PREVIOUS.load_o1c0175()
    return capsule, _PREVIOUS, base, analyzer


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
            path, raw, expected_sha256, 96, identity, analyzer, label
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
    raw = pread_exact(path, PREFIX_BYTES, "O1C-0166 r95 prefix")
    snapshot = parse_trace(
        base,
        analyzer,
        path,
        raw,
        PREFIX_SHA256,
        analyzer.O1C0166_IDENTITY,
        "O1C-0166 r95 prefix",
    )
    prefixes = {
        71: (b"".join(snapshot.lines[:73]), THROUGH_71_BYTES, THROUGH_71_SHA256),
        79: (b"".join(snapshot.lines[:81]), THROUGH_79_BYTES, THROUGH_79_SHA256),
        87: (b"".join(snapshot.lines[:89]), THROUGH_87_BYTES, THROUGH_87_SHA256),
        95: (snapshot.raw, PREFIX_BYTES, PREFIX_SHA256),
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
    observed_values = (
        float(score.rp),
        float(score.rd),
        float(score.rw),
        score.k,
        score.qualifies,
    )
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
        or observed_values != pin.values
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
        for start in range(0, 89, 8)
    )
    old_windows = mapping(previous.get("windows"), "O1C-0176 windows")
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
    )
    for key, score in zip(old_keys, scores[:9], strict=True):
        if old_windows.get(key) != score.document():
            raise ImplementationDefect(f"O1C-0176 window {key} differs")
    for start, score in zip((72, 80, 88), scores[9:], strict=True):
        validate_candidate_exact(score, start)
        if score.score_squared >= PRIOR_K_MAXIMUM_SQUARED:
            raise ImplementationDefect(
                f"candidate block {start} is an unexpected new K max"
            )
    if max(score.score_squared for score in scores[9:]) != scores[9].score_squared:
        raise ImplementationDefect("new fixed-horizon K ordering differs")
    return scores


def read_ack_prefix(
    snapshot: Any, path: Path = ACKS
) -> tuple[bytes, tuple[Mapping[str, Any], ...]]:
    raw = pread_exact(path, ACK_PREFIX_BYTES, "O1C-0166 ACK0..95 prefix")
    if (
        len(raw) != ACK_PREFIX_BYTES
        or sha256_bytes(raw) != ACK_PREFIX_SHA256
        or not raw.endswith(b"\n")
    ):
        raise CheckpointError("O1C-0166 ACK0..95 exact prefix identity differs")
    lines = tuple(raw.splitlines(keepends=True))
    if len(lines) != ACK_PREFIX_LINES or any(
        not line.endswith(b"\n") for line in lines
    ):
        raise CheckpointError("O1C-0166 ACK0..95 framing differs")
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
    if integer(objects[-1].get("selector_generation"), "ACK95 generation") != (
        SELECTOR_GENERATION_AFTER_95
    ):
        raise CheckpointError("O1C-0166 ACK95 selector generation differs")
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
    if not isinstance(attempts_value, list) or len(attempts_value) < 96:
        raise CheckpointError("O1C-0166 checkpoint does not reach sequence95")
    attempts = attempts_value[:96]
    if (
        checkpoint.get("schema") != "o1c0166-resident-m238-extended-checkpoint-v1"
        or checkpoint.get("attempt_id") != "O1C-0166"
        or integer(checkpoint.get("native_pid"), "checkpoint native PID") != NATIVE_PID
        or checkpoint.get("single_native_pid") is not True
        or checkpoint.get("same_solver_instance") is not True
        or integer(checkpoint.get("active_generation"), "checkpoint generation") != 0
        or integer(checkpoint.get("attempt_count"), "checkpoint attempt count") < 96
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
        raise CheckpointError("O1C-0166 checkpoint attempts0..95 projection differs")
    if len(ack_objects) != 96:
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
        "ACK_headerless_prefix_0_95": {
            "bytes": ACK_PREFIX_BYTES,
            "line_count": ACK_PREFIX_LINES,
            "sha256": ACK_PREFIX_SHA256,
        },
        "ACK_sequences": {"first": 0, "last": 95, "contiguous": True},
        "all_receipt_ingested": True,
        "checkpoint_path": str(CHECKPOINT.relative_to(ROOT)),
        "checkpoint_projection_0_95_sha256": CHECKPOINT_PROJECTION_SHA256,
        "checkpoint_validated_at_least_through_sequence": 95,
        "checkpoint_later_attempt_semantics_excluded_from_classification": True,
        "PID_manifest_path": str(PID_MANIFEST.relative_to(ROOT)),
        "PID_manifest_sha256": PID_MANIFEST_SHA256,
        "controller_pid": CONTROLLER_PID,
        "native_pid": NATIVE_PID,
        "single_native_pid_through_sequence95": True,
        "same_solver_instance_through_sequence95": True,
        "PID_identity_unchanged_through_sequence95": True,
        "access_mode": "read-only validation; no writes or process signals",
    }


def read_reference(
    spec: ReferenceSpec, base: Any, analyzer: Any
) -> tuple[Any, dict[int, Any]]:
    raw = pread_exact(spec.path, spec.prefix_bytes, f"{spec.label} r95 prefix")
    identity = (
        analyzer.O1C0161_IDENTITY
        if spec.label == "O1C-0161"
        else analyzer.O1C0162_IDENTITY
    )
    snapshot = parse_trace(
        base,
        analyzer,
        spec.path,
        raw,
        spec.prefix_sha256,
        identity,
        f"{spec.label} r95 prefix",
    )
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    scores: dict[int, Any] = {}
    for start in (72, 80, 88):
        block = base.block_bytes(snapshot, start)
        expected_bytes, expected_sha256 = spec.blocks[start]
        if len(block) != expected_bytes or sha256_bytes(block) != expected_sha256:
            raise CheckpointError(f"{spec.label} block {start}..{start + 7} differs")
        score = analyzer.window_score(snapshot.trace.receipts, start, baseline)
        validate_score_pin(score, spec.label, start)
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


def reference_source_document(
    spec: ReferenceSpec, snapshot: Any, base: Any
) -> dict[str, object]:
    return {
        "path": str(spec.path.relative_to(ROOT)),
        "header_and_receipts_0_95": prefix_document(snapshot.raw, 97),
        "blocks": {
            f"{start}..{start + 7}": prefix_document(
                base.block_bytes(snapshot, start), 8
            )
            for start in (72, 80, 88)
        },
        "bytes_after_receipt95_read_hashed_or_interpreted": False,
    }


def build_comparator(
    candidate_scores: Mapping[int, Any], base: Any, analyzer: Any
) -> dict[str, object]:
    positive_snapshot, positive = read_reference(O1C0161_SPEC, base, analyzer)
    negative_snapshot, negative = read_reference(O1C0162_SPEC, base, analyzer)
    for start in (72, 80):
        candidate = candidate_scores[start]
        if not (
            negative[start].k < candidate.k < positive[start].k
            and negative[start].rp < candidate.rp < positive[start].rp
            and negative[start].rd < candidate.rd < positive[start].rd
            and candidate.rw < positive[start].rw < negative[start].rw
        ):
            raise ImplementationDefect(f"same-horizon ordering at r{start + 7} differs")
    candidate95 = candidate_scores[88]
    if not (
        negative[88].k < candidate95.k < positive[88].k
        and negative[88].rp < candidate95.rp < positive[88].rp
        and candidate95.rd < negative[88].rd < positive[88].rd
        and candidate95.rw < positive[88].rw < negative[88].rw
    ):
        raise ImplementationDefect("same-horizon ordering at r95 differs")
    return {
        "sources": {
            "successful_O1C0161": reference_source_document(
                O1C0161_SPEC, positive_snapshot, base
            ),
            "terminal_negative_O1C0162": reference_source_document(
                O1C0162_SPEC, negative_snapshot, base
            ),
        },
        "metrics": {
            f"{start}..{start + 7}": {
                "successful_O1C0161": comparison_metric(positive[start]),
                "fixed_r95_O1C0166": comparison_metric(candidate_scores[start]),
                "terminal_negative_O1C0162": comparison_metric(negative[start]),
            }
            for start in (72, 80, 88)
        },
        "ordering": {
            "r79_candidate_between_references_on_K_RP_RD": True,
            "r87_candidate_between_references_on_K_RP_RD": True,
            "r95_candidate_between_references_on_K_RP": True,
            "r95_candidate_RD_below_both_references": True,
            "candidate_RW_below_both_references_at_all_three_horizons": True,
            "RW_is_load_sensitive_and_not_a_causal_rank": True,
            "O1C0161_is_GREEN_at_all_three_horizons": True,
            "O1C0162_is_NOT_GREEN_at_all_three_horizons": True,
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
    previous, _, base, analyzer = load_o1c0176()
    snapshot = read_candidate(base, analyzer)
    ack_raw, ack_objects = read_ack_prefix(snapshot)
    provenance = read_provenance(snapshot, ack_objects)
    scores = score_candidate(snapshot, previous, analyzer)
    new_scores = {start: scores[start // 8] for start in (72, 80, 88)}
    comparator = build_comparator(new_scores, base, analyzer)
    previous_formula = mapping(previous.get("formula"), "O1C-0176 formula")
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
    old_trajectory = mapping(previous.get("trajectory"), "O1C-0176 trajectory")
    old_k = old_trajectory.get("disjoint_K")
    if not isinstance(old_k, list) or old_trajectory.get("r63_K") != PRIOR_K_MAXIMUM:
        raise ImplementationDefect("O1C-0176 prior K trajectory differs")
    all_k = [*old_k, *(new_scores[start].k for start in (72, 80, 88))]
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": RECORDED_AT,
        "classification": "IMMUTABLE_ZERO_SCIENCE_FIXED_R95_FALLBACK_CHECKPOINT",
        "candidate": "O1C-0166",
        "classification_event": {
            "fixed_receipt_horizon": 95,
            "trigger": "FIXED_FALLBACK_SEQUENCE_95",
            "natural_nonzero_or_terminal_observed": False,
            "public_SAT_model_observed": False,
            "first_GREEN_observed": False,
            "new_K_maximum_above_1_7499074456632_observed": False,
            "fallback_observed": True,
            "descriptive_event_only": True,
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": (
                "one bounded os.pread of exactly 151,135 bytes at offset zero; "
                "ends at the receipt95 newline"
            ),
            "prefixes": {
                "header_and_receipts_0_71_nested_O1C0176": prefix_document(
                    b"".join(snapshot.lines[:73]), 73
                ),
                "header_and_receipts_0_79": prefix_document(
                    b"".join(snapshot.lines[:81]), 81
                ),
                "header_and_receipts_0_87": prefix_document(
                    b"".join(snapshot.lines[:89]), 89
                ),
                "header_and_receipts_0_95": prefix_document(snapshot.raw, 97),
                **{
                    f"block_{start}_{start + 7}": prefix_document(
                        base.block_bytes(snapshot, start), 8
                    )
                    for start in (72, 80, 88)
                },
            },
            "later_appends_permitted_and_ignored": True,
            "bytes_after_receipt95_read_hashed_or_interpreted": False,
            "prefix_mutation_or_truncation_permitted": False,
        },
        "pinned_O1C0176": {
            "capsule_path": str(O1C0176_CAPSULE.relative_to(ROOT)),
            "capsule_sha256": O1C0176_CAPSULE_SHA256,
            "capsule_git_blob_oid": O1C0176_CAPSULE_GIT_BLOB,
            "generator_path": str(O1C0176_GENERATOR.relative_to(ROOT)),
            "generator_sha256": O1C0176_GENERATOR_SHA256,
            "generator_git_blob_oid": O1C0176_GENERATOR_GIT_BLOB,
            "source_commit": O1C0176_SOURCE_COMMIT,
            "nested_r71_prefix_sha256": THROUGH_71_SHA256,
            "load_method": "SHA/Git-blob-verified source compiled and executed in memory",
        },
        "receipt_and_process_provenance": provenance,
        "receipt_boundary": {
            "validated_status0_receipts": 96,
            "first_command_sequence": 0,
            "last_command_sequence": 95,
            "contiguous": True,
            "status_trajectory": "96 x status0",
            "terminal_or_SAT_at_or_before_sequence95": False,
            "receipt95_ACKed_and_ingested": True,
            "native_pid_unchanged": True,
        },
        "formula": dict(previous_formula),
        "windows": {
            **dict(mapping(previous.get("windows"), "O1C-0176 windows")),
            "block_72_79": new_scores[72].document(),
            "block_80_87": new_scores[80].document(),
            "block_88_95": new_scores[88].document(),
        },
        "trajectory": {
            "disjoint_post_baseline_ranges": [
                f"{start}-{start + 7}" for start in range(8, 89, 8)
            ],
            "disjoint_K_through_r95": all_k,
            "new_fixed_horizon_K": [new_scores[start].k for start in (72, 80, 88)],
            "prior_K_maximum": PRIOR_K_MAXIMUM,
            "prior_K_maximum_float_hex": PRIOR_K_MAXIMUM_HEX,
            "prior_K_maximum_squared": {
                "fraction": (
                    f"{PRIOR_K_MAXIMUM_SQUARED.numerator}/"
                    f"{PRIOR_K_MAXIMUM_SQUARED.denominator}"
                ),
                "decimal": float(PRIOR_K_MAXIMUM_SQUARED),
            },
            "new_K_maximum_observed": False,
            "current_K_maximum_remains_block_56_63": True,
            "largest_new_K_is_block_72_79": True,
            "all_new_blocks_are_NOT_GREEN": True,
            "interpretation": (
                "At the fixed r95 horizon, all three newly sealed disjoint blocks "
                "are NOT_GREEN and below the pinned prior K maximum; descriptive only."
            ),
        },
        "same_horizon_comparator": comparator,
        "next_sparse_observation": {
            "seal_on": [
                "natural nonzero/terminal status or public SAT model",
                "first GREEN disjoint block",
                "new K maximum above 1.7499074456632",
                "fixed fallback sequence 127",
            ],
            "fixed_fallback_sequence": 127,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
            "policy_is_descriptive_monitoring_only": True,
        },
        "decision": {
            "block72_79_qualifies": False,
            "block80_87_qualifies": False,
            "block88_95_qualifies": False,
            "first_GREEN_triggered": False,
            "new_K_maximum_triggered": False,
            "fallback_r95_triggered": True,
            "classification": "FIXED_R95_DESCRIPTIVE_EVENT_ONLY",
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
            "ACKs_validated": 96,
            "ACKs_written": 0,
            "checkpoint_and_PID_files_opened_read_only": True,
            "selector_artifacts_written": 0,
            "live_bytes_read": PREFIX_BYTES,
            "live_bytes_beyond_receipt95_read": 0,
            "archived_reference_prefix_bytes_read": (
                O1C0161_SPEC.prefix_bytes + O1C0162_SPEC.prefix_bytes
            ),
            "archived_reference_bytes_beyond_receipt95_read": 0,
            "classification_is_fixed_r95_descriptive_only": True,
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
