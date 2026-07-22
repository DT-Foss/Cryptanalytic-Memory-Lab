#!/usr/bin/env python3
"""Seal O1C-0166's already-paid status-0 prefix through sequence 39.

The checkpoint performs no scientific or solver call.  It verifies and loads
the committed O1C-0173 implementation in memory, then reads exactly the pinned
LIVE prefix ending at receipt 39 with one ``pread``.  Later appends are never
read, hashed, or interpreted.
"""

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


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LIVE = (
    ROOT
    / "scratch/o1c0166_resident_m238_extended"
    / "O1C0166_RESIDENT_M238_EXTENDED_20260722_LIVE.jsonl"
)
O1C0173_DIR = ROOT / "scratch/o1c0173_o1c0166_seq31_checkpoint"
O1C0173_CAPSULE = O1C0173_DIR / "O1C0173_O1C0166_SEQ31_CHECKPOINT_20260723.json"
O1C0173_GENERATOR = O1C0173_DIR / "generate_checkpoint.py"
O1C0169_DIR = ROOT / "scratch/o1c0169_productive_compounding_score"
O1C0169_CANDIDATE = (
    O1C0169_DIR / "O1C0169_O1C0166_PRODUCTIVE_COMPOUNDING_CANDIDATE.json"
)
O1C0169_REFERENCE = (
    O1C0169_DIR / "O1C0169_PRODUCTIVE_COMPOUNDING_REFERENCE_20260723.json"
)
O1C0169_ANALYZER = O1C0169_DIR / "analyze_o1c0169.py"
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
RESULT = HERE / "O1C0174_O1C0166_SEQ39_CHECKPOINT_20260723.json"

SCHEMA = "o1c0174-o1c0166-seq39-prefix-checkpoint-v1"
ATTEMPT_ID = "O1C-0174"
RECORDED_AT = "2026-07-23T01:46:42+02:00"

O1C0173_CAPSULE_SHA256 = (
    "126e00285f2d143c8bd850cf4fce9b7ab4783f85c0009ffe1c16dc9da5f20aa0"
)
O1C0173_GENERATOR_SHA256 = (
    "f0a36e9582aeb6dd1473a2ccddaf96d53ce29796f2357d32b2e7697ac3810712"
)
O1C0173_SOURCE_COMMIT = "b28ed9b50475ba78f1c5473ebb971baedc2a117a"
O1C0169_CANDIDATE_SHA256 = (
    "6570c0ec0d44664bd3983862dcb8e933f78030b7b8156dd91ac0fa7e66523992"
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

PREFIX_LINE_COUNT = 41
PREFIX_BYTES = 63_703
PREFIX_SHA256 = "dd22003742a6ada4f316ab3c8cb2a2478ce32dd172c31ab9f063ff20de2913d9"
HEADER_BYTES = 1_304
HEADER_SHA256 = "4dd16fa58a8ad41951197b4fa4c745167070bb682766f5423fc0e0bb04a0a8a3"
RECEIPTS_BYTES = 62_399
RECEIPTS_SHA256 = "49819467c09a1058d5ca6866b0edb10389d1bc0af996832e96eef1e32e420b39"
THROUGH_31_BYTES = 51_202
THROUGH_31_SHA256 = "13117cb48dbd99f0b277f76d474f727eb82f082348cb53462822435fe07dfa31"
BLOCK_32_39_BYTES = 12_501
BLOCK_32_39_SHA256 = "fd2b3d00e1a6244b1f5de49dc1ee3b6af5ca77f5d3fb9fd9276f048313f24c8d"
RECEIPT_39_BYTES = 1_563
RECEIPT_39_SHA256 = "7d072e8feaf09183924cbeef28d6de0152992fadb1784a23f1a255dee77a3dbc"

EXPECTED_FOURTH_MEDIANS = (
    Fraction(3_625_774_567_977, 33_562_624),
    Fraction(44_854_679, 16_785_408),
    Fraction(132_776_940_219_851_121, 385_314_922_831_713_440),
)
EXPECTED_FOURTH_RP = Fraction(3_625_774_567_977, 2_382_141_513_902)
EXPECTED_FOURTH_RD = Fraction(358_634_103_869_440, 251_213_070_352_721)
EXPECTED_FOURTH_RW = Fraction(
    269_464_245_554_390_854_792_545_207_281_997,
    373_159_166_688_184_723_935_488_002_513_820,
)
EXPECTED_FOURTH_K_SQUARED = Fraction(
    650_163_206_509_518_680_006_461_440,
    299_212_541_861_000_218_032_513_671,
)
EXPECTED_FOURTH_FLOATS = (
    1.5220651446680435,
    1.427609253634344,
    0.7221161091817897,
    1.474080827214843,
)
EXPECTED_DISJOINT_K_PATH = (
    0.8990342510485012,
    1.244822190748582,
    1.3221992675878858,
    1.474080827214843,
)


@dataclass(frozen=True, slots=True)
class ReferencePrefixSpec:
    label: str
    path: Path
    prefix_bytes: int
    prefix_sha256: str
    header_sha256: str
    receipts_bytes: int
    receipts_sha256: str
    block_sha256: str
    receipt39_sha256: str
    live_full_sha256: str
    expected_medians: tuple[Fraction, Fraction, Fraction]
    expected_rp: Fraction
    expected_rd: Fraction
    expected_rw: Fraction
    expected_k_squared: Fraction
    expected_floats: tuple[float, float, float, float]
    expected_k_hex: str


O1C0161_SPEC = ReferencePrefixSpec(
    "O1C-0161",
    O1C0161_LIVE,
    63_489,
    "7dd8c4dfb7e94ed39f99ce63c9658a619317d91929f9149501c814e2cb5da98a",
    "5f8686d8a613d3ba0f95d77368e299a94e828970865cb5d76a33ca1ebedf846e",
    62_185,
    "4418c462f0470324afa34f1570f717aed5e4511f5bb7b78e6ce8a5241cd0fc4d",
    "860eff28bae1ba50803bc8b3640afff6d9446ee541a07e4b04ec2307c557230b",
    "bc9cf0c0eff6e67f8f52e024b356b49a1baf1129499346b62e1542887d2ab08c",
    "dcd6dc5b3b142326232a36f66306758667d78fd6a6955d33fef607b071b68260",
    (
        Fraction(4_096_035_442_045, 33_562_624),
        Fraction(15_977_119, 8_394_753),
        Fraction(608_704_576_855_981, 1_576_268_806_187_368),
    ),
    Fraction(4_096_035_442_045, 2_636_137_491_199),
    Fraction(15_324_239_463, 8_180_284_928),
    Fraction(
        1_670_165_487_386_152_886_055_822_109_887,
        1_722_709_942_635_529_561_765_904_508_052,
    ),
    Fraction(325_226_051_620_894_499_595, 111_732_413_406_170_530_304),
    (1.5538018998326188, 1.8733136556829724, 0.9694989539742307, 1.7060944631475101),
    "0x1.b4c29b531af09p+0",
)

O1C0162_SPEC = ReferencePrefixSpec(
    "O1C-0162",
    O1C0162_LIVE,
    63_505,
    "5c61e0b02cd386df888691ef221bdbf42069a8722736c84fa28a6a6fceb135a3",
    "c3dec3d9491604f57e0d2f4c66f950a57370e0558c3000afa0dffa300531284d",
    62_201,
    "3a1049f11545e879505b79143ade5beff5f421e7505c80ec76ec5d6ded063157",
    "db9470eb24957eb5bc88d6bc2871e3946597055403bcefe3008408c7c741df68",
    "01a7e63f00c552e7e272cc34d78d73f9c3f4ff7a8d686f1e526367a8221bfb04",
    "ea06f62082aad738ea4ac56c4dcf4bc92eb14afe96a51701b0511afbe925c735",
    (
        Fraction(839_021_903, 8_194),
        Fraction(811, 256),
        Fraction(142_471_646_844_703_829, 354_246_715_278_817_600),
    ),
    Fraction(1_146_103_919_498, 913_748_820_065),
    Fraction(21_515_389, 17_725_216),
    Fraction(
        3_262_238_251_734_368_160_273_648_949_333_839,
        2_972_323_252_617_844_315_297_001_534_418_400,
    ),
    Fraction(
        284_791_191_101_459_641_022_152_773_123_890_897_967_507_797_354_195_814_080_426_864_398_362_882_173_992_000,
        225_325_835_756_228_736_941_553_195_754_976_025_426_858_022_497_442_549_142_046_710_748_683_436_933_000_729,
    ),
    (1.2542877148847877, 1.2138294393704427, 1.0975381795574166, 1.1242367575657541),
    "0x1.1fcdfaeab4bc1p+0",
)


class CheckpointError(RuntimeError):
    """A source identity, protocol invariant, or score differs."""


class ImplementationDefect(CheckpointError):
    """Pinned shared logic failed an exact mathematical hard gate."""


@dataclass(frozen=True, slots=True)
class PrefixSnapshot:
    raw: bytes
    lines: tuple[bytes, ...]
    header: Mapping[str, Any]
    receipts: tuple[Mapping[str, Any], ...]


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


_BASE_MODULE: Any | None = None
_ANALYZER_MODULE: Any | None = None


def load_pinned_o1c0173_module() -> Any:
    """Execute the exact committed generator in memory without bytecode writes."""
    global _BASE_MODULE
    source = sealed_bytes(
        O1C0173_GENERATOR,
        O1C0173_GENERATOR_SHA256,
        "committed O1C-0173 generator",
    )
    if _BASE_MODULE is not None:
        return _BASE_MODULE
    module_name = "_o1c0173_pinned_f0a36e95"
    module = types.ModuleType(module_name)
    module.__file__ = str(O1C0173_GENERATOR)
    sys.modules[module_name] = module
    try:
        exec(compile(source, str(O1C0173_GENERATOR), "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    _BASE_MODULE = module
    return module


def load_pinned_o1c0169_module() -> Any:
    """Execute the sealed O1C-0169 analyzer in memory without bytecode writes."""
    global _ANALYZER_MODULE
    source = sealed_bytes(
        O1C0169_ANALYZER,
        O1C0169_ANALYZER_SHA256,
        "pinned O1C-0169 analyzer",
    )
    if _ANALYZER_MODULE is not None:
        return _ANALYZER_MODULE
    module_name = "_o1c0169_pinned_55e7f80b"
    module = types.ModuleType(module_name)
    module.__file__ = str(O1C0169_ANALYZER)
    sys.modules[module_name] = module
    try:
        exec(compile(source, str(O1C0169_ANALYZER), "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    _ANALYZER_MODULE = module
    return module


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
        raise CheckpointError("header+receipts0..39 byte prefix differs")
    if not raw.endswith(b"\n"):
        raise CheckpointError("receipt39 boundary is incomplete")
    lines = tuple(raw.splitlines(keepends=True))
    if len(lines) != PREFIX_LINE_COUNT or any(
        not line.endswith(b"\n") for line in lines
    ):
        raise CheckpointError("header+receipts0..39 framing differs")
    if len(lines[0]) != HEADER_BYTES or sha256_bytes(lines[0]) != HEADER_SHA256:
        raise CheckpointError("header raw identity differs")
    receipt_raw = b"".join(lines[1:])
    if (
        len(receipt_raw) != RECEIPTS_BYTES
        or sha256_bytes(receipt_raw) != RECEIPTS_SHA256
    ):
        raise CheckpointError("receipts0..39 raw identity differs")
    if (
        len(lines[-1]) != RECEIPT_39_BYTES
        or sha256_bytes(lines[-1]) != RECEIPT_39_SHA256
    ):
        raise CheckpointError("receipt39 raw identity differs")
    if (
        len(b"".join(lines[:33])) != THROUGH_31_BYTES
        or sha256_bytes(b"".join(lines[:33])) != THROUGH_31_SHA256
    ):
        raise CheckpointError("preserved O1C-0173 through31 prefix differs")
    block_raw = b"".join(lines[33:41])
    if (
        len(block_raw) != BLOCK_32_39_BYTES
        or sha256_bytes(block_raw) != BLOCK_32_39_SHA256
    ):
        raise CheckpointError("block32..39 raw identity differs")
    objects = tuple(
        strict_json(line, f"LIVE prefix line {index + 1}")
        for index, line in enumerate(lines)
    )
    snapshot = PrefixSnapshot(raw, lines, objects[0], objects[1:])
    validate_trace_with_pinned_logic(snapshot)
    return snapshot


def validate_trace_with_pinned_logic(snapshot: PrefixSnapshot) -> None:
    if len(snapshot.receipts) != 40:
        raise CheckpointError("exactly 40 receipts through sequence39 are required")
    base = load_pinned_o1c0173_module()
    try:
        native_pid = base.validate_header(snapshot.header)
        cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
        for sequence, receipt in enumerate(snapshot.receipts):
            base.validate_receipt(
                receipt,
                native_pid=native_pid,
                sequence=sequence,
                cumulative=cumulative,
            )
    except base.CheckpointError as error:
        raise CheckpointError(f"pinned O1C-0173 validator: {error}") from error


def load_and_validate_o1c0173() -> tuple[Mapping[str, Any], Any]:
    capsule = sealed_json(
        O1C0173_CAPSULE,
        O1C0173_CAPSULE_SHA256,
        "committed O1C-0173 capsule",
        read_only=True,
    )
    base = load_pinned_o1c0173_module()
    source = mapping(capsule.get("source"), "O1C-0173 source")
    prefixes = mapping(source.get("source_prefix_hashes"), "O1C-0173 prefixes")
    through31 = mapping(
        prefixes.get("header_and_receipts_0_31"), "O1C-0173 through31 prefix"
    )
    previous = mapping(
        capsule.get("sealed_o1c0169_through23_decision"),
        "O1C-0173 O1C-0169 seal",
    )
    generator = mapping(capsule.get("generator"), "O1C-0173 generator")
    checkpoint = mapping(capsule.get("sequence31_checkpoint"), "O1C-0173 decision")
    if (
        capsule.get("schema") != "o1c0173-o1c0166-seq31-prefix-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0173"
        or capsule.get("classification") != "IMMUTABLE_ZERO_SCIENCE_PREFIX_CHECKPOINT"
        or through31.get("bytes") != THROUGH_31_BYTES
        or through31.get("line_count") != 33
        or through31.get("sha256") != THROUGH_31_SHA256
        or generator.get("sha256") != O1C0173_GENERATOR_SHA256
        or previous.get("capsule_sha256") != O1C0169_CANDIDATE_SHA256
        or previous.get("analyzer_sha256") != O1C0169_ANALYZER_SHA256
        or previous.get("decision") != "NOT_GREEN"
        or previous.get("routing_interpretation") != "NOT_GREEN_YET_INCONCLUSIVE"
        or previous.get("negative_routing_gate_authorized") is not False
        or checkpoint.get("stop_authorized") is not False
        or checkpoint.get("switch_authorized") is not False
        or checkpoint.get("negative_routing_gate_authorized") is not False
    ):
        raise CheckpointError("committed O1C-0173 capsule contract differs")
    sealed_bytes(
        O1C0169_CANDIDATE,
        O1C0169_CANDIDATE_SHA256,
        "sealed O1C-0169 candidate capsule",
        read_only=True,
    )
    sealed_bytes(
        O1C0169_ANALYZER,
        O1C0169_ANALYZER_SHA256,
        "pinned O1C-0169 analyzer",
    )
    return capsule, base


def score_blocks(snapshot: PrefixSnapshot, base: Any) -> tuple[Any, Any, Any, Any, Any]:
    try:
        baseline = base.raw_window_medians(snapshot.receipts, 0)
        blocks = tuple(
            base.window_score(snapshot.receipts, start, baseline)
            for start in (0, 8, 16, 24, 32)
        )
    except base.CheckpointError as error:
        raise CheckpointError(f"pinned O1C-0173 scorer: {error}") from error
    fourth = blocks[4]
    if (
        (
            fourth.propagations_per_conflict,
            fourth.decisions_per_conflict,
            fourth.wall_us_per_propagation,
        )
        != EXPECTED_FOURTH_MEDIANS
        or fourth.rp != EXPECTED_FOURTH_RP
        or fourth.rd != EXPECTED_FOURTH_RD
        or fourth.rw != EXPECTED_FOURTH_RW
        or fourth.score_squared != EXPECTED_FOURTH_K_SQUARED
        or (float(fourth.rp), float(fourth.rd), float(fourth.rw), fourth.k)
        != EXPECTED_FOURTH_FLOATS
        or fourth.k.hex() != "0x1.795d5c708c627p+0"
        or fourth.qualifies
        or fourth.structural_green
        or fourth.routing_state != "NOT_GREEN"
    ):
        raise ImplementationDefect("block32..39 exact score hard gates differ")
    path = tuple(block.k for block in blocks[1:])
    if path != EXPECTED_DISJOINT_K_PATH or not all(
        left < right for left, right in zip(path, path[1:], strict=False)
    ):
        raise ImplementationDefect(
            "disjoint post-baseline K path is not exact monotone"
        )
    for block in blocks[3:5]:
        if not (
            block.rp >= base.RP_THRESHOLD
            and block.rw <= base.RW_MAXIMUM
            and block.rd < base.RD_THRESHOLD
            and not base.score_at_least(block, base.K_THRESHOLD)
            and not block.qualifies
        ):
            raise ImplementationDefect("two-block RP/RW breadcrumb differs")
    return blocks


def validate_previous_windows(
    capsule: Mapping[str, Any], blocks: Sequence[Any]
) -> None:
    windows = mapping(capsule.get("windows"), "O1C-0173 windows")
    for name, block in zip(
        (
            "baseline_0_7",
            "first_block_8_15",
            "second_block_16_23",
            "third_block_24_31",
        ),
        blocks[:4],
        strict=True,
    ):
        if windows.get(name) != block.document():
            raise ImplementationDefect(f"{name} differs from committed O1C-0173")


def load_reference_capsule() -> tuple[Mapping[str, Any], Any]:
    capsule = sealed_json(
        O1C0169_REFERENCE,
        O1C0169_REFERENCE_SHA256,
        "sealed O1C-0169 reference capsule",
        read_only=True,
    )
    payload = mapping(capsule.get("scientific_payload"), "O1C-0169 payload")
    references = mapping(payload.get("references"), "O1C-0169 references")
    exact_sources = mapping(
        capsule.get("exact_source_sha256"), "O1C-0169 exact sources"
    )
    claims = mapping(payload.get("claim_boundary"), "O1C-0169 claims")
    if (
        capsule.get("schema") != "o1c0169-productive-compounding-reference-capsule-v1"
        or capsule.get("attempt_id") != "O1C-0169"
        or capsule.get("classification") != "RETROSPECTIVE_ROUTING_BREADCRUMB"
        or capsule.get("scientific_payload_sha256") != O1C0169_REFERENCE_PAYLOAD_SHA256
        or sha256_bytes(canonical(payload)) != O1C0169_REFERENCE_PAYLOAD_SHA256
        or claims.get("scientific_calls") != 0
        or claims.get("solver_calls") != 0
        or claims.get("process_inspection_or_signals") != 0
        or claims.get("predictive_validity_claimed") is not False
        or claims.get("causal_proof_claimed") is not False
    ):
        raise CheckpointError("sealed O1C-0169 reference envelope differs")
    for spec, expected_terminal in (
        (O1C0161_SPEC, ("terminal_receipt", 20, 106)),
        (O1C0162_SPEC, ("graceful_footer_status0_limit", 0, 127)),
    ):
        reference = mapping(references.get(spec.label), f"{spec.label} reference")
        source = mapping(reference.get("source"), f"{spec.label} source")
        terminal = mapping(reference.get("terminal"), f"{spec.label} terminal")
        seals = mapping(exact_sources.get(spec.label), f"{spec.label} seals")
        if (
            source.get("live_sha256") != spec.live_full_sha256
            or seals.get("live_sha256") != spec.live_full_sha256
            or (
                terminal.get("kind"),
                terminal.get("status"),
                terminal.get("command_sequence"),
            )
            != expected_terminal
        ):
            raise CheckpointError(f"{spec.label} sealed outcome differs")
    return payload, load_pinned_o1c0169_module()


def read_reference_prefix(spec: ReferencePrefixSpec, analyzer: Any) -> PrefixSnapshot:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(spec.path, flags)
    except OSError as error:
        raise CheckpointError(f"{spec.label} prefix cannot be opened") from error
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise CheckpointError(f"{spec.label} prefix source is not regular")
        raw = os.pread(descriptor, spec.prefix_bytes, 0)
    finally:
        os.close(descriptor)
    lines = tuple(raw.splitlines(keepends=True))
    receipt_raw = b"".join(lines[1:])
    block_raw = b"".join(lines[33:41])
    if (
        len(raw) != spec.prefix_bytes
        or sha256_bytes(raw) != spec.prefix_sha256
        or not raw.endswith(b"\n")
        or len(lines) != 41
        or any(not line.endswith(b"\n") for line in lines)
        or len(lines[0]) != HEADER_BYTES
        or sha256_bytes(lines[0]) != spec.header_sha256
        or len(receipt_raw) != spec.receipts_bytes
        or sha256_bytes(receipt_raw) != spec.receipts_sha256
        or sha256_bytes(block_raw) != spec.block_sha256
        or sha256_bytes(lines[-1]) != spec.receipt39_sha256
    ):
        raise CheckpointError(f"{spec.label} exact prefix identity differs")
    objects = tuple(
        strict_json(line, f"{spec.label} prefix line {index + 1}")
        for index, line in enumerate(lines)
    )
    snapshot = PrefixSnapshot(raw, lines, objects[0], objects[1:])
    identity = (
        analyzer.O1C0161_IDENTITY
        if spec.label == "O1C-0161"
        else analyzer.O1C0162_IDENTITY
    )
    try:
        native_pid = analyzer.validate_header(snapshot.header, identity)
        cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
        for sequence, receipt in enumerate(snapshot.receipts):
            status = analyzer.validate_receipt(
                receipt,
                identity=identity,
                native_pid=native_pid,
                sequence=sequence,
                cumulative=cumulative,
            )
            if status != 0:
                raise CheckpointError(
                    f"{spec.label} sequence {sequence} is not status0"
                )
    except analyzer.AnalysisError as error:
        raise CheckpointError(f"pinned O1C-0169 {spec.label}: {error}") from error
    return snapshot


def score_reference_prefix(
    spec: ReferencePrefixSpec, snapshot: PrefixSnapshot, analyzer: Any
) -> Any:
    try:
        baseline = analyzer.raw_window_medians(snapshot.receipts, 0)
        window = analyzer.window_score(snapshot.receipts, 32, baseline)
    except analyzer.AnalysisError as error:
        raise CheckpointError(f"pinned O1C-0169 {spec.label} score: {error}") from error
    if (
        (
            window.propagations_per_conflict,
            window.decisions_per_conflict,
            window.wall_us_per_propagation,
        )
        != spec.expected_medians
        or window.rp != spec.expected_rp
        or window.rd != spec.expected_rd
        or window.rw != spec.expected_rw
        or window.score_squared != spec.expected_k_squared
        or (float(window.rp), float(window.rd), float(window.rw), window.k)
        != spec.expected_floats
        or window.k.hex() != spec.expected_k_hex
        or window.sequence_start != 32
        or window.sequence_end != 39
        or window.qualifies
    ):
        raise ImplementationDefect(f"{spec.label} same-horizon score differs")
    return window


def reference_prefix_document(
    spec: ReferencePrefixSpec, snapshot: PrefixSnapshot
) -> dict[str, object]:
    return {
        "path": str(spec.path.relative_to(ROOT)),
        "archived_full_live_sha256_from_o1c0169": spec.live_full_sha256,
        "header_and_receipts_0_39": prefix_document(snapshot.raw, 41),
        "block_32_39": prefix_document(b"".join(snapshot.lines[33:41]), 8),
        "receipt_39_boundary_line": prefix_document(snapshot.lines[-1], 1),
        "later_archived_rows_read_by_o1c0174": False,
    }


def build_same_horizon_comparator(fourth: Any) -> dict[str, object]:
    _, analyzer = load_reference_capsule()
    positive_snapshot = read_reference_prefix(O1C0161_SPEC, analyzer)
    negative_snapshot = read_reference_prefix(O1C0162_SPEC, analyzer)
    positive = score_reference_prefix(O1C0161_SPEC, positive_snapshot, analyzer)
    negative = score_reference_prefix(O1C0162_SPEC, negative_snapshot, analyzer)
    candidate_values = (float(fourth.rp), float(fourth.rd), float(fourth.rw), fourth.k)
    if candidate_values != EXPECTED_FOURTH_FLOATS:
        raise ImplementationDefect("O1C-0166 comparator metric identity differs")
    if not (
        negative.k < fourth.k < positive.k
        and float(negative.rp) < float(fourth.rp) < float(positive.rp)
        and float(negative.rd) < float(fourth.rd) < float(positive.rd)
        and float(positive.rp) - float(fourth.rp)
        < float(positive.rd) - float(fourth.rd)
    ):
        raise ImplementationDefect("same-horizon descriptive ordering differs")

    def metrics(window: Any) -> dict[str, float]:
        return {
            "K": window.k,
            "RP": float(window.rp),
            "RD": float(window.rd),
            "RW": float(window.rw),
        }

    return {
        "horizon": "disjoint block 32..39 relative to each run's own baseline 0..7",
        "sealed_reference_capsule": {
            "path": str(O1C0169_REFERENCE.relative_to(ROOT)),
            "sha256": O1C0169_REFERENCE_SHA256,
            "scientific_payload_sha256": O1C0169_REFERENCE_PAYLOAD_SHA256,
        },
        "source_prefixes": {
            "successful_O1C0161": reference_prefix_document(
                O1C0161_SPEC, positive_snapshot
            ),
            "terminal_negative_O1C0162": reference_prefix_document(
                O1C0162_SPEC, negative_snapshot
            ),
            "live_candidate_O1C0166": {
                "path": str(LIVE.relative_to(ROOT)),
                "header_and_receipts_0_39": {
                    "line_count": 41,
                    "bytes": PREFIX_BYTES,
                    "sha256": PREFIX_SHA256,
                },
                "block_32_39": {
                    "line_count": 8,
                    "bytes": BLOCK_32_39_BYTES,
                    "sha256": BLOCK_32_39_SHA256,
                },
                "later_live_rows_read_by_o1c0174": False,
            },
        },
        "metrics": {
            "successful_O1C0161": metrics(positive),
            "terminal_negative_O1C0162": metrics(negative),
            "live_candidate_O1C0166": metrics(fourth),
        },
        "descriptive_ordering": {
            "O1C0166_K_lies_strictly_between_references": True,
            "O1C0166_RP_lies_strictly_between_references": True,
            "O1C0166_RD_lies_strictly_between_references": True,
            "absolute_RP_gap_to_successful": float(positive.rp - fourth.rp),
            "absolute_RD_gap_to_successful": float(positive.rd - fourth.rd),
            "RD_is_main_remaining_component_gap": True,
            "RW_is_load_sensitive_and_not_a_causal_rank": True,
        },
        "interpretation": (
            "O1C-0166 lies between the terminal-negative and eventually successful "
            "references at the same horizon; RP is near the successful reference, "
            "while RD is the main remaining component gap"
        ),
        "claim_boundary": {
            "descriptive_only": True,
            "scientific_calls": 0,
            "solver_calls": 0,
            "prediction_claimed": False,
            "causal_guarantee_claimed": False,
            "routing_action_authorized": False,
        },
    }


def prefix_document(payload: bytes, line_count: int) -> dict[str, object]:
    return {
        "line_count": line_count,
        "bytes": len(payload),
        "sha256": sha256_bytes(payload),
    }


def source_prefix_documents(snapshot: PrefixSnapshot) -> dict[str, object]:
    return {
        "header": prefix_document(snapshot.lines[0], 1),
        "header_and_receipts_0_31_preserved": prefix_document(
            b"".join(snapshot.lines[:33]), 33
        ),
        "header_and_receipts_0_39": prefix_document(snapshot.raw, 41),
        "receipt_rows_0_39": prefix_document(b"".join(snapshot.lines[1:]), 40),
        "block_32_39": prefix_document(b"".join(snapshot.lines[33:41]), 8),
        "receipt_39_boundary_line": prefix_document(snapshot.lines[-1], 1),
    }


def build_capsule() -> dict[str, object]:
    snapshot = read_exact_prefix()
    previous, base = load_and_validate_o1c0173()
    blocks = score_blocks(snapshot, base)
    validate_previous_windows(previous, blocks)
    baseline, first, second, third, fourth = blocks
    comparator = build_same_horizon_comparator(fourth)
    formula = mapping(previous.get("formula"), "O1C-0173 formula")
    disjoint = [first.k, second.k, third.k, fourth.k]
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
                "single os.pread of exactly 63,703 pinned bytes at offset zero"
            ),
            "source_prefix_hashes": source_prefix_documents(snapshot),
            "full_live_file_size_or_sha256_recorded": False,
            "bytes_after_receipt39_read_hashed_or_interpreted": False,
            "later_appends_permitted": True,
            "prefix_mutation_or_truncation_permitted": False,
        },
        "pinned_shared_implementation": {
            "o1c0173_capsule_path": str(O1C0173_CAPSULE.relative_to(ROOT)),
            "o1c0173_capsule_sha256": O1C0173_CAPSULE_SHA256,
            "o1c0173_generator_path": str(O1C0173_GENERATOR.relative_to(ROOT)),
            "o1c0173_generator_sha256": O1C0173_GENERATOR_SHA256,
            "o1c0173_source_commit": O1C0173_SOURCE_COMMIT,
            "o1c0173_source_commit_short": "b28ed9b",
            "load_method": (
                "SHA-verified source compiled and executed in memory; no import "
                "cache or bytecode file"
            ),
            "shared_protocol_and_score_logic_reused": True,
        },
        "sealed_o1c0169_identities": {
            "candidate_capsule_path": str(O1C0169_CANDIDATE.relative_to(ROOT)),
            "candidate_capsule_sha256": O1C0169_CANDIDATE_SHA256,
            "reference_capsule_path": str(O1C0169_REFERENCE.relative_to(ROOT)),
            "reference_capsule_sha256": O1C0169_REFERENCE_SHA256,
            "reference_scientific_payload_sha256": (O1C0169_REFERENCE_PAYLOAD_SHA256),
            "analyzer_path": str(O1C0169_ANALYZER.relative_to(ROOT)),
            "analyzer_sha256": O1C0169_ANALYZER_SHA256,
        },
        "receipt_boundary": {
            "validated_status0_receipts": 40,
            "first_command_sequence": 0,
            "last_command_sequence": 39,
            "contiguous": True,
            "status_trajectory": "40 x status0",
            "selector_generation_at_sequence39": (
                snapshot.receipts[-1]["observed_selector_generation"]
            ),
            "terminal_state_after_sequence39_inspected": False,
        },
        "formula": dict(formula),
        "windows": {
            "baseline_0_7": baseline.document(),
            "first_block_8_15": first.document(),
            "second_block_16_23": second.document(),
            "third_block_24_31": third.document(),
            "fourth_block_32_39": fourth.document(),
        },
        "trajectory": {
            "disjoint_post_baseline_ranges": ["8-15", "16-23", "24-31", "32-39"],
            "disjoint_K": disjoint,
            "strictly_monotone_increasing": True,
            "two_consecutive_RP_passing_good_RW_blocks": ["24-31", "32-39"],
            "interpretation": (
                "descriptive strengthening breadcrumb only; neither block is GREEN"
            ),
        },
        "sequence39_checkpoint": {
            "decision": "NOT_GREEN",
            "routing_interpretation": "DESCRIPTIVE_NOT_GREEN_YET_INCONCLUSIVE",
            "block32_39_qualifies": False,
            "productive_evidence_thresholds_passed": ["RP_at_least_1_5"],
            "productive_evidence_thresholds_failed": [
                "K_at_least_1_75",
                "RD_at_least_2",
            ],
            "load_sensitive_cost_guard_RW_at_most_1_25": True,
            "negative_routing_gate_authorized": False,
            "stop_authorized": False,
            "switch_authorized": False,
            "causal_claim_authorized": False,
            "predictive_claim_authorized": False,
            "positive_reference_first_double_green_available_after_sequence": 55,
        },
        "same_horizon_comparator_32_39": comparator,
        "claim_boundary": {
            "scientific_calls": 0,
            "solver_calls": 0,
            "full_round_calls": 0,
            "process_inspection_or_signals": 0,
            "commands_or_ACKs_read_or_written": 0,
            "selector_artifacts_read_or_written": 0,
            "live_files_read": [str(LIVE.relative_to(ROOT))],
            "live_bytes_read": PREFIX_BYTES,
            "live_bytes_beyond_receipt39_read": 0,
            "archived_reference_prefix_files_read": [
                str(O1C0161_LIVE.relative_to(ROOT)),
                str(O1C0162_LIVE.relative_to(ROOT)),
            ],
            "archived_reference_prefix_bytes_read": (
                O1C0161_SPEC.prefix_bytes + O1C0162_SPEC.prefix_bytes
            ),
            "archived_reference_bytes_beyond_receipt39_read": 0,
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
            print(f"SEALED O1C-0174 {sha256_bytes(payload)}")
        elif arguments.verify:
            print(f"SEALED O1C-0174 {verify_result(value)}")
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
