#!/usr/bin/env python3
"""Seal the naturally reached O1C-0166 r191 fixed fallback."""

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
O1C0183_DIR = ROOT / "scratch/o1c0183_o1c0166_seq175_kmax_green"
O1C0183_CAPSULE = O1C0183_DIR / "O1C0183_O1C0166_SEQ175_KMAX_GREEN_20260723.json"
O1C0183_GENERATOR = O1C0183_DIR / "generate_checkpoint.py"
RESULT = HERE / "O1C0185_O1C0166_SEQ191_FALLBACK_20260723.json"

SCHEMA = "o1c0185-o1c0166-seq191-fallback-checkpoint-v1"
ATTEMPT_ID = "O1C-0185"
RECORDED_AT = "2026-07-23T05:07:15+02:00"

O1C0183_SOURCE_COMMIT = "7fca50f88f43861d4056abb665431d5e96d41a03"
O1C0183_CAPSULE_SHA256 = (
    "7f871052f953beb071025e48ea8e864744cf89e23047aaea6f618a65f8d1de4e"
)
O1C0183_GENERATOR_SHA256 = (
    "e08638cb382f6452e36254a3736823222988f483299a74c289c77503a48f6d9e"
)
O1C0183_CAPSULE_GIT_BLOB = "c67f809295879a1f257c188e239fdf4725bdc35f"
O1C0183_GENERATOR_GIT_BLOB = "0e8df74f1d2eab566b62be0ce5c9faa1230244a8"

PREFIX_BYTES = 301_543
PREFIX_LINES = 193
PREFIX_SHA256 = "1a78253b007c089ab538213016e7223dbf231eea39817dc4b4c9e67084f6b8b9"
THROUGH_175_BYTES = 276_471
THROUGH_175_SHA256 = "a8458a8941d4ef09ac77c1e6612f7b5cb73a40f6ec8b59ad299cf414bd58b7df"
THROUGH_183_BYTES = 289_007
THROUGH_183_SHA256 = "292f54ed8d66dff4fcddcc03832bce4946bb6955caa48e083b7a7ca34c2c6cd4"
BLOCK_PINS = {
    176: (12_536, "7fe0cd22c25f17f3f20fab9174431acd24e6e1cbeb40d5ea6805aa067d33930c"),
    184: (12_536, "a7fbb5fa1d87deb0808d6d23ca7d5816482cf5000c69c6f4df307ff2d4d2604f"),
}

ACK_PREFIX_BYTES = 123_044
ACK_PREFIX_LINES = 192
ACK_PREFIX_SHA256 = "84a79a4f0cd63756fe51cc927d563b1f0d15f9bf031c986891e2788e184ee37a"
ACK_SCHEMA = "o1c0166-resident-m238-extended-selector-ack-v1"
CHECKPOINT_PROJECTION_BYTES = 345_112
CHECKPOINT_PROJECTION_SHA256 = (
    "f9f507dd419eaab601eddc19b03f4face968ae009991876877c60a4dc554e900"
)
PID_MANIFEST_SHA256 = "2b5c446a543c066a335f7c51f7b9c4889d28b9a7999ce4dc2e0ed3348a73dffa"
NATIVE_PID = 42_472
CONTROLLER_PID = 42_165
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
SELECTOR_GENERATION_AFTER_191 = 1_890

PINNED_K_MAXIMUM = 2.018409419023735
PINNED_K_MAXIMUM_HEX = "0x1.025b3d6652994p+1"
PINNED_K_MAXIMUM_SQUARED = Fraction(
    48_647_673_539_120_878_404_365,
    11_941_078_342_095_257_061_014,
)
R183_K = 1.9511886356295662
R183_K_HEX = "0x1.f38119325b18dp+0"
R183_K_SQUARED = Fraction(
    2_110_492_545_140_137_048_145_920,
    554_351_601_806_064_290_987_057,
)
R191_K = 1.9515057699793372
R191_K_HEX = "0x1.f395e1d4043ccp+0"
R191_K_SQUARED = Fraction(
    29_951_979_169_012_565_346_304,
    7_864_766_724_874_327_092_171,
)
R183_BELOW_PINNED = Fraction(
    -18_442_585_381_648_841_616_355_125_340_925,
    69_114_902_419_297_102_892_293_379_407_798,
)
R191_BELOW_PINNED = Fraction(
    -15_319_844_288_702_192_050_940_284_127,
    57_679_743_003_758_272_183_010_768_082,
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


SCORE_PINS = {
    176: ScorePin(
        "bb6b1e33e6801f684d90bbfd9a0e18cf319c132b41667c908f62afed2cb3f2b8",
        (
            1.4278826523334467,
            2.666281494202862,
            0.3774221948932636,
            R183_K,
            False,
        ),
        R183_K_HEX,
    ),
    184: ScorePin(
        "549494308eb093986d5cd94bd2609124d9357ec12853085976682b20943ce2ca",
        (
            1.4367405043925534,
            2.6507046739611533,
            0.37937377764332975,
            R191_K,
            False,
        ),
        R191_K_HEX,
    ),
}

EXACT_SCORES = {
    176: (
        (
            Fraction(48_848_497, 482),
            Fraction(24_016_577, 16_785_408),
            Fraction(52_249_197_453_333_905, 290_103_116_537_447_192),
        ),
        (
            Fraction(100_041_721_856, 70_062_985_703),
            Fraction(358_634_103_869_440, 134_507_217_129_623),
            Fraction(
                106_037_166_915_223_612_384_266_135_503_085,
                280_951_063_159_418_362_445_180_769_142_001,
            ),
            R183_K_SQUARED,
        ),
    ),
    184: (
        (
            Fraction(1_711_259_600_109, 16_781_312),
            Fraction(5_895, 4_096),
            Fraction(3_248_197_595_853_025, 17_942_185_305_207_564),
        ),
        (
            Fraction(1_711_259_600_109, 1_191_070_756_951),
            Fraction(52_508_653_568, 19_809_318_663),
            Fraction(
                4_394_704_447_568_734_477_531_343_549_950,
                11_584_101_765_990_898_887_882_870_861_403,
            ),
            R191_K_SQUARED,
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


def load_o1c0183() -> tuple[Mapping[str, Any], Any, Any, Any]:
    global _PARENT
    capsule_payload = pinned_bytes(
        O1C0183_CAPSULE,
        O1C0183_CAPSULE_SHA256,
        "O1C-0183 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0183_GENERATOR,
        O1C0183_GENERATOR_SHA256,
        "O1C-0183 generator",
        require_0444=False,
    )
    if (
        git_blob_oid(capsule_payload) != O1C0183_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0183_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0183 committed blob identity differs")
    capsule = strict_json(capsule_payload, "O1C-0183 capsule")
    source = mapping(capsule.get("source"), "O1C-0183 source")
    prefixes = mapping(source.get("prefixes"), "O1C-0183 prefixes")
    through175 = mapping(
        prefixes.get("header_and_receipts_0_175"), "O1C-0183 through175"
    )
    generator = mapping(capsule.get("generator"), "O1C-0183 generator envelope")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0183 policy")
    trajectory = mapping(capsule.get("trajectory"), "O1C-0183 trajectory")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0183 claims")
    if (
        capsule.get("schema") != "o1c0183-o1c0166-seq175-kmax-green-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0183"
        or capsule.get("classification")
        != "IMMUTABLE_ZERO_SCIENCE_R175_REPEAT_GREEN_NEW_K_MAXIMUM"
        or through175
        != {
            "bytes": THROUGH_175_BYTES,
            "line_count": 177,
            "sha256": THROUGH_175_SHA256,
        }
        or generator.get("sha256") != O1C0183_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != 191
        or trajectory.get("r175_K_maximum") != PINNED_K_MAXIMUM
        or claims.get("scientific_calls") != 0
        or claims.get("solver_calls") != 0
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0183 pinned contract differs")
    if _PARENT is None:
        name = "_o1c0183_pinned_e08638cb"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0183_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0183_GENERATOR), "exec"),
                module.__dict__,
            )
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _PARENT = module
    _, _, base, analyzer = _PARENT.load_o1c0182()
    return capsule, _PARENT, base, analyzer


def prefix_document(payload: bytes, line_count: int) -> dict[str, object]:
    return {
        "bytes": len(payload),
        "line_count": line_count,
        "sha256": sha256_bytes(payload),
    }


def read_candidate(base: Any, analyzer: Any, path: Path = LIVE) -> Any:
    raw = pread_exact(path, PREFIX_BYTES, "O1C-0166 r191 prefix")
    try:
        snapshot = base.parse_trace(
            path,
            raw,
            PREFIX_SHA256,
            192,
            analyzer.O1C0166_IDENTITY,
            analyzer,
            "O1C-0166 r191 prefix",
        )
    except base.CheckpointError as error:
        raise CheckpointError(
            f"O1C-0166 r191 prefix: pinned validation failed: {error}"
        ) from error
    nested = {
        175: (b"".join(snapshot.lines[:177]), THROUGH_175_BYTES, THROUGH_175_SHA256),
        183: (b"".join(snapshot.lines[:185]), THROUGH_183_BYTES, THROUGH_183_SHA256),
        191: (snapshot.raw, PREFIX_BYTES, PREFIX_SHA256),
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
        "K_at_least_1_75": True,
        "RP_at_least_1_5": False,
        "RD_at_least_2": True,
        "RW_at_most_1_25": True,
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
) -> tuple[dict[int, Any], dict[int, Any]]:
    grandparent = parent._PARENT
    if grandparent is None:
        raise ImplementationDefect("O1C-0183 pinned parent module was not loaded")
    _, _, _, prior_new_scores = parent.score_candidate(
        snapshot, parent_capsule, grandparent, analyzer
    )
    if prior_new_scores[168].score_squared != PINNED_K_MAXIMUM_SQUARED:
        raise ImplementationDefect("O1C-0183 r175 K maximum differs")
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    new_scores = {
        start: analyzer.window_score(snapshot.trace.receipts, start, baseline)
        for start in (176, 184)
    }
    for start, score in new_scores.items():
        validate_score(score, start)
    if not (
        new_scores[176].score_squared == R183_K_SQUARED < PINNED_K_MAXIMUM_SQUARED
        and R183_K_SQUARED - PINNED_K_MAXIMUM_SQUARED == R183_BELOW_PINNED
        and new_scores[184].score_squared == R191_K_SQUARED < PINNED_K_MAXIMUM_SQUARED
        and R191_K_SQUARED - PINNED_K_MAXIMUM_SQUARED == R191_BELOW_PINNED
        and not new_scores[176].qualifies
        and not new_scores[184].qualifies
    ):
        raise ImplementationDefect("r183/r191 non-event metrics differ")
    return prior_new_scores, new_scores


def read_ack_prefix(
    snapshot: Any, path: Path = ACKS
) -> tuple[bytes, tuple[Mapping[str, Any], ...]]:
    raw = pread_exact(path, ACK_PREFIX_BYTES, "O1C-0166 ACK0..191 prefix")
    if sha256_bytes(raw) != ACK_PREFIX_SHA256 or not raw.endswith(b"\n"):
        raise CheckpointError("O1C-0166 ACK0..191 exact prefix identity differs")
    lines = tuple(raw.splitlines(keepends=True))
    if len(lines) != ACK_PREFIX_LINES or any(
        not line.endswith(b"\n") for line in lines
    ):
        raise CheckpointError("O1C-0166 ACK0..191 framing differs")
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
        integer(objects[-1].get("selector_generation"), "ACK191 generation")
        != SELECTOR_GENERATION_AFTER_191
    ):
        raise CheckpointError("O1C-0166 ACK191 selector generation differs")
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
    if not isinstance(attempts_value, list) or len(attempts_value) < 192:
        raise CheckpointError("O1C-0166 checkpoint does not reach sequence191")
    attempts = attempts_value[:192]
    if (
        checkpoint.get("schema") != "o1c0166-resident-m238-extended-checkpoint-v1"
        or checkpoint.get("attempt_id") != "O1C-0166"
        or integer(checkpoint.get("native_pid"), "checkpoint native PID") != NATIVE_PID
        or checkpoint.get("single_native_pid") is not True
        or checkpoint.get("same_solver_instance") is not True
        or integer(checkpoint.get("active_generation"), "checkpoint generation") != 0
        or integer(checkpoint.get("attempt_count"), "checkpoint count") < 192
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
        raise CheckpointError("O1C-0166 checkpoint attempts0..191 projection differs")
    if len(ack_objects) != 192:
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
    receipt191 = snapshot.trace.receipts[191]
    if (
        receipt191.get("command_sequence") != 191
        or receipt191.get("status") != 0
        or receipt191.get("adopted_core") is not False
        or receipt191.get("result_core_width") != 0
    ):
        raise CheckpointError("receipt191 fallback status differs")
    return {
        "ACK_path": str(ACKS.relative_to(ROOT)),
        "ACK_headerless_prefix_0_191": prefix_document(ack_raw, ACK_PREFIX_LINES),
        "ACK_sequences": {"first": 0, "last": 191, "contiguous": True},
        "all_receipt_ingested": True,
        "checkpoint_path": str(CHECKPOINT.relative_to(ROOT)),
        "checkpoint_projection_0_191_bytes": CHECKPOINT_PROJECTION_BYTES,
        "checkpoint_projection_0_191_sha256": CHECKPOINT_PROJECTION_SHA256,
        "checkpoint_validated_at_least_through_sequence": 191,
        "checkpoint_later_attempt_semantics_excluded_from_classification": True,
        "PID_manifest_path": str(PID_MANIFEST.relative_to(ROOT)),
        "PID_manifest_sha256": PID_MANIFEST_SHA256,
        "controller_pid": CONTROLLER_PID,
        "native_pid": NATIVE_PID,
        "single_native_pid_through_sequence191": True,
        "same_solver_instance_through_sequence191": True,
        "PID_identity_unchanged_through_sequence191": True,
        "receipt191": {
            "status": 0,
            "adopted_core": False,
            "result_core_width": 0,
            "observed_selector_generation": 1889,
        },
        "access_mode": "read-only validation; no writes or process signals",
    }


def no_same_horizon_comparator(parent_capsule: Mapping[str, Any]) -> dict[str, object]:
    comparator = mapping(
        parent_capsule.get("same_horizon_comparator"), "O1C-0183 comparator"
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
            "176..183": {
                "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
                "O1C0162": "NOT_COVERED_ARCHIVED_TRACE_ENDS_AT_SEQUENCE_127",
            },
            "184..191": {
                "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
                "O1C0162": "NOT_COVERED_ARCHIVED_TRACE_ENDS_AT_SEQUENCE_127",
            },
        },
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
    parent_capsule, parent, base, analyzer = load_o1c0183()
    snapshot = read_candidate(base, analyzer)
    ack_raw, ack_objects = read_ack_prefix(snapshot)
    provenance = read_provenance(snapshot, ack_raw, ack_objects)
    parent_scores, new_scores = score_candidate(
        snapshot, parent_capsule, parent, analyzer
    )
    comparator = no_same_horizon_comparator(parent_capsule)
    parent_formula = mapping(parent_capsule.get("formula"), "O1C-0183 formula")
    parent_trajectory = mapping(parent_capsule.get("trajectory"), "O1C-0183 trajectory")
    old_k = parent_trajectory.get("disjoint_K_through_r175")
    if not isinstance(old_k, list):
        raise ImplementationDefect("O1C-0183 disjoint K trajectory differs")
    all_k = [*old_k, new_scores[176].k, new_scores[184].k]
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": RECORDED_AT,
        "classification": "IMMUTABLE_ZERO_SCIENCE_R191_FIXED_FALLBACK",
        "candidate": "O1C-0166",
        "classification_events": [
            {
                "receipt_horizon": 191,
                "trigger": "FIXED_FALLBACK_SEQUENCE",
                "fixed_fallback_sequence": 191,
                "fires_independently_of_block_metric_state": True,
            }
        ],
        "non_event_observations": {
            "block_176_183_routing_state": "NOT_GREEN",
            "block_184_191_routing_state": "NOT_GREEN",
            "new_K_maximum_through_r191": False,
            "first_GREEN_already_consumed_at_r127": True,
            "natural_nonzero_terminal_or_public_SAT_observed": False,
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": "one bounded os.pread of exactly 301,543 bytes at offset zero; ends at the receipt191 newline",
            "prefixes": {
                "header_and_receipts_0_175_nested_O1C0183": prefix_document(
                    b"".join(snapshot.lines[:177]), 177
                ),
                "header_and_receipts_0_183": prefix_document(
                    b"".join(snapshot.lines[:185]), 185
                ),
                "header_and_receipts_0_191": prefix_document(snapshot.raw, 193),
                **{
                    f"block_{start}_{start + 7}": prefix_document(
                        base.block_bytes(snapshot, start), 8
                    )
                    for start in (176, 184)
                },
            },
            "later_appends_permitted_and_ignored": True,
            "bytes_after_receipt191_read_hashed_or_interpreted": False,
            "prefix_mutation_or_truncation_permitted": False,
        },
        "pinned_O1C0183": {
            "capsule_path": str(O1C0183_CAPSULE.relative_to(ROOT)),
            "capsule_sha256": O1C0183_CAPSULE_SHA256,
            "capsule_git_blob_oid": O1C0183_CAPSULE_GIT_BLOB,
            "generator_path": str(O1C0183_GENERATOR.relative_to(ROOT)),
            "generator_sha256": O1C0183_GENERATOR_SHA256,
            "generator_git_blob_oid": O1C0183_GENERATOR_GIT_BLOB,
            "source_commit": O1C0183_SOURCE_COMMIT,
            "nested_r175_prefix_sha256": THROUGH_175_SHA256,
            "load_method": "SHA/Git-blob-verified source compiled and executed in memory",
        },
        "receipt_and_process_provenance": provenance,
        "receipt_boundary": {
            "validated_status0_receipts": 192,
            "first_command_sequence": 0,
            "last_command_sequence": 191,
            "contiguous": True,
            "status_trajectory": "192 x status0",
            "terminal_or_SAT_at_or_before_sequence191": False,
            "receipt191_ACKed_and_ingested": True,
            "native_pid_unchanged": True,
        },
        "formula": dict(parent_formula),
        "windows": {
            **dict(mapping(parent_capsule.get("windows"), "O1C-0183 windows")),
            "block_176_183": new_scores[176].document(),
            "block_184_191": new_scores[184].document(),
        },
        "trajectory": {
            "disjoint_post_baseline_ranges": [
                f"{start}-{start + 7}" for start in range(8, 185, 8)
            ],
            "disjoint_K_through_r191": all_k,
            "checkpoint_K": [new_scores[176].k, new_scores[184].k],
            "pinned_K_maximum_at_r175": PINNED_K_MAXIMUM,
            "pinned_K_maximum_float_hex": PINNED_K_MAXIMUM_HEX,
            "pinned_K_maximum_squared": fraction_document(PINNED_K_MAXIMUM_SQUARED),
            "r183_K": R183_K,
            "r183_K_float_hex": R183_K_HEX,
            "r183_K_squared": fraction_document(R183_K_SQUARED),
            "r183_K_squared_delta_from_pinned": fraction_document(R183_BELOW_PINNED),
            "r191_K": R191_K,
            "r191_K_float_hex": R191_K_HEX,
            "r191_K_squared": fraction_document(R191_K_SQUARED),
            "r191_K_squared_delta_from_pinned": fraction_document(R191_BELOW_PINNED),
            "block_176_183_NOT_GREEN_solely_due_to_RP": True,
            "block_184_191_NOT_GREEN_solely_due_to_RP": True,
            "r175_maximum_retained_at_r191": True,
            "r175_was_repeat_GREEN": parent_scores[168].qualifies,
            "interpretation": "Both post-r175 blocks remain below the pinned maximum and fail GREEN only on RP; r191 is sealed solely because the fixed fallback was naturally reached. Descriptive only.",
        },
        "same_horizon_comparator": comparator,
        "next_sparse_observation": {
            "seal_on": [
                "natural nonzero/terminal status or public SAT model",
                "new K maximum above 2.018409419023735",
                "fixed fallback sequence 223",
            ],
            "resolved_event_triggers": {
                "first_GREEN_disjoint_block": "SATISFIED_AND_SEALED_AT_R127",
                "repeat_GREEN_is_not_a_new_first_GREEN_event": True,
            },
            "fixed_fallback_sequence": 223,
            "fallback_spacing_receipts": 32,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
            "policy_is_descriptive_monitoring_only": True,
        },
        "decision": {
            "block176_183_qualifies": False,
            "block184_191_qualifies": False,
            "new_K_maximum_triggered": False,
            "first_GREEN_triggered": False,
            "fixed_fallback_r191_triggered": True,
            "classification": "R191_FIXED_FALLBACK_DESCRIPTIVE_ONLY",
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
            "ACKs_validated": 192,
            "ACKs_written": 0,
            "checkpoint_and_PID_files_opened_read_only": True,
            "selector_artifacts_written": 0,
            "live_bytes_read": PREFIX_BYTES,
            "live_bytes_beyond_receipt191_read": 0,
            "archived_O1C0161_files_opened": 0,
            "archived_O1C0162_files_opened": 0,
            "same_horizon_scores_fabricated": False,
            "classification_is_fixed_r191_descriptive_only": True,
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
