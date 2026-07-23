#!/usr/bin/env python3
"""Seal the O1C-0166 r175 repeat-GREEN new-K-maximum event."""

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
O1C0182_DIR = ROOT / "scratch/o1c0182_o1c0166_seq159_kmax_fallback"
O1C0182_CAPSULE = O1C0182_DIR / "O1C0182_O1C0166_SEQ159_KMAX_FALLBACK_20260723.json"
O1C0182_GENERATOR = O1C0182_DIR / "generate_checkpoint.py"
RESULT = HERE / "O1C0183_O1C0166_SEQ175_KMAX_GREEN_20260723.json"

SCHEMA = "o1c0183-o1c0166-seq175-kmax-green-checkpoint-v1"
ATTEMPT_ID = "O1C-0183"
RECORDED_AT = "2026-07-23T04:48:10+02:00"

O1C0182_SOURCE_COMMIT = "59c99c5a116f808b7966c6c5e9fdbb150dd0de11"
O1C0182_CAPSULE_SHA256 = (
    "40dad17da80ef34f4ed4e51b4031cbab979aedb6729a1f0bf2bd2b9c5ba8c5f1"
)
O1C0182_GENERATOR_SHA256 = (
    "ce46b7ad5f84d75cc9a76e7a01b49e4389c487b91f76283f66ca11c16db4bdc2"
)
O1C0182_CAPSULE_GIT_BLOB = "e05624f5b2738270f2e5e82084143cb8f297c027"
O1C0182_GENERATOR_GIT_BLOB = "98908daac7a6e47f7937ba91a2a4eca255bb4495"

PREFIX_BYTES = 276_471
PREFIX_LINES = 177
PREFIX_SHA256 = "a8458a8941d4ef09ac77c1e6612f7b5cb73a40f6ec8b59ad299cf414bd58b7df"
THROUGH_159_BYTES = 251_399
THROUGH_159_SHA256 = "886bedd189d2196a6d30d66629dee555b474e0838b11931725b9bbb947d2921a"
THROUGH_167_BYTES = 263_935
THROUGH_167_SHA256 = "d6eeb5e7082525fad150bcb685a00a4f711b4bc1feeaa2ae09f24f71016774cd"
BLOCK_PINS = {
    160: (12_536, "030e886a7c245f7d484f8cbf2acc521f12d60092bfa8d0d43210d2015f95f6ac"),
    168: (12_536, "9508b5521b1879d1e5162b65107d27a75244fd32c36157efeeb774fe8a6c7349"),
}

ACK_PREFIX_BYTES = 112_772
ACK_PREFIX_LINES = 176
ACK_PREFIX_SHA256 = "307975df9430d2acf771eed827d460d65af5b9a6ae1112f9ddfa77c17ba41582"
ACK_SCHEMA = "o1c0166-resident-m238-extended-selector-ack-v1"
CHECKPOINT_PROJECTION_BYTES = 316_284
CHECKPOINT_PROJECTION_SHA256 = (
    "3e8e016ce65f1c83e69858597af72d34c6c602389c2f38423fbfd7c01505b4a5"
)
PID_MANIFEST_SHA256 = "2b5c446a543c066a335f7c51f7b9c4889d28b9a7999ce4dc2e0ed3348a73dffa"
NATIVE_PID = 42_472
CONTROLLER_PID = 42_165
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
SELECTOR_GENERATION_AFTER_175 = 1_874

PINNED_K_MAXIMUM = 2.008140884457963
PINNED_K_MAXIMUM_HEX = "0x1.010ac2b040f4ap+1"
PINNED_K_MAXIMUM_SQUARED = Fraction(
    123_395_807_334_692_056_190_681_088,
    30_599_339_163_900_592_380_587_231,
)
R167_K = 1.896215074887071
R167_K_HEX = "0x1.e56e59e4d2792p+0"
R167_K_SQUARED = Fraction(
    37_109_083_127_246_611_276_608_512,
    10_320_602_094_407_385_871_144_317,
)
R175_K_MAXIMUM = 2.018409419023735
R175_K_MAXIMUM_HEX = "0x1.025b3d6652994p+1"
R175_K_MAXIMUM_SQUARED = Fraction(
    48_647_673_539_120_878_404_365,
    11_941_078_342_095_257_061_014,
)
R167_BELOW_PINNED = Fraction(
    -84_759_942_781_705_675_111_727_692_928_054_272,
    193_959_477_340_777_157_486_006_784_891_406_131,
)
R175_OVER_PINNED = Fraction(
    9_278_785_109_506_937_126_872_638_171_299,
    224_413_778_666_375_438_284_868_678_094_602,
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
    160: ScorePin(
        "4c6dec5bf8ffe27721c0e11f005b213f851fdb95a4c21e058aea4b00b85319ad",
        (
            1.4471977261728683,
            2.484547581302294,
            0.36707705046372485,
            R167_K,
            False,
        ),
        R167_K_HEX,
        (True, False, True, True),
    ),
    168: ScorePin(
        "2d653fa1576316bee2a4db299dd042836e27978b0157e3178586f3338a105163",
        (
            1.6326794271832679,
            2.4952703604725635,
            0.3642224720454366,
            R175_K_MAXIMUM,
            True,
        ),
        R175_K_MAXIMUM_HEX,
        (True, True, True, True),
    ),
}

EXACT_SCORES = {
    160: (
        (
            Fraction(1_724_135_617_285, 16_785_408),
            Fraction(25_779_575, 16_789_504),
            Fraction(56_718_813_133_932_735, 323_794_977_007_558_144),
        ),
        (
            Fraction(1_724_135_617_285, 1_191_361_474_734),
            Fraction(215_232_970_975_232, 86_628_637_179_255),
            Fraction(
                115_108_031_293_453_742_025_767_416_399_395,
                313_580_026_722_016_249_437_990_703_988_032,
            ),
            R167_K_SQUARED,
        ),
    ),
    168: (
        (
            Fraction(3_889_273_442_387, 33_562_624),
            Fraction(25_668_797, 16_789_506),
            Fraction(41_150_654_090_126_583, 236_761_024_895_912_867),
        ),
        (
            Fraction(3_889_273_442_387, 2_382_141_513_902),
            Fraction(12_508_164_895, 5_012_749_357),
            Fraction(
                668_105_768_372_441_339_492_626_430_092_248,
                1_834_334_286_460_763_497_288_849_691_462_833,
            ),
            R175_K_MAXIMUM_SQUARED,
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


def load_o1c0182() -> tuple[Mapping[str, Any], Any, Any, Any]:
    global _PARENT
    capsule_payload = pinned_bytes(
        O1C0182_CAPSULE,
        O1C0182_CAPSULE_SHA256,
        "O1C-0182 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0182_GENERATOR,
        O1C0182_GENERATOR_SHA256,
        "O1C-0182 generator",
        require_0444=False,
    )
    if (
        git_blob_oid(capsule_payload) != O1C0182_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0182_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0182 committed blob identity differs")
    capsule = strict_json(capsule_payload, "O1C-0182 capsule")
    source = mapping(capsule.get("source"), "O1C-0182 source")
    prefixes = mapping(source.get("prefixes"), "O1C-0182 prefixes")
    through159 = mapping(
        prefixes.get("header_and_receipts_0_159"), "O1C-0182 through159"
    )
    generator = mapping(capsule.get("generator"), "O1C-0182 generator envelope")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0182 policy")
    trajectory = mapping(capsule.get("trajectory"), "O1C-0182 trajectory")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0182 claims")
    if (
        capsule.get("schema") != "o1c0182-o1c0166-seq159-kmax-fallback-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0182"
        or capsule.get("classification")
        != "IMMUTABLE_ZERO_SCIENCE_R151_NEW_K_MAX_R159_FIXED_FALLBACK"
        or through159
        != {
            "bytes": THROUGH_159_BYTES,
            "line_count": 161,
            "sha256": THROUGH_159_SHA256,
        }
        or generator.get("sha256") != O1C0182_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != 191
        or trajectory.get("r151_K_maximum") != PINNED_K_MAXIMUM
        or claims.get("scientific_calls") != 0
        or claims.get("solver_calls") != 0
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0182 pinned contract differs")
    if _PARENT is None:
        name = "_o1c0182_pinned_ce46b7ad"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0182_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0182_GENERATOR), "exec"),
                module.__dict__,
            )
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _PARENT = module
    _, _, base, analyzer = _PARENT.load_o1c0181()
    return capsule, _PARENT, base, analyzer


def prefix_document(payload: bytes, line_count: int) -> dict[str, object]:
    return {
        "bytes": len(payload),
        "line_count": line_count,
        "sha256": sha256_bytes(payload),
    }


def read_candidate(base: Any, analyzer: Any, path: Path = LIVE) -> Any:
    raw = pread_exact(path, PREFIX_BYTES, "O1C-0166 r175 prefix")
    try:
        snapshot = base.parse_trace(
            path,
            raw,
            PREFIX_SHA256,
            176,
            analyzer.O1C0166_IDENTITY,
            analyzer,
            "O1C-0166 r175 prefix",
        )
    except base.CheckpointError as error:
        raise CheckpointError(
            f"O1C-0166 r175 prefix: pinned validation failed: {error}"
        ) from error
    nested = {
        159: (b"".join(snapshot.lines[:161]), THROUGH_159_BYTES, THROUGH_159_SHA256),
        167: (b"".join(snapshot.lines[:169]), THROUGH_167_BYTES, THROUGH_167_SHA256),
        175: (snapshot.raw, PREFIX_BYTES, PREFIX_SHA256),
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
) -> tuple[dict[int, Any], dict[int, Any], dict[int, Any], dict[int, Any]]:
    grandparent = parent._PARENT
    if grandparent is None:
        raise ImplementationDefect("O1C-0182 pinned parent module was not loaded")
    prior_scores, chain_scores, parent_scores = parent.score_candidate(
        snapshot, parent_capsule, grandparent, analyzer
    )
    if parent_scores[144].score_squared != PINNED_K_MAXIMUM_SQUARED:
        raise ImplementationDefect("O1C-0182 r151 K maximum differs")
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    new_scores = {
        start: analyzer.window_score(snapshot.trace.receipts, start, baseline)
        for start in (160, 168)
    }
    for start, score in new_scores.items():
        validate_score(score, start)
    if not (
        new_scores[160].score_squared == R167_K_SQUARED < PINNED_K_MAXIMUM_SQUARED
        and not new_scores[160].qualifies
        and R167_K_SQUARED - PINNED_K_MAXIMUM_SQUARED == R167_BELOW_PINNED
        and new_scores[168].score_squared
        == R175_K_MAXIMUM_SQUARED
        > PINNED_K_MAXIMUM_SQUARED
        and new_scores[168].qualifies
        and R175_K_MAXIMUM_SQUARED - PINNED_K_MAXIMUM_SQUARED == R175_OVER_PINNED
    ):
        raise ImplementationDefect("r167 non-event or r175 K maximum differs")
    return prior_scores, chain_scores, parent_scores, new_scores


def read_ack_prefix(
    snapshot: Any, path: Path = ACKS
) -> tuple[bytes, tuple[Mapping[str, Any], ...]]:
    raw = pread_exact(path, ACK_PREFIX_BYTES, "O1C-0166 ACK0..175 prefix")
    if sha256_bytes(raw) != ACK_PREFIX_SHA256 or not raw.endswith(b"\n"):
        raise CheckpointError("O1C-0166 ACK0..175 exact prefix identity differs")
    lines = tuple(raw.splitlines(keepends=True))
    if len(lines) != ACK_PREFIX_LINES or any(
        not line.endswith(b"\n") for line in lines
    ):
        raise CheckpointError("O1C-0166 ACK0..175 framing differs")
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
        integer(objects[-1].get("selector_generation"), "ACK175 generation")
        != SELECTOR_GENERATION_AFTER_175
    ):
        raise CheckpointError("O1C-0166 ACK175 selector generation differs")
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
    if not isinstance(attempts_value, list) or len(attempts_value) < 176:
        raise CheckpointError("O1C-0166 checkpoint does not reach sequence175")
    attempts = attempts_value[:176]
    if (
        checkpoint.get("schema") != "o1c0166-resident-m238-extended-checkpoint-v1"
        or checkpoint.get("attempt_id") != "O1C-0166"
        or integer(checkpoint.get("native_pid"), "checkpoint native PID") != NATIVE_PID
        or checkpoint.get("single_native_pid") is not True
        or checkpoint.get("same_solver_instance") is not True
        or integer(checkpoint.get("active_generation"), "checkpoint generation") != 0
        or integer(checkpoint.get("attempt_count"), "checkpoint count") < 176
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
        raise CheckpointError("O1C-0166 checkpoint attempts0..175 projection differs")
    if len(ack_objects) != 176:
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
        "ACK_headerless_prefix_0_175": prefix_document(ack_raw, ACK_PREFIX_LINES),
        "ACK_sequences": {"first": 0, "last": 175, "contiguous": True},
        "all_receipt_ingested": True,
        "checkpoint_path": str(CHECKPOINT.relative_to(ROOT)),
        "checkpoint_projection_0_175_bytes": CHECKPOINT_PROJECTION_BYTES,
        "checkpoint_projection_0_175_sha256": CHECKPOINT_PROJECTION_SHA256,
        "checkpoint_validated_at_least_through_sequence": 175,
        "checkpoint_later_attempt_semantics_excluded_from_classification": True,
        "PID_manifest_path": str(PID_MANIFEST.relative_to(ROOT)),
        "PID_manifest_sha256": PID_MANIFEST_SHA256,
        "controller_pid": CONTROLLER_PID,
        "native_pid": NATIVE_PID,
        "single_native_pid_through_sequence175": True,
        "same_solver_instance_through_sequence175": True,
        "PID_identity_unchanged_through_sequence175": True,
        "access_mode": "read-only validation; no writes or process signals",
    }


def no_same_horizon_comparator(parent_capsule: Mapping[str, Any]) -> dict[str, object]:
    comparator = mapping(
        parent_capsule.get("same_horizon_comparator"), "O1C-0182 comparator"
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
            "160..167": {
                "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
                "O1C0162": "NOT_COVERED_ARCHIVED_TRACE_ENDS_AT_SEQUENCE_127",
            },
            "168..175": {
                "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
                "O1C0162": "NOT_COVERED_ARCHIVED_TRACE_ENDS_AT_SEQUENCE_127",
            },
        },
        "source_of_boundaries": "SHA/Git-blob-pinned O1C-0182 capsule and inherited immutable chain",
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
    parent_capsule, parent, base, analyzer = load_o1c0182()
    snapshot = read_candidate(base, analyzer)
    ack_raw, ack_objects = read_ack_prefix(snapshot)
    provenance = read_provenance(snapshot, ack_raw, ack_objects)
    prior_scores, chain_scores, parent_scores, new_scores = score_candidate(
        snapshot, parent_capsule, parent, analyzer
    )
    comparator = no_same_horizon_comparator(parent_capsule)
    parent_formula = mapping(parent_capsule.get("formula"), "O1C-0182 formula")
    parent_trajectory = mapping(parent_capsule.get("trajectory"), "O1C-0182 trajectory")
    old_k = parent_trajectory.get("disjoint_K_through_r159")
    if not isinstance(old_k, list):
        raise ImplementationDefect("O1C-0182 disjoint K trajectory differs")
    all_k = [*old_k, new_scores[160].k, new_scores[168].k]
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": RECORDED_AT,
        "classification": "IMMUTABLE_ZERO_SCIENCE_R175_REPEAT_GREEN_NEW_K_MAXIMUM",
        "candidate": "O1C-0166",
        "classification_events": [
            {
                "receipt_horizon": 175,
                "trigger": "PREDEFINED_NEW_K_MAXIMUM_EVENT",
                "K": R175_K_MAXIMUM,
                "prior_K_maximum": PINNED_K_MAXIMUM,
            }
        ],
        "non_event_observations": {
            "block_160_167_routing_state": "NOT_GREEN",
            "block_160_167_new_K_maximum": False,
            "block_168_175_routing_state": "GREEN",
            "block_168_175_repeat_GREEN_after_first_at_r127": True,
            "repeat_GREEN_is_not_a_new_first_GREEN_event": True,
            "fixed_fallback_r191_reached": False,
            "natural_nonzero_terminal_or_public_SAT_observed": False,
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": "one bounded os.pread of exactly 276,471 bytes at offset zero; ends at the receipt175 newline",
            "prefixes": {
                "header_and_receipts_0_159_nested_O1C0182": prefix_document(
                    b"".join(snapshot.lines[:161]), 161
                ),
                "header_and_receipts_0_167": prefix_document(
                    b"".join(snapshot.lines[:169]), 169
                ),
                "header_and_receipts_0_175": prefix_document(snapshot.raw, 177),
                **{
                    f"block_{start}_{start + 7}": prefix_document(
                        base.block_bytes(snapshot, start), 8
                    )
                    for start in (160, 168)
                },
            },
            "later_appends_permitted_and_ignored": True,
            "bytes_after_receipt175_read_hashed_or_interpreted": False,
            "prefix_mutation_or_truncation_permitted": False,
        },
        "pinned_O1C0182": {
            "capsule_path": str(O1C0182_CAPSULE.relative_to(ROOT)),
            "capsule_sha256": O1C0182_CAPSULE_SHA256,
            "capsule_git_blob_oid": O1C0182_CAPSULE_GIT_BLOB,
            "generator_path": str(O1C0182_GENERATOR.relative_to(ROOT)),
            "generator_sha256": O1C0182_GENERATOR_SHA256,
            "generator_git_blob_oid": O1C0182_GENERATOR_GIT_BLOB,
            "source_commit": O1C0182_SOURCE_COMMIT,
            "nested_r159_prefix_sha256": THROUGH_159_SHA256,
            "load_method": "SHA/Git-blob-verified source compiled and executed in memory",
        },
        "receipt_and_process_provenance": provenance,
        "receipt_boundary": {
            "validated_status0_receipts": 176,
            "first_command_sequence": 0,
            "last_command_sequence": 175,
            "contiguous": True,
            "status_trajectory": "176 x status0",
            "terminal_or_SAT_at_or_before_sequence175": False,
            "receipt175_ACKed_and_ingested": True,
            "native_pid_unchanged": True,
        },
        "formula": dict(parent_formula),
        "windows": {
            **dict(mapping(parent_capsule.get("windows"), "O1C-0182 windows")),
            "block_160_167": new_scores[160].document(),
            "block_168_175": new_scores[168].document(),
        },
        "trajectory": {
            "disjoint_post_baseline_ranges": [
                f"{start}-{start + 7}" for start in range(8, 169, 8)
            ],
            "disjoint_K_through_r175": all_k,
            "checkpoint_K": [new_scores[160].k, new_scores[168].k],
            "pinned_K_maximum_at_r159": PINNED_K_MAXIMUM,
            "pinned_K_maximum_float_hex": PINNED_K_MAXIMUM_HEX,
            "pinned_K_maximum_squared": fraction_document(PINNED_K_MAXIMUM_SQUARED),
            "r167_K": R167_K,
            "r167_K_float_hex": R167_K_HEX,
            "r167_K_squared": fraction_document(R167_K_SQUARED),
            "r167_K_squared_delta_from_pinned": fraction_document(R167_BELOW_PINNED),
            "r175_K_maximum": R175_K_MAXIMUM,
            "r175_K_maximum_float_hex": R175_K_MAXIMUM_HEX,
            "r175_K_maximum_squared": fraction_document(R175_K_MAXIMUM_SQUARED),
            "r175_K_squared_improvement_over_pinned": fraction_document(
                R175_OVER_PINNED
            ),
            "block_160_167_NOT_GREEN_solely_due_to_RP": True,
            "block_168_175_repeat_GREEN": True,
            "first_GREEN_remains_block_120_127": prior_scores[120].qualifies,
            "r143_was_repeat_GREEN": chain_scores[136].qualifies,
            "r151_maximum_was_NOT_GREEN": not parent_scores[144].qualifies,
            "interpretation": "r167 remains below the pinned maximum; r175 is repeat GREEN and raises K again. The K increase is the event, not repeated GREEN. Descriptive only.",
        },
        "same_horizon_comparator": comparator,
        "next_sparse_observation": {
            "seal_on": [
                "natural nonzero/terminal status or public SAT model",
                "new K maximum above 2.018409419023735",
                "fixed fallback sequence 191",
            ],
            "resolved_event_triggers": {
                "first_GREEN_disjoint_block": "SATISFIED_AND_SEALED_AT_R127",
                "repeat_GREEN_is_not_a_new_first_GREEN_event": True,
            },
            "fixed_fallback_sequence": 191,
            "absolute_fallback_unchanged_from_O1C0182": True,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
            "policy_is_descriptive_monitoring_only": True,
        },
        "decision": {
            "block160_167_qualifies": False,
            "block168_175_qualifies": True,
            "new_K_maximum_triggered_at_r167": False,
            "new_K_maximum_triggered_at_r175": True,
            "first_GREEN_triggered": False,
            "repeat_GREEN_observed": True,
            "fixed_fallback_r191_triggered": False,
            "classification": "R175_REPEAT_GREEN_NEW_K_MAXIMUM_DESCRIPTIVE_ONLY",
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
            "ACKs_validated": 176,
            "ACKs_written": 0,
            "checkpoint_and_PID_files_opened_read_only": True,
            "selector_artifacts_written": 0,
            "live_bytes_read": PREFIX_BYTES,
            "live_bytes_beyond_receipt175_read": 0,
            "archived_O1C0161_files_opened": 0,
            "archived_O1C0162_files_opened": 0,
            "same_horizon_scores_fabricated": False,
            "classification_is_fixed_r175_descriptive_only": True,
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
