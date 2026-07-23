#!/usr/bin/env python3
"""Prepare the natural O1C-0166 r383 event capsule without touching the solver."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import types
from fractions import Fraction
from pathlib import Path
from typing import Any, Mapping, Sequence, cast


ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
LIVE_DIR = ROOT / "scratch/o1c0166_resident_m238_extended"
LIVE = LIVE_DIR / "O1C0166_RESIDENT_M238_EXTENDED_20260722_LIVE.jsonl"
ACKS = LIVE_DIR / "O1C0166_RESIDENT_M238_EXTENDED_20260722_ACKS.jsonl"
CHECKPOINT = LIVE_DIR / "O1C0166_RESIDENT_M238_EXTENDED_20260722_CHECKPOINT.json"
PID_MANIFEST = LIVE_DIR / "O1C0166_RESIDENT_M238_EXTENDED_20260722_PID.json"
O1C0192_DIR = ROOT / "scratch/o1c0192_o1c0166_seq351_fallback"
O1C0192_CAPSULE = O1C0192_DIR / "O1C0192_O1C0166_SEQ351_FALLBACK_20260723.json"
O1C0192_GENERATOR = O1C0192_DIR / "generate_checkpoint.py"
RESULT = HERE / "O1C0193_O1C0166_SEQ383_FALLBACK_20260723.json"

SCHEMA = "o1c0193-o1c0166-seq383-fallback-checkpoint-v1"
ATTEMPT_ID = "O1C-0193"
FIXED_FALLBACK_SEQUENCE = 383
NEXT_FIXED_FALLBACK_SEQUENCE = 415
STABLE_HORIZONS = (359, 367, 375)
SCORE_STARTS = (352, 360, 368, 376)

NATIVE_PID = 42_472
CONTROLLER_PID = 42_165
PID_MANIFEST_SHA256 = "2b5c446a543c066a335f7c51f7b9c4889d28b9a7999ce4dc2e0ed3348a73dffa"
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
ACK_SCHEMA = "o1c0166-resident-m238-extended-selector-ack-v1"
LIVE_HEADER_SCHEMA = "o1c0156-explicit-mask-resident-header-v1"
LIVE_RECEIPT_SCHEMA = "o1c0156-explicit-mask-resident-receipt-v1"
CHECKPOINT_SCHEMA = "o1c0166-resident-m238-extended-checkpoint-v1"
CHECKPOINT_ATTEMPT_ID = "O1C-0166"

O1C0192_SOURCE_COMMIT = "f1b1d847fad129a6404d6c0b86a978afd4bab124"
O1C0192_DIRECT_PARENT_COMMIT = "837026a03b6f3935829e8a7c02dc19d8d23c2ce0"
O1C0191_DIRECT_PARENT_COMMIT = "c456f107c908e0e30ca0d7b8228d1dea3b9a4df6"
O1C0190_SOURCE_COMMIT = "df3b53b01059a49c1727c21b04010ef9e4f84e6b"
O1C0190_DIRECT_PARENT_COMMIT = "d417fee8fcc56a0c9302b7aa38a429cfa155de12"
O1C0188_SOURCE_COMMIT = "f24b89f0355fedf2787dd1af166bed26097fac5d"
O1C0188_DIRECT_PARENT_COMMIT = "6cc0df476f850b7dae9cb4a8e3d1d9fa452dc308"
O1C0187_SOURCE_COMMIT = "6c3ac644020d289819fbb27b5ebc2e5afc4b5aa8"
O1C0186_SOURCE_COMMIT = "c4411a064b7dcfa6e8c1f806fbc8b8d4ad4c6bd8"
O1C0185_SOURCE_COMMIT = "573ad3f0fe312432368151302fd72b977da6e22e"
O1C0185_DIRECT_PARENT_COMMIT = "6bb801b9794dcbce534f2d6f66aabf814c784d2a"
O1C0185_BRIDGE_PARENT_COMMIT = "e0422be2e13782e2c21523e1f862de81fa93fbb9"
O1C0183_SOURCE_COMMIT = "7fca50f88f43861d4056abb665431d5e96d41a03"
O1C0192_ANCESTRY = (
    O1C0192_SOURCE_COMMIT,
    O1C0192_DIRECT_PARENT_COMMIT,
    O1C0191_DIRECT_PARENT_COMMIT,
    O1C0190_SOURCE_COMMIT,
    O1C0190_DIRECT_PARENT_COMMIT,
    O1C0188_SOURCE_COMMIT,
    O1C0188_DIRECT_PARENT_COMMIT,
    O1C0187_SOURCE_COMMIT,
    O1C0186_SOURCE_COMMIT,
    O1C0185_SOURCE_COMMIT,
    O1C0185_DIRECT_PARENT_COMMIT,
    O1C0185_BRIDGE_PARENT_COMMIT,
    O1C0183_SOURCE_COMMIT,
)
O1C0192_ROOT_TREE = "16e9ba8a8cb7e37a210e88654e074b754fa009e5"
O1C0192_SCRATCH_TREE = "f2076603fd12f45888b9ffa4cef314391227566e"
O1C0192_CAPSULE_TREE = "8500215b20c4226d44f23cbe679e334e8adda3cf"
O1C0192_CAPSULE_GIT_BLOB = "f9b6f41980fbaebc9d8e605893d1dfc7085239c7"
O1C0192_GENERATOR_GIT_BLOB = "2a2b232d5b5a7540120c6746bc17630e4fc48343"
O1C0192_CAPSULE_BYTES = 23_503
O1C0192_GENERATOR_BYTES = 67_298
O1C0192_CAPSULE_SHA256 = (
    "c8b9fa4e5c184b8d25cc784aaab527acb68611b080e5b8b00adfb8515b4840ed"
)
O1C0192_GENERATOR_SHA256 = (
    "6827f421c52ece04d6bf4d0d86aafa3130fa50e99a35be2874ca6a22d396a764"
)
COMMITTED_O1C0192_PINS: dict[str, object] = {
    "source_commit": O1C0192_SOURCE_COMMIT,
    "direct_parent_commit": O1C0192_DIRECT_PARENT_COMMIT,
    "root_tree": O1C0192_ROOT_TREE,
    "scratch_tree": O1C0192_SCRATCH_TREE,
    "capsule_directory_tree": O1C0192_CAPSULE_TREE,
    "capsule_git_blob_oid": O1C0192_CAPSULE_GIT_BLOB,
    "generator_git_blob_oid": O1C0192_GENERATOR_GIT_BLOB,
    "capsule_bytes": O1C0192_CAPSULE_BYTES,
    "generator_bytes": O1C0192_GENERATOR_BYTES,
    "capsule_sha256": O1C0192_CAPSULE_SHA256,
    "generator_sha256": O1C0192_GENERATOR_SHA256,
}

PARENT_PREAD_FIXTURE: tuple[tuple[str, int, int], ...] = (
    ("LIVE", 301_543, 0),
    ("ACK", 123_044, 0),
    ("LIVE", 314_079, 0),
    ("ACK", 128_180, 0),
    ("LIVE", 351_687, 0),
    ("ACK", 143_588, 0),
    ("LIVE", 389_301, 0),
    ("ACK", 158_996, 0),
    ("LIVE", 401_853, 0),
    ("ACK", 164_132, 0),
    ("LIVE", 452_061, 0),
    ("ACK", 184_676, 0),
    ("LIVE", 502_270, 0),
    ("ACK", 205_220, 0),
    ("LIVE", 552_480, 0),
    ("ACK", 225_764, 0),
)
PARENT_LIVE_PREAD_BYTES = 3_265_274
PARENT_ACK_PREAD_BYTES = 1_333_600
PARENT_TOTAL_PREAD_BYTES = 4_598_874
PARENT_PREAD_CALLS = 16
PARENT_ACK_VALIDATION_OCCURRENCES = 2_080
PARENT_UNIQUE_ACK_SEQUENCES = 352
FINAL_PREAD_CALLS = 18
FINAL_LIVE_PREAD_CALLS = 9
FINAL_ACK_PREAD_CALLS = 9
FINAL_ACK_VALIDATION_OCCURRENCES = 2_464
FINAL_UNIQUE_ACK_SEQUENCES = 384

PINNED_K_MAXIMUM = 2.376537093971352
PINNED_K_MAXIMUM_HEX = "0x1.30325e142b3e3p+1"
PINNED_K_MAXIMUM_SQUARED = Fraction(
    343_568_826_580_407_482_880_000,
    60_830_944_122_266_382_384_983,
)
BASELINE_P_PER_C = "290717783/4096"
BASELINE_D_PER_C = "128194955/33603594"
BASELINE_W_PER_P = "7747619302067099/16235605074689256"

# Filled exclusively from completed, immutable prefix horizons. The r383 event
# dictionary below remains independently unsealable until the natural event.
STABLE_PINS: dict[int, dict[str, Any]] = {
    359: {
        "recorded_at": "2026-07-23T08:49:37+02:00",
        "LIVE": {
            "prefix_bytes": 565_033,
            "prefix_lines": 361,
            "prefix_sha256": (
                "53c3c848316721bcb43f56af07d6145f6ec6d6d69895658f4706474197a73db8"
            ),
            "receipt_count": 360,
        },
        "ACK": {
            "prefix_bytes": 230_900,
            "prefix_lines": 360,
            "prefix_sha256": (
                "1e2e6b4a4f13ef107e16fff843d62d7ed24ba72811c8142308ca9f7ff0f07c41"
            ),
        },
        "checkpoint": {
            "attempt_count_covered": 360,
            "projection_bytes": 648_098,
            "projection_sha256": (
                "d222eb84b84c2d69158f761f6879ca9e63022cfd38a5646c67cc4ff9d7bba2a9"
            ),
        },
        "block": {
            "start": 352,
            "bytes": 12_553,
            "sha256": (
                "e244e7e38208fafd1f8c915473e1c8cde6b4882cf1bc5d0211667ad92f40b39d"
            ),
        },
        "receipt": {
            "line_bytes": 1_569,
            "line_sha256": (
                "991141e4249c9be268607b3eedcc313abe3f0cf80e1cab37f1a2a3129927ee1d"
            ),
            "status": 0,
            "native_pid": NATIVE_PID,
            "adopted_core": False,
            "result_core_width": 0,
            "observed_selector_generation": 2_057,
            "key_model_hex": None,
        },
        "ACK_boundary": {
            "line_bytes": 642,
            "line_sha256": (
                "be81b065e65fea4b26baed2fbf3edd3e8aee3b3ad476a74ebdbaa266ef9a6cf7"
            ),
            "selector_generation": 2_058,
        },
        "score": {
            "start": 352,
            "document_bytes": 1_206,
            "document_sha256": (
                "b502a381b3115ebfb74a77ab0a83a78150d7ecdc4b2ee9413046139fa051dd26"
            ),
            "propagations_per_conflict": "3794933434719/33562624",
            "decisions_per_conflict": "19632499/16781312",
            "wall_us_per_propagation": ("21610158166271669/112632595466700790"),
            "RP": "3794933434719/2382141513902",
            "RD": "262543267840/80512878399",
            "RW": (
                "175426996794578888027950125744132/436317235339863136692934368154105"
            ),
            "K_squared": "166055704197733595356160/31965511673000249000483",
            "K": 2.279219065291073,
            "K_float_hex": "0x1.23bd7348ec23fp+1",
            "guards": [True, True, True, True],
            "qualifies": True,
            "routing_state": "GREEN",
            "new_K_maximum_event": False,
            "K_squared_delta_from_pinned_max": (
                "-2245259941058932235959413760/4955449998545438298368449637"
            ),
        },
    },
    367: {
        "recorded_at": "2026-07-23T09:01:07+02:00",
        "LIVE": {
            "prefix_bytes": 577_585,
            "prefix_lines": 369,
            "prefix_sha256": (
                "8681dbf3851228d8d8b7c750444848839da033fbcde6b7aa15d4a6cf70dd1e2a"
            ),
            "receipt_count": 368,
        },
        "ACK": {
            "prefix_bytes": 236_036,
            "prefix_lines": 368,
            "prefix_sha256": (
                "751f26c0c5b1805828c57f46aa75e26c3a464a3175018a2b5bff7b999f6236f1"
            ),
        },
        "checkpoint": {
            "attempt_count_covered": 368,
            "projection_bytes": 662_528,
            "projection_sha256": (
                "0db3a94021fb229099b6b2d5bac73b0075b61edd7326f2c07a99447e63113e37"
            ),
        },
        "block": {
            "start": 360,
            "bytes": 12_552,
            "sha256": (
                "b5aad938df8e098ec0f16022df7c2b296cd66919202816051f6e15c51a95dcb1"
            ),
        },
        "receipt": {
            "line_bytes": 1_569,
            "line_sha256": (
                "935ae1eeb8d46ed1068de86bc81886d14b703a5121a53fb5491f9d14bd778cad"
            ),
            "status": 0,
            "native_pid": NATIVE_PID,
            "adopted_core": False,
            "result_core_width": 0,
            "observed_selector_generation": 2_065,
            "key_model_hex": None,
        },
        "ACK_boundary": {
            "line_bytes": 642,
            "line_sha256": (
                "87882929e499279ec2a366d48b506ccf24e4a9c1edc257529333cfb4b61c205f"
            ),
            "selector_generation": 2_066,
        },
        "score": {
            "start": 360,
            "document_bytes": 1_221,
            "document_sha256": (
                "ff67563e04a3a2bac7e47cb1e03bea3ba9ff744a57b7c514ae0bdaf9fc3b452e"
            ),
            "propagations_per_conflict": "3843356361005/33579012",
            "decisions_per_conflict": "46473809/33579012",
            "wall_us_per_propagation": ("37182306668355501/201269784808714237"),
            "RP": "3935596913669120/2440503980992599",
            "RD": "175114308530/63529696903",
            "RW": (
                "603677246833404735236416113197256/1559361669706885801674282490588463"
            ),
            "K_squared": "1009047338491903446579200/227005092537371431268259",
            "K": 2.1083270002180887,
            "K_float_hex": "0x1.0ddda8bd9af0ep+1",
            "guards": [True, True, True, True],
            "qualifies": True,
            "routing_state": "GREEN",
            "new_K_maximum_event": False,
            "K_squared_delta_from_pinned_max": (
                "-10201839470207275328865625139200/8481137035283641506241993230741"
            ),
        },
    },
    375: {
        "recorded_at": "2026-07-23T09:14:32+02:00",
        "LIVE": {
            "prefix_bytes": 590_140,
            "prefix_lines": 377,
            "prefix_sha256": (
                "f12daa5f90acae50cf5827817a8dc234a7398db73191a4077d8fb6ab1a25cd17"
            ),
            "receipt_count": 376,
        },
        "ACK": {
            "prefix_bytes": 241_172,
            "prefix_lines": 376,
            "prefix_sha256": (
                "4b80039b8adc75ccc624b4264c51e282b85b183effc247f965547bdb5cadac29"
            ),
        },
        "checkpoint": {
            "attempt_count_covered": 376,
            "projection_bytes": 676_965,
            "projection_sha256": (
                "bcda6b10f901ba459cd0b6ea9b7b34414a54d5c4b9c4eaad245dc5fec0a8e716"
            ),
        },
        "block": {
            "start": 368,
            "bytes": 12_555,
            "sha256": (
                "e5d1fb899424cae51e415f030f0ff6679ab748020f411d7b66bb43d7f0690670"
            ),
        },
        "receipt": {
            "line_bytes": 1_569,
            "line_sha256": (
                "fdb676a30fd5de32883350ba2efe578472b68175cabf6fb829207638af3fc3f1"
            ),
            "status": 0,
            "native_pid": NATIVE_PID,
            "adopted_core": False,
            "result_core_width": 0,
            "observed_selector_generation": 2_073,
            "key_model_hex": None,
        },
        "ACK_boundary": {
            "line_bytes": 642,
            "line_sha256": (
                "73d68240ea4628e048badbd1c630b050c5a768225ef538d41f5077600b769a94"
            ),
            "selector_generation": 2_074,
        },
        "score": {
            "start": 368,
            "document_bytes": 1_203,
            "document_sha256": (
                "8d2139a95c8312a8ffd33c4e2ec1a90af9a8c231197aaf1b2e1856322b652ca2"
            ),
            "propagations_per_conflict": "4043018117641/33562624",
            "decisions_per_conflict": "13955925/11193004",
            "wall_us_per_propagation": ("49877080928275537/272567749968819120"),
            "RP": "4043018117641/2382141513902",
            "RD": "35022861706/11446649685",
            "RW": ("33741024509574875661648925897103/87989631699142580654742168088870"),
            "K_squared": "70799032204496590977773/13633769704865875710435",
            "K": 2.2787972339597613,
            "K_float_hex": "0x1.23afa0b509459p+1",
            "guards": [True, True, True, True],
            "qualifies": True,
            "routing_state": "GREEN",
            "new_K_maximum_event": False,
            "K_squared_delta_from_pinned_max": (
                "-231769894263339049283252324773/509371256309724277551686324565"
            ),
        },
    },
}

UNSEALABLE = "__AWAITING_NATURAL_R383_EVENT_PIN__"
R383_EVENT_PINS: dict[str, Any] = {
    "recorded_at": "2026-07-23T09:26:08+02:00",
    "LIVE": {
        "prefix_bytes": 602_692,
        "prefix_lines": 385,
        "prefix_sha256": (
            "c4283b5f0385d9650fdb2dec7b9b065883175fce5506af214307ff11b3b283f2"
        ),
        "receipt_count": 384,
    },
    "ACK": {
        "prefix_bytes": 246_308,
        "prefix_lines": 384,
        "prefix_sha256": (
            "3f02380985d1a38aa2a0cc67f724af46668172f486c4f0e13073f52ca08cb1b2"
        ),
    },
    "checkpoint": {
        "attempt_count_covered": 384,
        "projection_bytes": 691_395,
        "projection_sha256": (
            "4937fcf4014da8429a580027ffc6bc8b98f06b958b86d539eb416fd8a0b3c061"
        ),
    },
    "block": {
        "start": 376,
        "bytes": 12_552,
        "sha256": ("53b26ced81ff2e2ca574413d55874f10e340312b9c864eac929a180fd1a7fc53"),
    },
    "ACK_block": {
        "start": 376,
        "bytes": 5_136,
        "sha256": ("007bc3cb3da3f556cbb4129ce5dce9a023f38adfdbabb853210d57913e437ae7"),
    },
    "receipt": {
        "line_bytes": 1_569,
        "line_sha256": (
            "b901dc16d08c33713ec9387eb9e63e0328962fe1df476bec73cd48e194ffe9b2"
        ),
        "status": 0,
        "native_pid": NATIVE_PID,
        "adopted_core": False,
        "result_core_width": 0,
        "observed_selector_generation": 2_081,
        "key_model_hex": None,
    },
    "ACK_boundary": {
        "line_bytes": 642,
        "line_sha256": (
            "f6e5ac87f96283cef076658669e4a9020db2d230283f64102af818967370bcb5"
        ),
        "selector_generation": 2_082,
    },
    "score": {
        "start": 376,
        "document_bytes": 1_144,
        "document_sha256": (
            "f37abc1fa576d29b1f957a35fa2c506bd04d80afadf1f363565c954c561a4808"
        ),
        "propagations_per_conflict": "249824799/2048",
        "decisions_per_conflict": "10267/8194",
        "wall_us_per_propagation": "6380960711232363/35663782619014172",
        "RP": "499649598/290717783",
        "RD": "128194955/42104967",
        "RW": ("488673387286211872508448281094/1303346276433015638437269697769"),
        "K_squared": "21350852577126030/4080220886509387",
        "K": 2.2875246023047517,
        "K_float_hex": "0x1.24cd9b2dd8df5p+1",
        "guards": [True, True, True, True],
        "qualifies": True,
        "routing_state": "GREEN",
        "new_K_maximum_event": False,
        "K_squared_delta_from_pinned_max": (
            "-259288564735465664031794910/624551303303308947946620461"
        ),
    },
}


class CheckpointError(RuntimeError):
    """Fail-closed checkpoint error."""


class UnsealablePlaceholder(CheckpointError):
    """Natural event-time evidence has not reached the sealing horizon."""


class ImplementationDefect(CheckpointError):
    """Pinned arithmetic or implementation differs."""


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def git_object_oid(kind: str, payload: bytes) -> str:
    header = f"{kind} {len(payload)}\0".encode()
    return hashlib.sha1(header + payload, usedforsecurity=False).hexdigest()


def git_blob_oid(payload: bytes) -> str:
    return git_object_oid("blob", payload)


def canonical_bytes(value: object) -> bytes:
    return (
        json.dumps(
            value,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        + b"\n"
    )


def fraction_document(value: Fraction) -> dict[str, object]:
    return {
        "fraction": f"{value.numerator}/{value.denominator}",
        "decimal": float(value),
    }


def unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate object key {key!r}")
        value[key] = item
    return value


def strict_json(payload: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(
            payload,
            object_pairs_hook=unique_json_object,
            parse_constant=lambda token: (_ for _ in ()).throw(
                ValueError(f"non-finite {token}")
            ),
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise CheckpointError(f"{label} is not strict JSON") from error
    if not isinstance(value, dict):
        raise CheckpointError(f"{label} is not a JSON object")
    return cast(dict[str, Any], value)


def mapping(value: object, label: str) -> Mapping[Any, Any]:
    if not isinstance(value, Mapping):
        raise CheckpointError(f"{label} is not a mapping")
    return cast(Mapping[Any, Any], value)


def integer(value: object, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise CheckpointError(f"{label} is not an integer")
    return value


def string(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise CheckpointError(f"{label} is not a string")
    return value


def boolean(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise CheckpointError(f"{label} is not a boolean")
    return value


def _open_regular(path: Path, label: str) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise CheckpointError(f"{label} cannot be opened safely") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise CheckpointError(f"{label} is not a regular file")
        return descriptor, metadata
    except BaseException:
        os.close(descriptor)
        raise


def regular_bytes(path: Path, label: str, *, require_0444: bool) -> bytes:
    descriptor, metadata = _open_regular(path, label)
    try:
        chunks: list[bytes] = []
        while True:
            chunk = os.read(descriptor, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
        payload = b"".join(chunks)
    finally:
        os.close(descriptor)
    if len(payload) != metadata.st_size:
        raise CheckpointError(f"{label} changed during read")
    if require_0444 and stat.S_IMODE(metadata.st_mode) != 0o444:
        raise CheckpointError(f"{label} mode is not 0444")
    return payload


def pinned_bytes(
    path: Path,
    expected_sha256: str,
    label: str,
    *,
    require_0444: bool,
) -> bytes:
    payload = regular_bytes(path, label, require_0444=require_0444)
    if sha256_bytes(payload) != expected_sha256:
        raise CheckpointError(f"{label} SHA-256 differs")
    return payload


def pread_exact(path: Path, size: int, label: str) -> bytes:
    descriptor, metadata = _open_regular(path, label)
    try:
        if metadata.st_size < size:
            raise CheckpointError(f"{label} is shorter than pinned prefix")
        payload = os.pread(descriptor, size, 0)
    finally:
        os.close(descriptor)
    if len(payload) != size:
        raise CheckpointError(f"{label} short pread")
    return payload


def unresolved_paths(value: object, prefix: str) -> tuple[str, ...]:
    if value == UNSEALABLE:
        return (prefix,)
    if isinstance(value, Mapping):
        paths: list[str] = []
        for key, item in value.items():
            paths.extend(unresolved_paths(item, f"{prefix}.{key}"))
        return tuple(paths)
    return ()


def unresolved_r383_event_pins() -> tuple[str, ...]:
    return unresolved_paths(R383_EVENT_PINS, "R383_EVENT_PINS")


def require_r383_event_pins() -> None:
    unresolved = unresolved_r383_event_pins()
    if unresolved:
        raise UnsealablePlaceholder(
            f"{len(unresolved)} natural r383 event pins unresolved; "
            f"first={unresolved[0]}"
        )


def unresolved_committed_parent_pins() -> tuple[str, ...]:
    return tuple(
        f"COMMITTED_O1C0192_PINS.{field}"
        for field, value in COMMITTED_O1C0192_PINS.items()
        if value == UNSEALABLE
    )


def require_committed_o1c0192_pins() -> None:
    unresolved = unresolved_committed_parent_pins()
    if unresolved:
        raise UnsealablePlaceholder(
            f"{len(unresolved)} committed O1C-0192 parent pins unresolved; "
            f"first={unresolved[0]}"
        )


_PARENT: Any | None = None


def load_parent_module(generator_payload: bytes) -> Any:
    global _PARENT
    if _PARENT is None:
        name = "_o1c0192_pinned_6827f421"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0192_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0192_GENERATOR), "exec"),
                module.__dict__,
            )
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _PARENT = module
    return _PARENT


def read_git_objects(oids: Sequence[str]) -> dict[str, tuple[str, bytes]]:
    request = b"".join(f"{oid}\n".encode() for oid in oids)
    try:
        completed = subprocess.run(
            ["git", "cat-file", "--batch"],
            cwd=ROOT,
            input=request,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CheckpointError("O1C-0192 git object validation failed") from error
    if completed.returncode != 0 or completed.stderr:
        raise CheckpointError("O1C-0192 git object validation failed")
    output = completed.stdout
    cursor = 0
    result: dict[str, tuple[str, bytes]] = {}
    for expected_oid in oids:
        line_end = output.find(b"\n", cursor)
        if line_end < 0:
            raise CheckpointError("O1C-0192 git batch header is truncated")
        header = output[cursor:line_end].split()
        cursor = line_end + 1
        if len(header) != 3:
            raise CheckpointError("O1C-0192 git object is missing or malformed")
        observed_raw, kind_raw, size_raw = header
        try:
            observed = observed_raw.decode("ascii")
            kind = kind_raw.decode("ascii")
            size = int(size_raw)
        except (UnicodeError, ValueError) as error:
            raise CheckpointError("O1C-0192 git batch header is invalid") from error
        end = cursor + size
        if end >= len(output) or output[end : end + 1] != b"\n":
            raise CheckpointError("O1C-0192 git object payload is truncated")
        payload = output[cursor:end]
        cursor = end + 1
        if (
            observed != expected_oid
            or git_object_oid(kind, payload) != expected_oid
            or expected_oid in result
        ):
            raise CheckpointError("O1C-0192 git object identity differs")
        result[expected_oid] = (kind, payload)
    if cursor != len(output):
        raise CheckpointError("O1C-0192 git batch has trailing output")
    return result


def parse_commit(payload: bytes, label: str) -> tuple[str, tuple[str, ...]]:
    header = payload.split(b"\n\n", 1)[0].splitlines()
    try:
        trees = [
            line[5:].decode("ascii") for line in header if line.startswith(b"tree ")
        ]
        parents = tuple(
            line[7:].decode("ascii") for line in header if line.startswith(b"parent ")
        )
    except UnicodeError as error:
        raise CheckpointError(f"{label} has invalid headers") from error
    if len(trees) != 1:
        raise CheckpointError(f"{label} commit tree header differs")
    return trees[0], parents


def parse_tree(payload: bytes, label: str) -> dict[str, tuple[str, str]]:
    cursor = 0
    result: dict[str, tuple[str, str]] = {}
    while cursor < len(payload):
        space = payload.find(b" ", cursor)
        nul = payload.find(b"\0", space + 1)
        if space < 0 or nul < 0 or nul + 21 > len(payload):
            raise CheckpointError(f"{label} is a malformed tree")
        try:
            mode = payload[cursor:space].decode("ascii")
            name = payload[space + 1 : nul].decode("utf-8")
        except UnicodeError as error:
            raise CheckpointError(f"{label} has an invalid tree entry") from error
        oid = payload[nul + 1 : nul + 21].hex()
        if name in result:
            raise CheckpointError(f"{label} has a duplicate tree entry")
        result[name] = (mode, oid)
        cursor = nul + 21
    return result


def validate_parent_git_identity(
    capsule_payload: bytes, generator_payload: bytes
) -> dict[str, object]:
    requested = (
        *O1C0192_ANCESTRY,
        O1C0192_ROOT_TREE,
        O1C0192_SCRATCH_TREE,
        O1C0192_CAPSULE_TREE,
        O1C0192_CAPSULE_GIT_BLOB,
        O1C0192_GENERATOR_GIT_BLOB,
    )
    objects = read_git_objects(requested)
    source_kind, source_payload = objects[O1C0192_SOURCE_COMMIT]
    if source_kind != "commit" or parse_commit(source_payload, "O1C-0192 commit") != (
        O1C0192_ROOT_TREE,
        (O1C0192_DIRECT_PARENT_COMMIT,),
    ):
        raise CheckpointError("O1C-0192 source commit identity differs")
    for current, expected_parent in zip(
        O1C0192_ANCESTRY[:-1], O1C0192_ANCESTRY[1:], strict=True
    ):
        kind, payload = objects[current]
        if kind != "commit":
            raise CheckpointError("O1C-0192 ancestry member is not a commit")
        _, parents = parse_commit(payload, current)
        if parents != (expected_parent,):
            raise CheckpointError("O1C-0192 pinned ancestry differs")
    if objects[O1C0183_SOURCE_COMMIT][0] != "commit":
        raise CheckpointError("O1C-0183 ancestry anchor is not a commit")
    root_kind, root_payload = objects[O1C0192_ROOT_TREE]
    scratch_kind, scratch_payload = objects[O1C0192_SCRATCH_TREE]
    capsule_tree_kind, capsule_tree_payload = objects[O1C0192_CAPSULE_TREE]
    if (
        root_kind != "tree"
        or scratch_kind != "tree"
        or capsule_tree_kind != "tree"
        or parse_tree(root_payload, "O1C-0192 root tree").get("scratch")
        != ("40000", O1C0192_SCRATCH_TREE)
        or parse_tree(scratch_payload, "O1C-0192 scratch tree").get(O1C0192_DIR.name)
        != ("40000", O1C0192_CAPSULE_TREE)
    ):
        raise CheckpointError("O1C-0192 pinned tree path differs")
    entries = parse_tree(capsule_tree_payload, "O1C-0192 capsule tree")
    if (
        entries.get(O1C0192_CAPSULE.name) != ("100644", O1C0192_CAPSULE_GIT_BLOB)
        or entries.get(O1C0192_GENERATOR.name) != ("100644", O1C0192_GENERATOR_GIT_BLOB)
        or objects[O1C0192_CAPSULE_GIT_BLOB] != ("blob", capsule_payload)
        or objects[O1C0192_GENERATOR_GIT_BLOB] != ("blob", generator_payload)
        or git_blob_oid(capsule_payload) != O1C0192_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0192_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0192 committed blob identity differs")
    return {
        "source_commit": O1C0192_SOURCE_COMMIT,
        "direct_parent_commit": O1C0192_DIRECT_PARENT_COMMIT,
        "ancestry_path_to_O1C0183_inclusive": list(O1C0192_ANCESTRY),
        "root_tree": O1C0192_ROOT_TREE,
        "scratch_tree": O1C0192_SCRATCH_TREE,
        "capsule_directory_tree": O1C0192_CAPSULE_TREE,
        "capsule_git_blob_oid": O1C0192_CAPSULE_GIT_BLOB,
        "generator_git_blob_oid": O1C0192_GENERATOR_GIT_BLOB,
        "capsule_git_mode": "100644",
        "generator_git_mode": "100644",
    }


def validate_parent_artifacts() -> tuple[
    Mapping[str, Any], bytes, bytes, Any, dict[str, object]
]:
    require_committed_o1c0192_pins()
    capsule_payload = pinned_bytes(
        O1C0192_CAPSULE,
        O1C0192_CAPSULE_SHA256,
        "O1C-0192 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0192_GENERATOR,
        O1C0192_GENERATOR_SHA256,
        "O1C-0192 generator",
        require_0444=False,
    )
    if (
        len(capsule_payload) != O1C0192_CAPSULE_BYTES
        or len(generator_payload) != O1C0192_GENERATOR_BYTES
    ):
        raise CheckpointError("O1C-0192 local artifact size differs")
    identity = validate_parent_git_identity(capsule_payload, generator_payload)
    capsule = strict_json(capsule_payload, "O1C-0192 capsule")
    source = mapping(capsule.get("source"), "O1C-0192 source")
    prefix = mapping(source.get("prefix"), "O1C-0192 prefix")
    generator = mapping(capsule.get("generator"), "O1C-0192 generator")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0192 policy")
    resources = mapping(capsule.get("timing_and_resources"), "O1C-0192 resources")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0192 claims")
    decision = mapping(capsule.get("decision"), "O1C-0192 decision")
    if (
        capsule.get("schema") != "o1c0192-o1c0166-seq351-fallback-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0192"
        or capsule.get("classification") != "IMMUTABLE_ZERO_SCIENCE_R351_FIXED_FALLBACK"
        or prefix
        != {
            "bytes": 552_480,
            "lines": 353,
            "sha256": (
                "f8e9f1756f747254b79e14e4d26d7683e785c8f8bbb2c50e3c91d1d17a9fda41"
            ),
        }
        or capsule.get("ACK_prefix_sha256")
        != "7e238afc4261b0a2a72ab3142bf9fed924bda0ddcb30205fbfc82be2b921b056"
        or generator.get("sha256") != O1C0192_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != FIXED_FALLBACK_SEQUENCE
        or resources.get("full_regeneration_pread_calls") != PARENT_PREAD_CALLS
        or resources.get("full_regeneration_LIVE_bytes") != PARENT_LIVE_PREAD_BYTES
        or resources.get("full_regeneration_ACK_bytes") != PARENT_ACK_PREAD_BYTES
        or resources.get("full_regeneration_combined_pread_bytes")
        != PARENT_TOTAL_PREAD_BYTES
        or claims.get("unique_ACK_sequences_covered") != PARENT_UNIQUE_ACK_SEQUENCES
        or claims.get("full_regeneration_ACK_validation_occurrences")
        != PARENT_ACK_VALIDATION_OCCURRENCES
        or decision.get("fixed_fallback_is_sole_sealing_trigger") is not True
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0192 pinned capsule contract differs")
    parent = load_parent_module(generator_payload)
    return capsule, capsule_payload, generator_payload, parent, identity


def load_o1c0192() -> tuple[Mapping[str, Any], Any, Any, dict[str, object]]:
    capsule, capsule_payload, _, parent, identity = validate_parent_artifacts()
    try:
        regenerated = parent.result_bytes(parent.build_capsule())
    except parent.CheckpointError as error:
        raise CheckpointError(f"O1C-0192 regeneration failed: {error}") from error
    if regenerated != capsule_payload:
        raise CheckpointError("O1C-0192 capsule does not regenerate exactly")
    o1c0191 = getattr(parent, "_PARENT", None)
    o1c0190 = getattr(o1c0191, "_PARENT", None)
    score_engine = getattr(o1c0190, "_PARENT", None)
    if (
        score_engine is None
        or not callable(getattr(score_engine, "raw_window_medians", None))
        or not callable(getattr(score_engine, "score_document", None))
    ):
        raise ImplementationDefect("O1C-0192 pinned score engine is unavailable")
    return capsule, parent, score_engine, identity


def validate_score(
    start: int,
    document: Mapping[str, Any],
    exact: Mapping[str, Any],
    pins: Mapping[str, Any],
) -> None:
    fields = (
        "propagations_per_conflict",
        "decisions_per_conflict",
        "wall_us_per_propagation",
        "RP",
        "RD",
        "RW",
        "K_squared",
    )
    score_squared = exact.get("K_squared")
    if not isinstance(score_squared, Fraction):
        raise ImplementationDefect(f"block {start} score is not exact")
    expected_new_maximum = boolean(
        pins.get("new_K_maximum_event"), f"score {start} new maximum"
    )
    expected_delta = Fraction(
        string(
            pins.get("K_squared_delta_from_pinned_max"),
            f"score {start} delta",
        )
    )
    if (
        integer(pins.get("start"), f"score {start} start") != start
        or len(canonical_bytes(document))
        != integer(pins.get("document_bytes"), f"score {start} bytes")
        or sha256_bytes(canonical_bytes(document))
        != string(pins.get("document_sha256"), f"score {start} SHA")
        or any(
            str(exact.get(field)) != string(pins.get(field), f"score {start} {field}")
            for field in fields
        )
        or exact.get("K") != pins.get("K")
        or exact.get("K_float_hex") != pins.get("K_float_hex")
        or exact.get("guards") != pins.get("guards")
        or exact.get("qualifies") != pins.get("qualifies")
        or exact.get("routing_state") != pins.get("routing_state")
        or (score_squared > PINNED_K_MAXIMUM_SQUARED) is not expected_new_maximum
        or score_squared - PINNED_K_MAXIMUM_SQUARED != expected_delta
    ):
        raise ImplementationDefect(f"block {start}..{start + 7} score differs")


def checkpoint_projection(
    checkpoint: Mapping[str, Any], attempt_count: int
) -> tuple[list[Any], bytes]:
    attempts_value = checkpoint.get("attempts")
    if (
        checkpoint.get("schema") != CHECKPOINT_SCHEMA
        or checkpoint.get("attempt_id") != CHECKPOINT_ATTEMPT_ID
        or integer(checkpoint.get("native_pid"), "checkpoint native PID") != NATIVE_PID
        or checkpoint.get("single_native_pid") is not True
        or checkpoint.get("same_solver_instance") is not True
        or integer(checkpoint.get("active_generation"), "checkpoint generation") != 0
        or not isinstance(attempts_value, list)
        or len(attempts_value) < attempt_count
    ):
        raise CheckpointError("O1C-0166 checkpoint identity or horizon differs")
    attempts = attempts_value[:attempt_count]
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
    return attempts, canonical_bytes(projection).removesuffix(b"\n")


def pins_for_horizon(horizon: int) -> Mapping[str, Any]:
    if horizon == FIXED_FALLBACK_SEQUENCE:
        return R383_EVENT_PINS
    return mapping(STABLE_PINS.get(horizon), f"stable r{horizon} pins")


def completed_pin_sets(horizon: int) -> tuple[tuple[int, Mapping[str, Any]], ...]:
    stable = tuple(
        (value, pins_for_horizon(value))
        for value in STABLE_HORIZONS
        if value <= horizon
    )
    if horizon == FIXED_FALLBACK_SEQUENCE:
        return (*stable, (horizon, R383_EVENT_PINS))
    return stable


def validate_nested_horizon(
    live_lines: Sequence[bytes],
    ack_lines: Sequence[bytes],
    checkpoint: Mapping[str, Any],
    horizon: int,
) -> dict[str, object]:
    pins = pins_for_horizon(horizon)
    live = mapping(pins.get("LIVE"), f"r{horizon} LIVE")
    ack = mapping(pins.get("ACK"), f"r{horizon} ACK")
    checkpoint_pin = mapping(pins.get("checkpoint"), f"r{horizon} checkpoint")
    receipt_pin = mapping(pins.get("receipt"), f"receipt{horizon}")
    ack_boundary = mapping(pins.get("ACK_boundary"), f"ACK{horizon}")
    attempt_count = horizon + 1
    if (
        integer(
            checkpoint_pin.get("attempt_count_covered"),
            f"r{horizon} checkpoint attempts",
        )
        != attempt_count
    ):
        raise ImplementationDefect(f"r{horizon} checkpoint horizon pin differs")
    nested_live = b"".join(
        live_lines[: integer(live.get("prefix_lines"), f"r{horizon} LIVE lines")]
    )
    nested_ack = b"".join(
        ack_lines[: integer(ack.get("prefix_lines"), f"r{horizon} ACK lines")]
    )
    attempts, projection = checkpoint_projection(checkpoint, attempt_count)
    receipt_line = live_lines[horizon + 1]
    ack_line = ack_lines[horizon]
    if (
        len(nested_live) != integer(live.get("prefix_bytes"), f"r{horizon} LIVE bytes")
        or sha256_bytes(nested_live)
        != string(live.get("prefix_sha256"), f"r{horizon} LIVE SHA")
        or len(nested_ack) != integer(ack.get("prefix_bytes"), f"r{horizon} ACK bytes")
        or sha256_bytes(nested_ack)
        != string(ack.get("prefix_sha256"), f"r{horizon} ACK SHA")
        or len(projection)
        != integer(
            checkpoint_pin.get("projection_bytes"),
            f"r{horizon} checkpoint bytes",
        )
        or sha256_bytes(projection)
        != string(
            checkpoint_pin.get("projection_sha256"),
            f"r{horizon} checkpoint SHA",
        )
        or len(receipt_line)
        != integer(receipt_pin.get("line_bytes"), f"receipt{horizon} bytes")
        or sha256_bytes(receipt_line)
        != string(receipt_pin.get("line_sha256"), f"receipt{horizon} SHA")
        or len(ack_line)
        != integer(ack_boundary.get("line_bytes"), f"ACK{horizon} bytes")
        or sha256_bytes(ack_line)
        != string(ack_boundary.get("line_sha256"), f"ACK{horizon} SHA")
    ):
        raise CheckpointError(f"nested r{horizon} exact boundary differs")
    attempt = mapping(attempts[horizon], f"checkpoint attempt {horizon}")
    return {
        "LIVE": {
            "bytes": len(nested_live),
            "lines": nested_live.count(b"\n"),
            "sha256": sha256_bytes(nested_live),
        },
        "ACK": {
            "bytes": len(nested_ack),
            "lines": nested_ack.count(b"\n"),
            "sha256": sha256_bytes(nested_ack),
        },
        "checkpoint": {
            "attempts": len(attempts),
            "bytes": len(projection),
            "sha256": sha256_bytes(projection),
        },
        "receipt": dict(receipt_pin),
        "ACK_selector_generation": ack_boundary["selector_generation"],
        "attempt_receipt_sha256": attempt.get("receipt_sha256"),
    }


def validate_horizon_sources(
    score_engine: Any,
    *,
    horizon: int,
    event_pins: Mapping[str, Any],
    score_starts: Sequence[int],
) -> dict[str, object]:
    live_pin = mapping(event_pins.get("LIVE"), f"r{horizon} LIVE pins")
    ack_pin = mapping(event_pins.get("ACK"), f"r{horizon} ACK pins")
    checkpoint_pin = mapping(
        event_pins.get("checkpoint"), f"r{horizon} checkpoint pins"
    )
    if (
        integer(
            checkpoint_pin.get("attempt_count_covered"),
            f"r{horizon} checkpoint attempt count",
        )
        != horizon + 1
    ):
        raise ImplementationDefect(f"r{horizon} checkpoint horizon pin differs")
    live_size = integer(live_pin.get("prefix_bytes"), f"r{horizon} LIVE bytes")
    live_raw = pread_exact(LIVE, live_size, f"O1C-0166 LIVE header+r0..{horizon}")
    if (
        sha256_bytes(live_raw)
        != string(live_pin.get("prefix_sha256"), f"r{horizon} LIVE SHA")
        or not live_raw.endswith(b"\n")
        or live_raw.count(b"\n")
        != integer(live_pin.get("prefix_lines"), f"r{horizon} LIVE lines")
    ):
        raise CheckpointError(f"O1C-0166 LIVE header+r0..{horizon} differs")
    live_lines = tuple(live_raw.splitlines(keepends=True))
    header = strict_json(live_lines[0], "O1C-0166 LIVE header")
    receipt_lines = live_lines[1:]
    receipts = tuple(
        strict_json(line, f"O1C-0166 receipt {sequence}")
        for sequence, line in enumerate(receipt_lines)
    )
    if (
        len(live_lines) != horizon + 2
        or header.get("schema") != LIVE_HEADER_SCHEMA
        or integer(header.get("native_pid"), "LIVE header native PID") != NATIVE_PID
        or integer(header.get("query_limit"), "LIVE header query limit") != 512
        or len(receipts)
        != integer(live_pin.get("receipt_count"), f"r{horizon} receipts")
        or len(receipts) != horizon + 1
    ):
        raise CheckpointError(f"O1C-0166 LIVE r{horizon} header or count differs")
    for sequence, receipt in enumerate(receipts):
        expected_previous: int | None = sequence - 1 if sequence else None
        if (
            receipt.get("schema") != LIVE_RECEIPT_SCHEMA
            or integer(receipt.get("command_sequence"), f"receipt {sequence} sequence")
            != sequence
            or receipt.get("previous_receipt_sequence") != expected_previous
            or integer(receipt.get("native_pid"), f"receipt {sequence} native PID")
            != NATIVE_PID
            or integer(receipt.get("status"), f"receipt {sequence} status") != 0
            or receipt.get("adopted_core") is not False
            or integer(
                receipt.get("result_core_width"),
                f"receipt {sequence} result core width",
            )
            != 0
            or receipt.get("key_model_hex") is not None
        ):
            raise CheckpointError(f"O1C-0166 receipt {sequence} differs")

    for completed_horizon, pins in completed_pin_sets(horizon):
        block_pin = mapping(pins.get("block"), f"r{completed_horizon} block")
        start = integer(block_pin.get("start"), f"r{completed_horizon} block start")
        block = b"".join(receipt_lines[start : start + 8])
        if (
            start + 7 != completed_horizon
            or len(block) != integer(block_pin.get("bytes"), f"block {start} bytes")
            or sha256_bytes(block)
            != string(block_pin.get("sha256"), f"block {start} SHA")
        ):
            raise CheckpointError(f"block {start}..{start + 7} differs")

    try:
        baseline = score_engine.raw_window_medians(receipts, 0)
    except Exception as error:
        raise CheckpointError("pinned score baseline failed") from error
    if tuple(str(value) for value in baseline) != (
        BASELINE_P_PER_C,
        BASELINE_D_PER_C,
        BASELINE_W_PER_P,
    ):
        raise ImplementationDefect("score baseline differs")
    score_documents: dict[int, Mapping[str, Any]] = {}
    score_exact: dict[int, Mapping[str, Any]] = {}
    score_pins = {
        integer(
            mapping(pins.get("score"), f"r{completed_horizon} score").get("start"),
            f"r{completed_horizon} score start",
        ): mapping(pins.get("score"), f"r{completed_horizon} score")
        for completed_horizon, pins in completed_pin_sets(horizon)
    }
    for start in score_starts:
        try:
            document, exact = score_engine.score_document(receipts, start, baseline)
        except Exception as error:
            raise CheckpointError(f"block {start} scoring failed") from error
        validate_score(
            start,
            document,
            exact,
            mapping(score_pins.get(start), f"score {start} pins"),
        )
        score_documents[start] = document
        score_exact[start] = exact

    ack_size = integer(ack_pin.get("prefix_bytes"), f"r{horizon} ACK bytes")
    ack_raw = pread_exact(ACKS, ack_size, f"O1C-0166 ACK0..{horizon}")
    if (
        sha256_bytes(ack_raw)
        != string(ack_pin.get("prefix_sha256"), f"r{horizon} ACK SHA")
        or not ack_raw.endswith(b"\n")
        or ack_raw.count(b"\n")
        != integer(ack_pin.get("prefix_lines"), f"r{horizon} ACK lines")
    ):
        raise CheckpointError(f"O1C-0166 ACK0..{horizon} differs")
    ack_lines = tuple(ack_raw.splitlines(keepends=True))
    ack_objects = tuple(
        strict_json(line, f"O1C-0166 ACK {sequence}")
        for sequence, line in enumerate(ack_lines)
    )
    if len(ack_objects) != horizon + 1:
        raise CheckpointError(f"O1C-0166 ACK r{horizon} framing differs")
    for sequence, (ack, receipt) in enumerate(zip(ack_objects, receipts, strict=True)):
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
            raise CheckpointError(f"O1C-0166 ACK {sequence} differs")
    ack_block_value = event_pins.get("ACK_block")
    if ack_block_value is not None:
        ack_block_pin = mapping(ack_block_value, f"r{horizon} ACK block")
        ack_start = integer(ack_block_pin.get("start"), "ACK block start")
        ack_block = b"".join(ack_lines[ack_start : ack_start + 8])
        if (
            ack_start + 7 != horizon
            or len(ack_block) != integer(ack_block_pin.get("bytes"), "ACK block bytes")
            or sha256_bytes(ack_block)
            != string(ack_block_pin.get("sha256"), "ACK block SHA")
        ):
            raise CheckpointError(f"ACK block {ack_start}..{horizon} differs")

    pid_payload = pinned_bytes(
        PID_MANIFEST,
        PID_MANIFEST_SHA256,
        "O1C-0166 PID manifest",
        require_0444=True,
    )
    pid = strict_json(pid_payload, "O1C-0166 PID manifest")
    if (
        integer(pid.get("native_pid"), "PID native") != NATIVE_PID
        or integer(pid.get("controller_pid"), "PID controller") != CONTROLLER_PID
        or pid.get("single_native_pid") is not True
        or pid.get("one_cadical_instance") is not True
    ):
        raise CheckpointError("O1C-0166 PID identity differs")

    checkpoint = strict_json(
        regular_bytes(CHECKPOINT, "O1C-0166 checkpoint", require_0444=True),
        "O1C-0166 checkpoint",
    )
    attempts, projection = checkpoint_projection(checkpoint, horizon + 1)
    if len(projection) != integer(
        checkpoint_pin.get("projection_bytes"), "checkpoint bytes"
    ) or sha256_bytes(projection) != string(
        checkpoint_pin.get("projection_sha256"), "checkpoint SHA"
    ):
        raise CheckpointError(f"O1C-0166 checkpoint r{horizon} projection differs")
    for sequence, (attempt_value, ack, receipt_line) in enumerate(
        zip(attempts, ack_objects, receipt_lines, strict=True)
    ):
        attempt = mapping(attempt_value, f"checkpoint attempt {sequence}")
        if (
            integer(attempt.get("attempt_index"), f"attempt {sequence} index")
            != sequence
            or integer(attempt.get("status"), f"attempt {sequence} status") != 0
            or integer(attempt.get("native_pid"), f"attempt {sequence} native")
            != NATIVE_PID
            or attempt.get("same_native_pid") is not True
            or attempt.get("receipt_sha256") != sha256_bytes(receipt_line)
            or attempt.get("selector_ACK") != ack
        ):
            raise CheckpointError(f"checkpoint attempt {sequence} differs")

    receipt_pin = mapping(event_pins.get("receipt"), f"r{horizon} receipt pin")
    ack_boundary = mapping(event_pins.get("ACK_boundary"), f"r{horizon} ACK boundary")
    last_receipt = receipts[horizon]
    last_ack = ack_objects[horizon]
    if (
        len(receipt_lines[horizon])
        != integer(receipt_pin.get("line_bytes"), f"receipt{horizon} bytes")
        or sha256_bytes(receipt_lines[horizon])
        != string(receipt_pin.get("line_sha256"), f"receipt{horizon} SHA")
        or any(
            last_receipt.get(field) != receipt_pin.get(field)
            for field in (
                "status",
                "native_pid",
                "adopted_core",
                "result_core_width",
                "observed_selector_generation",
                "key_model_hex",
            )
        )
        or len(ack_lines[horizon])
        != integer(ack_boundary.get("line_bytes"), f"ACK{horizon} bytes")
        or sha256_bytes(ack_lines[horizon])
        != string(ack_boundary.get("line_sha256"), f"ACK{horizon} SHA")
        or last_ack.get("selector_generation")
        != ack_boundary.get("selector_generation")
        or last_ack.get("recorded_at") != event_pins.get("recorded_at")
    ):
        raise CheckpointError(f"receipt or ACK r{horizon} boundary differs")

    nested = {
        str(value): validate_nested_horizon(live_lines, ack_lines, checkpoint, value)
        for value in STABLE_HORIZONS
        if value < horizon
    }
    return {
        "LIVE_prefix": {
            "bytes": len(live_raw),
            "lines": len(live_lines),
            "sha256": sha256_bytes(live_raw),
        },
        "ACK_prefix": {
            "bytes": len(ack_raw),
            "lines": len(ack_objects),
            "sha256": sha256_bytes(ack_raw),
        },
        "checkpoint_projection": {
            "bytes": len(projection),
            "attempts": len(attempts),
            "sha256": sha256_bytes(projection),
            "semantics": (
                f"strict whole-current-file JSON parse, then deterministic "
                f"attempts[:{horizon + 1}] semantic projection"
            ),
        },
        "receipt": dict(receipt_pin),
        "ACK_selector_generation": last_ack["selector_generation"],
        "score_documents": {
            f"block_{start}_{start + 7}": document
            for start, document in score_documents.items()
        },
        "score_exact": score_exact,
        "nested_horizons": nested,
        "PID_manifest_sha256": PID_MANIFEST_SHA256,
    }


def validate_stable_r375_sources(score_engine: Any) -> dict[str, object]:
    return validate_horizon_sources(
        score_engine,
        horizon=375,
        event_pins=pins_for_horizon(375),
        score_starts=(352, 360, 368),
    )


def validate_natural_r383_sources(score_engine: Any) -> dict[str, object]:
    require_r383_event_pins()
    return validate_horizon_sources(
        score_engine,
        horizon=FIXED_FALLBACK_SEQUENCE,
        event_pins=R383_EVENT_PINS,
        score_starts=SCORE_STARTS,
    )


def expected_full_pread_calls(
    live_bytes: int | None = None,
    ack_bytes: int | None = None,
) -> tuple[tuple[Path, int, int], ...]:
    if live_bytes is None or ack_bytes is None:
        require_r383_event_pins()
        live_pin = mapping(R383_EVENT_PINS.get("LIVE"), "R383_EVENT_PINS.LIVE")
        ack_pin = mapping(R383_EVENT_PINS.get("ACK"), "R383_EVENT_PINS.ACK")
        live_bytes = integer(live_pin.get("prefix_bytes"), "r383 LIVE bytes")
        ack_bytes = integer(ack_pin.get("prefix_bytes"), "r383 ACK bytes")
    paths = {"LIVE": LIVE.resolve(), "ACK": ACKS.resolve()}
    return (
        *tuple(
            (paths[kind], size, offset) for kind, size, offset in PARENT_PREAD_FIXTURE
        ),
        (paths["LIVE"], live_bytes, 0),
        (paths["ACK"], ack_bytes, 0),
    )


def pread_contract_document(
    live_bytes: int | None = None,
    ack_bytes: int | None = None,
) -> dict[str, object]:
    if live_bytes is None or ack_bytes is None:
        require_r383_event_pins()
        live_pin = mapping(R383_EVENT_PINS.get("LIVE"), "R383_EVENT_PINS.LIVE")
        ack_pin = mapping(R383_EVENT_PINS.get("ACK"), "R383_EVENT_PINS.ACK")
        live_bytes = integer(live_pin.get("prefix_bytes"), "r383 LIVE bytes")
        ack_bytes = integer(ack_pin.get("prefix_bytes"), "r383 ACK bytes")
    full_live = PARENT_LIVE_PREAD_BYTES + live_bytes
    full_ack = PARENT_ACK_PREAD_BYTES + ack_bytes
    return {
        "nested_O1C0192_regeneration": {
            "calls": PARENT_PREAD_CALLS,
            "LIVE": {"calls": 8, "bytes": PARENT_LIVE_PREAD_BYTES},
            "ACK": {"calls": 8, "bytes": PARENT_ACK_PREAD_BYTES},
            "combined_bytes": PARENT_TOTAL_PREAD_BYTES,
        },
        "current_O1C0193_layer": {
            "calls": 2,
            "LIVE": {"calls": 1, "bytes": live_bytes},
            "ACK": {"calls": 1, "bytes": ack_bytes},
            "combined_bytes": live_bytes + ack_bytes,
        },
        "full_O1C0193_regeneration": {
            "calls": FINAL_PREAD_CALLS,
            "LIVE": {"calls": FINAL_LIVE_PREAD_CALLS, "bytes": full_live},
            "ACK": {"calls": FINAL_ACK_PREAD_CALLS, "bytes": full_ack},
            "combined_bytes": full_live + full_ack,
        },
    }


def pread_contract_plan_document() -> dict[str, object]:
    return {
        "ordered_parent_calls": [
            {
                "ordinal": ordinal,
                "stream": kind,
                "bytes": size,
                "offset": offset,
            }
            for ordinal, (kind, size, offset) in enumerate(
                PARENT_PREAD_FIXTURE, start=1
            )
        ],
        "current_calls": [
            {
                "ordinal": 17,
                "stream": "LIVE",
                "bytes_pin": "R383_EVENT_PINS.LIVE.prefix_bytes",
                "offset": 0,
            },
            {
                "ordinal": 18,
                "stream": "ACK",
                "bytes_pin": "R383_EVENT_PINS.ACK.prefix_bytes",
                "offset": 0,
            },
        ],
        "full_calls": FINAL_PREAD_CALLS,
        "full_LIVE_bytes_formula": ("3265274 + R383_EVENT_PINS.LIVE.prefix_bytes"),
        "full_ACK_bytes_formula": "1333600 + R383_EVENT_PINS.ACK.prefix_bytes",
        "full_combined_bytes_formula": (
            "4598874 + R383_EVENT_PINS.LIVE.prefix_bytes + "
            "R383_EVENT_PINS.ACK.prefix_bytes"
        ),
        "full_ACK_validation_occurrences": FINAL_ACK_VALIDATION_OCCURRENCES,
        "unique_ACK_sequences": FINAL_UNIQUE_ACK_SEQUENCES,
    }


def classification_for_r383(
    *,
    new_k_maximum: bool,
    adjacent_double_green: bool,
    repeat_green: bool,
) -> tuple[str, list[dict[str, object]], str]:
    """Return the fixed-fallback/coevent classification without source I/O."""
    routing_outcome = (
        "ADJACENT_DOUBLE_GREEN_BREADCRUMB_DESCRIPTIVE_ONLY"
        if adjacent_double_green
        else "REPEAT_GREEN_DESCRIPTIVE_ONLY"
        if repeat_green
        else "CURRENT_BLOCK_NOT_GREEN_DESCRIPTIVE_ONLY"
    )
    if new_k_maximum:
        classification = (
            "IMMUTABLE_ZERO_SCIENCE_R383_FIXED_FALLBACK_AND_NEW_K_MAXIMUM_COEVENT"
        )
        trigger_events: list[dict[str, object]] = [
            {
                "receipt_horizon": FIXED_FALLBACK_SEQUENCE,
                "trigger": "FIXED_FALLBACK_SEQUENCE",
                "sole_sealing_trigger": False,
                "terminal_or_SAT_coevent": False,
                "new_K_maximum_coevent": True,
            },
            {
                "receipt_horizon": FIXED_FALLBACK_SEQUENCE,
                "trigger": "PREDEFINED_NEW_K_MAXIMUM_EVENT",
                "sole_sealing_trigger": False,
                "fixed_fallback_coevent": True,
                "terminal_or_SAT_coevent": False,
            },
        ]
    else:
        classification = "IMMUTABLE_ZERO_SCIENCE_R383_FIXED_FALLBACK"
        trigger_events = [
            {
                "receipt_horizon": FIXED_FALLBACK_SEQUENCE,
                "trigger": "FIXED_FALLBACK_SEQUENCE",
                "sole_sealing_trigger": True,
                "terminal_or_SAT_coevent": False,
                "new_K_maximum_coevent": False,
            }
        ]
    classification_events = [
        *trigger_events,
        {
            "receipt_horizon": FIXED_FALLBACK_SEQUENCE,
            "block": "376..383",
            "classification": routing_outcome,
            "descriptive_only": True,
            "sealing_trigger": False,
            "adjacent_double_GREEN": adjacent_double_green,
            "stop_switch_or_recovery_authorized": False,
        },
    ]
    return classification, classification_events, routing_outcome


def build_capsule() -> dict[str, object]:
    require_r383_event_pins()
    require_committed_o1c0192_pins()
    parent_capsule, _, score_engine, parent_identity = load_o1c0192()
    natural = validate_natural_r383_sources(score_engine)
    score_documents = mapping(natural.get("score_documents"), "r383 scores")
    score_exact_value = natural.get("score_exact")
    if not isinstance(score_exact_value, Mapping):
        raise ImplementationDefect("r383 exact score map differs")
    score_exact = cast(Mapping[int, Mapping[str, Any]], score_exact_value)
    score_squared_values = tuple(
        mapping(score_exact.get(start), f"score {start} exact").get("K_squared")
        for start in SCORE_STARTS
    )
    if any(not isinstance(value, Fraction) for value in score_squared_values):
        raise ImplementationDefect("r383 score chronology is not exact")
    new_maximum_starts = [
        start
        for start, value in zip(SCORE_STARTS, score_squared_values, strict=True)
        if isinstance(value, Fraction) and value > PINNED_K_MAXIMUM_SQUARED
    ]
    final_score_pin = mapping(R383_EVENT_PINS.get("score"), "R383 score")
    final_new_maximum = boolean(
        final_score_pin.get("new_K_maximum_event"), "r383 new maximum event"
    )
    if new_maximum_starts not in ([], [376]) or (
        bool(new_maximum_starts) is not final_new_maximum
    ):
        raise ImplementationDefect("r383 earliest new-maximum chronology differs")
    parent_trajectory = mapping(parent_capsule.get("trajectory"), "parent trajectory")
    parent_k = parent_trajectory.get("disjoint_K_through_r351")
    if (
        not isinstance(parent_k, list)
        or len(parent_k) != 43
        or parent_trajectory.get("pinned_K_maximum_at_r247_retained")
        != PINNED_K_MAXIMUM
    ):
        raise ImplementationDefect("O1C-0192 trajectory differs")
    current_k = [
        mapping(score_exact.get(start), f"score {start} exact").get("K")
        for start in SCORE_STARTS
    ]
    live_pin = mapping(R383_EVENT_PINS.get("LIVE"), "R383_EVENT_PINS.LIVE")
    ack_pin = mapping(R383_EVENT_PINS.get("ACK"), "R383_EVENT_PINS.ACK")
    live_bytes = integer(live_pin.get("prefix_bytes"), "r383 LIVE bytes")
    ack_bytes = integer(ack_pin.get("prefix_bytes"), "r383 ACK bytes")
    contract = pread_contract_document(live_bytes, ack_bytes)
    full = mapping(contract.get("full_O1C0193_regeneration"), "full contract")
    expected_full_live = PARENT_LIVE_PREAD_BYTES + live_bytes
    expected_full_ack = PARENT_ACK_PREAD_BYTES + ack_bytes
    if (
        full.get("calls") != FINAL_PREAD_CALLS
        or full.get("LIVE")
        != {"calls": FINAL_LIVE_PREAD_CALLS, "bytes": expected_full_live}
        or full.get("ACK")
        != {"calls": FINAL_ACK_PREAD_CALLS, "bytes": expected_full_ack}
        or full.get("combined_bytes") != expected_full_live + expected_full_ack
    ):
        raise ImplementationDefect("full O1C-0193 read accounting differs")
    calls = [
        {
            "ordinal": ordinal,
            "stream": "LIVE" if path == LIVE.resolve() else "ACK",
            "bytes": size,
            "offset": offset,
        }
        for ordinal, (path, size, offset) in enumerate(
            expected_full_pread_calls(live_bytes, ack_bytes), start=1
        )
    ]
    nested = mapping(natural.get("nested_horizons"), "nested horizons")
    score368 = mapping(score_documents.get("block_368_375"), "block 368..375")
    score376 = mapping(score_documents.get("block_376_383"), "block 376..383")
    exact376 = mapping(score_exact.get(376), "score 376 exact")
    k_squared376 = exact376.get("K_squared")
    if not isinstance(k_squared376, Fraction):
        raise ImplementationDefect("block 376..383 K-squared differs")
    delta376 = k_squared376 - PINNED_K_MAXIMUM_SQUARED
    adjacent_double_green = (
        score368.get("qualifies") is True and score376.get("qualifies") is True
    )
    repeat_green = score376.get("qualifies") is True
    classification, classification_events, routing_outcome = classification_for_r383(
        new_k_maximum=final_new_maximum,
        adjacent_double_green=adjacent_double_green,
        repeat_green=repeat_green,
    )
    block376 = mapping(R383_EVENT_PINS.get("block"), "block 376")
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": string(R383_EVENT_PINS.get("recorded_at"), "recorded_at"),
        "classification": classification,
        "classification_events": classification_events,
        "pinned_O1C0192": {
            **parent_identity,
            "capsule_path": str(O1C0192_CAPSULE.relative_to(ROOT)),
            "generator_path": str(O1C0192_GENERATOR.relative_to(ROOT)),
            "capsule_sha256": O1C0192_CAPSULE_SHA256,
            "generator_sha256": O1C0192_GENERATOR_SHA256,
            "capsule_bytes": O1C0192_CAPSULE_BYTES,
            "generator_bytes": O1C0192_GENERATOR_BYTES,
            "exact_regeneration": True,
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": {
                "nested_parent_regeneration": (
                    "committed O1C-0192 exact regeneration performs sixteen "
                    "bounded LIVE/ACK preads from offset zero"
                ),
                "current_O1C0193_layer": (
                    "one exact bounded LIVE pread and one exact bounded ACK "
                    "pread from offset zero"
                ),
                "full_O1C0193_regeneration": (
                    "eighteen LIVE/ACK preads from offset zero; nine per stream"
                ),
            },
            "ordered_full_pread_fixture": calls,
            "pread_accounting": contract,
            "prefix": natural["LIVE_prefix"],
            "nested_horizons": dict(nested),
            "blocks": {
                f"{start}..{start + 7}": {
                    "bytes": mapping(pins.get("block"), f"block {start}").get("bytes"),
                    "sha256": mapping(pins.get("block"), f"block {start}").get(
                        "sha256"
                    ),
                }
                for _, pins in completed_pin_sets(FIXED_FALLBACK_SEQUENCE)
                for start in [
                    integer(
                        mapping(pins.get("block"), "block pin").get("start"),
                        "block start",
                    )
                ]
            },
            "ACK_block_376_383": dict(
                mapping(R383_EVENT_PINS.get("ACK_block"), "ACK block 376")
            ),
        },
        "receipt_and_process_provenance": {
            "native_pid": NATIVE_PID,
            "controller_pid": CONTROLLER_PID,
            "PID_manifest_sha256": PID_MANIFEST_SHA256,
            "stable_horizons": dict(nested),
            "receipt383": natural["receipt"],
            "ACK383_selector_generation": natural["ACK_selector_generation"],
            "ACK_prefix": natural["ACK_prefix"],
            "checkpoint_projection": natural["checkpoint_projection"],
            "access_mode": (
                "read-only bounded LIVE/ACK and strict whole-current-checkpoint "
                "validation; no process inspection, writes, commands, or signals"
            ),
        },
        "receipt_boundary": {
            "validated_status0_receipts": 384,
            "last_command_sequence": FIXED_FALLBACK_SEQUENCE,
            "contiguous": True,
            "terminal_or_SAT_at_or_before_sequence383": False,
            "core_or_recovery_at_or_before_sequence383": False,
        },
        "windows": dict(score_documents),
        "trajectory": {
            "disjoint_K_through_r383": [*parent_k, *current_k],
            "pinned_K_maximum_before_r383": PINNED_K_MAXIMUM,
            "pinned_K_maximum_before_r383_float_hex": PINNED_K_MAXIMUM_HEX,
            "pinned_K_maximum_before_r383_squared": fraction_document(
                PINNED_K_MAXIMUM_SQUARED
            ),
            "block_376_383_K": exact376.get("K"),
            "block_376_383_K_squared_delta_from_previous_maximum": fraction_document(
                delta376
            ),
            "new_K_maximum_at_r383": final_new_maximum,
            "resulting_pinned_K_maximum": (
                exact376.get("K") if final_new_maximum else PINNED_K_MAXIMUM
            ),
        },
        "routing_observation": {
            "previous_block": "368..375",
            "previous_block_score": score368,
            "current_block": "376..383",
            "current_block_score": score376,
            "repeat_GREEN": repeat_green,
            "adjacent_double_GREEN": adjacent_double_green,
            "outcome": routing_outcome,
            "descriptive_only": True,
            "causal_or_endpoint_predictive_claimed": False,
            "stop_switch_or_recovery_authorized": False,
        },
        "next_sparse_observation": {
            "seal_on": [
                "natural nonzero/terminal status or public SAT model",
                (
                    f"new K maximum above {exact376.get('K')}"
                    if final_new_maximum
                    else f"new K maximum above {PINNED_K_MAXIMUM}"
                ),
                f"fixed fallback sequence {NEXT_FIXED_FALLBACK_SEQUENCE}",
            ],
            "fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
            "same_PID_continues_absent_native_terminal": True,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
        },
        "decision": {
            "fixed_fallback_r383_triggered": True,
            "fixed_fallback_is_sole_sealing_trigger": not final_new_maximum,
            "repeat_GREEN_observed": repeat_green,
            "repeat_GREEN_is_sealing_trigger": False,
            "adjacent_double_GREEN_breadcrumb_observed": adjacent_double_green,
            "new_K_maximum_r383_triggered": final_new_maximum,
            "terminal_or_SAT_triggered": False,
            "core_or_recovery_triggered": False,
            "process_action_authorized": False,
            "stop_authorized": False,
            "switch_authorized": False,
        },
        "timing_and_resources": {
            "scientific_call_wall_seconds": 0,
            "solver_calls": 0,
            "nested_parent_pread_calls": PARENT_PREAD_CALLS,
            "current_layer_pread_calls": 2,
            "full_regeneration_pread_calls": FINAL_PREAD_CALLS,
            "full_regeneration_LIVE_bytes": expected_full_live,
            "full_regeneration_ACK_bytes": expected_full_ack,
            "full_regeneration_combined_pread_bytes": (
                expected_full_live + expected_full_ack
            ),
        },
        "claim_boundary": {
            "scientific_calls": 0,
            "solver_calls": 0,
            "live_process_inspections_or_signals": 0,
            "unique_ACK_sequences_covered": FINAL_UNIQUE_ACK_SEQUENCES,
            "nested_parent_ACK_validation_occurrences": (
                PARENT_ACK_VALIDATION_OCCURRENCES
            ),
            "current_layer_ACK_validation_occurrences": 384,
            "full_regeneration_ACK_validation_occurrences": (
                FINAL_ACK_VALIDATION_OCCURRENCES
            ),
            "ACKs_written": 0,
            "same_horizon_scores_fabricated": False,
            "fixed_fallback_r383_claimed": True,
            "new_K_maximum_r383_claimed": final_new_maximum,
            "routing_observation_descriptive_only": True,
            "causal_or_endpoint_predictive_claimed": False,
            "key_or_bit_recovery_claimed": False,
            "core_claimed": False,
            "recovery_claimed": False,
            "stop_or_switch_authorized": False,
        },
        "generator": {
            "path": str(Path(__file__).relative_to(ROOT)),
            "sha256": sha256_bytes(
                regular_bytes(Path(__file__), "generator", require_0444=False)
            ),
            "python_dependencies": "standard library only",
            "external_read_only_helper": "git cat-file --batch",
        },
        "ACK_prefix_sha256": ack_pin["prefix_sha256"],
        "checkpoint_projection_sha256": mapping(
            R383_EVENT_PINS.get("checkpoint"), "R383 checkpoint"
        )["projection_sha256"],
        "block_376_383_sha256": block376["sha256"],
    }


def result_bytes(value: Mapping[str, object]) -> bytes:
    return json.dumps(value, allow_nan=False, indent=2, sort_keys=True).encode() + b"\n"


def atomic_create(path: Path, payload: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    descriptor: int | None = None
    try:
        descriptor = os.open(temporary, flags, 0o600)
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise CheckpointError("capsule write made no progress")
            view = view[written:]
        os.fsync(descriptor)
        os.fchmod(descriptor, 0o444)
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        os.link(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        os.unlink(temporary)
    except FileExistsError as error:
        raise CheckpointError(f"refusing to replace existing {path.name}") from error
    except BaseException:
        if descriptor is not None:
            os.close(descriptor)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def verify_result(value: Mapping[str, object]) -> str:
    expected = result_bytes(value)
    observed = regular_bytes(RESULT, "sealed O1C-0193 capsule", require_0444=True)
    if observed != expected:
        raise CheckpointError("sealed O1C-0193 capsule differs from regeneration")
    return sha256_bytes(observed)


def status_document() -> dict[str, object]:
    unresolved_parent = unresolved_committed_parent_pins()
    unresolved_event = unresolved_r383_event_pins()
    if unresolved_parent:
        state = "UNSEALABLE_COMMITTED_O1C0192_PINS_MISSING"
    elif unresolved_event:
        state = "UNSEALABLE_NATURAL_R383_EVENT_PINS_MISSING"
    else:
        state = "COMMITTED_PARENT_AND_R383_EVENT_RESOLVED_READY_TO_SEAL"
    return {
        "attempt_id": ATTEMPT_ID,
        "state": state,
        "stable_horizons_complete": list(STABLE_HORIZONS),
        "fixed_fallback_sequence": FIXED_FALLBACK_SEQUENCE,
        "next_fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
        "committed_parent_source_commit": O1C0192_SOURCE_COMMIT,
        "unresolved_parent_count": len(unresolved_parent),
        "unresolved_parent_fields": list(unresolved_parent),
        "unresolved_r383_event_count": len(unresolved_event),
        "unresolved_r383_event_fields": list(unresolved_event),
        "result_filesystem_state_inspected": False,
        "LIVE_ACK_checkpoint_PID_or_process_access_by_status": False,
        "pread_contract_plan": pread_contract_plan_document(),
    }


def main(argv: Sequence[str] | None = None) -> int:
    effective_argv = tuple(sys.argv[1:] if argv is None else argv)
    if "--write" in effective_argv or "--verify" in effective_argv:
        try:
            require_committed_o1c0192_pins()
            require_r383_event_pins()
        except CheckpointError as error:
            print(f"ERROR: {error}", file=sys.stderr)
            return 2
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--status", action="store_true")
    actions.add_argument("--write", action="store_true")
    actions.add_argument("--verify", action="store_true")
    arguments = parser.parse_args(effective_argv)
    if arguments.status or (not arguments.write and not arguments.verify):
        print(json.dumps(status_document(), indent=2, sort_keys=True))
        return 0
    try:
        capsule = build_capsule()
        payload = result_bytes(capsule)
        if arguments.write:
            atomic_create(RESULT, payload)
            print(f"SEALED {ATTEMPT_ID} {sha256_bytes(payload)}")
        else:
            print(f"SEALED {ATTEMPT_ID} {verify_result(capsule)}")
    except CheckpointError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
