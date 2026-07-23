#!/usr/bin/env python3
"""Unsealable O1C-0189 offline skeleton for the natural O1C-0166 r255 fallback."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import stat
import subprocess
import sys
import types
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
O1C0187_DIR = ROOT / "scratch/o1c0187_o1c0166_seq223_fallback"
O1C0187_CAPSULE = O1C0187_DIR / "O1C0187_O1C0166_SEQ223_FALLBACK_20260723.json"
O1C0187_GENERATOR = O1C0187_DIR / "generate_checkpoint.py"
O1C0188_DIR = ROOT / "scratch/o1c0188_o1c0166_seq247_kmax"
O1C0188_CAPSULE = O1C0188_DIR / "O1C0188_O1C0166_SEQ247_KMAX_20260723.json"
O1C0188_GENERATOR = O1C0188_DIR / "generate_checkpoint.py"
RESULT = HERE / "O1C0189_O1C0166_SEQ255_FALLBACK_20260723.json"

SCHEMA = "o1c0189-o1c0166-seq255-fallback-checkpoint-v1"
ATTEMPT_ID = "O1C-0189"
FIXED_FALLBACK_SEQUENCE = 255
NEXT_FIXED_FALLBACK_SEQUENCE = 287
UNSEALABLE = "__AWAITING_O1C0188_R247_PARENT_PIN__"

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
CHECKPOINT_R255_PREFIX_READ_LIMIT = 465_000
CHECKPOINT_IDENTITY_SUFFIX_READ_LIMIT = 65_536
PINNED_R199_K_MAXIMUM_SQUARED = Fraction(
    919_786_329_448_894_273_372_160,
    203_343_243_489_689_663_062_467,
)
PINNED_R247_K_MAXIMUM = 2.376537093971352
PINNED_R247_K_MAXIMUM_HEX = "0x1.30325e142b3e3p+1"
PINNED_R247_K_MAXIMUM_SQUARED = Fraction(
    343_568_826_580_407_482_880_000,
    60_830_944_122_266_382_384_983,
)

O1C0187_SOURCE_COMMIT = "6c3ac644020d289819fbb27b5ebc2e5afc4b5aa8"
O1C0186_SOURCE_COMMIT = "c4411a064b7dcfa6e8c1f806fbc8b8d4ad4c6bd8"
O1C0185_SOURCE_COMMIT = "573ad3f0fe312432368151302fd72b977da6e22e"
O1C0185_DIRECT_PARENT_COMMIT = "6bb801b9794dcbce534f2d6f66aabf814c784d2a"
O1C0185_BRIDGE_PARENT_COMMIT = "e0422be2e13782e2c21523e1f862de81fa93fbb9"
O1C0183_SOURCE_COMMIT = "7fca50f88f43861d4056abb665431d5e96d41a03"
O1C0187_ANCESTRY = (
    O1C0187_SOURCE_COMMIT,
    O1C0186_SOURCE_COMMIT,
    O1C0185_SOURCE_COMMIT,
    O1C0185_DIRECT_PARENT_COMMIT,
    O1C0185_BRIDGE_PARENT_COMMIT,
    O1C0183_SOURCE_COMMIT,
)
O1C0187_ROOT_TREE = "abd1d3046ef5fafecbe96542173c31a2cf3aee0d"
O1C0187_SCRATCH_TREE = "64c29c9a09744fd4dc7d5ceba4ed5b1bb61a5213"
O1C0187_CAPSULE_TREE = "51cdaefa0c8bfe7a70ff523095d1d82fef9f97e1"
O1C0187_CAPSULE_SHA256 = (
    "cbae452dc639a5ba40f73430ba47ffbf159ad57e5f9794c815b221297628373c"
)
O1C0187_GENERATOR_SHA256 = (
    "5e88a93fba7aefe24bd3e72fd148de319b53b9cb6db94df2f7559ccf22138940"
)
O1C0187_CAPSULE_GIT_BLOB = "c4210797a4ada5dcd0628847f153856fa0e1021b"
O1C0187_GENERATOR_GIT_BLOB = "e4b4f15178e09962137ed836fd47b6f30efdbcae"

O1C0188_SOURCE_COMMIT = "f24b89f0355fedf2787dd1af166bed26097fac5d"
O1C0188_DIRECT_PARENT_COMMIT = "6cc0df476f850b7dae9cb4a8e3d1d9fa452dc308"
O1C0188_DIRECT_PARENT_TREE = "2bd3c46dc6600cf5e44940128be8d70c725ff163"
O1C0188_ANCESTRY = (
    O1C0188_SOURCE_COMMIT,
    O1C0188_DIRECT_PARENT_COMMIT,
    *O1C0187_ANCESTRY,
)
O1C0188_ROOT_TREE = "3233f61927707175ca1056a6648438670a616f7c"
O1C0188_SCRATCH_TREE = "d67e6fa12fafaf24223b78e65039db9c15f088da"
O1C0188_CAPSULE_TREE = "0bb2e0dda139bd19bffa2967d4ffa2884821b0c1"
O1C0188_CAPSULE_GIT_BLOB = "a3842d07e6e03134d7b7de79655b7390f5eddd89"
O1C0188_GENERATOR_GIT_BLOB = "92392b2c3f759ef2980d92f977baf96da71666ee"
O1C0188_CAPSULE_BYTES = 15_683
O1C0188_GENERATOR_BYTES = 48_407
O1C0188_CAPSULE_SHA256 = (
    "337a5c1e2cff495b37f25206d0a26112c9f350ed4b2cae1e3abe348b3fa2ff7e"
)
O1C0188_GENERATOR_SHA256 = (
    "1b66793911e54de7ddddc608e112a11430f440b259fc35d042c1275f8f0e33b1"
)
O1C0188_LIVE_PREFIX_BYTES = 389_301
O1C0188_ACK_PREFIX_BYTES = 158_996

PROVISIONAL_ANCESTOR_LIVE_PREAD_BYTES = 967_309
PROVISIONAL_ANCESTOR_ACK_PREAD_BYTES = 394_812
PROVISIONAL_ANCESTOR_TOTAL_PREAD_BYTES = 1_362_121
PROVISIONAL_ANCESTOR_PREAD_CALLS = 6
PROVISIONAL_ANCESTOR_ACK_VALIDATION_OCCURRENCES = 616
PROVISIONAL_ANCESTOR_UNIQUE_ACK_COVERAGE = 224
PROVISIONAL_ANCESTOR_CURRENT_K_MAXIMUM = 2.126809550829623
PROVISIONAL_ANCESTOR_PREFIX_BYTES = 351_687
PROVISIONAL_ANCESTOR_PREFIX_LINES = 225
PROVISIONAL_ANCESTOR_PREFIX_SHA256 = (
    "0f45b1e906f89a9461ab62b217ec4e3294daee2a9c5521390b84f682be94126c"
)
O1C0188_FULL_LIVE_PREAD_BYTES = (
    PROVISIONAL_ANCESTOR_LIVE_PREAD_BYTES + O1C0188_LIVE_PREFIX_BYTES
)
O1C0188_FULL_ACK_PREAD_BYTES = (
    PROVISIONAL_ANCESTOR_ACK_PREAD_BYTES + O1C0188_ACK_PREFIX_BYTES
)
O1C0188_FULL_PREAD_BYTES = O1C0188_FULL_LIVE_PREAD_BYTES + O1C0188_FULL_ACK_PREAD_BYTES
O1C0188_FULL_PREAD_CALLS = 8
O1C0188_FULL_ACK_VALIDATION_OCCURRENCES = (
    PROVISIONAL_ANCESTOR_ACK_VALIDATION_OCCURRENCES + 248
)

# Exact already-audited O1C-0187 ancestor cascade beneath committed O1C-0188.
PROVISIONAL_ANCESTOR_PREAD_FIXTURE: tuple[tuple[str, int, int], ...] = (
    ("LIVE", 301_543, 0),
    ("ACK", 123_044, 0),
    ("LIVE", 314_079, 0),
    ("ACK", 128_180, 0),
    ("LIVE", 351_687, 0),
    ("ACK", 143_588, 0),
)

FUTURE_PARENT_O1C0188_PINS: dict[str, object] = {
    "source_commit": O1C0188_SOURCE_COMMIT,
    "capsule_sha256": O1C0188_CAPSULE_SHA256,
    "generator_sha256": O1C0188_GENERATOR_SHA256,
    "root_tree": O1C0188_ROOT_TREE,
    "scratch_tree": O1C0188_SCRATCH_TREE,
    "capsule_directory_tree": O1C0188_CAPSULE_TREE,
    "capsule_git_blob_oid": O1C0188_CAPSULE_GIT_BLOB,
    "generator_git_blob_oid": O1C0188_GENERATOR_GIT_BLOB,
    "LIVE_prefix_bytes": O1C0188_LIVE_PREFIX_BYTES,
    "ACK_prefix_bytes": O1C0188_ACK_PREFIX_BYTES,
}

R255_ADJACENT_DOUBLE_GREEN_POLICY: dict[str, object] = {
    "source_policy": "existing O1C-0169 adjacent-double-GREEN gate",
    "fixed_adjacent_blocks": ["240..247", "248..255"],
    "baseline": "receipts 0..7",
    "window_size": 8,
    "metric_source": "exact block medians relative to exact baseline medians",
    "guard_order": [
        "K_at_least_1_75",
        "RP_at_least_1_5",
        "RD_at_least_2",
        "RW_at_most_1_25",
    ],
    "positive_condition": {
        "block_240_247": [True, True, True, True],
        "block_248_255": [True, True, True, True],
    },
    "positive_classification": "POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY",
    "fallback_classification": "NOT_DOUBLE_GREEN_AT_R255_INCONCLUSIVE",
    "fallback_condition": "either fixed block has any false guard",
    "same_PID_continues_absent_native_terminal": True,
    "stop_switch_or_recovery_authorized": False,
}

# Exact natural r255 snapshot. The final capsule remains unsealable until its
# committed O1C-0188 r247 parent identity is supplied separately above.
R255_PINS: dict[str, Any] = {
    "recorded_at": "2026-07-23T06:27:59+02:00",
    "LIVE": {
        "prefix_bytes": 401_853,
        "prefix_lines": 257,
        "prefix_sha256": "1fc7711f5cf9485db1ffb1a744892316685f0d7f7d1315f340b5fa3255ab238e",
        "receipt_count": 256,
        "block_224_231_bytes": 12_536,
        "block_224_231_sha256": "677c66c01a50e1f6fc071409ffd71df8dd39d73b94399b8916d8aa405e64dbab",
        "block_232_239_bytes": 12_536,
        "block_232_239_sha256": "77fe63c7e73f8464897313f4caad6dc07845a7b44499078f9378050721def40e",
        "block_240_247_bytes": 12_542,
        "block_240_247_sha256": "9e0d472e6d652d007e533b6f22fa9020dbf4afec5688146f369c8741e4128aae",
        "block_248_255_bytes": 12_552,
        "block_248_255_sha256": "48258cb4e380f810fece6b20c9854d1197b1e54a9905d12b0462ab3b497a7d63",
    },
    "ACK": {
        "prefix_bytes": 164_132,
        "prefix_lines": 256,
        "prefix_sha256": "4cac99dc6db1b18733c3506f9b9e12433a68cfe48972e8ddbebd28efde299b43",
        "selector_generation_after_255": 1_954,
    },
    "checkpoint": {
        "projection_bytes": 460_442,
        "projection_sha256": "39ea7eb197271b2020d4584015410877c496e92f144169af41508a9654c898fa",
        "attempt_count_covered": 256,
    },
    "receipt255": {
        "status": 0,
        "adopted_core": False,
        "result_core_width": 0,
        "observed_selector_generation": 1_953,
        "public_SAT_model": False,
    },
    "scores": {
        "224": {
            "document_sha256": "fc859858e634488dc00d940afd653648c4b88e4a979aa13f0a64180965a18df7",
            "propagations_per_conflict": "808749365/8192",
            "decisions_per_conflict": "21656009/16781312",
            "wall_us_per_propagation": "30080397031893127/166190290617087651",
            "RP": "808749365/581435566",
            "RD": "262543267840/88811292909",
            "RW": "3071531111318689853355603315368/8097981782396786026563242555311",
            "K_squared": "106165850575312460800/25819022179868100747",
            "K_squared_delta_from_pinned_max": "-58439380587261598478130519040/142051713261351959693153319813",
            "K": 2.0277878964018674,
            "K_float_hex": "0x1.038e8dc522a4ep+1",
            "guards": [True, False, True, True],
            "qualifies": False,
            "routing_state": "NOT_GREEN",
            "new_K_maximum_event": False,
        },
        "232": {
            "document_sha256": "173ce6c73828431b9996b493afafde60a76b53e442316eb446efb74ce9eb5da4",
            "propagations_per_conflict": "3564348638229/33562624",
            "decisions_per_conflict": "22092413/16781312",
            "wall_us_per_propagation": "40787868452681437/225694837490164770",
            "RP": "3564348638229/2382141513902",
            "RD": "37506181120/12942997959",
            "RW": "110369287339352091753505455756812/291432946552616284185523850983705",
            "K_squared": "22280850933373705006080/5138675458747126021003",
            "K_squared_delta_from_pinned_max": "-120270050762828239702386703360/641763273704826468315266537553",
            "K": 2.0822855796640365,
            "K_float_hex": "0x1.0a885578cb72cp+1",
            "guards": [True, False, True, True],
            "qualifies": False,
            "routing_state": "NOT_GREEN",
            "new_K_maximum_event": False,
        },
        "240": {
            "document_sha256": "8ea0e58627afa0c7e92206d0a3063ceb68dcd39c1732bc2ae4cc52deb688e868",
            "propagations_per_conflict": "957992625/8194",
            "decisions_per_conflict": "37360999/33579012",
            "wall_us_per_propagation": "77564720406297797/433620992500867254",
            "RP": "1961968896000/1191070756951",
            "RD": "175114308530/51072485633",
            "RW": "209885028040890300576097528728172/559921728546868653967658733312691",
            "K_squared": "343568826580407482880000/60830944122266382384983",
            "K_squared_delta_from_pinned_max": "8543779856291540150122374492160/7597106716675052011987166524533",
            "K": PINNED_R247_K_MAXIMUM,
            "K_float_hex": PINNED_R247_K_MAXIMUM_HEX,
            "guards": [True, True, True, True],
            "qualifies": True,
            "routing_state": "GREEN",
            "new_K_maximum_event": True,
        },
        "248": {
            "document_sha256": "297b259e7bbdf78c1dcb9aad483a300d4b929a336ae233bd4ddc66b269c59e51",
            "propagations_per_conflict": "462483896165/4195328",
            "decisions_per_conflict": "39744279/33562624",
            "wall_us_per_propagation": "14488087284095477/80287437375772983",
            "RP": "1849935584660/1191070756951",
            "RD": "525086535680/162991288179",
            "RW": "6031355472620548896685559233208/15949653834001081974907560445803",
            "K_squared": "971376267380274750668800/194134156987780108382229",
            "K_squared_delta_from_pinned_max": "-4673098143724815220349044428800/7253046045086295641488349286771",
            "K": 2.2368804157599635,
            "K_float_hex": "0x1.1e5218f3603f2p+1",
            "guards": [True, True, True, True],
            "qualifies": True,
            "routing_state": "GREEN",
            "new_K_maximum_event": False,
        },
    },
    "event": {
        "classification": "R255_FIXED_FALLBACK_DESCRIPTIVE_ONLY",
        "trigger": "FIXED_FALLBACK_SEQUENCE",
        "terminal_or_SAT_observed": False,
        "new_K_maximum_observed": False,
        "fixed_fallback_fires": True,
        "block_240_247_all_guards_true": True,
        "block_248_255_all_guards_true": True,
        "adjacent_double_GREEN_branch": "POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY",
        "productive_compounding_breadcrumb": True,
        "same_PID_continues_absent_native_terminal": True,
        "next_fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
    },
}


class CheckpointError(RuntimeError):
    """Fail-closed checkpoint error."""


class UnsealablePlaceholder(CheckpointError):
    """A required immutable parent or natural pin has not been supplied."""


class ImplementationDefect(CheckpointError):
    """Final online validator is intentionally absent from the offline skeleton."""


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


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


def git_object_oid(kind: str, payload: bytes) -> str:
    header = f"{kind} {len(payload)}\0".encode()
    return hashlib.sha1(header + payload, usedforsecurity=False).hexdigest()


def git_blob_oid(payload: bytes) -> str:
    return git_object_oid("blob", payload)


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


def integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise CheckpointError(f"{label}: expected integer >= {minimum}")
    return value


def string(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise CheckpointError(f"{label}: expected string")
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


def bounded_regular_prefix(
    path: Path,
    limit: int,
    label: str,
    *,
    require_0444: bool,
) -> bytes:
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
        target = min(info.st_size, limit)
        chunks: list[bytes] = []
        remaining = target
        while remaining:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                raise CheckpointError(f"{label}: truncated bounded prefix")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def bounded_regular_suffix(
    path: Path,
    limit: int,
    label: str,
    *,
    require_0444: bool,
) -> bytes:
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
        target = min(info.st_size, limit)
        start = info.st_size - target
        if os.lseek(descriptor, start, os.SEEK_SET) != start:
            raise CheckpointError(f"{label}: cannot position bounded suffix")
        chunks: list[bytes] = []
        remaining = target
        while remaining:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                raise CheckpointError(f"{label}: truncated bounded suffix")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def pread_exact(path: Path, size: int, label: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise CheckpointError(f"{label}: cannot open read-only") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise CheckpointError(f"{label}: not a regular file")
        payload = os.pread(descriptor, size, 0)
        if len(payload) != size:
            raise CheckpointError(f"{label}: truncated bounded prefix")
        return payload
    finally:
        os.close(descriptor)


def unresolved_placeholders(
    value: object = R255_PINS, prefix: str = "R255_PINS"
) -> tuple[str, ...]:
    unresolved: list[str] = []
    if value == UNSEALABLE:
        unresolved.append(prefix)
    elif isinstance(value, Mapping):
        for key, child in value.items():
            unresolved.extend(unresolved_placeholders(child, f"{prefix}.{key}"))
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            unresolved.extend(unresolved_placeholders(child, f"{prefix}[{index}]"))
    return tuple(unresolved)


def r255_metrics_are_complete() -> bool:
    return not unresolved_placeholders()


def unresolved_future_parent_placeholders() -> tuple[str, ...]:
    return unresolved_placeholders(
        FUTURE_PARENT_O1C0188_PINS, "FUTURE_PARENT_O1C0188_PINS"
    )


def future_parent_pins_are_complete() -> bool:
    return not unresolved_future_parent_placeholders()


def require_future_parent_o1c0188_pins() -> None:
    unresolved = unresolved_future_parent_placeholders()
    if unresolved:
        raise UnsealablePlaceholder(
            f"{len(unresolved)} O1C-0188 r247 parent fields unresolved; "
            f"first={unresolved[0]}"
        )


def require_natural_r255_pins() -> None:
    unresolved = unresolved_placeholders()
    if unresolved:
        raise UnsealablePlaceholder(
            f"{len(unresolved)} natural r255 fields unresolved; first={unresolved[0]}"
        )


def pin(section: str, field: str) -> object:
    return mapping(R255_PINS.get(section), f"R255_PINS.{section}").get(field)


def score_pin(start: int) -> Mapping[str, Any]:
    scores = mapping(R255_PINS.get("scores"), "R255_PINS.scores")
    return mapping(scores.get(str(start)), f"R255_PINS.scores.{start}")


def future_parent_pin(field: str) -> object:
    return FUTURE_PARENT_O1C0188_PINS.get(field)


def median_fraction(values: Sequence[Fraction]) -> Fraction:
    ordered = sorted(values)
    if not ordered:
        raise CheckpointError("cannot take median of empty sequence")
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def receipt_fraction(
    receipt: Mapping[str, Any], numerator: str, denominator: str
) -> Fraction:
    return Fraction(
        integer(receipt.get(numerator), numerator),
        integer(receipt.get(denominator), denominator, 1),
    )


def raw_window_medians(
    receipts: Sequence[Mapping[str, Any]], start: int
) -> tuple[Fraction, Fraction, Fraction]:
    window = receipts[start : start + 8]
    if len(window) != 8:
        raise CheckpointError(f"window {start}..{start + 7} is incomplete")
    propagations = median_fraction(
        [
            receipt_fraction(receipt, "delta_propagations", "delta_conflicts")
            for receipt in window
        ]
    )
    decisions = median_fraction(
        [
            receipt_fraction(receipt, "delta_decisions", "delta_conflicts")
            for receipt in window
        ]
    )
    wall = median_fraction(
        [
            receipt_fraction(receipt, "wall_microseconds", "delta_propagations")
            for receipt in window
        ]
    )
    if propagations <= 0 or decisions <= 0 or wall <= 0:
        raise CheckpointError(f"window {start} has a non-positive score component")
    return propagations, decisions, wall


def score_document(
    receipts: Sequence[Mapping[str, Any]],
    start: int,
    baseline: tuple[Fraction, Fraction, Fraction],
) -> tuple[dict[str, object], dict[str, Any]]:
    propagations, decisions, wall = raw_window_medians(receipts, start)
    baseline_propagations, baseline_decisions, baseline_wall = baseline
    rp = propagations / baseline_propagations
    rd = baseline_decisions / decisions
    rw = wall / baseline_wall
    structural_squared = rp * rd
    score_squared = structural_squared / max(Fraction(1), rw) ** 2
    structural_score = math.sqrt(float(structural_squared))
    k = math.sqrt(float(score_squared))
    guards = [
        score_squared >= Fraction(7, 4) ** 2,
        rp >= Fraction(3, 2),
        rd >= Fraction(2),
        rw <= Fraction(5, 4),
    ]
    qualifies = all(guards)
    structural_green = (
        structural_squared >= Fraction(7, 4) ** 2
        and rp >= Fraction(3, 2)
        and rd >= Fraction(2)
    )
    routing_state = (
        "GREEN"
        if qualifies
        else "STRUCTURAL_GREEN_COST_CONTENDED"
        if structural_green
        else "NOT_GREEN"
    )
    end = start + 7
    document = {
        "sequence_start": start,
        "sequence_end": end,
        "selector_generation_end": integer(
            receipts[end].get("observed_selector_generation"),
            f"window {start} selector generation",
        ),
        "medians": {
            "propagations_per_conflict": fraction_document(propagations),
            "decisions_per_conflict": fraction_document(decisions),
            "wall_microseconds_per_propagation": fraction_document(wall),
        },
        "relative": {
            "RP": fraction_document(rp),
            "RD": fraction_document(rd),
            "RW": fraction_document(rw),
            "structural_score_squared": fraction_document(structural_squared),
            "structural_score": structural_score,
            "structural_score_float_hex": structural_score.hex(),
            "K_squared": fraction_document(score_squared),
            "K": k,
            "K_float_hex": k.hex(),
        },
        "thresholds": {
            "K_at_least_1_75": guards[0],
            "RP_at_least_1_5": guards[1],
            "RD_at_least_2": guards[2],
            "RW_at_most_1_25": guards[3],
        },
        "structural_green": structural_green,
        "routing_state": routing_state,
        "qualifies": qualifies,
    }
    return document, {
        "propagations_per_conflict": propagations,
        "decisions_per_conflict": decisions,
        "wall_us_per_propagation": wall,
        "RP": rp,
        "RD": rd,
        "RW": rw,
        "K_squared": score_squared,
        "K": k,
        "K_float_hex": k.hex(),
        "guards": guards,
        "qualifies": qualifies,
        "routing_state": routing_state,
    }


def validate_score_pins(
    receipts: Sequence[Mapping[str, Any]],
) -> dict[int, dict[str, object]]:
    baseline = raw_window_medians(receipts, 0)
    documents: dict[int, dict[str, object]] = {}
    guard_names = (
        "K_at_least_1_75",
        "RP_at_least_1_5",
        "RD_at_least_2",
        "RW_at_most_1_25",
    )
    for start in (224, 232, 240, 248):
        pins = score_pin(start)
        document, exact = score_document(receipts, start, baseline)
        comparison_maximum = (
            PINNED_R199_K_MAXIMUM_SQUARED
            if start <= 240
            else PINNED_R247_K_MAXIMUM_SQUARED
        )
        observed_delta = exact["K_squared"] - comparison_maximum
        thresholds = mapping(document.get("thresholds"), f"score {start} thresholds")
        observed_guards = [thresholds[name] for name in guard_names]
        exact_fields = (
            "propagations_per_conflict",
            "decisions_per_conflict",
            "wall_us_per_propagation",
            "RP",
            "RD",
            "RW",
            "K_squared",
        )
        if (
            sha256_bytes(canonical_bytes(document))
            != string(pins.get("document_sha256"), f"score {start} document SHA")
            or any(
                str(exact[field]) != string(pins.get(field), f"score {start} {field}")
                for field in exact_fields
            )
            or exact["K"] != pins.get("K")
            or exact["K_float_hex"]
            != string(pins.get("K_float_hex"), f"score {start} K hex")
            or observed_guards != pins.get("guards")
            or exact["qualifies"] is not pins.get("qualifies")
            or exact["routing_state"] != pins.get("routing_state")
            or (exact["K_squared"] > comparison_maximum)
            is not pins.get("new_K_maximum_event")
            or str(observed_delta)
            != string(
                pins.get("K_squared_delta_from_pinned_max"),
                f"score {start} K-squared delta",
            )
        ):
            raise ImplementationDefect(f"score {start}..{start + 7} differs")
        documents[start] = document
    return documents


def validate_natural_r255_pin_invariants() -> dict[str, object]:
    require_natural_r255_pins()
    live = mapping(R255_PINS.get("LIVE"), "R255_PINS.LIVE")
    ack = mapping(R255_PINS.get("ACK"), "R255_PINS.ACK")
    checkpoint = mapping(R255_PINS.get("checkpoint"), "R255_PINS.checkpoint")
    receipt = mapping(R255_PINS.get("receipt255"), "R255_PINS.receipt255")
    event = mapping(R255_PINS.get("event"), "R255_PINS.event")
    score240 = score_pin(240)
    score248 = score_pin(248)
    delta248 = Fraction(
        string(
            score248.get("K_squared_delta_from_pinned_max"),
            "score 248 K-squared delta",
        )
    )
    if (
        R255_PINS.get("recorded_at") != "2026-07-23T06:27:59+02:00"
        or live.get("prefix_bytes") != 401_853
        or live.get("prefix_lines") != 257
        or live.get("receipt_count") != 256
        or ack.get("prefix_bytes") != 164_132
        or ack.get("prefix_lines") != 256
        or ack.get("selector_generation_after_255") != 1_954
        or checkpoint.get("attempt_count_covered") != 256
        or receipt
        != {
            "status": 0,
            "adopted_core": False,
            "result_core_width": 0,
            "observed_selector_generation": 1_953,
            "public_SAT_model": False,
        }
        or Fraction(string(score240.get("K_squared"), "score 240 K-squared"))
        != PINNED_R247_K_MAXIMUM_SQUARED
        or score240.get("K") != PINNED_R247_K_MAXIMUM
        or score240.get("K_float_hex") != PINNED_R247_K_MAXIMUM_HEX
        or score240.get("guards") != [True, True, True, True]
        or score248.get("guards") != [True, True, True, True]
        or Fraction(string(score248.get("K_squared"), "score 248 K-squared"))
        - PINNED_R247_K_MAXIMUM_SQUARED
        != delta248
        or delta248
        != Fraction(
            -4_673_098_143_724_815_220_349_044_428_800,
            7_253_046_045_086_295_641_488_349_286_771,
        )
        or event.get("classification") != "R255_FIXED_FALLBACK_DESCRIPTIVE_ONLY"
        or event.get("trigger") != "FIXED_FALLBACK_SEQUENCE"
        or event.get("terminal_or_SAT_observed") is not False
        or event.get("new_K_maximum_observed") is not False
        or event.get("fixed_fallback_fires") is not True
        or event.get("block_240_247_all_guards_true") is not True
        or event.get("block_248_255_all_guards_true") is not True
        or event.get("adjacent_double_GREEN_branch")
        != "POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY"
        or event.get("productive_compounding_breadcrumb") is not True
        or event.get("same_PID_continues_absent_native_terminal") is not True
        or event.get("next_fixed_fallback_sequence") != NEXT_FIXED_FALLBACK_SEQUENCE
    ):
        raise ImplementationDefect("natural r255 pin invariants differ")
    return {
        "natural_r255_pins_complete": True,
        "classification": event["classification"],
        "sole_sealing_trigger": event["trigger"],
        "adjacent_double_GREEN_branch": event["adjacent_double_GREEN_branch"],
        "same_PID_continues_absent_native_terminal": True,
        "later_appends_ignored": True,
    }


def validate_checkpoint_immutable_identity(
    header: Mapping[str, Any],
) -> dict[str, object]:
    if (
        header.get("schema") != CHECKPOINT_SCHEMA
        or header.get("attempt_id") != CHECKPOINT_ATTEMPT_ID
        or integer(header.get("native_pid"), "checkpoint header native PID")
        != NATIVE_PID
        or header.get("single_native_pid") is not True
        or header.get("same_solver_instance") is not True
        or header.get("selector_order_sha256") != SELECTOR_ORDER_SHA256
    ):
        raise CheckpointError("checkpoint immutable launch identity differs")
    return {
        "schema": CHECKPOINT_SCHEMA,
        "attempt_id": CHECKPOINT_ATTEMPT_ID,
        "native_pid": NATIVE_PID,
        "single_native_pid": True,
        "same_solver_instance": True,
        "selector_order_sha256": SELECTOR_ORDER_SHA256,
    }


def checkpoint_header_from_bounded_source(
    path: Path,
    prefix: bytes,
) -> dict[str, Any]:
    marker = b'"attempts":['
    marker_at = prefix.find(marker)
    if marker_at < 0:
        raise CheckpointError("checkpoint bounded prefix has no attempts array")
    prefix_header = strict_json(
        prefix[:marker_at] + b'"attempts":[]}',
        "checkpoint bounded prefix header",
    )
    prefix_header.pop("attempts")

    suffix = bounded_regular_suffix(
        path,
        CHECKPOINT_IDENTITY_SUFFIX_READ_LIMIT,
        "O1C-0166 checkpoint immutable identity suffix",
        require_0444=True,
    )
    suffix_marker = b'],"controller_observed_peak_rss_bytes":'
    suffix_at = suffix.rfind(suffix_marker)
    if suffix_at < 0:
        raise CheckpointError("checkpoint bounded suffix has no top-level header")
    suffix_header = strict_json(
        b"{" + suffix[suffix_at + 2 :],
        "checkpoint bounded suffix header",
    )
    duplicate_fields = set(prefix_header).intersection(suffix_header)
    if duplicate_fields:
        raise CheckpointError(
            f"checkpoint split header has duplicate field {sorted(duplicate_fields)[0]}"
        )
    header = {**prefix_header, **suffix_header}
    validate_checkpoint_immutable_identity(header)
    return header


def checkpoint_r255_projection_from_prefix(
    payload: bytes,
    checkpoint_header: Mapping[str, Any],
) -> tuple[bytes, tuple[Mapping[str, Any], ...]]:
    marker = b'"attempts":['
    marker_at = payload.find(marker)
    if marker_at < 0:
        raise CheckpointError("checkpoint bounded prefix has no attempts array")
    prefix_header = strict_json(
        payload[:marker_at] + b'"attempts":[]}',
        "checkpoint bounded prefix header",
    )
    if prefix_header.get("attempt_id") != checkpoint_header.get("attempt_id"):
        raise CheckpointError("checkpoint split header attempt identity differs")
    validate_checkpoint_immutable_identity(checkpoint_header)

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise CheckpointError(f"checkpoint attempt: duplicate key {key}")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ValueError(f"non-finite number {value}")

    try:
        text = payload.decode("utf-8")
        cursor = marker_at + len(marker)
        decoder = json.JSONDecoder(
            object_pairs_hook=pairs,
            parse_constant=reject_constant,
        )
        attempts: list[Mapping[str, Any]] = []
        for sequence in range(256):
            value, cursor = decoder.raw_decode(text, cursor)
            if not isinstance(value, Mapping):
                raise CheckpointError(f"checkpoint attempt {sequence}: expected object")
            attempts.append(value)
            if sequence < 255:
                if cursor >= len(text) or text[cursor] != ",":
                    raise CheckpointError(
                        f"checkpoint attempt {sequence}: missing separator"
                    )
                cursor += 1
    except (UnicodeError, ValueError, json.JSONDecodeError) as error:
        raise CheckpointError("checkpoint bounded r255 attempts are invalid") from error

    projection = {
        "schema": CHECKPOINT_SCHEMA,
        "attempt_id": CHECKPOINT_ATTEMPT_ID,
        "native_pid": NATIVE_PID,
        "single_native_pid": True,
        "same_solver_instance": True,
        "active_generation": 0,
        "attempts": attempts,
    }
    projection_payload = canonical_bytes(projection)
    if len(projection_payload) != integer(
        pin("checkpoint", "projection_bytes"), "checkpoint projection bytes"
    ) or sha256_bytes(projection_payload) != string(
        pin("checkpoint", "projection_sha256"), "checkpoint projection SHA"
    ):
        raise CheckpointError("O1C-0166 checkpoint r255 projection differs")
    return projection_payload, tuple(attempts)


def validate_natural_r255_bounded_sources() -> dict[str, object]:
    invariant = validate_natural_r255_pin_invariants()
    live_size = integer(pin("LIVE", "prefix_bytes"), "r255 LIVE bytes")
    live_lines = integer(pin("LIVE", "prefix_lines"), "r255 LIVE lines")
    live_sha = string(pin("LIVE", "prefix_sha256"), "r255 LIVE SHA")
    live_raw = pread_exact(LIVE, live_size, "O1C-0166 LIVE header+r0..255")
    if (
        sha256_bytes(live_raw) != live_sha
        or not live_raw.endswith(b"\n")
        or live_raw.count(b"\n") != live_lines
    ):
        raise CheckpointError("O1C-0166 LIVE header+r0..255 differs")
    lines = tuple(live_raw.splitlines(keepends=True))
    if len(lines) != 257:
        raise CheckpointError("O1C-0166 LIVE r255 framing differs")
    header = strict_json(lines[0], "O1C-0166 LIVE header")
    receipts = tuple(
        strict_json(line, f"O1C-0166 receipt {sequence}")
        for sequence, line in enumerate(lines[1:])
    )
    if (
        header.get("schema") != LIVE_HEADER_SCHEMA
        or integer(header.get("native_pid"), "LIVE header native PID") != NATIVE_PID
        or integer(header.get("query_limit"), "LIVE header query limit") != 512
        or len(receipts) != integer(pin("LIVE", "receipt_count"), "receipt count")
    ):
        raise CheckpointError("O1C-0166 LIVE r255 header or receipt count differs")
    for sequence, receipt in enumerate(receipts):
        expected_previous: int | None = sequence - 1 if sequence else None
        if (
            receipt.get("schema") != LIVE_RECEIPT_SCHEMA
            or integer(receipt.get("command_sequence"), f"receipt {sequence} sequence")
            != sequence
            or receipt.get("previous_receipt_sequence") != expected_previous
            or integer(receipt.get("native_pid"), f"receipt {sequence} native PID")
            != NATIVE_PID
            or receipt.get("status") != 0
            or receipt.get("adopted_core") is not False
            or receipt.get("result_core_width") != 0
            or receipt.get("key_model_hex") is not None
        ):
            raise CheckpointError(f"O1C-0166 receipt {sequence} differs")
    receipt_lines = lines[1:]
    for start in (224, 232, 240, 248):
        block = b"".join(receipt_lines[start : start + 8])
        expected_bytes = integer(
            pin("LIVE", f"block_{start}_{start + 7}_bytes"),
            f"block {start} bytes",
        )
        expected_sha = string(
            pin("LIVE", f"block_{start}_{start + 7}_sha256"),
            f"block {start} SHA",
        )
        if len(block) != expected_bytes or sha256_bytes(block) != expected_sha:
            raise CheckpointError(f"block {start}..{start + 7} differs")

    ack_size = integer(pin("ACK", "prefix_bytes"), "r255 ACK bytes")
    ack_lines = integer(pin("ACK", "prefix_lines"), "r255 ACK lines")
    ack_sha = string(pin("ACK", "prefix_sha256"), "r255 ACK SHA")
    ack_raw = pread_exact(ACKS, ack_size, "O1C-0166 ACK0..255")
    if (
        sha256_bytes(ack_raw) != ack_sha
        or not ack_raw.endswith(b"\n")
        or ack_raw.count(b"\n") != ack_lines
    ):
        raise CheckpointError("O1C-0166 ACK0..255 differs")
    ack_objects = tuple(
        strict_json(line, f"O1C-0166 ACK {sequence}")
        for sequence, line in enumerate(ack_raw.splitlines(keepends=True))
    )
    if len(ack_objects) != 256:
        raise CheckpointError("O1C-0166 ACK r255 framing differs")
    for sequence, (ack, receipt) in enumerate(zip(ack_objects, receipts, strict=True)):
        controller = mapping(ack.get("controller_ack"), f"ACK {sequence} controller")
        observed_generation = integer(
            receipt.get("observed_selector_generation"),
            f"receipt {sequence} selector generation",
        )
        ack_generation = integer(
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
            or ack_generation != observed_generation + 1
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
            != ack_generation
            or controller.get("selector_order_sha256") != SELECTOR_ORDER_SHA256
        ):
            raise CheckpointError(f"O1C-0166 ACK {sequence} differs")
    if ack_objects[-1].get("recorded_at") != R255_PINS.get("recorded_at") or integer(
        ack_objects[-1].get("selector_generation"), "ACK255 selector generation"
    ) != integer(
        pin("ACK", "selector_generation_after_255"),
        "pinned ACK255 selector generation",
    ):
        raise CheckpointError("O1C-0166 ACK255 boundary differs")

    expected_receipt = mapping(R255_PINS.get("receipt255"), "R255_PINS.receipt255")
    receipt255 = receipts[-1]
    if (
        receipt255.get("status") != expected_receipt.get("status")
        or receipt255.get("adopted_core") != expected_receipt.get("adopted_core")
        or receipt255.get("result_core_width")
        != expected_receipt.get("result_core_width")
        or receipt255.get("observed_selector_generation")
        != expected_receipt.get("observed_selector_generation")
        or (receipt255.get("key_model_hex") is not None)
        is not expected_receipt.get("public_SAT_model")
    ):
        raise CheckpointError("O1C-0166 receipt255 boundary differs")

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

    checkpoint_prefix = bounded_regular_prefix(
        CHECKPOINT,
        CHECKPOINT_R255_PREFIX_READ_LIMIT,
        "O1C-0166 checkpoint r255 prefix",
        require_0444=True,
    )
    checkpoint_header = checkpoint_header_from_bounded_source(
        CHECKPOINT,
        checkpoint_prefix,
    )
    projection_payload, attempts = checkpoint_r255_projection_from_prefix(
        checkpoint_prefix,
        checkpoint_header,
    )
    for sequence, (attempt_value, ack, receipt_line) in enumerate(
        zip(attempts, ack_objects, receipt_lines, strict=True)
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
            raise CheckpointError(f"checkpoint attempt {sequence} differs")

    score_documents = validate_score_pins(receipts)
    return {
        **invariant,
        "bounded_validation": "PASS",
        "LIVE_prefix": {
            "bytes": len(live_raw),
            "lines": len(lines),
            "sha256": sha256_bytes(live_raw),
        },
        "ACK_prefix": {
            "bytes": len(ack_raw),
            "lines": len(ack_objects),
            "sha256": sha256_bytes(ack_raw),
        },
        "checkpoint_projection": {
            "bytes": len(projection_payload),
            "attempts": len(attempts),
            "sha256": sha256_bytes(projection_payload),
        },
        "score_document_sha256": {
            str(start): sha256_bytes(canonical_bytes(document))
            for start, document in score_documents.items()
        },
        "score_documents": {
            f"block_{start}_{start + 7}": document
            for start, document in score_documents.items()
        },
        "native_pid": NATIVE_PID,
        "controller_pid": CONTROLLER_PID,
        "PID_manifest_sha256": PID_MANIFEST_SHA256,
        "receipt255": dict(expected_receipt),
        "r255_observed_selector_generation": receipt255["observed_selector_generation"],
        "ACK255_selector_generation": ack_objects[-1]["selector_generation"],
        "reads": {
            "bounded_preads": [
                {"path": str(LIVE.relative_to(ROOT)), "bytes": live_size, "offset": 0},
                {"path": str(ACKS.relative_to(ROOT)), "bytes": ack_size, "offset": 0},
            ],
            "checkpoint": {
                "read_only_prefix_cap_bytes": CHECKPOINT_R255_PREFIX_READ_LIMIT,
                "bytes_actually_read": len(checkpoint_prefix),
                "attempts_parsed": 256,
                "later_attempts_or_malformed_tail_parsed": False,
                "immutable_identity_suffix_read_cap_bytes": (
                    CHECKPOINT_IDENTITY_SUFFIX_READ_LIMIT
                ),
                "immutable_identity_fields_validated": [
                    "schema",
                    "attempt_id",
                    "native_pid",
                    "single_native_pid",
                    "same_solver_instance",
                    "selector_order_sha256",
                ],
                "dynamic_current_header_fields_projected": False,
            },
            "PID": "read-only pinned regular-file validation",
            "process_inspections_or_signals": 0,
        },
    }


def pread_contract_document() -> dict[str, object]:
    parent_live_size = future_parent_pin("LIVE_prefix_bytes")
    parent_ack_size = future_parent_pin("ACK_prefix_bytes")
    current_live_size = pin("LIVE", "prefix_bytes")
    current_ack_size = pin("ACK", "prefix_bytes")
    if isinstance(parent_live_size, int) and isinstance(parent_ack_size, int):
        parent_layer_bytes: object = parent_live_size + parent_ack_size
        parent_full_live_bytes: object = (
            PROVISIONAL_ANCESTOR_LIVE_PREAD_BYTES + parent_live_size
        )
        parent_full_ack_bytes: object = (
            PROVISIONAL_ANCESTOR_ACK_PREAD_BYTES + parent_ack_size
        )
        parent_full_bytes: object = (
            PROVISIONAL_ANCESTOR_TOTAL_PREAD_BYTES + parent_live_size + parent_ack_size
        )
    else:
        parent_layer_bytes = UNSEALABLE
        parent_full_live_bytes = UNSEALABLE
        parent_full_ack_bytes = UNSEALABLE
        parent_full_bytes = UNSEALABLE
    if isinstance(current_live_size, int) and isinstance(current_ack_size, int):
        current_layer_bytes: object = current_live_size + current_ack_size
    else:
        current_layer_bytes = UNSEALABLE
    if (
        isinstance(parent_full_live_bytes, int)
        and isinstance(parent_full_ack_bytes, int)
        and isinstance(current_live_size, int)
        and isinstance(current_ack_size, int)
    ):
        full_live_bytes: object = parent_full_live_bytes + current_live_size
        full_ack_bytes: object = parent_full_ack_bytes + current_ack_size
        full_bytes: object = full_live_bytes + full_ack_bytes
    else:
        full_live_bytes = UNSEALABLE
        full_ack_bytes = UNSEALABLE
        full_bytes = UNSEALABLE
    return {
        "provisional_O1C0187_ancestor_regeneration": {
            "calls": PROVISIONAL_ANCESTOR_PREAD_CALLS,
            "LIVE": {"calls": 3, "bytes": PROVISIONAL_ANCESTOR_LIVE_PREAD_BYTES},
            "ACK": {"calls": 3, "bytes": PROVISIONAL_ANCESTOR_ACK_PREAD_BYTES},
            "combined_bytes": PROVISIONAL_ANCESTOR_TOTAL_PREAD_BYTES,
            "exact_calls": [
                {"kind": kind, "bytes": size, "offset": offset}
                for kind, size, offset in PROVISIONAL_ANCESTOR_PREAD_FIXTURE
            ],
        },
        "future_O1C0188_parent_layer": {
            "calls": 2,
            "LIVE": {"calls": 1, "bytes": parent_live_size},
            "ACK": {"calls": 1, "bytes": parent_ack_size},
            "combined_bytes": parent_layer_bytes,
        },
        "future_O1C0188_parent_full_regeneration": {
            "calls": 8,
            "LIVE": {"calls": 4, "bytes": parent_full_live_bytes},
            "ACK": {"calls": 4, "bytes": parent_full_ack_bytes},
            "combined_bytes": parent_full_bytes,
        },
        "current_O1C0189_layer": {
            "calls": 2,
            "LIVE": {"calls": 1, "bytes": current_live_size},
            "ACK": {"calls": 1, "bytes": current_ack_size},
            "combined_bytes": current_layer_bytes,
        },
        "full_O1C0189_regeneration": {
            "calls": 10,
            "LIVE": {"calls": 5, "bytes": full_live_bytes},
            "ACK": {"calls": 5, "bytes": full_ack_bytes},
            "combined_bytes": full_bytes,
        },
    }


def expected_full_pread_calls() -> tuple[tuple[Path, int, int], ...]:
    require_future_parent_o1c0188_pins()
    require_natural_r255_pins()
    parent_live_size = future_parent_pin("LIVE_prefix_bytes")
    parent_ack_size = future_parent_pin("ACK_prefix_bytes")
    current_live_size = pin("LIVE", "prefix_bytes")
    current_ack_size = pin("ACK", "prefix_bytes")
    if not (
        isinstance(parent_live_size, int)
        and isinstance(parent_ack_size, int)
        and isinstance(current_live_size, int)
        and isinstance(current_ack_size, int)
    ):
        raise UnsealablePlaceholder("parent or r255 pread sizes are not integers")
    paths = {"LIVE": LIVE.resolve(), "ACK": ACKS.resolve()}
    ancestor = tuple(
        (paths[kind], size, offset)
        for kind, size, offset in PROVISIONAL_ANCESTOR_PREAD_FIXTURE
    )
    return (
        *ancestor,
        (LIVE.resolve(), parent_live_size, 0),
        (ACKS.resolve(), parent_ack_size, 0),
        (LIVE.resolve(), current_live_size, 0),
        (ACKS.resolve(), current_ack_size, 0),
    )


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
        raise CheckpointError(
            "parent git object validation failed to execute"
        ) from error
    if completed.returncode != 0 or completed.stderr:
        raise CheckpointError("parent git object validation failed")
    output = completed.stdout
    cursor = 0
    result: dict[str, tuple[str, bytes]] = {}
    for expected_oid in oids:
        line_end = output.find(b"\n", cursor)
        if line_end < 0:
            raise CheckpointError("parent git batch header is truncated")
        header = output[cursor:line_end].split()
        cursor = line_end + 1
        if len(header) != 3:
            raise CheckpointError("parent git object is missing or malformed")
        observed_oid, kind, size_raw = header
        try:
            size = int(size_raw)
            observed = observed_oid.decode("ascii")
            kind_text = kind.decode("ascii")
        except (UnicodeError, ValueError) as error:
            raise CheckpointError("parent git batch header is invalid") from error
        end = cursor + size
        if end >= len(output) or output[end : end + 1] != b"\n":
            raise CheckpointError("parent git object payload is truncated")
        payload = output[cursor:end]
        cursor = end + 1
        if (
            observed != expected_oid
            or git_object_oid(kind_text, payload) != expected_oid
            or expected_oid in result
        ):
            raise CheckpointError("parent git object identity differs")
        result[expected_oid] = (kind_text, payload)
    if cursor != len(output):
        raise CheckpointError("parent git batch has trailing output")
    return result


def parse_commit(payload: bytes, label: str) -> tuple[str, tuple[str, ...]]:
    header = payload.split(b"\n\n", 1)[0].splitlines()
    trees = [line[5:].decode("ascii") for line in header if line.startswith(b"tree ")]
    parents = tuple(
        line[7:].decode("ascii") for line in header if line.startswith(b"parent ")
    )
    if len(trees) != 1:
        raise CheckpointError(f"{label}: commit tree header differs")
    return trees[0], parents


def parse_tree(payload: bytes, label: str) -> dict[str, tuple[str, str]]:
    cursor = 0
    result: dict[str, tuple[str, str]] = {}
    while cursor < len(payload):
        space = payload.find(b" ", cursor)
        nul = payload.find(b"\0", space + 1)
        if space < 0 or nul < 0 or nul + 21 > len(payload):
            raise CheckpointError(f"{label}: malformed tree")
        try:
            mode = payload[cursor:space].decode("ascii")
            name = payload[space + 1 : nul].decode("utf-8")
        except UnicodeError as error:
            raise CheckpointError(f"{label}: invalid tree entry") from error
        oid = payload[nul + 1 : nul + 21].hex()
        if name in result:
            raise CheckpointError(f"{label}: duplicate tree entry")
        result[name] = (mode, oid)
        cursor = nul + 21
    return result


def validate_provisional_ancestor_git_identity(
    capsule_payload: bytes, generator_payload: bytes
) -> dict[str, object]:
    requested = (
        *O1C0187_ANCESTRY,
        O1C0187_ROOT_TREE,
        O1C0187_SCRATCH_TREE,
        O1C0187_CAPSULE_TREE,
        O1C0187_CAPSULE_GIT_BLOB,
        O1C0187_GENERATOR_GIT_BLOB,
    )
    objects = read_git_objects(requested)
    expected_commit_links = {
        O1C0187_SOURCE_COMMIT: (
            O1C0187_ROOT_TREE,
            (O1C0186_SOURCE_COMMIT,),
        ),
        O1C0186_SOURCE_COMMIT: (
            "fa14478733212704c8bd55873f6367db0d9acb49",
            (O1C0185_SOURCE_COMMIT,),
        ),
        O1C0185_SOURCE_COMMIT: (
            "0787d3cd1c7e50e7d6600f9cfe342526fcb53ece",
            (O1C0185_DIRECT_PARENT_COMMIT,),
        ),
        O1C0185_DIRECT_PARENT_COMMIT: (
            "5d40176a9f9dbd392373229d3ee350fbdc046606",
            (O1C0185_BRIDGE_PARENT_COMMIT,),
        ),
        O1C0185_BRIDGE_PARENT_COMMIT: (
            "b3e68c590d60018f3c8ced4f281006303aff72ce",
            (O1C0183_SOURCE_COMMIT,),
        ),
    }
    for oid, expected in expected_commit_links.items():
        kind, payload = objects[oid]
        if kind != "commit" or parse_commit(payload, oid) != expected:
            raise CheckpointError("O1C-0187 pinned ancestry differs")
    if objects[O1C0183_SOURCE_COMMIT][0] != "commit":
        raise CheckpointError("O1C-0183 ancestry anchor is not a commit")
    root_kind, root_payload = objects[O1C0187_ROOT_TREE]
    scratch_kind, scratch_payload = objects[O1C0187_SCRATCH_TREE]
    capsule_tree_kind, capsule_tree_payload = objects[O1C0187_CAPSULE_TREE]
    if (
        root_kind != "tree"
        or scratch_kind != "tree"
        or capsule_tree_kind != "tree"
        or parse_tree(root_payload, "O1C-0187 root tree").get("scratch")
        != ("40000", O1C0187_SCRATCH_TREE)
        or parse_tree(scratch_payload, "O1C-0187 scratch tree").get(
            "o1c0187_o1c0166_seq223_fallback"
        )
        != ("40000", O1C0187_CAPSULE_TREE)
    ):
        raise CheckpointError("O1C-0187 pinned tree path differs")
    capsule_entries = parse_tree(capsule_tree_payload, "O1C-0187 capsule tree")
    if (
        capsule_entries.get(O1C0187_CAPSULE.name)
        != ("100644", O1C0187_CAPSULE_GIT_BLOB)
        or capsule_entries.get(O1C0187_GENERATOR.name)
        != ("100644", O1C0187_GENERATOR_GIT_BLOB)
        or objects[O1C0187_CAPSULE_GIT_BLOB] != ("blob", capsule_payload)
        or objects[O1C0187_GENERATOR_GIT_BLOB] != ("blob", generator_payload)
        or git_blob_oid(capsule_payload) != O1C0187_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0187_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0187 committed blob identity differs")
    return {
        "source_commit": O1C0187_SOURCE_COMMIT,
        "ancestry_path_to_O1C0183_inclusive": list(O1C0187_ANCESTRY),
        "root_tree": O1C0187_ROOT_TREE,
        "scratch_tree": O1C0187_SCRATCH_TREE,
        "capsule_directory_tree": O1C0187_CAPSULE_TREE,
        "capsule_git_blob_oid": O1C0187_CAPSULE_GIT_BLOB,
        "generator_git_blob_oid": O1C0187_GENERATOR_GIT_BLOB,
    }


def validate_provisional_ancestor_artifacts() -> tuple[
    Mapping[str, Any], bytes, bytes, dict[str, object]
]:
    capsule_payload = pinned_bytes(
        O1C0187_CAPSULE,
        O1C0187_CAPSULE_SHA256,
        "O1C-0187 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0187_GENERATOR,
        O1C0187_GENERATOR_SHA256,
        "O1C-0187 generator",
        require_0444=False,
    )
    identity = validate_provisional_ancestor_git_identity(
        capsule_payload, generator_payload
    )
    capsule = strict_json(capsule_payload, "O1C-0187 capsule")
    source = mapping(capsule.get("source"), "O1C-0187 source")
    prefix = mapping(source.get("prefix"), "O1C-0187 prefix")
    generator = mapping(capsule.get("generator"), "O1C-0187 generator")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0187 policy")
    trajectory = mapping(capsule.get("trajectory"), "O1C-0187 trajectory")
    resources = mapping(capsule.get("timing_and_resources"), "O1C-0187 resources")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0187 claims")
    if (
        capsule.get("schema") != "o1c0187-o1c0166-seq223-fallback-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0187"
        or capsule.get("classification") != "IMMUTABLE_ZERO_SCIENCE_R223_FIXED_FALLBACK"
        or prefix
        != {
            "bytes": PROVISIONAL_ANCESTOR_PREFIX_BYTES,
            "line_count": PROVISIONAL_ANCESTOR_PREFIX_LINES,
            "sha256": PROVISIONAL_ANCESTOR_PREFIX_SHA256,
        }
        or generator.get("sha256") != O1C0187_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != FIXED_FALLBACK_SEQUENCE
        or trajectory.get("pinned_K_maximum_at_r199_retained")
        != PROVISIONAL_ANCESTOR_CURRENT_K_MAXIMUM
        or resources.get("full_regeneration_pread_calls")
        != PROVISIONAL_ANCESTOR_PREAD_CALLS
        or resources.get("full_regeneration_combined_pread_bytes")
        != PROVISIONAL_ANCESTOR_TOTAL_PREAD_BYTES
        or claims.get("unique_ACK_sequences_covered")
        != PROVISIONAL_ANCESTOR_UNIQUE_ACK_COVERAGE
        or claims.get("full_regeneration_ACK_validation_occurrences")
        != PROVISIONAL_ANCESTOR_ACK_VALIDATION_OCCURRENCES
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0187 pinned offline contract differs")
    return capsule, capsule_payload, generator_payload, identity


def validate_o1c0188_git_identity(
    capsule_payload: bytes, generator_payload: bytes
) -> dict[str, object]:
    requested = (
        *O1C0188_ANCESTRY,
        O1C0188_ROOT_TREE,
        O1C0188_SCRATCH_TREE,
        O1C0188_CAPSULE_TREE,
        O1C0188_CAPSULE_GIT_BLOB,
        O1C0188_GENERATOR_GIT_BLOB,
    )
    objects = read_git_objects(requested)
    expected_commit_links = {
        O1C0188_SOURCE_COMMIT: (
            O1C0188_ROOT_TREE,
            (O1C0188_DIRECT_PARENT_COMMIT,),
        ),
        O1C0188_DIRECT_PARENT_COMMIT: (
            O1C0188_DIRECT_PARENT_TREE,
            (O1C0187_SOURCE_COMMIT,),
        ),
        O1C0187_SOURCE_COMMIT: (
            O1C0187_ROOT_TREE,
            (O1C0186_SOURCE_COMMIT,),
        ),
        O1C0186_SOURCE_COMMIT: (
            "fa14478733212704c8bd55873f6367db0d9acb49",
            (O1C0185_SOURCE_COMMIT,),
        ),
        O1C0185_SOURCE_COMMIT: (
            "0787d3cd1c7e50e7d6600f9cfe342526fcb53ece",
            (O1C0185_DIRECT_PARENT_COMMIT,),
        ),
        O1C0185_DIRECT_PARENT_COMMIT: (
            "5d40176a9f9dbd392373229d3ee350fbdc046606",
            (O1C0185_BRIDGE_PARENT_COMMIT,),
        ),
        O1C0185_BRIDGE_PARENT_COMMIT: (
            "b3e68c590d60018f3c8ced4f281006303aff72ce",
            (O1C0183_SOURCE_COMMIT,),
        ),
    }
    for oid, expected in expected_commit_links.items():
        kind, payload = objects[oid]
        if kind != "commit" or parse_commit(payload, oid) != expected:
            raise CheckpointError("O1C-0188 pinned ancestry differs")
    if objects[O1C0183_SOURCE_COMMIT][0] != "commit":
        raise CheckpointError("O1C-0183 ancestry anchor is not a commit")

    root_kind, root_payload = objects[O1C0188_ROOT_TREE]
    scratch_kind, scratch_payload = objects[O1C0188_SCRATCH_TREE]
    capsule_tree_kind, capsule_tree_payload = objects[O1C0188_CAPSULE_TREE]
    if (
        root_kind != "tree"
        or scratch_kind != "tree"
        or capsule_tree_kind != "tree"
        or parse_tree(root_payload, "O1C-0188 root tree").get("scratch")
        != ("40000", O1C0188_SCRATCH_TREE)
        or parse_tree(scratch_payload, "O1C-0188 scratch tree").get(
            "o1c0188_o1c0166_seq247_kmax"
        )
        != ("40000", O1C0188_CAPSULE_TREE)
    ):
        raise CheckpointError("O1C-0188 pinned tree path differs")
    entries = parse_tree(capsule_tree_payload, "O1C-0188 capsule tree")
    capsule_object = objects[O1C0188_CAPSULE_GIT_BLOB]
    generator_object = objects[O1C0188_GENERATOR_GIT_BLOB]
    if (
        entries.get(O1C0188_CAPSULE.name) != ("100644", O1C0188_CAPSULE_GIT_BLOB)
        or entries.get(O1C0188_GENERATOR.name) != ("100644", O1C0188_GENERATOR_GIT_BLOB)
        or capsule_object != ("blob", capsule_payload)
        or generator_object != ("blob", generator_payload)
        or len(capsule_object[1]) != O1C0188_CAPSULE_BYTES
        or len(generator_object[1]) != O1C0188_GENERATOR_BYTES
        or git_blob_oid(capsule_payload) != O1C0188_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0188_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0188 committed blob identity differs")
    return {
        "source_commit": O1C0188_SOURCE_COMMIT,
        "direct_parent_commit": O1C0188_DIRECT_PARENT_COMMIT,
        "ancestry_path_to_O1C0183_inclusive": list(O1C0188_ANCESTRY),
        "root_tree": O1C0188_ROOT_TREE,
        "scratch_tree": O1C0188_SCRATCH_TREE,
        "capsule_directory_tree": O1C0188_CAPSULE_TREE,
        "capsule_git_blob_oid": O1C0188_CAPSULE_GIT_BLOB,
        "generator_git_blob_oid": O1C0188_GENERATOR_GIT_BLOB,
        "capsule_git_mode": "100644",
        "generator_git_mode": "100644",
        "capsule_blob_bytes": O1C0188_CAPSULE_BYTES,
        "generator_blob_bytes": O1C0188_GENERATOR_BYTES,
    }


def validate_o1c0188_artifacts() -> tuple[
    Mapping[str, Any], bytes, bytes, dict[str, object]
]:
    capsule_payload = pinned_bytes(
        O1C0188_CAPSULE,
        O1C0188_CAPSULE_SHA256,
        "O1C-0188 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0188_GENERATOR,
        O1C0188_GENERATOR_SHA256,
        "O1C-0188 generator",
        require_0444=False,
    )
    if (
        len(capsule_payload) != O1C0188_CAPSULE_BYTES
        or len(generator_payload) != O1C0188_GENERATOR_BYTES
    ):
        raise CheckpointError("O1C-0188 local artifact size differs")
    identity = validate_o1c0188_git_identity(capsule_payload, generator_payload)
    capsule = strict_json(capsule_payload, "O1C-0188 capsule")
    source = mapping(capsule.get("source"), "O1C-0188 source")
    prefix = mapping(source.get("prefix"), "O1C-0188 prefix")
    generator = mapping(capsule.get("generator"), "O1C-0188 generator")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0188 policy")
    trajectory = mapping(capsule.get("trajectory"), "O1C-0188 trajectory")
    resources = mapping(capsule.get("timing_and_resources"), "O1C-0188 resources")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0188 claims")
    if (
        capsule.get("schema") != "o1c0188-o1c0166-seq247-kmax-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0188"
        or capsule.get("classification")
        != "IMMUTABLE_ZERO_SCIENCE_R247_PREDEFINED_NEW_K_MAXIMUM_EVENT"
        or prefix
        != {
            "bytes": O1C0188_LIVE_PREFIX_BYTES,
            "line_count": 249,
            "sha256": "ed7a625ce15e62fab86f308d1134044fa87a644a303d63ec09453ff752355013",
        }
        or capsule.get("ACK_prefix_sha256")
        != "eb9c676f8b260acc79bec3db9f4d0466e7296ab4278224d1c5dd6a0b133fcc1b"
        or generator.get("sha256") != O1C0188_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != FIXED_FALLBACK_SEQUENCE
        or trajectory.get("new_K_maximum_at_r247") != PINNED_R247_K_MAXIMUM
        or trajectory.get("new_K_maximum_float_hex") != PINNED_R247_K_MAXIMUM_HEX
        or resources.get("full_regeneration_pread_calls") != O1C0188_FULL_PREAD_CALLS
        or resources.get("full_regeneration_LIVE_bytes")
        != O1C0188_FULL_LIVE_PREAD_BYTES
        or resources.get("full_regeneration_ACK_bytes") != O1C0188_FULL_ACK_PREAD_BYTES
        or resources.get("full_regeneration_combined_pread_bytes")
        != O1C0188_FULL_PREAD_BYTES
        or claims.get("unique_ACK_sequences_covered") != 248
        or claims.get("full_regeneration_ACK_validation_occurrences")
        != O1C0188_FULL_ACK_VALIDATION_OCCURRENCES
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0188 pinned capsule contract differs")
    return capsule, capsule_payload, generator_payload, identity


_O1C0188_PARENT: Any | None = None


def load_o1c0188() -> tuple[Mapping[str, Any], Any, dict[str, object]]:
    global _O1C0188_PARENT
    capsule, capsule_payload, generator_payload, identity = validate_o1c0188_artifacts()
    if _O1C0188_PARENT is None:
        name = "_o1c0188_pinned_1b667939"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0188_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0188_GENERATOR), "exec"),
                module.__dict__,
            )
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _O1C0188_PARENT = module
    try:
        regenerated = _O1C0188_PARENT.result_bytes(_O1C0188_PARENT.build_capsule())
    except _O1C0188_PARENT.CheckpointError as error:
        raise CheckpointError(f"O1C-0188 regeneration failed: {error}") from error
    if regenerated != capsule_payload:
        raise CheckpointError("O1C-0188 capsule does not regenerate exactly")
    return capsule, _O1C0188_PARENT, identity


def build_capsule() -> dict[str, object]:
    require_future_parent_o1c0188_pins()
    require_natural_r255_pins()
    parent_capsule, _, parent_identity = load_o1c0188()
    natural = validate_natural_r255_bounded_sources()
    score_documents = mapping(
        natural.get("score_documents"), "natural r255 score documents"
    )
    score240 = mapping(score_documents.get("block_240_247"), "block 240..247")
    score248 = mapping(score_documents.get("block_248_255"), "block 248..255")
    relative240 = mapping(score240.get("relative"), "block 240 relative")
    relative248 = mapping(score248.get("relative"), "block 248 relative")
    event = mapping(R255_PINS.get("event"), "R255_PINS.event")
    if (
        event.get("classification") != "R255_FIXED_FALLBACK_DESCRIPTIVE_ONLY"
        or event.get("trigger") != "FIXED_FALLBACK_SEQUENCE"
        or event.get("terminal_or_SAT_observed") is not False
        or event.get("new_K_maximum_observed") is not False
        or event.get("fixed_fallback_fires") is not True
        or event.get("adjacent_double_GREEN_branch")
        != "POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY"
        or event.get("productive_compounding_breadcrumb") is not True
        or event.get("same_PID_continues_absent_native_terminal") is not True
        or score240.get("qualifies") is not True
        or score248.get("qualifies") is not True
        or score240.get("routing_state") != "GREEN"
        or score248.get("routing_state") != "GREEN"
        or relative240.get("K") != PINNED_R247_K_MAXIMUM
        or relative248.get("K") != score_pin(248).get("K")
        or Fraction(
            string(
                mapping(relative248.get("K_squared"), "block 248 K-squared").get(
                    "fraction"
                ),
                "block 248 K-squared fraction",
            )
        )
        >= PINNED_R247_K_MAXIMUM_SQUARED
    ):
        raise ImplementationDefect("natural r255 event classification differs")

    parent_trajectory = mapping(parent_capsule.get("trajectory"), "O1C-0188 trajectory")
    parent_k = parent_trajectory.get("disjoint_K_through_r247")
    if (
        not isinstance(parent_k, list)
        or len(parent_k) != 30
        or parent_k[-1] != PINNED_R247_K_MAXIMUM
        or parent_trajectory.get("new_K_maximum_at_r247") != PINNED_R247_K_MAXIMUM
    ):
        raise ImplementationDefect("O1C-0188 retained K trajectory differs")

    contract = pread_contract_document()
    full_contract = mapping(
        contract.get("full_O1C0189_regeneration"), "full O1C-0189 pread contract"
    )
    full_live = mapping(full_contract.get("LIVE"), "full O1C-0189 LIVE contract")
    full_ack = mapping(full_contract.get("ACK"), "full O1C-0189 ACK contract")
    if (
        full_contract.get("calls") != 10
        or full_live != {"calls": 5, "bytes": 1_758_463}
        or full_ack != {"calls": 5, "bytes": 717_940}
        or full_contract.get("combined_bytes") != 2_476_403
    ):
        raise ImplementationDefect("full O1C-0189 read accounting differs")
    calls = [
        {
            "ordinal": ordinal,
            "stream": "LIVE" if path == LIVE.resolve() else "ACK",
            "bytes": size,
            "offset": offset,
        }
        for ordinal, (path, size, offset) in enumerate(
            expected_full_pread_calls(), start=1
        )
    ]
    live = mapping(R255_PINS.get("LIVE"), "R255_PINS.LIVE")
    ack = mapping(R255_PINS.get("ACK"), "R255_PINS.ACK")
    checkpoint = mapping(R255_PINS.get("checkpoint"), "R255_PINS.checkpoint")
    delta248 = Fraction(
        string(
            score_pin(248).get("K_squared_delta_from_pinned_max"),
            "block 248 K-squared delta",
        )
    )
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": string(R255_PINS.get("recorded_at"), "recorded_at"),
        "classification": "IMMUTABLE_ZERO_SCIENCE_R255_FIXED_FALLBACK",
        "classification_events": [
            {
                "receipt_horizon": FIXED_FALLBACK_SEQUENCE,
                "trigger": "FIXED_FALLBACK_SEQUENCE",
                "sole_sealing_trigger": True,
                "terminal_or_SAT_coevent": False,
                "new_K_maximum_coevent": False,
            },
            {
                "receipt_horizon": FIXED_FALLBACK_SEQUENCE,
                "blocks": ["240..247", "248..255"],
                "classification": ("POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY"),
                "descriptive_only": True,
                "sealing_trigger": False,
                "stop_switch_or_recovery_authorized": False,
            },
        ],
        "pinned_O1C0188": {
            **parent_identity,
            "capsule_path": str(O1C0188_CAPSULE.relative_to(ROOT)),
            "generator_path": str(O1C0188_GENERATOR.relative_to(ROOT)),
            "capsule_sha256": O1C0188_CAPSULE_SHA256,
            "generator_sha256": O1C0188_GENERATOR_SHA256,
            "capsule_bytes": O1C0188_CAPSULE_BYTES,
            "generator_bytes": O1C0188_GENERATOR_BYTES,
            "exact_regeneration": True,
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": {
                "nested_parent_regeneration": (
                    "committed O1C-0188 exact regeneration performs eight "
                    "bounded LIVE/ACK preads from offset zero"
                ),
                "current_O1C0189_layer": (
                    "one exact bounded LIVE pread and one exact bounded ACK "
                    "pread from offset zero"
                ),
                "full_O1C0189_regeneration": (
                    "ten LIVE/ACK preads from offset zero; five per stream"
                ),
                "checkpoint_projection": (
                    "fixed 465000-byte read cap; exactly attempts 0..255 "
                    "decoded; later attempts excluded; a bounded suffix validates "
                    "only immutable launch identity"
                ),
            },
            "ordered_full_pread_fixture": calls,
            "pread_accounting": contract,
            "prefix": {
                "bytes": live["prefix_bytes"],
                "line_count": live["prefix_lines"],
                "sha256": live["prefix_sha256"],
            },
            "nested_parent_prefix": {
                "bytes": O1C0188_LIVE_PREFIX_BYTES,
                "line_count": 249,
                "sha256": (
                    "ed7a625ce15e62fab86f308d1134044fa87a644a303d63ec09453ff752355013"
                ),
            },
            "blocks": {
                f"{start}..{start + 7}": {
                    "bytes": live[f"block_{start}_{start + 7}_bytes"],
                    "sha256": live[f"block_{start}_{start + 7}_sha256"],
                }
                for start in (224, 232, 240, 248)
            },
        },
        "receipt_and_process_provenance": {
            "native_pid": NATIVE_PID,
            "controller_pid": CONTROLLER_PID,
            "PID_manifest_sha256": PID_MANIFEST_SHA256,
            "receipt255": natural["receipt255"],
            "ACK255_selector_generation": natural["ACK255_selector_generation"],
            "ACK_prefix": natural["ACK_prefix"],
            "checkpoint_projection": natural["checkpoint_projection"],
            "checkpoint_projection_semantics": (
                "bounded exact attempts0..255 projection; later attempts and "
                "dynamic current header state are outside the frozen projection; "
                "active_generation=0 is derived from the no-adoption r255 boundary"
            ),
            "access_mode": (
                "read-only bounded validation; no process inspection, "
                "writes, commands, or signals"
            ),
        },
        "receipt_boundary": {
            "validated_status0_receipts": 256,
            "last_command_sequence": FIXED_FALLBACK_SEQUENCE,
            "contiguous": True,
            "terminal_or_SAT_at_or_before_sequence255": False,
            "core_or_recovery_at_or_before_sequence255": False,
        },
        "windows": dict(score_documents),
        "trajectory": {
            "disjoint_K_through_r255": [
                *parent_k,
                relative248["K"],
            ],
            "pinned_K_maximum_at_r247_retained": PINNED_R247_K_MAXIMUM,
            "pinned_K_maximum_float_hex": PINNED_R247_K_MAXIMUM_HEX,
            "pinned_K_maximum_squared": fraction_document(
                PINNED_R247_K_MAXIMUM_SQUARED
            ),
            "block_248_255_K": relative248["K"],
            "block_248_255_K_float_hex": relative248["K_float_hex"],
            "block_248_255_K_squared": relative248["K_squared"],
            "block_248_255_K_squared_delta_from_r247_maximum": fraction_document(
                delta248
            ),
            "new_K_maximum_at_r255": False,
        },
        "productive_compounding_breadcrumb": {
            "policy": R255_ADJACENT_DOUBLE_GREEN_POLICY,
            "fixed_blocks": {
                "240..247": score240,
                "248..255": score248,
            },
            "outcome": event["adjacent_double_GREEN_branch"],
            "descriptive_only": True,
            "causal_or_endpoint_predictive_claimed": False,
            "stop_switch_or_recovery_authorized": False,
        },
        "same_horizon_comparator": {
            "coverage": {
                "240..247": {
                    "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
                    "O1C0162": "NOT_COVERED_ARCHIVED_TRACE_ENDS_AT_SEQUENCE_127",
                },
                "248..255": {
                    "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
                    "O1C0162": "NOT_COVERED_ARCHIVED_TRACE_ENDS_AT_SEQUENCE_127",
                },
            },
            "O1C0161_files_opened": 0,
            "O1C0162_files_opened": 0,
            "same_horizon_scores_fabricated": False,
            "metrics": {},
        },
        "next_sparse_observation": {
            "seal_on": [
                "natural nonzero/terminal status or public SAT model",
                f"new K maximum above {PINNED_R247_K_MAXIMUM}",
                f"fixed fallback sequence {NEXT_FIXED_FALLBACK_SEQUENCE}",
            ],
            "fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
            "same_PID_continues_absent_native_terminal": True,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
        },
        "decision": {
            "fixed_fallback_r255_triggered": True,
            "fixed_fallback_is_sole_sealing_trigger": True,
            "adjacent_double_GREEN_breadcrumb_observed": True,
            "adjacent_double_GREEN_is_sealing_trigger": False,
            "new_K_maximum_r255_triggered": False,
            "terminal_or_SAT_triggered": False,
            "core_or_recovery_triggered": False,
            "process_action_authorized": False,
            "stop_authorized": False,
            "switch_authorized": False,
        },
        "timing_and_resources": {
            "scientific_call_wall_seconds": 0,
            "solver_calls": 0,
            "nested_parent_pread_calls": O1C0188_FULL_PREAD_CALLS,
            "current_layer_pread_calls": 2,
            "full_regeneration_pread_calls": 10,
            "full_regeneration_LIVE_bytes": full_live["bytes"],
            "full_regeneration_ACK_bytes": full_ack["bytes"],
            "full_regeneration_combined_pread_bytes": full_contract["combined_bytes"],
            "checkpoint_prefix_read_cap_bytes": CHECKPOINT_R255_PREFIX_READ_LIMIT,
        },
        "claim_boundary": {
            "scientific_calls": 0,
            "solver_calls": 0,
            "live_process_inspections_or_signals": 0,
            "unique_ACK_sequences_covered": ack["prefix_lines"],
            "nested_parent_ACK_validation_occurrences": (
                O1C0188_FULL_ACK_VALIDATION_OCCURRENCES
            ),
            "current_layer_ACK_validation_occurrences": ack["prefix_lines"],
            "full_regeneration_ACK_validation_occurrences": (
                O1C0188_FULL_ACK_VALIDATION_OCCURRENCES + ack["prefix_lines"]
            ),
            "ACKs_written": 0,
            "checkpoint_frozen_projection_boundary": {
                "immutable_launch_identity_validated": [
                    "schema",
                    "attempt_id",
                    "native_pid",
                    "single_native_pid",
                    "same_solver_instance",
                    "selector_order_sha256",
                ],
                "dynamic_current_header_fields_excluded": [
                    "active_generation",
                    "attempt_count",
                    "selector_generation",
                    "updated_at",
                    "normalizer_state",
                    "active_mask_hex",
                    "terminal",
                ],
                "current_active_generation_required": False,
                "projection_active_generation": 0,
                "projection_active_generation_source": (
                    "derived and cross-validated from attempts/receipts 0..255 "
                    "with no adoption"
                ),
                "later_attempts_projected": False,
            },
            "same_horizon_scores_fabricated": False,
            "fixed_fallback_r255_claimed": True,
            "productive_compounding_breadcrumb_claimed": True,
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
        "ACK_prefix_sha256": ack["prefix_sha256"],
        "checkpoint_projection_sha256": checkpoint["projection_sha256"],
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
    actual = regular_bytes(RESULT, "immutable O1C-0189 capsule", require_0444=True)
    if actual != result_bytes(value):
        raise CheckpointError("immutable O1C-0189 capsule differs from regeneration")
    return sha256_bytes(actual)


def status_document() -> dict[str, object]:
    unresolved_parent = unresolved_future_parent_placeholders()
    unresolved_r255 = unresolved_placeholders()
    result_exists = RESULT.exists()
    if unresolved_parent or unresolved_r255:
        state = "UNSEALABLE_REQUIRED_PINS_MISSING"
    elif result_exists:
        state = "SEALED_NATURAL_R255_FIXED_FALLBACK"
    else:
        state = "READY_TO_SEAL_NATURAL_R255_FIXED_FALLBACK"
    return {
        "attempt_id": ATTEMPT_ID,
        "state": state,
        "fixed_fallback_sequence": FIXED_FALLBACK_SEQUENCE,
        "unresolved_future_parent_count": len(unresolved_parent),
        "unresolved_future_parent_fields": list(unresolved_parent),
        "unresolved_r255_count": len(unresolved_r255),
        "unresolved_r255_fields": list(unresolved_r255),
        "unresolved_total_count": len(unresolved_parent) + len(unresolved_r255),
        "result_exists": result_exists,
        "provisional_O1C0187_ancestor_validation_available_offline": True,
        "committed_final_parent_is_O1C0188_r247": True,
        "O1C0188_source_commit": O1C0188_SOURCE_COMMIT,
        "O1C0188_capsule_sha256": O1C0188_CAPSULE_SHA256,
        "O1C0188_generator_sha256": O1C0188_GENERATOR_SHA256,
        "natural_r255_pins_complete": not unresolved_r255,
        "natural_r255_bounded_validation_available": True,
        "LIVE_ACK_checkpoint_PID_or_process_access_by_status": False,
        "pread_contract": pread_contract_document(),
        "predeclared_adjacent_double_GREEN_policy": R255_ADJACENT_DOUBLE_GREEN_POLICY,
        "natural_r255_result": validate_natural_r255_pin_invariants(),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--status", action="store_true")
    actions.add_argument("--validate-provisional-ancestor-offline", action="store_true")
    actions.add_argument("--validate-o1c0188-parent", action="store_true")
    actions.add_argument("--validate-natural-r255-bounded", action="store_true")
    actions.add_argument("--write", action="store_true")
    actions.add_argument("--verify", action="store_true")
    arguments = parser.parse_args(argv)
    if arguments.status or not any(
        (
            arguments.validate_provisional_ancestor_offline,
            arguments.validate_o1c0188_parent,
            arguments.validate_natural_r255_bounded,
            arguments.write,
            arguments.verify,
        )
    ):
        print(json.dumps(status_document(), indent=2, sort_keys=True))
        return 0
    try:
        if arguments.validate_provisional_ancestor_offline:
            _, capsule_payload, generator_payload, identity = (
                validate_provisional_ancestor_artifacts()
            )
            print(
                json.dumps(
                    {
                        "state": "PROVISIONAL_O1C0187_ANCESTOR_OFFLINE_ARTIFACTS_VALID",
                        "capsule_sha256": sha256_bytes(capsule_payload),
                        "generator_sha256": sha256_bytes(generator_payload),
                        "identity": identity,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0
        if arguments.validate_o1c0188_parent:
            capsule, _, identity = load_o1c0188()
            print(
                json.dumps(
                    {
                        "state": "COMMITTED_O1C0188_PARENT_EXACT_REGENERATION_VALID",
                        "attempt_id": capsule["attempt_id"],
                        "capsule_sha256": O1C0188_CAPSULE_SHA256,
                        "generator_sha256": O1C0188_GENERATOR_SHA256,
                        "identity": identity,
                        "full_regeneration_pread_calls": (O1C0188_FULL_PREAD_CALLS),
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0
        if arguments.validate_natural_r255_bounded:
            report = validate_natural_r255_bounded_sources()
            report.pop("score_documents")
            print(
                json.dumps(
                    report,
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0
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
