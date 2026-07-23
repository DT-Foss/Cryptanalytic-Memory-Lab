#!/usr/bin/env python3
"""Regenerate and seal the natural O1C-0166 r247 NEW-K-MAX capsule."""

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
RESULT = HERE / "O1C0188_O1C0166_SEQ247_KMAX_20260723.json"

SCHEMA = "o1c0188-o1c0166-seq247-kmax-checkpoint-v1"
ATTEMPT_ID = "O1C-0188"
EVENT_SEQUENCE = 247
NEXT_FIXED_FALLBACK_SEQUENCE = 255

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

PARENT_LIVE_PREAD_SIZES = (301_543, 314_079, 351_687)
PARENT_ACK_PREAD_SIZES = (123_044, 128_180, 143_588)
PARENT_LIVE_PREAD_BYTES = sum(PARENT_LIVE_PREAD_SIZES)
PARENT_ACK_PREAD_BYTES = sum(PARENT_ACK_PREAD_SIZES)
PARENT_TOTAL_PREAD_BYTES = PARENT_LIVE_PREAD_BYTES + PARENT_ACK_PREAD_BYTES
PARENT_PREAD_CALLS = 6
PARENT_ACK_VALIDATION_OCCURRENCES = 616
PARENT_UNIQUE_ACK_SEQUENCES = 224
PARENT_PREFIX_BYTES = 351_687
PARENT_PREFIX_LINES = 225
PARENT_PREFIX_SHA256 = (
    "0f45b1e906f89a9461ab62b217ec4e3294daee2a9c5521390b84f682be94126c"
)
PINNED_PREVIOUS_K_MAXIMUM = 2.126809550829623
PINNED_PREVIOUS_K_MAXIMUM_HEX = "0x1.103b4b9cd11c7p+1"
PINNED_PREVIOUS_K_MAXIMUM_SQUARED = Fraction(
    919_786_329_448_894_273_372_160,
    203_343_243_489_689_663_062_467,
)
PINNED_NEW_K_MAXIMUM = 2.376537093971352
PINNED_NEW_K_MAXIMUM_HEX = "0x1.30325e142b3e3p+1"
PINNED_NEW_K_MAXIMUM_SQUARED = Fraction(
    343_568_826_580_407_482_880_000,
    60_830_944_122_266_382_384_983,
)
PINNED_K_SQUARED_DELTA = Fraction(
    8_543_779_856_291_540_150_122_374_492_160,
    7_597_106_716_675_052_011_987_166_524_533,
)
NATIVE_PID = 42_472
CONTROLLER_PID = 42_165
PID_MANIFEST_SHA256 = "2b5c446a543c066a335f7c51f7b9c4889d28b9a7999ce4dc2e0ed3348a73dffa"
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
ACK_SCHEMA = "o1c0166-resident-m238-extended-selector-ack-v1"

R247_PINS: dict[str, Any] = {
    "recorded_at": "2026-07-23T06:17:43+02:00",
    "LIVE": {
        "prefix_bytes": 389_301,
        "prefix_lines": 249,
        "prefix_sha256": "ed7a625ce15e62fab86f308d1134044fa87a644a303d63ec09453ff752355013",
        "receipt_count": 248,
        "block_224_231_bytes": 12_536,
        "block_224_231_sha256": "677c66c01a50e1f6fc071409ffd71df8dd39d73b94399b8916d8aa405e64dbab",
        "block_232_239_bytes": 12_536,
        "block_232_239_sha256": "77fe63c7e73f8464897313f4caad6dc07845a7b44499078f9378050721def40e",
        "block_240_247_bytes": 12_542,
        "block_240_247_sha256": "9e0d472e6d652d007e533b6f22fa9020dbf4afec5688146f369c8741e4128aae",
    },
    "ACK": {
        "prefix_bytes": 158_996,
        "prefix_lines": 248,
        "prefix_sha256": "eb9c676f8b260acc79bec3db9f4d0466e7296ab4278224d1c5dd6a0b133fcc1b",
        "selector_generation_after_247": 1_946,
    },
    "checkpoint": {
        "projection_bytes": 446_013,
        "projection_sha256": "db6e85be262e4c5ee48c24ad9303d4398766e5088b32747ac5586c6bc7c5c899",
        "attempt_count_covered": 248,
    },
    "receipt247": {
        "status": 0,
        "native_pid": NATIVE_PID,
        "adopted_core": False,
        "result_core_width": 0,
        "observed_selector_generation": 1_945,
        "key_model_hex": None,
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
            "K": PINNED_NEW_K_MAXIMUM,
            "K_float_hex": PINNED_NEW_K_MAXIMUM_HEX,
            "guards": [True, True, True, True],
            "qualifies": True,
            "routing_state": "GREEN",
            "new_K_maximum_event": True,
        },
    },
}


class CheckpointError(RuntimeError):
    """Fail-closed checkpoint error."""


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


def boolean(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise CheckpointError(f"{label}: expected boolean")
    return value


def string(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise CheckpointError(f"{label}: expected string")
    return value


def _open_regular(path: Path, label: str) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        before = os.stat(path, follow_symlinks=False)
        descriptor = os.open(path, flags)
        info = os.fstat(descriptor)
        after = os.stat(path, follow_symlinks=False)
        identity = (info.st_dev, info.st_ino)
        if (
            not stat.S_ISREG(before.st_mode)
            or not stat.S_ISREG(info.st_mode)
            or not stat.S_ISREG(after.st_mode)
            or identity != (before.st_dev, before.st_ino)
            or identity != (after.st_dev, after.st_ino)
        ):
            raise CheckpointError(f"{label}: not one stable regular file")
    except OSError as error:
        if descriptor is not None:
            os.close(descriptor)
        raise CheckpointError(f"{label}: cannot open stable read-only file") from error
    except BaseException:
        if descriptor is not None:
            os.close(descriptor)
        raise
    return descriptor, info


def regular_bytes(path: Path, label: str, *, require_0444: bool) -> bytes:
    descriptor, info = _open_regular(path, label)
    try:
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
    descriptor, _ = _open_regular(path, label)
    try:
        payload = os.pread(descriptor, size, 0)
        if len(payload) != size:
            raise CheckpointError(f"{label}: truncated bounded prefix")
        return payload
    finally:
        os.close(descriptor)


def pin(section: str, field: str) -> object:
    return mapping(R247_PINS.get(section), f"R247_PINS.{section}").get(field)


def score_pin(start: int) -> Mapping[str, Any]:
    scores = mapping(R247_PINS.get("scores"), "R247_PINS.scores")
    return mapping(scores.get(str(start)), f"R247_PINS.scores.{start}")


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
        raise CheckpointError("parent git object validation failed") from error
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
        observed_raw, kind_raw, size_raw = header
        try:
            observed = observed_raw.decode("ascii")
            kind = kind_raw.decode("ascii")
            size = int(size_raw)
        except (UnicodeError, ValueError) as error:
            raise CheckpointError("parent git batch header is invalid") from error
        end = cursor + size
        if end >= len(output) or output[end : end + 1] != b"\n":
            raise CheckpointError("parent git object payload is truncated")
        payload = output[cursor:end]
        cursor = end + 1
        if (
            observed != expected_oid
            or git_object_oid(kind, payload) != expected_oid
            or expected_oid in result
        ):
            raise CheckpointError("parent git object identity differs")
        result[expected_oid] = (kind, payload)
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


def validate_parent_git_identity(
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
    entries = parse_tree(capsule_tree_payload, "O1C-0187 capsule tree")
    if (
        entries.get(O1C0187_CAPSULE.name) != ("100644", O1C0187_CAPSULE_GIT_BLOB)
        or entries.get(O1C0187_GENERATOR.name) != ("100644", O1C0187_GENERATOR_GIT_BLOB)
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


def validate_parent_artifacts() -> tuple[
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
    identity = validate_parent_git_identity(capsule_payload, generator_payload)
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
            "bytes": PARENT_PREFIX_BYTES,
            "line_count": PARENT_PREFIX_LINES,
            "sha256": PARENT_PREFIX_SHA256,
        }
        or generator.get("sha256") != O1C0187_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != NEXT_FIXED_FALLBACK_SEQUENCE
        or trajectory.get("pinned_K_maximum_at_r199_retained")
        != PINNED_PREVIOUS_K_MAXIMUM
        or resources.get("full_regeneration_pread_calls") != PARENT_PREAD_CALLS
        or resources.get("full_regeneration_combined_pread_bytes")
        != PARENT_TOTAL_PREAD_BYTES
        or claims.get("unique_ACK_sequences_covered") != PARENT_UNIQUE_ACK_SEQUENCES
        or claims.get("full_regeneration_ACK_validation_occurrences")
        != PARENT_ACK_VALIDATION_OCCURRENCES
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0187 pinned contract differs")
    return capsule, capsule_payload, generator_payload, identity


_PARENT: Any | None = None


def load_o1c0187() -> tuple[Mapping[str, Any], Any, Any, Any, dict[str, object]]:
    global _PARENT
    capsule, capsule_payload, generator_payload, identity = validate_parent_artifacts()
    if _PARENT is None:
        name = "_o1c0187_pinned_5e88a93f"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0187_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0187_GENERATOR), "exec"),
                module.__dict__,
            )
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _PARENT = module
    try:
        regenerated = _PARENT.result_bytes(_PARENT.build_capsule())
    except _PARENT.CheckpointError as error:
        raise CheckpointError(f"O1C-0187 regeneration failed: {error}") from error
    if regenerated != capsule_payload:
        raise CheckpointError("O1C-0187 capsule does not regenerate exactly")
    o1c0186 = _PARENT._PARENT
    if o1c0186 is None or o1c0186._PARENT is None:
        raise ImplementationDefect("O1C-0187 cached parent chain is incomplete")
    o1c0185 = o1c0186._PARENT
    _, _, base, analyzer = o1c0185.load_o1c0183()
    return capsule, _PARENT, base, analyzer, identity


def read_candidate(base: Any, analyzer: Any, path: Path = LIVE) -> Any:
    size = integer(pin("LIVE", "prefix_bytes"), "r247 LIVE bytes")
    line_count = integer(pin("LIVE", "prefix_lines"), "r247 LIVE lines")
    digest = string(pin("LIVE", "prefix_sha256"), "r247 LIVE SHA")
    count = integer(pin("LIVE", "receipt_count"), "r247 receipt count")
    if line_count != 249 or count != 248:
        raise CheckpointError("r247 LIVE receipt or line count differs")
    raw = pread_exact(path, size, "O1C-0166 r247 LIVE prefix")
    if (
        sha256_bytes(raw) != digest
        or raw.count(b"\n") != line_count
        or not raw.endswith(b"\n")
    ):
        raise CheckpointError("O1C-0166 r247 exact LIVE prefix differs")
    try:
        snapshot = base.parse_trace(
            path,
            raw,
            digest,
            count,
            analyzer.O1C0166_IDENTITY,
            analyzer,
            "O1C-0166 r247 prefix",
        )
    except base.CheckpointError as error:
        raise CheckpointError(f"O1C-0166 r247 parse failed: {error}") from error
    through223 = b"".join(snapshot.lines[:PARENT_PREFIX_LINES])
    if (
        len(through223) != PARENT_PREFIX_BYTES
        or sha256_bytes(through223) != PARENT_PREFIX_SHA256
    ):
        raise CheckpointError("r247 nested parent LIVE prefix differs")
    for start in (224, 232, 240):
        block = base.block_bytes(snapshot, start)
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
    return snapshot


def validate_scores(snapshot: Any, analyzer: Any) -> dict[int, Any]:
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    scores = {
        start: analyzer.window_score(snapshot.trace.receipts, start, baseline)
        for start in (224, 232, 240)
    }
    guard_names = (
        "K_at_least_1_75",
        "RP_at_least_1_5",
        "RD_at_least_2",
        "RW_at_most_1_25",
    )
    for start, score in scores.items():
        pins = score_pin(start)
        document = score.document()
        thresholds = mapping(document.get("thresholds"), f"score {start} thresholds")
        guards = [
            boolean(thresholds.get(name), f"score {start} {name}")
            for name in guard_names
        ]
        exact = (
            str(score.propagations_per_conflict),
            str(score.decisions_per_conflict),
            str(score.wall_us_per_propagation),
            str(score.rp),
            str(score.rd),
            str(score.rw),
            str(score.score_squared),
        )
        expected = tuple(
            string(pins.get(field), f"score {start} {field}")
            for field in (
                "propagations_per_conflict",
                "decisions_per_conflict",
                "wall_us_per_propagation",
                "RP",
                "RD",
                "RW",
                "K_squared",
            )
        )
        pinned_guards = pins.get("guards")
        if (
            sha256_bytes(canonical_bytes(document))
            != string(pins.get("document_sha256"), f"score {start} document SHA")
            or exact != expected
            or score.k != pins.get("K")
            or score.k.hex() != string(pins.get("K_float_hex"), f"score {start} K hex")
            or guards != pinned_guards
            or score.qualifies
            is not boolean(pins.get("qualifies"), f"score {start} qualifies")
            or score.routing_state
            != string(pins.get("routing_state"), f"score {start} routing")
            or (score.score_squared > PINNED_PREVIOUS_K_MAXIMUM_SQUARED)
            is not boolean(pins.get("new_K_maximum_event"), f"score {start} max event")
            or str(score.score_squared - PINNED_PREVIOUS_K_MAXIMUM_SQUARED)
            != string(
                pins.get("K_squared_delta_from_pinned_max"),
                f"score {start} K-squared delta",
            )
        ):
            raise ImplementationDefect(f"score {start}..{start + 7} differs")
    return scores


def read_ack_prefix(
    snapshot: Any, path: Path = ACKS
) -> tuple[bytes, tuple[Mapping[str, Any], ...]]:
    size = integer(pin("ACK", "prefix_bytes"), "r247 ACK bytes")
    line_count = integer(pin("ACK", "prefix_lines"), "r247 ACK lines")
    digest = string(pin("ACK", "prefix_sha256"), "r247 ACK SHA")
    if line_count != 248:
        raise CheckpointError("r247 ACK line count differs")
    raw = pread_exact(path, size, "O1C-0166 ACK0..247 prefix")
    if sha256_bytes(raw) != digest or not raw.endswith(b"\n"):
        raise CheckpointError("O1C-0166 ACK0..247 exact prefix differs")
    lines = tuple(raw.splitlines(keepends=True))
    if len(lines) != line_count or any(not line.endswith(b"\n") for line in lines):
        raise CheckpointError("O1C-0166 ACK0..247 framing differs")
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
    expected_generation = integer(
        pin("ACK", "selector_generation_after_247"), "ACK247 generation"
    )
    if integer(objects[-1].get("selector_generation"), "ACK247 generation") != (
        expected_generation
    ):
        raise CheckpointError("O1C-0166 ACK247 generation differs")
    return raw, objects


def validate_receipt_and_checkpoint(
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
        integer(pid.get("native_pid"), "PID native") != NATIVE_PID
        or integer(pid.get("controller_pid"), "PID controller") != CONTROLLER_PID
        or pid.get("single_native_pid") is not True
        or pid.get("one_cadical_instance") is not True
    ):
        raise CheckpointError("O1C-0166 PID identity differs")
    checkpoint = strict_json(
        regular_bytes(checkpoint_path, "O1C-0166 checkpoint", require_0444=True),
        "O1C-0166 checkpoint",
    )
    count = integer(
        pin("checkpoint", "attempt_count_covered"), "checkpoint covered attempts"
    )
    attempts_value = checkpoint.get("attempts")
    if (
        count != 248
        or not isinstance(attempts_value, list)
        or len(attempts_value) < count
    ):
        raise CheckpointError("O1C-0166 checkpoint does not reach r247")
    attempts = attempts_value[:count]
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
    if len(projection_payload) != integer(
        pin("checkpoint", "projection_bytes"), "checkpoint projection bytes"
    ) or sha256_bytes(projection_payload) != string(
        pin("checkpoint", "projection_sha256"), "checkpoint projection SHA"
    ):
        raise CheckpointError("O1C-0166 checkpoint r247 projection differs")
    if len(ack_objects) != count:
        raise ImplementationDefect("ACK/checkpoint projection length differs")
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
            raise CheckpointError(f"checkpoint attempt {sequence} differs")
    receipt = snapshot.trace.receipts[EVENT_SEQUENCE]
    expected = mapping(R247_PINS.get("receipt247"), "R247_PINS.receipt247")
    for field in (
        "status",
        "native_pid",
        "adopted_core",
        "result_core_width",
        "observed_selector_generation",
        "key_model_hex",
    ):
        if receipt.get(field) != expected.get(field):
            raise CheckpointError(f"receipt247 {field} differs")
    return {
        "checkpoint_projection_bytes": len(projection_payload),
        "checkpoint_projection_sha256": sha256_bytes(projection_payload),
        "checkpoint_projection_semantics": (
            "semantically bounded attempts[:248] checkpoint projection after "
            "strict whole-current-file JSON parse; malformed current files fail closed"
        ),
        "native_pid": NATIVE_PID,
        "controller_pid": CONTROLLER_PID,
        "receipt247": dict(expected),
        "PID_manifest_sha256": PID_MANIFEST_SHA256,
        "access_mode": "read-only validation; no writes or process signals",
    }


def no_same_horizon_comparator() -> dict[str, object]:
    return {
        "coverage": {
            f"{start}..{start + 7}": {
                "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
                "O1C0162": "NOT_COVERED_ARCHIVED_TRACE_ENDS_AT_SEQUENCE_127",
            }
            for start in (224, 232, 240)
        },
        "O1C0161_terminal_sequence": 106,
        "O1C0162_final_sequence": 127,
        "O1C0161_files_opened": 0,
        "O1C0162_files_opened": 0,
        "same_horizon_scores_fabricated": False,
        "metrics": {},
    }


def expected_full_pread_calls() -> tuple[tuple[str, int, int], ...]:
    return (
        ("LIVE", 301_543, 0),
        ("ACK", 123_044, 0),
        ("LIVE", 314_079, 0),
        ("ACK", 128_180, 0),
        ("LIVE", 351_687, 0),
        ("ACK", 143_588, 0),
        ("LIVE", integer(pin("LIVE", "prefix_bytes"), "r247 LIVE bytes"), 0),
        ("ACK", integer(pin("ACK", "prefix_bytes"), "r247 ACK bytes"), 0),
    )


def build_capsule() -> dict[str, object]:
    parent_capsule, _, base, analyzer, identity = load_o1c0187()
    snapshot = read_candidate(base, analyzer)
    scores = validate_scores(snapshot, analyzer)
    ack_raw, ack_objects = read_ack_prefix(snapshot)
    provenance = validate_receipt_and_checkpoint(snapshot, ack_objects)
    chronological_events = [
        start
        for start in (224, 232, 240)
        if scores[start].score_squared > PINNED_PREVIOUS_K_MAXIMUM_SQUARED
    ]
    if (
        chronological_events != [240]
        or scores[240].score_squared != PINNED_NEW_K_MAXIMUM_SQUARED
        or scores[240].score_squared - PINNED_PREVIOUS_K_MAXIMUM_SQUARED
        != PINNED_K_SQUARED_DELTA
        or scores[240].k != PINNED_NEW_K_MAXIMUM
        or scores[240].k.hex() != PINNED_NEW_K_MAXIMUM_HEX
    ):
        raise ImplementationDefect("r247 is not the sole pinned NEW-K-MAX event")
    parent_trajectory = mapping(parent_capsule.get("trajectory"), "parent trajectory")
    previous_k = parent_trajectory.get("disjoint_K_through_r223")
    if not isinstance(previous_k, list):
        raise ImplementationDefect("O1C-0187 trajectory differs")
    live_bytes = integer(pin("LIVE", "prefix_bytes"), "r247 LIVE bytes")
    ack_bytes = integer(pin("ACK", "prefix_bytes"), "r247 ACK bytes")
    ack_count = integer(pin("ACK", "prefix_lines"), "r247 ACK lines")
    calls = [
        {"ordinal": ordinal, "stream": stream, "bytes": size, "offset": offset}
        for ordinal, (stream, size, offset) in enumerate(
            expected_full_pread_calls(), start=1
        )
    ]
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": string(R247_PINS.get("recorded_at"), "recorded_at"),
        "classification": "IMMUTABLE_ZERO_SCIENCE_R247_PREDEFINED_NEW_K_MAXIMUM_EVENT",
        "classification_events": [
            {
                "receipt_horizon": EVENT_SEQUENCE,
                "block": "240..247",
                "trigger": "PREDEFINED_NEW_K_MAXIMUM_EVENT",
                "previous_maximum_receipt_horizon": 199,
                "fires_independently_of_GREEN_state": True,
                "K_squared_delta": fraction_document(PINNED_K_SQUARED_DELTA),
            }
        ],
        "non_event_observations": {
            "block_224_231_routing_state": scores[224].routing_state,
            "block_232_239_routing_state": scores[232].routing_state,
            "block_240_247_routing_state": scores[240].routing_state,
            "block_240_247_repeat_GREEN": True,
            "first_GREEN_already_consumed_at_r127": True,
            "r223_fixed_fallback_already_consumed": True,
            "r247_fixed_fallback_fires": False,
            "natural_nonzero_terminal_or_public_SAT_observed": False,
            "core_or_recovery_observed": False,
        },
        "pinned_O1C0187": {
            **identity,
            "capsule_sha256": O1C0187_CAPSULE_SHA256,
            "generator_sha256": O1C0187_GENERATOR_SHA256,
            "nested_r223_prefix_sha256": PARENT_PREFIX_SHA256,
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": {
                "nested_parent_regeneration": "O1C-0187 exact regeneration performs six bounded preads from offset zero",
                "current_O1C0188_layer": "one bounded LIVE and one bounded ACK pread from offset zero",
                "full_O1C0188_regeneration": "eight bounded preads from offset zero",
            },
            "ordered_full_pread_fixture": calls,
            "pread_accounting": {
                "nested_parent_regeneration": {
                    "LIVE": {"calls": 3, "bytes": PARENT_LIVE_PREAD_BYTES},
                    "ACK": {"calls": 3, "bytes": PARENT_ACK_PREAD_BYTES},
                    "total": {"calls": 6, "bytes": PARENT_TOTAL_PREAD_BYTES},
                },
                "current_O1C0188_layer": {
                    "LIVE": {"calls": 1, "bytes": live_bytes},
                    "ACK": {"calls": 1, "bytes": ack_bytes},
                    "total": {"calls": 2, "bytes": live_bytes + ack_bytes},
                },
                "full_O1C0188_regeneration": {
                    "LIVE": {
                        "calls": 4,
                        "bytes": PARENT_LIVE_PREAD_BYTES + live_bytes,
                    },
                    "ACK": {
                        "calls": 4,
                        "bytes": PARENT_ACK_PREAD_BYTES + ack_bytes,
                    },
                    "total": {
                        "calls": 8,
                        "bytes": PARENT_TOTAL_PREAD_BYTES + live_bytes + ack_bytes,
                    },
                },
            },
            "prefix": {
                "bytes": live_bytes,
                "line_count": integer(pin("LIVE", "prefix_lines"), "LIVE lines"),
                "sha256": string(pin("LIVE", "prefix_sha256"), "LIVE SHA"),
            },
            "nested_parent_prefix": {
                "bytes": PARENT_PREFIX_BYTES,
                "line_count": PARENT_PREFIX_LINES,
                "sha256": PARENT_PREFIX_SHA256,
            },
            "blocks": {
                f"{start}..{start + 7}": {
                    "bytes": integer(
                        pin("LIVE", f"block_{start}_{start + 7}_bytes"),
                        f"block {start} bytes",
                    ),
                    "sha256": string(
                        pin("LIVE", f"block_{start}_{start + 7}_sha256"),
                        f"block {start} SHA",
                    ),
                }
                for start in (224, 232, 240)
            },
        },
        "receipt_and_process_provenance": provenance,
        "receipt_boundary": {
            "validated_status0_receipts": 248,
            "last_command_sequence": EVENT_SEQUENCE,
            "contiguous": True,
            "terminal_or_SAT_at_or_before_sequence247": False,
        },
        "windows": {
            f"block_{start}_{start + 7}": score.document()
            for start, score in scores.items()
        },
        "trajectory": {
            "disjoint_K_through_r247": [
                *previous_k,
                *(scores[start].k for start in (224, 232, 240)),
            ],
            "previous_K_maximum_at_r199": PINNED_PREVIOUS_K_MAXIMUM,
            "previous_K_maximum_float_hex": PINNED_PREVIOUS_K_MAXIMUM_HEX,
            "previous_K_maximum_squared": fraction_document(
                PINNED_PREVIOUS_K_MAXIMUM_SQUARED
            ),
            "new_K_maximum_at_r247": PINNED_NEW_K_MAXIMUM,
            "new_K_maximum_float_hex": PINNED_NEW_K_MAXIMUM_HEX,
            "new_K_maximum_squared": fraction_document(PINNED_NEW_K_MAXIMUM_SQUARED),
            "K_squared_delta_from_previous_maximum": fraction_document(
                PINNED_K_SQUARED_DELTA
            ),
            "sole_new_K_maximum_window": "240..247",
        },
        "same_horizon_comparator": no_same_horizon_comparator(),
        "next_sparse_observation": {
            "seal_on": [
                "natural nonzero/terminal status or public SAT model",
                f"new K maximum above {PINNED_NEW_K_MAXIMUM}",
                f"fixed fallback sequence {NEXT_FIXED_FALLBACK_SEQUENCE}",
            ],
            "fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
            "fallback_not_reset_by_r247_maximum": True,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
        },
        "decision": {
            "new_K_maximum_r247_triggered": True,
            "fixed_fallback_r247_triggered": False,
            "repeat_GREEN_observed": True,
            "first_GREEN_triggered": False,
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
            "full_regeneration_pread_calls": 8,
            "full_regeneration_LIVE_bytes": PARENT_LIVE_PREAD_BYTES + live_bytes,
            "full_regeneration_ACK_bytes": PARENT_ACK_PREAD_BYTES + ack_bytes,
            "full_regeneration_combined_pread_bytes": (
                PARENT_TOTAL_PREAD_BYTES + live_bytes + ack_bytes
            ),
        },
        "claim_boundary": {
            "scientific_calls": 0,
            "solver_calls": 0,
            "live_process_inspections_or_signals": 0,
            "unique_ACK_sequences_covered": ack_count,
            "nested_parent_ACK_validation_occurrences": (
                PARENT_ACK_VALIDATION_OCCURRENCES
            ),
            "current_layer_ACK_validation_occurrences": ack_count,
            "full_regeneration_ACK_validation_occurrences": (
                PARENT_ACK_VALIDATION_OCCURRENCES + ack_count
            ),
            "ACKs_written": 0,
            "same_horizon_scores_fabricated": False,
            "first_GREEN_claimed": False,
            "fixed_fallback_r247_claimed": False,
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
        "ACK_prefix_sha256": sha256_bytes(ack_raw),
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
        raise CheckpointError(f"cannot create temporary: {temporary}") from error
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


def status_document() -> dict[str, object]:
    return {
        "attempt_id": ATTEMPT_ID,
        "state": (
            "SEALED_NATURAL_R247_PREDEFINED_NEW_K_MAXIMUM"
            if RESULT.exists()
            else "READY_TO_SEAL_NATURAL_R247_PREDEFINED_NEW_K_MAXIMUM"
        ),
        "event_sequence": EVENT_SEQUENCE,
        "next_fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
        "result_exists": RESULT.exists(),
        "LIVE_ACK_checkpoint_PID_or_process_access_by_status": False,
        "full_pread_contract": [
            {"stream": stream, "bytes": size, "offset": offset}
            for stream, size, offset in expected_full_pread_calls()
        ],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--status", action="store_true")
    actions.add_argument("--write", action="store_true")
    actions.add_argument("--verify", action="store_true")
    arguments = parser.parse_args(argv)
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
