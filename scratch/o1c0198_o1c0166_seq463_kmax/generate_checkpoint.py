#!/usr/bin/env python3
"""Seal the audited O1C-0198 r463 sole strict-K event."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import stat
import subprocess
import sys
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
O1C0196_DIR = ROOT / "scratch/o1c0196_o1c0166_seq447_fallback_kmax"
O1C0196_CAPSULE = O1C0196_DIR / "O1C0196_O1C0166_SEQ447_FALLBACK_KMAX_20260723.json"
O1C0196_GENERATOR = O1C0196_DIR / "generate_checkpoint.py"
RESULT = HERE / "O1C0198_O1C0166_SEQ463_KMAX_20260723.json"

SCHEMA = "o1c0198-o1c0166-seq463-kmax-checkpoint-v1"
ATTEMPT_ID = "O1C-0198"
EVENT_SEQUENCE = 463
SCORE_START = 456
NEXT_FIXED_FALLBACK_SEQUENCE = 479
CLASSIFICATION = "IMMUTABLE_ZERO_SCIENCE_R463_PREDEFINED_NEW_K_MAXIMUM_EVENT"

NATIVE_PID = 42_472
CONTROLLER_PID = 42_165
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
ACK_SCHEMA = "o1c0166-resident-m238-extended-selector-ack-v1"
LIVE_HEADER_SCHEMA = "o1c0156-explicit-mask-resident-header-v1"
LIVE_RECEIPT_SCHEMA = "o1c0156-explicit-mask-resident-receipt-v1"
CHECKPOINT_SCHEMA = "o1c0166-resident-m238-extended-checkpoint-v1"
CHECKPOINT_ATTEMPT_ID = "O1C-0166"
ZERO_RESULT_CORE_MASK_HEX = "0" * 64
BASELINE_P_PER_C = "290717783/4096"
BASELINE_D_PER_C = "128194955/33603594"
BASELINE_W_PER_P = "7747619302067099/16235605074689256"

O1C0196_SOURCE_COMMIT = "084281996291b8880edc99ef9d8b0c1c6a28ba3c"
O1C0196_DIRECT_PARENT_COMMIT = "da08934eb33a30f661cf973fad1782f93e85fb21"
O1C0196_ANCESTRY = (
    O1C0196_SOURCE_COMMIT,
    O1C0196_DIRECT_PARENT_COMMIT,
    "cafe25c5dbc57af6b7f7e23ec3f93d019c32cfdb",
    "30ab5de8d0df8c94c037cb2c64b9e87e772bcd1b",
    "3d71c6de67e302aebab725d0b042003cf1cff83a",
    "f1b1d847fad129a6404d6c0b86a978afd4bab124",
    "837026a03b6f3935829e8a7c02dc19d8d23c2ce0",
    "c456f107c908e0e30ca0d7b8228d1dea3b9a4df6",
    "df3b53b01059a49c1727c21b04010ef9e4f84e6b",
    "d417fee8fcc56a0c9302b7aa38a429cfa155de12",
    "f24b89f0355fedf2787dd1af166bed26097fac5d",
    "6cc0df476f850b7dae9cb4a8e3d1d9fa452dc308",
    "6c3ac644020d289819fbb27b5ebc2e5afc4b5aa8",
    "c4411a064b7dcfa6e8c1f806fbc8b8d4ad4c6bd8",
    "573ad3f0fe312432368151302fd72b977da6e22e",
    "6bb801b9794dcbce534f2d6f66aabf814c784d2a",
    "e0422be2e13782e2c21523e1f862de81fa93fbb9",
    "7fca50f88f43861d4056abb665431d5e96d41a03",
)
O1C0183_SOURCE_COMMIT = O1C0196_ANCESTRY[-1]
O1C0196_ROOT_TREE = "c48f050ab38678ae9e98989a97edfd71816aac26"
O1C0196_SCRATCH_TREE = "9b7fe11b0ad3f97c9cfa6f5645e2303351bd415c"
O1C0196_CAPSULE_TREE = "7fee6835e0af3f3997ed7100dbe5ab05eed3e497"
O1C0196_CAPSULE_GIT_BLOB = "e70fbc3536c1e654aad75a13bbeaf8962364afa1"
O1C0196_GENERATOR_GIT_BLOB = "3d162f447b98ea228ccb7e9ab86a4a2ac16f7fa4"
O1C0196_CAPSULE_BYTES = 34_968
O1C0196_GENERATOR_BYTES = 82_220
O1C0196_CAPSULE_SHA256 = (
    "94f400576e74dca215777607a6da6f77aaa321ab1e888d891aa06fbc04266a63"
)
O1C0196_GENERATOR_SHA256 = (
    "2a755c9d13ab07aaf1b1a1780bafd0060d33037d1e918edbd33cd6c3e1157ab4"
)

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
    ("LIVE", 602_692, 0),
    ("ACK", 246_308, 0),
    ("LIVE", 640_348, 0),
    ("ACK", 261_716, 0),
    ("LIVE", 652_900, 0),
    ("ACK", 266_852, 0),
    ("LIVE", 703_109, 0),
    ("ACK", 287_396, 0),
)
PARENT_PREAD_CALLS = 24
PARENT_LIVE_PREAD_BYTES = 5_864_323
PARENT_ACK_PREAD_BYTES = 2_395_872
PARENT_TOTAL_PREAD_BYTES = 8_260_195
PARENT_ACK_VALIDATION_OCCURRENCES = 3_736
FINAL_PREAD_CALLS = 26
FINAL_LIVE_PREAD_BYTES = 6_592_536
FINAL_ACK_PREAD_BYTES = 2_693_540
FINAL_TOTAL_PREAD_BYTES = 9_286_076
FINAL_ACK_VALIDATION_OCCURRENCES = 4_200
FINAL_UNIQUE_ACK_SEQUENCES = 464
CHECKPOINT_RAW_PREFIX_BYTES = 835_734

RETAINED_K_MAXIMUM = 2.463399808900144
RETAINED_K_MAXIMUM_HEX = "0x1.3b50af5819714p+1"
RETAINED_K_MAXIMUM_SQUARED = Fraction(
    255_181_887_777_173_288_960,
    42_051_359_329_170_343_059,
)
NEW_K_MAXIMUM = 2.5278320875425995
NEW_K_MAXIMUM_HEX = "0x1.43900078e32f1p+1"
NEW_K_MAXIMUM_SQUARED = Fraction(
    548_851_196_195_577_490_324_480,
    85_893_078_849_884_279_259_183,
)
K_SQUARED_DELTA_FROM_R447 = Fraction(
    237_805_621_427_726_267_767_792_640,
    739_453_515_818_653_760_142_306_447,
)

R455_PINS: dict[str, Any] = {
    "recorded_at": "2026-07-23T11:11:54+02:00",
    "LIVE": {
        "prefix_bytes": 715_661,
        "prefix_lines": 457,
        "prefix_sha256": (
            "a2e0b9b24735ea3fa716a0778c17da6b5c7b93147fb4306cc065d0e440b5053d"
        ),
    },
    "ACK": {
        "prefix_bytes": 292_532,
        "prefix_lines": 456,
        "prefix_sha256": (
            "b6ee73118171e9cef9d5638331b655bba5391622aede3c739de01b2b2e7f9661"
        ),
    },
    "checkpoint": {
        "attempts": 456,
        "projection_bytes": 821_289,
        "projection_sha256": (
            "249c5d662eec6224912000d52bb938972444c19695c89329cdf86bf9ca77fa86"
        ),
        "raw_boundary_bytes": 821_305,
    },
    "block": {
        "start": 448,
        "bytes": 12_552,
        "sha256": ("69a84dd8d93b59d9cb40c10975f479ab0452bab399c77fae875bd50cdd7f91ce"),
    },
    "ACK_block": {
        "start": 448,
        "bytes": 5_136,
        "sha256": ("1a01305f26036929b11a4eab6804c84e7d3beb8e48d4f655bafb4906620add90"),
    },
    "receipt": {
        "line_bytes": 1_569,
        "line_sha256": (
            "9a7a7b975c9ceb71e59fbffafc6838b8a88ce3d2855e889d620bba31ea6db66e"
        ),
        "status": 0,
        "native_pid": NATIVE_PID,
        "adopted_core": False,
        "result_core_width": 0,
        "result_core_mask_hex": ZERO_RESULT_CORE_MASK_HEX,
        "observed_selector_generation": 2_153,
        "key_model_hex": None,
    },
    "ACK_boundary": {
        "line_bytes": 642,
        "line_sha256": (
            "f40a026e5c6f9b14de9853736ad5ab45cdc7a2a760991e52eccd700d04d9a04f"
        ),
        "selector_generation": 2_154,
    },
    "score": {
        "start": 448,
        "document_bytes": 1_200,
        "document_sha256": (
            "284ba6b29b36910917ffb19c432d945a6e5660cc237b079d6f006d277f74d529"
        ),
        "propagations_per_conflict": "1013382916321/8390656",
        "decisions_per_conflict": "4970597/4195328",
        "wall_us_per_propagation": "87330309204517949/481240906384633368",
        "RP": "2026765832642/1191070756951",
        "RD": "65635816960/20384418297",
        "RW": ("1114670134665922528388005070327/2931188156642964859817273310031"),
        "K_squared": "133028431212072305208320/24279284531013604332447",
        "K": 2.3407460135641567,
        "K_float_hex": "0x1.2b9d90bc400dfp+1",
        "guards": [True, True, True, True],
        "qualifies": True,
        "routing_state": "GREEN",
        "strict_new_K_maximum": False,
    },
}

R463_PINS: dict[str, Any] = {
    "recorded_at": "2026-07-23T11:24:05+02:00",
    "LIVE": {
        "prefix_bytes": 728_213,
        "prefix_lines": 465,
        "prefix_sha256": (
            "03d055fa29b900702792355de4061a6c39e3ae312f041f0c44090029c7b0c237"
        ),
    },
    "ACK": {
        "prefix_bytes": 297_668,
        "prefix_lines": 464,
        "prefix_sha256": (
            "d18da4ae75c810157462035933ea62c5890d8cdc212bb1226cb0165b1052383c"
        ),
    },
    "checkpoint": {
        "attempts": 464,
        "projection_bytes": 835_718,
        "projection_sha256": (
            "2cea94148f6f4502080e408a20db3994b5c7002061bc9df0d2e890f8e985864f"
        ),
        "raw_boundary_bytes": CHECKPOINT_RAW_PREFIX_BYTES,
    },
    "block": {
        "start": SCORE_START,
        "bytes": 12_552,
        "sha256": ("80f0515e8048568050fd5e0cc86758be521a0a8bbf952459785e4874b15e8cdd"),
    },
    "ACK_block": {
        "start": SCORE_START,
        "bytes": 5_136,
        "sha256": ("a5adbb471df47ce582af1d43aa14e2bfe66ceaa59748f16e6d0070eaf62ee9ff"),
    },
    "receipt": {
        "line_bytes": 1_569,
        "line_sha256": (
            "c2835d49cc8e3c8a9351fc9fdfe55f9f82c8d92e28fc24fa454ce6b9063caff7"
        ),
        "status": 0,
        "native_pid": NATIVE_PID,
        "adopted_core": False,
        "result_core_width": 0,
        "result_core_mask_hex": ZERO_RESULT_CORE_MASK_HEX,
        "observed_selector_generation": 2_161,
        "key_model_hex": None,
    },
    "ACK_boundary": {
        "line_bytes": 642,
        "line_sha256": (
            "6beb8560b1c1614672b9a59469a6f4983f87864f83571f8f5eb4bc5ec49f46f8"
        ),
        "selector_generation": 2_162,
    },
    "score": {
        "start": SCORE_START,
        "document_bytes": 1_214,
        "document_sha256": (
            "7c8d2e47be203f23e9830f7689efca55e1fe5a2152730c026767f5bc7b5b7e46"
        ),
        "propagations_per_conflict": "4181034240269/33587206",
        "decisions_per_conflict": "17584533/16793603",
        "wall_us_per_propagation": "48668173455221053/270629644468426402",
        "RP": "8562758124070912/4882199032742149",
        "RD": "525471120545/144228339666",
        "RW": ("395078621962721935220737382053284/1048367728597568450107899173573899"),
        "K_squared": str(NEW_K_MAXIMUM_SQUARED),
        "K": NEW_K_MAXIMUM,
        "K_float_hex": NEW_K_MAXIMUM_HEX,
        "guards": [True, True, True, True],
        "qualifies": True,
        "routing_state": "GREEN",
        "strict_new_K_maximum": True,
    },
}


class CheckpointError(RuntimeError):
    """Fail-closed O1C-0198 error."""


class ImplementationDefect(CheckpointError):
    """An exact event invariant differs."""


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


def result_bytes(value: Mapping[str, object]) -> bytes:
    return json.dumps(value, allow_nan=False, indent=2, sort_keys=True).encode() + b"\n"


def fraction_document(value: Fraction) -> dict[str, object]:
    return {
        "fraction": f"{value.numerator}/{value.denominator}",
        "decimal": float(value),
    }


def unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate object key {key!r}")
        result[key] = value
    return result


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


def boolean(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise CheckpointError(f"{label} is not a boolean")
    return value


def string(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise CheckpointError(f"{label} is not a string")
    return value


def _open_regular(path: Path, label: str) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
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
        while chunk := os.read(descriptor, 1 << 20):
            chunks.append(chunk)
    finally:
        os.close(descriptor)
    payload = b"".join(chunks)
    if len(payload) != metadata.st_size:
        raise CheckpointError(f"{label} changed during read")
    if require_0444 and stat.S_IMODE(metadata.st_mode) != 0o444:
        raise CheckpointError(f"{label} mode is not 0444")
    return payload


def pread_exact(path: Path, size: int, label: str) -> bytes:
    descriptor, metadata = _open_regular(path, label)
    try:
        if metadata.st_size < size:
            raise CheckpointError(f"{label} is shorter than its pinned prefix")
        payload = os.pread(descriptor, size, 0)
    finally:
        os.close(descriptor)
    if len(payload) != size:
        raise CheckpointError(f"{label} short pread")
    return payload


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
        raise CheckpointError("O1C-0196 git object validation failed") from error
    if completed.returncode != 0 or completed.stderr:
        raise CheckpointError("O1C-0196 git object validation failed")
    output = completed.stdout
    cursor = 0
    result: dict[str, tuple[str, bytes]] = {}
    for expected_oid in oids:
        line_end = output.find(b"\n", cursor)
        if line_end < 0:
            raise CheckpointError("O1C-0196 git batch header is truncated")
        header = output[cursor:line_end].split()
        cursor = line_end + 1
        if len(header) != 3:
            raise CheckpointError("O1C-0196 git object is missing or malformed")
        observed_raw, kind_raw, size_raw = header
        try:
            observed = observed_raw.decode("ascii")
            kind = kind_raw.decode("ascii")
            size = int(size_raw)
        except (UnicodeError, ValueError) as error:
            raise CheckpointError("O1C-0196 git batch header is invalid") from error
        end = cursor + size
        if end >= len(output) or output[end : end + 1] != b"\n":
            raise CheckpointError("O1C-0196 git object payload is truncated")
        payload = output[cursor:end]
        cursor = end + 1
        if (
            observed != expected_oid
            or git_object_oid(kind, payload) != expected_oid
            or expected_oid in result
        ):
            raise CheckpointError("O1C-0196 git object identity differs")
        result[expected_oid] = (kind, payload)
    if cursor != len(output):
        raise CheckpointError("O1C-0196 git batch has trailing output")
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
        raise CheckpointError(f"{label} tree header differs")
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
    capsule_payload: bytes,
    generator_payload: bytes,
) -> dict[str, object]:
    requested = (
        *O1C0196_ANCESTRY,
        O1C0196_ROOT_TREE,
        O1C0196_SCRATCH_TREE,
        O1C0196_CAPSULE_TREE,
        O1C0196_CAPSULE_GIT_BLOB,
        O1C0196_GENERATOR_GIT_BLOB,
    )
    objects = read_git_objects(requested)
    source_kind, source_payload = objects[O1C0196_SOURCE_COMMIT]
    if source_kind != "commit" or parse_commit(source_payload, "O1C-0196 commit") != (
        O1C0196_ROOT_TREE,
        (O1C0196_DIRECT_PARENT_COMMIT,),
    ):
        raise CheckpointError("O1C-0196 source commit identity differs")
    for current, expected_parent in zip(
        O1C0196_ANCESTRY[:-1],
        O1C0196_ANCESTRY[1:],
        strict=True,
    ):
        kind, payload = objects[current]
        if kind != "commit" or parse_commit(payload, current)[1] != (expected_parent,):
            raise CheckpointError("O1C-0196 pinned ancestry differs")
    if objects[O1C0183_SOURCE_COMMIT][0] != "commit":
        raise CheckpointError("O1C-0183 ancestry anchor is not a commit")
    root_kind, root_payload = objects[O1C0196_ROOT_TREE]
    scratch_kind, scratch_payload = objects[O1C0196_SCRATCH_TREE]
    directory_kind, directory_payload = objects[O1C0196_CAPSULE_TREE]
    if (
        root_kind != "tree"
        or scratch_kind != "tree"
        or directory_kind != "tree"
        or parse_tree(root_payload, "O1C-0196 root tree").get("scratch")
        != ("40000", O1C0196_SCRATCH_TREE)
        or parse_tree(scratch_payload, "O1C-0196 scratch tree").get(O1C0196_DIR.name)
        != ("40000", O1C0196_CAPSULE_TREE)
    ):
        raise CheckpointError("O1C-0196 pinned tree path differs")
    entries = parse_tree(directory_payload, "O1C-0196 directory tree")
    if (
        entries.get(O1C0196_CAPSULE.name) != ("100644", O1C0196_CAPSULE_GIT_BLOB)
        or entries.get(O1C0196_GENERATOR.name) != ("100644", O1C0196_GENERATOR_GIT_BLOB)
        or objects[O1C0196_CAPSULE_GIT_BLOB] != ("blob", capsule_payload)
        or objects[O1C0196_GENERATOR_GIT_BLOB] != ("blob", generator_payload)
        or git_blob_oid(capsule_payload) != O1C0196_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0196_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0196 committed blob identity differs")
    return {
        "source_commit": O1C0196_SOURCE_COMMIT,
        "direct_parent_commit": O1C0196_DIRECT_PARENT_COMMIT,
        "ancestry_path_to_O1C0183_inclusive": list(O1C0196_ANCESTRY),
        "root_tree": O1C0196_ROOT_TREE,
        "scratch_tree": O1C0196_SCRATCH_TREE,
        "capsule_directory_tree": O1C0196_CAPSULE_TREE,
        "capsule_git_blob_oid": O1C0196_CAPSULE_GIT_BLOB,
        "generator_git_blob_oid": O1C0196_GENERATOR_GIT_BLOB,
        "capsule_git_mode": "100644",
        "generator_git_mode": "100644",
    }


def validate_parent_artifacts() -> tuple[
    Mapping[str, Any],
    bytes,
    bytes,
    dict[str, object],
]:
    capsule_payload = regular_bytes(
        O1C0196_CAPSULE,
        "O1C-0196 capsule",
        require_0444=True,
    )
    generator_payload = regular_bytes(
        O1C0196_GENERATOR,
        "O1C-0196 generator",
        require_0444=False,
    )
    if (
        len(capsule_payload) != O1C0196_CAPSULE_BYTES
        or len(generator_payload) != O1C0196_GENERATOR_BYTES
        or sha256_bytes(capsule_payload) != O1C0196_CAPSULE_SHA256
        or sha256_bytes(generator_payload) != O1C0196_GENERATOR_SHA256
    ):
        raise CheckpointError("O1C-0196 local artifact identity differs")
    identity = validate_parent_git_identity(capsule_payload, generator_payload)
    capsule = strict_json(capsule_payload, "O1C-0196 capsule")
    source = mapping(capsule.get("source"), "O1C-0196 source")
    prefix = mapping(source.get("prefix"), "O1C-0196 prefix")
    resources = mapping(
        capsule.get("timing_and_resources"),
        "O1C-0196 resources",
    )
    claims = mapping(capsule.get("claim_boundary"), "O1C-0196 claims")
    decision = mapping(capsule.get("decision"), "O1C-0196 decision")
    trajectory = mapping(capsule.get("trajectory"), "O1C-0196 trajectory")
    generator = mapping(capsule.get("generator"), "O1C-0196 generator")
    policy = mapping(
        capsule.get("next_sparse_observation"),
        "O1C-0196 policy",
    )
    if (
        capsule.get("schema") != "o1c0196-o1c0166-seq447-fallback-kmax-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0196"
        or capsule.get("classification")
        != "IMMUTABLE_ZERO_SCIENCE_R447_FIXED_FALLBACK_AND_NEW_K_MAXIMUM_COEVENT"
        or prefix
        != {
            "bytes": 703_109,
            "lines": 449,
            "sha256": (
                "26976f6a0a97c137aac397bcd0997b3d9aa2efee50f7c81cb9d67b437352a8b9"
            ),
        }
        or capsule.get("ACK_prefix_sha256")
        != "812eff3a01734c27afbef07e47f055be76bd3ac4072e37443c7edaf880d10b68"
        or capsule.get("checkpoint_projection_sha256")
        != "af95b6d184497f01d1c1c57ed59cc30b32794b87dfb800cc9198c13cfb0cfec2"
        or generator.get("sha256") != O1C0196_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != 479
        or resources.get("full_lineage_LIVE_ACK_pread_calls") != 24
        or resources.get("full_lineage_LIVE_bytes") != PARENT_LIVE_PREAD_BYTES
        or resources.get("full_lineage_ACK_bytes") != PARENT_ACK_PREAD_BYTES
        or resources.get("full_lineage_combined_LIVE_ACK_pread_bytes")
        != PARENT_TOTAL_PREAD_BYTES
        or claims.get("full_lineage_ACK_validation_occurrences")
        != PARENT_ACK_VALIDATION_OCCURRENCES
        or claims.get("unique_ACK_sequences_covered") != 448
        or decision.get("fixed_fallback_and_new_K_are_coevents") is not True
        or decision.get("process_action_authorized") is not False
        or trajectory.get("resulting_pinned_K_maximum") != RETAINED_K_MAXIMUM
    ):
        raise CheckpointError("O1C-0196 pinned capsule contract differs")
    return capsule, capsule_payload, generator_payload, identity


def median_fraction(values: Sequence[Fraction]) -> Fraction:
    ordered = sorted(values)
    if not ordered:
        raise CheckpointError("cannot take an empty median")
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def receipt_fraction(
    receipt: Mapping[str, Any],
    numerator: str,
    denominator: str,
) -> Fraction:
    denominator_value = integer(receipt.get(denominator), denominator)
    if denominator_value == 0:
        raise CheckpointError(f"{denominator} is zero")
    return Fraction(integer(receipt.get(numerator), numerator), denominator_value)


def raw_window_medians(
    receipts: Sequence[Mapping[str, Any]],
    start: int,
) -> tuple[Fraction, Fraction, Fraction]:
    window = receipts[start : start + 8]
    if len(window) != 8:
        raise CheckpointError(f"window {start} is incomplete")
    values = (
        median_fraction(
            [
                receipt_fraction(item, "delta_propagations", "delta_conflicts")
                for item in window
            ]
        ),
        median_fraction(
            [
                receipt_fraction(item, "delta_decisions", "delta_conflicts")
                for item in window
            ]
        ),
        median_fraction(
            [
                receipt_fraction(item, "wall_microseconds", "delta_propagations")
                for item in window
            ]
        ),
    )
    if any(value <= 0 for value in values):
        raise CheckpointError(f"window {start} has a non-positive component")
    return values


def score_document(
    receipts: Sequence[Mapping[str, Any]],
    start: int,
    baseline: tuple[Fraction, Fraction, Fraction],
) -> tuple[dict[str, object], dict[str, Any]]:
    propagations, decisions, wall = raw_window_medians(receipts, start)
    baseline_p, baseline_d, baseline_w = baseline
    rp = propagations / baseline_p
    rd = baseline_d / decisions
    rw = wall / baseline_w
    structural_squared = rp * rd
    score_squared = structural_squared / max(Fraction(1), rw) ** 2
    structural_score = math.sqrt(float(structural_squared))
    score = math.sqrt(float(score_squared))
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
    routing = (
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
            f"window {start} generation",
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
            "K": score,
            "K_float_hex": score.hex(),
        },
        "thresholds": {
            "K_at_least_1_75": guards[0],
            "RP_at_least_1_5": guards[1],
            "RD_at_least_2": guards[2],
            "RW_at_most_1_25": guards[3],
        },
        "structural_green": structural_green,
        "routing_state": routing,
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
        "K": score,
        "K_float_hex": score.hex(),
        "guards": guards,
        "qualifies": qualifies,
        "routing_state": routing,
    }


def validate_attempts(attempts: Sequence[object], count: int) -> None:
    expected_count = integer(count, "attempt count")
    if expected_count < 1 or len(attempts) != expected_count:
        raise CheckpointError("checkpoint attempt horizon differs")
    for sequence, value in enumerate(attempts):
        attempt = mapping(value, f"attempt {sequence}")
        if (
            integer(attempt.get("attempt_index"), f"attempt {sequence} index")
            != sequence
            or integer(attempt.get("status"), f"attempt {sequence} status") != 0
            or integer(attempt.get("native_pid"), f"attempt {sequence} PID")
            != NATIVE_PID
            or boolean(attempt.get("same_native_pid"), f"attempt {sequence} PID")
            is not True
        ):
            raise CheckpointError(f"checkpoint attempt {sequence} differs")


def checkpoint_projection(
    checkpoint: Mapping[str, Any],
    count: int,
) -> tuple[list[Any], bytes]:
    attempt_count = integer(count, "projection attempt count")
    attempts_value = checkpoint.get("attempts")
    if (
        attempt_count < 1
        or checkpoint.get("schema") != CHECKPOINT_SCHEMA
        or checkpoint.get("attempt_id") != CHECKPOINT_ATTEMPT_ID
        or integer(checkpoint.get("native_pid"), "checkpoint PID") != NATIVE_PID
        or boolean(checkpoint.get("single_native_pid"), "checkpoint single PID")
        is not True
        or boolean(
            checkpoint.get("same_solver_instance"),
            "checkpoint solver identity",
        )
        is not True
        or integer(checkpoint.get("active_generation"), "checkpoint generation") != 0
        or not isinstance(attempts_value, list)
        or len(attempts_value) < attempt_count
    ):
        raise CheckpointError("checkpoint identity or horizon differs")
    attempts = attempts_value[:attempt_count]
    validate_attempts(attempts, attempt_count)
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


def checkpoint_from_bounded_prefix(
    raw_prefix: bytes,
) -> tuple[dict[str, Any], list[Any]]:
    if len(raw_prefix) != CHECKPOINT_RAW_PREFIX_BYTES or not raw_prefix.endswith(b"}"):
        raise CheckpointError("checkpoint r463 raw prefix differs")
    partial = strict_json(raw_prefix + b"]}\n", "checkpoint r463 bounded prefix")
    attempts_value = partial.get("attempts")
    if (
        canonical_bytes(partial) != raw_prefix + b"]}\n"
        or partial.get("O1C0162_in_memory_state_retained") is not False
        or integer(partial.get("active_generation"), "checkpoint generation") != 0
        or integer(partial.get("attempt_count"), "checkpoint attempt count") < 464
        or partial.get("attempt_id") != CHECKPOINT_ATTEMPT_ID
        or not isinstance(attempts_value, list)
        or len(attempts_value) != 464
    ):
        raise CheckpointError("checkpoint r463 bounded identity differs")
    checkpoint = {
        **partial,
        "schema": CHECKPOINT_SCHEMA,
        "native_pid": NATIVE_PID,
        "single_native_pid": True,
        "same_solver_instance": True,
    }
    attempts = cast(list[Any], attempts_value)
    validate_attempts(attempts, 464)
    return checkpoint, attempts


def validate_bounded_raw_boundary(
    raw_prefix: bytes,
    attempts: Sequence[object],
    count: int,
    boundary: int,
) -> None:
    attempt_count = integer(count, "raw boundary count")
    boundary_bytes = integer(boundary, "raw boundary bytes")
    if attempt_count < 1 or len(attempts) < attempt_count:
        raise CheckpointError("raw boundary attempt horizon differs")
    validate_attempts(attempts[:attempt_count], attempt_count)
    target = canonical_bytes(attempts[attempt_count - 1]).removesuffix(b"\n")
    offset = raw_prefix.find(target)
    if (
        raw_prefix.count(target) != 1
        or offset < 0
        or offset + len(target) != boundary_bytes
    ):
        raise CheckpointError("checkpoint raw attempt boundary differs")
    if attempt_count < len(attempts):
        if raw_prefix[boundary_bytes : boundary_bytes + 1] != b",":
            raise CheckpointError("checkpoint raw boundary delimiter differs")
    elif boundary_bytes != len(raw_prefix):
        raise CheckpointError("checkpoint final raw boundary differs")


def validate_prefix(
    payload: bytes,
    pins: Mapping[str, Any],
    label: str,
) -> None:
    if (
        len(payload) != integer(pins.get("prefix_bytes"), f"{label} bytes")
        or payload.count(b"\n") != integer(pins.get("prefix_lines"), f"{label} lines")
        or not payload.endswith(b"\n")
        or sha256_bytes(payload) != string(pins.get("prefix_sha256"), f"{label} SHA")
    ):
        raise CheckpointError(f"{label} differs")


def validate_score(
    document: Mapping[str, Any],
    exact: Mapping[str, Any],
    pins: Mapping[str, Any],
) -> Fraction:
    start = integer(pins.get("start"), "score start")
    fields = (
        "propagations_per_conflict",
        "decisions_per_conflict",
        "wall_us_per_propagation",
        "RP",
        "RD",
        "RW",
        "K_squared",
    )
    squared = exact.get("K_squared")
    if not isinstance(squared, Fraction):
        raise ImplementationDefect("score is not exact")
    if (
        len(canonical_bytes(document))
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
        or (squared > RETAINED_K_MAXIMUM_SQUARED)
        is not boolean(pins.get("strict_new_K_maximum"), "strict-new flag")
    ):
        raise ImplementationDefect(f"score {start} differs")
    return squared


def validate_snapshot(
    *,
    horizon: int,
    pins: Mapping[str, Any],
    live_lines: Sequence[bytes],
    receipt_lines: Sequence[bytes],
    receipts: Sequence[Mapping[str, Any]],
    ack_lines: Sequence[bytes],
    acknowledgements: Sequence[Mapping[str, Any]],
    checkpoint: Mapping[str, Any],
    attempts: Sequence[object],
    checkpoint_raw: bytes,
    baseline: tuple[Fraction, Fraction, Fraction],
) -> dict[str, object]:
    count = horizon + 1
    live_pin = mapping(pins.get("LIVE"), f"r{horizon} LIVE")
    ack_pin = mapping(pins.get("ACK"), f"r{horizon} ACK")
    checkpoint_pin = mapping(pins.get("checkpoint"), f"r{horizon} checkpoint")
    block_pin = mapping(pins.get("block"), f"r{horizon} block")
    ack_block_pin = mapping(pins.get("ACK_block"), f"r{horizon} ACK block")
    receipt_pin = mapping(pins.get("receipt"), f"r{horizon} receipt")
    ack_boundary = mapping(pins.get("ACK_boundary"), f"r{horizon} ACK boundary")
    score_pin = mapping(pins.get("score"), f"r{horizon} score")
    live_prefix = b"".join(live_lines[: count + 1])
    ack_prefix = b"".join(ack_lines[:count])
    validate_prefix(live_prefix, live_pin, f"r{horizon} LIVE")
    validate_prefix(ack_prefix, ack_pin, f"r{horizon} ACK")
    start = integer(block_pin.get("start"), f"r{horizon} block start")
    if (
        start != horizon - 7
        or integer(
            ack_block_pin.get("start"),
            f"r{horizon} ACK block start",
        )
        != start
    ):
        raise CheckpointError(f"r{horizon} block chronology differs")
    block = b"".join(receipt_lines[start : start + 8])
    ack_block = b"".join(ack_lines[start : start + 8])
    if (
        len(block) != integer(block_pin.get("bytes"), f"r{horizon} block bytes")
        or sha256_bytes(block)
        != string(block_pin.get("sha256"), f"r{horizon} block SHA")
        or len(ack_block)
        != integer(ack_block_pin.get("bytes"), f"r{horizon} ACK block bytes")
        or sha256_bytes(ack_block)
        != string(ack_block_pin.get("sha256"), f"r{horizon} ACK block SHA")
    ):
        raise CheckpointError(f"r{horizon} blocks differ")
    score_value, score_exact = score_document(receipts, start, baseline)
    squared = validate_score(score_value, score_exact, score_pin)
    _, projection = checkpoint_projection(checkpoint, count)
    if (
        integer(checkpoint_pin.get("attempts"), f"r{horizon} attempts") != count
        or len(projection)
        != integer(checkpoint_pin.get("projection_bytes"), f"r{horizon} CP bytes")
        or sha256_bytes(projection)
        != string(checkpoint_pin.get("projection_sha256"), f"r{horizon} CP SHA")
    ):
        raise CheckpointError(f"r{horizon} checkpoint projection differs")
    raw_boundary = integer(
        checkpoint_pin.get("raw_boundary_bytes"),
        f"r{horizon} raw boundary",
    )
    validate_bounded_raw_boundary(checkpoint_raw, attempts, count, raw_boundary)
    receipt = receipts[horizon]
    acknowledgement = acknowledgements[horizon]
    if (
        len(receipt_lines[horizon])
        != integer(receipt_pin.get("line_bytes"), f"receipt {horizon} bytes")
        or sha256_bytes(receipt_lines[horizon])
        != string(receipt_pin.get("line_sha256"), f"receipt {horizon} SHA")
        or any(
            receipt.get(field) != receipt_pin.get(field)
            for field in (
                "status",
                "native_pid",
                "adopted_core",
                "result_core_width",
                "result_core_mask_hex",
                "observed_selector_generation",
                "key_model_hex",
            )
        )
        or len(ack_lines[horizon])
        != integer(ack_boundary.get("line_bytes"), f"ACK {horizon} bytes")
        or sha256_bytes(ack_lines[horizon])
        != string(ack_boundary.get("line_sha256"), f"ACK {horizon} SHA")
        or acknowledgement.get("selector_generation")
        != ack_boundary.get("selector_generation")
        or acknowledgement.get("recorded_at") != pins.get("recorded_at")
    ):
        raise CheckpointError(f"r{horizon} boundary differs")
    return {
        "horizon": horizon,
        "recorded_at": pins["recorded_at"],
        "LIVE_prefix": {
            "bytes": len(live_prefix),
            "lines": live_prefix.count(b"\n"),
            "sha256": sha256_bytes(live_prefix),
        },
        "ACK_prefix": {
            "bytes": len(ack_prefix),
            "lines": ack_prefix.count(b"\n"),
            "sha256": sha256_bytes(ack_prefix),
        },
        "checkpoint_projection": {
            "attempts": count,
            "bytes": len(projection),
            "sha256": sha256_bytes(projection),
            "raw_event_boundary_bytes": raw_boundary,
        },
        "block": {"bytes": len(block), "sha256": sha256_bytes(block)},
        "ACK_block": {
            "bytes": len(ack_block),
            "sha256": sha256_bytes(ack_block),
        },
        "receipt": dict(receipt_pin),
        "ACK_selector_generation": acknowledgement["selector_generation"],
        "score_document": score_value,
        "score_squared": squared,
    }


def validate_natural_sources() -> dict[str, object]:
    live_pin = mapping(R463_PINS["LIVE"], "r463 LIVE pins")
    ack_pin = mapping(R463_PINS["ACK"], "r463 ACK pins")
    live_raw = pread_exact(
        LIVE,
        integer(live_pin.get("prefix_bytes"), "r463 LIVE bytes"),
        "LIVE header+r0..463",
    )
    ack_raw = pread_exact(
        ACKS,
        integer(ack_pin.get("prefix_bytes"), "r463 ACK bytes"),
        "ACK0..463",
    )
    checkpoint_raw = pread_exact(
        CHECKPOINT,
        CHECKPOINT_RAW_PREFIX_BYTES,
        "checkpoint through attempt463",
    )
    validate_prefix(live_raw, live_pin, "r463 LIVE")
    validate_prefix(ack_raw, ack_pin, "r463 ACK")
    live_lines = tuple(live_raw.splitlines(keepends=True))
    ack_lines = tuple(ack_raw.splitlines(keepends=True))
    header = strict_json(live_lines[0], "LIVE header")
    receipt_lines = live_lines[1:]
    receipts = tuple(
        strict_json(line, f"receipt {sequence}")
        for sequence, line in enumerate(receipt_lines)
    )
    acknowledgements = tuple(
        strict_json(line, f"ACK {sequence}") for sequence, line in enumerate(ack_lines)
    )
    if (
        len(live_lines) != 465
        or len(receipts) != 464
        or len(acknowledgements) != 464
        or header.get("schema") != LIVE_HEADER_SCHEMA
        or integer(header.get("native_pid"), "LIVE PID") != NATIVE_PID
        or integer(header.get("query_limit"), "LIVE query limit") != 512
    ):
        raise CheckpointError("r463 LIVE/ACK framing differs")
    for sequence, receipt in enumerate(receipts):
        previous: int | None = sequence - 1 if sequence else None
        if (
            receipt.get("schema") != LIVE_RECEIPT_SCHEMA
            or integer(receipt.get("command_sequence"), f"receipt {sequence} index")
            != sequence
            or receipt.get("previous_receipt_sequence") != previous
            or integer(receipt.get("native_pid"), f"receipt {sequence} PID")
            != NATIVE_PID
            or integer(receipt.get("status"), f"receipt {sequence} status") != 0
            or receipt.get("adopted_core") is not False
            or integer(receipt.get("result_core_width"), f"receipt {sequence} core")
            != 0
            or receipt.get("result_core_mask_hex") != ZERO_RESULT_CORE_MASK_HEX
            or receipt.get("key_model_hex") is not None
            or integer(
                receipt.get("active_generation_before"),
                f"receipt {sequence} generation before",
            )
            != 0
            or integer(
                receipt.get("active_generation_after"),
                f"receipt {sequence} generation after",
            )
            != 0
            or receipt.get("expected_selector_order_sha256") != SELECTOR_ORDER_SHA256
            or receipt.get("observed_selector_order_sha256") != SELECTOR_ORDER_SHA256
        ):
            raise CheckpointError(f"receipt {sequence} differs")
    for sequence, (acknowledgement, receipt) in enumerate(
        zip(acknowledgements, receipts, strict=True)
    ):
        controller = mapping(
            acknowledgement.get("controller_ack"),
            f"ACK {sequence} controller",
        )
        observed = integer(
            receipt.get("observed_selector_generation"),
            f"receipt {sequence} generation",
        )
        generation = integer(
            acknowledgement.get("selector_generation"),
            f"ACK {sequence} generation",
        )
        if (
            acknowledgement.get("schema") != ACK_SCHEMA
            or integer(
                acknowledgement.get("receipt_sequence"),
                f"ACK {sequence} sequence",
            )
            != sequence
            or acknowledgement.get("receipt_ingested") is not True
            or acknowledgement.get("receipt_fsynced_before_ingest") is not True
            or acknowledgement.get("metadata_fsynced_before_ACK") is not True
            or acknowledgement.get("ACK_fsynced_before_next_command") is not True
            or acknowledgement.get("order_changed") is not False
            or acknowledgement.get("selector_order_sha256") != SELECTOR_ORDER_SHA256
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
            raise CheckpointError(f"ACK {sequence} differs")
    checkpoint, attempts = checkpoint_from_bounded_prefix(checkpoint_raw)
    for sequence, (attempt_value, acknowledgement, receipt_line) in enumerate(
        zip(attempts, acknowledgements, receipt_lines, strict=True)
    ):
        attempt = mapping(attempt_value, f"checkpoint attempt {sequence}")
        if (
            attempt.get("receipt_sha256") != sha256_bytes(receipt_line)
            or attempt.get("selector_ACK") != acknowledgement
        ):
            raise CheckpointError(f"checkpoint linkage {sequence} differs")
    parent_live = b"".join(live_lines[:449])
    parent_ack = b"".join(ack_lines[:448])
    if (
        len(parent_live) != 703_109
        or sha256_bytes(parent_live)
        != "26976f6a0a97c137aac397bcd0997b3d9aa2efee50f7c81cb9d67b437352a8b9"
        or len(parent_ack) != 287_396
        or sha256_bytes(parent_ack)
        != "812eff3a01734c27afbef07e47f055be76bd3ac4072e37443c7edaf880d10b68"
    ):
        raise CheckpointError("nested O1C-0196 prefixes differ")
    baseline = raw_window_medians(receipts, 0)
    if tuple(str(value) for value in baseline) != (
        BASELINE_P_PER_C,
        BASELINE_D_PER_C,
        BASELINE_W_PER_P,
    ):
        raise ImplementationDefect("score baseline differs")
    stable = validate_snapshot(
        horizon=455,
        pins=R455_PINS,
        live_lines=live_lines,
        receipt_lines=receipt_lines,
        receipts=receipts,
        ack_lines=ack_lines,
        acknowledgements=acknowledgements,
        checkpoint=checkpoint,
        attempts=attempts,
        checkpoint_raw=checkpoint_raw,
        baseline=baseline,
    )
    event = validate_snapshot(
        horizon=463,
        pins=R463_PINS,
        live_lines=live_lines,
        receipt_lines=receipt_lines,
        receipts=receipts,
        ack_lines=ack_lines,
        acknowledgements=acknowledgements,
        checkpoint=checkpoint,
        attempts=attempts,
        checkpoint_raw=checkpoint_raw,
        baseline=baseline,
    )
    stable_squared = cast(Fraction, stable["score_squared"])
    event_squared = cast(Fraction, event["score_squared"])
    if (
        stable_squared > RETAINED_K_MAXIMUM_SQUARED
        or event_squared != NEW_K_MAXIMUM_SQUARED
        or event_squared <= RETAINED_K_MAXIMUM_SQUARED
        or event_squared - RETAINED_K_MAXIMUM_SQUARED != K_SQUARED_DELTA_FROM_R447
    ):
        raise ImplementationDefect("r463 first strict-K chronology differs")
    return {
        "stable": stable,
        "event": event,
        "nested_O1C0196_prefix": {
            "LIVE": {
                "bytes": len(parent_live),
                "lines": parent_live.count(b"\n"),
                "sha256": sha256_bytes(parent_live),
            },
            "ACK": {
                "bytes": len(parent_ack),
                "lines": parent_ack.count(b"\n"),
                "sha256": sha256_bytes(parent_ack),
            },
        },
    }


def expected_full_pread_calls() -> tuple[tuple[Path, int, int], ...]:
    return (
        *tuple(
            (LIVE if stream == "LIVE" else ACKS, size, offset)
            for stream, size, offset in PARENT_PREAD_FIXTURE
        ),
        (LIVE, 728_213, 0),
        (ACKS, 297_668, 0),
    )


def pread_contract_document() -> dict[str, object]:
    calls = expected_full_pread_calls()
    if (
        len(calls) != FINAL_PREAD_CALLS
        or sum(size for stream, size, _ in PARENT_PREAD_FIXTURE if stream == "LIVE")
        != PARENT_LIVE_PREAD_BYTES
        or sum(size for stream, size, _ in PARENT_PREAD_FIXTURE if stream == "ACK")
        != PARENT_ACK_PREAD_BYTES
        or FINAL_LIVE_PREAD_BYTES + FINAL_ACK_PREAD_BYTES != FINAL_TOTAL_PREAD_BYTES
        or PARENT_ACK_VALIDATION_OCCURRENCES + 464 != FINAL_ACK_VALIDATION_OCCURRENCES
    ):
        raise ImplementationDefect("pread or ACK accounting differs")
    return {
        "ordered_full_pread_fixture": [
            {
                "ordinal": ordinal,
                "stream": "LIVE" if path == LIVE else "ACK",
                "bytes": size,
                "offset": offset,
            }
            for ordinal, (path, size, offset) in enumerate(calls, start=1)
        ],
        "current_O1C0198_layer": {
            "calls": 2,
            "LIVE": {"calls": 1, "bytes": 728_213},
            "ACK": {"calls": 1, "bytes": 297_668},
            "combined_bytes": 1_025_881,
        },
        "full_O1C0198_replay": {
            "calls": 26,
            "LIVE": {"calls": 13, "bytes": FINAL_LIVE_PREAD_BYTES},
            "ACK": {"calls": 13, "bytes": FINAL_ACK_PREAD_BYTES},
            "combined_bytes": FINAL_TOTAL_PREAD_BYTES,
        },
        "ACK_validation": {
            "parent_occurrences": PARENT_ACK_VALIDATION_OCCURRENCES,
            "current_occurrences": 464,
            "full_occurrences": FINAL_ACK_VALIDATION_OCCURRENCES,
            "unique_sequences": FINAL_UNIQUE_ACK_SEQUENCES,
        },
    }


def _public_snapshot(snapshot: Mapping[str, object]) -> dict[str, object]:
    return {key: value for key, value in snapshot.items() if key != "score_squared"}


def build_capsule() -> dict[str, object]:
    parent_capsule, _, _, parent_identity = validate_parent_artifacts()
    natural = validate_natural_sources()
    stable = mapping(natural.get("stable"), "r455 snapshot")
    event = mapping(natural.get("event"), "r463 snapshot")
    stable_score = mapping(stable.get("score_document"), "score 448")
    event_score = mapping(event.get("score_document"), "score 456")
    parent_trajectory = mapping(
        parent_capsule.get("trajectory"),
        "O1C-0196 trajectory",
    )
    parent_k = parent_trajectory.get("disjoint_K_through_r447")
    if not isinstance(parent_k, list):
        raise CheckpointError("O1C-0196 K trajectory differs")
    contract = pread_contract_document()
    final_live = mapping(event.get("LIVE_prefix"), "r463 LIVE")
    final_ack = mapping(event.get("ACK_prefix"), "r463 ACK")
    final_checkpoint = mapping(event.get("checkpoint_projection"), "r463 CP")
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": R463_PINS["recorded_at"],
        "classification": CLASSIFICATION,
        "classification_events": [
            {
                "trigger": "PREDEFINED_STRICT_NEW_K_MAXIMUM_EVENT",
                "receipt_horizon": EVENT_SEQUENCE,
                "block": "456..463",
                "sole_sealing_trigger": True,
                "fixed_fallback_coevent": False,
                "strictly_above_retained_r447_maximum": True,
                "terminal_or_SAT_coevent": False,
                "core_or_model_coevent": False,
            }
        ],
        "pinned_O1C0196": {
            **parent_identity,
            "capsule_path": str(O1C0196_CAPSULE.relative_to(ROOT)),
            "generator_path": str(O1C0196_GENERATOR.relative_to(ROOT)),
            "capsule_sha256": O1C0196_CAPSULE_SHA256,
            "generator_sha256": O1C0196_GENERATOR_SHA256,
            "capsule_bytes": O1C0196_CAPSULE_BYTES,
            "generator_bytes": O1C0196_GENERATOR_BYTES,
            "exact_committed_payload_and_contract_validated": True,
            "live_parent_regeneration_executed": False,
            "reason_parent_regeneration_not_executed": (
                "avoid checkpoint reads beyond the audited r463 boundary"
            ),
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": {
                "committed_parent_lineage": (
                    "twenty-four previously audited bounded LIVE/ACK preads"
                ),
                "current_O1C0198_layer": (
                    "one exact LIVE pread, one exact ACK pread, and one exact "
                    "checkpoint pread ending at attempt463"
                ),
                "full_lineage_LIVE_ACK_replay_contract": (
                    "twenty-six bounded LIVE/ACK preads; thirteen per stream"
                ),
            },
            "ordered_full_LIVE_ACK_pread_fixture": contract[
                "ordered_full_pread_fixture"
            ],
            "pread_accounting": contract,
            "prefix": dict(final_live),
            "nested_O1C0196_prefix": natural["nested_O1C0196_prefix"],
            "stable_r455": _public_snapshot(stable),
            "block_456_463": event["block"],
            "ACK_block_456_463": event["ACK_block"],
        },
        "receipt_and_process_provenance": {
            "native_pid": NATIVE_PID,
            "controller_pid_from_committed_lineage": CONTROLLER_PID,
            "PID_manifest_accessed": False,
            "receipt463": event["receipt"],
            "ACK463_selector_generation": event["ACK_selector_generation"],
            "ACK_prefix": dict(final_ack),
            "checkpoint_projection": dict(final_checkpoint),
            "checkpoint_raw_prefix": {
                "bytes": CHECKPOINT_RAW_PREFIX_BYTES,
                "ends_exactly_after_attempt": EVENT_SEQUENCE,
                "whole_prefix_sha256_claimed": False,
            },
            "access_mode": (
                "read-only exact bounded LIVE, ACK, and checkpoint preads; "
                "no PID-manifest read, process inspection, command, or signal"
            ),
        },
        "receipt_boundary": {
            "validated_status0_receipts": 464,
            "last_command_sequence": EVENT_SEQUENCE,
            "contiguous": True,
            "terminal_or_SAT_at_or_before_sequence463": False,
            "core_or_recovery_at_or_before_sequence463": False,
            "public_model_at_or_before_sequence463": False,
        },
        "windows": {
            "block_448_455": stable_score,
            "block_456_463": event_score,
        },
        "trajectory": {
            "disjoint_K_through_r463": [
                *parent_k,
                mapping(
                    mapping(stable_score.get("relative"), "r455 relative"),
                    "r455 relative",
                )["K"],
                NEW_K_MAXIMUM,
            ],
            "retained_r447_K_maximum": RETAINED_K_MAXIMUM,
            "retained_r447_K_maximum_float_hex": RETAINED_K_MAXIMUM_HEX,
            "retained_r447_K_maximum_squared": fraction_document(
                RETAINED_K_MAXIMUM_SQUARED
            ),
            "new_K_maximum_at_r463": NEW_K_MAXIMUM,
            "new_K_maximum_at_r463_float_hex": NEW_K_MAXIMUM_HEX,
            "new_K_maximum_at_r463_squared": fraction_document(NEW_K_MAXIMUM_SQUARED),
            "K_squared_delta_from_r447_maximum": fraction_document(
                K_SQUARED_DELTA_FROM_R447
            ),
            "first_strict_new_K_window_since_r447": "456..463",
            "resulting_pinned_K_maximum": NEW_K_MAXIMUM,
        },
        "next_sparse_observation": {
            "fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
            "fallback_retained_after_r463_maximum": True,
            "same_PID_continues_absent_native_terminal": True,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
        },
        "decision": {
            "strict_new_K_maximum": True,
            "new_K_maximum_r463_triggered": True,
            "new_K_maximum_is_sole_sealing_trigger": True,
            "fixed_fallback_r463_triggered": False,
            "fixed_fallback_sequence_retained": 479,
            "terminal_or_SAT_triggered": False,
            "core_or_recovery_triggered": False,
            "public_model_triggered": False,
            "process_action_authorized": False,
            "stop_authorized": False,
            "switch_authorized": False,
        },
        "timing_and_resources": {
            "scientific_call_wall_seconds": 0,
            "solver_calls": 0,
            "nested_parent_LIVE_ACK_pread_calls": 24,
            "current_layer_LIVE_ACK_pread_calls": 2,
            "current_layer_checkpoint_boundary_pread_calls": 1,
            "full_lineage_LIVE_ACK_pread_calls": 26,
            "full_lineage_LIVE_bytes": FINAL_LIVE_PREAD_BYTES,
            "full_lineage_ACK_bytes": FINAL_ACK_PREAD_BYTES,
            "full_lineage_combined_LIVE_ACK_pread_bytes": FINAL_TOTAL_PREAD_BYTES,
            "checkpoint_boundary_pread_bytes": CHECKPOINT_RAW_PREFIX_BYTES,
        },
        "claim_boundary": {
            "scientific_calls": 0,
            "solver_calls": 0,
            "live_process_inspections_or_signals": 0,
            "unique_ACK_sequences_covered": FINAL_UNIQUE_ACK_SEQUENCES,
            "nested_parent_ACK_validation_occurrences": (
                PARENT_ACK_VALIDATION_OCCURRENCES
            ),
            "current_layer_ACK_validation_occurrences": 464,
            "full_lineage_ACK_validation_occurrences": (
                FINAL_ACK_VALIDATION_OCCURRENCES
            ),
            "ACKs_written": 0,
            "strict_new_K_maximum_r463_claimed": True,
            "sole_trigger_semantics_claimed": True,
            "fixed_fallback_r463_claimed": False,
            "terminal_or_SAT_coevent_claimed": False,
            "core_or_model_coevent_claimed": False,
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
        "ACK_prefix_sha256": final_ack["sha256"],
        "checkpoint_projection_sha256": final_checkpoint["sha256"],
        "block_456_463_sha256": mapping(event.get("block"), "r463 block")["sha256"],
    }


def atomic_create(path: Path, payload: bytes) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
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


def verify_result(capsule: Mapping[str, object]) -> str:
    expected = result_bytes(capsule)
    observed = regular_bytes(RESULT, "sealed O1C-0198 capsule", require_0444=True)
    if observed != expected:
        raise CheckpointError("sealed O1C-0198 capsule differs from regeneration")
    return sha256_bytes(observed)


def status_document() -> dict[str, object]:
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "state": "COMMITTED_PARENT_AND_R463_SOLE_K_EVENT_READY_TO_SEAL",
        "event_sequence": EVENT_SEQUENCE,
        "next_fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
        "committed_parent_source_commit": O1C0196_SOURCE_COMMIT,
        "event_pins_resolved": True,
        "pread_contract_plan": pread_contract_document(),
        "checkpoint_boundary_pread_plan": {
            "calls": 1,
            "bytes": CHECKPOINT_RAW_PREFIX_BYTES,
            "ends_exactly_after_attempt": EVENT_SEQUENCE,
        },
        "result_filesystem_state_inspected": False,
        "LIVE_ACK_checkpoint_PID_or_process_access_by_status": False,
        "process_action_authorized": False,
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
