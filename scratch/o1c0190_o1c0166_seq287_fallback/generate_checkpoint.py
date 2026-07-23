#!/usr/bin/env python3
"""Regenerate and seal the natural O1C-0166 r287 fixed-fallback capsule."""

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
O1C0189_DIR = ROOT / "scratch/o1c0189_o1c0166_seq255_fallback"
O1C0189_CAPSULE = O1C0189_DIR / "O1C0189_O1C0166_SEQ255_FALLBACK_20260723.json"
O1C0189_GENERATOR = O1C0189_DIR / "generate_checkpoint.py"
RESULT = HERE / "O1C0190_O1C0166_SEQ287_FALLBACK_20260723.json"

SCHEMA = "o1c0190-o1c0166-seq287-fallback-checkpoint-v1"
ATTEMPT_ID = "O1C-0190"
FIXED_FALLBACK_SEQUENCE = 287
NEXT_FIXED_FALLBACK_SEQUENCE = 319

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

O1C0189_SOURCE_COMMIT = "d417fee8fcc56a0c9302b7aa38a429cfa155de12"
O1C0189_DIRECT_PARENT_COMMIT = "f24b89f0355fedf2787dd1af166bed26097fac5d"
O1C0188_DIRECT_PARENT_COMMIT = "6cc0df476f850b7dae9cb4a8e3d1d9fa452dc308"
O1C0187_SOURCE_COMMIT = "6c3ac644020d289819fbb27b5ebc2e5afc4b5aa8"
O1C0186_SOURCE_COMMIT = "c4411a064b7dcfa6e8c1f806fbc8b8d4ad4c6bd8"
O1C0185_SOURCE_COMMIT = "573ad3f0fe312432368151302fd72b977da6e22e"
O1C0185_DIRECT_PARENT_COMMIT = "6bb801b9794dcbce534f2d6f66aabf814c784d2a"
O1C0185_BRIDGE_PARENT_COMMIT = "e0422be2e13782e2c21523e1f862de81fa93fbb9"
O1C0183_SOURCE_COMMIT = "7fca50f88f43861d4056abb665431d5e96d41a03"
O1C0189_ANCESTRY = (
    O1C0189_SOURCE_COMMIT,
    O1C0189_DIRECT_PARENT_COMMIT,
    O1C0188_DIRECT_PARENT_COMMIT,
    O1C0187_SOURCE_COMMIT,
    O1C0186_SOURCE_COMMIT,
    O1C0185_SOURCE_COMMIT,
    O1C0185_DIRECT_PARENT_COMMIT,
    O1C0185_BRIDGE_PARENT_COMMIT,
    O1C0183_SOURCE_COMMIT,
)
O1C0189_ROOT_TREE = "7b65a1ce7815ccd1e23a69525dd0f30b866dc1f9"
O1C0189_SCRATCH_TREE = "ab092fd2bfed9939c9811b681cfd6937dd15b551"
O1C0189_CAPSULE_TREE = "a5f3d6de1c99d34168dc3de117d7388a18b746b6"
O1C0189_CAPSULE_GIT_BLOB = "a4213eb784fee2d501a6072009c9a17205013bc8"
O1C0189_GENERATOR_GIT_BLOB = "3e688ebb067fe9d5b927aa4d1c7c4fb6966996f7"
O1C0189_CAPSULE_BYTES = 25_502
O1C0189_GENERATOR_BYTES = 88_776
O1C0189_CAPSULE_SHA256 = (
    "97f6f0f4389798d8fbc65eed708c5647bfb17c36a96581679f626295f92d79c4"
)
O1C0189_GENERATOR_SHA256 = (
    "aee22c13392e005ff64823ad505c4f459c794020c791e587c8649bd8b41db449"
)
UNSEALABLE = "__AWAITING_COMMITTED_O1C0189_PARENT_PIN__"
COMMITTED_O1C0189_PINS: dict[str, object] = {
    "source_commit": O1C0189_SOURCE_COMMIT,
    "direct_parent_commit": O1C0189_DIRECT_PARENT_COMMIT,
    "root_tree": O1C0189_ROOT_TREE,
    "scratch_tree": O1C0189_SCRATCH_TREE,
    "capsule_directory_tree": O1C0189_CAPSULE_TREE,
    "capsule_git_blob_oid": O1C0189_CAPSULE_GIT_BLOB,
    "generator_git_blob_oid": O1C0189_GENERATOR_GIT_BLOB,
    "capsule_bytes": O1C0189_CAPSULE_BYTES,
    "generator_bytes": O1C0189_GENERATOR_BYTES,
    "capsule_sha256": O1C0189_CAPSULE_SHA256,
    "generator_sha256": O1C0189_GENERATOR_SHA256,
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
)
PARENT_LIVE_PREAD_BYTES = 1_758_463
PARENT_ACK_PREAD_BYTES = 717_940
PARENT_TOTAL_PREAD_BYTES = 2_476_403
PARENT_PREAD_CALLS = 10
PARENT_ACK_VALIDATION_OCCURRENCES = 1_120
PARENT_UNIQUE_ACK_SEQUENCES = 256
PINNED_K_MAXIMUM = 2.376537093971352
PINNED_K_MAXIMUM_HEX = "0x1.30325e142b3e3p+1"
PINNED_K_MAXIMUM_SQUARED = Fraction(
    343_568_826_580_407_482_880_000,
    60_830_944_122_266_382_384_983,
)

R287_PINS: dict[str, Any] = {
    "recorded_at": "2026-07-23T07:10:13+02:00",
    "LIVE": {
        "prefix_bytes": 452_061,
        "prefix_lines": 289,
        "prefix_sha256": "f11ae697862af247ec4906c2872e7a9abe346000be3abe949dc4f9c3c20da262",
        "receipt_count": 288,
        "block_280_287_bytes": 12_552,
        "block_280_287_sha256": "5d3bcf7368a162b5162e063d244955e79f4ea883f1dfec05f6c4c30cf40405cc",
    },
    "ACK": {
        "prefix_bytes": 184_676,
        "prefix_lines": 288,
        "prefix_sha256": "4ca78670b3ef8b58e183b585c538d40d4427ec2da1e1d68f32e7644d07bda0ad",
        "selector_generation_after_287": 1_986,
    },
    "checkpoint": {
        "attempt_count_covered": 288,
        "projection_bytes": 518_175,
        "projection_sha256": "56050f9e6dba8915e5ef8cc83b25d7778fd8b097c1330c6ac511ff51ee43195a",
    },
    "nested_r279": {
        "LIVE_prefix_bytes": 439_509,
        "LIVE_prefix_lines": 281,
        "LIVE_prefix_sha256": "1006f4851783857f24d59b68f4c12d59da47111356c61cd8e6a5dd7053a587cf",
        "ACK_prefix_bytes": 179_540,
        "ACK_prefix_lines": 280,
        "ACK_prefix_sha256": "5d2a92452215e6afb24585e69ad3f9f0bf5d383668dcae1e286b8c74dae649a9",
        "checkpoint_attempt_count": 280,
        "checkpoint_projection_bytes": 503_741,
        "checkpoint_projection_sha256": "02906f94612effa845283a839968c95d2858c5ee54880ec9068f3f7953e5436b",
        "block_272_279_bytes": 12_552,
        "block_272_279_sha256": "700c3ada5273429b2d80664cbca6ef7a5c5913f2901898b2334d12376c34e9ef",
    },
    "receipt287": {
        "line_bytes": 1_569,
        "line_sha256": "25ebda894a3846bb34a2e2a8c67062f542665c19f33e6ef97ff5ea074a73c8b3",
        "status": 0,
        "native_pid": NATIVE_PID,
        "adopted_core": False,
        "result_core_width": 0,
        "observed_selector_generation": 1_985,
        "key_model_hex": None,
    },
    "ACK287": {
        "line_bytes": 642,
        "line_sha256": "65ede1f7fe67908e74f2aca8dbc5c4aae58ff330bfeb5ef805a1410a159f6113",
        "selector_generation": 1_986,
    },
    "score280": {
        "document_bytes": 1_200,
        "document_sha256": "6aead31f311d1d089941049eb3822fb9578a764ca85b7ec56e04451ed08900a5",
        "propagations_per_conflict": "949773635215/8390656",
        "decisions_per_conflict": "40780745/33562624",
        "wall_us_per_propagation": "3521028159211717/18399767368823968",
        "RP": "1899547270430/1191070756951",
        "RD": "105017307136/33448367049",
        "RW": "1020821833032527181256387307367/2545614157504373812637697418372",
        "K_squared": "199485339118097760788480/39839371859827316107599",
        "K_squared_delta_from_pinned_max": "-953624068728980410532046868480/1488438732215636497268690131401",
        "K": 2.2376865449562344,
        "K_float_hex": "0x1.1e6c8340a4a43p+1",
        "guards": [True, True, True, True],
        "qualifies": True,
        "routing_state": "GREEN",
        "new_K_maximum_event": False,
    },
    "event": {
        "classification": "R287_FIXED_FALLBACK_DESCRIPTIVE_ONLY",
        "trigger": "FIXED_FALLBACK_SEQUENCE",
        "fixed_fallback_fires": True,
        "sole_sealing_trigger": True,
        "terminal_or_SAT_observed": False,
        "new_K_maximum_observed": False,
        "repeat_GREEN_observed": True,
        "block_272_279_all_guards_true": True,
        "block_280_287_all_guards_true": True,
        "adjacent_double_GREEN_branch": (
            "POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY"
        ),
        "productive_compounding_breadcrumb": True,
        "next_fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
    },
}


class CheckpointError(RuntimeError):
    """Fail-closed checkpoint error."""


class UnsealablePlaceholder(CheckpointError):
    """The final committed parent identity has not been supplied."""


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
    return mapping(R287_PINS.get(section), f"R287_PINS.{section}").get(field)


def unresolved_committed_parent_pins() -> tuple[str, ...]:
    return tuple(
        f"COMMITTED_O1C0189_PINS.{field}"
        for field, value in COMMITTED_O1C0189_PINS.items()
        if value == UNSEALABLE
    )


def require_committed_o1c0189_pins() -> None:
    unresolved = unresolved_committed_parent_pins()
    if unresolved:
        raise UnsealablePlaceholder(
            f"{len(unresolved)} committed O1C-0189 parent pins unresolved; "
            f"first={unresolved[0]}"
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
        *O1C0189_ANCESTRY,
        O1C0189_ROOT_TREE,
        O1C0189_SCRATCH_TREE,
        O1C0189_CAPSULE_TREE,
        O1C0189_CAPSULE_GIT_BLOB,
        O1C0189_GENERATOR_GIT_BLOB,
    )
    objects = read_git_objects(requested)
    expected_links = {
        O1C0189_SOURCE_COMMIT: (
            O1C0189_ROOT_TREE,
            (O1C0189_DIRECT_PARENT_COMMIT,),
        ),
        O1C0189_DIRECT_PARENT_COMMIT: (
            "3233f61927707175ca1056a6648438670a616f7c",
            (O1C0188_DIRECT_PARENT_COMMIT,),
        ),
        O1C0188_DIRECT_PARENT_COMMIT: (
            "2bd3c46dc6600cf5e44940128be8d70c725ff163",
            (O1C0187_SOURCE_COMMIT,),
        ),
        O1C0187_SOURCE_COMMIT: (
            "abd1d3046ef5fafecbe96542173c31a2cf3aee0d",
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
    for oid, expected in expected_links.items():
        kind, payload = objects[oid]
        if kind != "commit" or parse_commit(payload, oid) != expected:
            raise CheckpointError("O1C-0189 pinned ancestry differs")
    if objects[O1C0183_SOURCE_COMMIT][0] != "commit":
        raise CheckpointError("O1C-0183 ancestry anchor is not a commit")
    root_kind, root_payload = objects[O1C0189_ROOT_TREE]
    scratch_kind, scratch_payload = objects[O1C0189_SCRATCH_TREE]
    capsule_tree_kind, capsule_tree_payload = objects[O1C0189_CAPSULE_TREE]
    if (
        root_kind != "tree"
        or scratch_kind != "tree"
        or capsule_tree_kind != "tree"
        or parse_tree(root_payload, "O1C-0189 root tree").get("scratch")
        != ("40000", O1C0189_SCRATCH_TREE)
        or parse_tree(scratch_payload, "O1C-0189 scratch tree").get(
            "o1c0189_o1c0166_seq255_fallback"
        )
        != ("40000", O1C0189_CAPSULE_TREE)
    ):
        raise CheckpointError("O1C-0189 pinned tree path differs")
    entries = parse_tree(capsule_tree_payload, "O1C-0189 capsule tree")
    if (
        entries.get(O1C0189_CAPSULE.name) != ("100644", O1C0189_CAPSULE_GIT_BLOB)
        or entries.get(O1C0189_GENERATOR.name) != ("100644", O1C0189_GENERATOR_GIT_BLOB)
        or objects[O1C0189_CAPSULE_GIT_BLOB] != ("blob", capsule_payload)
        or objects[O1C0189_GENERATOR_GIT_BLOB] != ("blob", generator_payload)
        or git_blob_oid(capsule_payload) != O1C0189_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0189_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0189 committed blob identity differs")
    return {
        "source_commit": O1C0189_SOURCE_COMMIT,
        "direct_parent_commit": O1C0189_DIRECT_PARENT_COMMIT,
        "ancestry_path_to_O1C0183_inclusive": list(O1C0189_ANCESTRY),
        "root_tree": O1C0189_ROOT_TREE,
        "scratch_tree": O1C0189_SCRATCH_TREE,
        "capsule_directory_tree": O1C0189_CAPSULE_TREE,
        "capsule_git_blob_oid": O1C0189_CAPSULE_GIT_BLOB,
        "generator_git_blob_oid": O1C0189_GENERATOR_GIT_BLOB,
        "capsule_git_mode": "100644",
        "generator_git_mode": "100644",
    }


def validate_parent_artifacts() -> tuple[
    Mapping[str, Any], bytes, bytes, dict[str, object]
]:
    require_committed_o1c0189_pins()
    capsule_payload = pinned_bytes(
        O1C0189_CAPSULE,
        O1C0189_CAPSULE_SHA256,
        "O1C-0189 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0189_GENERATOR,
        O1C0189_GENERATOR_SHA256,
        "O1C-0189 generator",
        require_0444=False,
    )
    if (
        len(capsule_payload) != O1C0189_CAPSULE_BYTES
        or len(generator_payload) != O1C0189_GENERATOR_BYTES
    ):
        raise CheckpointError("O1C-0189 local artifact size differs")
    identity = validate_parent_git_identity(capsule_payload, generator_payload)
    capsule = strict_json(capsule_payload, "O1C-0189 capsule")
    source = mapping(capsule.get("source"), "O1C-0189 source")
    prefix = mapping(source.get("prefix"), "O1C-0189 prefix")
    generator = mapping(capsule.get("generator"), "O1C-0189 generator")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0189 policy")
    trajectory = mapping(capsule.get("trajectory"), "O1C-0189 trajectory")
    resources = mapping(capsule.get("timing_and_resources"), "O1C-0189 resources")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0189 claims")
    decision = mapping(capsule.get("decision"), "O1C-0189 decision")
    if (
        capsule.get("schema") != "o1c0189-o1c0166-seq255-fallback-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0189"
        or capsule.get("classification") != "IMMUTABLE_ZERO_SCIENCE_R255_FIXED_FALLBACK"
        or prefix
        != {
            "bytes": 401_853,
            "line_count": 257,
            "sha256": "1fc7711f5cf9485db1ffb1a744892316685f0d7f7d1315f340b5fa3255ab238e",
        }
        or capsule.get("ACK_prefix_sha256")
        != "4cac99dc6db1b18733c3506f9b9e12433a68cfe48972e8ddbebd28efde299b43"
        or generator.get("sha256") != O1C0189_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != FIXED_FALLBACK_SEQUENCE
        or trajectory.get("pinned_K_maximum_at_r247_retained") != PINNED_K_MAXIMUM
        or resources.get("full_regeneration_pread_calls") != PARENT_PREAD_CALLS
        or resources.get("full_regeneration_LIVE_bytes") != PARENT_LIVE_PREAD_BYTES
        or resources.get("full_regeneration_ACK_bytes") != PARENT_ACK_PREAD_BYTES
        or resources.get("full_regeneration_combined_pread_bytes")
        != PARENT_TOTAL_PREAD_BYTES
        or claims.get("unique_ACK_sequences_covered") != PARENT_UNIQUE_ACK_SEQUENCES
        or claims.get("full_regeneration_ACK_validation_occurrences")
        != PARENT_ACK_VALIDATION_OCCURRENCES
        or decision.get("fixed_fallback_is_sole_sealing_trigger") is not True
        or decision.get("adjacent_double_GREEN_breadcrumb_observed") is not True
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0189 pinned capsule contract differs")
    return capsule, capsule_payload, generator_payload, identity


_PARENT: Any | None = None


def load_o1c0189() -> tuple[Mapping[str, Any], Any, dict[str, object]]:
    global _PARENT
    capsule, capsule_payload, generator_payload, identity = validate_parent_artifacts()
    if _PARENT is None:
        name = "_o1c0189_pinned_aee22c13"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0189_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0189_GENERATOR), "exec"),
                module.__dict__,
            )
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _PARENT = module
    try:
        regenerated = _PARENT.result_bytes(_PARENT.build_capsule())
    except _PARENT.CheckpointError as error:
        raise CheckpointError(f"O1C-0189 regeneration failed: {error}") from error
    if regenerated != capsule_payload:
        raise CheckpointError("O1C-0189 capsule does not regenerate exactly")
    return capsule, _PARENT, identity


def validate_score280(document: Mapping[str, Any], exact: Mapping[str, Any]) -> None:
    pins = mapping(R287_PINS.get("score280"), "R287_PINS.score280")
    fields = (
        "propagations_per_conflict",
        "decisions_per_conflict",
        "wall_us_per_propagation",
        "RP",
        "RD",
        "RW",
        "K_squared",
    )
    observed_score = exact.get("K_squared")
    if not isinstance(observed_score, Fraction):
        raise ImplementationDefect("block 280 score is not exact")
    if (
        len(canonical_bytes(document))
        != integer(pins.get("document_bytes"), "score280 document bytes")
        or sha256_bytes(canonical_bytes(document))
        != string(pins.get("document_sha256"), "score280 document SHA")
        or any(
            str(exact.get(field)) != string(pins.get(field), f"score280 {field}")
            for field in fields
        )
        or exact.get("K") != pins.get("K")
        or exact.get("K_float_hex") != pins.get("K_float_hex")
        or exact.get("guards") != pins.get("guards")
        or exact.get("qualifies") is not True
        or exact.get("routing_state") != "GREEN"
        or observed_score >= PINNED_K_MAXIMUM_SQUARED
        or str(observed_score - PINNED_K_MAXIMUM_SQUARED)
        != pins.get("K_squared_delta_from_pinned_max")
        or pins.get("new_K_maximum_event") is not False
    ):
        raise ImplementationDefect("block 280..287 exact score differs")


def validate_natural_r287_sources(parent: Any) -> dict[str, object]:
    require_committed_o1c0189_pins()
    live_size = integer(pin("LIVE", "prefix_bytes"), "r287 LIVE bytes")
    live_lines = integer(pin("LIVE", "prefix_lines"), "r287 LIVE lines")
    live_sha = string(pin("LIVE", "prefix_sha256"), "r287 LIVE SHA")
    live_raw = pread_exact(LIVE, live_size, "O1C-0166 LIVE header+r0..287")
    if (
        sha256_bytes(live_raw) != live_sha
        or not live_raw.endswith(b"\n")
        or live_raw.count(b"\n") != live_lines
    ):
        raise CheckpointError("O1C-0166 LIVE header+r0..287 differs")
    lines = tuple(live_raw.splitlines(keepends=True))
    if len(lines) != 289:
        raise CheckpointError("O1C-0166 LIVE r287 framing differs")
    header = strict_json(lines[0], "O1C-0166 LIVE header")
    receipt_lines = lines[1:]
    receipts = tuple(
        strict_json(line, f"O1C-0166 receipt {sequence}")
        for sequence, line in enumerate(receipt_lines)
    )
    if (
        header.get("schema") != LIVE_HEADER_SCHEMA
        or integer(header.get("native_pid"), "LIVE header native PID") != NATIVE_PID
        or integer(header.get("query_limit"), "LIVE header query limit") != 512
        or len(receipts) != 288
    ):
        raise CheckpointError("O1C-0166 LIVE r287 header or count differs")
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

    parent_prefix = b"".join(lines[:257])
    if (
        len(parent_prefix) != 401_853
        or sha256_bytes(parent_prefix)
        != "1fc7711f5cf9485db1ffb1a744892316685f0d7f7d1315f340b5fa3255ab238e"
    ):
        raise CheckpointError("r287 nested O1C-0189 LIVE prefix differs")
    nested = mapping(R287_PINS.get("nested_r279"), "R287_PINS.nested_r279")
    nested_live = b"".join(
        lines[: integer(nested.get("LIVE_prefix_lines"), "r279 lines")]
    )
    if len(nested_live) != integer(
        nested.get("LIVE_prefix_bytes"), "r279 bytes"
    ) or sha256_bytes(nested_live) != string(
        nested.get("LIVE_prefix_sha256"), "r279 LIVE SHA"
    ):
        raise CheckpointError("r287 nested r279 LIVE prefix differs")
    for start, expected_bytes_field, expected_sha_field in (
        (272, "block_272_279_bytes", "block_272_279_sha256"),
        (280, "block_280_287_bytes", "block_280_287_sha256"),
    ):
        block = b"".join(receipt_lines[start : start + 8])
        source = nested if start == 272 else mapping(R287_PINS["LIVE"], "r287 LIVE")
        if len(block) != integer(
            source.get(expected_bytes_field), f"block {start} bytes"
        ) or sha256_bytes(block) != string(
            source.get(expected_sha_field), f"block {start} SHA"
        ):
            raise CheckpointError(f"block {start}..{start + 7} differs")
    receipt_pin = mapping(R287_PINS.get("receipt287"), "R287_PINS.receipt287")
    if (
        len(receipt_lines[-1])
        != integer(receipt_pin.get("line_bytes"), "receipt287 bytes")
        or sha256_bytes(receipt_lines[-1])
        != string(receipt_pin.get("line_sha256"), "receipt287 SHA")
        or any(
            receipts[-1].get(field) != receipt_pin.get(field)
            for field in (
                "status",
                "native_pid",
                "adopted_core",
                "result_core_width",
                "observed_selector_generation",
                "key_model_hex",
            )
        )
    ):
        raise CheckpointError("receipt287 exact boundary differs")

    baseline = parent.raw_window_medians(receipts, 0)
    score_documents: dict[int, Mapping[str, Any]] = {}
    score_exact: dict[int, Mapping[str, Any]] = {}
    for start in (256, 264, 272, 280):
        document, exact = parent.score_document(receipts, start, baseline)
        score_documents[start] = document
        score_exact[start] = exact
    validate_score280(score_documents[280], score_exact[280])
    score_squared_values = tuple(
        exact.get("K_squared") for exact in score_exact.values()
    )
    if (
        any(not isinstance(value, Fraction) for value in score_squared_values)
        or any(
            value > PINNED_K_MAXIMUM_SQUARED
            for value in score_squared_values
            if isinstance(value, Fraction)
        )
        or score_exact[272].get("qualifies") is not True
        or score_exact[280].get("qualifies") is not True
        or score_exact[272].get("routing_state") != "GREEN"
        or score_exact[280].get("routing_state") != "GREEN"
    ):
        raise ImplementationDefect("r287 score chronology or adjacent GREEN differs")

    ack_size = integer(pin("ACK", "prefix_bytes"), "r287 ACK bytes")
    ack_lines = integer(pin("ACK", "prefix_lines"), "r287 ACK lines")
    ack_sha = string(pin("ACK", "prefix_sha256"), "r287 ACK SHA")
    ack_raw = pread_exact(ACKS, ack_size, "O1C-0166 ACK0..287")
    if (
        sha256_bytes(ack_raw) != ack_sha
        or not ack_raw.endswith(b"\n")
        or ack_raw.count(b"\n") != ack_lines
    ):
        raise CheckpointError("O1C-0166 ACK0..287 differs")
    ack_line_values = tuple(ack_raw.splitlines(keepends=True))
    ack_objects = tuple(
        strict_json(line, f"O1C-0166 ACK {sequence}")
        for sequence, line in enumerate(ack_line_values)
    )
    if len(ack_objects) != 288:
        raise CheckpointError("O1C-0166 ACK r287 framing differs")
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
    nested_ack = b"".join(
        ack_line_values[: integer(nested.get("ACK_prefix_lines"), "r279 ACK lines")]
    )
    if len(nested_ack) != integer(
        nested.get("ACK_prefix_bytes"), "r279 ACK bytes"
    ) or sha256_bytes(nested_ack) != string(
        nested.get("ACK_prefix_sha256"), "r279 ACK SHA"
    ):
        raise CheckpointError("r287 nested r279 ACK prefix differs")
    ack287_pin = mapping(R287_PINS.get("ACK287"), "R287_PINS.ACK287")
    if (
        len(ack_line_values[-1])
        != integer(ack287_pin.get("line_bytes"), "ACK287 bytes")
        or sha256_bytes(ack_line_values[-1])
        != string(ack287_pin.get("line_sha256"), "ACK287 SHA")
        or integer(ack_objects[-1].get("selector_generation"), "ACK287 generation")
        != integer(ack287_pin.get("selector_generation"), "pinned ACK287 generation")
        or ack_objects[-1].get("recorded_at") != R287_PINS.get("recorded_at")
    ):
        raise CheckpointError("ACK287 exact boundary differs")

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
    attempts_value = checkpoint.get("attempts")
    if (
        checkpoint.get("schema") != CHECKPOINT_SCHEMA
        or checkpoint.get("attempt_id") != CHECKPOINT_ATTEMPT_ID
        or integer(checkpoint.get("native_pid"), "checkpoint native PID") != NATIVE_PID
        or checkpoint.get("single_native_pid") is not True
        or checkpoint.get("same_solver_instance") is not True
        or integer(checkpoint.get("active_generation"), "checkpoint generation") != 0
        or not isinstance(attempts_value, list)
        or len(attempts_value) < 288
    ):
        raise CheckpointError("O1C-0166 checkpoint identity or horizon differs")
    attempts = attempts_value[:288]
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
    projection_payload = canonical_bytes(projection).removesuffix(b"\n")
    checkpoint_pin = mapping(R287_PINS.get("checkpoint"), "R287_PINS.checkpoint")
    if len(projection_payload) != integer(
        checkpoint_pin.get("projection_bytes"), "checkpoint bytes"
    ) or sha256_bytes(projection_payload) != string(
        checkpoint_pin.get("projection_sha256"), "checkpoint SHA"
    ):
        raise CheckpointError("O1C-0166 checkpoint r287 projection differs")
    nested_projection = {**projection, "attempts": attempts[:280]}
    nested_projection_payload = canonical_bytes(nested_projection).removesuffix(b"\n")
    if len(nested_projection_payload) != integer(
        nested.get("checkpoint_projection_bytes"), "r279 checkpoint bytes"
    ) or sha256_bytes(nested_projection_payload) != string(
        nested.get("checkpoint_projection_sha256"), "r279 checkpoint SHA"
    ):
        raise CheckpointError("O1C-0166 checkpoint r279 projection differs")
    for sequence, (attempt_value, ack, receipt_line) in enumerate(
        zip(attempts, ack_objects, receipt_lines, strict=True)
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

    return {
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
            "semantics": (
                "strict whole-current-file JSON parse, then deterministic "
                "attempts[:288] semantic projection"
            ),
        },
        "receipt287": dict(receipt_pin),
        "ACK287_selector_generation": ack_objects[-1]["selector_generation"],
        "score_documents": {
            f"block_{start}_{start + 7}": document
            for start, document in score_documents.items()
        },
        "score_exact": score_exact,
        "PID_manifest_sha256": PID_MANIFEST_SHA256,
    }


def expected_full_pread_calls() -> tuple[tuple[Path, int, int], ...]:
    paths = {"LIVE": LIVE.resolve(), "ACK": ACKS.resolve()}
    return (
        *tuple(
            (paths[kind], size, offset) for kind, size, offset in PARENT_PREAD_FIXTURE
        ),
        (LIVE.resolve(), integer(pin("LIVE", "prefix_bytes"), "r287 LIVE"), 0),
        (ACKS.resolve(), integer(pin("ACK", "prefix_bytes"), "r287 ACK"), 0),
    )


def pread_contract_document() -> dict[str, object]:
    live_bytes = integer(pin("LIVE", "prefix_bytes"), "r287 LIVE bytes")
    ack_bytes = integer(pin("ACK", "prefix_bytes"), "r287 ACK bytes")
    return {
        "nested_O1C0189_regeneration": {
            "calls": 10,
            "LIVE": {"calls": 5, "bytes": PARENT_LIVE_PREAD_BYTES},
            "ACK": {"calls": 5, "bytes": PARENT_ACK_PREAD_BYTES},
            "combined_bytes": PARENT_TOTAL_PREAD_BYTES,
        },
        "current_O1C0190_layer": {
            "calls": 2,
            "LIVE": {"calls": 1, "bytes": live_bytes},
            "ACK": {"calls": 1, "bytes": ack_bytes},
            "combined_bytes": live_bytes + ack_bytes,
        },
        "full_O1C0190_regeneration": {
            "calls": 12,
            "LIVE": {"calls": 6, "bytes": PARENT_LIVE_PREAD_BYTES + live_bytes},
            "ACK": {"calls": 6, "bytes": PARENT_ACK_PREAD_BYTES + ack_bytes},
            "combined_bytes": PARENT_TOTAL_PREAD_BYTES + live_bytes + ack_bytes,
        },
    }


def build_capsule() -> dict[str, object]:
    require_committed_o1c0189_pins()
    parent_capsule, parent, parent_identity = load_o1c0189()
    natural = validate_natural_r287_sources(parent)
    score_documents = mapping(natural.get("score_documents"), "r287 score documents")
    score_exact_value = natural.get("score_exact")
    if not isinstance(score_exact_value, Mapping):
        raise ImplementationDefect("r287 exact score map differs")
    score_exact = cast(Mapping[int, Mapping[str, Any]], score_exact_value)
    event = mapping(R287_PINS.get("event"), "R287_PINS.event")
    if (
        event.get("classification") != "R287_FIXED_FALLBACK_DESCRIPTIVE_ONLY"
        or event.get("trigger") != "FIXED_FALLBACK_SEQUENCE"
        or event.get("fixed_fallback_fires") is not True
        or event.get("sole_sealing_trigger") is not True
        or event.get("terminal_or_SAT_observed") is not False
        or event.get("new_K_maximum_observed") is not False
        or event.get("adjacent_double_GREEN_branch")
        != "POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY"
        or event.get("productive_compounding_breadcrumb") is not True
    ):
        raise ImplementationDefect("natural r287 event classification differs")
    parent_trajectory = mapping(parent_capsule.get("trajectory"), "parent trajectory")
    parent_k = parent_trajectory.get("disjoint_K_through_r255")
    if (
        not isinstance(parent_k, list)
        or len(parent_k) != 31
        or parent_trajectory.get("pinned_K_maximum_at_r247_retained")
        != PINNED_K_MAXIMUM
    ):
        raise ImplementationDefect("O1C-0189 trajectory differs")
    current_k = [
        mapping(score_exact.get(start), f"score {start} exact").get("K")
        for start in (256, 264, 272, 280)
    ]
    contract = pread_contract_document()
    full = mapping(contract.get("full_O1C0190_regeneration"), "full contract")
    if (
        full.get("calls") != 12
        or full.get("LIVE") != {"calls": 6, "bytes": 2_210_524}
        or full.get("ACK") != {"calls": 6, "bytes": 902_616}
        or full.get("combined_bytes") != 3_113_140
    ):
        raise ImplementationDefect("full O1C-0190 read accounting differs")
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
    nested = mapping(R287_PINS.get("nested_r279"), "R287_PINS.nested_r279")
    score280 = mapping(score_documents.get("block_280_287"), "block 280..287")
    score272 = mapping(score_documents.get("block_272_279"), "block 272..279")
    delta280 = (
        Fraction(
            string(
                mapping(score280.get("relative"), "score280 relative")
                .get("K_squared", {})
                .get("fraction"),
                "score280 K-squared",
            )
        )
        - PINNED_K_MAXIMUM_SQUARED
    )
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": string(R287_PINS.get("recorded_at"), "recorded_at"),
        "classification": "IMMUTABLE_ZERO_SCIENCE_R287_FIXED_FALLBACK",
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
                "blocks": ["272..279", "280..287"],
                "classification": ("POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY"),
                "descriptive_only": True,
                "sealing_trigger": False,
                "stop_switch_or_recovery_authorized": False,
            },
        ],
        "pinned_O1C0189": {
            **parent_identity,
            "capsule_path": str(O1C0189_CAPSULE.relative_to(ROOT)),
            "generator_path": str(O1C0189_GENERATOR.relative_to(ROOT)),
            "capsule_sha256": O1C0189_CAPSULE_SHA256,
            "generator_sha256": O1C0189_GENERATOR_SHA256,
            "capsule_bytes": O1C0189_CAPSULE_BYTES,
            "generator_bytes": O1C0189_GENERATOR_BYTES,
            "exact_regeneration": True,
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": {
                "nested_parent_regeneration": (
                    "committed O1C-0189 exact regeneration performs ten "
                    "bounded LIVE/ACK preads from offset zero"
                ),
                "current_O1C0190_layer": (
                    "one exact bounded LIVE pread and one exact bounded ACK "
                    "pread from offset zero"
                ),
                "full_O1C0190_regeneration": (
                    "twelve LIVE/ACK preads from offset zero; six per stream"
                ),
            },
            "ordered_full_pread_fixture": calls,
            "pread_accounting": contract,
            "prefix": natural["LIVE_prefix"],
            "nested_r279_prefix": {
                "LIVE": {
                    "bytes": nested["LIVE_prefix_bytes"],
                    "line_count": nested["LIVE_prefix_lines"],
                    "sha256": nested["LIVE_prefix_sha256"],
                },
                "ACK": {
                    "bytes": nested["ACK_prefix_bytes"],
                    "line_count": nested["ACK_prefix_lines"],
                    "sha256": nested["ACK_prefix_sha256"],
                },
                "checkpoint": {
                    "attempts": nested["checkpoint_attempt_count"],
                    "bytes": nested["checkpoint_projection_bytes"],
                    "sha256": nested["checkpoint_projection_sha256"],
                },
            },
            "blocks": {
                "272..279": {
                    "bytes": nested["block_272_279_bytes"],
                    "sha256": nested["block_272_279_sha256"],
                },
                "280..287": {
                    "bytes": pin("LIVE", "block_280_287_bytes"),
                    "sha256": pin("LIVE", "block_280_287_sha256"),
                },
            },
        },
        "receipt_and_process_provenance": {
            "native_pid": NATIVE_PID,
            "controller_pid": CONTROLLER_PID,
            "PID_manifest_sha256": PID_MANIFEST_SHA256,
            "receipt287": natural["receipt287"],
            "ACK287_selector_generation": natural["ACK287_selector_generation"],
            "ACK_prefix": natural["ACK_prefix"],
            "checkpoint_projection": natural["checkpoint_projection"],
            "access_mode": (
                "read-only bounded LIVE/ACK and strict whole-current-checkpoint "
                "validation; no process inspection, writes, commands, or signals"
            ),
        },
        "receipt_boundary": {
            "validated_status0_receipts": 288,
            "last_command_sequence": FIXED_FALLBACK_SEQUENCE,
            "contiguous": True,
            "terminal_or_SAT_at_or_before_sequence287": False,
            "core_or_recovery_at_or_before_sequence287": False,
        },
        "windows": dict(score_documents),
        "trajectory": {
            "disjoint_K_through_r287": [*parent_k, *current_k],
            "pinned_K_maximum_at_r247_retained": PINNED_K_MAXIMUM,
            "pinned_K_maximum_float_hex": PINNED_K_MAXIMUM_HEX,
            "pinned_K_maximum_squared": fraction_document(PINNED_K_MAXIMUM_SQUARED),
            "block_280_287_K": mapping(
                score280.get("relative"), "score280 relative"
            ).get("K"),
            "block_280_287_K_squared_delta_from_r247_maximum": fraction_document(
                delta280
            ),
            "new_K_maximum_through_r287": False,
        },
        "productive_compounding_breadcrumb": {
            "fixed_blocks": {
                "272..279": score272,
                "280..287": score280,
            },
            "outcome": "POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY",
            "both_blocks_GREEN": True,
            "descriptive_only": True,
            "causal_or_endpoint_predictive_claimed": False,
            "stop_switch_or_recovery_authorized": False,
        },
        "next_sparse_observation": {
            "seal_on": [
                "natural nonzero/terminal status or public SAT model",
                f"new K maximum above {PINNED_K_MAXIMUM}",
                f"fixed fallback sequence {NEXT_FIXED_FALLBACK_SEQUENCE}",
            ],
            "fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
            "same_PID_continues_absent_native_terminal": True,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
        },
        "decision": {
            "fixed_fallback_r287_triggered": True,
            "fixed_fallback_is_sole_sealing_trigger": True,
            "adjacent_double_GREEN_breadcrumb_observed": True,
            "adjacent_double_GREEN_is_sealing_trigger": False,
            "repeat_GREEN_observed": True,
            "new_K_maximum_r287_triggered": False,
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
            "full_regeneration_pread_calls": 12,
            "full_regeneration_LIVE_bytes": 2_210_524,
            "full_regeneration_ACK_bytes": 902_616,
            "full_regeneration_combined_pread_bytes": 3_113_140,
        },
        "claim_boundary": {
            "scientific_calls": 0,
            "solver_calls": 0,
            "live_process_inspections_or_signals": 0,
            "unique_ACK_sequences_covered": 288,
            "nested_parent_ACK_validation_occurrences": (
                PARENT_ACK_VALIDATION_OCCURRENCES
            ),
            "current_layer_ACK_validation_occurrences": 288,
            "full_regeneration_ACK_validation_occurrences": 1_408,
            "ACKs_written": 0,
            "same_horizon_scores_fabricated": False,
            "fixed_fallback_r287_claimed": True,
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
        "ACK_prefix_sha256": pin("ACK", "prefix_sha256"),
        "checkpoint_projection_sha256": pin("checkpoint", "projection_sha256"),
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
    actual = regular_bytes(RESULT, "immutable O1C-0190 capsule", require_0444=True)
    if actual != result_bytes(value):
        raise CheckpointError("immutable O1C-0190 capsule differs from regeneration")
    return sha256_bytes(actual)


def status_document() -> dict[str, object]:
    unresolved = unresolved_committed_parent_pins()
    return {
        "attempt_id": ATTEMPT_ID,
        "state": (
            "UNSEALABLE_COMMITTED_O1C0189_PINS_MISSING"
            if unresolved
            else "COMMITTED_PARENT_RESOLVED_R287_READY_FOR_WRITE_OR_VERIFY"
        ),
        "fixed_fallback_sequence": FIXED_FALLBACK_SEQUENCE,
        "next_fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
        "committed_parent_source_commit": O1C0189_SOURCE_COMMIT,
        "unresolved_parent_count": len(unresolved),
        "unresolved_parent_fields": list(unresolved),
        "result_filesystem_state_inspected": False,
        "LIVE_ACK_checkpoint_PID_or_process_access_by_status": False,
        "pread_contract": pread_contract_document(),
    }


def main(argv: Sequence[str] | None = None) -> int:
    effective_argv = tuple(sys.argv[1:] if argv is None else argv)
    if "--write" in effective_argv or "--verify" in effective_argv:
        try:
            require_committed_o1c0189_pins()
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
