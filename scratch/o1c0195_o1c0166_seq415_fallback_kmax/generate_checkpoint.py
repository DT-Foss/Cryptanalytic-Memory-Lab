#!/usr/bin/env python3
"""Seal the natural O1C-0166 r415 fallback plus strict new-K coevent."""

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
O1C0194_DIR = ROOT / "scratch/o1c0194_o1c0166_seq407_kmax"
O1C0194_CAPSULE = O1C0194_DIR / "O1C0194_O1C0166_SEQ407_KMAX_20260723.json"
O1C0194_GENERATOR = O1C0194_DIR / "generate_checkpoint.py"
RESULT = HERE / "O1C0195_O1C0166_SEQ415_FALLBACK_KMAX_20260723.json"

SCHEMA = "o1c0195-o1c0166-seq415-fallback-kmax-checkpoint-v1"
ATTEMPT_ID = "O1C-0195"
EVENT_SEQUENCE = 415
NEXT_FIXED_FALLBACK_SEQUENCE = 447
SCORE_START = 408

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
ZERO_RESULT_CORE_MASK_HEX = "0" * 64

O1C0194_SOURCE_COMMIT = "30ab5de8d0df8c94c037cb2c64b9e87e772bcd1b"
O1C0194_DIRECT_PARENT_COMMIT = "3d71c6de67e302aebab725d0b042003cf1cff83a"
O1C0194_ANCESTRY = (
    O1C0194_SOURCE_COMMIT,
    O1C0194_DIRECT_PARENT_COMMIT,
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
O1C0183_SOURCE_COMMIT = O1C0194_ANCESTRY[-1]
O1C0194_ROOT_TREE = "f1edf2f55f0f20ece7bd0df487f4071b9999874e"
O1C0194_SCRATCH_TREE = "e73d040893982e5931bde28b0113f3953f6fd841"
O1C0194_CAPSULE_TREE = "b3f7d88c26b1c20e97d2edd343e931889ddfe4bc"
O1C0194_CAPSULE_GIT_BLOB = "32de3867bfb19a96c63e7c73810cb369c242fb1e"
O1C0194_GENERATOR_GIT_BLOB = "1646357d908a1c5cd93b1cd21d79acb4c5a05f30"
O1C0194_CAPSULE_BYTES = 28_262
O1C0194_GENERATOR_BYTES = 74_996
O1C0194_CAPSULE_SHA256 = (
    "f733263baeec59db5f008ace5aa3c0e7d6268f2f0fdd7b6de44bd26e4df0b43b"
)
O1C0194_GENERATOR_SHA256 = (
    "79681399c6c3fc5989ddba23f2e70fdad21ec060aa9e2ec2a87c973e608ffa09"
)
COMMITTED_O1C0194_PINS: dict[str, object] = {
    "source_commit": O1C0194_SOURCE_COMMIT,
    "direct_parent_commit": O1C0194_DIRECT_PARENT_COMMIT,
    "root_tree": O1C0194_ROOT_TREE,
    "scratch_tree": O1C0194_SCRATCH_TREE,
    "capsule_directory_tree": O1C0194_CAPSULE_TREE,
    "capsule_git_blob_oid": O1C0194_CAPSULE_GIT_BLOB,
    "generator_git_blob_oid": O1C0194_GENERATOR_GIT_BLOB,
    "capsule_bytes": O1C0194_CAPSULE_BYTES,
    "generator_bytes": O1C0194_GENERATOR_BYTES,
    "capsule_sha256": O1C0194_CAPSULE_SHA256,
    "generator_sha256": O1C0194_GENERATOR_SHA256,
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
    ("LIVE", 602_692, 0),
    ("ACK", 246_308, 0),
    ("LIVE", 640_348, 0),
    ("ACK", 261_716, 0),
)
PARENT_LIVE_PREAD_BYTES = 4_508_314
PARENT_ACK_PREAD_BYTES = 1_841_624
PARENT_TOTAL_PREAD_BYTES = 6_349_938
PARENT_PREAD_CALLS = 20
PARENT_ACK_VALIDATION_OCCURRENCES = 2_872
PARENT_UNIQUE_ACK_SEQUENCES = 408
FINAL_PREAD_CALLS = 22
FINAL_LIVE_PREAD_CALLS = 11
FINAL_ACK_PREAD_CALLS = 11
FINAL_ACK_VALIDATION_OCCURRENCES = 3_288
FINAL_UNIQUE_ACK_SEQUENCES = 416

PARENT_K_MAXIMUM = 2.3888807614847307
PARENT_K_MAXIMUM_HEX = "0x1.31c6d8444f6c6p+1"
PARENT_K_MAXIMUM_SQUARED = Fraction(
    344_558_569_565_038_392_166_400,
    60_377_358_658_037_515_985_089,
)
NEW_K_MAXIMUM = 2.4132442581270843
NEW_K_MAXIMUM_HEX = "0x1.34e53016f532bp+1"
NEW_K_MAXIMUM_SQUARED = Fraction(
    711_774_902_629_044_014_609_981_440,
    122_219_388_791_774_615_347_207_253,
)
BASELINE_P_PER_C = "290717783/4096"
BASELINE_D_PER_C = "128194955/33603594"
BASELINE_W_PER_P = "7747619302067099/16235605074689256"

UNSEALABLE = "__AWAITING_NATURAL_R415_EVENT_PIN__"
R415_EVENT_PINS: dict[str, Any] = {
    "recorded_at": "2026-07-23T10:13:48+02:00",
    "LIVE": {
        "prefix_bytes": 652_900,
        "prefix_lines": 417,
        "prefix_sha256": (
            "e6697cbe4c14bc07b3aa68ac076ee18cc0b99cc388159f97531ee1e5e91c5e39"
        ),
        "receipt_count": 416,
    },
    "ACK": {
        "prefix_bytes": 266_852,
        "prefix_lines": 416,
        "prefix_sha256": (
            "d8dbb103e4d02cbbeaa987396b33e8b40c9b9ab0177bc4f9e13df7bf4bee810d"
        ),
    },
    "checkpoint": {
        "attempt_count_covered": 416,
        "projection_bytes": 749_121,
        "projection_sha256": (
            "ab824440b45c3150a90c9f210a9c41c93715120323880ffcdb3500ad71dea511"
        ),
        "raw_event_boundary_bytes": 749_137,
    },
    "block": {
        "start": 408,
        "bytes": 12_552,
        "sha256": "8ddef107f2b47a20fdc6757e89714c03b4ecc2f46c9e920441811a4ec24e8bde",
    },
    "ACK_block": {
        "start": 408,
        "bytes": 5_136,
        "sha256": "59f64546bbe60ba36a554be11300ee6bcd6682f91036476ea68c9125ca9ceace",
    },
    "receipt": {
        "line_bytes": 1_569,
        "line_sha256": (
            "bc838bcd8399e56d639b6e0b5d44981f22e512de747591599122f08b5496a6e3"
        ),
        "status": 0,
        "native_pid": NATIVE_PID,
        "adopted_core": False,
        "result_core_width": 0,
        "observed_selector_generation": 2_113,
        "key_model_hex": None,
    },
    "ACK_boundary": {
        "line_bytes": 642,
        "line_sha256": (
            "ce95b1e5398338f5aa56068227b4c01ca2afdd78608268ec27c14b605fe46905"
        ),
        "selector_generation": 2_114,
    },
    "score": {
        "start": 408,
        "document_bytes": 1_222,
        "document_sha256": (
            "6843d49039a3edeb9d0767e6537c1038b07653d06d6a99197e13ec30122da6a0"
        ),
        "propagations_per_conflict": "992341351463/8390656",
        "decisions_per_conflict": "18321797/16785408",
        "wall_us_per_propagation": "10496597756592553/56701189616166183",
        "RP": "1984682702926/1191070756951",
        "RD": "358634103869440/102613037956403",
        "RW": "56806205267968637806910626236856/146433077040125227924173133571039",
        "K_squared": "711774902629044014609981440/122219388791774615347207253",
        "K": NEW_K_MAXIMUM,
        "K_float_hex": NEW_K_MAXIMUM_HEX,
        "guards": [True, True, True, True],
        "qualifies": True,
        "routing_state": "GREEN",
        "new_K_maximum_event": True,
        "K_squared_delta_from_parent_max": (
            "530250664581001450512260448122880/4532190340661712456319739141170501"
        ),
    },
}


class CheckpointError(RuntimeError):
    """Fail-closed checkpoint error."""


class UnsealablePlaceholder(CheckpointError):
    """Required immutable pin is unresolved."""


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


def unresolved_r415_event_pins() -> tuple[str, ...]:
    return unresolved_paths(R415_EVENT_PINS, "R415_EVENT_PINS")


def require_r415_event_pins() -> None:
    unresolved = unresolved_r415_event_pins()
    if unresolved:
        raise UnsealablePlaceholder(
            f"{len(unresolved)} natural r415 event pins unresolved; "
            f"first={unresolved[0]}"
        )


def unresolved_committed_parent_pins() -> tuple[str, ...]:
    return tuple(
        f"COMMITTED_O1C0194_PINS.{field}"
        for field, value in COMMITTED_O1C0194_PINS.items()
        if value == UNSEALABLE
    )


def require_committed_o1c0194_pins() -> None:
    unresolved = unresolved_committed_parent_pins()
    if unresolved:
        raise UnsealablePlaceholder(
            f"{len(unresolved)} committed O1C-0194 parent pins unresolved; "
            f"first={unresolved[0]}"
        )


_PARENT: Any | None = None


def load_parent_module(generator_payload: bytes) -> Any:
    global _PARENT
    if _PARENT is None:
        name = "_o1c0194_pinned_79681399"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0194_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0194_GENERATOR), "exec"),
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
        raise CheckpointError("O1C-0194 git object validation failed") from error
    if completed.returncode != 0 or completed.stderr:
        raise CheckpointError("O1C-0194 git object validation failed")
    output = completed.stdout
    cursor = 0
    result: dict[str, tuple[str, bytes]] = {}
    for expected_oid in oids:
        line_end = output.find(b"\n", cursor)
        if line_end < 0:
            raise CheckpointError("O1C-0194 git batch header is truncated")
        header = output[cursor:line_end].split()
        cursor = line_end + 1
        if len(header) != 3:
            raise CheckpointError("O1C-0194 git object is missing or malformed")
        observed_raw, kind_raw, size_raw = header
        try:
            observed = observed_raw.decode("ascii")
            kind = kind_raw.decode("ascii")
            size = int(size_raw)
        except (UnicodeError, ValueError) as error:
            raise CheckpointError("O1C-0194 git batch header is invalid") from error
        end = cursor + size
        if end >= len(output) or output[end : end + 1] != b"\n":
            raise CheckpointError("O1C-0194 git object payload is truncated")
        payload = output[cursor:end]
        cursor = end + 1
        if (
            observed != expected_oid
            or git_object_oid(kind, payload) != expected_oid
            or expected_oid in result
        ):
            raise CheckpointError("O1C-0194 git object identity differs")
        result[expected_oid] = (kind, payload)
    if cursor != len(output):
        raise CheckpointError("O1C-0194 git batch has trailing output")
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
        *O1C0194_ANCESTRY,
        O1C0194_ROOT_TREE,
        O1C0194_SCRATCH_TREE,
        O1C0194_CAPSULE_TREE,
        O1C0194_CAPSULE_GIT_BLOB,
        O1C0194_GENERATOR_GIT_BLOB,
    )
    objects = read_git_objects(requested)
    source_kind, source_payload = objects[O1C0194_SOURCE_COMMIT]
    if source_kind != "commit" or parse_commit(source_payload, "O1C-0194 commit") != (
        O1C0194_ROOT_TREE,
        (O1C0194_DIRECT_PARENT_COMMIT,),
    ):
        raise CheckpointError("O1C-0194 source commit identity differs")
    for current, expected_parent in zip(
        O1C0194_ANCESTRY[:-1], O1C0194_ANCESTRY[1:], strict=True
    ):
        kind, payload = objects[current]
        if kind != "commit":
            raise CheckpointError("O1C-0194 ancestry member is not a commit")
        _, parents = parse_commit(payload, current)
        if parents != (expected_parent,):
            raise CheckpointError("O1C-0194 pinned ancestry differs")
    if objects[O1C0183_SOURCE_COMMIT][0] != "commit":
        raise CheckpointError("O1C-0183 ancestry anchor is not a commit")
    root_kind, root_payload = objects[O1C0194_ROOT_TREE]
    scratch_kind, scratch_payload = objects[O1C0194_SCRATCH_TREE]
    capsule_tree_kind, capsule_tree_payload = objects[O1C0194_CAPSULE_TREE]
    if (
        root_kind != "tree"
        or scratch_kind != "tree"
        or capsule_tree_kind != "tree"
        or parse_tree(root_payload, "O1C-0194 root tree").get("scratch")
        != ("40000", O1C0194_SCRATCH_TREE)
        or parse_tree(scratch_payload, "O1C-0194 scratch tree").get(O1C0194_DIR.name)
        != ("40000", O1C0194_CAPSULE_TREE)
    ):
        raise CheckpointError("O1C-0194 pinned tree path differs")
    entries = parse_tree(capsule_tree_payload, "O1C-0194 capsule tree")
    if (
        entries.get(O1C0194_CAPSULE.name) != ("100644", O1C0194_CAPSULE_GIT_BLOB)
        or entries.get(O1C0194_GENERATOR.name) != ("100644", O1C0194_GENERATOR_GIT_BLOB)
        or objects[O1C0194_CAPSULE_GIT_BLOB] != ("blob", capsule_payload)
        or objects[O1C0194_GENERATOR_GIT_BLOB] != ("blob", generator_payload)
        or git_blob_oid(capsule_payload) != O1C0194_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0194_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0194 committed blob identity differs")
    return {
        "source_commit": O1C0194_SOURCE_COMMIT,
        "direct_parent_commit": O1C0194_DIRECT_PARENT_COMMIT,
        "ancestry_path_to_O1C0183_inclusive": list(O1C0194_ANCESTRY),
        "root_tree": O1C0194_ROOT_TREE,
        "scratch_tree": O1C0194_SCRATCH_TREE,
        "capsule_directory_tree": O1C0194_CAPSULE_TREE,
        "capsule_git_blob_oid": O1C0194_CAPSULE_GIT_BLOB,
        "generator_git_blob_oid": O1C0194_GENERATOR_GIT_BLOB,
        "capsule_git_mode": "100644",
        "generator_git_mode": "100644",
    }


def validate_parent_artifacts() -> tuple[
    Mapping[str, Any], bytes, bytes, Any, dict[str, object]
]:
    require_committed_o1c0194_pins()
    capsule_payload = pinned_bytes(
        O1C0194_CAPSULE,
        O1C0194_CAPSULE_SHA256,
        "O1C-0194 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0194_GENERATOR,
        O1C0194_GENERATOR_SHA256,
        "O1C-0194 generator",
        require_0444=False,
    )
    if (
        len(capsule_payload) != O1C0194_CAPSULE_BYTES
        or len(generator_payload) != O1C0194_GENERATOR_BYTES
    ):
        raise CheckpointError("O1C-0194 local artifact size differs")
    identity = validate_parent_git_identity(capsule_payload, generator_payload)
    capsule = strict_json(capsule_payload, "O1C-0194 capsule")
    source = mapping(capsule.get("source"), "O1C-0194 source")
    prefix = mapping(source.get("prefix"), "O1C-0194 prefix")
    generator = mapping(capsule.get("generator"), "O1C-0194 generator")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0194 policy")
    resources = mapping(capsule.get("timing_and_resources"), "O1C-0194 resources")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0194 claims")
    decision = mapping(capsule.get("decision"), "O1C-0194 decision")
    trajectory = mapping(capsule.get("trajectory"), "O1C-0194 trajectory")
    if (
        capsule.get("schema") != "o1c0194-o1c0166-seq407-kmax-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0194"
        or capsule.get("classification")
        != "IMMUTABLE_ZERO_SCIENCE_R407_PREDEFINED_NEW_K_MAXIMUM_EVENT"
        or prefix
        != {
            "bytes": 640_348,
            "lines": 409,
            "sha256": (
                "59bdba290f992755358012127d5058a6e3f22b71f581471f4122c082d38de63e"
            ),
        }
        or capsule.get("ACK_prefix_sha256")
        != "4fad6f69d6eb0eef44921ab2749ec6a690e3d314fea676f8ca770cf5431e9636"
        or generator.get("sha256") != O1C0194_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != EVENT_SEQUENCE
        or policy.get("fallback_not_reset_by_r407_maximum") is not True
        or resources.get("full_regeneration_pread_calls") != PARENT_PREAD_CALLS
        or resources.get("full_regeneration_LIVE_bytes") != PARENT_LIVE_PREAD_BYTES
        or resources.get("full_regeneration_ACK_bytes") != PARENT_ACK_PREAD_BYTES
        or resources.get("full_regeneration_combined_pread_bytes")
        != PARENT_TOTAL_PREAD_BYTES
        or claims.get("unique_ACK_sequences_covered") != PARENT_UNIQUE_ACK_SEQUENCES
        or claims.get("full_regeneration_ACK_validation_occurrences")
        != PARENT_ACK_VALIDATION_OCCURRENCES
        or decision.get("new_K_maximum_is_sole_sealing_trigger") is not True
        or decision.get("fixed_fallback_r407_triggered") is not False
        or trajectory.get("resulting_pinned_K_maximum") != PARENT_K_MAXIMUM
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0194 pinned capsule contract differs")
    parent = load_parent_module(generator_payload)
    return capsule, capsule_payload, generator_payload, parent, identity


def load_o1c0194() -> tuple[Mapping[str, Any], Any, Any, dict[str, object]]:
    capsule, capsule_payload, _, parent, identity = validate_parent_artifacts()
    try:
        regenerated = parent.result_bytes(parent.build_capsule())
    except parent.CheckpointError as error:
        raise CheckpointError(f"O1C-0194 regeneration failed: {error}") from error
    if regenerated != capsule_payload:
        raise CheckpointError("O1C-0194 capsule does not regenerate exactly")
    score_engine: Any | None = None
    cursor: Any | None = parent
    for _ in range(14):
        if callable(getattr(cursor, "raw_window_medians", None)) and callable(
            getattr(cursor, "score_document", None)
        ):
            score_engine = cursor
            break
        cursor = getattr(cursor, "_PARENT", None)
        if cursor is None:
            break
    if score_engine is None:
        raise ImplementationDefect("O1C-0194 pinned score engine is unavailable")
    return capsule, parent, score_engine, identity


def validate_score(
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
        raise ImplementationDefect("block 408 score is not exact")
    expected_delta = Fraction(
        string(
            pins.get("K_squared_delta_from_parent_max"),
            "score 408 delta",
        )
    )
    if (
        integer(pins.get("start"), "score 408 start") != SCORE_START
        or len(canonical_bytes(document))
        != integer(pins.get("document_bytes"), "score 408 bytes")
        or sha256_bytes(canonical_bytes(document))
        != string(pins.get("document_sha256"), "score 408 SHA")
        or any(
            str(exact.get(field)) != string(pins.get(field), f"score 408 {field}")
            for field in fields
        )
        or exact.get("K") != pins.get("K")
        or exact.get("K_float_hex") != pins.get("K_float_hex")
        or exact.get("guards") != pins.get("guards")
        or exact.get("qualifies") != pins.get("qualifies")
        or exact.get("routing_state") != pins.get("routing_state")
        or boolean(pins.get("new_K_maximum_event"), "score 408 new maximum") is not True
        or score_squared <= PARENT_K_MAXIMUM_SQUARED
        or score_squared - PARENT_K_MAXIMUM_SQUARED != expected_delta
    ):
        raise ImplementationDefect("block 408..415 score differs")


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


def validate_natural_r415_sources(score_engine: Any) -> dict[str, object]:
    require_r415_event_pins()
    live_pin = mapping(R415_EVENT_PINS.get("LIVE"), "r415 LIVE pins")
    ack_pin = mapping(R415_EVENT_PINS.get("ACK"), "r415 ACK pins")
    checkpoint_pin = mapping(R415_EVENT_PINS.get("checkpoint"), "r415 checkpoint pins")
    live_size = integer(live_pin.get("prefix_bytes"), "r415 LIVE bytes")
    live_raw = pread_exact(LIVE, live_size, "O1C-0166 LIVE header+r0..415")
    if (
        sha256_bytes(live_raw) != string(live_pin.get("prefix_sha256"), "r415 LIVE SHA")
        or not live_raw.endswith(b"\n")
        or live_raw.count(b"\n")
        != integer(live_pin.get("prefix_lines"), "r415 LIVE lines")
    ):
        raise CheckpointError("O1C-0166 LIVE header+r0..415 differs")
    live_lines = tuple(live_raw.splitlines(keepends=True))
    header = strict_json(live_lines[0], "O1C-0166 LIVE header")
    receipt_lines = live_lines[1:]
    receipts = tuple(
        strict_json(line, f"O1C-0166 receipt {sequence}")
        for sequence, line in enumerate(receipt_lines)
    )
    if (
        len(live_lines) != EVENT_SEQUENCE + 2
        or header.get("schema") != LIVE_HEADER_SCHEMA
        or integer(header.get("native_pid"), "LIVE header native PID") != NATIVE_PID
        or integer(header.get("query_limit"), "LIVE header query limit") != 512
        or len(receipts) != integer(live_pin.get("receipt_count"), "r415 receipts")
        or len(receipts) != EVENT_SEQUENCE + 1
    ):
        raise CheckpointError("O1C-0166 LIVE r415 header or count differs")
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
            or receipt.get("result_core_mask_hex") != ZERO_RESULT_CORE_MASK_HEX
            or receipt.get("key_model_hex") is not None
            or integer(
                receipt.get("active_generation_before"),
                f"receipt {sequence} active generation before",
            )
            != 0
            or integer(
                receipt.get("active_generation_after"),
                f"receipt {sequence} active generation after",
            )
            != 0
            or receipt.get("expected_selector_order_sha256") != SELECTOR_ORDER_SHA256
            or receipt.get("observed_selector_order_sha256") != SELECTOR_ORDER_SHA256
        ):
            raise CheckpointError(f"O1C-0166 receipt {sequence} differs")
    parent_live = b"".join(live_lines[:409])
    if (
        len(parent_live) != 640_348
        or sha256_bytes(parent_live)
        != "59bdba290f992755358012127d5058a6e3f22b71f581471f4122c082d38de63e"
    ):
        raise CheckpointError("nested O1C-0194 LIVE prefix differs")
    block_pin = mapping(R415_EVENT_PINS.get("block"), "r415 block")
    block_start = integer(block_pin.get("start"), "r415 block start")
    block = b"".join(receipt_lines[block_start : block_start + 8])
    if (
        block_start != SCORE_START
        or block_start + 7 != EVENT_SEQUENCE
        or len(block) != integer(block_pin.get("bytes"), "block 408 bytes")
        or sha256_bytes(block) != string(block_pin.get("sha256"), "block 408 SHA")
    ):
        raise CheckpointError("block 408..415 differs")
    try:
        baseline = score_engine.raw_window_medians(receipts, 0)
        score_document, score_exact = score_engine.score_document(
            receipts, SCORE_START, baseline
        )
    except Exception as error:
        raise CheckpointError("block 408 scoring failed") from error
    if tuple(str(value) for value in baseline) != (
        BASELINE_P_PER_C,
        BASELINE_D_PER_C,
        BASELINE_W_PER_P,
    ):
        raise ImplementationDefect("score baseline differs")
    validate_score(
        score_document,
        score_exact,
        mapping(R415_EVENT_PINS.get("score"), "score 408 pins"),
    )

    ack_size = integer(ack_pin.get("prefix_bytes"), "r415 ACK bytes")
    ack_raw = pread_exact(ACKS, ack_size, "O1C-0166 ACK0..415")
    if (
        sha256_bytes(ack_raw) != string(ack_pin.get("prefix_sha256"), "r415 ACK SHA")
        or not ack_raw.endswith(b"\n")
        or ack_raw.count(b"\n")
        != integer(ack_pin.get("prefix_lines"), "r415 ACK lines")
    ):
        raise CheckpointError("O1C-0166 ACK0..415 differs")
    ack_lines = tuple(ack_raw.splitlines(keepends=True))
    ack_objects = tuple(
        strict_json(line, f"O1C-0166 ACK {sequence}")
        for sequence, line in enumerate(ack_lines)
    )
    if len(ack_objects) != EVENT_SEQUENCE + 1:
        raise CheckpointError("O1C-0166 ACK r415 framing differs")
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
    parent_ack = b"".join(ack_lines[:408])
    if (
        len(parent_ack) != 261_716
        or sha256_bytes(parent_ack)
        != "4fad6f69d6eb0eef44921ab2749ec6a690e3d314fea676f8ca770cf5431e9636"
    ):
        raise CheckpointError("nested O1C-0194 ACK prefix differs")
    ack_block_pin = mapping(R415_EVENT_PINS.get("ACK_block"), "r415 ACK block")
    ack_start = integer(ack_block_pin.get("start"), "r415 ACK block start")
    ack_block = b"".join(ack_lines[ack_start : ack_start + 8])
    if (
        ack_start != SCORE_START
        or ack_start + 7 != EVENT_SEQUENCE
        or len(ack_block) != integer(ack_block_pin.get("bytes"), "ACK block 408 bytes")
        or sha256_bytes(ack_block)
        != string(ack_block_pin.get("sha256"), "ACK block 408 SHA")
    ):
        raise CheckpointError("ACK block 408..415 differs")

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

    checkpoint_raw = regular_bytes(CHECKPOINT, "O1C-0166 checkpoint", require_0444=True)
    checkpoint = strict_json(checkpoint_raw, "O1C-0166 checkpoint")
    attempts, projection = checkpoint_projection(checkpoint, EVENT_SEQUENCE + 1)
    if (
        integer(
            checkpoint_pin.get("attempt_count_covered"),
            "checkpoint attempt count",
        )
        != EVENT_SEQUENCE + 1
        or len(projection)
        != integer(checkpoint_pin.get("projection_bytes"), "checkpoint bytes")
        or sha256_bytes(projection)
        != string(checkpoint_pin.get("projection_sha256"), "checkpoint SHA")
    ):
        raise CheckpointError("O1C-0166 checkpoint r415 projection differs")
    full_attempts = checkpoint.get("attempts")
    attempt415_raw = canonical_bytes(attempts[EVENT_SEQUENCE]).removesuffix(b"\n")
    attempt415_offset = checkpoint_raw.find(attempt415_raw)
    raw_boundary = integer(
        checkpoint_pin.get("raw_event_boundary_bytes"),
        "checkpoint raw event boundary",
    )
    if (
        checkpoint_raw != canonical_bytes(checkpoint)
        or not isinstance(full_attempts, list)
        or checkpoint_raw.count(attempt415_raw) != 1
        or attempt415_offset < 0
        or attempt415_offset + len(attempt415_raw) != raw_boundary
        or checkpoint_raw[raw_boundary : raw_boundary + 1]
        != (b"," if len(full_attempts) > EVENT_SEQUENCE + 1 else b"]")
    ):
        raise CheckpointError("O1C-0166 checkpoint raw attempt boundary differs")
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

    receipt_pin = mapping(R415_EVENT_PINS.get("receipt"), "r415 receipt pin")
    ack_boundary = mapping(R415_EVENT_PINS.get("ACK_boundary"), "r415 ACK boundary")
    last_receipt = receipts[EVENT_SEQUENCE]
    last_ack = ack_objects[EVENT_SEQUENCE]
    if (
        len(receipt_lines[EVENT_SEQUENCE])
        != integer(receipt_pin.get("line_bytes"), "receipt415 bytes")
        or sha256_bytes(receipt_lines[EVENT_SEQUENCE])
        != string(receipt_pin.get("line_sha256"), "receipt415 SHA")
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
        or len(ack_lines[EVENT_SEQUENCE])
        != integer(ack_boundary.get("line_bytes"), "ACK415 bytes")
        or sha256_bytes(ack_lines[EVENT_SEQUENCE])
        != string(ack_boundary.get("line_sha256"), "ACK415 SHA")
        or last_ack.get("selector_generation")
        != ack_boundary.get("selector_generation")
        or last_ack.get("recorded_at") != R415_EVENT_PINS.get("recorded_at")
    ):
        raise CheckpointError("receipt or ACK r415 boundary differs")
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
        "nested_O1C0194_prefix": {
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
        "checkpoint_projection": {
            "bytes": len(projection),
            "attempts": len(attempts),
            "sha256": sha256_bytes(projection),
            "raw_event_boundary_bytes": checkpoint_pin["raw_event_boundary_bytes"],
            "semantics": (
                "strict whole-current-file JSON parse, then deterministic "
                "attempts[:416] semantic projection"
            ),
        },
        "receipt": dict(receipt_pin),
        "ACK_selector_generation": last_ack["selector_generation"],
        "score_document": score_document,
        "score_exact": score_exact,
        "block": {
            "bytes": len(block),
            "sha256": sha256_bytes(block),
        },
        "ACK_block": {
            "bytes": len(ack_block),
            "sha256": sha256_bytes(ack_block),
        },
        "PID_manifest_sha256": PID_MANIFEST_SHA256,
    }


def expected_full_pread_calls(
    live_bytes: int | None = None,
    ack_bytes: int | None = None,
) -> tuple[tuple[Path, int, int], ...]:
    if live_bytes is None or ack_bytes is None:
        require_r415_event_pins()
        live_pin = mapping(R415_EVENT_PINS.get("LIVE"), "R415_EVENT_PINS.LIVE")
        ack_pin = mapping(R415_EVENT_PINS.get("ACK"), "R415_EVENT_PINS.ACK")
        live_bytes = integer(live_pin.get("prefix_bytes"), "r415 LIVE bytes")
        ack_bytes = integer(ack_pin.get("prefix_bytes"), "r415 ACK bytes")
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
        require_r415_event_pins()
        live_pin = mapping(R415_EVENT_PINS.get("LIVE"), "R415_EVENT_PINS.LIVE")
        ack_pin = mapping(R415_EVENT_PINS.get("ACK"), "R415_EVENT_PINS.ACK")
        live_bytes = integer(live_pin.get("prefix_bytes"), "r415 LIVE bytes")
        ack_bytes = integer(ack_pin.get("prefix_bytes"), "r415 ACK bytes")
    full_live = PARENT_LIVE_PREAD_BYTES + live_bytes
    full_ack = PARENT_ACK_PREAD_BYTES + ack_bytes
    return {
        "nested_O1C0194_regeneration": {
            "calls": PARENT_PREAD_CALLS,
            "LIVE": {"calls": 10, "bytes": PARENT_LIVE_PREAD_BYTES},
            "ACK": {"calls": 10, "bytes": PARENT_ACK_PREAD_BYTES},
            "combined_bytes": PARENT_TOTAL_PREAD_BYTES,
        },
        "current_O1C0195_layer": {
            "calls": 2,
            "LIVE": {"calls": 1, "bytes": live_bytes},
            "ACK": {"calls": 1, "bytes": ack_bytes},
            "combined_bytes": live_bytes + ack_bytes,
        },
        "full_O1C0195_regeneration": {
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
                "ordinal": 21,
                "stream": "LIVE",
                "bytes_pin": "R415_EVENT_PINS.LIVE.prefix_bytes",
                "offset": 0,
            },
            {
                "ordinal": 22,
                "stream": "ACK",
                "bytes_pin": "R415_EVENT_PINS.ACK.prefix_bytes",
                "offset": 0,
            },
        ],
        "full_calls": FINAL_PREAD_CALLS,
        "full_LIVE_bytes_formula": "4508314 + R415_EVENT_PINS.LIVE.prefix_bytes",
        "full_ACK_bytes_formula": "1841624 + R415_EVENT_PINS.ACK.prefix_bytes",
        "full_combined_bytes_formula": (
            "6349938 + R415_EVENT_PINS.LIVE.prefix_bytes + "
            "R415_EVENT_PINS.ACK.prefix_bytes"
        ),
        "full_ACK_validation_occurrences": FINAL_ACK_VALIDATION_OCCURRENCES,
        "unique_ACK_sequences": FINAL_UNIQUE_ACK_SEQUENCES,
    }


def build_capsule() -> dict[str, object]:
    require_r415_event_pins()
    require_committed_o1c0194_pins()
    parent_capsule, _, score_engine, parent_identity = load_o1c0194()
    natural = validate_natural_r415_sources(score_engine)
    score_document = mapping(natural.get("score_document"), "block 408..415 score")
    score_exact = mapping(natural.get("score_exact"), "block 408..415 exact score")
    k_squared = score_exact.get("K_squared")
    if (
        not isinstance(k_squared, Fraction)
        or k_squared != NEW_K_MAXIMUM_SQUARED
        or k_squared <= PARENT_K_MAXIMUM_SQUARED
        or score_exact.get("K") != NEW_K_MAXIMUM
        or score_exact.get("K_float_hex") != NEW_K_MAXIMUM_HEX
    ):
        raise ImplementationDefect("r415 strict new K maximum differs")
    delta = k_squared - PARENT_K_MAXIMUM_SQUARED
    expected_delta = Fraction(
        530_250_664_581_001_450_512_260_448_122_880,
        4_532_190_340_661_712_456_319_739_141_170_501,
    )
    if delta != expected_delta:
        raise ImplementationDefect("r415 strict K-squared delta differs")
    parent_trajectory = mapping(parent_capsule.get("trajectory"), "parent trajectory")
    parent_k = parent_trajectory.get("disjoint_K_through_r407")
    if (
        not isinstance(parent_k, list)
        or len(parent_k) != 50
        or parent_trajectory.get("sole_new_K_maximum_window") != "400..407"
        or parent_trajectory.get("resulting_pinned_K_maximum") != PARENT_K_MAXIMUM
    ):
        raise ImplementationDefect("O1C-0194 new-maximum chronology differs")
    live_pin = mapping(R415_EVENT_PINS.get("LIVE"), "R415_EVENT_PINS.LIVE")
    ack_pin = mapping(R415_EVENT_PINS.get("ACK"), "R415_EVENT_PINS.ACK")
    live_bytes = integer(live_pin.get("prefix_bytes"), "r415 LIVE bytes")
    ack_bytes = integer(ack_pin.get("prefix_bytes"), "r415 ACK bytes")
    contract = pread_contract_document(live_bytes, ack_bytes)
    full = mapping(contract.get("full_O1C0195_regeneration"), "full contract")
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
        raise ImplementationDefect("full O1C-0195 read accounting differs")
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
    parent_windows = mapping(parent_capsule.get("windows"), "parent score windows")
    parent_score = mapping(parent_windows.get("block_400_407"), "parent block 400..407")
    if (
        parent_score.get("relative", {}).get("K") != PARENT_K_MAXIMUM
        or parent_score.get("routing_state") != "GREEN"
        or score_document.get("routing_state") != "GREEN"
    ):
        raise ImplementationDefect("r407/r415 adjacent score chronology differs")
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": string(R415_EVENT_PINS.get("recorded_at"), "recorded_at"),
        "classification": (
            "IMMUTABLE_ZERO_SCIENCE_R415_FIXED_FALLBACK_AND_NEW_K_MAXIMUM_COEVENT"
        ),
        "classification_events": [
            {
                "receipt_horizon": EVENT_SEQUENCE,
                "trigger": "FIXED_FALLBACK_SEQUENCE",
                "sole_sealing_trigger": False,
                "new_K_maximum_coevent": True,
                "terminal_or_SAT_coevent": False,
                "core_or_model_coevent": False,
            },
            {
                "receipt_horizon": EVENT_SEQUENCE,
                "block": "408..415",
                "trigger": "PREDEFINED_STRICT_NEW_K_MAXIMUM_EVENT",
                "sole_sealing_trigger": False,
                "fixed_fallback_coevent": True,
                "strictly_above_previous_maximum": True,
                "terminal_or_SAT_coevent": False,
                "core_or_model_coevent": False,
            },
            {
                "receipt_horizon": EVENT_SEQUENCE,
                "block": "408..415",
                "classification": ("ADJACENT_DOUBLE_GREEN_BREADCRUMB_DESCRIPTIVE_ONLY"),
                "descriptive_only": True,
                "sealing_trigger": False,
                "adjacent_double_GREEN": True,
                "stop_switch_or_recovery_authorized": False,
            },
        ],
        "pinned_O1C0194": {
            **parent_identity,
            "capsule_path": str(O1C0194_CAPSULE.relative_to(ROOT)),
            "generator_path": str(O1C0194_GENERATOR.relative_to(ROOT)),
            "capsule_sha256": O1C0194_CAPSULE_SHA256,
            "generator_sha256": O1C0194_GENERATOR_SHA256,
            "capsule_bytes": O1C0194_CAPSULE_BYTES,
            "generator_bytes": O1C0194_GENERATOR_BYTES,
            "exact_regeneration": True,
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": {
                "nested_parent_regeneration": (
                    "committed O1C-0194 exact regeneration performs twenty "
                    "bounded LIVE/ACK preads from offset zero"
                ),
                "current_O1C0195_layer": (
                    "one exact bounded LIVE pread and one exact bounded ACK "
                    "pread from offset zero"
                ),
                "full_O1C0195_regeneration": (
                    "twenty-two LIVE/ACK preads from offset zero; eleven per stream"
                ),
            },
            "ordered_full_pread_fixture": calls,
            "pread_accounting": contract,
            "prefix": natural["LIVE_prefix"],
            "nested_O1C0194_prefix": natural["nested_O1C0194_prefix"],
            "block_408_415": natural["block"],
            "ACK_block_408_415": natural["ACK_block"],
        },
        "receipt_and_process_provenance": {
            "native_pid": NATIVE_PID,
            "controller_pid": CONTROLLER_PID,
            "PID_manifest_sha256": PID_MANIFEST_SHA256,
            "receipt415": natural["receipt"],
            "ACK415_selector_generation": natural["ACK_selector_generation"],
            "ACK_prefix": natural["ACK_prefix"],
            "checkpoint_projection": natural["checkpoint_projection"],
            "access_mode": (
                "read-only bounded LIVE/ACK and strict whole-current-checkpoint "
                "validation; no process inspection, writes, commands, or signals"
            ),
        },
        "receipt_boundary": {
            "validated_status0_receipts": 416,
            "last_command_sequence": EVENT_SEQUENCE,
            "contiguous": True,
            "terminal_or_SAT_at_or_before_sequence415": False,
            "core_or_recovery_at_or_before_sequence415": False,
            "public_model_at_or_before_sequence415": False,
        },
        "windows": {
            "block_408_415": score_document,
        },
        "trajectory": {
            "disjoint_K_through_r415": [*parent_k, NEW_K_MAXIMUM],
            "parent_new_K_maximum_at_r407": PARENT_K_MAXIMUM,
            "parent_new_K_maximum_at_r407_float_hex": PARENT_K_MAXIMUM_HEX,
            "parent_new_K_maximum_at_r407_squared": fraction_document(
                PARENT_K_MAXIMUM_SQUARED
            ),
            "new_K_maximum_at_r415": NEW_K_MAXIMUM,
            "new_K_maximum_at_r415_float_hex": NEW_K_MAXIMUM_HEX,
            "new_K_maximum_at_r415_squared": fraction_document(NEW_K_MAXIMUM_SQUARED),
            "K_squared_delta_from_r407_maximum": fraction_document(delta),
            "sole_new_K_maximum_window_since_r407": "408..415",
            "resulting_pinned_K_maximum": NEW_K_MAXIMUM,
        },
        "routing_observation": {
            "previous_block": "400..407",
            "previous_block_score": parent_score,
            "current_block": "408..415",
            "current_block_score": score_document,
            "repeat_GREEN": True,
            "adjacent_double_GREEN": True,
            "outcome": "ADJACENT_DOUBLE_GREEN_BREADCRUMB_DESCRIPTIVE_ONLY",
            "descriptive_only": True,
            "new_K_event_fires_independently_of_GREEN_state": True,
            "causal_or_endpoint_predictive_claimed": False,
            "stop_switch_or_recovery_authorized": False,
        },
        "next_sparse_observation": {
            "seal_on": [
                "natural nonzero/terminal status or public SAT model",
                f"new K maximum above {NEW_K_MAXIMUM}",
                f"fixed fallback sequence {NEXT_FIXED_FALLBACK_SEQUENCE}",
            ],
            "fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
            "same_PID_continues_absent_native_terminal": True,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
        },
        "decision": {
            "fixed_fallback_r415_triggered": True,
            "new_K_maximum_r415_triggered": True,
            "fixed_fallback_is_sole_sealing_trigger": False,
            "new_K_maximum_is_sole_sealing_trigger": False,
            "fixed_fallback_and_new_K_are_coevents": True,
            "strict_new_K_maximum": True,
            "repeat_GREEN_observed": True,
            "repeat_GREEN_is_sealing_trigger": False,
            "adjacent_double_GREEN_breadcrumb_observed": True,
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
            "current_layer_ACK_validation_occurrences": 416,
            "full_regeneration_ACK_validation_occurrences": (
                FINAL_ACK_VALIDATION_OCCURRENCES
            ),
            "ACKs_written": 0,
            "same_horizon_scores_fabricated": False,
            "fixed_fallback_r415_claimed": True,
            "strict_new_K_maximum_r415_claimed": True,
            "coevent_semantics_claimed": True,
            "terminal_or_SAT_coevent_claimed": False,
            "core_or_model_coevent_claimed": False,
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
            R415_EVENT_PINS.get("checkpoint"), "R415 checkpoint"
        )["projection_sha256"],
        "block_408_415_sha256": mapping(R415_EVENT_PINS.get("block"), "R415 block")[
            "sha256"
        ],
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
    observed = regular_bytes(RESULT, "sealed O1C-0195 capsule", require_0444=True)
    if observed != expected:
        raise CheckpointError("sealed O1C-0195 capsule differs from regeneration")
    return sha256_bytes(observed)


def status_document() -> dict[str, object]:
    unresolved_parent = unresolved_committed_parent_pins()
    unresolved_event = unresolved_r415_event_pins()
    if unresolved_parent:
        state = "UNSEALABLE_COMMITTED_O1C0194_PINS_MISSING"
    elif unresolved_event:
        state = "UNSEALABLE_NATURAL_R415_EVENT_PINS_MISSING"
    else:
        state = "COMMITTED_PARENT_AND_R415_COEVENT_RESOLVED_READY_TO_SEAL"
    return {
        "attempt_id": ATTEMPT_ID,
        "state": state,
        "event_sequence": EVENT_SEQUENCE,
        "next_fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
        "committed_parent_source_commit": O1C0194_SOURCE_COMMIT,
        "unresolved_parent_count": len(unresolved_parent),
        "unresolved_parent_fields": list(unresolved_parent),
        "unresolved_r415_event_count": len(unresolved_event),
        "unresolved_r415_event_fields": list(unresolved_event),
        "result_filesystem_state_inspected": False,
        "LIVE_ACK_checkpoint_PID_or_process_access_by_status": False,
        "pread_contract_plan": pread_contract_plan_document(),
    }


def main(argv: Sequence[str] | None = None) -> int:
    effective_argv = tuple(sys.argv[1:] if argv is None else argv)
    if "--write" in effective_argv or "--verify" in effective_argv:
        try:
            require_committed_o1c0194_pins()
            require_r415_event_pins()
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
