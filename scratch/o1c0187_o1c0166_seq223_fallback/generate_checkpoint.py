#!/usr/bin/env python3
"""Prepare, then seal only after natural O1C-0166 r223 pins are supplied."""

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
O1C0186_DIR = ROOT / "scratch/o1c0186_o1c0166_seq199_kmax"
O1C0186_CAPSULE = O1C0186_DIR / "O1C0186_O1C0166_SEQ199_KMAX_20260723.json"
O1C0186_GENERATOR = O1C0186_DIR / "generate_checkpoint.py"
RESULT = HERE / "O1C0187_O1C0166_SEQ223_FALLBACK_20260723.json"

SCHEMA = "o1c0187-o1c0166-seq223-fallback-checkpoint-v1"
ATTEMPT_ID = "O1C-0187"
UNSEALABLE = "__AWAITING_NATURAL_BOUNDED_R223_METRIC__"

O1C0186_SOURCE_COMMIT = "c4411a064b7dcfa6e8c1f806fbc8b8d4ad4c6bd8"
O1C0185_SOURCE_COMMIT = "573ad3f0fe312432368151302fd72b977da6e22e"
O1C0185_DIRECT_PARENT_COMMIT = "6bb801b9794dcbce534f2d6f66aabf814c784d2a"
O1C0185_BRIDGE_PARENT_COMMIT = "e0422be2e13782e2c21523e1f862de81fa93fbb9"
O1C0183_SOURCE_COMMIT = "7fca50f88f43861d4056abb665431d5e96d41a03"
O1C0186_ANCESTRY = (
    O1C0186_SOURCE_COMMIT,
    O1C0185_SOURCE_COMMIT,
    O1C0185_DIRECT_PARENT_COMMIT,
    O1C0185_BRIDGE_PARENT_COMMIT,
    O1C0183_SOURCE_COMMIT,
)
O1C0186_ROOT_TREE = "fa14478733212704c8bd55873f6367db0d9acb49"
O1C0186_SCRATCH_TREE = "cdbf3a9ab385c8b784f928b895b7ff6a0ec3ab45"
O1C0186_CAPSULE_TREE = "0e779c9158ab37ae9b70c981e4d937153cc5fba6"
O1C0186_CAPSULE_SHA256 = (
    "847904ea5295d8ba5269100d30cf8674bce886272e01b6e5c9b0206cf16b34c8"
)
O1C0186_GENERATOR_SHA256 = (
    "e0b6cb83cf20621181ae8f84eded9a4b8adb29d5a503ae386764c4fbdc2e47db"
)
O1C0186_CAPSULE_GIT_BLOB = "43ea7153e150ff722d1189f06b6cc28bf9f2535a"
O1C0186_GENERATOR_GIT_BLOB = "ddc5b5a0023a13d45d9d08688eea45019b0f67f7"

PARENT_LIVE_PREAD_SIZES = (301_543, 314_079)
PARENT_ACK_PREAD_SIZES = (123_044, 128_180)
PARENT_LIVE_PREAD_BYTES = sum(PARENT_LIVE_PREAD_SIZES)
PARENT_ACK_PREAD_BYTES = sum(PARENT_ACK_PREAD_SIZES)
PARENT_TOTAL_PREAD_BYTES = PARENT_LIVE_PREAD_BYTES + PARENT_ACK_PREAD_BYTES
PARENT_PREAD_CALLS = 4
PARENT_ACK_VALIDATION_OCCURRENCES = 392
PARENT_PREFIX_BYTES = 314_079
PARENT_PREFIX_LINES = 201
PARENT_PREFIX_SHA256 = (
    "222aa6c8e4895937b3271824fa2b958f536e11924796b4dc346b4bbc5e86ad8f"
)
PINNED_K_MAXIMUM = 2.126809550829623
PINNED_K_MAXIMUM_HEX = "0x1.103b4b9cd11c7p+1"
PINNED_K_MAXIMUM_SQUARED = Fraction(
    919_786_329_448_894_273_372_160,
    203_343_243_489_689_663_062_467,
)
FIXED_FALLBACK_SEQUENCE = 223
NATIVE_PID = 42_472
CONTROLLER_PID = 42_165
PID_MANIFEST_SHA256 = "2b5c446a543c066a335f7c51f7b9c4889d28b9a7999ce4dc2e0ed3348a73dffa"
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
ACK_SCHEMA = "o1c0166-resident-m238-extended-selector-ack-v1"

# Every value below must come from the natural bounded r223 snapshot. Keeping
# every field explicit makes omission visible and makes --write fail closed.
R223_PINS: dict[str, Any] = {
    "recorded_at": "2026-07-23T05:49:47+02:00",
    "LIVE": {
        "prefix_bytes": 351_687,
        "prefix_lines": 225,
        "prefix_sha256": "0f45b1e906f89a9461ab62b217ec4e3294daee2a9c5521390b84f682be94126c",
        "receipt_count": 224,
        "block_200_207_bytes": 12_536,
        "block_200_207_sha256": "2ddbc0ab6d5739aea57b8b9a9ab917ac54aa169cc17b474d39d21f88a235c1dd",
        "block_208_215_bytes": 12_536,
        "block_208_215_sha256": "13f2f996b63db4128c734e53b91c1ddfc7800bef0016ed7c350417dfc6b05429",
        "block_216_223_bytes": 12_536,
        "block_216_223_sha256": "d92c2f41aa903f37107729b14ed08639a853d4a3d774f2ab5374c046d23e22f1",
    },
    "ACK": {
        "prefix_bytes": 143_588,
        "prefix_lines": 224,
        "prefix_sha256": "1e07e705fb4f4f8c65d9b15eb75eeed15195001107fd2db396f5caf624edd2db",
        "selector_generation_after_223": 1_922,
    },
    "checkpoint": {
        "projection_bytes": 402_766,
        "projection_sha256": "3feeaa05f3d0e4fe8ae6ae482a51bbd24287d976bbe4be294a2a3369ddba2fdd",
        "attempt_count_covered": 224,
    },
    "receipt223": {
        "status": 0,
        "adopted_core": False,
        "result_core_width": 0,
        "observed_selector_generation": 1_921,
        "public_SAT_model": False,
    },
    "scores": {
        "200": {
            "document_sha256": "64dfc2855e728ecedcb015d18b0d8615b30716b06b94b544cc0cce23fa6cdb56",
            "propagations_per_conflict": "418916809/4096",
            "decisions_per_conflict": "11123/8192",
            "wall_us_per_propagation": "34325449245155309/186006387483160563",
            "RP": "418916809/290717783",
            "RD": "75012362240/26698055433",
            "RW": "185764812651877342187785544553368/480368892657435606819239872205579",
            "K_squared": "31423939425132892160/7761599485892865039",
            "K_squared_delta_from_pinned_max": "-153373914594810525665259520/323112413905116874606260063",
            "K": 2.012123809976921,
            "K_float_hex": "0x1.018d45e3ad492p+1",
            "qualifies": False,
            "routing_state": "NOT_GREEN",
            "new_K_maximum_event": False,
        },
        "208": {
            "document_sha256": "ebcf4182ea12b01452ccd2822c97c103d54261f35f75d71ecd2023a8aaa6d9e8",
            "propagations_per_conflict": "1713840666189/16781312",
            "decisions_per_conflict": "5847/4096",
            "wall_us_per_propagation": "3143977108285229/17174221352059960",
            "RP": "1713840666189/1191070756951",
            "RD": "262543267840/98240107059",
            "RW": "6380546336747814559675023724953/16632416105649082079481223907005",
            "K_squared": "149985776352780886353920/39003639559236802805703",
            "K_squared_delta_from_pinned_max": "-268658082575288352560158720/396315981561405153308748183",
            "K": 1.9609768672487757,
            "K_float_hex": "0x1.f60294790bc85p+0",
            "qualifies": False,
            "routing_state": "NOT_GREEN",
            "new_K_maximum_event": False,
        },
        "216": {
            "document_sha256": "31193f531a91df12de12f038ec7cd655818707046756502dc7d6cd0564982ca5",
            "propagations_per_conflict": "3685151150291/33562624",
            "decisions_per_conflict": "5498/4097",
            "wall_us_per_propagation": "6043842611063541/33825458719241008",
            "RP": "3685151150291/2382141513902",
            "RD": "128194955/45094596",
            "RW": "12265680220850798697342280751937/32758347109308185853167346049474",
            "K_squared": "472417785879752981905/107421709184239073592",
            "K_squared_delta_from_pinned_max": "-561369467077958168687462335/4471924610825255070069774264",
            "K": 2.097090103983019,
            "K_float_hex": "0x1.0c6d72d2afa7cp+1",
            "qualifies": True,
            "routing_state": "GREEN",
            "new_K_maximum_event": False,
        },
    },
    "event": {
        "classification": "R223_FIXED_FALLBACK_DESCRIPTIVE_ONLY",
        "trigger": "FIXED_FALLBACK_SEQUENCE",
        "terminal_or_SAT_observed": False,
        "new_K_maximum_observed": False,
        "fixed_fallback_fires": True,
        "next_fixed_fallback_sequence": 255,
    },
}


class CheckpointError(RuntimeError):
    """Fail-closed checkpoint error."""


class UnsealablePlaceholder(CheckpointError):
    """Natural r223 pins have not all been supplied."""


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
    if not isinstance(value, str) or value == UNSEALABLE:
        raise CheckpointError(f"{label}: expected resolved string")
    return value


def fraction(value: object, label: str) -> Fraction:
    text = string(value, label)
    try:
        return Fraction(text)
    except (ValueError, ZeroDivisionError) as error:
        raise CheckpointError(f"{label}: invalid exact fraction") from error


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


def unresolved_placeholders(
    value: object = R223_PINS, prefix: str = "R223_PINS"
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


def r223_metrics_are_complete() -> bool:
    return not unresolved_placeholders()


def require_natural_r223_pins() -> None:
    unresolved = unresolved_placeholders()
    if unresolved:
        raise UnsealablePlaceholder(
            f"{len(unresolved)} natural r223 fields unresolved; first={unresolved[0]}"
        )


def pin(section: str, field: str) -> object:
    return mapping(R223_PINS.get(section), f"R223_PINS.{section}").get(field)


def score_pin(start: int) -> Mapping[str, Any]:
    scores = mapping(R223_PINS.get("scores"), "R223_PINS.scores")
    return mapping(scores.get(str(start)), f"R223_PINS.scores.{start}")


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


def validate_parent_git_identity(
    capsule_payload: bytes, generator_payload: bytes
) -> dict[str, object]:
    requested = (
        *O1C0186_ANCESTRY,
        O1C0186_ROOT_TREE,
        O1C0186_SCRATCH_TREE,
        O1C0186_CAPSULE_TREE,
        O1C0186_CAPSULE_GIT_BLOB,
        O1C0186_GENERATOR_GIT_BLOB,
    )
    objects = read_git_objects(requested)
    expected_commit_links = {
        O1C0186_SOURCE_COMMIT: (
            O1C0186_ROOT_TREE,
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
            raise CheckpointError("O1C-0186 pinned ancestry differs")
    if objects[O1C0183_SOURCE_COMMIT][0] != "commit":
        raise CheckpointError("O1C-0183 ancestry anchor is not a commit")
    root_kind, root_payload = objects[O1C0186_ROOT_TREE]
    scratch_kind, scratch_payload = objects[O1C0186_SCRATCH_TREE]
    capsule_tree_kind, capsule_tree_payload = objects[O1C0186_CAPSULE_TREE]
    if (
        root_kind != "tree"
        or scratch_kind != "tree"
        or capsule_tree_kind != "tree"
        or parse_tree(root_payload, "O1C-0186 root tree").get("scratch")
        != ("40000", O1C0186_SCRATCH_TREE)
        or parse_tree(scratch_payload, "O1C-0186 scratch tree").get(
            "o1c0186_o1c0166_seq199_kmax"
        )
        != ("40000", O1C0186_CAPSULE_TREE)
    ):
        raise CheckpointError("O1C-0186 pinned tree path differs")
    capsule_entries = parse_tree(capsule_tree_payload, "O1C-0186 capsule tree")
    if (
        capsule_entries.get(O1C0186_CAPSULE.name)
        != ("100644", O1C0186_CAPSULE_GIT_BLOB)
        or capsule_entries.get(O1C0186_GENERATOR.name)
        != ("100644", O1C0186_GENERATOR_GIT_BLOB)
        or objects[O1C0186_CAPSULE_GIT_BLOB] != ("blob", capsule_payload)
        or objects[O1C0186_GENERATOR_GIT_BLOB] != ("blob", generator_payload)
        or git_blob_oid(capsule_payload) != O1C0186_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0186_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0186 committed blob identity differs")
    return {
        "source_commit": O1C0186_SOURCE_COMMIT,
        "ancestry_path_to_O1C0183_inclusive": list(O1C0186_ANCESTRY),
        "root_tree": O1C0186_ROOT_TREE,
        "scratch_tree": O1C0186_SCRATCH_TREE,
        "capsule_directory_tree": O1C0186_CAPSULE_TREE,
        "capsule_git_blob_oid": O1C0186_CAPSULE_GIT_BLOB,
        "generator_git_blob_oid": O1C0186_GENERATOR_GIT_BLOB,
    }


def validate_parent_artifacts() -> tuple[
    Mapping[str, Any], bytes, bytes, dict[str, object]
]:
    capsule_payload = pinned_bytes(
        O1C0186_CAPSULE,
        O1C0186_CAPSULE_SHA256,
        "O1C-0186 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0186_GENERATOR,
        O1C0186_GENERATOR_SHA256,
        "O1C-0186 generator",
        require_0444=False,
    )
    git_identity = validate_parent_git_identity(capsule_payload, generator_payload)
    capsule = strict_json(capsule_payload, "O1C-0186 capsule")
    source = mapping(capsule.get("source"), "O1C-0186 source")
    prefixes = mapping(source.get("prefixes"), "O1C-0186 prefixes")
    through199 = mapping(
        prefixes.get("header_and_receipts_0_199"), "O1C-0186 through199"
    )
    generator = mapping(capsule.get("generator"), "O1C-0186 generator envelope")
    trajectory = mapping(capsule.get("trajectory"), "O1C-0186 trajectory")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0186 policy")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0186 claims")
    if (
        capsule.get("schema") != "o1c0186-o1c0166-seq199-kmax-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0186"
        or capsule.get("classification")
        != "IMMUTABLE_ZERO_SCIENCE_R199_PREDEFINED_NEW_K_MAXIMUM_EVENT"
        or through199
        != {
            "bytes": PARENT_PREFIX_BYTES,
            "line_count": PARENT_PREFIX_LINES,
            "sha256": PARENT_PREFIX_SHA256,
        }
        or generator.get("sha256") != O1C0186_GENERATOR_SHA256
        or trajectory.get("new_K_maximum_at_r199") != PINNED_K_MAXIMUM
        or policy.get("fixed_fallback_sequence") != FIXED_FALLBACK_SEQUENCE
        or claims.get("full_regeneration_pread_calls") != 4
        or claims.get("full_regeneration_combined_pread_bytes")
        != PARENT_TOTAL_PREAD_BYTES
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0186 pinned contract differs")
    return capsule, capsule_payload, generator_payload, git_identity


_PARENT: Any | None = None


def load_o1c0186() -> tuple[Mapping[str, Any], Any, Any, Any, dict[str, object]]:
    global _PARENT
    (
        capsule,
        capsule_payload,
        generator_payload,
        git_identity,
    ) = validate_parent_artifacts()
    if _PARENT is None:
        name = "_o1c0186_pinned_e0b6cb83"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0186_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0186_GENERATOR), "exec"),
                module.__dict__,
            )
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _PARENT = module
    regenerated = _PARENT.result_bytes(_PARENT.build_capsule())
    if regenerated != capsule_payload:
        raise CheckpointError("O1C-0186 capsule does not regenerate exactly")
    o1c0185 = _PARENT._PARENT
    if o1c0185 is None:
        raise ImplementationDefect("O1C-0186 pinned parent module was not loaded")
    _, _, base, analyzer = o1c0185.load_o1c0183()
    return capsule, _PARENT, base, analyzer, git_identity


def read_candidate(base: Any, analyzer: Any, path: Path = LIVE) -> Any:
    size = integer(pin("LIVE", "prefix_bytes"), "r223 LIVE prefix bytes")
    line_count = integer(pin("LIVE", "prefix_lines"), "r223 LIVE prefix lines")
    digest = string(pin("LIVE", "prefix_sha256"), "r223 LIVE prefix SHA")
    receipt_count = integer(pin("LIVE", "receipt_count"), "r223 receipt count")
    if receipt_count != 224 or line_count != 225:
        raise CheckpointError("r223 LIVE receipt or line count differs")
    raw = pread_exact(path, size, "O1C-0166 r223 prefix")
    if (
        sha256_bytes(raw) != digest
        or raw.count(b"\n") != line_count
        or not raw.endswith(b"\n")
    ):
        raise CheckpointError("O1C-0166 r223 exact prefix identity differs")
    try:
        snapshot = base.parse_trace(
            path,
            raw,
            digest,
            receipt_count,
            analyzer.O1C0166_IDENTITY,
            analyzer,
            "O1C-0166 r223 prefix",
        )
    except base.CheckpointError as error:
        raise CheckpointError(
            f"O1C-0166 r223 prefix: pinned validation failed: {error}"
        ) from error
    through199 = b"".join(snapshot.lines[:PARENT_PREFIX_LINES])
    if (
        len(through199) != PARENT_PREFIX_BYTES
        or sha256_bytes(through199) != PARENT_PREFIX_SHA256
    ):
        raise CheckpointError("candidate nested parent prefix differs")
    for start in (200, 208, 216):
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
            raise CheckpointError(f"candidate block {start}..{start + 7} differs")
    return snapshot


def validate_scores(snapshot: Any, analyzer: Any) -> dict[int, Any]:
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    scores = {
        start: analyzer.window_score(snapshot.trace.receipts, start, baseline)
        for start in (200, 208, 216)
    }
    for start, score in scores.items():
        pins = score_pin(start)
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
        if (
            sha256_bytes(canonical_bytes(score.document()))
            != string(pins.get("document_sha256"), f"score {start} document SHA")
            or exact != expected
            or score.k != pins.get("K")
            or score.k.hex() != string(pins.get("K_float_hex"), f"score {start} K hex")
            or score.qualifies
            is not boolean(pins.get("qualifies"), f"score {start} qualifies")
            or score.routing_state
            != string(pins.get("routing_state"), f"score {start} routing")
            or (score.score_squared > PINNED_K_MAXIMUM_SQUARED)
            is not boolean(pins.get("new_K_maximum_event"), f"score {start} max event")
            or str(score.score_squared - PINNED_K_MAXIMUM_SQUARED)
            != string(
                pins.get("K_squared_delta_from_pinned_max"),
                f"score {start} K-squared delta",
            )
        ):
            raise ImplementationDefect(f"candidate score {start}..{start + 7} differs")
    return scores


def read_ack_prefix(
    snapshot: Any, path: Path = ACKS
) -> tuple[bytes, tuple[Mapping[str, Any], ...]]:
    size = integer(pin("ACK", "prefix_bytes"), "r223 ACK prefix bytes")
    line_count = integer(pin("ACK", "prefix_lines"), "r223 ACK prefix lines")
    digest = string(pin("ACK", "prefix_sha256"), "r223 ACK prefix SHA")
    if line_count != 224:
        raise CheckpointError("r223 ACK line count differs")
    raw = pread_exact(path, size, "O1C-0166 ACK0..223 prefix")
    if sha256_bytes(raw) != digest or not raw.endswith(b"\n"):
        raise CheckpointError("O1C-0166 ACK0..223 exact prefix identity differs")
    lines = tuple(raw.splitlines(keepends=True))
    if len(lines) != line_count or any(not line.endswith(b"\n") for line in lines):
        raise CheckpointError("O1C-0166 ACK0..223 framing differs")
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
        pin("ACK", "selector_generation_after_223"), "ACK223 generation"
    )
    if integer(objects[-1].get("selector_generation"), "ACK223 generation") != (
        expected_generation
    ):
        raise CheckpointError("O1C-0166 ACK223 selector generation differs")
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
        raise CheckpointError("O1C-0166 PID manifest identity differs")
    checkpoint = strict_json(
        regular_bytes(checkpoint_path, "O1C-0166 checkpoint", require_0444=True),
        "O1C-0166 checkpoint",
    )
    count = integer(
        pin("checkpoint", "attempt_count_covered"), "checkpoint covered attempts"
    )
    if count != 224:
        raise CheckpointError("r223 checkpoint covered attempt count differs")
    attempts_value = checkpoint.get("attempts")
    if not isinstance(attempts_value, list) or len(attempts_value) < count:
        raise CheckpointError("O1C-0166 checkpoint does not reach r223 horizon")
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
        pin("checkpoint", "projection_bytes"), "projection bytes"
    ) or sha256_bytes(projection_payload) != string(
        pin("checkpoint", "projection_sha256"), "projection SHA"
    ):
        raise CheckpointError("O1C-0166 checkpoint r223 projection differs")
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
            raise CheckpointError(f"checkpoint attempt {sequence} provenance differs")
    receipt = snapshot.trace.receipts[FIXED_FALLBACK_SEQUENCE]
    expected_receipt = mapping(R223_PINS.get("receipt223"), "R223_PINS.receipt223")
    for field in (
        "status",
        "adopted_core",
        "result_core_width",
        "observed_selector_generation",
    ):
        if receipt.get(field) != expected_receipt.get(field):
            raise CheckpointError(f"receipt223 {field} differs")
    public_sat = boolean(
        expected_receipt.get("public_SAT_model"), "receipt223 public SAT model"
    )
    if (receipt.get("key_model_hex") is not None) is not public_sat:
        raise CheckpointError("receipt223 public SAT model state differs")
    return {
        "checkpoint_projection_bytes": len(projection_payload),
        "checkpoint_projection_sha256": sha256_bytes(projection_payload),
        "native_pid": NATIVE_PID,
        "controller_pid": CONTROLLER_PID,
        "receipt223": dict(expected_receipt),
        "access_mode": "read-only validation; no writes or process signals",
    }


def no_same_horizon_comparator(parent_capsule: Mapping[str, Any]) -> dict[str, object]:
    comparator = mapping(
        parent_capsule.get("same_horizon_comparator"), "O1C-0186 comparator"
    )
    if (
        comparator.get("O1C0161_terminal_sequence") != 106
        or comparator.get("O1C0162_final_sequence") != 127
        or comparator.get("O1C0161_files_opened") != 0
        or comparator.get("O1C0162_files_opened") != 0
        or comparator.get("same_horizon_scores_fabricated") is not False
    ):
        raise CheckpointError("pinned reference endpoint contract differs")
    return {
        "coverage": {
            f"{start}..{start + 7}": {
                "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
                "O1C0162": "NOT_COVERED_ARCHIVED_TRACE_ENDS_AT_SEQUENCE_127",
            }
            for start in (200, 208, 216)
        },
        "O1C0161_terminal_sequence": 106,
        "O1C0162_final_sequence": 127,
        "O1C0161_files_opened": 0,
        "O1C0162_files_opened": 0,
        "same_horizon_scores_fabricated": False,
        "metrics": {},
    }


def build_capsule() -> dict[str, object]:
    require_natural_r223_pins()
    parent_capsule, _, base, analyzer, git_identity = load_o1c0186()
    snapshot = read_candidate(base, analyzer)
    scores = validate_scores(snapshot, analyzer)
    ack_raw, ack_objects = read_ack_prefix(snapshot)
    provenance = validate_receipt_and_checkpoint(snapshot, ack_objects)
    comparator = no_same_horizon_comparator(parent_capsule)
    event = mapping(R223_PINS.get("event"), "R223_PINS.event")
    if (
        event.get("classification") != "R223_FIXED_FALLBACK_DESCRIPTIVE_ONLY"
        or event.get("trigger") != "FIXED_FALLBACK_SEQUENCE"
        or event.get("terminal_or_SAT_observed") is not False
        or event.get("new_K_maximum_observed") is not False
        or event.get("fixed_fallback_fires") is not True
        or any(
            score.score_squared > PINNED_K_MAXIMUM_SQUARED for score in scores.values()
        )
    ):
        raise CheckpointError("natural r223 event is not the pinned fixed fallback")
    live_bytes = integer(pin("LIVE", "prefix_bytes"), "r223 LIVE bytes")
    ack_bytes = integer(pin("ACK", "prefix_bytes"), "r223 ACK bytes")
    ack_count = integer(pin("ACK", "prefix_lines"), "r223 ACK count")
    next_fallback = integer(
        event.get("next_fixed_fallback_sequence"), "next fixed fallback sequence"
    )
    parent_trajectory = mapping(parent_capsule.get("trajectory"), "O1C-0186 trajectory")
    parent_windows = mapping(parent_capsule.get("windows"), "O1C-0186 windows")
    first_green_window = mapping(
        parent_windows.get("block_120_127"), "O1C-0186 first GREEN window"
    )
    old_k = parent_trajectory.get("disjoint_K_through_r199")
    if (
        not isinstance(old_k, list)
        or first_green_window.get("qualifies") is not True
        or first_green_window.get("routing_state") != "GREEN"
    ):
        raise ImplementationDefect("O1C-0186 K or first-GREEN trajectory differs")
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": string(R223_PINS.get("recorded_at"), "recorded_at"),
        "classification": "IMMUTABLE_ZERO_SCIENCE_R223_FIXED_FALLBACK",
        "classification_events": [
            {
                "receipt_horizon": FIXED_FALLBACK_SEQUENCE,
                "trigger": "FIXED_FALLBACK_SEQUENCE",
                "fixed_fallback_sequence": FIXED_FALLBACK_SEQUENCE,
                "fires_independently_of_block_metric_state": True,
            }
        ],
        "non_event_observations": {
            "block_200_207_routing_state": scores[200].routing_state,
            "block_208_215_routing_state": scores[208].routing_state,
            "block_216_223_routing_state": scores[216].routing_state,
            "block_216_223_repeat_GREEN": True,
            "first_GREEN_already_consumed_at_r127": True,
            "repeat_GREEN_is_not_a_classification_event": True,
            "new_K_maximum_through_r223": False,
            "natural_nonzero_terminal_or_public_SAT_observed": False,
        },
        "pinned_O1C0186": {
            **git_identity,
            "capsule_sha256": O1C0186_CAPSULE_SHA256,
            "generator_sha256": O1C0186_GENERATOR_SHA256,
            "nested_r199_prefix_sha256": PARENT_PREFIX_SHA256,
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": {
                "nested_parent_regeneration": "O1C-0186 exact regeneration performs four bounded preads from offset zero",
                "current_O1C0187_layer": "one bounded LIVE and one bounded ACK pread from offset zero",
                "full_O1C0187_regeneration": "six bounded preads from offset zero",
            },
            "pread_accounting": {
                "nested_parent_regeneration": {
                    "LIVE": {"calls": 2, "bytes": PARENT_LIVE_PREAD_BYTES},
                    "ACK": {"calls": 2, "bytes": PARENT_ACK_PREAD_BYTES},
                    "total": {"calls": 4, "bytes": PARENT_TOTAL_PREAD_BYTES},
                },
                "current_O1C0187_layer": {
                    "LIVE": {"calls": 1, "bytes": live_bytes},
                    "ACK": {"calls": 1, "bytes": ack_bytes},
                    "total": {"calls": 2, "bytes": live_bytes + ack_bytes},
                },
                "full_O1C0187_regeneration": {
                    "LIVE": {
                        "calls": 3,
                        "bytes": PARENT_LIVE_PREAD_BYTES + live_bytes,
                    },
                    "ACK": {
                        "calls": 3,
                        "bytes": PARENT_ACK_PREAD_BYTES + ack_bytes,
                    },
                    "total": {
                        "calls": 6,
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
                for start in (200, 208, 216)
            },
        },
        "receipt_and_process_provenance": provenance,
        "receipt_boundary": {
            "validated_status0_receipts": integer(
                pin("LIVE", "receipt_count"), "receipt count"
            ),
            "last_command_sequence": FIXED_FALLBACK_SEQUENCE,
            "contiguous": True,
            "terminal_or_SAT_at_or_before_sequence223": False,
        },
        "windows": {
            f"block_{start}_{start + 7}": score.document()
            for start, score in scores.items()
        },
        "trajectory": {
            "disjoint_K_through_r223": [
                *old_k,
                *(scores[start].k for start in (200, 208, 216)),
            ],
            "pinned_K_maximum_at_r199_retained": PINNED_K_MAXIMUM,
            "pinned_K_maximum_float_hex": PINNED_K_MAXIMUM_HEX,
            "pinned_K_maximum_squared": fraction_document(PINNED_K_MAXIMUM_SQUARED),
            "K_squared_delta_from_pinned_maximum": {
                f"block_{start}_{start + 7}": fraction_document(
                    scores[start].score_squared - PINNED_K_MAXIMUM_SQUARED
                )
                for start in (200, 208, 216)
            },
            "no_new_K_maximum_through_r223": True,
        },
        "same_horizon_comparator": comparator,
        "next_sparse_observation": {
            "seal_on": [
                "natural nonzero/terminal status or public SAT model",
                f"new K maximum above {PINNED_K_MAXIMUM}",
                f"fixed fallback sequence {next_fallback}",
            ],
            "fixed_fallback_sequence": next_fallback,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
        },
        "decision": {
            "fixed_fallback_r223_triggered": True,
            "new_K_maximum_triggered": False,
            "repeat_GREEN_observed": True,
            "first_GREEN_triggered": False,
            "process_action_authorized": False,
            "stop_authorized": False,
            "switch_authorized": False,
        },
        "timing_and_resources": {
            "scientific_call_wall_seconds": 0,
            "solver_calls": 0,
            "nested_parent_pread_calls": PARENT_PREAD_CALLS,
            "current_layer_pread_calls": 2,
            "full_regeneration_pread_calls": 6,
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
            "nested_parent_ACK_validation_occurrences": PARENT_ACK_VALIDATION_OCCURRENCES,
            "current_layer_ACK_validation_occurrences": ack_count,
            "full_regeneration_ACK_validation_occurrences": (
                PARENT_ACK_VALIDATION_OCCURRENCES + ack_count
            ),
            "ACKs_written": 0,
            "same_horizon_scores_fabricated": False,
            "repeat_GREEN_claimed": True,
            "repeat_GREEN_is_not_first_GREEN_or_new_K_event": True,
            "key_or_bit_recovery_claimed": False,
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


def status_document() -> dict[str, object]:
    unresolved = unresolved_placeholders()
    if unresolved:
        state = "UNSEALABLE_AWAITING_NATURAL_R223_PINS"
    elif RESULT.exists():
        state = "SEALED_NATURAL_R223_FIXED_FALLBACK"
    else:
        state = "READY_TO_SEAL_NATURAL_R223_FIXED_FALLBACK"
    return {
        "attempt_id": ATTEMPT_ID,
        "state": state,
        "fixed_fallback_sequence": FIXED_FALLBACK_SEQUENCE,
        "unresolved_count": len(unresolved),
        "unresolved_fields": list(unresolved),
        "result_exists": RESULT.exists(),
        "r223_live_or_ACK_read_by_status": False,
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
