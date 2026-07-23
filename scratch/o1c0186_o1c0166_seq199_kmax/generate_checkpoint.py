#!/usr/bin/env python3
"""Seal the naturally reached O1C-0166 r199 predefined new-K event."""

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
O1C0185_DIR = ROOT / "scratch/o1c0185_o1c0166_seq191_fallback"
O1C0185_CAPSULE = O1C0185_DIR / "O1C0185_O1C0166_SEQ191_FALLBACK_20260723.json"
O1C0185_GENERATOR = O1C0185_DIR / "generate_checkpoint.py"
RESULT = HERE / "O1C0186_O1C0166_SEQ199_KMAX_20260723.json"

SCHEMA = "o1c0186-o1c0166-seq199-kmax-checkpoint-v1"
ATTEMPT_ID = "O1C-0186"
RECORDED_AT = "2026-07-23T05:22:06+02:00"

O1C0185_SOURCE_COMMIT = "573ad3f0fe312432368151302fd72b977da6e22e"
O1C0185_DIRECT_PARENT_COMMIT = "6bb801b9794dcbce534f2d6f66aabf814c784d2a"
O1C0185_BRIDGE_PARENT_COMMIT = "e0422be2e13782e2c21523e1f862de81fa93fbb9"
O1C0183_SOURCE_COMMIT = "7fca50f88f43861d4056abb665431d5e96d41a03"
O1C0185_ANCESTRY = (
    O1C0185_SOURCE_COMMIT,
    O1C0185_DIRECT_PARENT_COMMIT,
    O1C0185_BRIDGE_PARENT_COMMIT,
    O1C0183_SOURCE_COMMIT,
)
O1C0185_ROOT_TREE = "0787d3cd1c7e50e7d6600f9cfe342526fcb53ece"
O1C0185_SCRATCH_TREE = "9e1c71f47ff5fbcf7e17b0ca06ff28542f1a3908"
O1C0185_CAPSULE_TREE = "d9a55fa8cc71ab7769c57d0d7cb61b6c6731b67c"
O1C0185_CAPSULE_SHA256 = (
    "2956509c97961ce2eca4060bcb3b5e8ffaeb4612a227a9246b0f1000ba4a80a3"
)
O1C0185_GENERATOR_SHA256 = (
    "d8163e31c4171a7a9c40a38eb8e9bdcab0da62faa38bf21e9f5b481e882e7dfe"
)
O1C0185_CAPSULE_GIT_BLOB = "782dd5e31c1e0401a7725859dd2d2bc9f0a27a5e"
O1C0185_GENERATOR_GIT_BLOB = "5b26a1131c6da72260e30e7b6f24ea1b9626a02e"

PREFIX_BYTES = 314_079
PREFIX_LINES = 201
PREFIX_SHA256 = "222aa6c8e4895937b3271824fa2b958f536e11924796b4dc346b4bbc5e86ad8f"
THROUGH_191_BYTES = 301_543
THROUGH_191_LINES = 193
THROUGH_191_SHA256 = "1a78253b007c089ab538213016e7223dbf231eea39817dc4b4c9e67084f6b8b9"
BLOCK_192_BYTES = 12_536
BLOCK_192_SHA256 = "136b10e33ece8745336af136332519388cc2e848e7e64272b388a8fc2189406f"

ACK_PREFIX_BYTES = 128_180
ACK_PREFIX_LINES = 200
ACK_PREFIX_SHA256 = "95df7e40b82021405f6770436d5990c3df6a4ad0a5df16be1dcb7a2119c24f09"
PARENT_ACK_PREFIX_BYTES = 123_044
PARENT_ACK_VALIDATION_OCCURRENCES = 192
TOTAL_LIVE_PREAD_BYTES = THROUGH_191_BYTES + PREFIX_BYTES
TOTAL_ACK_PREAD_BYTES = PARENT_ACK_PREFIX_BYTES + ACK_PREFIX_BYTES
TOTAL_PREAD_BYTES = TOTAL_LIVE_PREAD_BYTES + TOTAL_ACK_PREAD_BYTES
TOTAL_ACK_VALIDATION_OCCURRENCES = PARENT_ACK_VALIDATION_OCCURRENCES + ACK_PREFIX_LINES
ACK_SCHEMA = "o1c0166-resident-m238-extended-selector-ack-v1"
CHECKPOINT_PROJECTION_BYTES = 359_526
CHECKPOINT_PROJECTION_SHA256 = (
    "18ea52692797a2b4b6c9ec4127d19e487805db6ee084056df47556afa206b5f9"
)
PID_MANIFEST_SHA256 = "2b5c446a543c066a335f7c51f7b9c4889d28b9a7999ce4dc2e0ed3348a73dffa"
NATIVE_PID = 42_472
CONTROLLER_PID = 42_165
SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
SELECTOR_GENERATION_AFTER_199 = 1_898

PREVIOUS_K_MAXIMUM_SEQUENCE = 175
PREVIOUS_K_MAXIMUM = 2.018409419023735
PREVIOUS_K_MAXIMUM_HEX = "0x1.025b3d6652994p+1"
PREVIOUS_K_MAXIMUM_SQUARED = Fraction(
    48_647_673_539_120_878_404_365,
    11_941_078_342_095_257_061_014,
)
NEW_K_MAXIMUM_SEQUENCE = 199
NEW_K_MAXIMUM = 2.126809550829623
NEW_K_MAXIMUM_HEX = "0x1.103b4b9cd11c7p+1"
NEW_K_MAXIMUM_SQUARED = Fraction(
    919_786_329_448_894_273_372_160,
    203_343_243_489_689_663_062_467,
)
NEW_K_DELTA = Fraction(
    670_107_540_447_172_511_011_707_620_105,
    1_491_307_553_845_261_586_899_675_354_914,
)
SCORE_DOCUMENT_SHA256 = (
    "5a7fc76336a1ad7616d0b9ec713a07ec6224d01d9b2d6979912b77193459847f"
)
EXACT_MEDIANS = (
    Fraction(437_921_307_703, 4_195_328),
    Fraction(10_161, 8_192),
    Fraction(1_986_531_504_033_259, 11_063_291_877_960_432),
)
EXACT_RELATIVES = (
    Fraction(1_751_685_230_812, 1_191_070_756_951),
    Fraction(525_086_535_680, 170_723_059_317),
    Fraction(
        1_343_855_873_663_019_168_479_171_415_221,
        3_571_423_904_087_016_965_715_738_792_782,
    ),
    NEW_K_MAXIMUM_SQUARED,
)

O1C0162_FINAL_SEQUENCE = 127
O1C0161_TERMINAL_SEQUENCE = 106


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


def prefix_document(payload: bytes, line_count: int) -> dict[str, object]:
    return {
        "bytes": len(payload),
        "line_count": line_count,
        "sha256": sha256_bytes(payload),
    }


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
        *O1C0185_ANCESTRY,
        O1C0185_ROOT_TREE,
        O1C0185_SCRATCH_TREE,
        O1C0185_CAPSULE_TREE,
        O1C0185_CAPSULE_GIT_BLOB,
        O1C0185_GENERATOR_GIT_BLOB,
    )
    objects = read_git_objects(requested)
    expected_commit_links = {
        O1C0185_SOURCE_COMMIT: (
            O1C0185_ROOT_TREE,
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
            raise CheckpointError("O1C-0185 pinned ancestry differs")
    if objects[O1C0183_SOURCE_COMMIT][0] != "commit":
        raise CheckpointError("O1C-0183 ancestry anchor is not a commit")
    root_kind, root_payload = objects[O1C0185_ROOT_TREE]
    scratch_kind, scratch_payload = objects[O1C0185_SCRATCH_TREE]
    capsule_tree_kind, capsule_tree_payload = objects[O1C0185_CAPSULE_TREE]
    if (
        root_kind != "tree"
        or scratch_kind != "tree"
        or capsule_tree_kind != "tree"
        or parse_tree(root_payload, "O1C-0185 root tree").get("scratch")
        != ("40000", O1C0185_SCRATCH_TREE)
        or parse_tree(scratch_payload, "O1C-0185 scratch tree").get(
            "o1c0185_o1c0166_seq191_fallback"
        )
        != ("40000", O1C0185_CAPSULE_TREE)
    ):
        raise CheckpointError("O1C-0185 pinned tree path differs")
    capsule_entries = parse_tree(capsule_tree_payload, "O1C-0185 capsule tree")
    if (
        capsule_entries.get(O1C0185_CAPSULE.name)
        != ("100644", O1C0185_CAPSULE_GIT_BLOB)
        or capsule_entries.get(O1C0185_GENERATOR.name)
        != ("100644", O1C0185_GENERATOR_GIT_BLOB)
        or objects[O1C0185_CAPSULE_GIT_BLOB] != ("blob", capsule_payload)
        or objects[O1C0185_GENERATOR_GIT_BLOB] != ("blob", generator_payload)
        or git_blob_oid(capsule_payload) != O1C0185_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0185_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0185 committed blob identity differs")
    return {
        "source_commit": O1C0185_SOURCE_COMMIT,
        "ancestry_path_to_O1C0183_inclusive": list(O1C0185_ANCESTRY),
        "root_tree": O1C0185_ROOT_TREE,
        "scratch_tree": O1C0185_SCRATCH_TREE,
        "capsule_directory_tree": O1C0185_CAPSULE_TREE,
        "capsule_git_blob_oid": O1C0185_CAPSULE_GIT_BLOB,
        "generator_git_blob_oid": O1C0185_GENERATOR_GIT_BLOB,
        "validation": "git cat-file --batch; commit links, tree path, blob payloads, object OIDs",
    }


_PARENT: Any | None = None


def load_o1c0185() -> tuple[Mapping[str, Any], Any, Any, Any, dict[str, object]]:
    global _PARENT
    capsule_payload = pinned_bytes(
        O1C0185_CAPSULE,
        O1C0185_CAPSULE_SHA256,
        "O1C-0185 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0185_GENERATOR,
        O1C0185_GENERATOR_SHA256,
        "O1C-0185 generator",
        require_0444=False,
    )
    git_identity = validate_parent_git_identity(capsule_payload, generator_payload)
    capsule = strict_json(capsule_payload, "O1C-0185 capsule")
    source = mapping(capsule.get("source"), "O1C-0185 source")
    prefixes = mapping(source.get("prefixes"), "O1C-0185 prefixes")
    through191 = mapping(
        prefixes.get("header_and_receipts_0_191"), "O1C-0185 through191"
    )
    generator = mapping(capsule.get("generator"), "O1C-0185 generator envelope")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0185 policy")
    trajectory = mapping(capsule.get("trajectory"), "O1C-0185 trajectory")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0185 claims")
    events = capsule.get("classification_events")
    if (
        capsule.get("schema") != "o1c0185-o1c0166-seq191-fallback-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0185"
        or capsule.get("classification") != "IMMUTABLE_ZERO_SCIENCE_R191_FIXED_FALLBACK"
        or through191
        != {
            "bytes": THROUGH_191_BYTES,
            "line_count": THROUGH_191_LINES,
            "sha256": THROUGH_191_SHA256,
        }
        or generator.get("sha256") != O1C0185_GENERATOR_SHA256
        or policy.get("fixed_fallback_sequence") != 223
        or trajectory.get("pinned_K_maximum_at_r175") != PREVIOUS_K_MAXIMUM
        or trajectory.get("r175_maximum_retained_at_r191") is not True
        or not isinstance(events, list)
        or len(events) != 1
        or mapping(events[0], "O1C-0185 event").get("trigger")
        != "FIXED_FALLBACK_SEQUENCE"
        or claims.get("scientific_calls") != 0
        or claims.get("solver_calls") != 0
        or claims.get("stop_or_switch_authorized") is not False
    ):
        raise CheckpointError("O1C-0185 pinned contract differs")
    if _PARENT is None:
        name = "_o1c0185_pinned_d8163e31"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0185_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0185_GENERATOR), "exec"),
                module.__dict__,
            )
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _PARENT = module
    regenerated = _PARENT.result_bytes(_PARENT.build_capsule())
    if regenerated != capsule_payload:
        raise CheckpointError("O1C-0185 capsule does not regenerate exactly")
    _, _, base, analyzer = _PARENT.load_o1c0183()
    return capsule, _PARENT, base, analyzer, git_identity


def read_candidate(base: Any, analyzer: Any, path: Path = LIVE) -> Any:
    raw = pread_exact(path, PREFIX_BYTES, "O1C-0166 r199 prefix")
    if (
        sha256_bytes(raw) != PREFIX_SHA256
        or raw.count(b"\n") != PREFIX_LINES
        or not raw.endswith(b"\n")
    ):
        raise CheckpointError("O1C-0166 r199 exact prefix identity differs")
    try:
        snapshot = base.parse_trace(
            path,
            raw,
            PREFIX_SHA256,
            200,
            analyzer.O1C0166_IDENTITY,
            analyzer,
            "O1C-0166 r199 prefix",
        )
    except base.CheckpointError as error:
        raise CheckpointError(
            f"O1C-0166 r199 prefix: pinned validation failed: {error}"
        ) from error
    through191 = b"".join(snapshot.lines[:THROUGH_191_LINES])
    block192 = base.block_bytes(snapshot, 192)
    if (
        len(through191) != THROUGH_191_BYTES
        or sha256_bytes(through191) != THROUGH_191_SHA256
        or len(block192) != BLOCK_192_BYTES
        or sha256_bytes(block192) != BLOCK_192_SHA256
    ):
        raise CheckpointError("candidate nested parent prefix or block192 differs")
    if any(receipt.get("status") != 0 for receipt in snapshot.trace.receipts):
        raise CheckpointError("candidate status0 trajectory differs")
    return snapshot


def score_candidate(snapshot: Any, analyzer: Any) -> Any:
    baseline = analyzer.raw_window_medians(snapshot.trace.receipts, 0)
    score = analyzer.window_score(snapshot.trace.receipts, 192, baseline)
    document = score.document()
    expected_thresholds = {
        "K_at_least_1_75": True,
        "RP_at_least_1_5": False,
        "RD_at_least_2": True,
        "RW_at_most_1_25": True,
    }
    if (
        sha256_bytes(canonical_bytes(document)) != SCORE_DOCUMENT_SHA256
        or (
            score.propagations_per_conflict,
            score.decisions_per_conflict,
            score.wall_us_per_propagation,
        )
        != EXACT_MEDIANS
        or (score.rp, score.rd, score.rw, score.score_squared) != EXACT_RELATIVES
        or (
            float(score.rp),
            float(score.rd),
            float(score.rw),
            score.k,
            score.qualifies,
        )
        != (
            1.470681083041705,
            3.0756626420629853,
            0.376280136369462,
            NEW_K_MAXIMUM,
            False,
        )
        or score.k.hex() != NEW_K_MAXIMUM_HEX
        or score.routing_state != "NOT_GREEN"
        or document.get("thresholds") != expected_thresholds
        or NEW_K_MAXIMUM_SQUARED - PREVIOUS_K_MAXIMUM_SQUARED != NEW_K_DELTA
        or not (score.score_squared > PREVIOUS_K_MAXIMUM_SQUARED)
    ):
        raise ImplementationDefect("candidate exact score 192..199 differs")
    return score


def read_ack_prefix(
    snapshot: Any, path: Path = ACKS
) -> tuple[bytes, tuple[Mapping[str, Any], ...]]:
    raw = pread_exact(path, ACK_PREFIX_BYTES, "O1C-0166 ACK0..199 prefix")
    if sha256_bytes(raw) != ACK_PREFIX_SHA256 or not raw.endswith(b"\n"):
        raise CheckpointError("O1C-0166 ACK0..199 exact prefix identity differs")
    lines = tuple(raw.splitlines(keepends=True))
    if len(lines) != ACK_PREFIX_LINES or any(
        not line.endswith(b"\n") for line in lines
    ):
        raise CheckpointError("O1C-0166 ACK0..199 framing differs")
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
        integer(objects[-1].get("selector_generation"), "ACK199 generation")
        != SELECTOR_GENERATION_AFTER_199
    ):
        raise CheckpointError("O1C-0166 ACK199 selector generation differs")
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
    if not isinstance(attempts_value, list) or len(attempts_value) < 200:
        raise CheckpointError("O1C-0166 checkpoint does not reach sequence199")
    attempts = attempts_value[:200]
    if (
        checkpoint.get("schema") != "o1c0166-resident-m238-extended-checkpoint-v1"
        or checkpoint.get("attempt_id") != "O1C-0166"
        or integer(checkpoint.get("native_pid"), "checkpoint native PID") != NATIVE_PID
        or checkpoint.get("single_native_pid") is not True
        or checkpoint.get("same_solver_instance") is not True
        or integer(checkpoint.get("active_generation"), "checkpoint generation") != 0
        or integer(checkpoint.get("attempt_count"), "checkpoint count") < 200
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
        raise CheckpointError("O1C-0166 checkpoint attempts0..199 projection differs")
    if len(ack_objects) != 200:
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
    receipt199 = snapshot.trace.receipts[199]
    if (
        receipt199.get("command_sequence") != 199
        or receipt199.get("status") != 0
        or receipt199.get("adopted_core") is not False
        or receipt199.get("result_core_width") != 0
        or receipt199.get("observed_selector_generation") != 1897
    ):
        raise CheckpointError("receipt199 new-K event status differs")
    return {
        "ACK_path": str(ACKS.relative_to(ROOT)),
        "ACK_headerless_prefix_0_199": prefix_document(ack_raw, ACK_PREFIX_LINES),
        "ACK_sequences": {"first": 0, "last": 199, "contiguous": True},
        "all_receipt_ingested": True,
        "checkpoint_path": str(CHECKPOINT.relative_to(ROOT)),
        "checkpoint_projection_0_199_bytes": CHECKPOINT_PROJECTION_BYTES,
        "checkpoint_projection_0_199_sha256": CHECKPOINT_PROJECTION_SHA256,
        "checkpoint_validated_at_least_through_sequence": 199,
        "checkpoint_later_attempt_semantics_excluded_from_classification": True,
        "PID_manifest_path": str(PID_MANIFEST.relative_to(ROOT)),
        "PID_manifest_sha256": PID_MANIFEST_SHA256,
        "controller_pid": CONTROLLER_PID,
        "native_pid": NATIVE_PID,
        "single_native_pid_through_sequence199": True,
        "same_solver_instance_through_sequence199": True,
        "PID_identity_unchanged_through_sequence199": True,
        "receipt199": {
            "status": 0,
            "adopted_core": False,
            "result_core_width": 0,
            "observed_selector_generation": 1897,
        },
        "access_mode": "read-only validation; no writes or process signals",
    }


def no_same_horizon_comparator(parent_capsule: Mapping[str, Any]) -> dict[str, object]:
    comparator = mapping(
        parent_capsule.get("same_horizon_comparator"), "O1C-0185 comparator"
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
            "192..199": {
                "O1C0161": "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
                "O1C0162": "NOT_COVERED_ARCHIVED_TRACE_ENDS_AT_SEQUENCE_127",
            }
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
    parent_capsule, _, base, analyzer, git_identity = load_o1c0185()
    snapshot = read_candidate(base, analyzer)
    ack_raw, ack_objects = read_ack_prefix(snapshot)
    provenance = read_provenance(snapshot, ack_raw, ack_objects)
    score = score_candidate(snapshot, analyzer)
    comparator = no_same_horizon_comparator(parent_capsule)
    parent_source = mapping(parent_capsule.get("source"), "O1C-0185 source")
    parent_prefixes = mapping(parent_source.get("prefixes"), "O1C-0185 source prefixes")
    parent_formula = mapping(parent_capsule.get("formula"), "O1C-0185 formula")
    parent_windows = mapping(parent_capsule.get("windows"), "O1C-0185 windows")
    parent_trajectory = mapping(parent_capsule.get("trajectory"), "O1C-0185 trajectory")
    old_k = parent_trajectory.get("disjoint_K_through_r191")
    old_ranges = parent_trajectory.get("disjoint_post_baseline_ranges")
    if not isinstance(old_k, list) or not isinstance(old_ranges, list):
        raise ImplementationDefect("O1C-0185 disjoint trajectory differs")
    all_k = [*old_k, score.k]
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": RECORDED_AT,
        "classification": "IMMUTABLE_ZERO_SCIENCE_R199_PREDEFINED_NEW_K_MAXIMUM_EVENT",
        "classification_events": [
            {
                "receipt_horizon": 199,
                "trigger": "PREDEFINED_NEW_K_MAXIMUM_EVENT",
                "previous_K_maximum_sequence": PREVIOUS_K_MAXIMUM_SEQUENCE,
                "previous_K_maximum": PREVIOUS_K_MAXIMUM,
                "new_K_maximum_sequence": NEW_K_MAXIMUM_SEQUENCE,
                "new_K_maximum": NEW_K_MAXIMUM,
                "fires_independently_of_GREEN_state": True,
            }
        ],
        "non_event_observations": {
            "block_192_199_routing_state": "NOT_GREEN",
            "block_192_199_structural_GREEN": False,
            "natural_nonzero_terminal_or_public_SAT_observed": False,
            "fixed_fallback_r223_reached": False,
            "core_or_recovery_observed": False,
        },
        "pinned_O1C0185": {
            **git_identity,
            "capsule_path": str(O1C0185_CAPSULE.relative_to(ROOT)),
            "capsule_sha256": O1C0185_CAPSULE_SHA256,
            "generator_path": str(O1C0185_GENERATOR.relative_to(ROOT)),
            "generator_sha256": O1C0185_GENERATOR_SHA256,
            "nested_r191_prefix_sha256": THROUGH_191_SHA256,
            "load_method": "SHA/blob/tree/commit-pinned in-memory source execution and exact regeneration",
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": {
                "nested_parent_regeneration": "O1C-0185 performs one bounded LIVE os.pread and one bounded ACK os.pread from offset zero",
                "current_O1C0186_layer": "one bounded LIVE os.pread and one bounded ACK os.pread from offset zero",
                "full_O1C0186_regeneration": "four bounded os.pread calls from offset zero: two LIVE and two ACK",
            },
            "pread_accounting": {
                "nested_parent_regeneration": {
                    "LIVE": {"calls": 1, "bytes": THROUGH_191_BYTES},
                    "ACK": {"calls": 1, "bytes": PARENT_ACK_PREFIX_BYTES},
                    "total": {
                        "calls": 2,
                        "bytes": THROUGH_191_BYTES + PARENT_ACK_PREFIX_BYTES,
                    },
                },
                "current_O1C0186_layer": {
                    "LIVE": {"calls": 1, "bytes": PREFIX_BYTES},
                    "ACK": {"calls": 1, "bytes": ACK_PREFIX_BYTES},
                    "total": {
                        "calls": 2,
                        "bytes": PREFIX_BYTES + ACK_PREFIX_BYTES,
                    },
                },
                "full_O1C0186_regeneration": {
                    "LIVE": {"calls": 2, "bytes": TOTAL_LIVE_PREAD_BYTES},
                    "ACK": {"calls": 2, "bytes": TOTAL_ACK_PREAD_BYTES},
                    "total": {"calls": 4, "bytes": TOTAL_PREAD_BYTES},
                },
            },
            "later_appends_permitted_and_ignored": True,
            "prefix_mutation_or_truncation_permitted": False,
            "current_layer_bytes_after_receipt199_read_hashed_or_interpreted": 0,
            "nested_parent_read_is_exactly_bounded_through_receipt191": True,
            "prefixes": {
                **dict(parent_prefixes),
                "header_and_receipts_0_199": prefix_document(
                    snapshot.raw, PREFIX_LINES
                ),
                "block_192_199": prefix_document(base.block_bytes(snapshot, 192), 8),
            },
        },
        "candidate": {
            "trace": "O1C-0166",
            "receipt_horizon": 199,
            "new_disjoint_block": "192..199",
            "window_size": 8,
            "baseline": "receipts 0..7",
            "event_policy": "predefined new K maximum, independently of GREEN",
        },
        "receipt_and_process_provenance": provenance,
        "receipt_boundary": {
            "validated_status0_receipts": 200,
            "first_command_sequence": 0,
            "last_command_sequence": 199,
            "contiguous": True,
            "status_trajectory": "200 x status0",
            "terminal_or_SAT_at_or_before_sequence199": False,
            "receipt199_ACKed_and_ingested": True,
            "native_pid_unchanged": True,
        },
        "formula": dict(parent_formula),
        "windows": {
            **dict(parent_windows),
            "block_192_199": score.document(),
        },
        "trajectory": {
            "disjoint_post_baseline_ranges": [*old_ranges, "192-199"],
            "disjoint_K_through_r199": all_k,
            "checkpoint_K": [score.k],
            "previous_K_maximum_at_r175": PREVIOUS_K_MAXIMUM,
            "previous_K_maximum_float_hex": PREVIOUS_K_MAXIMUM_HEX,
            "previous_K_maximum_squared": fraction_document(PREVIOUS_K_MAXIMUM_SQUARED),
            "new_K_maximum_at_r199": NEW_K_MAXIMUM,
            "new_K_maximum_float_hex": NEW_K_MAXIMUM_HEX,
            "new_K_maximum_squared": fraction_document(NEW_K_MAXIMUM_SQUARED),
            "new_K_squared_delta_from_previous_maximum": fraction_document(NEW_K_DELTA),
            "block_192_199_NOT_GREEN_solely_due_to_RP": True,
            "r175_maximum_superseded_at_r199": True,
            "new_maximum_is_not_a_GREEN_event": True,
            "interpretation": "The predefined r199 new-K event fires because exact K exceeds the r175 maximum. The block remains NOT_GREEN solely on RP. Descriptive only.",
        },
        "same_horizon_comparator": comparator,
        "next_sparse_observation": {
            "seal_on": [
                "natural nonzero/terminal status or public SAT model",
                "new K maximum above 2.126809550829623",
                "fixed fallback sequence 223",
            ],
            "fixed_fallback_sequence": 223,
            "fallback_is_absolute_and_not_reset_by_r199_K_event": True,
            "receipts_until_fixed_fallback_after_r199": 24,
            "new_pinned_K_maximum": NEW_K_MAXIMUM,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
            "policy_is_descriptive_monitoring_only": True,
        },
        "decision": {
            "block192_199_qualifies": False,
            "new_K_maximum_triggered": True,
            "predefined_new_K_event_triggered": True,
            "GREEN_triggered": False,
            "fixed_fallback_r223_triggered": False,
            "classification": "R199_PREDEFINED_NEW_K_MAXIMUM_DESCRIPTIVE_ONLY",
            "negative_routing_gate_authorized": False,
            "stop_authorized": False,
            "switch_authorized": False,
            "process_action_authorized": False,
        },
        "timing_and_resources": {
            "scientific_call_wall_seconds": 0,
            "solver_calls": 0,
            "scientific_processes_created": 0,
            "read_only_git_cat_file_helper_processes_per_regeneration": 1,
            "nested_parent_regeneration_preads": {
                "calls": 2,
                "LIVE_bytes": THROUGH_191_BYTES,
                "ACK_bytes": PARENT_ACK_PREFIX_BYTES,
                "combined_bytes": THROUGH_191_BYTES + PARENT_ACK_PREFIX_BYTES,
            },
            "current_O1C0186_layer_preads": {
                "calls": 2,
                "LIVE_bytes": PREFIX_BYTES,
                "ACK_bytes": ACK_PREFIX_BYTES,
                "combined_bytes": PREFIX_BYTES + ACK_PREFIX_BYTES,
            },
            "full_regeneration_preads": {
                "calls": 4,
                "LIVE_calls": 2,
                "LIVE_bytes": TOTAL_LIVE_PREAD_BYTES,
                "ACK_calls": 2,
                "ACK_bytes": TOTAL_ACK_PREAD_BYTES,
                "combined_bytes": TOTAL_PREAD_BYTES,
            },
            "same_horizon_reference_bytes_read": 0,
            "generator_runtime_is_environment_dependent_and_not_a_scientific_metric": True,
            "measurement_command_documented_in_README": "/usr/bin/time -l make all",
        },
        "claim_boundary": {
            "scientific_calls": 0,
            "solver_calls": 0,
            "full_round_calls": 0,
            "live_process_inspections_or_signals": 0,
            "commands_read_or_written": 0,
            "read_only_git_object_validation": True,
            "current_layer_ACK_prefix_bytes_read": len(ack_raw),
            "nested_parent_ACK_prefix_bytes_read": PARENT_ACK_PREFIX_BYTES,
            "full_regeneration_ACK_prefix_bytes_read": TOTAL_ACK_PREAD_BYTES,
            "unique_ACK_sequences_covered": 200,
            "current_layer_ACK_validation_occurrences": ACK_PREFIX_LINES,
            "nested_parent_ACK_validation_occurrences": PARENT_ACK_VALIDATION_OCCURRENCES,
            "full_regeneration_ACK_validation_occurrences": TOTAL_ACK_VALIDATION_OCCURRENCES,
            "ACKs_written": 0,
            "checkpoint_and_PID_files_opened_read_only": True,
            "selector_artifacts_written": 0,
            "current_layer_LIVE_pread_bytes": PREFIX_BYTES,
            "nested_parent_LIVE_pread_bytes": THROUGH_191_BYTES,
            "full_regeneration_LIVE_pread_bytes": TOTAL_LIVE_PREAD_BYTES,
            "full_regeneration_pread_calls": 4,
            "full_regeneration_combined_pread_bytes": TOTAL_PREAD_BYTES,
            "current_layer_live_bytes_beyond_receipt199_read": 0,
            "archived_O1C0161_files_opened": 0,
            "archived_O1C0162_files_opened": 0,
            "same_horizon_scores_fabricated": False,
            "classification_is_predefined_r199_new_K_descriptive_only": True,
            "predictive_validity_claimed": False,
            "causal_proof_claimed": False,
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
            "python_dependencies": "standard library only",
            "external_read_only_helper": "git cat-file --batch",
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
