#!/usr/bin/env python3
"""Regenerate and seal the natural O1C-0166 r319 fixed-fallback capsule."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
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
O1C0190_DIR = ROOT / "scratch/o1c0190_o1c0166_seq287_fallback"
O1C0190_CAPSULE = O1C0190_DIR / "O1C0190_O1C0166_SEQ287_FALLBACK_20260723.json"
O1C0190_GENERATOR = O1C0190_DIR / "generate_checkpoint.py"
RESULT = HERE / "O1C0191_O1C0166_SEQ319_FALLBACK_20260723.json"

SCHEMA = "o1c0191-o1c0166-seq319-fallback-checkpoint-v1"
ATTEMPT_ID = "O1C-0191"
FIXED_FALLBACK_SEQUENCE = 319
NEXT_FIXED_FALLBACK_SEQUENCE = 351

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
O1C0190_ANCESTRY = (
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
O1C0190_ROOT_TREE = "751c06166efaedafda46d5006f67659b19981c7e"
O1C0190_SCRATCH_TREE = "ad88061adf7323ca5522cb8405e027ae8857cb75"
O1C0190_CAPSULE_TREE = "bde9aa2e781a419011df3cebaf96629a90762e7c"
O1C0190_CAPSULE_GIT_BLOB = "7ba6cf258f2947c16242d61761065b54e0415170"
O1C0190_GENERATOR_GIT_BLOB = "a01cfaa5e31b9d1d79eebe8a9bcddb1283c3c2ef"
O1C0190_CAPSULE_BYTES = 22_101
O1C0190_GENERATOR_BYTES = 55_893
O1C0190_CAPSULE_SHA256 = (
    "a8700eaae06ff4deeca476a1f3b8539ce08eba905a37cbe1d4f1c42794fb58b4"
)
O1C0190_GENERATOR_SHA256 = (
    "1ebd7aa7998f49c440a30e24dac38a64a320e7074ec624aedd47e5494ec1c79b"
)
UNSEALABLE = "__AWAITING_COMMITTED_O1C0190_PARENT_PIN__"
COMMITTED_O1C0190_PINS: dict[str, object] = {
    "source_commit": O1C0190_SOURCE_COMMIT,
    "direct_parent_commit": O1C0190_DIRECT_PARENT_COMMIT,
    "root_tree": O1C0190_ROOT_TREE,
    "scratch_tree": O1C0190_SCRATCH_TREE,
    "capsule_directory_tree": O1C0190_CAPSULE_TREE,
    "capsule_git_blob_oid": O1C0190_CAPSULE_GIT_BLOB,
    "generator_git_blob_oid": O1C0190_GENERATOR_GIT_BLOB,
    "capsule_bytes": O1C0190_CAPSULE_BYTES,
    "generator_bytes": O1C0190_GENERATOR_BYTES,
    "capsule_sha256": O1C0190_CAPSULE_SHA256,
    "generator_sha256": O1C0190_GENERATOR_SHA256,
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
)
PARENT_LIVE_PREAD_BYTES = 2_210_524
PARENT_ACK_PREAD_BYTES = 902_616
PARENT_TOTAL_PREAD_BYTES = 3_113_140
PARENT_PREAD_CALLS = 12
PARENT_ACK_VALIDATION_OCCURRENCES = 1_408
PARENT_UNIQUE_ACK_SEQUENCES = 288
FULL_LIVE_PREAD_BYTES = 2_712_794
FULL_ACK_PREAD_BYTES = 1_107_836
FULL_TOTAL_PREAD_BYTES = 3_820_630
FULL_PREAD_CALLS = 14
FULL_ACK_VALIDATION_OCCURRENCES = 1_728
PINNED_K_MAXIMUM = 2.376537093971352
PINNED_K_MAXIMUM_HEX = "0x1.30325e142b3e3p+1"
PINNED_K_MAXIMUM_SQUARED = Fraction(
    343_568_826_580_407_482_880_000,
    60_830_944_122_266_382_384_983,
)

R319_PINS: dict[str, Any] = {
    "recorded_at": "2026-07-23T07:54:01+02:00",
    "LIVE": {
        "prefix_bytes": 502_270,
        "prefix_lines": 321,
        "prefix_sha256": "ff75bf871546d84802e9d0242445977963e8e631f7d708ac2b77aec6ced5a66e",
        "receipt_count": 320,
        "block_312_319_bytes": 12_552,
        "block_312_319_sha256": (
            "2e3e5a9dab3d4b9ad594c77a4d0af7124944bc79048e41433b13f15e5bdc48ea"
        ),
    },
    "ACK": {
        "prefix_bytes": 205_220,
        "prefix_lines": 320,
        "prefix_sha256": "b0b3e9bfe283c8585d5b935b084be1a0636bbe54e7044cc4c7faa3c3c75a5190",
        "selector_generation_after_319": 2_018,
    },
    "checkpoint": {
        "attempt_count_covered": 320,
        "projection_bytes": 575_916,
        "projection_sha256": "5ce29e0125071ac3ee89ff0ac2361feb451aca820e2173e0f667c8f498817c04",
    },
    "nested_r311": {
        "recorded_at": "2026-07-23T07:42:17+02:00",
        "LIVE_prefix_bytes": 489_718,
        "LIVE_prefix_lines": 313,
        "LIVE_prefix_sha256": (
            "5d554c0588f5259c06af52bfb926c98422c9d6b2dc968396aa72cb1ce97a0050"
        ),
        "ACK_prefix_bytes": 200_084,
        "ACK_prefix_lines": 312,
        "ACK_prefix_sha256": (
            "55f04d3ce57fb456a3eebf4a39076d1fd2e96463ef0c06d285f2d7c1b6543c4c"
        ),
        "checkpoint_attempt_count": 312,
        "checkpoint_projection_bytes": 561_481,
        "checkpoint_projection_sha256": (
            "88a215a70ecc61fd6f40497772c56f732e23f9402ccf5e87e30c875165da66d0"
        ),
        "block_304_311_bytes": 12_552,
        "block_304_311_sha256": (
            "db76043afb944fce11515faec6537339053db4f3c9c346e6cb693f593a935da9"
        ),
    },
    "receipt311": {
        "line_sha256": "b790f940ca5e5de5825914e2f83d7c81b1dd56f71f348e4669d41ab39a3fef82",
        "observed_selector_generation": 2_009,
    },
    "ACK311": {
        "line_sha256": "6bdec61a70cfb93a300925585308fe5a654d83a610e124a470e9078b109e4e28",
        "selector_generation": 2_010,
    },
    "receipt319": {
        "line_bytes": 1_569,
        "line_sha256": "931ff7b50f816f378b0d040589a03613dd31d6c53aa5c35cd94f007d9739c81a",
        "status": 0,
        "native_pid": NATIVE_PID,
        "adopted_core": False,
        "result_core_width": 0,
        "observed_selector_generation": 2_017,
        "key_model_hex": None,
    },
    "ACK319": {
        "line_bytes": 642,
        "line_sha256": "ee893adc36667129cc62b9fb49b6ede157fa0c680fc5e76e096d362c8f0eb8d2",
        "selector_generation": 2_018,
    },
    "score304": {
        "document_bytes": 1_199,
        "document_sha256": "0ace5e10c35d181d1440297364479337cab9d385cf9923034c0dabf0fa2183e6",
        "propagations_per_conflict": "70431683353/699392",
        "decisions_per_conflict": "37159257/33562624",
        "wall_us_per_propagation": "311598930209751/1535305029033743",
        "RP": "281726733412/198560245789",
        "RD": "525086535680/152390112957",
        "RW": "95452776841154276455042002552/224433186367971983174538134369",
        "K_squared": "147930914455749986140160/30258618284555393588073",
        "K": 2.211082384438965,
        "K_float_hex": "0x1.1b04bf60f6a9bp+1",
        "guards": [True, False, True, True],
        "qualifies": False,
        "routing_state": "NOT_GREEN",
    },
    "score312": {
        "document_bytes": 1_201,
        "document_sha256": "89573cec1fa451fdfe4bc13de7ee3c67f234b173e178a5fd4e83664ed42c1869",
        "propagations_per_conflict": "1024943578151/8390656",
        "decisions_per_conflict": "10864127/8398850",
        "wall_us_per_propagation": "84573029746884613/452373337177373644",
        "RP": "2049887156302/1191070756951",
        "RD": "131399828875/44553784827",
        "RW": "6476859957265873710879929541594/16532152824792113398451608878013",
        "K_squared": "269354821551143177820250/53066710218926868582477",
        "K_squared_delta_from_pinned_max": (
            "-1134360877014129101876754850250/1982625307422616518183054614523"
        ),
        "K": 2.252948656187314,
        "K_float_hex": "0x1.20609f1ef2220p+1",
        "guards": [True, True, True, True],
        "qualifies": True,
        "routing_state": "GREEN",
    },
    "intermediate_scores": {
        288: {"K": 1.9568662684240246, "guards": [True, False, True, True]},
        296: {"K": 2.352563232939711, "guards": [True, True, True, True]},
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


def mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise CheckpointError(f"{label} is not a mapping")
    return cast(Mapping[str, Any], value)


def integer(value: object, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise CheckpointError(f"{label} is not an integer")
    return value


def string(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise CheckpointError(f"{label} is not a string")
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


def pin(section: str, field: str) -> object:
    return mapping(R319_PINS.get(section), f"R319_PINS.{section}").get(field)


def unresolved_committed_parent_pins() -> tuple[str, ...]:
    return tuple(
        f"COMMITTED_O1C0190_PINS.{field}"
        for field, value in COMMITTED_O1C0190_PINS.items()
        if value == UNSEALABLE
    )


def require_committed_o1c0190_pins() -> None:
    unresolved = unresolved_committed_parent_pins()
    if unresolved:
        raise UnsealablePlaceholder(
            f"{len(unresolved)} committed O1C-0190 parent pins unresolved; "
            f"first={unresolved[0]}"
        )


_PARENT: Any | None = None


def load_parent_module(generator_payload: bytes) -> Any:
    global _PARENT
    if _PARENT is None:
        name = "_o1c0190_pinned_1ebd7aa7"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0190_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0190_GENERATOR), "exec"),
                module.__dict__,
            )
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _PARENT = module
    return _PARENT


def validate_parent_git_identity(
    capsule_payload: bytes, generator_payload: bytes, parent: Any
) -> dict[str, object]:
    requested = (
        *O1C0190_ANCESTRY,
        O1C0190_ROOT_TREE,
        O1C0190_SCRATCH_TREE,
        O1C0190_CAPSULE_TREE,
        O1C0190_CAPSULE_GIT_BLOB,
        O1C0190_GENERATOR_GIT_BLOB,
    )
    objects = parent.read_git_objects(requested)
    source_kind, source_payload = objects[O1C0190_SOURCE_COMMIT]
    if source_kind != "commit" or parent.parse_commit(
        source_payload, "O1C-0190 commit"
    ) != (O1C0190_ROOT_TREE, (O1C0190_DIRECT_PARENT_COMMIT,)):
        raise CheckpointError("O1C-0190 source commit identity differs")
    for current, expected_parent in zip(
        O1C0190_ANCESTRY[:-1], O1C0190_ANCESTRY[1:], strict=True
    ):
        kind, payload = objects[current]
        if kind != "commit":
            raise CheckpointError("O1C-0190 ancestry member is not a commit")
        _, parents = parent.parse_commit(payload, current)
        if parents != (expected_parent,):
            raise CheckpointError("O1C-0190 pinned ancestry differs")
    if objects[O1C0183_SOURCE_COMMIT][0] != "commit":
        raise CheckpointError("O1C-0183 ancestry anchor is not a commit")
    root_kind, root_payload = objects[O1C0190_ROOT_TREE]
    scratch_kind, scratch_payload = objects[O1C0190_SCRATCH_TREE]
    capsule_tree_kind, capsule_tree_payload = objects[O1C0190_CAPSULE_TREE]
    if (
        root_kind != "tree"
        or scratch_kind != "tree"
        or capsule_tree_kind != "tree"
        or parent.parse_tree(root_payload, "O1C-0190 root tree").get("scratch")
        != ("40000", O1C0190_SCRATCH_TREE)
        or parent.parse_tree(scratch_payload, "O1C-0190 scratch tree").get(
            O1C0190_DIR.name
        )
        != ("40000", O1C0190_CAPSULE_TREE)
    ):
        raise CheckpointError("O1C-0190 pinned tree path differs")
    entries = parent.parse_tree(capsule_tree_payload, "O1C-0190 capsule tree")
    if (
        entries.get(O1C0190_CAPSULE.name) != ("100644", O1C0190_CAPSULE_GIT_BLOB)
        or entries.get(O1C0190_GENERATOR.name) != ("100644", O1C0190_GENERATOR_GIT_BLOB)
        or objects[O1C0190_CAPSULE_GIT_BLOB] != ("blob", capsule_payload)
        or objects[O1C0190_GENERATOR_GIT_BLOB] != ("blob", generator_payload)
        or parent.git_blob_oid(capsule_payload) != O1C0190_CAPSULE_GIT_BLOB
        or parent.git_blob_oid(generator_payload) != O1C0190_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0190 committed blob identity differs")
    return {
        "source_commit": O1C0190_SOURCE_COMMIT,
        "direct_parent_commit": O1C0190_DIRECT_PARENT_COMMIT,
        "ancestry_path_to_O1C0183_inclusive": list(O1C0190_ANCESTRY),
        "root_tree": O1C0190_ROOT_TREE,
        "scratch_tree": O1C0190_SCRATCH_TREE,
        "capsule_directory_tree": O1C0190_CAPSULE_TREE,
        "capsule_git_blob_oid": O1C0190_CAPSULE_GIT_BLOB,
        "generator_git_blob_oid": O1C0190_GENERATOR_GIT_BLOB,
        "capsule_git_mode": "100644",
        "generator_git_mode": "100644",
    }


def validate_parent_artifacts() -> tuple[
    Mapping[str, Any], bytes, bytes, Any, dict[str, object]
]:
    require_committed_o1c0190_pins()
    capsule_payload = pinned_bytes(
        O1C0190_CAPSULE,
        O1C0190_CAPSULE_SHA256,
        "O1C-0190 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0190_GENERATOR,
        O1C0190_GENERATOR_SHA256,
        "O1C-0190 generator",
        require_0444=False,
    )
    if (
        len(capsule_payload) != O1C0190_CAPSULE_BYTES
        or len(generator_payload) != O1C0190_GENERATOR_BYTES
    ):
        raise CheckpointError("O1C-0190 local artifact size differs")
    parent = load_parent_module(generator_payload)
    identity = validate_parent_git_identity(capsule_payload, generator_payload, parent)
    capsule = strict_json(capsule_payload, "O1C-0190 capsule")
    source = mapping(capsule.get("source"), "O1C-0190 source")
    prefix = mapping(source.get("prefix"), "O1C-0190 prefix")
    generator = mapping(capsule.get("generator"), "O1C-0190 generator")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0190 policy")
    resources = mapping(capsule.get("timing_and_resources"), "O1C-0190 resources")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0190 claims")
    decision = mapping(capsule.get("decision"), "O1C-0190 decision")
    if (
        capsule.get("schema") != "o1c0190-o1c0166-seq287-fallback-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0190"
        or capsule.get("classification") != "IMMUTABLE_ZERO_SCIENCE_R287_FIXED_FALLBACK"
        or prefix
        != {
            "bytes": 452_061,
            "lines": 289,
            "sha256": "f11ae697862af247ec4906c2872e7a9abe346000be3abe949dc4f9c3c20da262",
        }
        or capsule.get("ACK_prefix_sha256")
        != "4ca78670b3ef8b58e183b585c538d40d4427ec2da1e1d68f32e7644d07bda0ad"
        or generator.get("sha256") != O1C0190_GENERATOR_SHA256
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
        raise CheckpointError("O1C-0190 pinned capsule contract differs")
    return capsule, capsule_payload, generator_payload, parent, identity


def load_o1c0190() -> tuple[Mapping[str, Any], Any, dict[str, object]]:
    capsule, capsule_payload, _, parent, identity = validate_parent_artifacts()
    try:
        regenerated = parent.result_bytes(parent.build_capsule())
    except parent.CheckpointError as error:
        raise CheckpointError(f"O1C-0190 regeneration failed: {error}") from error
    if regenerated != capsule_payload:
        raise CheckpointError("O1C-0190 capsule does not regenerate exactly")
    return capsule, parent, identity


def validate_score(
    start: int,
    document: Mapping[str, Any],
    exact: Mapping[str, Any],
) -> None:
    pins = mapping(R319_PINS.get(f"score{start}"), f"R319_PINS.score{start}")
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
    if (
        len(canonical_bytes(document))
        != integer(pins.get("document_bytes"), f"score{start} bytes")
        or sha256_bytes(canonical_bytes(document))
        != string(pins.get("document_sha256"), f"score{start} SHA")
        or any(
            str(exact.get(field)) != string(pins.get(field), f"score{start} {field}")
            for field in fields
        )
        or exact.get("K") != pins.get("K")
        or exact.get("K_float_hex") != pins.get("K_float_hex")
        or exact.get("guards") != pins.get("guards")
        or exact.get("qualifies") != pins.get("qualifies")
        or exact.get("routing_state") != pins.get("routing_state")
        or score_squared >= PINNED_K_MAXIMUM_SQUARED
    ):
        raise ImplementationDefect(f"block {start}..{start + 7} score differs")
    expected_delta = pins.get("K_squared_delta_from_pinned_max")
    if expected_delta is not None and str(
        score_squared - PINNED_K_MAXIMUM_SQUARED
    ) != string(expected_delta, f"score{start} delta"):
        raise ImplementationDefect(f"block {start} delta differs")


def validate_natural_r319_sources(parent: Any) -> dict[str, object]:
    require_committed_o1c0190_pins()
    live_size = integer(pin("LIVE", "prefix_bytes"), "r319 LIVE bytes")
    live_lines = integer(pin("LIVE", "prefix_lines"), "r319 LIVE lines")
    live_sha = string(pin("LIVE", "prefix_sha256"), "r319 LIVE SHA")
    live_raw = pread_exact(LIVE, live_size, "O1C-0166 LIVE header+r0..319")
    if (
        sha256_bytes(live_raw) != live_sha
        or not live_raw.endswith(b"\n")
        or live_raw.count(b"\n") != live_lines
    ):
        raise CheckpointError("O1C-0166 LIVE header+r0..319 differs")
    lines = tuple(live_raw.splitlines(keepends=True))
    header = strict_json(lines[0], "O1C-0166 LIVE header")
    receipt_lines = lines[1:]
    receipts = tuple(
        strict_json(line, f"O1C-0166 receipt {sequence}")
        for sequence, line in enumerate(receipt_lines)
    )
    if (
        len(lines) != 321
        or header.get("schema") != LIVE_HEADER_SCHEMA
        or integer(header.get("native_pid"), "LIVE header native PID") != NATIVE_PID
        or integer(header.get("query_limit"), "LIVE header query limit") != 512
        or len(receipts) != 320
    ):
        raise CheckpointError("O1C-0166 LIVE r319 header or count differs")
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

    nested = mapping(R319_PINS.get("nested_r311"), "R319_PINS.nested_r311")
    nested_live = b"".join(
        lines[: integer(nested.get("LIVE_prefix_lines"), "r311 LIVE lines")]
    )
    if len(nested_live) != integer(
        nested.get("LIVE_prefix_bytes"), "r311 LIVE bytes"
    ) or sha256_bytes(nested_live) != string(
        nested.get("LIVE_prefix_sha256"), "r311 LIVE SHA"
    ):
        raise CheckpointError("r319 nested r311 LIVE prefix differs")
    for start, source, bytes_field, sha_field in (
        (304, nested, "block_304_311_bytes", "block_304_311_sha256"),
        (
            312,
            mapping(R319_PINS["LIVE"], "r319 LIVE"),
            "block_312_319_bytes",
            "block_312_319_sha256",
        ),
    ):
        block = b"".join(receipt_lines[start : start + 8])
        if len(block) != integer(
            source.get(bytes_field), f"block {start} bytes"
        ) or sha256_bytes(block) != string(source.get(sha_field), f"block {start} SHA"):
            raise CheckpointError(f"block {start}..{start + 7} differs")
    receipt311_pin = mapping(R319_PINS.get("receipt311"), "receipt311")
    receipt319_pin = mapping(R319_PINS.get("receipt319"), "receipt319")
    if (
        sha256_bytes(receipt_lines[311])
        != string(receipt311_pin.get("line_sha256"), "receipt311 SHA")
        or receipts[311].get("observed_selector_generation")
        != receipt311_pin.get("observed_selector_generation")
        or len(receipt_lines[319])
        != integer(receipt319_pin.get("line_bytes"), "receipt319 bytes")
        or sha256_bytes(receipt_lines[319])
        != string(receipt319_pin.get("line_sha256"), "receipt319 SHA")
        or any(
            receipts[319].get(field) != receipt319_pin.get(field)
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
        raise CheckpointError("receipt311 or receipt319 boundary differs")

    score_engine = getattr(parent, "_PARENT", None)
    if score_engine is None:
        raise ImplementationDefect("O1C-0190 score engine is unavailable")
    baseline = score_engine.raw_window_medians(receipts, 0)
    score_documents: dict[int, Mapping[str, Any]] = {}
    score_exact: dict[int, Mapping[str, Any]] = {}
    for start in (288, 296, 304, 312):
        document, exact = score_engine.score_document(receipts, start, baseline)
        score_documents[start] = document
        score_exact[start] = exact
    validate_score(304, score_documents[304], score_exact[304])
    validate_score(312, score_documents[312], score_exact[312])
    intermediate_value = R319_PINS.get("intermediate_scores")
    if not isinstance(intermediate_value, Mapping):
        raise ImplementationDefect("intermediate score pins differ")
    intermediate = cast(Mapping[int, Any], intermediate_value)
    for start in (288, 296):
        expected = mapping(intermediate.get(start), f"intermediate {start}")
        if score_exact[start].get("K") != expected.get("K") or score_exact[start].get(
            "guards"
        ) != expected.get("guards"):
            raise ImplementationDefect(f"block {start} intermediate score differs")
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
        or score_exact[304].get("qualifies") is not False
        or score_exact[312].get("qualifies") is not True
        or score_exact[304].get("routing_state") != "NOT_GREEN"
        or score_exact[312].get("routing_state") != "GREEN"
    ):
        raise ImplementationDefect("r319 score chronology differs")

    ack_size = integer(pin("ACK", "prefix_bytes"), "r319 ACK bytes")
    ack_lines = integer(pin("ACK", "prefix_lines"), "r319 ACK lines")
    ack_sha = string(pin("ACK", "prefix_sha256"), "r319 ACK SHA")
    ack_raw = pread_exact(ACKS, ack_size, "O1C-0166 ACK0..319")
    if (
        sha256_bytes(ack_raw) != ack_sha
        or not ack_raw.endswith(b"\n")
        or ack_raw.count(b"\n") != ack_lines
    ):
        raise CheckpointError("O1C-0166 ACK0..319 differs")
    ack_line_values = tuple(ack_raw.splitlines(keepends=True))
    ack_objects = tuple(
        strict_json(line, f"O1C-0166 ACK {sequence}")
        for sequence, line in enumerate(ack_line_values)
    )
    if len(ack_objects) != 320:
        raise CheckpointError("O1C-0166 ACK r319 framing differs")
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
        ack_line_values[: integer(nested.get("ACK_prefix_lines"), "r311 ACK lines")]
    )
    ack311_pin = mapping(R319_PINS.get("ACK311"), "ACK311")
    ack319_pin = mapping(R319_PINS.get("ACK319"), "ACK319")
    if (
        len(nested_ack) != integer(nested.get("ACK_prefix_bytes"), "r311 ACK bytes")
        or sha256_bytes(nested_ack)
        != string(nested.get("ACK_prefix_sha256"), "r311 ACK SHA")
        or sha256_bytes(ack_line_values[311])
        != string(ack311_pin.get("line_sha256"), "ACK311 SHA")
        or ack_objects[311].get("selector_generation")
        != ack311_pin.get("selector_generation")
        or ack_objects[311].get("recorded_at") != nested.get("recorded_at")
        or len(ack_line_values[319])
        != integer(ack319_pin.get("line_bytes"), "ACK319 bytes")
        or sha256_bytes(ack_line_values[319])
        != string(ack319_pin.get("line_sha256"), "ACK319 SHA")
        or ack_objects[319].get("selector_generation")
        != ack319_pin.get("selector_generation")
        or ack_objects[319].get("recorded_at") != R319_PINS.get("recorded_at")
    ):
        raise CheckpointError("ACK311 or ACK319 exact boundary differs")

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
        or len(attempts_value) < 320
    ):
        raise CheckpointError("O1C-0166 checkpoint identity or horizon differs")
    attempts = attempts_value[:320]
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
    checkpoint_pin = mapping(R319_PINS.get("checkpoint"), "R319_PINS.checkpoint")
    if len(projection_payload) != integer(
        checkpoint_pin.get("projection_bytes"), "checkpoint bytes"
    ) or sha256_bytes(projection_payload) != string(
        checkpoint_pin.get("projection_sha256"), "checkpoint SHA"
    ):
        raise CheckpointError("O1C-0166 checkpoint r319 projection differs")
    nested_projection = {**projection, "attempts": attempts[:312]}
    nested_projection_payload = canonical_bytes(nested_projection).removesuffix(b"\n")
    if len(nested_projection_payload) != integer(
        nested.get("checkpoint_projection_bytes"), "r311 checkpoint bytes"
    ) or sha256_bytes(nested_projection_payload) != string(
        nested.get("checkpoint_projection_sha256"), "r311 checkpoint SHA"
    ):
        raise CheckpointError("O1C-0166 checkpoint r311 projection differs")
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
                "attempts[:320] semantic projection"
            ),
        },
        "receipt311": dict(receipt311_pin),
        "receipt319": dict(receipt319_pin),
        "ACK311_selector_generation": ack_objects[311]["selector_generation"],
        "ACK319_selector_generation": ack_objects[319]["selector_generation"],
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
        (LIVE.resolve(), integer(pin("LIVE", "prefix_bytes"), "r319 LIVE"), 0),
        (ACKS.resolve(), integer(pin("ACK", "prefix_bytes"), "r319 ACK"), 0),
    )


def pread_contract_document() -> dict[str, object]:
    live_bytes = integer(pin("LIVE", "prefix_bytes"), "r319 LIVE bytes")
    ack_bytes = integer(pin("ACK", "prefix_bytes"), "r319 ACK bytes")
    return {
        "nested_O1C0190_regeneration": {
            "calls": PARENT_PREAD_CALLS,
            "LIVE": {"calls": 6, "bytes": PARENT_LIVE_PREAD_BYTES},
            "ACK": {"calls": 6, "bytes": PARENT_ACK_PREAD_BYTES},
            "combined_bytes": PARENT_TOTAL_PREAD_BYTES,
        },
        "current_O1C0191_layer": {
            "calls": 2,
            "LIVE": {"calls": 1, "bytes": live_bytes},
            "ACK": {"calls": 1, "bytes": ack_bytes},
            "combined_bytes": live_bytes + ack_bytes,
        },
        "full_O1C0191_regeneration": {
            "calls": FULL_PREAD_CALLS,
            "LIVE": {"calls": 7, "bytes": FULL_LIVE_PREAD_BYTES},
            "ACK": {"calls": 7, "bytes": FULL_ACK_PREAD_BYTES},
            "combined_bytes": FULL_TOTAL_PREAD_BYTES,
        },
    }


def build_capsule() -> dict[str, object]:
    require_committed_o1c0190_pins()
    parent_capsule, parent, parent_identity = load_o1c0190()
    natural = validate_natural_r319_sources(parent)
    score_documents = mapping(natural.get("score_documents"), "r319 scores")
    score_exact_value = natural.get("score_exact")
    if not isinstance(score_exact_value, Mapping):
        raise ImplementationDefect("r319 exact score map differs")
    score_exact = cast(Mapping[int, Mapping[str, Any]], score_exact_value)
    parent_trajectory = mapping(parent_capsule.get("trajectory"), "parent trajectory")
    parent_k = parent_trajectory.get("disjoint_K_through_r287")
    if (
        not isinstance(parent_k, list)
        or len(parent_k) != 35
        or parent_trajectory.get("pinned_K_maximum_at_r247_retained")
        != PINNED_K_MAXIMUM
    ):
        raise ImplementationDefect("O1C-0190 trajectory differs")
    current_k = [
        mapping(score_exact.get(start), f"score {start} exact").get("K")
        for start in (288, 296, 304, 312)
    ]
    contract = pread_contract_document()
    full = mapping(contract.get("full_O1C0191_regeneration"), "full contract")
    if (
        full.get("calls") != FULL_PREAD_CALLS
        or full.get("LIVE") != {"calls": 7, "bytes": FULL_LIVE_PREAD_BYTES}
        or full.get("ACK") != {"calls": 7, "bytes": FULL_ACK_PREAD_BYTES}
        or full.get("combined_bytes") != FULL_TOTAL_PREAD_BYTES
    ):
        raise ImplementationDefect("full O1C-0191 read accounting differs")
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
    nested = mapping(R319_PINS.get("nested_r311"), "R319_PINS.nested_r311")
    score304 = mapping(score_documents.get("block_304_311"), "block 304..311")
    score312 = mapping(score_documents.get("block_312_319"), "block 312..319")
    relative312 = mapping(score312.get("relative"), "score312 relative")
    delta312 = (
        Fraction(
            string(
                mapping(relative312.get("K_squared"), "score312 K-squared").get(
                    "fraction"
                ),
                "score312 K-squared fraction",
            )
        )
        - PINNED_K_MAXIMUM_SQUARED
    )
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": string(R319_PINS.get("recorded_at"), "recorded_at"),
        "classification": "IMMUTABLE_ZERO_SCIENCE_R319_FIXED_FALLBACK",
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
                "block": "312..319",
                "classification": "REPEAT_GREEN_DESCRIPTIVE_ONLY",
                "descriptive_only": True,
                "sealing_trigger": False,
                "adjacent_double_GREEN": False,
                "stop_switch_or_recovery_authorized": False,
            },
        ],
        "pinned_O1C0190": {
            **parent_identity,
            "capsule_path": str(O1C0190_CAPSULE.relative_to(ROOT)),
            "generator_path": str(O1C0190_GENERATOR.relative_to(ROOT)),
            "capsule_sha256": O1C0190_CAPSULE_SHA256,
            "generator_sha256": O1C0190_GENERATOR_SHA256,
            "capsule_bytes": O1C0190_CAPSULE_BYTES,
            "generator_bytes": O1C0190_GENERATOR_BYTES,
            "exact_regeneration": True,
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": {
                "nested_parent_regeneration": (
                    "committed O1C-0190 exact regeneration performs twelve "
                    "bounded LIVE/ACK preads from offset zero"
                ),
                "current_O1C0191_layer": (
                    "one exact bounded LIVE pread and one exact bounded ACK "
                    "pread from offset zero"
                ),
                "full_O1C0191_regeneration": (
                    "fourteen LIVE/ACK preads from offset zero; seven per stream"
                ),
            },
            "ordered_full_pread_fixture": calls,
            "pread_accounting": contract,
            "prefix": natural["LIVE_prefix"],
            "nested_r311_prefix": {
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
                "304..311": {
                    "bytes": nested["block_304_311_bytes"],
                    "sha256": nested["block_304_311_sha256"],
                },
                "312..319": {
                    "bytes": pin("LIVE", "block_312_319_bytes"),
                    "sha256": pin("LIVE", "block_312_319_sha256"),
                },
            },
        },
        "receipt_and_process_provenance": {
            "native_pid": NATIVE_PID,
            "controller_pid": CONTROLLER_PID,
            "PID_manifest_sha256": PID_MANIFEST_SHA256,
            "receipt311": natural["receipt311"],
            "receipt319": natural["receipt319"],
            "ACK311_selector_generation": natural["ACK311_selector_generation"],
            "ACK319_selector_generation": natural["ACK319_selector_generation"],
            "ACK_prefix": natural["ACK_prefix"],
            "checkpoint_projection": natural["checkpoint_projection"],
            "access_mode": (
                "read-only bounded LIVE/ACK and strict whole-current-checkpoint "
                "validation; no process inspection, writes, commands, or signals"
            ),
        },
        "receipt_boundary": {
            "validated_status0_receipts": 320,
            "last_command_sequence": FIXED_FALLBACK_SEQUENCE,
            "contiguous": True,
            "terminal_or_SAT_at_or_before_sequence319": False,
            "core_or_recovery_at_or_before_sequence319": False,
        },
        "windows": dict(score_documents),
        "trajectory": {
            "disjoint_K_through_r319": [*parent_k, *current_k],
            "pinned_K_maximum_at_r247_retained": PINNED_K_MAXIMUM,
            "pinned_K_maximum_float_hex": PINNED_K_MAXIMUM_HEX,
            "pinned_K_maximum_squared": fraction_document(PINNED_K_MAXIMUM_SQUARED),
            "block_312_319_K": relative312.get("K"),
            "block_312_319_K_squared_delta_from_r247_maximum": fraction_document(
                delta312
            ),
            "new_K_maximum_through_r319": False,
        },
        "repeat_GREEN_observation": {
            "previous_block": "304..311",
            "previous_block_score": score304,
            "current_block": "312..319",
            "current_block_score": score312,
            "repeat_GREEN": True,
            "adjacent_double_GREEN": False,
            "outcome": "REPEAT_GREEN_DESCRIPTIVE_ONLY",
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
            "fixed_fallback_r319_triggered": True,
            "fixed_fallback_is_sole_sealing_trigger": True,
            "repeat_GREEN_observed": True,
            "repeat_GREEN_is_sealing_trigger": False,
            "adjacent_double_GREEN_breadcrumb_observed": False,
            "new_K_maximum_r319_triggered": False,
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
            "full_regeneration_pread_calls": FULL_PREAD_CALLS,
            "full_regeneration_LIVE_bytes": FULL_LIVE_PREAD_BYTES,
            "full_regeneration_ACK_bytes": FULL_ACK_PREAD_BYTES,
            "full_regeneration_combined_pread_bytes": FULL_TOTAL_PREAD_BYTES,
        },
        "claim_boundary": {
            "scientific_calls": 0,
            "solver_calls": 0,
            "live_process_inspections_or_signals": 0,
            "unique_ACK_sequences_covered": 320,
            "nested_parent_ACK_validation_occurrences": (
                PARENT_ACK_VALIDATION_OCCURRENCES
            ),
            "current_layer_ACK_validation_occurrences": 320,
            "full_regeneration_ACK_validation_occurrences": (
                FULL_ACK_VALIDATION_OCCURRENCES
            ),
            "ACKs_written": 0,
            "same_horizon_scores_fabricated": False,
            "fixed_fallback_r319_claimed": True,
            "repeat_GREEN_descriptive_observation_claimed": True,
            "adjacent_double_GREEN_breadcrumb_claimed": False,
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
    observed = regular_bytes(RESULT, "sealed O1C-0191 capsule", require_0444=True)
    if observed != expected:
        raise CheckpointError("sealed O1C-0191 capsule differs from regeneration")
    return sha256_bytes(observed)


def status_document() -> dict[str, object]:
    unresolved = unresolved_committed_parent_pins()
    return {
        "attempt_id": ATTEMPT_ID,
        "state": (
            "UNSEALABLE_COMMITTED_O1C0190_PINS_MISSING"
            if unresolved
            else "COMMITTED_PARENT_RESOLVED_R319_READY_FOR_WRITE_OR_VERIFY"
        ),
        "fixed_fallback_sequence": FIXED_FALLBACK_SEQUENCE,
        "next_fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
        "committed_parent_source_commit": O1C0190_SOURCE_COMMIT,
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
            require_committed_o1c0190_pins()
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
