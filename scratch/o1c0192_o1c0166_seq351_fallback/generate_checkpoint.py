#!/usr/bin/env python3
"""Prepare and eventually seal the natural O1C-0166 r351 fixed fallback."""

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
O1C0191_DIR = ROOT / "scratch/o1c0191_o1c0166_seq319_fallback"
O1C0191_CAPSULE = O1C0191_DIR / "O1C0191_O1C0166_SEQ319_FALLBACK_20260723.json"
O1C0191_GENERATOR = O1C0191_DIR / "generate_checkpoint.py"
RESULT = HERE / "O1C0192_O1C0166_SEQ351_FALLBACK_20260723.json"

SCHEMA = "o1c0192-o1c0166-seq351-fallback-checkpoint-v1"
ATTEMPT_ID = "O1C-0192"
FIXED_FALLBACK_SEQUENCE = 351
NEXT_FIXED_FALLBACK_SEQUENCE = 383
STABLE_SEQUENCE = 343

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

O1C0191_SOURCE_COMMIT = "837026a03b6f3935829e8a7c02dc19d8d23c2ce0"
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
O1C0191_ANCESTRY = (
    O1C0191_SOURCE_COMMIT,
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
O1C0191_ROOT_TREE = "48a20d064190554f250114bfa31452004a9498c0"
O1C0191_SCRATCH_TREE = "bc4e16aa22e1ddf739ed2c1a24271113c0cc3c43"
O1C0191_CAPSULE_TREE = "e2a078340bee04db76ccaf727bc63bd1a80e4f69"
O1C0191_CAPSULE_GIT_BLOB = "9db0c6eb1ebd377fc08abb8b4ab6da4a79205499"
O1C0191_GENERATOR_GIT_BLOB = "df29f82d86d82882e9c8c9b4a5da06223c73dbf8"
O1C0191_CAPSULE_BYTES = 22_615
O1C0191_GENERATOR_BYTES = 53_693
O1C0191_CAPSULE_SHA256 = (
    "1b47f8855d1da666f72305dd8cfc30d47af919c26fa2396f309c77f12e08f1c5"
)
O1C0191_GENERATOR_SHA256 = (
    "d86a056c5e92326a6d5f4f42baf956802363c42b66257b84d3689d2d88be4381"
)
COMMITTED_O1C0191_PINS: dict[str, object] = {
    "source_commit": O1C0191_SOURCE_COMMIT,
    "direct_parent_commit": O1C0191_DIRECT_PARENT_COMMIT,
    "root_tree": O1C0191_ROOT_TREE,
    "scratch_tree": O1C0191_SCRATCH_TREE,
    "capsule_directory_tree": O1C0191_CAPSULE_TREE,
    "capsule_git_blob_oid": O1C0191_CAPSULE_GIT_BLOB,
    "generator_git_blob_oid": O1C0191_GENERATOR_GIT_BLOB,
    "capsule_bytes": O1C0191_CAPSULE_BYTES,
    "generator_bytes": O1C0191_GENERATOR_BYTES,
    "capsule_sha256": O1C0191_CAPSULE_SHA256,
    "generator_sha256": O1C0191_GENERATOR_SHA256,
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
)
PARENT_LIVE_PREAD_BYTES = 2_712_794
PARENT_ACK_PREAD_BYTES = 1_107_836
PARENT_TOTAL_PREAD_BYTES = 3_820_630
PARENT_PREAD_CALLS = 14
PARENT_ACK_VALIDATION_OCCURRENCES = 1_728
PARENT_UNIQUE_ACK_SEQUENCES = 320
FINAL_PREAD_CALLS = 16
FINAL_LIVE_PREAD_CALLS = 8
FINAL_ACK_PREAD_CALLS = 8
FINAL_ACK_VALIDATION_OCCURRENCES = 2_080
FINAL_UNIQUE_ACK_SEQUENCES = 352

PINNED_K_MAXIMUM = 2.376537093971352
PINNED_K_MAXIMUM_HEX = "0x1.30325e142b3e3p+1"
PINNED_K_MAXIMUM_SQUARED = Fraction(
    343_568_826_580_407_482_880_000,
    60_830_944_122_266_382_384_983,
)
BASELINE_P_PER_C = "290717783/4096"
BASELINE_D_PER_C = "128194955/33603594"
BASELINE_W_PER_P = "7747619302067099/16235605074689256"

R343_PINS: dict[str, Any] = {
    "recorded_at": "2026-07-23T08:26:15+02:00",
    "LIVE": {
        "prefix_bytes": 539_927,
        "prefix_lines": 345,
        "prefix_sha256": (
            "b43ac8453b57afb9824788fb51c30332ca6bbad86d84e12ae60dcfd5ecce36f3"
        ),
        "receipt_count": 344,
    },
    "ACK": {
        "prefix_bytes": 220_628,
        "prefix_lines": 344,
        "prefix_sha256": (
            "a7afc786db9e93a69ae2151894983b04be14af9c3f68c55d6210f804301498b4"
        ),
    },
    "checkpoint": {
        "attempt_count_covered": 344,
        "projection_bytes": 619_221,
        "projection_sha256": (
            "9b2c36e7cda6644afe3187d3a44ef040dd46585889a02e9712fd9a35b872766d"
        ),
    },
    "blocks": {
        336: {
            "bytes": 12_553,
            "sha256": (
                "d283678b7c8b192eb523456d35ef39e3f182c40597dcdb9f224416d51b5a68be"
            ),
        },
    },
    "receipt": {
        "line_bytes": 1_569,
        "line_sha256": (
            "0408722a9547d824e63c028839e49a9199bc6c8579abfa507c1653fff6ee9a79"
        ),
        "status": 0,
        "native_pid": NATIVE_PID,
        "adopted_core": False,
        "result_core_width": 0,
        "observed_selector_generation": 2_041,
        "key_model_hex": None,
    },
    "ACK_boundary": {
        "line_bytes": 642,
        "line_sha256": (
            "5b7459211947ee5d0a4d1d271c0f0fba312029f71c7d825f0d7ce3df4df174fc"
        ),
        "selector_generation": 2_042,
    },
    "scores": {
        320: {
            "document_bytes": 1_185,
            "document_sha256": (
                "27efbc25711bdb0fd8b13ff6b2578aab2a59376c402c98ba0350bdccb839ae94"
            ),
            "propagations_per_conflict": "854935795/8192",
            "decisions_per_conflict": "41739113/33562624",
            "wall_us_per_propagation": ("55286350781920801/291592434768986700"),
            "RP": "854935795/581435566",
            "RD": "525086535680/171172102413",
            "RW": (
                "74800613109666972764690656467838/188262264662745235723487303215275"
            ),
            "K_squared": "224457637412688332800/49762774124956310379",
            "K": 2.123806287446295,
            "K_float_hex": "0x1.0fd8e269cf7d5p+1",
            "guards": [True, False, True, True],
            "qualifies": False,
            "routing_state": "NOT_GREEN",
            "new_K_maximum_event": False,
            "K_squared_delta_from_pinned_max": (
                "-51263252592241546041264486400/45071532259454952966887839173"
            ),
        },
        328: {
            "document_bytes": 1_213,
            "document_sha256": (
                "fb27511c7ea6fa0089f22f425f5fec063177cdd4c1b2a9b0a81964b0eeb328bf"
            ),
            "propagations_per_conflict": "3308350169987/33562624",
            "decisions_per_conflict": "1716155/1398784",
            "wall_us_per_propagation": "6677977683081712/36585904963311555",
            "RP": "3308350169987/2382141513902",
            "RD": "2561672170496/823842512301",
            "RW": ("5162905160004906832844612213632/13497793498921194428322278668045"),
            "K_squared": "4237454280355704423051776/981254724734765598754251",
            "K": 2.0780769839267355,
            "K_float_hex": "0x1.09fe6d3644901p+1",
            "guards": [True, False, True, True],
            "qualifies": False,
            "routing_state": "NOT_GREEN",
            "new_K_maximum_event": False,
            "K_squared_delta_from_pinned_max": (
                "-48741245343341930654171516555776/36660656789560852800291972856749"
            ),
        },
        336: {
            "document_bytes": 1_166,
            "document_sha256": (
                "faf0d3f84308d910d6505d88c5c6d5d598084a3d87e4a0cfa9bc0231538e08c2"
            ),
            "propagations_per_conflict": "876441409/8192",
            "decisions_per_conflict": "10023/8192",
            "wall_us_per_propagation": ("20257340430375163/101700427625913600"),
            "RP": "876441409/581435566",
            "RD": "525086535680/168404411331",
            "RW": ("13703757462129451398418988556197/32830674837625259989065765693600"),
            "K_squared": "13535517152303175680/2879891594680494069",
            "K": 2.167950473686391,
            "K_float_hex": "0x1.157f66afea564p+1",
            "guards": [True, True, True, True],
            "qualifies": True,
            "routing_state": "GREEN",
            "new_K_maximum_event": False,
            "K_squared_delta_from_pinned_max": (
                "-133374116845206315384965120/140701973754802142456465679"
            ),
        },
    },
}

UNSEALABLE = "__AWAITING_NATURAL_R351_EVENT_PIN__"
R351_EVENT_PINS: dict[str, Any] = {
    "recorded_at": "2026-07-23T08:38:12+02:00",
    "LIVE": {
        "prefix_bytes": 552_480,
        "prefix_lines": 353,
        "prefix_sha256": (
            "f8e9f1756f747254b79e14e4d26d7683e785c8f8bbb2c50e3c91d1d17a9fda41"
        ),
        "receipt_count": 352,
    },
    "ACK": {
        "prefix_bytes": 225_764,
        "prefix_lines": 352,
        "prefix_sha256": (
            "7e238afc4261b0a2a72ab3142bf9fed924bda0ddcb30205fbfc82be2b921b056"
        ),
    },
    "checkpoint": {
        "attempt_count_covered": 352,
        "projection_bytes": 633_661,
        "projection_sha256": (
            "4ddbe9cdafc1c162c71cc4ac2e7e8b4801005364e680180a761c57572f538cc2"
        ),
    },
    "blocks": {
        344: {
            "bytes": 12_553,
            "sha256": (
                "d2b867c8c6a0380e7b450e2e35c00b5cc3b5c73ddd4a3fd8dcdfb8c2f4dddd09"
            ),
        },
    },
    "receipt": {
        "line_bytes": 1_569,
        "line_sha256": (
            "7ae73ecf3ed0f01424e79a1142540459323c3a535ca2817601737fa5d7f539c4"
        ),
        "status": 0,
        "native_pid": NATIVE_PID,
        "adopted_core": False,
        "result_core_width": 0,
        "observed_selector_generation": 2_049,
        "key_model_hex": None,
    },
    "ACK_boundary": {
        "line_bytes": 642,
        "line_sha256": (
            "4ce9a4b282e92fcddaa3f8e4693f3600c91ff15c63dd7b5744cb51e9f44a7bc3"
        ),
        "selector_generation": 2_050,
    },
    "scores": {
        344: {
            "document_bytes": 1_185,
            "document_sha256": (
                "f106f9a15149448547bce630e1682dec4789d4de921136220302c1e806f3fd21"
            ),
            "propagations_per_conflict": "456928830/4097",
            "decisions_per_conflict": "44004609/33562624",
            "wall_us_per_propagation": "96741102036055/491806882398156",
            "RP": "1871580487680/1191070756951",
            "RD": "525086535680/180462901509",
            "RW": ("130887527262300472830669427090/317527707913116435400762155787"),
            "K_squared": "36397841278599115571200/7960892025996236671817",
            "K": 2.1382424469109433,
            "K_float_hex": "0x1.11b1edb23364fp+1",
            "guards": [True, True, True, True],
            "qualifies": True,
            "routing_state": "GREEN",
            "new_K_maximum_event": False,
            "K_squared_delta_from_pinned_max": (
                "-10322130730295827385305395200/9594415452333979751597363393"
            ),
        },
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


def unresolved_r351_event_pins() -> tuple[str, ...]:
    return unresolved_paths(R351_EVENT_PINS, "R351_EVENT_PINS")


def require_r351_event_pins() -> None:
    unresolved = unresolved_r351_event_pins()
    if unresolved:
        raise UnsealablePlaceholder(
            f"{len(unresolved)} natural r351 event pins unresolved; "
            f"first={unresolved[0]}"
        )


def unresolved_committed_parent_pins() -> tuple[str, ...]:
    return tuple(
        f"COMMITTED_O1C0191_PINS.{field}"
        for field, value in COMMITTED_O1C0191_PINS.items()
        if value == UNSEALABLE
    )


def require_committed_o1c0191_pins() -> None:
    unresolved = unresolved_committed_parent_pins()
    if unresolved:
        raise UnsealablePlaceholder(
            f"{len(unresolved)} committed O1C-0191 parent pins unresolved; "
            f"first={unresolved[0]}"
        )


_PARENT: Any | None = None


def load_parent_module(generator_payload: bytes) -> Any:
    global _PARENT
    if _PARENT is None:
        name = "_o1c0191_pinned_d86a056c"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0191_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0191_GENERATOR), "exec"),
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
        raise CheckpointError("O1C-0191 git object validation failed") from error
    if completed.returncode != 0 or completed.stderr:
        raise CheckpointError("O1C-0191 git object validation failed")
    output = completed.stdout
    cursor = 0
    result: dict[str, tuple[str, bytes]] = {}
    for expected_oid in oids:
        line_end = output.find(b"\n", cursor)
        if line_end < 0:
            raise CheckpointError("O1C-0191 git batch header is truncated")
        header = output[cursor:line_end].split()
        cursor = line_end + 1
        if len(header) != 3:
            raise CheckpointError("O1C-0191 git object is missing or malformed")
        observed_raw, kind_raw, size_raw = header
        try:
            observed = observed_raw.decode("ascii")
            kind = kind_raw.decode("ascii")
            size = int(size_raw)
        except (UnicodeError, ValueError) as error:
            raise CheckpointError("O1C-0191 git batch header is invalid") from error
        end = cursor + size
        if end >= len(output) or output[end : end + 1] != b"\n":
            raise CheckpointError("O1C-0191 git object payload is truncated")
        payload = output[cursor:end]
        cursor = end + 1
        if (
            observed != expected_oid
            or git_object_oid(kind, payload) != expected_oid
            or expected_oid in result
        ):
            raise CheckpointError("O1C-0191 git object identity differs")
        result[expected_oid] = (kind, payload)
    if cursor != len(output):
        raise CheckpointError("O1C-0191 git batch has trailing output")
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
        *O1C0191_ANCESTRY,
        O1C0191_ROOT_TREE,
        O1C0191_SCRATCH_TREE,
        O1C0191_CAPSULE_TREE,
        O1C0191_CAPSULE_GIT_BLOB,
        O1C0191_GENERATOR_GIT_BLOB,
    )
    objects = read_git_objects(requested)
    source_kind, source_payload = objects[O1C0191_SOURCE_COMMIT]
    if source_kind != "commit" or parse_commit(source_payload, "O1C-0191 commit") != (
        O1C0191_ROOT_TREE,
        (O1C0191_DIRECT_PARENT_COMMIT,),
    ):
        raise CheckpointError("O1C-0191 source commit identity differs")
    for current, expected_parent in zip(
        O1C0191_ANCESTRY[:-1], O1C0191_ANCESTRY[1:], strict=True
    ):
        kind, payload = objects[current]
        if kind != "commit":
            raise CheckpointError("O1C-0191 ancestry member is not a commit")
        _, parents = parse_commit(payload, current)
        if parents != (expected_parent,):
            raise CheckpointError("O1C-0191 pinned ancestry differs")
    if objects[O1C0183_SOURCE_COMMIT][0] != "commit":
        raise CheckpointError("O1C-0183 ancestry anchor is not a commit")
    root_kind, root_payload = objects[O1C0191_ROOT_TREE]
    scratch_kind, scratch_payload = objects[O1C0191_SCRATCH_TREE]
    capsule_tree_kind, capsule_tree_payload = objects[O1C0191_CAPSULE_TREE]
    if (
        root_kind != "tree"
        or scratch_kind != "tree"
        or capsule_tree_kind != "tree"
        or parse_tree(root_payload, "O1C-0191 root tree").get("scratch")
        != ("40000", O1C0191_SCRATCH_TREE)
        or parse_tree(scratch_payload, "O1C-0191 scratch tree").get(O1C0191_DIR.name)
        != ("40000", O1C0191_CAPSULE_TREE)
    ):
        raise CheckpointError("O1C-0191 pinned tree path differs")
    entries = parse_tree(capsule_tree_payload, "O1C-0191 capsule tree")
    if (
        entries.get(O1C0191_CAPSULE.name) != ("100644", O1C0191_CAPSULE_GIT_BLOB)
        or entries.get(O1C0191_GENERATOR.name) != ("100644", O1C0191_GENERATOR_GIT_BLOB)
        or objects[O1C0191_CAPSULE_GIT_BLOB] != ("blob", capsule_payload)
        or objects[O1C0191_GENERATOR_GIT_BLOB] != ("blob", generator_payload)
        or git_blob_oid(capsule_payload) != O1C0191_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0191_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0191 committed blob identity differs")
    return {
        "source_commit": O1C0191_SOURCE_COMMIT,
        "direct_parent_commit": O1C0191_DIRECT_PARENT_COMMIT,
        "ancestry_path_to_O1C0183_inclusive": list(O1C0191_ANCESTRY),
        "root_tree": O1C0191_ROOT_TREE,
        "scratch_tree": O1C0191_SCRATCH_TREE,
        "capsule_directory_tree": O1C0191_CAPSULE_TREE,
        "capsule_git_blob_oid": O1C0191_CAPSULE_GIT_BLOB,
        "generator_git_blob_oid": O1C0191_GENERATOR_GIT_BLOB,
        "capsule_git_mode": "100644",
        "generator_git_mode": "100644",
    }


def validate_parent_artifacts() -> tuple[
    Mapping[str, Any], bytes, bytes, Any, dict[str, object]
]:
    require_committed_o1c0191_pins()
    capsule_payload = pinned_bytes(
        O1C0191_CAPSULE,
        O1C0191_CAPSULE_SHA256,
        "O1C-0191 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0191_GENERATOR,
        O1C0191_GENERATOR_SHA256,
        "O1C-0191 generator",
        require_0444=False,
    )
    if (
        len(capsule_payload) != O1C0191_CAPSULE_BYTES
        or len(generator_payload) != O1C0191_GENERATOR_BYTES
    ):
        raise CheckpointError("O1C-0191 local artifact size differs")
    identity = validate_parent_git_identity(capsule_payload, generator_payload)
    capsule = strict_json(capsule_payload, "O1C-0191 capsule")
    source = mapping(capsule.get("source"), "O1C-0191 source")
    prefix = mapping(source.get("prefix"), "O1C-0191 prefix")
    generator = mapping(capsule.get("generator"), "O1C-0191 generator")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0191 policy")
    resources = mapping(capsule.get("timing_and_resources"), "O1C-0191 resources")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0191 claims")
    decision = mapping(capsule.get("decision"), "O1C-0191 decision")
    if (
        capsule.get("schema") != "o1c0191-o1c0166-seq319-fallback-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0191"
        or capsule.get("classification") != "IMMUTABLE_ZERO_SCIENCE_R319_FIXED_FALLBACK"
        or prefix
        != {
            "bytes": 502_270,
            "lines": 321,
            "sha256": (
                "ff75bf871546d84802e9d0242445977963e8e631f7d708ac2b77aec6ced5a66e"
            ),
        }
        or capsule.get("ACK_prefix_sha256")
        != "b0b3e9bfe283c8585d5b935b084be1a0636bbe54e7044cc4c7faa3c3c75a5190"
        or generator.get("sha256") != O1C0191_GENERATOR_SHA256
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
        raise CheckpointError("O1C-0191 pinned capsule contract differs")
    parent = load_parent_module(generator_payload)
    return capsule, capsule_payload, generator_payload, parent, identity


def load_o1c0191() -> tuple[Mapping[str, Any], Any, Any, dict[str, object]]:
    capsule, capsule_payload, _, parent, identity = validate_parent_artifacts()
    try:
        regenerated = parent.result_bytes(parent.build_capsule())
    except parent.CheckpointError as error:
        raise CheckpointError(f"O1C-0191 regeneration failed: {error}") from error
    if regenerated != capsule_payload:
        raise CheckpointError("O1C-0191 capsule does not regenerate exactly")
    o1c0190 = getattr(parent, "_PARENT", None)
    score_engine = getattr(o1c0190, "_PARENT", None)
    if (
        score_engine is None
        or not callable(getattr(score_engine, "raw_window_medians", None))
        or not callable(getattr(score_engine, "score_document", None))
    ):
        raise ImplementationDefect("O1C-0191 pinned score engine is unavailable")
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


def validate_nested_r343(
    live_lines: Sequence[bytes],
    ack_lines: Sequence[bytes],
    checkpoint: Mapping[str, Any],
) -> dict[str, object]:
    live = mapping(R343_PINS.get("LIVE"), "R343_PINS.LIVE")
    ack = mapping(R343_PINS.get("ACK"), "R343_PINS.ACK")
    checkpoint_pins = mapping(R343_PINS.get("checkpoint"), "R343_PINS.checkpoint")
    receipt_pin = mapping(R343_PINS.get("receipt"), "R343_PINS.receipt")
    ack_boundary = mapping(R343_PINS.get("ACK_boundary"), "R343_PINS.ACK_boundary")
    nested_live = b"".join(
        live_lines[: integer(live.get("prefix_lines"), "r343 lines")]
    )
    nested_ack = b"".join(ack_lines[: integer(ack.get("prefix_lines"), "r343 ACKs")])
    attempts, projection = checkpoint_projection(checkpoint, 344)
    if (
        len(nested_live) != integer(live.get("prefix_bytes"), "r343 LIVE bytes")
        or sha256_bytes(nested_live)
        != string(live.get("prefix_sha256"), "r343 LIVE SHA")
        or len(nested_ack) != integer(ack.get("prefix_bytes"), "r343 ACK bytes")
        or sha256_bytes(nested_ack) != string(ack.get("prefix_sha256"), "r343 ACK SHA")
        or len(projection)
        != integer(checkpoint_pins.get("projection_bytes"), "r343 checkpoint bytes")
        or sha256_bytes(projection)
        != string(checkpoint_pins.get("projection_sha256"), "r343 checkpoint SHA")
        or len(live_lines[344])
        != integer(receipt_pin.get("line_bytes"), "receipt343 bytes")
        or sha256_bytes(live_lines[344])
        != string(receipt_pin.get("line_sha256"), "receipt343 SHA")
        or len(ack_lines[343])
        != integer(ack_boundary.get("line_bytes"), "ACK343 bytes")
        or sha256_bytes(ack_lines[343])
        != string(ack_boundary.get("line_sha256"), "ACK343 SHA")
    ):
        raise CheckpointError("nested r343 exact boundary differs")
    attempt343 = mapping(attempts[343], "checkpoint attempt 343")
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
        "receipt343": dict(receipt_pin),
        "ACK343_selector_generation": ack_boundary["selector_generation"],
        "attempt343_receipt_sha256": attempt343.get("receipt_sha256"),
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
            or receipt.get("status") != 0
            or receipt.get("adopted_core") is not False
            or receipt.get("result_core_width") != 0
            or receipt.get("key_model_hex") is not None
        ):
            raise CheckpointError(f"O1C-0166 receipt {sequence} differs")

    block_pins: dict[int, Mapping[Any, Any]] = {}
    block_pins.update(
        {
            integer(start, "r343 block start"): mapping(pin, "r343 block pin")
            for start, pin in mapping(
                R343_PINS.get("blocks"), "R343_PINS.blocks"
            ).items()
        }
    )
    if horizon == FIXED_FALLBACK_SEQUENCE:
        block_pins.update(
            {
                integer(start, "r351 block start"): mapping(pin, "r351 block pin")
                for start, pin in mapping(
                    event_pins.get("blocks"), "R351_EVENT_PINS.blocks"
                ).items()
            }
        )
    for start, pins in block_pins.items():
        if start + 7 > horizon:
            continue
        block = b"".join(receipt_lines[start : start + 8])
        if len(block) != integer(
            pins.get("bytes"), f"block {start} bytes"
        ) or sha256_bytes(block) != string(pins.get("sha256"), f"block {start} SHA"):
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
    r343_scores = mapping(R343_PINS.get("scores"), "R343_PINS.scores")
    r351_scores = mapping(event_pins.get("scores"), "R351_EVENT_PINS.scores")
    for start in score_starts:
        try:
            document, exact = score_engine.score_document(receipts, start, baseline)
        except Exception as error:
            raise CheckpointError(f"block {start} scoring failed") from error
        pins = mapping(
            r343_scores.get(start) if start <= 336 else r351_scores.get(start),
            f"score {start} pins",
        )
        validate_score(start, document, exact, pins)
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
            or attempt.get("status") != 0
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

    nested = (
        validate_nested_r343(live_lines, ack_lines, checkpoint)
        if horizon == FIXED_FALLBACK_SEQUENCE
        else None
    )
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
        "nested_r343": nested,
        "PID_manifest_sha256": PID_MANIFEST_SHA256,
    }


def validate_stable_r343_sources(score_engine: Any) -> dict[str, object]:
    return validate_horizon_sources(
        score_engine,
        horizon=STABLE_SEQUENCE,
        event_pins=R343_PINS,
        score_starts=(320, 328, 336),
    )


def validate_natural_r351_sources(score_engine: Any) -> dict[str, object]:
    require_r351_event_pins()
    return validate_horizon_sources(
        score_engine,
        horizon=FIXED_FALLBACK_SEQUENCE,
        event_pins=R351_EVENT_PINS,
        score_starts=(320, 328, 336, 344),
    )


def expected_full_pread_calls(
    live_bytes: int | None = None,
    ack_bytes: int | None = None,
) -> tuple[tuple[Path, int, int], ...]:
    if live_bytes is None or ack_bytes is None:
        require_r351_event_pins()
        live_pin = mapping(R351_EVENT_PINS.get("LIVE"), "R351_EVENT_PINS.LIVE")
        ack_pin = mapping(R351_EVENT_PINS.get("ACK"), "R351_EVENT_PINS.ACK")
        live_bytes = integer(live_pin.get("prefix_bytes"), "r351 LIVE bytes")
        ack_bytes = integer(ack_pin.get("prefix_bytes"), "r351 ACK bytes")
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
        require_r351_event_pins()
        live_pin = mapping(R351_EVENT_PINS.get("LIVE"), "R351_EVENT_PINS.LIVE")
        ack_pin = mapping(R351_EVENT_PINS.get("ACK"), "R351_EVENT_PINS.ACK")
        live_bytes = integer(live_pin.get("prefix_bytes"), "r351 LIVE bytes")
        ack_bytes = integer(ack_pin.get("prefix_bytes"), "r351 ACK bytes")
    full_live = PARENT_LIVE_PREAD_BYTES + live_bytes
    full_ack = PARENT_ACK_PREAD_BYTES + ack_bytes
    return {
        "nested_O1C0191_regeneration": {
            "calls": PARENT_PREAD_CALLS,
            "LIVE": {"calls": 7, "bytes": PARENT_LIVE_PREAD_BYTES},
            "ACK": {"calls": 7, "bytes": PARENT_ACK_PREAD_BYTES},
            "combined_bytes": PARENT_TOTAL_PREAD_BYTES,
        },
        "current_O1C0192_layer": {
            "calls": 2,
            "LIVE": {"calls": 1, "bytes": live_bytes},
            "ACK": {"calls": 1, "bytes": ack_bytes},
            "combined_bytes": live_bytes + ack_bytes,
        },
        "full_O1C0192_regeneration": {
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
                "ordinal": 15,
                "stream": "LIVE",
                "bytes_pin": "R351_EVENT_PINS.LIVE.prefix_bytes",
                "offset": 0,
            },
            {
                "ordinal": 16,
                "stream": "ACK",
                "bytes_pin": "R351_EVENT_PINS.ACK.prefix_bytes",
                "offset": 0,
            },
        ],
        "full_calls": FINAL_PREAD_CALLS,
        "full_LIVE_bytes_formula": ("2712794 + R351_EVENT_PINS.LIVE.prefix_bytes"),
        "full_ACK_bytes_formula": "1107836 + R351_EVENT_PINS.ACK.prefix_bytes",
        "full_combined_bytes_formula": (
            "3820630 + R351_EVENT_PINS.LIVE.prefix_bytes + "
            "R351_EVENT_PINS.ACK.prefix_bytes"
        ),
        "full_ACK_validation_occurrences": FINAL_ACK_VALIDATION_OCCURRENCES,
        "unique_ACK_sequences": FINAL_UNIQUE_ACK_SEQUENCES,
    }


def build_capsule() -> dict[str, object]:
    require_r351_event_pins()
    require_committed_o1c0191_pins()
    parent_capsule, _, score_engine, parent_identity = load_o1c0191()
    natural = validate_natural_r351_sources(score_engine)
    score_documents = mapping(natural.get("score_documents"), "r351 scores")
    score_exact_value = natural.get("score_exact")
    if not isinstance(score_exact_value, Mapping):
        raise ImplementationDefect("r351 exact score map differs")
    score_exact = cast(Mapping[int, Mapping[str, Any]], score_exact_value)
    score_squared = tuple(
        mapping(score_exact.get(start), f"score {start} exact").get("K_squared")
        for start in (320, 328, 336, 344)
    )
    if any(
        not isinstance(value, Fraction) or value > PINNED_K_MAXIMUM_SQUARED
        for value in score_squared
    ):
        raise ImplementationDefect(
            "r351 fixed-fallback capsule cannot contain a new K maximum"
        )
    parent_trajectory = mapping(parent_capsule.get("trajectory"), "parent trajectory")
    parent_k = parent_trajectory.get("disjoint_K_through_r319")
    if (
        not isinstance(parent_k, list)
        or len(parent_k) != 39
        or parent_trajectory.get("pinned_K_maximum_at_r247_retained")
        != PINNED_K_MAXIMUM
    ):
        raise ImplementationDefect("O1C-0191 trajectory differs")
    current_k = [
        mapping(score_exact.get(start), f"score {start} exact").get("K")
        for start in (320, 328, 336, 344)
    ]
    live_pin = mapping(R351_EVENT_PINS.get("LIVE"), "R351_EVENT_PINS.LIVE")
    ack_pin = mapping(R351_EVENT_PINS.get("ACK"), "R351_EVENT_PINS.ACK")
    live_bytes = integer(live_pin.get("prefix_bytes"), "r351 LIVE bytes")
    ack_bytes = integer(ack_pin.get("prefix_bytes"), "r351 ACK bytes")
    contract = pread_contract_document(live_bytes, ack_bytes)
    full = mapping(contract.get("full_O1C0192_regeneration"), "full contract")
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
        raise ImplementationDefect("full O1C-0192 read accounting differs")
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
    nested = mapping(natural.get("nested_r343"), "nested r343")
    score336 = mapping(score_documents.get("block_336_343"), "block 336..343")
    score344 = mapping(score_documents.get("block_344_351"), "block 344..351")
    exact344 = mapping(score_exact.get(344), "score 344 exact")
    k_squared344 = exact344.get("K_squared")
    if not isinstance(k_squared344, Fraction):
        raise ImplementationDefect("block 344..351 K-squared differs")
    delta344 = k_squared344 - PINNED_K_MAXIMUM_SQUARED
    previous_green = score336.get("qualifies") is True
    current_green = score344.get("qualifies") is True
    repeat_green = current_green
    adjacent_double_green = previous_green and current_green
    if adjacent_double_green:
        routing_outcome = "ADJACENT_DOUBLE_GREEN_BREADCRUMB_DESCRIPTIVE_ONLY"
    elif repeat_green:
        routing_outcome = "REPEAT_GREEN_DESCRIPTIVE_ONLY"
    else:
        routing_outcome = "CURRENT_BLOCK_NOT_GREEN_DESCRIPTIVE_ONLY"
    block_pin = mapping(
        mapping(R351_EVENT_PINS.get("blocks"), "R351_EVENT_PINS.blocks").get(344),
        "block 344 pin",
    )
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": string(R351_EVENT_PINS.get("recorded_at"), "recorded_at"),
        "classification": "IMMUTABLE_ZERO_SCIENCE_R351_FIXED_FALLBACK",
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
                "block": "344..351",
                "classification": routing_outcome,
                "descriptive_only": True,
                "sealing_trigger": False,
                "adjacent_double_GREEN": adjacent_double_green,
                "stop_switch_or_recovery_authorized": False,
            },
        ],
        "pinned_O1C0191": {
            **parent_identity,
            "capsule_path": str(O1C0191_CAPSULE.relative_to(ROOT)),
            "generator_path": str(O1C0191_GENERATOR.relative_to(ROOT)),
            "capsule_sha256": O1C0191_CAPSULE_SHA256,
            "generator_sha256": O1C0191_GENERATOR_SHA256,
            "capsule_bytes": O1C0191_CAPSULE_BYTES,
            "generator_bytes": O1C0191_GENERATOR_BYTES,
            "exact_regeneration": True,
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": {
                "nested_parent_regeneration": (
                    "committed O1C-0191 exact regeneration performs fourteen "
                    "bounded LIVE/ACK preads from offset zero"
                ),
                "current_O1C0192_layer": (
                    "one exact bounded LIVE pread and one exact bounded ACK "
                    "pread from offset zero"
                ),
                "full_O1C0192_regeneration": (
                    "sixteen LIVE/ACK preads from offset zero; eight per stream"
                ),
            },
            "ordered_full_pread_fixture": calls,
            "pread_accounting": contract,
            "prefix": natural["LIVE_prefix"],
            "nested_r343_prefix": nested,
            "blocks": {
                "336..343": {
                    "bytes": mapping(
                        mapping(R343_PINS.get("blocks"), "R343 blocks").get(336),
                        "block 336",
                    ).get("bytes"),
                    "sha256": mapping(
                        mapping(R343_PINS.get("blocks"), "R343 blocks").get(336),
                        "block 336",
                    ).get("sha256"),
                },
                "344..351": {
                    "bytes": block_pin.get("bytes"),
                    "sha256": block_pin.get("sha256"),
                },
            },
        },
        "receipt_and_process_provenance": {
            "native_pid": NATIVE_PID,
            "controller_pid": CONTROLLER_PID,
            "PID_manifest_sha256": PID_MANIFEST_SHA256,
            "receipt343": nested["receipt343"],
            "receipt351": natural["receipt"],
            "ACK343_selector_generation": nested["ACK343_selector_generation"],
            "ACK351_selector_generation": natural["ACK_selector_generation"],
            "ACK_prefix": natural["ACK_prefix"],
            "checkpoint_projection": natural["checkpoint_projection"],
            "access_mode": (
                "read-only bounded LIVE/ACK and strict whole-current-checkpoint "
                "validation; no process inspection, writes, commands, or signals"
            ),
        },
        "receipt_boundary": {
            "validated_status0_receipts": 352,
            "last_command_sequence": FIXED_FALLBACK_SEQUENCE,
            "contiguous": True,
            "terminal_or_SAT_at_or_before_sequence351": False,
            "core_or_recovery_at_or_before_sequence351": False,
        },
        "windows": dict(score_documents),
        "trajectory": {
            "disjoint_K_through_r351": [*parent_k, *current_k],
            "pinned_K_maximum_at_r247_retained": PINNED_K_MAXIMUM,
            "pinned_K_maximum_float_hex": PINNED_K_MAXIMUM_HEX,
            "pinned_K_maximum_squared": fraction_document(PINNED_K_MAXIMUM_SQUARED),
            "block_344_351_K": exact344.get("K"),
            "block_344_351_K_squared_delta_from_r247_maximum": fraction_document(
                delta344
            ),
            "new_K_maximum_through_r351": False,
        },
        "routing_observation": {
            "previous_block": "336..343",
            "previous_block_score": score336,
            "current_block": "344..351",
            "current_block_score": score344,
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
                f"new K maximum above {PINNED_K_MAXIMUM}",
                f"fixed fallback sequence {NEXT_FIXED_FALLBACK_SEQUENCE}",
            ],
            "fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
            "same_PID_continues_absent_native_terminal": True,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
        },
        "decision": {
            "fixed_fallback_r351_triggered": True,
            "fixed_fallback_is_sole_sealing_trigger": True,
            "repeat_GREEN_observed": repeat_green,
            "repeat_GREEN_is_sealing_trigger": False,
            "adjacent_double_GREEN_breadcrumb_observed": adjacent_double_green,
            "new_K_maximum_r351_triggered": False,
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
            "current_layer_ACK_validation_occurrences": 352,
            "full_regeneration_ACK_validation_occurrences": (
                FINAL_ACK_VALIDATION_OCCURRENCES
            ),
            "ACKs_written": 0,
            "same_horizon_scores_fabricated": False,
            "fixed_fallback_r351_claimed": True,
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
            R351_EVENT_PINS.get("checkpoint"), "R351 checkpoint"
        )["projection_sha256"],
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
    observed = regular_bytes(RESULT, "sealed O1C-0192 capsule", require_0444=True)
    if observed != expected:
        raise CheckpointError("sealed O1C-0192 capsule differs from regeneration")
    return sha256_bytes(observed)


def status_document() -> dict[str, object]:
    unresolved_parent = unresolved_committed_parent_pins()
    unresolved_event = unresolved_r351_event_pins()
    if unresolved_parent:
        state = "UNSEALABLE_COMMITTED_O1C0191_PINS_MISSING"
    elif unresolved_event:
        state = "UNSEALABLE_NATURAL_R351_EVENT_PINS_MISSING"
    else:
        state = "COMMITTED_PARENT_AND_R351_EVENT_RESOLVED_READY_TO_SEAL"
    return {
        "attempt_id": ATTEMPT_ID,
        "state": state,
        "stable_r343_pins_complete": True,
        "fixed_fallback_sequence": FIXED_FALLBACK_SEQUENCE,
        "next_fixed_fallback_sequence": NEXT_FIXED_FALLBACK_SEQUENCE,
        "committed_parent_source_commit": O1C0191_SOURCE_COMMIT,
        "unresolved_parent_count": len(unresolved_parent),
        "unresolved_parent_fields": list(unresolved_parent),
        "unresolved_r351_event_count": len(unresolved_event),
        "unresolved_r351_event_fields": list(unresolved_event),
        "result_filesystem_state_inspected": False,
        "LIVE_ACK_checkpoint_PID_or_process_access_by_status": False,
        "pread_contract_plan": pread_contract_plan_document(),
    }


def main(argv: Sequence[str] | None = None) -> int:
    effective_argv = tuple(sys.argv[1:] if argv is None else argv)
    if "--write" in effective_argv or "--verify" in effective_argv:
        try:
            require_committed_o1c0191_pins()
            require_r351_event_pins()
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
