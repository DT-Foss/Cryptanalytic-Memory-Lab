#!/usr/bin/env python3
"""Seal the natural O1C-0166 r407 predefined strict new-K event."""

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
O1C0193_DIR = ROOT / "scratch/o1c0193_o1c0166_seq383_fallback"
O1C0193_CAPSULE = O1C0193_DIR / "O1C0193_O1C0166_SEQ383_FALLBACK_20260723.json"
O1C0193_GENERATOR = O1C0193_DIR / "generate_checkpoint.py"
RESULT = HERE / "O1C0194_O1C0166_SEQ407_KMAX_20260723.json"

SCHEMA = "o1c0194-o1c0166-seq407-kmax-checkpoint-v1"
ATTEMPT_ID = "O1C-0194"
EVENT_SEQUENCE = 407
FIXED_FALLBACK_SEQUENCE = 415
NEXT_FIXED_FALLBACK_AFTER_R415 = 447
STABLE_HORIZONS = (391, 399)
SCORE_STARTS = (384, 392, 400)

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

O1C0193_SOURCE_COMMIT = "3d71c6de67e302aebab725d0b042003cf1cff83a"
O1C0193_DIRECT_PARENT_COMMIT = "f1b1d847fad129a6404d6c0b86a978afd4bab124"
O1C0193_ANCESTRY = (
    O1C0193_SOURCE_COMMIT,
    O1C0193_DIRECT_PARENT_COMMIT,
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
O1C0183_SOURCE_COMMIT = O1C0193_ANCESTRY[-1]
O1C0193_ROOT_TREE = "0305dd12a847165bbc9cc8ca9799f0f5ddf60907"
O1C0193_SCRATCH_TREE = "70f093b06dac3484562ef65148868632bb01946b"
O1C0193_CAPSULE_TREE = "406ee570d24438050fc94b865629b27e5e02406c"
O1C0193_CAPSULE_GIT_BLOB = "362c36ef702d042138625c91e14706c5b81e26e4"
O1C0193_GENERATOR_GIT_BLOB = "c852780a13e1f04107a3f661217d953e989d629f"
O1C0193_CAPSULE_BYTES = 29_426
O1C0193_GENERATOR_BYTES = 75_471
O1C0193_CAPSULE_SHA256 = (
    "4ff7a25215d4eb7db40f632d7c5a183ff5edea93b04fb00184ec9b2a7c8b3ee2"
)
O1C0193_GENERATOR_SHA256 = (
    "41f2a7b97a7ed28c4983f556d2addc198e0e234e322d835f3da212305f6c01cf"
)
COMMITTED_O1C0193_PINS: dict[str, object] = {
    "source_commit": O1C0193_SOURCE_COMMIT,
    "direct_parent_commit": O1C0193_DIRECT_PARENT_COMMIT,
    "root_tree": O1C0193_ROOT_TREE,
    "scratch_tree": O1C0193_SCRATCH_TREE,
    "capsule_directory_tree": O1C0193_CAPSULE_TREE,
    "capsule_git_blob_oid": O1C0193_CAPSULE_GIT_BLOB,
    "generator_git_blob_oid": O1C0193_GENERATOR_GIT_BLOB,
    "capsule_bytes": O1C0193_CAPSULE_BYTES,
    "generator_bytes": O1C0193_GENERATOR_BYTES,
    "capsule_sha256": O1C0193_CAPSULE_SHA256,
    "generator_sha256": O1C0193_GENERATOR_SHA256,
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
)
PARENT_LIVE_PREAD_BYTES = 3_867_966
PARENT_ACK_PREAD_BYTES = 1_579_908
PARENT_TOTAL_PREAD_BYTES = 5_447_874
PARENT_PREAD_CALLS = 18
PARENT_ACK_VALIDATION_OCCURRENCES = 2_464
PARENT_UNIQUE_ACK_SEQUENCES = 384
FINAL_PREAD_CALLS = 20
FINAL_LIVE_PREAD_CALLS = 10
FINAL_ACK_PREAD_CALLS = 10
FINAL_ACK_VALIDATION_OCCURRENCES = 2_872
FINAL_UNIQUE_ACK_SEQUENCES = 408

PINNED_K_MAXIMUM = 2.376537093971352
PINNED_K_MAXIMUM_HEX = "0x1.30325e142b3e3p+1"
PINNED_K_MAXIMUM_SQUARED = Fraction(
    343_568_826_580_407_482_880_000,
    60_830_944_122_266_382_384_983,
)
NEW_K_MAXIMUM = 2.3888807614847307
NEW_K_MAXIMUM_HEX = "0x1.31c6d8444f6c6p+1"
NEW_K_MAXIMUM_SQUARED = Fraction(
    344_558_569_565_038_392_166_400,
    60_377_358_658_037_515_985_089,
)
BASELINE_P_PER_C = "290717783/4096"
BASELINE_D_PER_C = "128194955/33603594"
BASELINE_W_PER_P = "7747619302067099/16235605074689256"

STABLE_PINS: dict[int, dict[str, Any]] = {
    391: {
        "recorded_at": "2026-07-23T09:38:03+02:00",
        "LIVE": {
            "prefix_bytes": 615_244,
            "prefix_lines": 393,
            "prefix_sha256": (
                "7cae3d302b1ff2c6ea65d6365fe7b5a57efbdedeb1efdabe01fe13d57ff2af93"
            ),
            "receipt_count": 392,
        },
        "ACK": {
            "prefix_bytes": 251_444,
            "prefix_lines": 392,
            "prefix_sha256": (
                "03d5806542cafa1f2ade17c94f3777f9ee53ee9c2547f2f382960a3f5113f67c"
            ),
        },
        "checkpoint": {
            "attempt_count_covered": 392,
            "projection_bytes": 705_828,
            "projection_sha256": (
                "617daec89e317a04e444304082cc129354b7042923615b1fe96f4b33d5831bf5"
            ),
        },
        "block": {
            "start": 384,
            "bytes": 12_552,
            "sha256": (
                "5a6a75f79a149e169be11892ba6a963cd75f81773e6b714c3b4fd73e87e0a634"
            ),
        },
        "ACK_block": {
            "start": 384,
            "bytes": 5_136,
            "sha256": (
                "8126bebdcc19a9502f9248a953407866a4fce767a1490eaf30950c4f45ea8745"
            ),
        },
        "receipt": {
            "line_bytes": 1_569,
            "line_sha256": (
                "9ce39aad8ba7ab87ac06ba7f5c7994d16adf0418aebc7066fc3b643892bb21ac"
            ),
            "status": 0,
            "native_pid": NATIVE_PID,
            "adopted_core": False,
            "result_core_width": 0,
            "observed_selector_generation": 2_089,
            "key_model_hex": None,
        },
        "ACK_boundary": {
            "line_bytes": 642,
            "line_sha256": (
                "7638cb2f30a32524a16cb167f176ac55933eff93f7b24f143d2932869b01dea4"
            ),
            "selector_generation": 2_090,
        },
        "score": {
            "start": 384,
            "document_bytes": 1_220,
            "document_sha256": (
                "4184c5805d13609c8e6879a75432ad84f9e346e4b7c2891c5a5b29433caca0cf"
            ),
            "propagations_per_conflict": "4021445134303/33579012",
            "decisions_per_conflict": "9431/8192",
            "wall_us_per_propagation": "75728228776745309/414028999889095440",
            "RP": "4117959817526272/2440503980992599",
            "RD": "525086535680/158457747507",
            "RW": "51228900642706462002493426279171/133655794631512192588655887288690",
            "K_squared": "2162285254654315111865384960/386716763609953579577700693",
            "K": 2.3646125710450447,
            "K_float_hex": "0x1.2eab9fee2caa3p+1",
            "guards": [True, True, True, True],
            "qualifies": True,
            "routing_state": "GREEN",
            "new_K_maximum_event": False,
            "K_squared_delta_from_pinned_max": (
                "-816838420360550736765559586344960/14448124618514712076648896013472307"
            ),
        },
    },
    399: {
        "recorded_at": "2026-07-23T09:50:02+02:00",
        "LIVE": {
            "prefix_bytes": 627_796,
            "prefix_lines": 401,
            "prefix_sha256": (
                "249db6bcbc34acef78b0fc715a249d2765984ca3a75b8fc5213d93cc67220315"
            ),
            "receipt_count": 400,
        },
        "ACK": {
            "prefix_bytes": 256_580,
            "prefix_lines": 400,
            "prefix_sha256": (
                "f2945c5d4ca4507af01e3664aa6f89b562c8f92316c051c42cc0018f2a4e4db2"
            ),
        },
        "checkpoint": {
            "attempt_count_covered": 400,
            "projection_bytes": 720_257,
            "projection_sha256": (
                "894d01f8d5207d08b719bebfb14fda032e1daa83783c12a9ef2273b7b060f50f"
            ),
        },
        "block": {
            "start": 392,
            "bytes": 12_552,
            "sha256": (
                "12385edd0eb68f875da00c4ae92dff6ab5ddf6e5efa8e1545cc058463d879bb4"
            ),
        },
        "ACK_block": {
            "start": 392,
            "bytes": 5_136,
            "sha256": (
                "675d7519f03e7e91f4a9f1cfc06d89cf4d9552c65459e8f409a826042df5d1a3"
            ),
        },
        "receipt": {
            "line_bytes": 1_569,
            "line_sha256": (
                "abbe4b6fa4671b310afa5f86bf201c57bc351b6d74b44309b3c062501b8ab84d"
            ),
            "status": 0,
            "native_pid": NATIVE_PID,
            "adopted_core": False,
            "result_core_width": 0,
            "observed_selector_generation": 2_097,
            "key_model_hex": None,
        },
        "ACK_boundary": {
            "line_bytes": 642,
            "line_sha256": (
                "742d04a0d0a61e14270d9714e013a3bca0d620024fcfb7bf2e3e3c62a2608d6b"
            ),
            "selector_generation": 2_098,
        },
        "score": {
            "start": 392,
            "document_bytes": 1_158,
            "document_sha256": (
                "1602c87cf4ae61e6ad6b74c6fee87bbb8241c45f3bec19059be78c5bffceffcf"
            ),
            "propagations_per_conflict": "489423529/4096",
            "decisions_per_conflict": "2411/2048",
            "wall_us_per_propagation": "4394869423961873/23875582474725264",
            "RP": "489423529/290717783",
            "RD": "131271633920/40509132567",
            "RW": "2973056846761334690876077780687/7707455151219850425913221603714",
            "K_squared": "64247426330722503680/11776725211131338961",
            "K": 2.3356921261642576,
            "K_float_hex": "0x1.2af7f5a7b3398p+1",
            "guards": [True, True, True, True],
            "qualifies": True,
            "routing_state": "GREEN",
            "new_K_maximum_event": False,
            "K_squared_delta_from_pinned_max": (
                "-84685291761390194405063680/439990218836352743790582039"
            ),
        },
    },
}

UNSEALABLE = "__AWAITING_NATURAL_R407_EVENT_PIN__"
R407_EVENT_PINS: dict[str, Any] = {
    "recorded_at": "2026-07-23T10:01:42+02:00",
    "LIVE": {
        "prefix_bytes": 640_348,
        "prefix_lines": 409,
        "prefix_sha256": (
            "59bdba290f992755358012127d5058a6e3f22b71f581471f4122c082d38de63e"
        ),
        "receipt_count": 408,
    },
    "ACK": {
        "prefix_bytes": 261_716,
        "prefix_lines": 408,
        "prefix_sha256": (
            "4fad6f69d6eb0eef44921ab2749ec6a690e3d314fea676f8ca770cf5431e9636"
        ),
    },
    "checkpoint": {
        "attempt_count_covered": 408,
        "projection_bytes": 734_690,
        "projection_sha256": (
            "2de895be6b0744b07294426dcf883746dd251451b635a836039f6e10d66c0da5"
        ),
        "raw_event_boundary_bytes": 734_706,
    },
    "block": {
        "start": 400,
        "bytes": 12_552,
        "sha256": "75851ede6cc84e766de875cb80f15f7f6ef1327d1d304cfdb3bdd491884a6a2d",
    },
    "ACK_block": {
        "start": 400,
        "bytes": 5_136,
        "sha256": "731e4088ba03708ba5e067787d0b5e1d23af83d4bc4c1ac7eb3a2a4d9a23a539",
    },
    "receipt": {
        "line_bytes": 1_569,
        "line_sha256": (
            "bdafa8a7f93b6d119d3269589df08f1d512b715263e270bfa48e98b8958bcd1f"
        ),
        "status": 0,
        "native_pid": NATIVE_PID,
        "adopted_core": False,
        "result_core_width": 0,
        "observed_selector_generation": 2_105,
        "key_model_hex": None,
    },
    "ACK_boundary": {
        "line_bytes": 642,
        "line_sha256": (
            "91e752f39c8858c1baf7880105e9ba36977b1bcdf864df161adbcd6e9b59b014"
        ),
        "selector_generation": 2_106,
    },
    "score": {
        "start": 400,
        "document_bytes": 1_198,
        "document_sha256": (
            "81aee282397c5e0ae913ed69980805384a2bae2cd58fe59699923388f193ab29"
        ),
        "propagations_per_conflict": "960517995/8192",
        "decisions_per_conflict": "37082417/33579008",
        "wall_us_per_propagation": "13720401281458477/73561089036432383",
        "RP": "960517995/581435566",
        "RD": "2152329709752320/623051242703349",
        "RW": "222759016672020220207165242023112/569923313299739987261912242466917",
        "K_squared": "344558569565038392166400/60377358658037515985089",
        "K": NEW_K_MAXIMUM,
        "K_float_hex": NEW_K_MAXIMUM_HEX,
        "guards": [True, True, True, True],
        "qualifies": True,
        "routing_state": "GREEN",
        "new_K_maximum_event": True,
        "K_squared_delta_from_pinned_max": (
            "132689877505475494613957273600/2255758436445580976681394143911"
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


def unresolved_r407_event_pins() -> tuple[str, ...]:
    return unresolved_paths(R407_EVENT_PINS, "R407_EVENT_PINS")


def require_r407_event_pins() -> None:
    unresolved = unresolved_r407_event_pins()
    if unresolved:
        raise UnsealablePlaceholder(
            f"{len(unresolved)} natural r407 event pins unresolved; "
            f"first={unresolved[0]}"
        )


def unresolved_committed_parent_pins() -> tuple[str, ...]:
    return tuple(
        f"COMMITTED_O1C0193_PINS.{field}"
        for field, value in COMMITTED_O1C0193_PINS.items()
        if value == UNSEALABLE
    )


def require_committed_o1c0193_pins() -> None:
    unresolved = unresolved_committed_parent_pins()
    if unresolved:
        raise UnsealablePlaceholder(
            f"{len(unresolved)} committed O1C-0193 parent pins unresolved; "
            f"first={unresolved[0]}"
        )


_PARENT: Any | None = None


def load_parent_module(generator_payload: bytes) -> Any:
    global _PARENT
    if _PARENT is None:
        name = "_o1c0193_pinned_41f2a7b9"
        module = types.ModuleType(name)
        module.__file__ = str(O1C0193_GENERATOR)
        sys.modules[name] = module
        try:
            exec(
                compile(generator_payload, str(O1C0193_GENERATOR), "exec"),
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
        raise CheckpointError("O1C-0193 git object validation failed") from error
    if completed.returncode != 0 or completed.stderr:
        raise CheckpointError("O1C-0193 git object validation failed")
    output = completed.stdout
    cursor = 0
    result: dict[str, tuple[str, bytes]] = {}
    for expected_oid in oids:
        line_end = output.find(b"\n", cursor)
        if line_end < 0:
            raise CheckpointError("O1C-0193 git batch header is truncated")
        header = output[cursor:line_end].split()
        cursor = line_end + 1
        if len(header) != 3:
            raise CheckpointError("O1C-0193 git object is missing or malformed")
        observed_raw, kind_raw, size_raw = header
        try:
            observed = observed_raw.decode("ascii")
            kind = kind_raw.decode("ascii")
            size = int(size_raw)
        except (UnicodeError, ValueError) as error:
            raise CheckpointError("O1C-0193 git batch header is invalid") from error
        end = cursor + size
        if end >= len(output) or output[end : end + 1] != b"\n":
            raise CheckpointError("O1C-0193 git object payload is truncated")
        payload = output[cursor:end]
        cursor = end + 1
        if (
            observed != expected_oid
            or git_object_oid(kind, payload) != expected_oid
            or expected_oid in result
        ):
            raise CheckpointError("O1C-0193 git object identity differs")
        result[expected_oid] = (kind, payload)
    if cursor != len(output):
        raise CheckpointError("O1C-0193 git batch has trailing output")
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
        *O1C0193_ANCESTRY,
        O1C0193_ROOT_TREE,
        O1C0193_SCRATCH_TREE,
        O1C0193_CAPSULE_TREE,
        O1C0193_CAPSULE_GIT_BLOB,
        O1C0193_GENERATOR_GIT_BLOB,
    )
    objects = read_git_objects(requested)
    source_kind, source_payload = objects[O1C0193_SOURCE_COMMIT]
    if source_kind != "commit" or parse_commit(source_payload, "O1C-0193 commit") != (
        O1C0193_ROOT_TREE,
        (O1C0193_DIRECT_PARENT_COMMIT,),
    ):
        raise CheckpointError("O1C-0193 source commit identity differs")
    for current, expected_parent in zip(
        O1C0193_ANCESTRY[:-1], O1C0193_ANCESTRY[1:], strict=True
    ):
        kind, payload = objects[current]
        if kind != "commit":
            raise CheckpointError("O1C-0193 ancestry member is not a commit")
        _, parents = parse_commit(payload, current)
        if parents != (expected_parent,):
            raise CheckpointError("O1C-0193 pinned ancestry differs")
    if objects[O1C0183_SOURCE_COMMIT][0] != "commit":
        raise CheckpointError("O1C-0183 ancestry anchor is not a commit")
    root_kind, root_payload = objects[O1C0193_ROOT_TREE]
    scratch_kind, scratch_payload = objects[O1C0193_SCRATCH_TREE]
    capsule_tree_kind, capsule_tree_payload = objects[O1C0193_CAPSULE_TREE]
    if (
        root_kind != "tree"
        or scratch_kind != "tree"
        or capsule_tree_kind != "tree"
        or parse_tree(root_payload, "O1C-0193 root tree").get("scratch")
        != ("40000", O1C0193_SCRATCH_TREE)
        or parse_tree(scratch_payload, "O1C-0193 scratch tree").get(O1C0193_DIR.name)
        != ("40000", O1C0193_CAPSULE_TREE)
    ):
        raise CheckpointError("O1C-0193 pinned tree path differs")
    entries = parse_tree(capsule_tree_payload, "O1C-0193 capsule tree")
    if (
        entries.get(O1C0193_CAPSULE.name) != ("100644", O1C0193_CAPSULE_GIT_BLOB)
        or entries.get(O1C0193_GENERATOR.name) != ("100644", O1C0193_GENERATOR_GIT_BLOB)
        or objects[O1C0193_CAPSULE_GIT_BLOB] != ("blob", capsule_payload)
        or objects[O1C0193_GENERATOR_GIT_BLOB] != ("blob", generator_payload)
        or git_blob_oid(capsule_payload) != O1C0193_CAPSULE_GIT_BLOB
        or git_blob_oid(generator_payload) != O1C0193_GENERATOR_GIT_BLOB
    ):
        raise CheckpointError("O1C-0193 committed blob identity differs")
    return {
        "source_commit": O1C0193_SOURCE_COMMIT,
        "direct_parent_commit": O1C0193_DIRECT_PARENT_COMMIT,
        "ancestry_path_to_O1C0183_inclusive": list(O1C0193_ANCESTRY),
        "root_tree": O1C0193_ROOT_TREE,
        "scratch_tree": O1C0193_SCRATCH_TREE,
        "capsule_directory_tree": O1C0193_CAPSULE_TREE,
        "capsule_git_blob_oid": O1C0193_CAPSULE_GIT_BLOB,
        "generator_git_blob_oid": O1C0193_GENERATOR_GIT_BLOB,
        "capsule_git_mode": "100644",
        "generator_git_mode": "100644",
    }


def validate_parent_artifacts() -> tuple[
    Mapping[str, Any], bytes, bytes, Any, dict[str, object]
]:
    require_committed_o1c0193_pins()
    capsule_payload = pinned_bytes(
        O1C0193_CAPSULE,
        O1C0193_CAPSULE_SHA256,
        "O1C-0193 capsule",
        require_0444=True,
    )
    generator_payload = pinned_bytes(
        O1C0193_GENERATOR,
        O1C0193_GENERATOR_SHA256,
        "O1C-0193 generator",
        require_0444=False,
    )
    if (
        len(capsule_payload) != O1C0193_CAPSULE_BYTES
        or len(generator_payload) != O1C0193_GENERATOR_BYTES
    ):
        raise CheckpointError("O1C-0193 local artifact size differs")
    identity = validate_parent_git_identity(capsule_payload, generator_payload)
    capsule = strict_json(capsule_payload, "O1C-0193 capsule")
    source = mapping(capsule.get("source"), "O1C-0193 source")
    prefix = mapping(source.get("prefix"), "O1C-0193 prefix")
    generator = mapping(capsule.get("generator"), "O1C-0193 generator")
    policy = mapping(capsule.get("next_sparse_observation"), "O1C-0193 policy")
    resources = mapping(capsule.get("timing_and_resources"), "O1C-0193 resources")
    claims = mapping(capsule.get("claim_boundary"), "O1C-0193 claims")
    decision = mapping(capsule.get("decision"), "O1C-0193 decision")
    if (
        capsule.get("schema") != "o1c0193-o1c0166-seq383-fallback-checkpoint-v1"
        or capsule.get("attempt_id") != "O1C-0193"
        or capsule.get("classification") != "IMMUTABLE_ZERO_SCIENCE_R383_FIXED_FALLBACK"
        or prefix
        != {
            "bytes": 602_692,
            "lines": 385,
            "sha256": (
                "c4283b5f0385d9650fdb2dec7b9b065883175fce5506af214307ff11b3b283f2"
            ),
        }
        or capsule.get("ACK_prefix_sha256")
        != "3f02380985d1a38aa2a0cc67f724af46668172f486c4f0e13073f52ca08cb1b2"
        or generator.get("sha256") != O1C0193_GENERATOR_SHA256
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
        raise CheckpointError("O1C-0193 pinned capsule contract differs")
    parent = load_parent_module(generator_payload)
    return capsule, capsule_payload, generator_payload, parent, identity


def load_o1c0193() -> tuple[Mapping[str, Any], Any, Any, dict[str, object]]:
    capsule, capsule_payload, _, parent, identity = validate_parent_artifacts()
    try:
        regenerated = parent.result_bytes(parent.build_capsule())
    except parent.CheckpointError as error:
        raise CheckpointError(f"O1C-0193 regeneration failed: {error}") from error
    if regenerated != capsule_payload:
        raise CheckpointError("O1C-0193 capsule does not regenerate exactly")
    score_engine: Any | None = None
    cursor: Any | None = parent
    for _ in range(12):
        if callable(getattr(cursor, "raw_window_medians", None)) and callable(
            getattr(cursor, "score_document", None)
        ):
            score_engine = cursor
            break
        cursor = getattr(cursor, "_PARENT", None)
        if cursor is None:
            break
    if score_engine is None:
        raise ImplementationDefect("O1C-0193 pinned score engine is unavailable")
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
    if horizon == EVENT_SEQUENCE:
        return R407_EVENT_PINS
    return mapping(STABLE_PINS.get(horizon), f"stable r{horizon} pins")


def completed_pin_sets(horizon: int) -> tuple[tuple[int, Mapping[str, Any]], ...]:
    stable = tuple(
        (value, pins_for_horizon(value))
        for value in STABLE_HORIZONS
        if value <= horizon
    )
    if horizon == EVENT_SEQUENCE:
        return (*stable, (horizon, R407_EVENT_PINS))
    return stable


def validate_nested_horizon(
    live_lines: Sequence[bytes],
    ack_lines: Sequence[bytes],
    checkpoint: Mapping[str, Any],
    horizon: int,
) -> dict[str, object]:
    pins = pins_for_horizon(horizon)
    live_pin = mapping(pins.get("LIVE"), f"r{horizon} LIVE")
    ack_pin = mapping(pins.get("ACK"), f"r{horizon} ACK")
    checkpoint_pin = mapping(pins.get("checkpoint"), f"r{horizon} checkpoint")
    block_pin = mapping(pins.get("block"), f"r{horizon} block")
    ack_block_pin = mapping(pins.get("ACK_block"), f"r{horizon} ACK block")
    receipt_pin = mapping(pins.get("receipt"), f"receipt{horizon}")
    ack_boundary = mapping(pins.get("ACK_boundary"), f"ACK{horizon}")
    attempt_count = horizon + 1
    live_line_count = integer(live_pin.get("prefix_lines"), f"r{horizon} LIVE lines")
    ack_line_count = integer(ack_pin.get("prefix_lines"), f"r{horizon} ACK lines")
    nested_live = b"".join(live_lines[:live_line_count])
    nested_ack = b"".join(ack_lines[:ack_line_count])
    attempts, projection = checkpoint_projection(checkpoint, attempt_count)
    receipt_lines = live_lines[1:]
    start = integer(block_pin.get("start"), f"r{horizon} block start")
    ack_start = integer(ack_block_pin.get("start"), f"r{horizon} ACK block start")
    block = b"".join(receipt_lines[start : start + 8])
    ack_block = b"".join(ack_lines[ack_start : ack_start + 8])
    receipt_line = receipt_lines[horizon]
    ack_line = ack_lines[horizon]
    receipt = strict_json(receipt_line, f"receipt {horizon}")
    ack = strict_json(ack_line, f"ACK {horizon}")
    if (
        integer(
            checkpoint_pin.get("attempt_count_covered"),
            f"r{horizon} checkpoint attempts",
        )
        != attempt_count
        or len(nested_live)
        != integer(live_pin.get("prefix_bytes"), f"r{horizon} LIVE bytes")
        or sha256_bytes(nested_live)
        != string(live_pin.get("prefix_sha256"), f"r{horizon} LIVE SHA")
        or nested_live.count(b"\n") != live_line_count
        or len(nested_ack)
        != integer(ack_pin.get("prefix_bytes"), f"r{horizon} ACK bytes")
        or sha256_bytes(nested_ack)
        != string(ack_pin.get("prefix_sha256"), f"r{horizon} ACK SHA")
        or nested_ack.count(b"\n") != ack_line_count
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
        or start + 7 != horizon
        or len(block) != integer(block_pin.get("bytes"), f"r{horizon} block bytes")
        or sha256_bytes(block)
        != string(block_pin.get("sha256"), f"r{horizon} block SHA")
        or ack_start + 7 != horizon
        or len(ack_block)
        != integer(ack_block_pin.get("bytes"), f"r{horizon} ACK block bytes")
        or sha256_bytes(ack_block)
        != string(ack_block_pin.get("sha256"), f"r{horizon} ACK block SHA")
        or len(receipt_line)
        != integer(receipt_pin.get("line_bytes"), f"receipt{horizon} bytes")
        or sha256_bytes(receipt_line)
        != string(receipt_pin.get("line_sha256"), f"receipt{horizon} SHA")
        or len(ack_line)
        != integer(ack_boundary.get("line_bytes"), f"ACK{horizon} bytes")
        or sha256_bytes(ack_line)
        != string(ack_boundary.get("line_sha256"), f"ACK{horizon} SHA")
        or ack.get("selector_generation") != ack_boundary.get("selector_generation")
        or ack.get("recorded_at") != pins.get("recorded_at")
    ):
        raise CheckpointError(f"nested r{horizon} exact boundary differs")
    if any(
        receipt.get(field) != receipt_pin.get(field)
        for field in (
            "status",
            "native_pid",
            "adopted_core",
            "result_core_width",
            "observed_selector_generation",
            "key_model_hex",
        )
    ):
        raise CheckpointError(f"nested receipt {horizon} differs")
    attempt = mapping(attempts[horizon], f"checkpoint attempt {horizon}")
    if attempt.get("receipt_sha256") != sha256_bytes(receipt_line):
        raise CheckpointError(f"nested checkpoint attempt {horizon} differs")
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
        "block": {
            "start": start,
            "bytes": len(block),
            "sha256": sha256_bytes(block),
        },
        "ACK_block": {
            "start": ack_start,
            "bytes": len(ack_block),
            "sha256": sha256_bytes(ack_block),
        },
        "receipt": dict(receipt_pin),
        "ACK_selector_generation": ack_boundary["selector_generation"],
        "recorded_at": pins["recorded_at"],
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
    score_pins = {
        integer(
            mapping(pins.get("score"), f"r{completed_horizon} score").get("start"),
            f"r{completed_horizon} score start",
        ): mapping(pins.get("score"), f"r{completed_horizon} score")
        for completed_horizon, pins in completed_pin_sets(horizon)
    }
    score_documents: dict[int, Mapping[str, Any]] = {}
    score_exact: dict[int, Mapping[str, Any]] = {}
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
    for completed_horizon, pins in completed_pin_sets(horizon):
        ack_block_pin = mapping(
            pins.get("ACK_block"), f"r{completed_horizon} ACK block"
        )
        ack_start = integer(
            ack_block_pin.get("start"), f"r{completed_horizon} ACK block start"
        )
        ack_block = b"".join(ack_lines[ack_start : ack_start + 8])
        if (
            ack_start + 7 != completed_horizon
            or len(ack_block)
            != integer(ack_block_pin.get("bytes"), f"ACK block {ack_start} bytes")
            or sha256_bytes(ack_block)
            != string(ack_block_pin.get("sha256"), f"ACK block {ack_start} SHA")
        ):
            raise CheckpointError(f"ACK block {ack_start}..{completed_horizon} differs")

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
    attempts, projection = checkpoint_projection(checkpoint, horizon + 1)
    if len(projection) != integer(
        checkpoint_pin.get("projection_bytes"), "checkpoint bytes"
    ) or sha256_bytes(projection) != string(
        checkpoint_pin.get("projection_sha256"), "checkpoint SHA"
    ):
        raise CheckpointError(f"O1C-0166 checkpoint r{horizon} projection differs")
    raw_boundary_value = checkpoint_pin.get("raw_event_boundary_bytes")
    if raw_boundary_value is not None and len(checkpoint_raw) < integer(
        raw_boundary_value, "checkpoint raw event boundary"
    ):
        raise CheckpointError("O1C-0166 checkpoint predates raw event boundary")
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
            "raw_event_boundary_bytes": checkpoint_pin.get("raw_event_boundary_bytes"),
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


def validate_stable_r399_sources(score_engine: Any) -> dict[str, object]:
    return validate_horizon_sources(
        score_engine,
        horizon=399,
        event_pins=pins_for_horizon(399),
        score_starts=(384, 392),
    )


def validate_natural_r407_sources(score_engine: Any) -> dict[str, object]:
    require_r407_event_pins()
    return validate_horizon_sources(
        score_engine,
        horizon=EVENT_SEQUENCE,
        event_pins=R407_EVENT_PINS,
        score_starts=SCORE_STARTS,
    )


def expected_full_pread_calls(
    live_bytes: int | None = None,
    ack_bytes: int | None = None,
) -> tuple[tuple[Path, int, int], ...]:
    if live_bytes is None or ack_bytes is None:
        require_r407_event_pins()
        live_pin = mapping(R407_EVENT_PINS.get("LIVE"), "R407_EVENT_PINS.LIVE")
        ack_pin = mapping(R407_EVENT_PINS.get("ACK"), "R407_EVENT_PINS.ACK")
        live_bytes = integer(live_pin.get("prefix_bytes"), "r407 LIVE bytes")
        ack_bytes = integer(ack_pin.get("prefix_bytes"), "r407 ACK bytes")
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
        require_r407_event_pins()
        live_pin = mapping(R407_EVENT_PINS.get("LIVE"), "R407_EVENT_PINS.LIVE")
        ack_pin = mapping(R407_EVENT_PINS.get("ACK"), "R407_EVENT_PINS.ACK")
        live_bytes = integer(live_pin.get("prefix_bytes"), "r407 LIVE bytes")
        ack_bytes = integer(ack_pin.get("prefix_bytes"), "r407 ACK bytes")
    full_live = PARENT_LIVE_PREAD_BYTES + live_bytes
    full_ack = PARENT_ACK_PREAD_BYTES + ack_bytes
    return {
        "nested_O1C0193_regeneration": {
            "calls": PARENT_PREAD_CALLS,
            "LIVE": {"calls": 9, "bytes": PARENT_LIVE_PREAD_BYTES},
            "ACK": {"calls": 9, "bytes": PARENT_ACK_PREAD_BYTES},
            "combined_bytes": PARENT_TOTAL_PREAD_BYTES,
        },
        "current_O1C0194_layer": {
            "calls": 2,
            "LIVE": {"calls": 1, "bytes": live_bytes},
            "ACK": {"calls": 1, "bytes": ack_bytes},
            "combined_bytes": live_bytes + ack_bytes,
        },
        "full_O1C0194_regeneration": {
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
                "ordinal": 19,
                "stream": "LIVE",
                "bytes_pin": "R407_EVENT_PINS.LIVE.prefix_bytes",
                "offset": 0,
            },
            {
                "ordinal": 20,
                "stream": "ACK",
                "bytes_pin": "R407_EVENT_PINS.ACK.prefix_bytes",
                "offset": 0,
            },
        ],
        "full_calls": FINAL_PREAD_CALLS,
        "full_LIVE_bytes_formula": "3867966 + R407_EVENT_PINS.LIVE.prefix_bytes",
        "full_ACK_bytes_formula": "1579908 + R407_EVENT_PINS.ACK.prefix_bytes",
        "full_combined_bytes_formula": (
            "5447874 + R407_EVENT_PINS.LIVE.prefix_bytes + "
            "R407_EVENT_PINS.ACK.prefix_bytes"
        ),
        "full_ACK_validation_occurrences": FINAL_ACK_VALIDATION_OCCURRENCES,
        "unique_ACK_sequences": FINAL_UNIQUE_ACK_SEQUENCES,
    }


def build_capsule() -> dict[str, object]:
    require_r407_event_pins()
    require_committed_o1c0193_pins()
    parent_capsule, _, score_engine, parent_identity = load_o1c0193()
    natural = validate_natural_r407_sources(score_engine)
    score_documents = mapping(natural.get("score_documents"), "r407 scores")
    score_exact_value = natural.get("score_exact")
    if not isinstance(score_exact_value, Mapping):
        raise ImplementationDefect("r407 exact score map differs")
    score_exact = cast(Mapping[int, Mapping[str, Any]], score_exact_value)
    score_squared_values = tuple(
        mapping(score_exact.get(start), f"score {start} exact").get("K_squared")
        for start in SCORE_STARTS
    )
    if any(not isinstance(value, Fraction) for value in score_squared_values):
        raise ImplementationDefect("r407 score chronology is not exact")
    new_maximum_starts = [
        start
        for start, value in zip(SCORE_STARTS, score_squared_values, strict=True)
        if isinstance(value, Fraction) and value > PINNED_K_MAXIMUM_SQUARED
    ]
    if new_maximum_starts != [400]:
        raise ImplementationDefect(
            "r407 earliest strict new-maximum chronology differs"
        )
    exact400 = mapping(score_exact.get(400), "score 400 exact")
    k_squared400 = exact400.get("K_squared")
    if (
        not isinstance(k_squared400, Fraction)
        or k_squared400 != NEW_K_MAXIMUM_SQUARED
        or exact400.get("K") != NEW_K_MAXIMUM
        or exact400.get("K_float_hex") != NEW_K_MAXIMUM_HEX
    ):
        raise ImplementationDefect("r407 new K maximum differs")
    parent_trajectory = mapping(parent_capsule.get("trajectory"), "parent trajectory")
    parent_k = parent_trajectory.get("disjoint_K_through_r383")
    if (
        not isinstance(parent_k, list)
        or len(parent_k) != 47
        or parent_trajectory.get("resulting_pinned_K_maximum") != PINNED_K_MAXIMUM
    ):
        raise ImplementationDefect("O1C-0193 trajectory differs")
    current_k = [
        mapping(score_exact.get(start), f"score {start} exact").get("K")
        for start in SCORE_STARTS
    ]
    live_pin = mapping(R407_EVENT_PINS.get("LIVE"), "R407_EVENT_PINS.LIVE")
    ack_pin = mapping(R407_EVENT_PINS.get("ACK"), "R407_EVENT_PINS.ACK")
    live_bytes = integer(live_pin.get("prefix_bytes"), "r407 LIVE bytes")
    ack_bytes = integer(ack_pin.get("prefix_bytes"), "r407 ACK bytes")
    contract = pread_contract_document(live_bytes, ack_bytes)
    full = mapping(contract.get("full_O1C0194_regeneration"), "full contract")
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
        raise ImplementationDefect("full O1C-0194 read accounting differs")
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
    score392 = mapping(score_documents.get("block_392_399"), "block 392..399")
    score400 = mapping(score_documents.get("block_400_407"), "block 400..407")
    adjacent_double_green = (
        score392.get("qualifies") is True and score400.get("qualifies") is True
    )
    delta400 = k_squared400 - PINNED_K_MAXIMUM_SQUARED
    if not adjacent_double_green or delta400 != Fraction(
        132_689_877_505_475_494_613_957_273_600,
        2_255_758_436_445_580_976_681_394_143_911,
    ):
        raise ImplementationDefect("r407 routing or strict delta differs")
    block400 = mapping(R407_EVENT_PINS.get("block"), "block 400")
    ack_block400 = mapping(R407_EVENT_PINS.get("ACK_block"), "ACK block 400")
    return {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "recorded_at": string(R407_EVENT_PINS.get("recorded_at"), "recorded_at"),
        "classification": (
            "IMMUTABLE_ZERO_SCIENCE_R407_PREDEFINED_NEW_K_MAXIMUM_EVENT"
        ),
        "classification_events": [
            {
                "receipt_horizon": EVENT_SEQUENCE,
                "block": "400..407",
                "trigger": "PREDEFINED_STRICT_NEW_K_MAXIMUM_EVENT",
                "sole_sealing_trigger": True,
                "strictly_above_previous_maximum": True,
                "fixed_fallback_coevent": False,
                "terminal_or_SAT_coevent": False,
                "core_or_model_coevent": False,
            },
            {
                "receipt_horizon": EVENT_SEQUENCE,
                "block": "400..407",
                "classification": ("ADJACENT_DOUBLE_GREEN_BREADCRUMB_DESCRIPTIVE_ONLY"),
                "descriptive_only": True,
                "sealing_trigger": False,
                "adjacent_double_GREEN": True,
                "stop_switch_or_recovery_authorized": False,
            },
        ],
        "pinned_O1C0193": {
            **parent_identity,
            "capsule_path": str(O1C0193_CAPSULE.relative_to(ROOT)),
            "generator_path": str(O1C0193_GENERATOR.relative_to(ROOT)),
            "capsule_sha256": O1C0193_CAPSULE_SHA256,
            "generator_sha256": O1C0193_GENERATOR_SHA256,
            "capsule_bytes": O1C0193_CAPSULE_BYTES,
            "generator_bytes": O1C0193_GENERATOR_BYTES,
            "exact_regeneration": True,
        },
        "source": {
            "path": str(LIVE.relative_to(ROOT)),
            "read_method": {
                "nested_parent_regeneration": (
                    "committed O1C-0193 exact regeneration performs eighteen "
                    "bounded LIVE/ACK preads from offset zero"
                ),
                "current_O1C0194_layer": (
                    "one exact bounded LIVE pread and one exact bounded ACK "
                    "pread from offset zero"
                ),
                "full_O1C0194_regeneration": (
                    "twenty LIVE/ACK preads from offset zero; ten per stream"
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
                for _, pins in completed_pin_sets(EVENT_SEQUENCE)
                for start in [
                    integer(
                        mapping(pins.get("block"), "block pin").get("start"),
                        "block start",
                    )
                ]
            },
            "ACK_block_400_407": dict(ack_block400),
        },
        "receipt_and_process_provenance": {
            "native_pid": NATIVE_PID,
            "controller_pid": CONTROLLER_PID,
            "PID_manifest_sha256": PID_MANIFEST_SHA256,
            "stable_horizons": dict(nested),
            "receipt407": natural["receipt"],
            "ACK407_selector_generation": natural["ACK_selector_generation"],
            "ACK_prefix": natural["ACK_prefix"],
            "checkpoint_projection": natural["checkpoint_projection"],
            "access_mode": (
                "read-only bounded LIVE/ACK and strict whole-current-checkpoint "
                "validation; no process inspection, writes, commands, or signals"
            ),
        },
        "receipt_boundary": {
            "validated_status0_receipts": 408,
            "last_command_sequence": EVENT_SEQUENCE,
            "contiguous": True,
            "terminal_or_SAT_at_or_before_sequence407": False,
            "core_or_recovery_at_or_before_sequence407": False,
            "public_model_at_or_before_sequence407": False,
        },
        "windows": dict(score_documents),
        "trajectory": {
            "disjoint_K_through_r407": [*parent_k, *current_k],
            "pinned_K_maximum_before_r407": PINNED_K_MAXIMUM,
            "pinned_K_maximum_before_r407_float_hex": PINNED_K_MAXIMUM_HEX,
            "pinned_K_maximum_before_r407_squared": fraction_document(
                PINNED_K_MAXIMUM_SQUARED
            ),
            "new_K_maximum_at_r407": NEW_K_MAXIMUM,
            "new_K_maximum_at_r407_float_hex": NEW_K_MAXIMUM_HEX,
            "new_K_maximum_at_r407_squared": fraction_document(NEW_K_MAXIMUM_SQUARED),
            "K_squared_delta_from_previous_maximum": fraction_document(delta400),
            "earlier_new_K_maximum_starts_since_r383": [],
            "sole_new_K_maximum_window": "400..407",
            "resulting_pinned_K_maximum": NEW_K_MAXIMUM,
        },
        "routing_observation": {
            "previous_block": "392..399",
            "previous_block_score": score392,
            "current_block": "400..407",
            "current_block_score": score400,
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
                f"fixed fallback sequence {FIXED_FALLBACK_SEQUENCE}",
            ],
            "fixed_fallback_sequence": FIXED_FALLBACK_SEQUENCE,
            "fallback_not_reset_by_r407_maximum": True,
            "next_fixed_fallback_after_r415": NEXT_FIXED_FALLBACK_AFTER_R415,
            "same_PID_continues_absent_native_terminal": True,
            "no_background_process_created": True,
            "PID_or_process_state_changed": False,
        },
        "decision": {
            "new_K_maximum_r407_triggered": True,
            "new_K_maximum_is_sole_sealing_trigger": True,
            "strict_new_K_maximum": True,
            "fixed_fallback_r407_triggered": False,
            "fixed_fallback_r415_retained": True,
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
            "current_layer_ACK_validation_occurrences": 408,
            "full_regeneration_ACK_validation_occurrences": (
                FINAL_ACK_VALIDATION_OCCURRENCES
            ),
            "ACKs_written": 0,
            "same_horizon_scores_fabricated": False,
            "strict_new_K_maximum_r407_claimed": True,
            "fixed_fallback_r407_claimed": False,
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
            R407_EVENT_PINS.get("checkpoint"), "R407 checkpoint"
        )["projection_sha256"],
        "block_400_407_sha256": block400["sha256"],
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
    observed = regular_bytes(RESULT, "sealed O1C-0194 capsule", require_0444=True)
    if observed != expected:
        raise CheckpointError("sealed O1C-0194 capsule differs from regeneration")
    return sha256_bytes(observed)


def status_document() -> dict[str, object]:
    unresolved_parent = unresolved_committed_parent_pins()
    unresolved_event = unresolved_r407_event_pins()
    if unresolved_parent:
        state = "UNSEALABLE_COMMITTED_O1C0193_PINS_MISSING"
    elif unresolved_event:
        state = "UNSEALABLE_NATURAL_R407_EVENT_PINS_MISSING"
    else:
        state = "COMMITTED_PARENT_AND_R407_EVENT_RESOLVED_READY_TO_SEAL"
    return {
        "attempt_id": ATTEMPT_ID,
        "state": state,
        "stable_horizons_complete": list(STABLE_HORIZONS),
        "event_sequence": EVENT_SEQUENCE,
        "retained_fixed_fallback_sequence": FIXED_FALLBACK_SEQUENCE,
        "next_fixed_fallback_after_r415": NEXT_FIXED_FALLBACK_AFTER_R415,
        "committed_parent_source_commit": O1C0193_SOURCE_COMMIT,
        "unresolved_parent_count": len(unresolved_parent),
        "unresolved_parent_fields": list(unresolved_parent),
        "unresolved_r407_event_count": len(unresolved_event),
        "unresolved_r407_event_fields": list(unresolved_event),
        "result_filesystem_state_inspected": False,
        "LIVE_ACK_checkpoint_PID_or_process_access_by_status": False,
        "pread_contract_plan": pread_contract_plan_document(),
    }


def main(argv: Sequence[str] | None = None) -> int:
    effective_argv = tuple(sys.argv[1:] if argv is None else argv)
    if "--write" in effective_argv or "--verify" in effective_argv:
        try:
            require_committed_o1c0193_pins()
            require_r407_event_pins()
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
