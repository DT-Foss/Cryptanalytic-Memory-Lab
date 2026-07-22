#!/usr/bin/env python3
"""Seal conditional O1C-0165 same-M236 resident compounding without running it."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import sys
import types
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
O1C0156 = ROOT / "scratch/o1c0156_explicit_mask_resident"
CONTROLLER_SOURCE = O1C0156 / "explicit_mask_controller_v2.py"
CONTROLLER_SOURCE_SHA256 = (
    "a4627ce7a6ef785a3d1b3df30a5cb62bf90b2bcf5287b6a7c86ff2d9d0c880a9"
)
PINNED_CONTROLLER_MODULE = "_o1c0165_pinned_explicit_mask_controller_v2"


def _bootstrap_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def load_pinned_controller() -> Any:
    """Load only the sealed controller source, ignoring public import caches."""
    if (
        not CONTROLLER_SOURCE.is_file()
        or CONTROLLER_SOURCE.is_symlink()
        or _bootstrap_sha256(CONTROLLER_SOURCE) != CONTROLLER_SOURCE_SHA256
    ):
        raise RuntimeError("sealed O1C-0156 controller source differs")
    specification = importlib.util.spec_from_file_location(
        PINNED_CONTROLLER_MODULE, CONTROLLER_SOURCE
    )
    if specification is None or specification.loader is None:
        raise RuntimeError("sealed O1C-0156 controller import specification failed")
    module = importlib.util.module_from_spec(specification)
    prior = sys.modules.get(PINNED_CONTROLLER_MODULE)
    sys.modules[PINNED_CONTROLLER_MODULE] = module
    try:
        specification.loader.exec_module(module)
        loaded_path = Path(str(module.__file__)).resolve()
        if loaded_path != CONTROLLER_SOURCE.resolve():
            raise RuntimeError("sealed O1C-0156 controller resolved path differs")
    except BaseException:
        if prior is None:
            sys.modules.pop(PINNED_CONTROLLER_MODULE, None)
        else:
            sys.modules[PINNED_CONTROLLER_MODULE] = prior
        raise
    return module


controller = load_pinned_controller()


ATTEMPT_ID = "O1C-0165"
RUN_DATE = "20260722"
MAX_ATTEMPTS = 128
INITIAL_SELECTOR_GENERATION = 1698
SELECTOR_SCHEMA = "o1-256-living-core-selector-order-v1"

CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
EXACT_M242_MASK_HEX = "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
EXACT_M242_CLAUSE_SHA256 = (
    "5a7566818d50b77a20880eaf0074168c9c86cfa40b02b6f62aefaab78c85e71f"
)
O1C0161_M240_MASK_HEX = (
    "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"
)
O1C0161_M240_CLAUSE_SHA256 = (
    "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558"
)
O1C0161_DROP_MASK_HEX = (
    "0000000000000000000000000000000000000000000000000000000001002000"
)
O1C0162_DROP_VARIABLES = (251, 252)
O1C0162_DROP_MASK_HEX = (
    "000000000000000000000000000000000000000000000000000000000000000c"
)
PARENT_M238_MASK_HEX = (
    "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd773"
)
PARENT_M238_CLAUSE_SHA256 = (
    "75f3e342d9055f63fb961d351185b678fb2337e7bde8f3ad0e4cb1054517fda0"
)
PARENT_M238_FREE = (*range(1, 11), 34, 110, 225, 244, 246, 251, 252, 256)
PARENT_M238_COORDINATES = (
    *range(1, 11),
    34,
    110,
    143,
    159,
    225,
    244,
    246,
    251,
    252,
    256,
)
DROP_VARIABLES = (25, 235)
DROP_MASK_HEX = "0000000100000000000000000000000000000000000000000000000000040000"
M236_MASK_HEX = "00fcfffefdffffffffffffffffdffffffffffffffffffffffffffffffefbd773"
M236_CLAUSE_SHA256 = "09007191a1e21b9f893e498cbc81bacf51cf3c6ec883655a3e6769b14d809287"
M236_FREE = (
    *range(1, 11),
    25,
    34,
    110,
    225,
    235,
    244,
    246,
    251,
    252,
    256,
)
EXPECTED_COORDINATES = (
    *range(1, 11),
    25,
    34,
    110,
    143,
    159,
    225,
    235,
    244,
    246,
    251,
    252,
    256,
)

CNF = ROOT / "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
FEED_ORDER = ROOT / "scratch/o1c0127_dual_order_width246/feed_order_natural.txt"
FEED_ORDER_SHA256 = "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"

NATIVE_SOURCE = O1C0156 / "explicit_mask_resident_v2.cpp"
NATIVE_BINARY = O1C0156 / "explicit-mask-resident-v2"
O1C0156_V2_PREFLIGHT = O1C0156 / "O1C0156_EXPLICIT_MASK_PREFLIGHT_V2.json"
NATIVE_SOURCE_SHA256 = (
    "8d3ae527a43c61a02e8e096048528022acb5d40b9307148ba588447b3d2d8281"
)
NATIVE_BINARY_SHA256 = (
    "4748f08a1c90140f252b25b509a38ef95ce99afea1cec785b75a0176b16e7fb9"
)
O1C0156_V2_PREFLIGHT_SHA256 = (
    "21a66445bf05a3c22d09215cfaccb309c2c78c594480eea84f0fa920621cbb50"
)
O1C0156_V2_PAYLOAD_SHA256 = (
    "3c2406d4efe9e5a145ac2d8161344aaba07819a46d8a06119771dcd1dbb03bfd"
)
EMBEDDED_NATIVE_SOURCE = (
    ROOT / "scratch/o1c0132_live_adaptive_core/cadical_live_adaptive_core_shrinker.cpp"
)
CHACHA_SOURCE = ROOT / "src/o1_crypto_lab/chacha_trace.py"
PUBLIC_TARGET_SOURCE = (
    ROOT
    / "runs/20260719_062932_O1C-0057_multiblock-parent-criticality-rank-v1/publication.json"
)
PUBLIC_TARGET_SOURCE_SHA256 = (
    "637b2447ba03d450fd90384462bb577dcf2f32e5feac2241502c62545da8a765"
)
PUBLIC_TARGET_PUBLICATION_SHA256 = (
    "7b737e6d8de95ee14a7d20a9be083e18faa9e0eab7536d27739fe0e9cbc3cfc7"
)
PUBLIC_TARGET_VIEW_SHA256 = (
    "8c786b7a71425119a90089e4173b05f3628352b1ef9f1e4b4e3b66ab19686cfe"
)
CHACHA_SOURCE_SHA256 = (
    "58b8272f2cdd6665291158cecc2456258d3cb58f2ab3970d1c4c38e749473b01"
)

O1C0161_DIR = ROOT / "scratch/o1c0161_resident_m240_compounding"
O1C0162_DIR = ROOT / "scratch/o1c0162_resident_m238_compounding"
O1C0162_RESULT = O1C0162_DIR / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_RESULT.json"
O1C0162_PREFLIGHT = (
    O1C0162_DIR / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_PREFLIGHT.json"
)
O1C0162_LIVE = O1C0162_DIR / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_LIVE.jsonl"
O1C0162_COMMANDS = (
    O1C0162_DIR / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_COMMANDS.jsonl"
)
O1C0162_ACKS = O1C0162_DIR / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_ACKS.jsonl"
O1C0162_STDERR = O1C0162_DIR / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_STDERR.log"
O1C0162_CHECKPOINT = (
    O1C0162_DIR / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_CHECKPOINT.json"
)
O1C0162_PID_MANIFEST = (
    O1C0162_DIR / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_PID.json"
)
O1C0162_PRIVATE_ORDER = (
    O1C0162_DIR
    / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_PRIVATE_SELECTOR_ORDER.txt"
)
O1C0162_PRIVATE_METADATA = (
    O1C0162_DIR
    / "O1C0162_RESIDENT_M238_COMPOUNDING_20260722_PRIVATE_SELECTOR_METADATA.json"
)
O1C0162_RUN_LOCK = O1C0162_DIR / ".O1C0162_RESIDENT_M238_COMPOUNDING_20260722_RUNNING"

O1C0160_DIR = ROOT / "scratch/o1c0160_m242_union_promotion"
O1C0160_CAPSULE = O1C0160_DIR / "O1C0160_M242_UNION_PROMOTION_20260722.json"
O1C0160_CAPSULE_SHA256 = (
    "7cb942c3cb55274294d5098a9db249552dd7cafd05b8e889b67f66473e4ec2bb"
)
O1C0160_GENERATOR = O1C0160_DIR / "generate_capsule.py"
O1C0160_GENERATOR_SHA256 = (
    "fd2ff6e3fd8736075c7b6c661ac7c2f2adfe1c562c27ae0b38131b0f7ef675f4"
)

Q062_MILESTONE = (
    ROOT / "research/O1C0155_RESIDENT_PROOF_LOOP_MILESTONE_Q062_20260722.json"
)
Q062_MILESTONE_SHA256 = (
    "5294d896319560ab5e50cb0e319a453b1a031964b3b6d731434717e3c4935111"
)
Q062_ATTEMPTED_DROP_MASK_HEX = (
    "0003000000000000000000000000000000000000000000000000000001002000"
)
FROZEN_SELECTOR_ORDER = O1C0161_DIR / "O1C0161_FROZEN_SELECTOR_ORDER_20260722.txt"
FROZEN_SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
FROZEN_SELECTOR_CAPTURE = O1C0161_DIR / "O1C0161_FROZEN_SELECTOR_CAPTURE_20260722.json"
FROZEN_SELECTOR_CAPTURE_SHA256 = (
    "f77d855ed0093276ca2264035527ad1b0beeebf729ad61defa0143071fd00045"
)

EXECUTOR = HERE / "execute_o1c0165.py"
TEST_SOURCE = HERE / "test_o1c0165_resident.py"
TOY_SOURCE = HERE / "toy_explicit_mask_resident.py"
README = HERE / "README.md"
MAKEFILE = HERE / "Makefile"
PREFLIGHT_SOURCE = Path(__file__)

PREFIX = f"O1C0165_RESIDENT_M236_COMPOUNDING_{RUN_DATE}"
PREFLIGHT_RESULT = HERE / f"{PREFIX}_PREFLIGHT.json"
LIVE_RESULT = HERE / f"{PREFIX}_LIVE.jsonl"
COMMAND_LOG = HERE / f"{PREFIX}_COMMANDS.jsonl"
ACK_LOG = HERE / f"{PREFIX}_ACKS.jsonl"
STDERR_RESULT = HERE / f"{PREFIX}_STDERR.log"
CHECKPOINT_RESULT = HERE / f"{PREFIX}_CHECKPOINT.json"
FINAL_RESULT = HERE / f"{PREFIX}_RESULT.json"
PID_MANIFEST = HERE / f"{PREFIX}_PID.json"
PRIVATE_ORDER = HERE / f"{PREFIX}_PRIVATE_SELECTOR_ORDER.txt"
PRIVATE_METADATA = HERE / f"{PREFIX}_PRIVATE_SELECTOR_METADATA.json"
RUN_LOCK = HERE / f".{PREFIX}_RUNNING"

EXPECTED_PROJECTION_FINGERPRINTS = {
    "current_attic_ordinals_sha256": "0eb1bb8bf748e03616d12abd8c305f7dca7039229b1a8ff3609b49f9a4380717",
    "current_attic_full_keys_sha256": "e2466cc5291690125ff3ae8813aecbcf11a7a01ec25f3d651799b63c3bb60385",
    "target_clause_ordinals_sha256": "123f188ea1fc179ce0da9561ba3f7ca068d9627f1c93cef2eadbd53c296ab5b4",
    "target_clause_full_keys_sha256": "f050979d419a03aefe63dd28e8db7997911498911628cb0a7dc5c77da9902abe",
    "intersection_ordinals_sha256": "b70daa720f35a0c23fee359e4d061a25a6df90f6aa8a6b0f20bb423c3a6394fc",
    "intersection_full_keys_sha256": "c842a7c3201da91928ce3773c3307e790ebcd74df70b3d575de69b92b3ce9d35",
    "marginal_ordinals_sha256": "5c594d6900c9106377634de52da6bdba8d1f2b635e4ee3db36f0de305d99aa17",
    "marginal_full_keys_sha256": "1e4a559d6ec20f441233397cb790cb4b682410b57c9c237787dacfeb9e32c489",
    "combined_ordinals_sha256": "a2956bcc4e20c701b803a3c136335e960f1f18eb85fea51126d460728dfa7f22",
    "combined_full_keys_sha256": "277fb957942b80db31712fa9d1bb6e89d934c26c5a1f4b889a20fdbaa501fe8b",
}
PARENT_M238_PROJECTION_FINGERPRINTS = {
    "current_attic_ordinals_sha256": "7a841b744c3406d3c2174fe01481f6064b647e30d7257bf5e81dcedd0668e01e",
    "current_attic_full_keys_sha256": "4c22815082e5e42d9d12893312d81d6f503bad7cf94f0da49d332adbace294a0",
    "target_clause_ordinals_sha256": "4d8ac6145459a14d96f215fe091ee7a59de1459c899f75267457b6e2246e663c",
    "target_clause_full_keys_sha256": "c842a7c3201da91928ce3773c3307e790ebcd74df70b3d575de69b92b3ce9d35",
    "intersection_ordinals_sha256": "dfce937e9704f9065e9ad1a027165bd3ea56bb05765ef3ff3837f403634067aa",
    "intersection_full_keys_sha256": "4984a1440268823653ad2f51baca206dfaca542a2b917bb3c4930754ac2e3e23",
    "marginal_ordinals_sha256": "81fd55881e04d1d9858c7da1a13ab0c4557d6c0beaac6f02d2840b651b98fe11",
    "marginal_full_keys_sha256": "260f3b5514d1766cccab50a32a9d1d0f4c7ac6415914a59897d214adee962e69",
    "combined_ordinals_sha256": "5342f3a334fe919dd34ad4dc97f83f4c5b2d323207f3c61480390555dfd83e3e",
    "combined_full_keys_sha256": "e2466cc5291690125ff3ae8813aecbcf11a7a01ec25f3d651799b63c3bb60385",
}


class PreflightError(RuntimeError):
    """A sealed dependency, exact identity, or claim boundary differs."""


class ParentNotReady(PreflightError):
    """The conditional exact-M238 parent result does not exist yet."""


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def object_(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise PreflightError(f"{label} is not an object")
    return value


def artifact(path: Path) -> dict[str, object]:
    if not path.is_file() or path.is_symlink():
        raise PreflightError(f"sealed artifact differs: {path}")
    return {
        "path": str(path.relative_to(ROOT)),
        "bytes": path.stat().st_size,
        "sha256": sha256_path(path),
    }


def strict_json(path: Path, label: str) -> Mapping[str, Any]:
    try:
        payload = path.read_bytes()
        value = json.loads(payload)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise PreflightError(f"{label} is unavailable or invalid") from error
    return object_(value, label)


def strict_canonical_json(path: Path, label: str) -> Mapping[str, Any]:
    result = strict_json(path, label)
    if path.read_bytes() != canonical(result) + b"\n":
        raise PreflightError(f"{label} is not canonical JSON")
    return result


def strict_jsonl(
    path: Path, label: str, *, canonical_rows: bool
) -> tuple[list[Mapping[str, Any]], list[bytes]]:
    if not path.is_file() or path.is_symlink():
        raise PreflightError(f"{label} is absent or not a regular file")
    try:
        payload = path.read_bytes()
    except OSError as error:
        raise PreflightError(f"{label} is unavailable") from error
    if not payload or not payload.endswith(b"\n"):
        raise PreflightError(f"{label} is empty or has an incomplete final row")
    rows: list[Mapping[str, Any]] = []
    raw_rows = payload.splitlines(keepends=True)
    for index, raw in enumerate(raw_rows):
        try:
            value = object_(json.loads(raw), f"{label} row {index}")
        except (UnicodeError, json.JSONDecodeError) as error:
            raise PreflightError(f"{label} row {index} is invalid") from error
        if canonical_rows and raw != canonical(value) + b"\n":
            raise PreflightError(f"{label} row {index} is not canonical JSON")
        rows.append(value)
    return rows, raw_rows


def sealed_json(path: Path, expected_sha256: str, label: str) -> Mapping[str, Any]:
    if not path.is_file() or path.is_symlink() or sha256_path(path) != expected_sha256:
        raise PreflightError(f"{label} seal differs")
    return strict_json(path, label)


def bit(value: bytes, variable: int) -> bool:
    index = variable - 1
    return bool((value[index // 8] >> (index % 8)) & 1)


def clause_from_key(candidate_hex: str, mask_hex: str) -> tuple[int, ...]:
    key = bytes.fromhex(candidate_hex)
    mask = bytes.fromhex(mask_hex)
    if len(key) != 32 or len(mask) != 32:
        raise PreflightError("candidate or mask is not 256 bits")
    return tuple(
        -variable if bit(key, variable) else variable
        for variable in range(1, 257)
        if bit(mask, variable)
    )


def clause_sha256(candidate_hex: str, mask_hex: str) -> str:
    return sha256_bytes(canonical(list(clause_from_key(candidate_hex, mask_hex))))


def free_variables(value: Sequence[int]) -> tuple[int, ...]:
    fixed = {abs(literal) for literal in value}
    if len(fixed) != len(value):
        raise PreflightError("clause repeats a variable")
    return tuple(variable for variable in range(1, 257) if variable not in fixed)


def compile_clause(value: Sequence[int]) -> tuple[int, int]:
    fixed_mask = 0
    required = 0
    for literal in value:
        flag = 1 << (abs(literal) - 1)
        if fixed_mask & flag:
            raise PreflightError("clause repeats a variable")
        fixed_mask |= flag
        if literal < 0:
            required |= flag
    return fixed_mask, required


def falsifies(compiled: tuple[int, int], assignment: bytes) -> bool:
    fixed_mask, required = compiled
    return int.from_bytes(assignment, "little") & fixed_mask == required


def key_for_ordinal(anchor: bytes, coordinates: Sequence[int], ordinal: int) -> bytes:
    output = bytearray(anchor)
    for offset, variable in enumerate(coordinates):
        index = variable - 1
        if (ordinal >> offset) & 1:
            output[index // 8] |= 1 << (index % 8)
        else:
            output[index // 8] &= ~(1 << (index % 8))
    return bytes(output)


def member_fingerprints(members: set[int], keys: Sequence[str]) -> tuple[str, str]:
    ordered = sorted(members)
    return (
        sha256_bytes(canonical(ordered)),
        sha256_bytes(canonical(sorted(keys[index] for index in ordered))),
    )


def load_union_module() -> types.ModuleType:
    if (
        not O1C0160_GENERATOR.is_file()
        or O1C0160_GENERATOR.is_symlink()
        or sha256_path(O1C0160_GENERATOR) != O1C0160_GENERATOR_SHA256
    ):
        raise PreflightError("O1C-0160 generator seal differs")
    payload = O1C0160_GENERATOR.read_bytes()
    name = "_o1c0165_pinned_o1c0160_generator"
    module = types.ModuleType(name)
    module.__file__ = str(O1C0160_GENERATOR)
    module.__package__ = ""
    sys.modules[name] = module
    try:
        exec(compile(payload, str(O1C0160_GENERATOR), "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def current_attic_clauses() -> tuple[
    dict[str, tuple[int, ...]], Mapping[str, Any], types.ModuleType
]:
    capsule = sealed_json(O1C0160_CAPSULE, O1C0160_CAPSULE_SHA256, "O1C-0160 capsule")
    exact = object_(capsule.get("exact_union"), "O1C-0160 exact union")
    promotion = object_(capsule.get("promotion"), "O1C-0160 promotion")
    if (
        capsule.get("schema") != "o1-256-exact-m242-union-promotion-v1"
        or capsule.get("attempt_id") != "O1C-0160"
        or capsule.get("classification") != "PROVEN"
        or exact.get("combined_exact_union_keys") != 18_944
        or exact.get("enumerated_complete_keys") != 65_536
        or promotion.get("mask_hex") != EXACT_M242_MASK_HEX
        or promotion.get("clause_sha256") != EXACT_M242_CLAUSE_SHA256
    ):
        raise PreflightError("O1C-0160 exact Attic contract differs")
    module = load_union_module()
    try:
        prior, _, _ = module.load_current_attic()
        parent, _ = module.load_m242_clause()
    except module.VerificationError as error:
        raise PreflightError("O1C-0160 source reconstruction failed") from error
    base = {**prior, "O1C0158_M242": tuple(parent)}
    m240 = clause_from_key(CANDIDATE_HEX, O1C0161_M240_MASK_HEX)
    m238 = clause_from_key(CANDIDATE_HEX, PARENT_M238_MASK_HEX)
    current = {**base, "O1C0161_M240": m240, "O1C0162_M238": m238}
    if len(current) != 17 or len(set(current.values())) != 17:
        raise PreflightError("conditional post-O1C-0162 clause inventory differs")
    return current, capsule, module


def ordinal_cube(
    clause: Sequence[int], coordinates: Sequence[int], anchor: bytes
) -> tuple[int, int]:
    """Compile a 256-bit exact clause into its finite coordinate cube."""
    fixed, required = compile_clause(clause)
    coordinate_mask = 0
    ordinal_mask = 0
    ordinal_required = 0
    for offset, variable in enumerate(coordinates):
        flag = 1 << (variable - 1)
        coordinate_mask |= flag
        if fixed & flag:
            ordinal_mask |= 1 << offset
            if required & flag:
                ordinal_required |= 1 << offset
    outside = fixed & ~coordinate_mask
    if int.from_bytes(anchor, "little") & outside != required & outside:
        raise PreflightError("exact clause disagrees with the sealed Attic anchor")
    return ordinal_mask, ordinal_required


def mark_ordinal_cube(
    bitmap: bytearray, cube: tuple[int, int], coordinate_count: int
) -> None:
    """Mark every member using a Gray walk, changing one free bit per step."""
    fixed, required = cube
    free_offsets = [
        offset for offset in range(coordinate_count) if not (fixed >> offset) & 1
    ]
    ordinal = required
    bitmap[ordinal] = 1
    previous_gray = 0
    for index in range(1, 1 << len(free_offsets)):
        gray = index ^ (index >> 1)
        changed = gray ^ previous_gray
        changed_offset = (changed & -changed).bit_length() - 1
        ordinal ^= 1 << free_offsets[changed_offset]
        bitmap[ordinal] = 1
        previous_gray = gray


def bitmap_fingerprints(
    current: bytearray,
    target: bytearray,
    coordinates: Sequence[int],
    anchor: bytes,
) -> dict[str, str]:
    """Hash exact ordinal membership and lexically ordered full 256-bit keys."""
    labels = (
        "current_attic",
        "target_clause",
        "intersection",
        "marginal",
        "combined",
    )

    def member(label: str, ordinal: int) -> bool:
        in_current = bool(current[ordinal])
        in_target = bool(target[ordinal])
        if label == "current_attic":
            return in_current
        if label == "target_clause":
            return in_target
        if label == "intersection":
            return in_current and in_target
        if label == "marginal":
            return in_target and not in_current
        return in_current or in_target

    fingerprints: dict[str, str] = {}
    total = len(current)
    for label in labels:
        digest = hashlib.sha256()
        digest.update(b"[")
        first = True
        for ordinal in range(total):
            if member(label, ordinal):
                if not first:
                    digest.update(b",")
                digest.update(str(ordinal).encode("ascii"))
                first = False
        digest.update(b"]")
        fingerprints[f"{label}_ordinals_sha256"] = digest.hexdigest()

    digests = {label: hashlib.sha256() for label in labels}
    first_key = dict.fromkeys(labels, True)
    for digest in digests.values():
        digest.update(b"[")

    # Coordinate assignments are visited in full-key lexical order. Earlier
    # bytes dominate and, within a byte, its more-significant bit dominates.
    priority = sorted(
        range(len(coordinates)),
        key=lambda offset: (
            (coordinates[offset] - 1) // 8,
            -((coordinates[offset] - 1) % 8),
        ),
    )
    key = bytearray(anchor)
    for variable in coordinates:
        index = variable - 1
        key[index // 8] &= ~(1 << (index % 8))
    ordinal = 0
    previous_counter = 0
    for counter in range(total):
        if counter:
            changed = counter ^ previous_counter
            while changed:
                flag = changed & -changed
                counter_offset = flag.bit_length() - 1
                coordinate_offset = priority[len(coordinates) - 1 - counter_offset]
                variable = coordinates[coordinate_offset]
                index = variable - 1
                if (counter >> counter_offset) & 1:
                    key[index // 8] |= 1 << (index % 8)
                    ordinal |= 1 << coordinate_offset
                else:
                    key[index // 8] &= ~(1 << (index % 8))
                    ordinal &= ~(1 << coordinate_offset)
                changed ^= flag
        previous_counter = counter
        encoded_key = b'"' + key.hex().encode("ascii") + b'"'
        for label in labels:
            if member(label, ordinal):
                if not first_key[label]:
                    digests[label].update(b",")
                digests[label].update(encoded_key)
                first_key[label] = False
    for label, digest in digests.items():
        digest.update(b"]")
        fingerprints[f"{label}_full_keys_sha256"] = digest.hexdigest()
    return fingerprints


def exact_projection(core_mask_hex: str) -> dict[str, object]:
    try:
        core = controller.mask_bytes(core_mask_hex, "status20 core", nonempty=True)
        query = controller.mask_bytes(M236_MASK_HEX, "M236 query", nonempty=True)
    except controller.ControllerError as error:
        raise PreflightError("status20 core encoding differs") from error
    if not controller.mask_subset(core, query):
        raise PreflightError("status20 core is not a subset of the M236 query")
    current, _capsule, module = current_attic_clauses()
    current_coordinates = tuple(
        sorted(
            {
                variable
                for value in current.values()
                for variable in free_variables(value)
            }
        )
    )
    current_compiled = {
        label: compile_clause(value) for label, value in current.items()
    }
    core_clause = clause_from_key(CANDIDATE_HEX, core_mask_hex)
    core_compiled = compile_clause(core_clause)
    anchor = bytes.fromhex(module.ANCHOR_HEX)
    current_count = 0
    intersection_count = 0
    for ordinal in range(1 << len(current_coordinates)):
        key = key_for_ordinal(anchor, current_coordinates, ordinal)
        if any(falsifies(value, key) for value in current_compiled.values()):
            current_count += 1
            if falsifies(core_compiled, key):
                intersection_count += 1
    if current_count != 264_704:
        raise PreflightError("independently enumerated current Attic differs")
    width = controller.mask_width(core_mask_hex, "status20 core")
    coverage = 1 << (256 - width)
    result: dict[str, object] = {
        "core_mask_hex": core_mask_hex,
        "core_width": width,
        "direct_clause_sha256": sha256_bytes(canonical(list(core_clause))),
        "current_attic_keys": current_count,
        "projected_clause_keys": coverage,
        "intersection_keys": intersection_count,
        "marginal_new_keys": coverage - intersection_count,
        "projected_union_keys": current_count + coverage - intersection_count,
        "current_attic_assignments_enumerated": 1 << len(current_coordinates),
        "method": "closed-form exact clause cardinality plus complete current-Attic key enumeration",
    }
    if core_mask_hex != M236_MASK_HEX:
        return result

    coordinates = tuple(
        sorted(
            {
                variable
                for value in (*current.values(), core_clause)
                for variable in free_variables(value)
            }
        )
    )
    if coordinates != EXPECTED_COORDINATES:
        raise PreflightError("M236 combined coordinate universe differs")
    total = 1 << len(coordinates)
    current_bitmap = bytearray(total)
    for clause in current.values():
        mark_ordinal_cube(
            current_bitmap,
            ordinal_cube(clause, coordinates, anchor),
            len(coordinates),
        )
    target_bitmap = bytearray(total)
    mark_ordinal_cube(
        target_bitmap,
        ordinal_cube(core_clause, coordinates, anchor),
        len(coordinates),
    )
    current_keys = sum(current_bitmap)
    target_keys = sum(target_bitmap)
    intersection_keys = sum(
        bool(left and right)
        for left, right in zip(current_bitmap, target_bitmap, strict=True)
    )
    marginal_keys = target_keys - intersection_keys
    combined_keys = current_keys + marginal_keys
    counts = (
        current_keys,
        target_keys,
        intersection_keys,
        marginal_keys,
        combined_keys,
    )
    if counts != (264_704, 1_048_576, 262_144, 786_432, 1_051_136):
        raise PreflightError(f"independent M236 projection counts differ: {counts}")
    fingerprints = bitmap_fingerprints(
        current_bitmap, target_bitmap, coordinates, anchor
    )
    if fingerprints != EXPECTED_PROJECTION_FINGERPRINTS:
        raise PreflightError("independent M236 projection fingerprints differ")
    result.update(
        {
            "method": "complete finite-cube enumeration of all 2^22 combined assignments and every exact source clause",
            "combined_coordinate_universe": list(coordinates),
            "combined_assignments_enumerated": 1 << len(coordinates),
            "membership_fingerprints": fingerprints,
        }
    )
    return result


def initial_metadata() -> dict[str, object]:
    return {
        "schema": SELECTOR_SCHEMA,
        "generation": INITIAL_SELECTOR_GENERATION,
        "order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
    }


def validate_o1c0156_v2() -> dict[str, object]:
    expected = {
        "native_source_v2": (NATIVE_SOURCE, NATIVE_SOURCE_SHA256),
        "native_binary_v2": (NATIVE_BINARY, NATIVE_BINARY_SHA256),
        "controller_v2": (CONTROLLER_SOURCE, CONTROLLER_SOURCE_SHA256),
        "immutable_preflight_v2": (O1C0156_V2_PREFLIGHT, O1C0156_V2_PREFLIGHT_SHA256),
    }
    for name, (path, seal) in expected.items():
        if not path.is_file() or path.is_symlink() or sha256_path(path) != seal:
            raise PreflightError(f"immutable O1C-0156 V2 artifact differs: {name}")
    envelope = strict_json(O1C0156_V2_PREFLIGHT, "O1C-0156 V2 preflight")
    payload = object_(envelope.get("scientific_payload"), "O1C-0156 V2 payload")
    launch = object_(payload.get("launch_spec"), "O1C-0156 V2 launch")
    retry = object_(launch.get("same_pid_retry_contract"), "O1C-0156 V2 retry")
    if (
        envelope.get("decision") != "GO"
        or envelope.get("scientific_payload_sha256") != O1C0156_V2_PAYLOAD_SHA256
        or sha256_bytes(canonical(payload)) != O1C0156_V2_PAYLOAD_SHA256
        or retry.get("prior_status_must_equal") != 0
        or retry.get("active_generation_must_match_prior_attempt") is not True
        or retry.get("active_mask_must_match_prior_attempt") is not True
        or retry.get("exact_query_mask_must_match_prior_attempt") is not True
        or retry.get("intervening_status20_invalidates_retry") is not True
    ):
        raise PreflightError("O1C-0156 V2 retry contract differs")
    return {
        "preflight": artifact(O1C0156_V2_PREFLIGHT),
        "scientific_payload_sha256": O1C0156_V2_PAYLOAD_SHA256,
        "wire_command_schema": controller.COMMAND_SCHEMA,
        "wire_receipt_schema": controller.RECEIPT_SCHEMA,
        "immediate_prior_status0_retry_same_identity_required": True,
    }


def is_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def validate_artifact_record(raw: object, label: str) -> Path:
    record = object_(raw, label)
    relative = record.get("path")
    if not isinstance(relative, str):
        raise PreflightError(f"{label} path differs")
    path = ROOT / relative
    try:
        path.resolve().relative_to(ROOT.resolve())
    except ValueError as error:
        raise PreflightError(f"{label} escapes the repository root") from error
    if (
        not path.is_file()
        or path.is_symlink()
        or path.stat().st_size != record.get("bytes")
        or sha256_path(path) != record.get("sha256")
    ):
        raise PreflightError(f"{label} seal differs")
    return path


def parent_semantic_argv() -> list[str]:
    return [
        str(NATIVE_BINARY.relative_to(ROOT)),
        "--cnf",
        str(CNF.relative_to(ROOT)),
        "--candidate-hex",
        CANDIDATE_HEX,
        "--initial-mask-hex",
        O1C0161_M240_MASK_HEX,
        "--inject-proven-clause-sha256",
        O1C0161_M240_CLAUSE_SHA256,
        "--feed-order",
        str(FEED_ORDER.relative_to(ROOT)),
        "--live-order",
        str(O1C0162_PRIVATE_ORDER.relative_to(ROOT)),
        "--order-metadata",
        str(O1C0162_PRIVATE_METADATA.relative_to(ROOT)),
        "--conflict-limit",
        "4096",
        "--query-limit",
        "512",
        "--seed",
        "0",
    ]


def validate_parent_preflight() -> tuple[
    Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]
]:
    envelope = strict_canonical_json(O1C0162_PREFLIGHT, "O1C-0162 preflight")
    payload = object_(envelope.get("scientific_payload"), "O1C-0162 payload")
    query = object_(payload.get("query"), "O1C-0162 query")
    direct = object_(payload.get("direct_continuation"), "O1C-0162 continuation")
    projection = object_(
        direct.get("conditional_exact_M238_projection"),
        "O1C-0162 exact M238 projection",
    )
    parent = object_(direct.get("parent"), "O1C-0162 proven M240 parent")
    parent_result = object_(parent.get("result"), "O1C-0162 M240 parent result")
    selector = object_(payload.get("selector"), "O1C-0162 selector")
    initial_metadata_value = object_(
        selector.get("initial_metadata"), "O1C-0162 initial selector metadata"
    )
    launch = object_(payload.get("launch"), "O1C-0162 launch")
    unhashed_launch = dict(launch)
    launch_sha256 = unhashed_launch.pop("launch_spec_sha256", None)
    argv = launch.get("semantic_argv")
    payload_sha256 = sha256_bytes(canonical(payload))
    if (
        envelope.get("schema")
        != "o1c0162-resident-m238-compounding-preflight-envelope-v1"
        or envelope.get("attempt_id") != "O1C-0162"
        or envelope.get("decision") != "GO"
        or payload.get("schema") != "o1c0162-resident-m238-compounding-preflight-v1"
        or payload.get("attempt_id") != "O1C-0162"
        or payload.get("decision") != "GO"
        or envelope.get("scientific_payload_sha256") != payload_sha256
        or query.get("injected_exact_clause_mask_hex") != O1C0161_M240_MASK_HEX
        or query.get("injected_exact_clause_width") != 240
        or query.get("injected_exact_clause_sha256") != O1C0161_M240_CLAUSE_SHA256
        or query.get("attempted_drop_variables") != list(O1C0162_DROP_VARIABLES)
        or query.get("attempted_drop_mask_hex") != O1C0162_DROP_MASK_HEX
        or query.get("query_mask_hex") != PARENT_M238_MASK_HEX
        or query.get("query_width") != 238
        or query.get("query_clause_sha256") != PARENT_M238_CLAUSE_SHA256
        or query.get("conflict_limit_per_attempt") != 4096
        or query.get("maximum_attempts") != MAX_ATTEMPTS
        or selector.get("initial_order_sha256") != FROZEN_SELECTOR_ORDER_SHA256
        or initial_metadata_value != initial_metadata()
        or parent.get("proof_classification") != "PROVEN_EXACT_STATUS20_M240"
        or parent.get("terminal_status") != 20
        or parent.get("parent_mask_hex") != O1C0161_M240_MASK_HEX
        or parent.get("parent_clause_sha256") != O1C0161_M240_CLAUSE_SHA256
        or not is_sha256(parent_result.get("sha256"))
        or not isinstance(argv, list)
        or any(not isinstance(item, str) for item in argv)
        or argv != parent_semantic_argv()
        or sha256_bytes(canonical(unhashed_launch)) != launch_sha256
        or launch.get("scientific_wall_timeout_seconds") is not None
        or launch.get("controller_max_attempts") != MAX_ATTEMPTS
        or launch.get("native_query_limit") != 512
        or launch.get("one_native_pid") is not True
        or launch.get("one_cadical_instance") is not True
        or launch.get("same_query_every_attempt") != PARENT_M238_MASK_HEX
        or launch.get("same_attempted_drop_every_attempt") != O1C0162_DROP_MASK_HEX
        or launch.get("retry_requires_exact_prior_status0_receipt") is not True
    ):
        raise PreflightError("O1C-0162 sealed preflight contract differs")
    fingerprints = object_(
        projection.get("membership_fingerprints"),
        "O1C-0162 projection fingerprints",
    )
    if (
        projection.get("core_mask_hex") != PARENT_M238_MASK_HEX
        or projection.get("core_width") != 238
        or projection.get("direct_clause_sha256") != PARENT_M238_CLAUSE_SHA256
        or projection.get("current_attic_keys") != 68_096
        or projection.get("projected_clause_keys") != 262_144
        or projection.get("intersection_keys") != 65_536
        or projection.get("marginal_new_keys") != 196_608
        or projection.get("projected_union_keys") != 264_704
        or projection.get("combined_coordinate_universe")
        != list(PARENT_M238_COORDINATES)
        or projection.get("combined_assignments_enumerated") != 1_048_576
        or dict(fingerprints) != PARENT_M238_PROJECTION_FINGERPRINTS
    ):
        raise PreflightError("O1C-0162 exact M238 reconstruction differs")
    for group_name in ("implementation", "sealed_dependencies"):
        group = object_(payload.get(group_name), f"O1C-0162 {group_name}")
        if not group:
            raise PreflightError(f"O1C-0162 {group_name} is empty")
        for name, record in group.items():
            validate_artifact_record(record, f"O1C-0162 {group_name} {name}")
    return envelope, payload, projection


def validate_parent_evidence(
    result: Mapping[str, Any],
    attempts: Sequence[object],
    terminal: Mapping[str, Any],
    projection: Mapping[str, Any],
) -> None:
    artifacts = object_(result.get("artifacts"), "O1C-0162 result artifacts")
    evidence_paths = {
        "live_sha256": O1C0162_LIVE,
        "commands_sha256": O1C0162_COMMANDS,
        "acks_sha256": O1C0162_ACKS,
        "stderr_sha256": O1C0162_STDERR,
        "frozen_selector_source_sha256": FROZEN_SELECTOR_ORDER,
        "private_order_sha256": O1C0162_PRIVATE_ORDER,
        "private_metadata_sha256": O1C0162_PRIVATE_METADATA,
        "pid_manifest_sha256": O1C0162_PID_MANIFEST,
        "checkpoint_sha256": O1C0162_CHECKPOINT,
    }
    for name, path in evidence_paths.items():
        if (
            not path.is_file()
            or path.is_symlink()
            or not is_sha256(artifacts.get(name))
            or sha256_path(path) != artifacts.get(name)
        ):
            raise PreflightError(f"O1C-0162 result evidence differs: {name}")
    if O1C0162_STDERR.stat().st_size != 0:
        raise PreflightError("O1C-0162 parent stderr is not empty")
    if O1C0162_PRIVATE_ORDER.read_bytes() != FROZEN_SELECTOR_ORDER.read_bytes():
        raise PreflightError("O1C-0162 private selector copy differs")

    live, raw_live = strict_jsonl(O1C0162_LIVE, "O1C-0162 live", canonical_rows=False)
    commands, _raw_commands = strict_jsonl(
        O1C0162_COMMANDS, "O1C-0162 commands", canonical_rows=True
    )
    acks, _raw_acks = strict_jsonl(O1C0162_ACKS, "O1C-0162 ACKs", canonical_rows=True)
    attempt_count = len(attempts)
    if (
        len(live) != attempt_count + 2
        or len(commands) != attempt_count + 1
        or len(acks) != attempt_count
    ):
        raise PreflightError("O1C-0162 evidence row counts differ")
    header = live[0]
    receipts = live[1:-1]
    footer = live[-1]
    native_pid = header.get("native_pid")
    if (
        isinstance(native_pid, bool)
        or not isinstance(native_pid, int)
        or native_pid < 1
        or header.get("schema") != controller.HEADER_SCHEMA
        or header.get("candidate_hex") != CANDIDATE_HEX
        or header.get("initial_mask_hex") != O1C0161_M240_MASK_HEX
        or header.get("initial_width") != 240
        or header.get("active_generation") != 0
        or header.get("injected_clause_sha256") != O1C0161_M240_CLAUSE_SHA256
        or header.get("feed_order_sha256") != FEED_ORDER_SHA256
        or header.get("initial_selector_generation") != INITIAL_SELECTOR_GENERATION
        or header.get("initial_selector_order_sha256") != FROZEN_SELECTOR_ORDER_SHA256
        or header.get("conflict_limit_per_query") != 4096
        or header.get("query_limit") != 512
        or header.get("scientific_timeout") is not None
        or header.get("target_or_reveal_consumed") is not False
    ):
        raise PreflightError("O1C-0162 native header evidence differs")

    cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
    query_wall_microseconds = 0
    for index, (raw_attempt, receipt, command, ack) in enumerate(
        zip(attempts, receipts, commands[:-1], acks, strict=True)
    ):
        attempt = object_(raw_attempt, f"O1C-0162 result attempt {index}")
        expected_status = 20 if index == attempt_count - 1 else 0
        active_after = (
            PARENT_M238_MASK_HEX if expected_status == 20 else O1C0161_M240_MASK_HEX
        )
        if (
            command.get("schema") != controller.COMMAND_SCHEMA
            or command.get("command") != "query"
            or command.get("sequence") != index
            or command.get("previous_receipt_sequence")
            != (None if index == 0 else index - 1)
            or command.get("expected_active_generation") != 0
            or command.get("expected_active_mask_hex") != O1C0161_M240_MASK_HEX
            or command.get("expected_selector_generation")
            != INITIAL_SELECTOR_GENERATION + index
            or command.get("expected_selector_order_sha256")
            != FROZEN_SELECTOR_ORDER_SHA256
            or command.get("attempted_drop_mask_hex") != O1C0162_DROP_MASK_HEX
            or command.get("mask_attempt_ordinal") != index
            or command.get("retry_of_sequence") != (None if index == 0 else index - 1)
            or receipt.get("schema") != controller.RECEIPT_SCHEMA
            or receipt.get("native_pid") != native_pid
            or receipt.get("command_sequence") != index
            or receipt.get("command_id") != command.get("command_id")
            or receipt.get("attempted_drop_mask_hex") != O1C0162_DROP_MASK_HEX
            or receipt.get("query_mask_hex") != PARENT_M238_MASK_HEX
            or receipt.get("query_width") != 238
            or receipt.get("status") != expected_status
            or receipt.get("active_generation_before") != 0
            or receipt.get("active_generation_after")
            != (1 if expected_status == 20 else 0)
            or receipt.get("active_mask_before_hex") != O1C0161_M240_MASK_HEX
            or receipt.get("adopted_core") != (expected_status == 20)
            or receipt.get("result_core_mask_hex")
            != (PARENT_M238_MASK_HEX if expected_status == 20 else "00" * 32)
            or receipt.get("active_mask_after_hex") != active_after
            or attempt.get("attempt_index") != index
            or attempt.get("native_pid") != native_pid
            or attempt.get("same_native_pid") is not True
            or attempt.get("status") != expected_status
            or attempt.get("query_mask_hex") != PARENT_M238_MASK_HEX
            or attempt.get("query_width") != 238
            or attempt.get("attempted_drop_mask_hex") != O1C0162_DROP_MASK_HEX
            or attempt.get("mask_attempt_ordinal") != index
            or attempt.get("retry_of_sequence") != (None if index == 0 else index - 1)
            or attempt.get("receipt_sha256") != sha256_bytes(raw_live[index + 1])
            or attempt.get("selector_ACK") != ack
            or ack.get("schema") != "o1c0162-resident-m238-selector-ack-v1"
            or ack.get("receipt_sequence") != index
            or ack.get("selector_generation") != INITIAL_SELECTOR_GENERATION + index + 1
            or ack.get("selector_order_sha256") != FROZEN_SELECTOR_ORDER_SHA256
            or ack.get("receipt_fsynced_before_ingest") is not True
            or ack.get("metadata_fsynced_before_ACK") is not True
            or ack.get("ACK_fsynced_before_next_command") is not True
        ):
            raise PreflightError(f"O1C-0162 attempt evidence differs at {index}")
        for stem in cumulative:
            delta = receipt.get(f"delta_{stem}")
            total = receipt.get(f"cumulative_{stem}")
            if (
                isinstance(delta, bool)
                or not isinstance(delta, int)
                or delta < 0
                or isinstance(total, bool)
                or not isinstance(total, int)
                or total != cumulative[stem] + delta
                or attempt.get(f"delta_{stem}") != delta
                or attempt.get(f"cumulative_{stem}") != total
            ):
                raise PreflightError(f"O1C-0162 cumulative {stem} differs at {index}")
            cumulative[stem] = total
        native_wall = receipt.get("wall_microseconds")
        if (
            isinstance(native_wall, bool)
            or not isinstance(native_wall, int)
            or native_wall < 0
            or attempt.get("native_query_wall_microseconds") != native_wall
        ):
            raise PreflightError(f"O1C-0162 native query wall differs at {index}")
        query_wall_microseconds += native_wall

    stop = commands[-1]
    if (
        stop.get("schema") != controller.COMMAND_SCHEMA
        or stop.get("command") != "stop"
        or stop.get("sequence") != attempt_count
        or stop.get("reason") != "status20_exact_M238_or_stronger_core"
        or footer.get("schema") != controller.FOOTER_SCHEMA
        or footer.get("native_pid") != native_pid
        or footer.get("explicit_terminal") is not True
        or footer.get("terminal_reason") != "controller_stop"
        or footer.get("terminal_detail") != stop.get("reason")
        or footer.get("append_only") is not True
        or footer.get("query_count") != attempt_count
        or footer.get("next_sequence") != attempt_count + 1
        or footer.get("final_active_mask_hex") != PARENT_M238_MASK_HEX
        or footer.get("final_width") != 238
        or footer.get("active_generation") != 1
        or footer.get("injected_clause_sha256") != O1C0161_M240_CLAUSE_SHA256
        or footer.get("total_conflicts") != cumulative["conflicts"]
        or footer.get("total_decisions") != cumulative["decisions"]
        or footer.get("total_propagations") != cumulative["propagations"]
        or result.get("native_footer") != footer
    ):
        raise PreflightError("O1C-0162 terminal footer evidence differs")

    checkpoint = strict_canonical_json(O1C0162_CHECKPOINT, "O1C-0162 checkpoint")
    pid_manifest = strict_canonical_json(O1C0162_PID_MANIFEST, "O1C-0162 PID manifest")
    metadata = strict_canonical_json(
        O1C0162_PRIVATE_METADATA, "O1C-0162 selector metadata"
    )
    result_cumulative = object_(result.get("cumulative"), "O1C-0162 cumulative")
    resident = object_(result.get("resident_contract"), "O1C-0162 resident")
    selector_contract = object_(
        result.get("selector_contract"), "O1C-0162 selector contract"
    )
    if (
        checkpoint.get("schema") != "o1c0162-resident-m238-checkpoint-v1"
        or checkpoint.get("stage") != "complete"
        or checkpoint.get("native_pid") != native_pid
        or checkpoint.get("attempt_count") != attempt_count
        or checkpoint.get("attempts") != list(attempts)
        or checkpoint.get("terminal") != terminal
        or checkpoint.get("active_generation") != 1
        or checkpoint.get("active_mask_hex") != PARENT_M238_MASK_HEX
        or checkpoint.get("selector_generation")
        != INITIAL_SELECTOR_GENERATION + attempt_count
        or checkpoint.get("scientific_wall_timeout_seconds") is not None
        or pid_manifest.get("schema") != "o1c0162-resident-m238-pid-manifest-v1"
        or pid_manifest.get("native_pid") != native_pid
        or pid_manifest.get("single_native_pid") is not True
        or pid_manifest.get("one_cadical_instance") is not True
        or pid_manifest.get("scientific_wall_timeout_seconds") is not None
        or pid_manifest.get("semantic_argv") != resident.get("semantic_argv")
        or metadata.get("schema") != SELECTOR_SCHEMA
        or metadata.get("generation") != INITIAL_SELECTOR_GENERATION + attempt_count
        or metadata.get("order_sha256") != FROZEN_SELECTOR_ORDER_SHA256
        or terminal.get("exact_projection") != projection
        or result_cumulative.get("conflicts") != cumulative["conflicts"]
        or result_cumulative.get("decisions") != cumulative["decisions"]
        or result_cumulative.get("propagations") != cumulative["propagations"]
        or result_cumulative.get("native_query_wall_microseconds")
        != query_wall_microseconds
        or selector_contract.get("source_sha256") != FROZEN_SELECTOR_ORDER_SHA256
        or selector_contract.get("initial_generation") != INITIAL_SELECTOR_GENERATION
        or selector_contract.get("mutable_research_selector_read_at_execution")
        is not False
    ):
        raise PreflightError("O1C-0162 reconstructed terminal evidence differs")


def validate_parent_result() -> dict[str, object]:
    if not O1C0162_RESULT.exists():
        raise ParentNotReady(
            "O1C-0162 exact-M238 result is still absent; O1C-0165 remains unsealed"
        )
    if O1C0162_RUN_LOCK.exists() or O1C0162_RUN_LOCK.is_symlink():
        raise ParentNotReady(
            "O1C-0162 still owns its running lock; O1C-0165 remains unsealed"
        )
    if not O1C0162_RESULT.is_file() or O1C0162_RESULT.is_symlink():
        raise PreflightError("O1C-0162 parent result is not a regular file")
    preflight, payload, sealed_projection = validate_parent_preflight()
    direct = object_(payload.get("direct_continuation"), "O1C-0162 continuation")
    sealed_parent = object_(direct.get("parent"), "O1C-0162 sealed M240 parent")
    sealed_parent_result = object_(
        sealed_parent.get("result"), "O1C-0162 sealed M240 parent result"
    )
    result = strict_canonical_json(O1C0162_RESULT, "O1C-0162 result")
    terminal = object_(result.get("terminal_outcome"), "O1C-0162 terminal")
    projection = object_(terminal.get("exact_projection"), "O1C-0162 projection")
    resident = object_(result.get("resident_contract"), "O1C-0162 resident")
    artifacts = object_(result.get("artifacts"), "O1C-0162 result artifacts")
    parent = object_(result.get("parent_exact_clause"), "O1C-0162 injected parent")
    claims = object_(result.get("claim_boundary"), "O1C-0162 claims")
    attempts = result.get("attempts")
    attempt_count = terminal.get("attempt_count")
    if (
        isinstance(attempt_count, bool)
        or not isinstance(attempt_count, int)
        or attempt_count < 1
        or attempt_count > MAX_ATTEMPTS
    ):
        raise PreflightError("O1C-0162 parent attempt count differs")
    expected_classification = (
        "DIRECT_EXACT_M238_OR_STRONGER_FIRST_ATTEMPT"
        if attempt_count == 1
        else "RESIDENT_EXACT_M238_OR_STRONGER_AFTER_STATUS0_RETRIES"
    )
    if (
        result.get("schema") != "o1c0162-resident-m238-compounding-result-v1"
        or result.get("attempt_id") != "O1C-0162"
        or result.get("classification") != expected_classification
        or result.get("status") != 20
        or not isinstance(attempts, list)
        or attempt_count != len(attempts)
        or terminal.get("classification") != expected_classification
        or terminal.get("status") != 20
        or terminal.get("attempt_index") != attempt_count - 1
        or terminal.get("result_core_mask_hex") != PARENT_M238_MASK_HEX
        or terminal.get("result_core_width") != 238
        or projection != sealed_projection
        or parent.get("source_attempt_id") != "O1C-0161"
        or not is_sha256(parent.get("source_result_sha256"))
        or parent.get("source_result_sha256") != sealed_parent_result.get("sha256")
        or parent.get("proof_classification") != "PROVEN_EXACT_STATUS20_M240"
        or parent.get("parent_mask_hex") != O1C0161_M240_MASK_HEX
        or parent.get("parent_width") != 240
        or parent.get("parent_clause_sha256") != O1C0161_M240_CLAUSE_SHA256
        or parent.get("injected_before_queries") is not True
        or resident.get("native_pid_count") != 1
        or resident.get("same_solver_instance") is not True
        or resident.get("one_cadical_instance") is not True
        or resident.get("same_M238_query_every_attempt") is not True
        or resident.get("attempted_drop_variables") != list(O1C0162_DROP_VARIABLES)
        or resident.get("maximum_attempts") != MAX_ATTEMPTS
        or resident.get("conflict_limit_per_attempt") != 4096
        or resident.get("scientific_wall_timeout_seconds") is not None
        or artifacts.get("preflight_scientific_payload_sha256")
        != preflight.get("scientific_payload_sha256")
        or claims.get("new_exact_gain_claimed") is not True
        or claims.get("key_recovery_claimed") is not False
        or claims.get("target_or_reveal_consumed") is not False
    ):
        raise PreflightError("O1C-0162 result is not the required PROVEN exact M238")
    validate_parent_evidence(result, attempts, terminal, projection)
    return {
        "result": artifact(O1C0162_RESULT),
        "preflight": artifact(O1C0162_PREFLIGHT),
        "proof_classification": "PROVEN_EXACT_STATUS20_M238",
        "classification": result.get("classification"),
        "attempt_count": attempt_count,
        "terminal_status": 20,
        "parent_mask_hex": PARENT_M238_MASK_HEX,
        "parent_clause_sha256": PARENT_M238_CLAUSE_SHA256,
        "evidence_reconstruction": "PASS",
    }


def validate_selection() -> dict[str, object]:
    milestone = sealed_json(Q062_MILESTONE, Q062_MILESTONE_SHA256, "O1C-0155 Q062")
    last = object_(milestone.get("last_query"), "O1C-0155 Q062 last query")
    if (
        milestone.get("attempt_id") != "O1C-0155"
        or milestone.get("milestone_query_ordinal") != 62
        or milestone.get("native_pid_alive_at_snapshot") is not True
        or last.get("status") != 0
        or last.get("query_mask_hex") != O1C0161_M240_MASK_HEX
        or last.get("query_width") != 240
        or last.get("attempted_drop_mask_hex") != Q062_ATTEMPTED_DROP_MASK_HEX
        or last.get("delta_conflicts") != 4097
    ):
        raise PreflightError("O1C-0155 Q062 selection breadcrumb differs")
    capture = sealed_json(
        FROZEN_SELECTOR_CAPTURE,
        FROZEN_SELECTOR_CAPTURE_SHA256,
        "O1C-0161 selector capture",
    )
    frozen = object_(capture.get("frozen_order"), "frozen selector order")
    breadcrumb = object_(capture.get("selection_breadcrumb"), "selector breadcrumb")
    selection = object_(capture.get("o1c0161_selection"), "O1C-0161 selection")
    raw_order = FROZEN_SELECTOR_ORDER.read_bytes()
    try:
        order = [int(value) for value in raw_order.decode("ascii").splitlines()]
    except (UnicodeError, ValueError) as error:
        raise PreflightError("frozen selector order encoding differs") from error
    if (
        sha256_bytes(raw_order) != FROZEN_SELECTOR_ORDER_SHA256
        or len(raw_order) != 916
        or len(order) != 256
        or set(order) != set(range(1, 257))
        or frozen.get("generation") != INITIAL_SELECTOR_GENERATION
        or frozen.get("sha256") != FROZEN_SELECTOR_ORDER_SHA256
        or breadcrumb.get("milestone_sha256") != Q062_MILESTONE_SHA256
        or breadcrumb.get("query_ordinal") != 62
        or breadcrumb.get("status") != 0
        or breadcrumb.get("query_mask_hex") != O1C0161_M240_MASK_HEX
        or breadcrumb.get("query_width") != 240
        or breadcrumb.get("attempted_drop_variables") != [9, 10, 225, 246]
        or breadcrumb.get("attempted_drop_mask_hex") != Q062_ATTEMPTED_DROP_MASK_HEX
        or breadcrumb.get("rank_in_frozen_order_at_capture")
        != {"9": 1, "10": 2, "225": 3, "246": 5}
        or selection.get("injected_parent_mask_hex") != EXACT_M242_MASK_HEX
        or selection.get("drop_variables") != [225, 246]
        or selection.get("drop_mask_hex") != O1C0161_DROP_MASK_HEX
        or selection.get("target_mask_hex") != O1C0161_M240_MASK_HEX
        or selection.get("rank_in_frozen_order") != {"225": 3, "246": 5}
        or order[:8] != [9, 10, 225, 251, 246, 252, 25, 235]
        or any(variable not in PARENT_M238_FREE for variable in order[:6])
        or tuple(order[6:8]) != DROP_VARIABLES
        or capture.get("mutable_source_required_at_execution") is not False
    ):
        raise PreflightError("immutable selector freeze differs")
    return {
        "capture": artifact(FROZEN_SELECTOR_CAPTURE),
        "frozen_order": artifact(FROZEN_SELECTOR_ORDER),
        "source_generation_at_capture": INITIAL_SELECTOR_GENERATION,
        "order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
        "order_head32": order[:32],
        "selected_variables": list(DROP_VARIABLES),
        "selected_ranks": {"25": 7, "235": 8},
        "selection_rule": "first two frozen-order coordinates not already free in proven M238",
        "q062_breadcrumb": artifact(Q062_MILESTONE),
        "mutable_live_selector_read_at_execution": False,
    }


def validate_static_inputs() -> dict[str, object]:
    for path, seal, label in (
        (CNF, CNF_SHA256, "CNF"),
        (FEED_ORDER, FEED_ORDER_SHA256, "feed order"),
        (O1C0160_CAPSULE, O1C0160_CAPSULE_SHA256, "O1C-0160 capsule"),
        (O1C0160_GENERATOR, O1C0160_GENERATOR_SHA256, "O1C-0160 generator"),
    ):
        if not path.is_file() or path.is_symlink() or sha256_path(path) != seal:
            raise PreflightError(f"sealed {label} differs")
    try:
        drop = controller.mask_from_variables(DROP_VARIABLES)
        target_mask = controller.mask_difference(
            bytes.fromhex(PARENT_M238_MASK_HEX), bytes.fromhex(DROP_MASK_HEX)
        ).hex()
    except controller.ControllerError as error:
        raise PreflightError("M238-minus-{25,235} mask construction failed") from error
    if (
        drop != DROP_MASK_HEX
        or target_mask != M236_MASK_HEX
        or controller.mask_width(PARENT_M238_MASK_HEX, "M238") != 238
        or controller.mask_width(M236_MASK_HEX, "M236") != 236
        or clause_sha256(CANDIDATE_HEX, PARENT_M238_MASK_HEX)
        != PARENT_M238_CLAUSE_SHA256
        or clause_sha256(CANDIDATE_HEX, M236_MASK_HEX) != M236_CLAUSE_SHA256
        or free_variables(clause_from_key(CANDIDATE_HEX, M236_MASK_HEX)) != M236_FREE
    ):
        raise PreflightError("sealed M238-minus-{25,235}=M236 identity differs")
    projection = exact_projection(M236_MASK_HEX)
    expected = (264_704, 1_048_576, 262_144, 786_432, 1_051_136, 4_194_304)
    actual = (
        projection.get("current_attic_keys"),
        projection.get("projected_clause_keys"),
        projection.get("intersection_keys"),
        projection.get("marginal_new_keys"),
        projection.get("projected_union_keys"),
        projection.get("combined_assignments_enumerated"),
    )
    if actual != expected:
        raise PreflightError(f"independent expected M236 projection differs: {actual}")
    return {
        "current_exact_attic": artifact(O1C0160_CAPSULE),
        "conditional_parent_clause_mask_hex": PARENT_M238_MASK_HEX,
        "conditional_current_exact_attic_keys": 264_704,
        "selection": validate_selection(),
        "conditional_exact_M236_projection": projection,
    }


def validate_inputs(parent: Mapping[str, object]) -> dict[str, object]:
    result = validate_static_inputs()
    result["parent"] = dict(parent)
    return result


def semantic_argv() -> list[str]:
    return [
        str(NATIVE_BINARY.relative_to(ROOT)),
        "--cnf",
        str(CNF.relative_to(ROOT)),
        "--candidate-hex",
        CANDIDATE_HEX,
        "--initial-mask-hex",
        PARENT_M238_MASK_HEX,
        "--inject-proven-clause-sha256",
        PARENT_M238_CLAUSE_SHA256,
        "--feed-order",
        str(FEED_ORDER.relative_to(ROOT)),
        "--live-order",
        str(PRIVATE_ORDER.relative_to(ROOT)),
        "--order-metadata",
        str(PRIVATE_METADATA.relative_to(ROOT)),
        "--conflict-limit",
        "4096",
        "--query-limit",
        "512",
        "--seed",
        "0",
    ]


def build_payload() -> dict[str, object]:
    parent = validate_parent_result()
    resident_v2 = validate_o1c0156_v2()
    inputs = validate_inputs(parent)
    implementation_paths = {
        "executor": EXECUTOR,
        "preflight_source": PREFLIGHT_SOURCE,
        "tests": TEST_SOURCE,
        "protocol_only_toy": TOY_SOURCE,
        "readme": README,
        "makefile": MAKEFILE,
    }
    dependencies = {
        "o1c0156_native_source": NATIVE_SOURCE,
        "o1c0156_native_binary": NATIVE_BINARY,
        "o1c0156_controller": CONTROLLER_SOURCE,
        "o1c0156_v2_preflight": O1C0156_V2_PREFLIGHT,
        "o1c0132_embedded_native_source": EMBEDDED_NATIVE_SOURCE,
        "o1c0162_parent_result": O1C0162_RESULT,
        "o1c0162_parent_preflight": O1C0162_PREFLIGHT,
        "o1c0162_parent_live": O1C0162_LIVE,
        "o1c0162_parent_commands": O1C0162_COMMANDS,
        "o1c0162_parent_acks": O1C0162_ACKS,
        "o1c0162_parent_stderr": O1C0162_STDERR,
        "o1c0162_parent_checkpoint": O1C0162_CHECKPOINT,
        "o1c0162_parent_pid_manifest": O1C0162_PID_MANIFEST,
        "o1c0162_parent_private_order": O1C0162_PRIVATE_ORDER,
        "o1c0162_parent_private_metadata": O1C0162_PRIVATE_METADATA,
        "o1c0160_attic_capsule": O1C0160_CAPSULE,
        "o1c0160_attic_generator": O1C0160_GENERATOR,
        "o1c0155_q062_milestone": Q062_MILESTONE,
        "frozen_selector_capture": FROZEN_SELECTOR_CAPTURE,
        "frozen_selector_order": FROZEN_SELECTOR_ORDER,
        "natural_feed_order": FEED_ORDER,
        "full_round_cnf": CNF,
        "public_target_publication": PUBLIC_TARGET_SOURCE,
        "independent_chacha20": CHACHA_SOURCE,
    }
    outputs = {
        "live_append_only": LIVE_RESULT,
        "commands_append_only": COMMAND_LOG,
        "acks_append_only": ACK_LOG,
        "stderr_append_only": STDERR_RESULT,
        "checkpoint_atomic": CHECKPOINT_RESULT,
        "result_atomic": FINAL_RESULT,
        "pid_manifest": PID_MANIFEST,
        "private_selector_order_runtime_copy": PRIVATE_ORDER,
        "private_selector_metadata_runtime": PRIVATE_METADATA,
        "run_lock": RUN_LOCK,
    }
    metadata_bytes = canonical(initial_metadata()) + b"\n"
    launch: dict[str, object] = {
        "working_directory": str(ROOT),
        "semantic_argv": semantic_argv(),
        "scientific_wall_timeout_seconds": None,
        "controller_max_attempts": MAX_ATTEMPTS,
        "native_query_limit": 512,
        "one_native_pid": True,
        "one_cadical_instance": True,
        "surviving_learned_clause_DB_and_heuristics_retained_between_attempts": True,
        "same_query_every_attempt": M236_MASK_HEX,
        "same_attempted_drop_every_attempt": DROP_MASK_HEX,
        "retry_requires_exact_prior_status0_receipt": True,
        "attempt0_role": "internal cold M236 receipt in the eventual resident process",
        "outputs": {
            name: str(path.relative_to(ROOT)) for name, path in outputs.items()
        },
        "overwrite_policy": "O_EXCL refusal for every first-owned output",
    }
    launch["launch_spec_sha256"] = sha256_bytes(canonical(launch))
    return {
        "schema": "o1c0165-resident-m236-compounding-preflight-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": "GO_RESIDENT_SAME_M236_PROOF_STATE_COMPOUNDING",
        "formula": {
            "identity": "immutable A518B K4,4 Full-Round eight-block CNF",
            "path": str(CNF.relative_to(ROOT)),
            "sha256": CNF_SHA256,
            "candidate_hex": CANDIDATE_HEX,
            "seed": 0,
        },
        "query": {
            "injected_exact_clause_mask_hex": PARENT_M238_MASK_HEX,
            "injected_exact_clause_width": 238,
            "injected_exact_clause_sha256": PARENT_M238_CLAUSE_SHA256,
            "attempted_drop_variables": list(DROP_VARIABLES),
            "attempted_drop_mask_hex": DROP_MASK_HEX,
            "query_mask_hex": M236_MASK_HEX,
            "query_width": 236,
            "query_clause_sha256": M236_CLAUSE_SHA256,
            "conflict_limit_per_attempt": 4096,
            "maximum_attempts": MAX_ATTEMPTS,
            "seed": 0,
        },
        "direct_continuation": inputs,
        "resident_dependency": resident_v2,
        "selector": {
            "frozen_source": str(FROZEN_SELECTOR_ORDER.relative_to(ROOT)),
            "frozen_capture": str(FROZEN_SELECTOR_CAPTURE.relative_to(ROOT)),
            "initial_order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
            "initial_metadata": initial_metadata(),
            "initial_metadata_sha256": sha256_bytes(metadata_bytes),
            "mutable_live_selector_read_at_execution": False,
            "receipt_fsync_before_ingest": True,
            "metadata_generation_advances_after_every_ingested_receipt": True,
            "ACK_fsync_before_next_command": True,
            "order_change_required_for_ACK": False,
        },
        "implementation": {
            name: artifact(path) for name, path in implementation_paths.items()
        },
        "sealed_dependencies": {
            name: artifact(path) for name, path in dependencies.items()
        },
        "launch": launch,
        "telemetry_contract": {
            "per_attempt": [
                "delta_conflicts",
                "delta_decisions",
                "delta_propagations",
                "cumulative_conflicts",
                "cumulative_decisions",
                "cumulative_propagations",
                "native_query_wall_microseconds",
                "query_roundtrip_wall_microseconds",
                "post_receipt_control_wall_microseconds",
                "rss_bytes_after_receipt",
                "controller_observed_peak_rss_bytes",
                "conditional_normalization",
            ],
            "separate_load_query_control_wall": True,
            "bounded_normalizer_slots": controller.CONTEXT_SLOT_COUNT,
            "event_history_inside_normalizer": 0,
        },
        "terminal_contract": {
            "status20_attempt0": "direct exact M236-or-stronger, project against the reconstructed 264,704-key conditional Attic, ACK then graceful stop",
            "status20_after_status0": "resident same-query compounding, exact projection, ACK then graceful stop",
            "status10": "ACK, independent public eight-block ChaCha20 recomputation, graceful stop only on PASS",
            "status0_before_128": "ACK then immediate identical same-mask retry in same PID",
            "status0_at_128": "ACK then graceful controller stop",
        },
        "claim_boundary": {
            "scientific_native_solver_calls": 0,
            "full_round_calls": 0,
            "target_or_reveal_reads": 0,
            "new_exact_gain_claimed": False,
            "key_recovery_claimed": False,
            "cross_query_transfer_claimed": False,
            "only_hypothesis_under_test": "same-M236 resident surviving-proof-state compounding after internal attempt0",
        },
    }


def build_preflight() -> dict[str, object]:
    payload = build_payload()
    return {
        "schema": "o1c0165-resident-m236-compounding-preflight-envelope-v1",
        "attempt_id": ATTEMPT_ID,
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "decision": payload["decision"],
        "classification": payload["classification"],
        "scientific_payload_sha256": sha256_bytes(canonical(payload)),
        "scientific_payload": payload,
    }


def conditional_readiness() -> dict[str, object]:
    """Validate zero-science preparation while keeping an absent parent fail-closed."""
    try:
        envelope = build_preflight()
    except ParentNotReady as error:
        resident = validate_o1c0156_v2()
        static = validate_static_inputs()
        return {
            "schema": "o1c0165-resident-m236-conditional-readiness-v1",
            "attempt_id": ATTEMPT_ID,
            "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "decision": "WAITING_FOR_PROVEN_M238_PARENT",
            "classification": "CONDITIONAL_UNSEALED_NO_LAUNCH",
            "launchable": False,
            "reason": str(error),
            "required_parent_result": str(O1C0162_RESULT.relative_to(ROOT)),
            "required_parent_mask_hex": PARENT_M238_MASK_HEX,
            "required_parent_clause_sha256": PARENT_M238_CLAUSE_SHA256,
            "target_mask_hex": M236_MASK_HEX,
            "target_clause_sha256": M236_CLAUSE_SHA256,
            "zero_science_static_validation": "PASS",
            "resident_dependency": resident,
            "conditional_inputs": static,
            "scientific_native_solver_calls": 0,
            "full_round_calls": 0,
        }
    return {
        "schema": "o1c0165-resident-m236-conditional-readiness-v1",
        "attempt_id": ATTEMPT_ID,
        "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "decision": "READY_TO_SEAL",
        "classification": "PROVEN_M238_PARENT_VALIDATED_NO_LAUNCH",
        "launchable": False,
        "scientific_payload_sha256": envelope["scientific_payload_sha256"],
        "parent_result": artifact(O1C0162_RESULT),
        "next_action": "run --write-preflight explicitly; this validation never launches",
        "scientific_native_solver_calls": 0,
        "full_round_calls": 0,
    }


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_create(path: Path, payload: bytes, mode: int = 0o444) -> None:
    if path.parent.resolve() != HERE:
        raise PreflightError("preflight output escaped its owned directory")
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        fsync_directory(path.parent)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate-only", action="store_true")
    mode.add_argument("--write-preflight", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    if arguments.write_preflight:
        try:
            result = build_preflight()
        except ParentNotReady as error:
            refusal = {
                "schema": "o1c0165-resident-m236-preflight-refusal-v1",
                "attempt_id": ATTEMPT_ID,
                "decision": "REFUSE_UNPROVEN_PARENT",
                "preflight_created": False,
                "native_process_started": False,
                "reason": str(error),
            }
            print(json.dumps(refusal, sort_keys=True, separators=(",", ":")))
            return 2
        atomic_create(PREFLIGHT_RESULT, canonical(result) + b"\n")
    else:
        result = conditional_readiness()
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
