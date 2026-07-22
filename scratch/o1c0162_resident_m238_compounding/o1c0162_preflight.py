#!/usr/bin/env python3
"""Seal conditional O1C-0162 same-M238 resident compounding without running it."""

from __future__ import annotations

import argparse
import hashlib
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
if str(O1C0156) not in sys.path:
    sys.path.insert(0, str(O1C0156))

import explicit_mask_controller_v2 as controller  # noqa: E402  # pyright: ignore[reportMissingImports]


ATTEMPT_ID = "O1C-0162"
RUN_DATE = "20260722"
MAX_ATTEMPTS = 128
INITIAL_SELECTOR_GENERATION = 1698
SELECTOR_SCHEMA = "o1-256-living-core-selector-order-v1"

CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
EXACT_M242_MASK_HEX = "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
EXACT_M242_CLAUSE_SHA256 = (
    "5a7566818d50b77a20880eaf0074168c9c86cfa40b02b6f62aefaab78c85e71f"
)
PARENT_M240_MASK_HEX = (
    "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"
)
PARENT_M240_CLAUSE_SHA256 = (
    "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558"
)
PARENT_M240_FREE = (*range(1, 11), 34, 110, 225, 244, 246, 256)
O1C0161_DROP_MASK_HEX = (
    "0000000000000000000000000000000000000000000000000000000001002000"
)
DROP_VARIABLES = (251, 252)
DROP_MASK_HEX = "000000000000000000000000000000000000000000000000000000000000000c"
M238_MASK_HEX = "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd773"
M238_CLAUSE_SHA256 = "75f3e342d9055f63fb961d351185b678fb2337e7bde8f3ad0e4cb1054517fda0"
M238_FREE = (*range(1, 11), 34, 110, 225, 244, 246, 251, 252, 256)
EXPECTED_COORDINATES = (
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

CNF = ROOT / "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
FEED_ORDER = ROOT / "scratch/o1c0127_dual_order_width246/feed_order_natural.txt"
FEED_ORDER_SHA256 = "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"

NATIVE_SOURCE = O1C0156 / "explicit_mask_resident_v2.cpp"
NATIVE_BINARY = O1C0156 / "explicit-mask-resident-v2"
CONTROLLER_SOURCE = O1C0156 / "explicit_mask_controller_v2.py"
O1C0156_V2_PREFLIGHT = O1C0156 / "O1C0156_EXPLICIT_MASK_PREFLIGHT_V2.json"
NATIVE_SOURCE_SHA256 = (
    "8d3ae527a43c61a02e8e096048528022acb5d40b9307148ba588447b3d2d8281"
)
NATIVE_BINARY_SHA256 = (
    "4748f08a1c90140f252b25b509a38ef95ce99afea1cec785b75a0176b16e7fb9"
)
CONTROLLER_SOURCE_SHA256 = (
    "a4627ce7a6ef785a3d1b3df30a5cb62bf90b2bcf5287b6a7c86ff2d9d0c880a9"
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
PUBLIC_VIEW_SOURCE = ROOT / "scratch/full256_k44_assumption_core_screen.py"
CHACHA_SOURCE = ROOT / "src/o1_crypto_lab/chacha_trace.py"

O1C0161_DIR = ROOT / "scratch/o1c0161_resident_m240_compounding"
O1C0161_RESULT = O1C0161_DIR / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_RESULT.json"
O1C0161_PREFLIGHT = (
    O1C0161_DIR / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_PREFLIGHT.json"
)
O1C0161_PREFLIGHT_SHA256 = (
    "0abb1e7162d7a6544d768d0cca1612e015bb380fb41a3eaee55ad2045be9f0e4"
)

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

EXECUTOR = HERE / "execute_o1c0162.py"
TEST_SOURCE = HERE / "test_o1c0162_resident.py"
TOY_SOURCE = HERE / "toy_explicit_mask_resident.py"
README = HERE / "README.md"
MAKEFILE = HERE / "Makefile"
PREFLIGHT_SOURCE = Path(__file__)

PREFIX = f"O1C0162_RESIDENT_M238_COMPOUNDING_{RUN_DATE}"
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
    """The conditional exact-M240 parent result does not exist yet."""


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
    name = "_o1c0162_pinned_o1c0160_generator"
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
    m240 = clause_from_key(CANDIDATE_HEX, PARENT_M240_MASK_HEX)
    current = {**base, "O1C0161_M240": m240}
    if len(current) != 16 or len(set(current.values())) != 16:
        raise PreflightError("O1C-0160 current clause inventory differs")
    return current, capsule, module


def exact_projection(core_mask_hex: str) -> dict[str, object]:
    try:
        core = controller.mask_bytes(core_mask_hex, "status20 core", nonempty=True)
        query = controller.mask_bytes(M238_MASK_HEX, "M238 query", nonempty=True)
    except controller.ControllerError as error:
        raise PreflightError("status20 core encoding differs") from error
    if not controller.mask_subset(core, query):
        raise PreflightError("status20 core is not a subset of the M238 query")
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
    if current_count != 68_096:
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
    if core_mask_hex != M238_MASK_HEX:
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
        raise PreflightError("M238 combined coordinate universe differs")
    all_compiled = {**current_compiled, "TARGET_M238": core_compiled}
    members: dict[str, set[int]] = {label: set() for label in all_compiled}
    keys: list[str] = []
    for ordinal in range(1 << len(coordinates)):
        key = key_for_ordinal(anchor, coordinates, ordinal)
        keys.append(key.hex())
        for label, value in all_compiled.items():
            if falsifies(value, key):
                members[label].add(ordinal)
    current_set = set().union(*(members[label] for label in current))
    target_set = members["TARGET_M238"]
    intersection = current_set & target_set
    marginal = target_set - current_set
    combined = current_set | target_set
    counts = (
        len(current_set),
        len(target_set),
        len(intersection),
        len(marginal),
        len(combined),
    )
    if counts != (68_096, 262_144, 65_536, 196_608, 264_704):
        raise PreflightError(f"independent M238 projection counts differ: {counts}")
    fingerprints: dict[str, str] = {}
    for label, values in (
        ("current_attic", current_set),
        ("target_clause", target_set),
        ("intersection", intersection),
        ("marginal", marginal),
        ("combined", combined),
    ):
        ordinal_sha, key_sha = member_fingerprints(values, keys)
        fingerprints[f"{label}_ordinals_sha256"] = ordinal_sha
        fingerprints[f"{label}_full_keys_sha256"] = key_sha
    if fingerprints != EXPECTED_PROJECTION_FINGERPRINTS:
        raise PreflightError("independent M238 projection fingerprints differ")
    result.update(
        {
            "method": "complete enumeration of all 2^20 combined assignments and every exact source clause",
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


def validate_parent_result() -> dict[str, object]:
    if not O1C0161_RESULT.exists():
        raise ParentNotReady(
            "O1C-0161 exact-M240 result is still absent; O1C-0162 remains unsealed"
        )
    if not O1C0161_RESULT.is_file() or O1C0161_RESULT.is_symlink():
        raise PreflightError("O1C-0161 parent result is not a regular file")
    result = strict_canonical_json(O1C0161_RESULT, "O1C-0161 result")
    terminal = object_(result.get("terminal_outcome"), "O1C-0161 terminal")
    projection = object_(terminal.get("exact_projection"), "O1C-0161 projection")
    resident = object_(result.get("resident_contract"), "O1C-0161 resident")
    artifacts = object_(result.get("artifacts"), "O1C-0161 result artifacts")
    parent = object_(result.get("parent_exact_clause"), "O1C-0161 injected parent")
    attempts = result.get("attempts")
    preflight = sealed_json(
        O1C0161_PREFLIGHT,
        O1C0161_PREFLIGHT_SHA256,
        "O1C-0161 preflight",
    )
    preflight_payload_sha256 = preflight.get("scientific_payload_sha256")
    attempt_count = terminal.get("attempt_count")
    if (
        isinstance(attempt_count, bool)
        or not isinstance(attempt_count, int)
        or attempt_count < 1
        or attempt_count > MAX_ATTEMPTS
    ):
        raise PreflightError("O1C-0161 parent attempt count differs")
    if (
        result.get("schema") != "o1c0161-resident-m240-compounding-result-v1"
        or result.get("attempt_id") != "O1C-0161"
        or result.get("classification")
        not in {
            "DIRECT_EXACT_M240_FIRST_ATTEMPT",
            "RESIDENT_EXACT_M240_AFTER_STATUS0_RETRIES",
        }
        or result.get("status") != 20
        or not isinstance(attempts, list)
        or not attempts
        or attempt_count != len(attempts)
        or terminal.get("status") != 20
        or terminal.get("result_core_mask_hex") != PARENT_M240_MASK_HEX
        or terminal.get("result_core_width") != 240
        or projection.get("core_mask_hex") != PARENT_M240_MASK_HEX
        or projection.get("core_width") != 240
        or projection.get("direct_clause_sha256") != PARENT_M240_CLAUSE_SHA256
        or projection.get("current_attic_keys") != 18_944
        or projection.get("projected_clause_keys") != 65_536
        or projection.get("intersection_keys") != 16_384
        or projection.get("marginal_new_keys") != 49_152
        or projection.get("projected_union_keys") != 68_096
        or resident.get("native_pid_count") != 1
        or resident.get("same_solver_instance") is not True
        or resident.get("one_cadical_instance") is not True
        or resident.get("scientific_wall_timeout_seconds") is not None
        or parent.get("source_attempt_id") != "O1C-0158"
        or parent.get("parent_mask_hex") != EXACT_M242_MASK_HEX
        or parent.get("parent_clause_sha256") != EXACT_M242_CLAUSE_SHA256
        or artifacts.get("preflight_scientific_payload_sha256")
        != preflight_payload_sha256
    ):
        raise PreflightError("O1C-0161 result is not the required PROVEN exact M240")
    return {
        "result": artifact(O1C0161_RESULT),
        "preflight": artifact(O1C0161_PREFLIGHT),
        "proof_classification": "PROVEN_EXACT_STATUS20_M240",
        "classification": result.get("classification"),
        "attempt_count": attempt_count,
        "terminal_status": 20,
        "parent_mask_hex": PARENT_M240_MASK_HEX,
        "parent_clause_sha256": PARENT_M240_CLAUSE_SHA256,
    }


def validate_selection() -> dict[str, object]:
    milestone = sealed_json(Q062_MILESTONE, Q062_MILESTONE_SHA256, "O1C-0155 Q062")
    last = object_(milestone.get("last_query"), "O1C-0155 Q062 last query")
    if (
        milestone.get("attempt_id") != "O1C-0155"
        or milestone.get("milestone_query_ordinal") != 62
        or milestone.get("native_pid_alive_at_snapshot") is not True
        or last.get("status") != 0
        or last.get("query_mask_hex") != PARENT_M240_MASK_HEX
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
        or breadcrumb.get("query_mask_hex") != PARENT_M240_MASK_HEX
        or breadcrumb.get("query_width") != 240
        or breadcrumb.get("attempted_drop_variables") != [9, 10, 225, 246]
        or breadcrumb.get("attempted_drop_mask_hex") != Q062_ATTEMPTED_DROP_MASK_HEX
        or breadcrumb.get("rank_in_frozen_order_at_capture")
        != {"9": 1, "10": 2, "225": 3, "246": 5}
        or selection.get("injected_parent_mask_hex") != EXACT_M242_MASK_HEX
        or selection.get("drop_variables") != [225, 246]
        or selection.get("drop_mask_hex") != O1C0161_DROP_MASK_HEX
        or selection.get("target_mask_hex") != PARENT_M240_MASK_HEX
        or selection.get("rank_in_frozen_order") != {"225": 3, "246": 5}
        or order[:6] != [9, 10, 225, 251, 246, 252]
        or any(variable not in PARENT_M240_FREE for variable in order[:3])
        or order[4] not in PARENT_M240_FREE
        or (order[3], order[5]) != DROP_VARIABLES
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
        "selected_ranks": {"251": 4, "252": 6},
        "selection_rule": "first two frozen-order coordinates not already free in proven M240",
        "q062_breadcrumb": artifact(Q062_MILESTONE),
        "mutable_live_selector_read_at_execution": False,
    }


def validate_static_inputs() -> dict[str, object]:
    for path, seal, label in (
        (CNF, CNF_SHA256, "CNF"),
        (FEED_ORDER, FEED_ORDER_SHA256, "feed order"),
        (O1C0160_CAPSULE, O1C0160_CAPSULE_SHA256, "O1C-0160 capsule"),
        (O1C0160_GENERATOR, O1C0160_GENERATOR_SHA256, "O1C-0160 generator"),
        (O1C0161_PREFLIGHT, O1C0161_PREFLIGHT_SHA256, "O1C-0161 preflight"),
    ):
        if not path.is_file() or path.is_symlink() or sha256_path(path) != seal:
            raise PreflightError(f"sealed {label} differs")
    try:
        drop = controller.mask_from_variables(DROP_VARIABLES)
        target_mask = controller.mask_difference(
            bytes.fromhex(PARENT_M240_MASK_HEX), bytes.fromhex(DROP_MASK_HEX)
        ).hex()
    except controller.ControllerError as error:
        raise PreflightError("M240-minus-{251,252} mask construction failed") from error
    if (
        drop != DROP_MASK_HEX
        or target_mask != M238_MASK_HEX
        or controller.mask_width(PARENT_M240_MASK_HEX, "M240") != 240
        or controller.mask_width(M238_MASK_HEX, "M238") != 238
        or clause_sha256(CANDIDATE_HEX, PARENT_M240_MASK_HEX)
        != PARENT_M240_CLAUSE_SHA256
        or clause_sha256(CANDIDATE_HEX, M238_MASK_HEX) != M238_CLAUSE_SHA256
        or free_variables(clause_from_key(CANDIDATE_HEX, M238_MASK_HEX)) != M238_FREE
    ):
        raise PreflightError("sealed M240-minus-{251,252}=M238 identity differs")
    projection = exact_projection(M238_MASK_HEX)
    expected = (68_096, 262_144, 65_536, 196_608, 264_704, 1_048_576)
    actual = (
        projection.get("current_attic_keys"),
        projection.get("projected_clause_keys"),
        projection.get("intersection_keys"),
        projection.get("marginal_new_keys"),
        projection.get("projected_union_keys"),
        projection.get("combined_assignments_enumerated"),
    )
    if actual != expected:
        raise PreflightError(f"independent expected M238 projection differs: {actual}")
    return {
        "current_exact_attic": artifact(O1C0160_CAPSULE),
        "conditional_parent_clause_mask_hex": PARENT_M240_MASK_HEX,
        "conditional_current_exact_attic_keys": 68_096,
        "selection": validate_selection(),
        "conditional_exact_M238_projection": projection,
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
        PARENT_M240_MASK_HEX,
        "--inject-proven-clause-sha256",
        PARENT_M240_CLAUSE_SHA256,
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
        "o1c0161_parent_result": O1C0161_RESULT,
        "o1c0161_parent_preflight": O1C0161_PREFLIGHT,
        "o1c0160_attic_capsule": O1C0160_CAPSULE,
        "o1c0160_attic_generator": O1C0160_GENERATOR,
        "o1c0155_q062_milestone": Q062_MILESTONE,
        "frozen_selector_capture": FROZEN_SELECTOR_CAPTURE,
        "frozen_selector_order": FROZEN_SELECTOR_ORDER,
        "natural_feed_order": FEED_ORDER,
        "full_round_cnf": CNF,
        "public_view_loader": PUBLIC_VIEW_SOURCE,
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
        "same_query_every_attempt": M238_MASK_HEX,
        "same_attempted_drop_every_attempt": DROP_MASK_HEX,
        "retry_requires_exact_prior_status0_receipt": True,
        "attempt0_role": "internal cold M238 receipt in the eventual resident process",
        "outputs": {
            name: str(path.relative_to(ROOT)) for name, path in outputs.items()
        },
        "overwrite_policy": "O_EXCL refusal for every first-owned output",
    }
    launch["launch_spec_sha256"] = sha256_bytes(canonical(launch))
    return {
        "schema": "o1c0162-resident-m238-compounding-preflight-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": "GO_RESIDENT_SAME_M238_PROOF_STATE_COMPOUNDING",
        "formula": {
            "identity": "immutable A518B K4,4 Full-Round eight-block CNF",
            "path": str(CNF.relative_to(ROOT)),
            "sha256": CNF_SHA256,
            "candidate_hex": CANDIDATE_HEX,
            "seed": 0,
        },
        "query": {
            "injected_exact_clause_mask_hex": PARENT_M240_MASK_HEX,
            "injected_exact_clause_width": 240,
            "injected_exact_clause_sha256": PARENT_M240_CLAUSE_SHA256,
            "attempted_drop_variables": list(DROP_VARIABLES),
            "attempted_drop_mask_hex": DROP_MASK_HEX,
            "query_mask_hex": M238_MASK_HEX,
            "query_width": 238,
            "query_clause_sha256": M238_CLAUSE_SHA256,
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
            "status20_attempt0": "direct exact M238-or-stronger, project against sealed 68,096-key conditional Attic, ACK then graceful stop",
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
            "only_hypothesis_under_test": "same-M238 resident surviving-proof-state compounding after internal attempt0",
        },
    }


def build_preflight() -> dict[str, object]:
    payload = build_payload()
    return {
        "schema": "o1c0162-resident-m238-compounding-preflight-envelope-v1",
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
            "schema": "o1c0162-resident-m238-conditional-readiness-v1",
            "attempt_id": ATTEMPT_ID,
            "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "decision": "WAITING_FOR_PROVEN_M240_PARENT",
            "classification": "CONDITIONAL_UNSEALED_NO_LAUNCH",
            "launchable": False,
            "reason": str(error),
            "required_parent_result": str(O1C0161_RESULT.relative_to(ROOT)),
            "required_parent_mask_hex": PARENT_M240_MASK_HEX,
            "required_parent_clause_sha256": PARENT_M240_CLAUSE_SHA256,
            "target_mask_hex": M238_MASK_HEX,
            "target_clause_sha256": M238_CLAUSE_SHA256,
            "zero_science_static_validation": "PASS",
            "resident_dependency": resident,
            "conditional_inputs": static,
            "scientific_native_solver_calls": 0,
            "full_round_calls": 0,
        }
    return {
        "schema": "o1c0162-resident-m238-conditional-readiness-v1",
        "attempt_id": ATTEMPT_ID,
        "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "decision": "READY_TO_SEAL",
        "classification": "PROVEN_M240_PARENT_VALIDATED_NO_LAUNCH",
        "launchable": False,
        "scientific_payload_sha256": envelope["scientific_payload_sha256"],
        "parent_result": artifact(O1C0161_RESULT),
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
                "schema": "o1c0162-resident-m238-preflight-refusal-v1",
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
