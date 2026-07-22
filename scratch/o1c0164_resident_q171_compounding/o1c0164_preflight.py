#!/usr/bin/env python3
"""Seal fail-closed O1C-0164 same-Q171 resident compounding without running it."""

from __future__ import annotations

import argparse
import errno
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


ATTEMPT_ID = "O1C-0164"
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
PARENT_M244_MASK_HEX = (
    "00fffffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
)
PARENT_M244_CLAUSE_SHA256 = (
    "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047"
)
PARENT_M244_FREE = (*range(1, 9), 34, 110, 244, 256)
PARENT_M244_LABEL = "P034_P110_P244_M244"
DROP_VARIABLES = (158, 187)
DROP_MASK_HEX = "0000000000000000000000000000000000000020000000040000000000000000"
Q171_MASK_HEX = "00fffffffdffffffffffffffffdfffffffffffdffffffffbfffffffffffff77f"
Q171_CLAUSE_SHA256 = "1632b21e046756fd99b17b5b8f2f469c683c60959f294700b0471ced43ee02b0"
Q171_FREE = (*range(1, 9), 34, 110, 158, 187, 244, 256)
EXPECTED_TARGET_FINGERPRINTS = {
    "q171_ordinals_sha256": "8b241a35fe3c9e6d42cfcf3ff7d9b6d8be3ba9b1c94dadf85071960d7ef9fa13",
    "q171_full_keys_sha256": "35ccfdc443935e7008bb40fac4ffadf1fa8384f21b66c3125c2e32e05928a5ed",
    "attic_overlap_ordinals_sha256": "697a2b6380b5819db6705d3ce6e94eb70d7863dc2765df911f8b0faaef0fdeb7",
    "attic_overlap_full_keys_sha256": "03027fe1a1538beeafe6e4ba1d4ffd98438427926ff560d022ffd19b806e84ef",
    "conditional_marginal_ordinals_sha256": "1c84d91a9853e3f01f6ac111c0018cf70e652fda96d50c763b2623b10a00b190",
    "conditional_marginal_full_keys_sha256": "cb8a95971ffb3bc9becf14b6fde0f0758308277de83dff36998238ec72f2ac8e",
}
EXPECTED_CURRENT_ATTIC_FINGERPRINTS = {
    "combined_ordinals_sha256": "e3fbf83f584127c50311f2cc3132ae07a003b9e72e6c542fc68c56b332eaf638",
    "combined_full_keys_sha256": "0bf56ca94b8a3ade344dbf86a6f05eb6e9e874cb3dcf22c994370ecc116909f6",
}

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
O1C0161_PREFLIGHT_PAYLOAD_SHA256 = (
    "1c8a68b9697e905be10d2ebd372103105ae9b3cdc9d3bd960f9d5bedec235ec4"
)
O1C0161_RUN_LOCK = O1C0161_DIR / ".O1C0161_RESIDENT_M240_COMPOUNDING_20260722_RUNNING"
O1C0161_LIVE = O1C0161_DIR / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_LIVE.jsonl"
O1C0161_COMMANDS = (
    O1C0161_DIR / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_COMMANDS.jsonl"
)
O1C0161_ACKS = O1C0161_DIR / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_ACKS.jsonl"
O1C0161_PID_MANIFEST = (
    O1C0161_DIR / "O1C0161_RESIDENT_M240_COMPOUNDING_20260722_PID.json"
)
ZERO_MASK_HEX = "00" * 32

O1C0160_DIR = ROOT / "scratch/o1c0160_m242_union_promotion"
O1C0160_CAPSULE = O1C0160_DIR / "O1C0160_M242_UNION_PROMOTION_20260722.json"
O1C0160_CAPSULE_SHA256 = (
    "7cb942c3cb55274294d5098a9db249552dd7cafd05b8e889b67f66473e4ec2bb"
)
O1C0160_GENERATOR = O1C0160_DIR / "generate_capsule.py"
O1C0160_GENERATOR_SHA256 = (
    "fd2ff6e3fd8736075c7b6c661ac7c2f2adfe1c562c27ae0b38131b0f7ef675f4"
)

O1C0163_DIR = ROOT / "scratch/o1c0163_q171_fallback_geometry"
O1C0163_CAPSULE = O1C0163_DIR / "O1C0163_Q171_FALLBACK_GEOMETRY_20260722.json"
O1C0163_CAPSULE_SHA256 = (
    "9fe243f1fcdbf9dc3b306d2044765487534884154f7882501b814893c16c940c"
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

EXECUTOR = HERE / "execute_o1c0164.py"
TEST_SOURCE = HERE / "test_o1c0164_resident.py"
TOY_SOURCE = HERE / "toy_explicit_mask_resident.py"
README = HERE / "README.md"
MAKEFILE = HERE / "Makefile"
PREFLIGHT_SOURCE = Path(__file__)

PREFIX = f"O1C0164_RESIDENT_Q171_COMPOUNDING_{RUN_DATE}"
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


class PreflightError(RuntimeError):
    """A sealed dependency, exact identity, or claim boundary differs."""


class ParentNotReady(PreflightError):
    """O1C-0161 has not naturally ended with 128 same-M240 status-0 receipts."""


class ParentTerminalRejected(PreflightError):
    """O1C-0161 ended, but not in the sole terminal state authorizing fallback."""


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


def strict_canonical_jsonl(
    path: Path, label: str, *, native_order: bool = False
) -> list[Mapping[str, Any]]:
    if not path.is_file() or path.is_symlink():
        raise PreflightError(f"{label} is absent or not a regular file")
    try:
        payload = path.read_bytes()
    except OSError as error:
        raise PreflightError(f"{label} is unavailable") from error
    if not payload or not payload.endswith(b"\n"):
        raise PreflightError(f"{label} is empty or has an incomplete final row")
    rows: list[Mapping[str, Any]] = []
    for index, raw in enumerate(payload.splitlines(keepends=True)):
        try:
            value = json.loads(raw)
        except (UnicodeError, json.JSONDecodeError) as error:
            raise PreflightError(f"{label} row {index} is invalid JSON") from error
        row = object_(value, f"{label} row {index}")
        expected = (
            json.dumps(
                row,
                sort_keys=not native_order,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("ascii")
            + b"\n"
        )
        if raw != expected:
            raise PreflightError(f"{label} row {index} is not canonical compact JSONL")
        rows.append(row)
    return rows


def process_is_alive(pid: int) -> bool:
    """Check liveness without sending a signal or mutating process state."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as error:
        if error.errno == errno.ESRCH:
            return False
        return True
    return True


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
    name = "_o1c0164_pinned_o1c0160_generator"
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
    current = {**prior, "O1C0158_M242": tuple(parent)}
    if len(current) != 15 or len(set(current.values())) != 15:
        raise PreflightError("O1C-0160 current clause inventory differs")
    exact_rows = exact.get("per_clause_source_accounting")
    if not isinstance(exact_rows, list):
        raise PreflightError("O1C-0160 exact source rows differ")
    parent_rows = [
        object_(row, "O1C-0160 M244 row")
        for row in exact_rows
        if isinstance(row, Mapping) and row.get("label") == PARENT_M244_LABEL
    ]
    expected_parent = clause_from_key(CANDIDATE_HEX, PARENT_M244_MASK_HEX)
    if (
        len(parent_rows) != 1
        or parent_rows[0].get("origin") != "O1C-0159 attic_before"
        or parent_rows[0].get("width") != 244
        or parent_rows[0].get("clause_sha256") != PARENT_M244_CLAUSE_SHA256
        or current.get(PARENT_M244_LABEL) != expected_parent
        or clause_sha256(CANDIDATE_HEX, PARENT_M244_MASK_HEX)
        != PARENT_M244_CLAUSE_SHA256
    ):
        raise PreflightError("proven O1C-0159 M244 parent identity differs")
    return current, capsule, module


def cube_union_cardinality(
    clauses: Sequence[Sequence[int]], required_cube: tuple[int, int] = (0, 0)
) -> int:
    """Exact arbitrary-polarity cube union size by inclusion-exclusion."""
    compiled = [compile_clause(clause) for clause in clauses]
    union_masks = [required_cube[0]] * (1 << len(compiled))
    union_values = [required_cube[1]] * (1 << len(compiled))
    viable = [False] * (1 << len(compiled))
    viable[0] = True
    total = 0
    for subset in range(1, 1 << len(compiled)):
        least = subset & -subset
        index = least.bit_length() - 1
        prior = subset ^ least
        if not viable[prior]:
            continue
        prior_mask = union_masks[prior]
        prior_value = union_values[prior]
        mask, value = compiled[index]
        if (prior_value ^ value) & prior_mask & mask:
            continue
        viable[subset] = True
        union_mask = prior_mask | mask
        union_value = prior_value | value
        union_masks[subset] = union_mask
        union_values[subset] = union_value
        coverage = 1 << (256 - union_mask.bit_count())
        total += coverage if subset.bit_count() & 1 else -coverage
    return total


def exact_projection(core_mask_hex: str) -> dict[str, object]:
    try:
        core = controller.mask_bytes(core_mask_hex, "status20 core", nonempty=True)
        query = controller.mask_bytes(Q171_MASK_HEX, "Q171 query", nonempty=True)
    except controller.ControllerError as error:
        raise PreflightError("status20 core encoding differs") from error
    if not controller.mask_subset(core, query):
        raise PreflightError("status20 core is not a subset of the Q171 query")
    current, _capsule, _module = current_attic_clauses()
    core_clause = clause_from_key(CANDIDATE_HEX, core_mask_hex)
    current_values = tuple(current.values())
    current_count = cube_union_cardinality(current_values)
    if current_count != 18_944:
        raise PreflightError("independently reconstructed current Attic differs")
    width = controller.mask_width(core_mask_hex, "status20 core")
    coverage = 1 << (256 - width)
    intersection_count = cube_union_cardinality(
        current_values, required_cube=compile_clause(core_clause)
    )
    result: dict[str, object] = {
        "core_mask_hex": core_mask_hex,
        "core_width": width,
        "direct_clause_sha256": sha256_bytes(canonical(list(core_clause))),
        "current_attic_keys": current_count,
        "projected_clause_keys": coverage,
        "intersection_keys": intersection_count,
        "marginal_new_keys": coverage - intersection_count,
        "projected_union_keys": current_count + coverage - intersection_count,
        "current_exact_clause_count": len(current_values),
        "method": "exact inclusion-exclusion over candidate-compatible clause cubes",
    }
    if core_mask_hex != Q171_MASK_HEX:
        return result

    current_compiled = tuple(compile_clause(value) for value in current_values)
    coordinates = Q171_FREE
    target_set = set(range(1 << len(coordinates)))
    intersection: set[int] = set()
    keys: list[str] = []
    anchor = bytes.fromhex(CANDIDATE_HEX)
    for ordinal in range(1 << len(coordinates)):
        key = key_for_ordinal(anchor, coordinates, ordinal)
        keys.append(key.hex())
        if any(falsifies(value, key) for value in current_compiled):
            intersection.add(ordinal)
    marginal = target_set - intersection
    counts = (
        len(target_set),
        len(intersection),
        len(marginal),
        current_count + len(marginal),
    )
    if counts != (16_384, 4_096, 12_288, 31_232):
        raise PreflightError(f"independent Q171 projection counts differ: {counts}")
    fingerprints: dict[str, str] = {}
    for label, values in (
        ("q171", target_set),
        ("attic_overlap", intersection),
        ("conditional_marginal", marginal),
    ):
        ordinal_sha, key_sha = member_fingerprints(values, keys)
        fingerprints[f"{label}_ordinals_sha256"] = ordinal_sha
        fingerprints[f"{label}_full_keys_sha256"] = key_sha
    if fingerprints != EXPECTED_TARGET_FINGERPRINTS:
        raise PreflightError("independent Q171 projection fingerprints differ")
    result.update(
        {
            "method": "exact inclusion-exclusion plus complete enumeration of all 2^14 Q171 assignments",
            "target_coordinate_universe": list(coordinates),
            "target_assignments_enumerated": 1 << len(coordinates),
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


def _nonnegative_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PreflightError(f"{label} is not a nonnegative integer")
    return value


def validate_o1c0161_raw_artifacts(
    result: Mapping[str, Any],
    preflight: Mapping[str, Any],
    resident: Mapping[str, Any],
    attempts: Sequence[object],
) -> dict[str, object]:
    """Reconstruct the terminal contract from canonical append-only artifacts."""
    result_artifacts = object_(result.get("artifacts"), "O1C-0161 artifacts")
    artifact_paths = {
        "live_sha256": O1C0161_LIVE,
        "commands_sha256": O1C0161_COMMANDS,
        "acks_sha256": O1C0161_ACKS,
        "pid_manifest_sha256": O1C0161_PID_MANIFEST,
    }
    for field, path in artifact_paths.items():
        recorded = result_artifacts.get(field)
        if (
            not isinstance(recorded, str)
            or len(recorded) != 64
            or any(character not in "0123456789abcdef" for character in recorded)
            or not path.is_file()
            or path.is_symlink()
            or sha256_path(path) != recorded
        ):
            raise PreflightError(f"O1C-0161 recorded {field} artifact differs")

    pid_manifest = strict_canonical_json(O1C0161_PID_MANIFEST, "O1C-0161 PID")
    live = strict_canonical_jsonl(O1C0161_LIVE, "O1C-0161 LIVE", native_order=True)
    live_raw_lines = O1C0161_LIVE.read_bytes().splitlines(keepends=True)
    commands = strict_canonical_jsonl(O1C0161_COMMANDS, "O1C-0161 COMMANDS")
    acks = strict_canonical_jsonl(O1C0161_ACKS, "O1C-0161 ACKS")
    if len(live) != 130 or len(commands) != 129 or len(acks) != 128:
        raise PreflightError("O1C-0161 raw artifact cardinalities differ")

    controller_pid = _nonnegative_integer(
        pid_manifest.get("controller_pid"), "O1C-0161 controller PID"
    )
    native_pid = _nonnegative_integer(
        pid_manifest.get("native_pid"), "O1C-0161 native PID"
    )
    if controller_pid < 1 or native_pid < 1 or controller_pid == native_pid:
        raise PreflightError("O1C-0161 PID identities differ")
    payload = object_(preflight.get("scientific_payload"), "O1C-0161 payload")
    launch = object_(payload.get("launch"), "O1C-0161 launch")
    semantic_argv = launch.get("semantic_argv")
    if (
        not isinstance(semantic_argv, list)
        or any(not isinstance(item, str) for item in semantic_argv)
        or pid_manifest.get("schema") != "o1c0161-resident-m240-pid-manifest-v1"
        or pid_manifest.get("attempt_id") != "O1C-0161"
        or not isinstance(pid_manifest.get("recorded_at"), str)
        or pid_manifest.get("single_native_pid") is not True
        or pid_manifest.get("one_cadical_instance") is not True
        or pid_manifest.get("scientific_wall_timeout_seconds") is not None
        or pid_manifest.get("semantic_argv") != semantic_argv
        or resident.get("native_pid") != native_pid
        or resident.get("semantic_argv") != semantic_argv
    ):
        raise PreflightError("O1C-0161 PID/launch manifest differs")

    expected_header = {
        "schema": controller.HEADER_SCHEMA,
        "cadical_version": "3.0.0",
        "native_pid": native_pid,
        "variables": 259_616,
        "key_variables": 256,
        "conflict_limit_per_query": 4096,
        "query_limit": 512,
        "seed": 0,
        "candidate_hex": CANDIDATE_HEX,
        "initial_mask_hex": EXACT_M242_MASK_HEX,
        "initial_width": 242,
        "active_generation": 0,
        "feed_order_sha256": FEED_ORDER_SHA256,
        "initial_selector_generation": INITIAL_SELECTOR_GENERATION,
        "initial_selector_order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
        "injected_clause_sha256": EXACT_M242_CLAUSE_SHA256,
        "command_schema": controller.COMMAND_SCHEMA,
        "receipt_schema": controller.RECEIPT_SCHEMA,
        "command_contract": "newline-delimited-canonical-json-at-safe-boundaries",
        "mask_policy": "controller-explicit-overlap-allowed-exact-duplicate-rejected",
        "state_lifecycle": "single-process-persistent-core-and-learned-clauses",
        "status0_contract": "active-unchanged-and-command-loop-continues",
        "status20_contract": "adopt-exact-failed-assumption-core",
        "sat_contract": "emit-model-for-later-public-verification",
        "target_or_reveal_consumed": False,
        "scientific_timeout": None,
    }
    if dict(live[0]) != expected_header or tuple(live[0]) != tuple(expected_header):
        raise PreflightError("O1C-0161 exact native header differs")

    cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
    query_wall_microseconds = 0
    receipt_keys = (
        "schema",
        "native_pid",
        "command_sequence",
        "command_id",
        "previous_receipt_sequence",
        "policy_label",
        "context_label",
        "phase",
        "attempted_count",
        "mask_attempt_ordinal",
        "retry_of_sequence",
        "parent_id",
        "child_index",
        "depth",
        "expected_selector_generation",
        "expected_selector_order_sha256",
        "observed_selector_generation",
        "observed_selector_order_sha256",
        "selector_reload_status",
        "active_generation_before",
        "active_generation_after",
        "active_mask_before_hex",
        "attempted_drop_mask_hex",
        "query_mask_hex",
        "query_width",
        "status",
        "result_core_mask_hex",
        "result_core_width",
        "active_mask_after_hex",
        "active_width_after",
        "adopted_core",
        "delta_conflicts",
        "delta_decisions",
        "delta_propagations",
        "cumulative_conflicts",
        "cumulative_decisions",
        "cumulative_propagations",
        "wall_microseconds",
        "key_model_hex",
        "public_verification_required",
    )
    for index in range(128):
        prior = None if index == 0 else index - 1
        expected_command = {
            "schema": controller.COMMAND_SCHEMA,
            "sequence": index,
            "command": "query",
            "command_id": f"O1C0161_M240_{index:03d}",
            "previous_receipt_sequence": prior,
            "policy_label": "resident_same_query_compounding",
            "context_label": "m240_p225_p246",
            "phase": "motif",
            "attempted_count": index,
            "mask_attempt_ordinal": index,
            "retry_of_sequence": prior,
            "parent_id": None,
            "child_index": None,
            "depth": 0,
            "expected_selector_generation": INITIAL_SELECTOR_GENERATION + index,
            "expected_selector_order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
            "expected_active_generation": 0,
            "expected_active_mask_hex": EXACT_M242_MASK_HEX,
            "attempted_drop_mask_hex": O1C0161_DROP_MASK_HEX,
        }
        command = commands[index]
        if dict(command) != expected_command:
            raise PreflightError(f"O1C-0161 raw command {index} differs")

        receipt = live[index + 1]
        if tuple(receipt) != receipt_keys:
            raise PreflightError(f"O1C-0161 raw receipt {index} fields differ")
        static_receipt = {
            "schema": controller.RECEIPT_SCHEMA,
            "native_pid": native_pid,
            "command_sequence": index,
            "command_id": f"O1C0161_M240_{index:03d}",
            "previous_receipt_sequence": prior,
            "policy_label": "resident_same_query_compounding",
            "context_label": "m240_p225_p246",
            "phase": "motif",
            "attempted_count": index,
            "mask_attempt_ordinal": index,
            "retry_of_sequence": prior,
            "parent_id": None,
            "child_index": None,
            "depth": 0,
            "expected_selector_generation": INITIAL_SELECTOR_GENERATION + index,
            "expected_selector_order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
            "observed_selector_generation": INITIAL_SELECTOR_GENERATION + index,
            "observed_selector_order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
            "selector_reload_status": "unchanged"
            if index == 0
            else "metadata_advanced",
            "active_generation_before": 0,
            "active_generation_after": 0,
            "active_mask_before_hex": EXACT_M242_MASK_HEX,
            "attempted_drop_mask_hex": O1C0161_DROP_MASK_HEX,
            "query_mask_hex": O1C0161_M240_MASK_HEX,
            "query_width": 240,
            "status": 0,
            "result_core_mask_hex": ZERO_MASK_HEX,
            "result_core_width": 0,
            "active_mask_after_hex": EXACT_M242_MASK_HEX,
            "active_width_after": 242,
            "adopted_core": False,
            "key_model_hex": None,
            "public_verification_required": False,
        }
        if any(receipt.get(key) != value for key, value in static_receipt.items()):
            raise PreflightError(f"O1C-0161 raw receipt {index} identity differs")
        delta_conflicts = _nonnegative_integer(
            receipt.get("delta_conflicts"), f"receipt {index} conflicts"
        )
        if delta_conflicts < 4096:
            raise PreflightError(
                f"O1C-0161 receipt {index} stopped before conflict boundary"
            )
        deltas = {
            "conflicts": delta_conflicts,
            "decisions": _nonnegative_integer(
                receipt.get("delta_decisions"), f"receipt {index} decisions"
            ),
            "propagations": _nonnegative_integer(
                receipt.get("delta_propagations"), f"receipt {index} propagations"
            ),
        }
        for stem, delta in deltas.items():
            cumulative[stem] += delta
            if receipt.get(f"cumulative_{stem}") != cumulative[stem]:
                raise PreflightError(
                    f"O1C-0161 receipt {index} cumulative {stem} differs"
                )
        query_wall_microseconds += _nonnegative_integer(
            receipt.get("wall_microseconds"), f"receipt {index} wall"
        )

        ack = acks[index]
        controller_ack = object_(ack.get("controller_ack"), f"ACK {index} body")
        expected_ack = {
            "schema": "o1c0161-resident-m240-selector-ack-v1",
            "receipt_sequence": index,
            "receipt_fsynced_before_ingest": True,
            "receipt_ingested": True,
            "metadata_fsynced_before_ACK": True,
            "ACK_fsynced_before_next_command": True,
            "selector_generation": INITIAL_SELECTOR_GENERATION + index + 1,
            "selector_order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
            "order_changed": False,
            "controller_ack": {
                "receipt_sequence": index,
                "receipt_ingested": True,
                "previous_selector_generation": INITIAL_SELECTOR_GENERATION + index,
                "selector_generation": INITIAL_SELECTOR_GENERATION + index + 1,
                "selector_order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
                "order_changed": False,
            },
        }
        if (
            set(ack) != {*expected_ack, "recorded_at"}
            or not isinstance(ack.get("recorded_at"), str)
            or any(ack.get(key) != value for key, value in expected_ack.items())
            or dict(controller_ack) != expected_ack["controller_ack"]
        ):
            raise PreflightError(f"O1C-0161 raw ACK {index} differs")

        embedded = object_(attempts[index], f"O1C-0161 embedded attempt {index}")
        embedded_expected = {
            "attempt_index": index,
            "native_pid": native_pid,
            "same_native_pid": True,
            "status": 0,
            "query_mask_hex": O1C0161_M240_MASK_HEX,
            "query_width": 240,
            "attempted_drop_mask_hex": O1C0161_DROP_MASK_HEX,
            "mask_attempt_ordinal": index,
            "retry_of_sequence": prior,
            "delta_conflicts": deltas["conflicts"],
            "delta_decisions": deltas["decisions"],
            "delta_propagations": deltas["propagations"],
            "cumulative_conflicts": cumulative["conflicts"],
            "cumulative_decisions": cumulative["decisions"],
            "cumulative_propagations": cumulative["propagations"],
            "native_query_wall_microseconds": receipt["wall_microseconds"],
            "receipt_sha256": sha256_bytes(live_raw_lines[index + 1]),
            "selector_ACK": ack,
        }
        if any(embedded.get(key) != value for key, value in embedded_expected.items()):
            raise PreflightError(
                f"O1C-0161 embedded attempt {index} differs from raw artifacts"
            )

    stop = commands[-1]
    expected_stop = {
        "schema": controller.COMMAND_SCHEMA,
        "sequence": 128,
        "command": "stop",
        "reason": "attempt_limit_128_status0",
    }
    if dict(stop) != expected_stop:
        raise PreflightError("O1C-0161 raw graceful stop command differs")
    expected_footer = {
        "schema": controller.FOOTER_SCHEMA,
        "native_pid": native_pid,
        "append_only": True,
        "explicit_terminal": True,
        "terminal_reason": "controller_stop",
        "terminal_detail": "attempt_limit_128_status0",
        "initial_width": 242,
        "final_active_mask_hex": EXACT_M242_MASK_HEX,
        "final_width": 242,
        "query_count": 128,
        "next_sequence": 129,
        "active_generation": 0,
        "sat_count": 0,
        "unsat_count": 0,
        "unknown_count": 128,
        "adopted_core_count": 0,
        "total_conflicts": cumulative["conflicts"],
        "total_decisions": cumulative["decisions"],
        "total_propagations": cumulative["propagations"],
        "injected_clause_sha256": EXACT_M242_CLAUSE_SHA256,
    }
    footer = live[-1]
    if (
        dict(footer) != expected_footer
        or tuple(footer) != tuple(expected_footer)
        or result.get("native_footer") != footer
    ):
        raise PreflightError("O1C-0161 raw/result footer differs")
    recorded_cumulative = object_(result.get("cumulative"), "O1C-0161 cumulative")
    if (
        recorded_cumulative.get("conflicts") != cumulative["conflicts"]
        or recorded_cumulative.get("decisions") != cumulative["decisions"]
        or recorded_cumulative.get("propagations") != cumulative["propagations"]
        or recorded_cumulative.get("native_query_wall_microseconds")
        != query_wall_microseconds
    ):
        raise PreflightError("O1C-0161 raw/result cumulative totals differ")

    # Signal zero is a read-only liveness probe. A still-live controller or
    # native process means O1C-0161 has not naturally terminated yet.
    if process_is_alive(controller_pid) or process_is_alive(native_pid):
        raise ParentNotReady("O1C-0161 recorded controller/native PID is still alive")
    return {
        "live": artifact(O1C0161_LIVE),
        "commands": artifact(O1C0161_COMMANDS),
        "acks": artifact(O1C0161_ACKS),
        "pid_manifest": artifact(O1C0161_PID_MANIFEST),
        "controller_pid": controller_pid,
        "native_pid": native_pid,
        "receipt_count": 128,
        "command_count": 129,
        "ack_count": 128,
        "footer_native_pid_bound": True,
        "recorded_processes_dead": True,
        "cumulative": cumulative,
    }


def validate_parent_result() -> dict[str, object]:
    """Accept only O1C-0161's natural 128-attempt all-status-0 terminal."""
    if not O1C0161_RESULT.exists():
        raise ParentNotReady(
            "O1C-0161 terminal result is absent; Q171 fallback remains unsealed"
        )
    if O1C0161_RUN_LOCK.exists() or O1C0161_RUN_LOCK.is_symlink():
        raise ParentNotReady(
            "O1C-0161 has not completed cleanup; Q171 fallback cannot launch"
        )
    if not O1C0161_RESULT.is_file() or O1C0161_RESULT.is_symlink():
        raise PreflightError("O1C-0161 terminal result is not a regular file")
    result = strict_canonical_json(O1C0161_RESULT, "O1C-0161 result")
    terminal = object_(result.get("terminal_outcome"), "O1C-0161 terminal")
    resident = object_(result.get("resident_contract"), "O1C-0161 resident")
    artifacts = object_(result.get("artifacts"), "O1C-0161 result artifacts")
    parent = object_(result.get("parent_exact_clause"), "O1C-0161 injected parent")
    footer = object_(result.get("native_footer"), "O1C-0161 native footer")
    claims = object_(result.get("claim_boundary"), "O1C-0161 claims")
    attempts = result.get("attempts")
    preflight = sealed_json(
        O1C0161_PREFLIGHT,
        O1C0161_PREFLIGHT_SHA256,
        "O1C-0161 preflight",
    )
    if (
        preflight.get("scientific_payload_sha256") != O1C0161_PREFLIGHT_PAYLOAD_SHA256
        or sha256_bytes(canonical(preflight.get("scientific_payload")))
        != O1C0161_PREFLIGHT_PAYLOAD_SHA256
    ):
        raise PreflightError("O1C-0161 preflight payload seal differs")
    if (
        result.get("schema") != "o1c0161-resident-m240-compounding-result-v1"
        or result.get("attempt_id") != "O1C-0161"
        or result.get("classification") != "RESIDENT_128_ATTEMPTS_STATUS0"
        or result.get("status") != 0
        or terminal.get("classification") != "RESIDENT_128_ATTEMPTS_STATUS0"
        or terminal.get("status") != 0
        or terminal.get("attempt_index") != 127
        or terminal.get("attempt_count") != 128
        or terminal.get("new_exact_gain") is not False
        or terminal.get("graceful_stop_reason") != "attempt_limit_128_status0"
    ):
        raise ParentTerminalRejected(
            "O1C-0161 terminal is not RESIDENT_128_ATTEMPTS_STATUS0"
        )
    if (
        not isinstance(attempts, list)
        or len(attempts) != 128
        or resident.get("native_pid_count") != 1
        or resident.get("same_solver_instance") is not True
        or resident.get("one_cadical_instance") is not True
        or resident.get("same_M240_query_every_attempt") is not True
        or resident.get("attempted_drop_variables") != [225, 246]
        or resident.get("maximum_attempts") != 128
        or resident.get("conflict_limit_per_attempt") != 4096
        or resident.get("scientific_wall_timeout_seconds") is not None
        or parent.get("source_attempt_id") != "O1C-0158"
        or parent.get("parent_mask_hex") != EXACT_M242_MASK_HEX
        or parent.get("parent_clause_sha256") != EXACT_M242_CLAUSE_SHA256
        or artifacts.get("preflight_scientific_payload_sha256")
        != O1C0161_PREFLIGHT_PAYLOAD_SHA256
        or footer.get("schema") != controller.FOOTER_SCHEMA
        or footer.get("append_only") is not True
        or footer.get("explicit_terminal") is not True
        or footer.get("terminal_reason") != "controller_stop"
        or footer.get("terminal_detail") != "attempt_limit_128_status0"
        or footer.get("native_pid") != resident.get("native_pid")
        or footer.get("query_count") != 128
        or footer.get("next_sequence") != 129
        or footer.get("final_active_mask_hex") != EXACT_M242_MASK_HEX
        or footer.get("final_width") != 242
        or footer.get("injected_clause_sha256") != EXACT_M242_CLAUSE_SHA256
        or claims.get("new_exact_gain_claimed") is not False
        or claims.get("key_recovery_claimed") is not False
        or claims.get("same_query_resident_compounding_tested") is not True
    ):
        raise PreflightError("O1C-0161 natural status-0 terminal contract differs")
    raw_validation = validate_o1c0161_raw_artifacts(
        result, preflight, resident, attempts
    )
    return {
        "result": artifact(O1C0161_RESULT),
        "preflight": artifact(O1C0161_PREFLIGHT),
        "gate_classification": "NATURAL_RESIDENT_128_STATUS0_FALLBACK_GATE",
        "classification": result.get("classification"),
        "attempt_count": 128,
        "terminal_status": 0,
        "m240_exact_core_claimed": False,
        "q171_launch_authorized": True,
        "raw_terminal_validation": raw_validation,
    }


def validate_geometry_capsule() -> dict[str, object]:
    capsule = sealed_json(
        O1C0163_CAPSULE, O1C0163_CAPSULE_SHA256, "O1C-0163 Q171 capsule"
    )
    formula = object_(capsule.get("formula"), "O1C-0163 formula")
    observation = object_(capsule.get("q171_observation"), "O1C-0163 Q171")
    geometry = object_(capsule.get("exact_conditional_geometry"), "O1C-0163 geometry")
    fingerprints = object_(
        geometry.get("membership_fingerprints"), "O1C-0163 fingerprints"
    )
    attic = object_(capsule.get("current_attic"), "O1C-0163 current Attic")
    attic_fingerprints = object_(
        attic.get("membership_fingerprints"), "O1C-0163 Attic fingerprints"
    )
    if (
        capsule.get("schema") != "o1-256-q171-fallback-conditional-geometry-v1"
        or capsule.get("attempt_id") != "O1C-0163"
        or capsule.get("classification")
        != "EXACT_CONDITIONAL_GEOMETRY_FALLBACK_BREADCRUMB"
        or capsule.get("scientific_gate") != "NOT_PROVEN_AS_CORE"
        or formula.get("cnf_sha256") != CNF_SHA256
        or formula.get("candidate_hex") != CANDIDATE_HEX
        or observation.get("query_ordinal") != 171
        or observation.get("status") != 0
        or observation.get("classification") != "UNKNOWN_AT_BUDGET"
        or observation.get("query_mask_hex") != Q171_MASK_HEX
        or observation.get("query_width") != 242
        or observation.get("query_clause_sha256") != Q171_CLAUSE_SHA256
        or observation.get("attempted_drop_variables") != list(DROP_VARIABLES)
        or observation.get("attempted_drop_mask_hex") != DROP_MASK_HEX
        or observation.get("exact_core_claimed") is not False
        or observation.get("conditional_clause_promoted") is not False
        or geometry.get("classification") != "EXACT_CONDITIONAL_GEOMETRY_NOT_CORE_PROOF"
        or geometry.get("current_exact_attic_keys") != 18_944
        or geometry.get("conditional_q171_clause_keys") != 16_384
        or geometry.get("exact_attic_overlap_keys") != 4_096
        or geometry.get("conditional_marginal_new_keys") != 12_288
        or geometry.get("conditional_resulting_union_keys") != 31_232
        or geometry.get("coordinate_union") != list(Q171_FREE)
        or dict(fingerprints) != EXPECTED_TARGET_FINGERPRINTS
        or attic.get("exact_clause_count") != 15
        or attic.get("exact_complete_keys") != 18_944
        or any(
            attic_fingerprints.get(key) != value
            for key, value in EXPECTED_CURRENT_ATTIC_FINGERPRINTS.items()
        )
    ):
        raise PreflightError("sealed O1C-0163 Q171 geometry differs")
    return {
        "capsule": artifact(O1C0163_CAPSULE),
        "observation_classification": "UNKNOWN_AT_BUDGET_NOT_EXACT",
        "conditional_marginal_new_keys": 12_288,
        "conditional_resulting_union_keys": 31_232,
        "promotion_requires_future_status20": True,
    }


def validate_selector_source() -> dict[str, object]:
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
        or order[:6] != [9, 10, 225, 251, 246, 252]
    ):
        raise PreflightError("immutable resident selector source differs")
    return {
        "frozen_order": artifact(FROZEN_SELECTOR_ORDER),
        "source_generation_at_capture": INITIAL_SELECTOR_GENERATION,
        "order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
        "order_head32": order[:32],
        "mutable_live_selector_read_at_execution": False,
    }


def validate_static_inputs() -> dict[str, object]:
    for path, seal, label in (
        (CNF, CNF_SHA256, "CNF"),
        (FEED_ORDER, FEED_ORDER_SHA256, "feed order"),
        (O1C0160_CAPSULE, O1C0160_CAPSULE_SHA256, "O1C-0160 capsule"),
        (O1C0160_GENERATOR, O1C0160_GENERATOR_SHA256, "O1C-0160 generator"),
        (O1C0161_PREFLIGHT, O1C0161_PREFLIGHT_SHA256, "O1C-0161 preflight"),
        (O1C0163_CAPSULE, O1C0163_CAPSULE_SHA256, "O1C-0163 Q171 capsule"),
        (FROZEN_SELECTOR_ORDER, FROZEN_SELECTOR_ORDER_SHA256, "selector order"),
    ):
        if not path.is_file() or path.is_symlink() or sha256_path(path) != seal:
            raise PreflightError(f"sealed {label} differs")
    try:
        drop = controller.mask_from_variables(DROP_VARIABLES)
        target_mask = controller.mask_difference(
            bytes.fromhex(PARENT_M244_MASK_HEX), bytes.fromhex(DROP_MASK_HEX)
        ).hex()
    except controller.ControllerError as error:
        raise PreflightError("M244-minus-{158,187} mask construction failed") from error
    current, _capsule, _module = current_attic_clauses()
    if (
        drop != DROP_MASK_HEX
        or target_mask != Q171_MASK_HEX
        or controller.mask_width(PARENT_M244_MASK_HEX, "M244") != 244
        or controller.mask_width(Q171_MASK_HEX, "Q171") != 242
        or clause_sha256(CANDIDATE_HEX, PARENT_M244_MASK_HEX)
        != PARENT_M244_CLAUSE_SHA256
        or clause_sha256(CANDIDATE_HEX, Q171_MASK_HEX) != Q171_CLAUSE_SHA256
        or free_variables(clause_from_key(CANDIDATE_HEX, Q171_MASK_HEX)) != Q171_FREE
        or current.get(PARENT_M244_LABEL)
        != clause_from_key(CANDIDATE_HEX, PARENT_M244_MASK_HEX)
    ):
        raise PreflightError("sealed M244-minus-{158,187}=Q171 identity differs")
    geometry = validate_geometry_capsule()
    projection = exact_projection(Q171_MASK_HEX)
    expected = (18_944, 16_384, 4_096, 12_288, 31_232, 16_384)
    actual = (
        projection.get("current_attic_keys"),
        projection.get("projected_clause_keys"),
        projection.get("intersection_keys"),
        projection.get("marginal_new_keys"),
        projection.get("projected_union_keys"),
        projection.get("target_assignments_enumerated"),
    )
    if actual != expected:
        raise PreflightError(f"independent expected Q171 projection differs: {actual}")
    return {
        "current_exact_attic": artifact(O1C0160_CAPSULE),
        "proven_parent_clause": {
            "label": PARENT_M244_LABEL,
            "mask_hex": PARENT_M244_MASK_HEX,
            "width": 244,
            "clause_sha256": PARENT_M244_CLAUSE_SHA256,
            "source": "sealed O1C-0159 Attic reconstructed through O1C-0160",
        },
        "current_exact_attic_keys": 18_944,
        "q171_geometry": geometry,
        "selector_source": validate_selector_source(),
        "conditional_exact_Q171_projection": projection,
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
        PARENT_M244_MASK_HEX,
        "--inject-proven-clause-sha256",
        PARENT_M244_CLAUSE_SHA256,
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
        "o1c0161_parent_live": O1C0161_LIVE,
        "o1c0161_parent_commands": O1C0161_COMMANDS,
        "o1c0161_parent_acks": O1C0161_ACKS,
        "o1c0161_parent_pid_manifest": O1C0161_PID_MANIFEST,
        "o1c0160_attic_capsule": O1C0160_CAPSULE,
        "o1c0160_attic_generator": O1C0160_GENERATOR,
        "o1c0163_q171_geometry_capsule": O1C0163_CAPSULE,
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
        "same_query_every_attempt": Q171_MASK_HEX,
        "same_attempted_drop_every_attempt": DROP_MASK_HEX,
        "retry_requires_exact_prior_status0_receipt": True,
        "attempt0_role": "internal cold Q171 receipt in the eventual resident process",
        "outputs": {
            name: str(path.relative_to(ROOT)) for name, path in outputs.items()
        },
        "overwrite_policy": "O_EXCL refusal for every first-owned output",
    }
    launch["launch_spec_sha256"] = sha256_bytes(canonical(launch))
    return {
        "schema": "o1c0164-resident-q171-compounding-preflight-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": "GO_RESIDENT_SAME_Q171_PROOF_STATE_COMPOUNDING",
        "formula": {
            "identity": "immutable A518B K4,4 Full-Round eight-block CNF",
            "path": str(CNF.relative_to(ROOT)),
            "sha256": CNF_SHA256,
            "candidate_hex": CANDIDATE_HEX,
            "seed": 0,
        },
        "query": {
            "injected_exact_clause_mask_hex": PARENT_M244_MASK_HEX,
            "injected_exact_clause_width": 244,
            "injected_exact_clause_sha256": PARENT_M244_CLAUSE_SHA256,
            "attempted_drop_variables": list(DROP_VARIABLES),
            "attempted_drop_mask_hex": DROP_MASK_HEX,
            "query_mask_hex": Q171_MASK_HEX,
            "query_width": 242,
            "query_clause_sha256": Q171_CLAUSE_SHA256,
            "conflict_limit_per_attempt": 4096,
            "maximum_attempts": MAX_ATTEMPTS,
            "seed": 0,
        },
        "direct_continuation": inputs,
        "resident_dependency": resident_v2,
        "selector": {
            "frozen_source": str(FROZEN_SELECTOR_ORDER.relative_to(ROOT)),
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
            "status20_attempt0": "direct exact Q171-or-stronger, project against sealed 18,944-key Attic, ACK then graceful stop",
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
            "only_hypothesis_under_test": "same-Q171 resident surviving-proof-state compounding after internal attempt0",
            "o1c0161_status0_reinterpreted_as_proof": False,
        },
    }


def build_preflight() -> dict[str, object]:
    payload = build_payload()
    return {
        "schema": "o1c0164-resident-q171-compounding-preflight-envelope-v1",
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
            "schema": "o1c0164-resident-q171-conditional-readiness-v1",
            "attempt_id": ATTEMPT_ID,
            "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "decision": "WAITING_FOR_O1C0161_NATURAL_128_STATUS0_TERMINAL",
            "classification": "CONDITIONAL_UNSEALED_NO_LAUNCH",
            "launchable": False,
            "reason": str(error),
            "required_parent_result": str(O1C0161_RESULT.relative_to(ROOT)),
            "required_o1c0161_classification": "RESIDENT_128_ATTEMPTS_STATUS0",
            "required_o1c0161_attempts": 128,
            "injected_proven_parent_mask_hex": PARENT_M244_MASK_HEX,
            "injected_proven_parent_clause_sha256": PARENT_M244_CLAUSE_SHA256,
            "target_mask_hex": Q171_MASK_HEX,
            "target_clause_sha256": Q171_CLAUSE_SHA256,
            "zero_science_static_validation": "PASS",
            "resident_dependency": resident,
            "conditional_inputs": static,
            "scientific_native_solver_calls": 0,
            "full_round_calls": 0,
        }
    except ParentTerminalRejected as error:
        return {
            "schema": "o1c0164-resident-q171-conditional-readiness-v1",
            "attempt_id": ATTEMPT_ID,
            "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "decision": "REFUSED_O1C0161_NON_STATUS0_TERMINAL",
            "classification": "TERMINAL_PATH_DISQUALIFIED_NO_LAUNCH",
            "launchable": False,
            "reason": str(error),
            "required_o1c0161_classification": "RESIDENT_128_ATTEMPTS_STATUS0",
            "scientific_native_solver_calls": 0,
            "full_round_calls": 0,
        }
    return {
        "schema": "o1c0164-resident-q171-conditional-readiness-v1",
        "attempt_id": ATTEMPT_ID,
        "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "decision": "READY_TO_SEAL",
        "classification": "O1C0161_NATURAL_STATUS0_GATE_VALIDATED_NO_LAUNCH",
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
        except (ParentNotReady, ParentTerminalRejected) as error:
            refusal = {
                "schema": "o1c0164-resident-q171-preflight-refusal-v1",
                "attempt_id": ATTEMPT_ID,
                "decision": "REFUSE_UNSATISFIED_O1C0161_TERMINAL_GATE",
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
