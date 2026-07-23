#!/usr/bin/env python3
"""Zero-science seal for the parallel O1C-0213 assumption-crossover arm."""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
from typing import Mapping, Sequence
from zoneinfo import ZoneInfo

import assumption_crossover_controller as controller


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ATTEMPT_ID = "O1C-0213"
DECISION = "READY_FOR_PARALLEL_COLD_ARM_BUT_NO_LAUNCH_RESOURCE_GATE"
CAPSULE_SCHEMA = "o1c0213-assumption-crossover-parallel-preflight-capsule-v2"
SOURCE_COMMIT = "51c04b218ee7cb35e57c664b80c9ae2382664e5b"

O1C0210_DIR = ROOT / "scratch/o1c0210_assumption_feed_crossover"
NATIVE_SOURCE = O1C0210_DIR / "explicit_mask_resident_crossover.cpp"
NATIVE_BINARY = O1C0210_DIR / "explicit-mask-resident-crossover"
ACTUATOR_CAPSULE = (
    O1C0210_DIR
    / "O1C0210_ASSUMPTION_FEED_CROSSOVER_PREFLIGHT_CAPSULE_20260723T161720+0200.json"
)
BASE_CONTROLLER_SOURCE = (
    ROOT / "scratch/o1c0156_explicit_mask_resident/explicit_mask_controller_v2.py"
)
CNF = ROOT / "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf"

ORIGIN_O1_ORDER = (
    ROOT
    / "scratch/o1c0161_resident_m240_compounding"
    / "O1C0161_FROZEN_SELECTOR_ORDER_20260722.txt"
)
ORIGIN_O1_CAPTURE = (
    ROOT
    / "scratch/o1c0161_resident_m240_compounding"
    / "O1C0161_FROZEN_SELECTOR_CAPTURE_20260722.json"
)
ORIGIN_NATURAL_ORDER = (
    ROOT / "scratch/o1c0127_dual_order_width246/feed_order_natural.txt"
)
FROZEN_O1_ORDER = HERE / "FROZEN_O1_SELECTOR_ORDER_20260723.txt"
FROZEN_O1_CAPTURE = HERE / "FROZEN_O1_SELECTOR_CAPTURE_20260723.json"
FROZEN_NATURAL_ORDER = HERE / "FROZEN_NATURAL_FEED_ORDER_20260723.txt"

RUNTIME_DIR = HERE / "runtime"
RUNTIME_SELECTOR_ORDER = RUNTIME_DIR / "O1C0213_RUNTIME_SELECTOR_ORDER.txt"
RUNTIME_SELECTOR_METADATA = RUNTIME_DIR / "O1C0213_RUNTIME_SELECTOR_METADATA.json"
LIVE = RUNTIME_DIR / "O1C0213_ASSUMPTION_CROSSOVER_LIVE.jsonl"
COMMANDS = RUNTIME_DIR / "O1C0213_ASSUMPTION_CROSSOVER_COMMANDS.jsonl"
ACKS = RUNTIME_DIR / "O1C0213_ASSUMPTION_CROSSOVER_ACKS.jsonl"
STDERR = RUNTIME_DIR / "O1C0213_ASSUMPTION_CROSSOVER_STDERR.log"
CHECKPOINT = RUNTIME_DIR / "O1C0213_ASSUMPTION_CROSSOVER_CHECKPOINT.json"
RESULT = RUNTIME_DIR / "O1C0213_ASSUMPTION_CROSSOVER_RESULT.json"
RUN_LOCK = RUNTIME_DIR / ".O1C0213_ASSUMPTION_CROSSOVER_RUNNING"
PID_MANIFEST = RUNTIME_DIR / "O1C0213_ASSUMPTION_CROSSOVER_PID.json"

RESOURCE_GATE = HERE / "O1C0213_PARALLEL_RESOURCE_GATE.json"
CAPSULE_GLOB = "O1C0213_ASSUMPTION_CROSSOVER_PARALLEL_PREFLIGHT_CAPSULE_*.json"
CAPSULE_PREFIX = "O1C0213_ASSUMPTION_CROSSOVER_PARALLEL_PREFLIGHT_CAPSULE"

NATIVE_SOURCE_SHA256 = (
    "79fcd00c9aa224351058f717c7759055f607050d8d4b2ecd9180b5f199f747b4"
)
NATIVE_BINARY_SHA256 = (
    "bff5800ab738e6d5c35c15c7d65fae9145e6c518e00d397581c721577269834f"
)
ACTUATOR_CAPSULE_SHA256 = (
    "686f3f98acac88fa96dadb4dc9b87c9589fe2b512ace60ad763234b4cd54d785"
)
BASE_CONTROLLER_SHA256 = (
    "a4627ce7a6ef785a3d1b3df30a5cb62bf90b2bcf5287b6a7c86ff2d9d0c880a9"
)
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
O1_ORDER_SHA256 = controller.O1_ORDER_SHA256
O1_CAPTURE_SHA256 = "f77d855ed0093276ca2264035527ad1b0beeebf729ad61defa0143071fd00045"
NATURAL_ORDER_SHA256 = controller.NATURAL_ORDER_SHA256

SOURCE_BLOBS = {
    "native_source": "1e59ec4c667f4295a1e4b8912718e6f8970f0205",
    "native_binary": "1a40bacbbeded0e07ba04743c13c348b96dbb2a9",
    "actuator_capsule": "427db729b0207fe42ee09dc50b2f1be2e743d7cb",
}
INITIAL_SELECTOR_GENERATION = 1698
DROP_VARIABLES = (200, 18)

IMPLEMENTATION_FILES = (
    HERE / "assumption_crossover_controller.py",
    HERE / "o1c0213_preflight.py",
    HERE / "execute_o1c0213.py",
    HERE / "test_o1c0213_preflight.py",
    HERE / "README.md",
    HERE / "Makefile",
)
MUTABLE_OUTPUTS = (
    RUNTIME_SELECTOR_ORDER,
    RUNTIME_SELECTOR_METADATA,
    LIVE,
    COMMANDS,
    ACKS,
    STDERR,
    CHECKPOINT,
    RESULT,
    RUN_LOCK,
    PID_MANIFEST,
)
PROTECTED_LIVE_DIRS = (
    ROOT / "scratch/o1c0166_resident_m238_extended",
    ROOT / "scratch/o1c0167_resident_m238_third_pair",
)


class PreflightError(RuntimeError):
    """A source, identity, wire, path, or zero-science invariant differs."""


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
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require_regular(path: Path, label: str) -> None:
    if not path.is_file() or path.is_symlink():
        raise PreflightError(f"{label} is absent, non-regular, or a symlink")


def require_hash(path: Path, expected: str, label: str) -> None:
    require_regular(path, label)
    observed = sha256_path(path)
    if observed != expected:
        raise PreflightError(f"{label} hash differs: {observed}")


def artifact(path: Path) -> dict[str, object]:
    require_regular(path, str(path))
    return {
        "path": str(path.relative_to(ROOT)),
        "sha256": sha256_path(path),
        "bytes": path.stat().st_size,
    }


def object_(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise PreflightError(f"{label} is not an object")
    return value


def strict_json(path: Path, label: str) -> Mapping[str, object]:
    require_regular(path, label)
    try:
        return object_(json.loads(path.read_bytes()), label)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise PreflightError(f"{label} is invalid JSON") from exc


def parse_order(path: Path, expected_hash: str, label: str) -> tuple[int, ...]:
    require_hash(path, expected_hash, label)
    payload = path.read_bytes()
    try:
        values = tuple(int(row) for row in payload.decode("ascii").splitlines())
    except (UnicodeError, ValueError) as exc:
        raise PreflightError(f"{label} is not a decimal ASCII order") from exc
    if (
        len(payload) != 916
        or len(values) != controller.KEY_BITS
        or set(values) != set(range(1, controller.KEY_BITS + 1))
    ):
        raise PreflightError(f"{label} is not the unique permutation 1..256")
    return values


def require_distinct_copy(copy: Path, origin: Path, label: str) -> None:
    require_regular(copy, f"{label} copy")
    require_regular(origin, f"{label} origin")
    if copy.resolve() == origin.resolve():
        raise PreflightError(f"{label} copy aliases its origin path")
    copy_stat = copy.stat()
    origin_stat = origin.stat()
    if (copy_stat.st_dev, copy_stat.st_ino) == (origin_stat.st_dev, origin_stat.st_ino):
        raise PreflightError(f"{label} copy is a hard-link alias")


def validate_frozen_inputs() -> dict[str, object]:
    natural = parse_order(
        FROZEN_NATURAL_ORDER, NATURAL_ORDER_SHA256, "arm natural feed order"
    )
    o1 = parse_order(FROZEN_O1_ORDER, O1_ORDER_SHA256, "arm O1 selector order")
    origin_natural = parse_order(
        ORIGIN_NATURAL_ORDER, NATURAL_ORDER_SHA256, "origin natural feed order"
    )
    origin_o1 = parse_order(ORIGIN_O1_ORDER, O1_ORDER_SHA256, "origin O1 order")
    require_hash(FROZEN_O1_CAPTURE, O1_CAPTURE_SHA256, "arm O1 capture")
    require_hash(ORIGIN_O1_CAPTURE, O1_CAPTURE_SHA256, "origin O1 capture")
    require_distinct_copy(
        FROZEN_NATURAL_ORDER, ORIGIN_NATURAL_ORDER, "natural feed order"
    )
    require_distinct_copy(FROZEN_O1_ORDER, ORIGIN_O1_ORDER, "O1 selector order")
    require_distinct_copy(FROZEN_O1_CAPTURE, ORIGIN_O1_CAPTURE, "O1 capture")
    if natural != origin_natural or o1 != origin_o1:
        raise PreflightError("arm-private frozen order bytes changed semantics")
    differing_positions = sum(left != right for left, right in zip(natural, o1))
    if differing_positions != 255:
        raise PreflightError("natural and O1 orders do not differ at 255/256 positions")
    capture = strict_json(FROZEN_O1_CAPTURE, "arm O1 capture")
    frozen = object_(capture.get("frozen_order"), "capture frozen order")
    raw_head = frozen.get("order_head32")
    if (
        capture.get("schema") != "o1c0161-frozen-selector-capture-v1"
        or capture.get("attempt_id") != "O1C-0161"
        or capture.get("mutable_source_required_at_execution") is not False
        or frozen.get("generation") != INITIAL_SELECTOR_GENERATION
        or frozen.get("sha256") != O1_ORDER_SHA256
        or frozen.get("bytes") != 916
        or frozen.get("lines") != 256
        or not isinstance(raw_head, list)
        or o1[:32] != tuple(raw_head)
    ):
        raise PreflightError("public O1 selector capture contract differs")
    return {
        "natural_order": artifact(FROZEN_NATURAL_ORDER),
        "natural_origin": artifact(ORIGIN_NATURAL_ORDER),
        "o1_order": artifact(FROZEN_O1_ORDER),
        "o1_origin": artifact(ORIGIN_O1_ORDER),
        "o1_capture": artifact(FROZEN_O1_CAPTURE),
        "o1_capture_origin": artifact(ORIGIN_O1_CAPTURE),
        "initial_selector_generation": INITIAL_SELECTOR_GENERATION,
        "unique_variables": 256,
        "differing_positions": differing_positions,
        "same_variable_set": True,
        "arm_private_copies_are_not_path_or_inode_aliases": True,
    }


def git_output(arguments: Sequence[str]) -> str:
    completed = subprocess.run(
        ["git", *arguments],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    if completed.returncode != 0:
        raise PreflightError(
            f"git provenance command failed: {arguments!r}: {completed.stderr.strip()}"
        )
    return completed.stdout.strip()


def validate_o1c0210_provenance() -> dict[str, object]:
    resolved = git_output(["rev-parse", "51c04b2^{commit}"])
    if resolved != SOURCE_COMMIT:
        raise PreflightError("O1C-0210 source commit identity differs")
    paths = {
        "native_source": NATIVE_SOURCE,
        "native_binary": NATIVE_BINARY,
        "actuator_capsule": ACTUATOR_CAPSULE,
    }
    for label, path in paths.items():
        relative = str(path.relative_to(ROOT))
        blob = git_output(["rev-parse", f"{SOURCE_COMMIT}:{relative}"])
        if blob != SOURCE_BLOBS[label]:
            raise PreflightError(f"O1C-0210 {label} Git blob differs")
        if git_output(["hash-object", relative]) != blob:
            raise PreflightError(f"O1C-0210 {label} worktree source drift")
    return {
        "source_commit": SOURCE_COMMIT,
        "tracked_blob_sha1": dict(SOURCE_BLOBS),
        "worktree_matches_tracked_blobs": True,
    }


def validate_dependencies() -> dict[str, object]:
    for path, expected, label in (
        (NATIVE_SOURCE, NATIVE_SOURCE_SHA256, "O1C-0210 native source"),
        (NATIVE_BINARY, NATIVE_BINARY_SHA256, "O1C-0210 native binary"),
        (ACTUATOR_CAPSULE, ACTUATOR_CAPSULE_SHA256, "O1C-0210 actuator capsule"),
        (BASE_CONTROLLER_SOURCE, BASE_CONTROLLER_SHA256, "O1C-0156 controller"),
        (CNF, CNF_SHA256, "O1C-0167 CNF"),
    ):
        require_hash(path, expected, label)
    if NATIVE_SOURCE.stat().st_size != 41_559:
        raise PreflightError("O1C-0210 native source size differs")
    if NATIVE_BINARY.stat().st_size != 1_346_320 or not os.access(
        NATIVE_BINARY, os.X_OK
    ):
        raise PreflightError("O1C-0210 native binary size or executable mode differs")
    actuator = strict_json(ACTUATOR_CAPSULE, "O1C-0210 actuator capsule")
    if (
        actuator.get("schema")
        != "o1c0210-assumption-feed-crossover-preflight-capsule-v1"
        or actuator.get("attempt_id") != "O1C-0210"
        or actuator.get("decision") != "READY_FOR_FUTURE_ARM_SEALING_NO_LAUNCH"
        or actuator.get("immutable") is not True
    ):
        raise PreflightError("O1C-0210 actuator capsule contract differs")
    return {
        "git_provenance": validate_o1c0210_provenance(),
        "native_source": artifact(NATIVE_SOURCE),
        "native_binary": artifact(NATIVE_BINARY),
        "actuator_capsule": artifact(ACTUATOR_CAPSULE),
        "base_controller": artifact(BASE_CONTROLLER_SOURCE),
        "cnf": artifact(CNF),
    }


def validate_scientific_identity() -> dict[str, object]:
    parent = bytes.fromhex(controller.PARENT_M240_MASK_HEX)
    drop = bytes.fromhex(controller.DROP_MASK_HEX)
    query = controller.mask_difference(parent, drop)
    if (
        controller.mask_width(parent.hex(), "parent mask") != 240
        or controller.variables_from_mask(controller.DROP_MASK_HEX)
        != tuple(sorted(DROP_VARIABLES))
        or query.hex() != controller.QUERY_M238_MASK_HEX
        or controller.mask_width(query.hex(), "query mask") != 238
    ):
        raise PreflightError("O1C-0167 parent/drop/query identity differs")
    return {
        "candidate_hex": controller.CANDIDATE_HEX,
        "parent_exact_clause_mask_hex": controller.PARENT_M240_MASK_HEX,
        "parent_exact_clause_width": 240,
        "parent_exact_clause_sha256": controller.PARENT_M240_CLAUSE_SHA256,
        "attempted_drop_variables": list(DROP_VARIABLES),
        "attempted_drop_mask_hex": controller.DROP_MASK_HEX,
        "query_mask_hex": controller.QUERY_M238_MASK_HEX,
        "query_width": 238,
        "conflict_limit_per_query": controller.CONFLICT_LIMIT,
        "query_limit": controller.MAX_ATTEMPTS,
        "seed": controller.SEED,
        "target_or_reveal_consumed": False,
    }


def semantic_argv() -> list[str]:
    return [
        str(NATIVE_BINARY.relative_to(ROOT)),
        "--cnf",
        str(CNF.relative_to(ROOT)),
        "--candidate-hex",
        controller.CANDIDATE_HEX,
        "--initial-mask-hex",
        controller.PARENT_M240_MASK_HEX,
        "--inject-proven-clause-sha256",
        controller.PARENT_M240_CLAUSE_SHA256,
        "--feed-order",
        str(FROZEN_NATURAL_ORDER.relative_to(ROOT)),
        "--live-order",
        str(RUNTIME_SELECTOR_ORDER.relative_to(ROOT)),
        "--order-metadata",
        str(RUNTIME_SELECTOR_METADATA.relative_to(ROOT)),
        "--conflict-limit",
        str(controller.CONFLICT_LIMIT),
        "--query-limit",
        str(controller.MAX_ATTEMPTS),
        "--seed",
        str(controller.SEED),
        "--assumption-feed-mode",
        "selector-crossover",
        "--assumption-crossover-sequence",
        str(controller.CROSSOVER_SEQUENCE),
    ]


def validate_output_paths(paths: Sequence[Path] = MUTABLE_OUTPUTS) -> dict[str, object]:
    resolved_here = HERE.resolve()
    protected = tuple(path.resolve() for path in PROTECTED_LIVE_DIRS)
    observed: set[Path] = set()
    for path in paths:
        resolved = path.resolve(strict=False)
        try:
            resolved.relative_to(resolved_here)
        except ValueError as exc:
            raise PreflightError(f"mutable output escapes O1C-0213: {path}") from exc
        if any(
            resolved == live_dir or live_dir in resolved.parents
            for live_dir in protected
        ):
            raise PreflightError(f"mutable output aliases an existing live arm: {path}")
        if resolved in observed:
            raise PreflightError(f"mutable outputs alias each other: {path}")
        observed.add(resolved)
        if path.exists() or path.is_symlink():
            raise PreflightError(f"future mutable output already exists: {path}")
        ancestor = path.parent
        while ancestor != ROOT and not ancestor.exists():
            ancestor = ancestor.parent
        if ancestor.is_symlink():
            raise PreflightError(f"mutable output has a symlink ancestor: {path}")
    return {
        "runtime_root": str(RUNTIME_DIR.relative_to(ROOT)),
        "all_paths_arm_private": True,
        "all_paths_unique": True,
        "all_paths_absent": True,
        "existing_live_arm_aliases": False,
        "paths": [str(path.relative_to(ROOT)) for path in paths],
    }


def validate_argv() -> dict[str, object]:
    argv = semantic_argv()
    expected_tail = [
        "--assumption-feed-mode",
        "selector-crossover",
        "--assumption-crossover-sequence",
        "192",
    ]
    if (
        argv[-4:] != expected_tail
        or argv[argv.index("--feed-order") + 1]
        != str(FROZEN_NATURAL_ORDER.relative_to(ROOT))
        or argv[argv.index("--live-order") + 1]
        != str(RUNTIME_SELECTOR_ORDER.relative_to(ROOT))
        or argv[argv.index("--order-metadata") + 1]
        != str(RUNTIME_SELECTOR_METADATA.relative_to(ROOT))
    ):
        raise PreflightError("sealed semantic argv crossover contract differs")
    return {
        "semantic_argv": argv,
        "semantic_argv_sha256": sha256_bytes(canonical(argv)),
        "mode": "selector-crossover",
        "crossover_sequence": controller.CROSSOVER_SEQUENCE,
        "pre_crossover_sequences": [0, 191],
        "post_crossover_first_sequence": 192,
        "scientific_wall_timeout_seconds": None,
    }


def validate_implementation() -> dict[str, object]:
    result: dict[str, object] = {}
    for path in IMPLEMENTATION_FILES:
        result[path.name] = artifact(path)
    return result


def wire_contract() -> dict[str, object]:
    return {
        "schemas": {
            "header": controller.HEADER_SCHEMA,
            "command": controller.COMMAND_SCHEMA,
            "receipt": controller.RECEIPT_SCHEMA,
            "rejection": controller.REJECTION_SCHEMA,
            "footer": controller.FOOTER_SCHEMA,
        },
        "mode": "selector-crossover",
        "cutoff_sequence": controller.CROSSOVER_SEQUENCE,
        "sequence_0_through_191": {
            "assumption_order_source": "natural-feed",
            "assumption_order_sha256": NATURAL_ORDER_SHA256,
            "assumption_count": "must_equal_query_width",
        },
        "sequence_192_and_later": {
            "assumption_order_source": "selector",
            "assumption_order_sha256": O1_ORDER_SHA256,
            "assumption_count": "must_equal_query_width",
        },
        "controller_rejects": [
            "wrong header schema, mode, cutoff, source, limit, seed, or hashes",
            "wrong receipt schema, source, order hash, or assumption count",
            "malformed, duplicate, missing, or out-of-range order",
            "source or binary drift",
            "path aliasing to an existing live arm",
            "absent, malformed, stale, or bypassed future resource gate",
        ],
    }


def build_payload() -> dict[str, object]:
    return {
        "schema": "o1c0213-assumption-crossover-parallel-preflight-payload-v2",
        "attempt_id": ATTEMPT_ID,
        "decision": DECISION,
        "classification": "ZERO_SCIENCE_ARM_PRIVATE_PARALLEL_RUN_PACKAGE",
        "captured_science_calls": 0,
        "scientific_identity": validate_scientific_identity(),
        "wire_contract": wire_contract(),
        "frozen_inputs": validate_frozen_inputs(),
        "dependencies": validate_dependencies(),
        "implementation": validate_implementation(),
        "launch": validate_argv(),
        "output_isolation": validate_output_paths(),
        "resource_gate": {
            "required_immediately_before_any_future_launch": True,
            "present_in_this_preflight_package": False,
            "validated_in_this_preflight": False,
            "launch_authorized": False,
            "bypass_rejected_by_executor": True,
            "parallel_protected_arm_coexistence": True,
            "required_nice": 10,
            "memory_pressure_floor_percent": 20,
            "resource_check_interval_queries": 8,
        },
        "authorization": {
            "go_envelope_created": False,
            "pid_file_created": False,
            "scientific_native_executed": False,
            "solver_called": False,
            "scientific_page_consumed": False,
            "launch_authorized": False,
        },
    }


def write_all(descriptor: int, payload: bytes) -> None:
    offset = 0
    while offset < len(payload):
        written = os.write(descriptor, payload[offset:])
        if written <= 0:
            raise PreflightError("capsule write made no progress")
        offset += written


def write_capsule() -> dict[str, object]:
    existing = sorted(HERE.glob(CAPSULE_GLOB))
    if existing:
        raise PreflightError(
            "immutable O1C-0213 preflight capsule already exists: "
            + ", ".join(path.name for path in existing)
        )
    captured = datetime.now(ZoneInfo("Europe/Berlin")).replace(microsecond=0)
    payload = build_payload()
    payload_sha256 = sha256_bytes(canonical(payload))
    envelope = {
        "schema": CAPSULE_SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "captured_at": captured.isoformat(),
        "decision": DECISION,
        "immutable": True,
        "preflight_payload_sha256": payload_sha256,
        "preflight_payload": payload,
    }
    encoded = canonical(envelope) + b"\n"
    stamp = captured.strftime("%Y%m%dT%H%M%S%z")
    path = HERE / f"{CAPSULE_PREFIX}_{stamp}.json"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o444)
    try:
        write_all(descriptor, encoded)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    directory_descriptor = os.open(HERE, os.O_RDONLY)
    try:
        os.fsync(directory_descriptor)
    finally:
        os.close(directory_descriptor)
    if path.read_bytes() != encoded or path.stat().st_mode & 0o777 != 0o444:
        raise PreflightError("immutable capsule persistence or mode differs")
    return {
        "capsule": artifact(path),
        "decision": DECISION,
        "preflight_payload_sha256": payload_sha256,
        "captured_at": captured.isoformat(),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--write-capsule", action="store_true")
    arguments = parser.parse_args()
    result = write_capsule() if arguments.write_capsule else build_payload()
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
