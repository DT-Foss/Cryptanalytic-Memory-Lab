#!/usr/bin/env python3
"""Narrow reconstructible preflight for the O1C-0236 adaptive arm."""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
from typing import Mapping, Sequence
from zoneinfo import ZoneInfo

import adaptive_assumption_controller as controller
import adaptive_order_policy as policy


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ATTEMPT_ID = "O1C-0236"
DECISION = "READY_FOR_ONE_ADAPTIVE_ARM_AFTER_RESOURCE_GATE"
CAPSULE_SCHEMA = "o1c0236-adaptive-assumption-preflight-capsule-v1"
CAPSULE_GLOB = "O1C0236_ADAPTIVE_ASSUMPTION_PREFLIGHT_CAPSULE_*.json"
CAPSULE_PREFIX = "O1C0236_ADAPTIVE_ASSUMPTION_PREFLIGHT_CAPSULE"

O1C0210_DIR = ROOT / "scratch/o1c0210_assumption_feed_crossover"
O1C0213_DIR = ROOT / "scratch/o1c0213_assumption_crossover_arm_preflight"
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
FROZEN_NATURAL_ORDER = O1C0213_DIR / "FROZEN_NATURAL_FEED_ORDER_20260723.txt"
FROZEN_O1_ORDER = O1C0213_DIR / "FROZEN_O1_SELECTOR_ORDER_20260723.txt"
FROZEN_O1_CAPTURE = O1C0213_DIR / "FROZEN_O1_SELECTOR_CAPTURE_20260723.json"
CONTROL_LIVE = (
    O1C0213_DIR / "runtime/O1C0213_ASSUMPTION_CROSSOVER_LIVE.jsonl"
)

RUNTIME_DIR = HERE / "runtime"
RUNTIME_SELECTOR_ORDER = RUNTIME_DIR / "O1C0236_RUNTIME_SELECTOR_ORDER.txt"
RUNTIME_SELECTOR_METADATA = RUNTIME_DIR / "O1C0236_RUNTIME_SELECTOR_METADATA.json"
LIVE = RUNTIME_DIR / "O1C0236_ADAPTIVE_ASSUMPTION_LIVE.jsonl"
COMMANDS = RUNTIME_DIR / "O1C0236_ADAPTIVE_ASSUMPTION_COMMANDS.jsonl"
ACKS = RUNTIME_DIR / "O1C0236_ADAPTIVE_ASSUMPTION_ACKS.jsonl"
STDERR = RUNTIME_DIR / "O1C0236_ADAPTIVE_ASSUMPTION_STDERR.log"
CHECKPOINT = RUNTIME_DIR / "O1C0236_ADAPTIVE_ASSUMPTION_CHECKPOINT.json"
RESULT = RUNTIME_DIR / "O1C0236_ADAPTIVE_ASSUMPTION_RESULT.json"
RUN_LOCK = RUNTIME_DIR / ".O1C0236_ADAPTIVE_ASSUMPTION_RUNNING"
PID_MANIFEST = RUNTIME_DIR / "O1C0236_ADAPTIVE_ASSUMPTION_PID.json"
RESOURCE_GATE = HERE / "O1C0236_RESOURCE_GATE.json"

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
NATURAL_ORDER_SHA256 = (
    "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"
)
O1_ORDER_SHA256 = "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
O1_CAPTURE_SHA256 = "f77d855ed0093276ca2264035527ad1b0beeebf729ad61defa0143071fd00045"
CONTROL_LIVE_SHA256 = (
    "20b6494e8ce611bde205151728bdadf24cd1f0bc8924cd9d2d73308572d1fe8f"
)
CONTROL_PREFIX_PROJECTION_SHA256 = (
    "4d453b311671c8ade4f68ff6f15cdcbf14993d06a27c94f42a84fc8dc6a0ec9b"
)
INITIAL_SELECTOR_GENERATION = 1698
PROTECTED_PID = 39826
DROP_VARIABLES = (200, 18)

CONTROL_PARITY_FIELDS = (
    "schema",
    "command_sequence",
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
    "assumption_order_source",
    "assumption_order_sha256",
    "assumption_count",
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
    "key_model_hex",
    "public_verification_required",
)

IMPLEMENTATION_FILES = (
    HERE / "adaptive_order_policy.py",
    HERE / "adaptive_assumption_controller.py",
    HERE / "o1c0236_preflight.py",
    HERE / "execute_o1c0236.py",
    HERE / "test_adaptive_order_policy.py",
    HERE / "test_adaptive_assumption_controller.py",
    HERE / "test_o1c0236_integration.py",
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


class PreflightError(RuntimeError):
    """A source, identity, control, path, or wire invariant differs."""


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


def validate_order(order: Sequence[int], label: str) -> tuple[int, ...]:
    values = tuple(order)
    if (
        len(values) != controller.KEY_BITS
        or any(isinstance(value, bool) or not isinstance(value, int) for value in values)
        or set(values) != set(range(1, controller.KEY_BITS + 1))
    ):
        raise PreflightError(f"{label} is not the unique permutation 1..256")
    return values


def order_bytes(order: Sequence[int]) -> bytes:
    values = validate_order(order, "selector order")
    payload = "".join(f"{value}\n" for value in values).encode("ascii")
    if len(payload) != 916:
        raise PreflightError("selector order encoding length differs")
    return payload


def parse_order(path: Path, expected_hash: str, label: str) -> tuple[int, ...]:
    require_hash(path, expected_hash, label)
    payload = path.read_bytes()
    try:
        values = tuple(int(row) for row in payload.decode("ascii").splitlines())
    except (UnicodeError, ValueError) as exc:
        raise PreflightError(f"{label} is not a decimal ASCII order") from exc
    values = validate_order(values, label)
    if order_bytes(values) != payload:
        raise PreflightError(f"{label} order encoding is not canonical")
    return values


def parity_projection(receipt: Mapping[str, object]) -> dict[str, object]:
    missing = [field for field in CONTROL_PARITY_FIELDS if field not in receipt]
    if missing:
        raise PreflightError(
            "receipt omits deterministic parity fields: " + ", ".join(missing)
        )
    return {field: receipt[field] for field in CONTROL_PARITY_FIELDS}


def _read_control_rows() -> list[Mapping[str, object]]:
    require_hash(CONTROL_LIVE, CONTROL_LIVE_SHA256, "O1C-0213 terminal LIVE")
    rows: list[Mapping[str, object]] = []
    try:
        with CONTROL_LIVE.open("rb") as source:
            for index, raw in enumerate(source):
                if not raw.endswith(b"\n"):
                    raise PreflightError(f"control LIVE row {index} is incomplete")
                rows.append(object_(json.loads(raw), f"control LIVE row {index}"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PreflightError("O1C-0213 terminal LIVE is invalid JSONL") from exc
    if len(rows) != 514:
        raise PreflightError("O1C-0213 terminal LIVE row count differs")
    return rows


def control_prefix_receipts() -> tuple[Mapping[str, object], ...]:
    rows = _read_control_rows()
    header = rows[0]
    footer = rows[-1]
    if (
        header.get("schema") != controller.HEADER_SCHEMA
        or header.get("candidate_hex") != controller.CANDIDATE_HEX
        or header.get("initial_mask_hex") != controller.PARENT_M240_MASK_HEX
        or header.get("feed_order_sha256") != NATURAL_ORDER_SHA256
        or header.get("initial_selector_order_sha256") != O1_ORDER_SHA256
        or header.get("conflict_limit_per_query") != controller.CONFLICT_LIMIT
        or header.get("query_limit") != controller.MAX_ATTEMPTS
        or header.get("seed") != controller.SEED
        or header.get("assumption_feed_mode") != "selector-crossover"
        or header.get("assumption_crossover_sequence")
        != controller.CROSSOVER_SEQUENCE
        or header.get("target_or_reveal_consumed") is not False
        or footer.get("schema") != controller.FOOTER_SCHEMA
        or footer.get("query_count") != controller.MAX_ATTEMPTS
        or footer.get("terminal_reason") != "controller_stop"
    ):
        raise PreflightError("O1C-0213 committed control identity differs")
    receipts = tuple(rows[1 : 1 + controller.ADAPTIVE_START])
    if len(receipts) != controller.ADAPTIVE_START:
        raise PreflightError("committed pre-adaptive control prefix length differs")
    projections: list[dict[str, object]] = []
    for sequence, receipt in enumerate(receipts):
        if receipt.get("command_sequence") != sequence:
            raise PreflightError("committed control receipt sequence differs")
        projections.append(parity_projection(receipt))
    if sha256_bytes(canonical(projections)) != CONTROL_PREFIX_PROJECTION_SHA256:
        raise PreflightError("committed control prefix projection differs")
    return receipts


def validate_control() -> dict[str, object]:
    receipts = control_prefix_receipts()
    return {
        "terminal_live": artifact(CONTROL_LIVE),
        "terminal_live_expected_sha256": CONTROL_LIVE_SHA256,
        "prefix_sequences": [0, controller.ADAPTIVE_START - 1],
        "prefix_receipt_count": len(receipts),
        "projection_fields": list(CONTROL_PARITY_FIELDS),
        "projection_sha256": CONTROL_PREFIX_PROJECTION_SHA256,
        "excluded_nondeterministic_fields": ["native_pid", "wall_microseconds"],
        "comparison": "exact-field-equality-before-adaptive-actuation",
    }


def validate_dependencies() -> dict[str, object]:
    for path, expected, label in (
        (NATIVE_SOURCE, NATIVE_SOURCE_SHA256, "O1C-0210 native source"),
        (NATIVE_BINARY, NATIVE_BINARY_SHA256, "O1C-0210 native binary"),
        (ACTUATOR_CAPSULE, ACTUATOR_CAPSULE_SHA256, "O1C-0210 actuator capsule"),
        (BASE_CONTROLLER_SOURCE, BASE_CONTROLLER_SHA256, "O1C-0156 controller"),
        (CNF, CNF_SHA256, "full-round CNF"),
        (FROZEN_NATURAL_ORDER, NATURAL_ORDER_SHA256, "natural order"),
        (FROZEN_O1_ORDER, O1_ORDER_SHA256, "frozen O1 order"),
        (FROZEN_O1_CAPTURE, O1_CAPTURE_SHA256, "frozen O1 capture"),
    ):
        require_hash(path, expected, label)
    if not os.access(NATIVE_BINARY, os.X_OK):
        raise PreflightError("O1C-0210 native binary is not executable")
    natural = parse_order(
        FROZEN_NATURAL_ORDER, NATURAL_ORDER_SHA256, "natural feed order"
    )
    o1 = parse_order(FROZEN_O1_ORDER, O1_ORDER_SHA256, "frozen O1 order")
    if set(natural) != set(o1):
        raise PreflightError("natural and O1 orders do not share the variable set")
    return {
        "native_source": artifact(NATIVE_SOURCE),
        "native_binary": artifact(NATIVE_BINARY),
        "actuator_capsule": artifact(ACTUATOR_CAPSULE),
        "base_controller": artifact(BASE_CONTROLLER_SOURCE),
        "cnf": artifact(CNF),
        "natural_order": artifact(FROZEN_NATURAL_ORDER),
        "o1_order": artifact(FROZEN_O1_ORDER),
        "o1_capture": artifact(FROZEN_O1_CAPTURE),
        "same_full_variable_set": True,
    }


def validate_scientific_identity() -> dict[str, object]:
    parent = bytes.fromhex(controller.PARENT_M240_MASK_HEX)
    drop = bytes.fromhex(controller.DROP_MASK_HEX)
    query = controller.mask_difference(parent, drop)
    query_variables = controller.variables_from_mask(query.hex())
    if (
        controller.mask_width(parent.hex(), "parent mask") != 240
        or controller.variables_from_mask(controller.DROP_MASK_HEX)
        != tuple(sorted(DROP_VARIABLES))
        or query.hex() != controller.QUERY_M238_MASK_HEX
        or controller.mask_width(query.hex(), "query mask") != 238
        or len(query_variables) != 238
    ):
        raise PreflightError("M238 scientific identity differs")
    return {
        "relation": "full-round ChaCha20 eight-block public CNF",
        "candidate_hex": controller.CANDIDATE_HEX,
        "parent_exact_clause_mask_hex": controller.PARENT_M240_MASK_HEX,
        "parent_exact_clause_width": 240,
        "parent_exact_clause_sha256": controller.PARENT_M240_CLAUSE_SHA256,
        "attempted_drop_variables": list(DROP_VARIABLES),
        "attempted_drop_mask_hex": controller.DROP_MASK_HEX,
        "query_mask_hex": controller.QUERY_M238_MASK_HEX,
        "query_width": 238,
        "query_variables": list(query_variables),
        "conflict_limit_per_query": controller.CONFLICT_LIMIT,
        "query_limit": controller.MAX_ATTEMPTS,
        "seed": controller.SEED,
        "target_or_reveal_consumed": False,
    }


def validate_policy_schedule() -> dict[str, object]:
    base = parse_order(FROZEN_O1_ORDER, O1_ORDER_SHA256, "frozen O1 order")
    query_variables = controller.variables_from_mask(controller.QUERY_M238_MASK_HEX)
    state = policy.AdaptiveOrderPolicy(base, query_variables)
    if any(
        state.order_sha256(sequence) != O1_ORDER_SHA256
        for sequence in range(controller.ADAPTIVE_START)
    ):
        raise PreflightError("policy changes the selector before r200")
    adaptive_sha = state.order_sha256(controller.ADAPTIVE_START)
    validate_order(
        state.order_for_sequence(controller.ADAPTIVE_START),
        "first adaptive policy order",
    )
    description = state.describe()
    bounded = object_(description.get("bounded_state"), "policy bounded state")
    if (
        bounded.get("carrier_count") != 238
        or bounded.get("current_block_rows_max") != 8
        or bounded.get("failure_hash_ring_max") != 8
        or bounded.get("adaptive_start") != 200
        or bounded.get("exploit_start") != 504
    ):
        raise PreflightError("bounded adaptive policy contract differs")
    return {
        "natural_sequences": [0, 191],
        "static_o1_sequences": [192, 199],
        "adaptive_probe_sequences": [200, 503],
        "final_exploit_sequences": [504, 511],
        "static_o1_order_sha256": O1_ORDER_SHA256,
        "first_adaptive_order_sha256": adaptive_sha,
        "first_adaptive_order_differs": adaptive_sha != O1_ORDER_SHA256,
        "policy_state": description,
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


def validate_argv() -> dict[str, object]:
    argv = semantic_argv()
    if (
        argv[-4:]
        != [
            "--assumption-feed-mode",
            "selector-crossover",
            "--assumption-crossover-sequence",
            "192",
        ]
        or argv[argv.index("--live-order") + 1]
        != str(RUNTIME_SELECTOR_ORDER.relative_to(ROOT))
        or argv[argv.index("--order-metadata") + 1]
        != str(RUNTIME_SELECTOR_METADATA.relative_to(ROOT))
    ):
        raise PreflightError("semantic argv differs")
    return {
        "semantic_argv": argv,
        "semantic_argv_sha256": sha256_bytes(canonical(argv)),
        "native_solver_threads": 1,
        "nice": 10,
        "gpu_mps_metal_enabled": False,
        "rss_target_bytes": 1_073_741_824,
        "scientific_wall_timeout_seconds": None,
    }


def validate_output_paths(paths: Sequence[Path] = MUTABLE_OUTPUTS) -> dict[str, object]:
    resolved_here = HERE.resolve()
    observed: set[Path] = set()
    for path in paths:
        resolved = path.resolve(strict=False)
        try:
            resolved.relative_to(resolved_here)
        except ValueError as exc:
            raise PreflightError(f"mutable output escapes O1C-0236: {path}") from exc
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
        "paths": [str(path.relative_to(ROOT)) for path in paths],
    }


def validate_implementation() -> dict[str, object]:
    return {path.name: artifact(path) for path in IMPLEMENTATION_FILES}


def wire_contract() -> dict[str, object]:
    return {
        "native_contract": "reused O1C-0210 selector-crossover binary",
        "schemas": {
            "header": controller.HEADER_SCHEMA,
            "command": controller.COMMAND_SCHEMA,
            "receipt": controller.RECEIPT_SCHEMA,
            "rejection": controller.REJECTION_SCHEMA,
            "footer": controller.FOOTER_SCHEMA,
        },
        "publication_order": [
            "receipt ingested exactly once",
            "next full order atomically replaced and fsynced",
            "matching metadata atomically replaced and fsynced",
            "controller ACK validates generation and SHA",
            "ACK appended and fsynced",
            "next command may be dispatched",
        ],
        "fail_closed": [
            "missing, duplicate, out-of-range, or wrong-set order variables",
            "order bytes and metadata SHA mismatch",
            "stale generation, source, sequence, command echo, or receipt hash",
            "pre-adaptive deterministic control parity mismatch",
            "implementation or dependency source drift",
            "absent, malformed, stale, or bypassed resource gate",
        ],
    }


def build_payload() -> dict[str, object]:
    return {
        "schema": "o1c0236-adaptive-assumption-preflight-payload-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": DECISION,
        "classification": "ZERO_SCIENCE_ADAPTIVE_ARM_PACKAGE",
        "captured_science_calls": 0,
        "scientific_identity": validate_scientific_identity(),
        "policy_schedule": validate_policy_schedule(),
        "committed_control": validate_control(),
        "wire_contract": wire_contract(),
        "dependencies": validate_dependencies(),
        "implementation": validate_implementation(),
        "launch": validate_argv(),
        "output_isolation": validate_output_paths(),
        "resource_gate": {
            "required_before_launch": True,
            "present_in_preflight": False,
            "single_additional_cpu_required": True,
            "available_memory_minimum_bytes": 1_073_741_824,
            "rss_target_bytes": 1_073_741_824,
            "protected_pid_read_only": PROTECTED_PID,
            "required_nice": 10,
            "solver_threads": 1,
            "gpu_mps_metal_enabled": False,
            "resource_wait_enabled": True,
        },
        "authorization": {
            "scientific_native_executed": False,
            "solver_called": False,
            "launch_authorized": False,
            "target_or_reveal_consumed": False,
        },
    }


def _write_all(descriptor: int, payload: bytes) -> None:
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
            "immutable O1C-0236 preflight capsule already exists: "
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
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o444,
    )
    try:
        _write_all(descriptor, encoded)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    directory = os.open(HERE, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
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
