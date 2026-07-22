#!/usr/bin/env python3
"""Seal O1C-0158 resident same-M242 proof-state compounding without running it."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
O1C0156 = ROOT / "scratch/o1c0156_explicit_mask_resident"
O1C0157 = ROOT / "scratch/o1c0157_m244_p009_p010"
if str(O1C0156) not in sys.path:
    sys.path.insert(0, str(O1C0156))
if str(O1C0157) not in sys.path:
    sys.path.insert(0, str(O1C0157))

import explicit_mask_controller_v2 as controller  # noqa: E402  # pyright: ignore[reportMissingImports]
import o1c0157_preflight as pair_probe  # noqa: E402  # pyright: ignore[reportMissingImports]


ATTEMPT_ID = "O1C-0158"
RUN_DATE = "20260722"
MAX_ATTEMPTS = 128
INITIAL_SELECTOR_GENERATION = 1
SELECTOR_SCHEMA = "o1-256-living-core-selector-order-v1"

CANDIDATE_HEX = pair_probe.CANDIDATE_HEX
M244_MASK_HEX = pair_probe.M244_MASK_HEX
DROP_MASK_HEX = pair_probe.DROP_MASK_HEX
M242_MASK_HEX = pair_probe.M242_MASK_HEX
M244_CLAUSE_SHA256 = pair_probe.M244_CLAUSE_SHA256
M242_CLAUSE_SHA256 = pair_probe.M242_CLAUSE_SHA256
CNF = pair_probe.CNF
CNF_SHA256 = pair_probe.CNF_SHA256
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
PAIR_PROJECTION_SOURCE = O1C0157 / "o1c0157_preflight.py"
BASELINE_RESULT = O1C0157 / "O1C0157_M244_P009_P010_RESULT_20260722.json"
BASELINE_RESULT_SHA256 = (
    "c7b463cb21f5012abc9efd61e555e331266abcc0f6dc6341e8042919ecae844b"
)
PUBLIC_VIEW_SOURCE = ROOT / "scratch/full256_k44_assumption_core_screen.py"
CHACHA_SOURCE = ROOT / "src/o1_crypto_lab/chacha_trace.py"

EXECUTOR = HERE / "execute_o1c0158.py"
TEST_SOURCE = HERE / "test_o1c0158_resident.py"
README = HERE / "README.md"
MAKEFILE = HERE / "Makefile"
PREFLIGHT_SOURCE = Path(__file__)

PREFIX = f"O1C0158_RESIDENT_M242_COMPOUNDING_{RUN_DATE}"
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
    """A sealed dependency, scientific input, or claim boundary differs."""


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


def object_(value: object, label: str) -> Mapping[str, object]:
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


def strict_canonical_object(path: Path, label: str) -> Mapping[str, object]:
    try:
        raw = path.read_bytes()
        parsed = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PreflightError(f"{label} is unavailable or invalid") from exc
    if raw != canonical(parsed) + b"\n":
        raise PreflightError(f"{label} is not canonical JSON")
    return object_(parsed, label)


def initial_metadata() -> dict[str, object]:
    return {
        "schema": SELECTOR_SCHEMA,
        "generation": INITIAL_SELECTOR_GENERATION,
        "order_sha256": FEED_ORDER_SHA256,
    }


def validate_o1c0156_v2() -> dict[str, object]:
    expected_artifacts = {
        "native_source_v2": (NATIVE_SOURCE, NATIVE_SOURCE_SHA256),
        "native_binary_v2": (NATIVE_BINARY, NATIVE_BINARY_SHA256),
        "controller_v2": (CONTROLLER_SOURCE, CONTROLLER_SOURCE_SHA256),
        "immutable_preflight_v2": (
            O1C0156_V2_PREFLIGHT,
            O1C0156_V2_PREFLIGHT_SHA256,
        ),
    }
    for name, (path, expected_sha256) in expected_artifacts.items():
        if (
            not path.is_file()
            or path.is_symlink()
            or sha256_path(path) != expected_sha256
        ):
            raise PreflightError(f"immutable O1C-0156 V2 artifact differs: {name}")
    envelope = strict_canonical_object(O1C0156_V2_PREFLIGHT, "O1C-0156 V2 preflight")
    payload = object_(envelope.get("scientific_payload"), "O1C-0156 V2 payload")
    launch = object_(payload.get("launch_spec"), "O1C-0156 V2 launch spec")
    retry = object_(launch.get("same_pid_retry_contract"), "O1C-0156 V2 retry contract")
    if (
        envelope.get("schema") != "o1c0156-explicit-mask-resident-preflight-envelope-v2"
        or envelope.get("attempt_id") != "O1C-0156-V2"
        or envelope.get("decision") != "GO"
        or payload.get("schema") != "o1c0156-explicit-mask-resident-preflight-v2"
        or envelope.get("scientific_payload_sha256") != O1C0156_V2_PAYLOAD_SHA256
        or sha256_bytes(canonical(payload)) != O1C0156_V2_PAYLOAD_SHA256
        or launch.get("binary") != str(NATIVE_BINARY.relative_to(ROOT))
        or launch.get("command_schema") != controller.COMMAND_SCHEMA
        or launch.get("receipt_schema") != controller.RECEIPT_SCHEMA
        or retry.get("prior_status_must_equal") != 0
        or retry.get("active_generation_must_match_prior_attempt") is not True
        or retry.get("active_mask_must_match_prior_attempt") is not True
        or retry.get("exact_query_mask_must_match_prior_attempt") is not True
        or retry.get("intervening_status20_invalidates_retry") is not True
    ):
        raise PreflightError("immutable O1C-0156 V2 retry contract differs")
    return {
        "preflight": artifact(O1C0156_V2_PREFLIGHT),
        "scientific_payload_sha256": O1C0156_V2_PAYLOAD_SHA256,
        "wire_command_schema": controller.COMMAND_SCHEMA,
        "wire_receipt_schema": controller.RECEIPT_SCHEMA,
        "immediate_prior_status0_retry_same_identity_required": True,
    }


def validate_inputs() -> dict[str, object]:
    if (
        not CNF.is_file()
        or CNF.is_symlink()
        or sha256_path(CNF) != CNF_SHA256
        or not FEED_ORDER.is_file()
        or FEED_ORDER.is_symlink()
        or sha256_path(FEED_ORDER) != FEED_ORDER_SHA256
    ):
        raise PreflightError("CNF or natural feed/order seal differs")
    if (
        controller.mask_from_variables((9, 10)) != DROP_MASK_HEX
        or controller.mask_difference(
            bytes.fromhex(M244_MASK_HEX), bytes.fromhex(DROP_MASK_HEX)
        ).hex()
        != M242_MASK_HEX
        or controller.mask_width(M244_MASK_HEX, "M244") != 244
        or controller.mask_width(M242_MASK_HEX, "M242") != 242
        or pair_probe.clause_sha256(CANDIDATE_HEX, M244_MASK_HEX) != M244_CLAUSE_SHA256
        or pair_probe.clause_sha256(CANDIDATE_HEX, M242_MASK_HEX) != M242_CLAUSE_SHA256
    ):
        raise PreflightError("sealed M244-minus-{9,10} identity differs")
    baseline = strict_canonical_object(BASELINE_RESULT, "O1C-0157 baseline")
    native = object_(baseline.get("native_record"), "O1C-0157 native record")
    if (
        sha256_path(BASELINE_RESULT) != BASELINE_RESULT_SHA256
        or baseline.get("attempt_id") != "O1C-0157"
        or baseline.get("status") != 0
        or baseline.get("classification") != "UNKNOWN_TELEMETRY_ONLY"
        or native.get("status") != 0
        or native.get("query_mask_hex") != M242_MASK_HEX
        or native.get("attempted_drop_mask_hex") != DROP_MASK_HEX
        or native.get("delta_conflicts") != 4096
    ):
        raise PreflightError("immutable cold O1C-0157 status0 baseline differs")
    projection = pair_probe.exact_projection(M242_MASK_HEX)
    if (
        projection.get("existing_union_keys") != 5120
        or projection.get("marginal_new_keys") != 12288
        or projection.get("projected_union_keys") != 17408
    ):
        raise PreflightError("sealed 5,120-key attic projection differs")
    return {
        "cold_baseline_result": artifact(BASELINE_RESULT),
        "cold_baseline_status": 0,
        "cold_baseline_query_wall_microseconds": native.get("wall_microseconds"),
        "cold_baseline_delta_conflicts": native.get("delta_conflicts"),
        "cold_baseline_delta_decisions": native.get("delta_decisions"),
        "cold_baseline_delta_propagations": native.get("delta_propagations"),
        "conditional_exact_M242_projection": projection,
    }


def semantic_argv() -> list[str]:
    return [
        str(NATIVE_BINARY.relative_to(ROOT)),
        "--cnf",
        str(CNF.relative_to(ROOT)),
        "--candidate-hex",
        CANDIDATE_HEX,
        "--initial-mask-hex",
        M244_MASK_HEX,
        "--inject-proven-clause-sha256",
        M244_CLAUSE_SHA256,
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
    resident_v2 = validate_o1c0156_v2()
    cold = validate_inputs()
    implementation_paths = {
        "executor": EXECUTOR,
        "preflight_source": PREFLIGHT_SOURCE,
        "tests": TEST_SOURCE,
        "protocol_only_toy": HERE / "toy_explicit_mask_resident.py",
        "readme": README,
        "makefile": MAKEFILE,
    }
    dependencies = {
        "o1c0156_native_source": NATIVE_SOURCE,
        "o1c0156_native_binary": NATIVE_BINARY,
        "o1c0156_controller": CONTROLLER_SOURCE,
        "o1c0156_v2_preflight": O1C0156_V2_PREFLIGHT,
        "o1c0132_embedded_native_source": EMBEDDED_NATIVE_SOURCE,
        "o1c0157_projection_source": PAIR_PROJECTION_SOURCE,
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
        "private_selector_order": PRIVATE_ORDER,
        "private_selector_metadata": PRIVATE_METADATA,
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
        "same_query_every_attempt": M242_MASK_HEX,
        "same_attempted_drop_every_attempt": DROP_MASK_HEX,
        "retry_requires_exact_prior_status0_receipt": True,
        "outputs": {
            name: str(path.relative_to(ROOT)) for name, path in outputs.items()
        },
        "overwrite_policy": "O_EXCL refusal for every first-owned output",
    }
    launch["launch_spec_sha256"] = sha256_bytes(canonical(launch))
    return {
        "schema": "o1c0158-resident-m242-compounding-preflight-v1",
        "attempt_id": ATTEMPT_ID,
        "decision": "GO",
        "classification": "GO_RESIDENT_SAME_M242_PROOF_STATE_COMPOUNDING",
        "formula": {
            "identity": "immutable A518B K4,4 Full-Round eight-block CNF",
            "path": str(CNF.relative_to(ROOT)),
            "sha256": CNF_SHA256,
            "candidate_hex": CANDIDATE_HEX,
        },
        "query": {
            "injected_exact_clause_mask_hex": M244_MASK_HEX,
            "injected_exact_clause_width": 244,
            "injected_exact_clause_sha256": M244_CLAUSE_SHA256,
            "attempted_drop_variables": [9, 10],
            "attempted_drop_mask_hex": DROP_MASK_HEX,
            "query_mask_hex": M242_MASK_HEX,
            "query_width": 242,
            "query_clause_sha256": M242_CLAUSE_SHA256,
            "conflict_limit_per_attempt": 4096,
            "maximum_attempts": MAX_ATTEMPTS,
            "seed": 0,
        },
        "cold_discriminator": cold,
        "resident_dependency": resident_v2,
        "selector": {
            "private_copy_source": str(FEED_ORDER.relative_to(ROOT)),
            "initial_order_sha256": FEED_ORDER_SHA256,
            "initial_metadata": initial_metadata(),
            "initial_metadata_sha256": sha256_bytes(metadata_bytes),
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
            "status20": (
                "ACK receipt, compute exact core projection against sealed 5120-key "
                "attic, then graceful stop; no cross-query-transfer claim"
            ),
            "status10": (
                "ACK receipt, independently recompute all eight public ChaCha20 "
                "blocks, then graceful stop; recovery claim only on PASS"
            ),
            "status0_before_128": "ACK then explicit same-mask retry in same PID",
            "status0_at_128": "ACK then graceful controller stop",
        },
        "claim_boundary": {
            "scientific_native_solver_calls": 0,
            "full_round_calls": 0,
            "target_or_reveal_reads": 0,
            "new_exact_gain_claimed": False,
            "key_recovery_claimed": False,
            "cross_query_transfer_claimed": False,
            "only_hypothesis_under_test": (
                "same-query resident surviving-proof-state compounding versus the "
                "sealed immutable cold O1C-0157 status0 receipt"
            ),
        },
    }


def build_preflight() -> dict[str, object]:
    payload = build_payload()
    return {
        "schema": "o1c0158-resident-m242-compounding-preflight-envelope-v1",
        "attempt_id": ATTEMPT_ID,
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "decision": payload["decision"],
        "classification": payload["classification"],
        "scientific_payload_sha256": sha256_bytes(canonical(payload)),
        "scientific_payload": payload,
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
    result = build_preflight()
    if arguments.write_preflight:
        atomic_create(PREFLIGHT_RESULT, canonical(result) + b"\n")
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
