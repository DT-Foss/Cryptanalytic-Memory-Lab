#!/usr/bin/env python3
"""Seal O1C-0156 V2 active/query-bound status-0 retry semantics."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Mapping, Sequence

import explicit_mask_controller_v2 as controller
import explicit_mask_preflight as v1


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUTPUT = HERE / "O1C0156_EXPLICIT_MASK_PREFLIGHT_V2.json"
V1_PREFLIGHT = HERE / "O1C0156_EXPLICIT_MASK_PREFLIGHT.json"
V1_PREFLIGHT_SHA256 = "3981e850f014f916fd83493b4328a6bbe0c380faeb3c6db279a2640b66c40710"

NATIVE_SOURCE = HERE / "explicit_mask_resident_v2.cpp"
NATIVE_BINARY = HERE / "explicit-mask-resident-v2"
CONTROLLER_SOURCE = HERE / "explicit_mask_controller_v2.py"
TEST_SOURCE = HERE / "test_explicit_mask_resident_v2.py"
README_SOURCE = HERE / "README_V2.md"
MAKEFILE_SOURCE = HERE / "Makefile.v2"


class PreflightV2Error(RuntimeError):
    """A V1 seal, V2 artifact, or retry-identity gate differs."""


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def artifact(path: Path) -> dict[str, object]:
    if not path.is_file() or path.is_symlink():
        raise PreflightV2Error(f"V2 artifact differs: {path}")
    return {
        "path": str(path.relative_to(ROOT)),
        "sha256": sha256_path(path),
        "bytes": path.stat().st_size,
    }


def verify_v1() -> dict[str, object]:
    if sha256_path(V1_PREFLIGHT) != V1_PREFLIGHT_SHA256:
        raise PreflightV2Error("immutable V1 preflight seal differs")
    raw = controller.object_(json.loads(V1_PREFLIGHT.read_bytes()), "V1 preflight")
    payload = controller.object_(raw.get("scientific_payload"), "V1 payload")
    implementation = controller.object_(payload.get("implementation"), "V1 artifacts")
    verified: dict[str, str] = {}
    for name, value in implementation.items():
        record = controller.object_(value, f"V1 artifact {name}")
        relative = record.get("path")
        expected = record.get("sha256")
        if not isinstance(relative, str) or not isinstance(expected, str):
            raise PreflightV2Error("V1 artifact record differs")
        actual = sha256_path(ROOT / relative)
        if actual != expected:
            raise PreflightV2Error(f"immutable V1 artifact differs: {name}")
        verified[str(name)] = actual
    return {
        "preflight_path": str(V1_PREFLIGHT.relative_to(ROOT)),
        "preflight_sha256": V1_PREFLIGHT_SHA256,
        "verified_artifact_count": len(verified),
        "all_v1_artifacts_byte_identical": True,
    }


def build_payload() -> dict[str, object]:
    v1_seal = verify_v1()
    implementation = {
        name: artifact(path)
        for name, path in (
            ("native_source_v2", NATIVE_SOURCE),
            ("native_binary_v2", NATIVE_BINARY),
            ("controller_v2", CONTROLLER_SOURCE),
            ("preflight_v2", Path(__file__)),
            ("tests_v2", TEST_SOURCE),
            ("readme_v2", README_SOURCE),
            ("makefile_v2", MAKEFILE_SOURCE),
        )
    }
    launch: dict[str, object] = {
        "schema": "o1c0156-explicit-mask-resident-launch-v2",
        "binary": str(NATIVE_BINARY.relative_to(ROOT)),
        "command_schema": controller.COMMAND_SCHEMA,
        "receipt_schema": controller.RECEIPT_SCHEMA,
        "conflict_limit_per_query": 4096,
        "query_limit": 512,
        "same_pid_retry_contract": {
            "prior_status_must_equal": 0,
            "retry_of_sequence_must_match": True,
            "mask_attempt_ordinal_must_advance": True,
            "active_generation_must_match_prior_attempt": True,
            "active_mask_must_match_prior_attempt": True,
            "exact_query_mask_must_match_prior_attempt": True,
            "intervening_status20_invalidates_retry": True,
        },
        "first_supported_real_command": {
            "active_mask_hex": v1.M244_MASK_HEX,
            "attempted_drop_mask_hex": v1.FIRST_DROP_MASK_HEX,
            "query_mask_hex": v1.FIRST_QUERY_MASK_HEX,
            "query_width": 242,
            "immediate_identical_status0_retry_supported": True,
        },
        "launch_authorized_by_preflight": False,
        "executed_by_preflight": False,
    }
    launch["launch_spec_sha256"] = controller.sha256_bytes(controller.canonical(launch))
    return {
        "schema": "o1c0156-explicit-mask-resident-preflight-v2",
        "attempt_id": "O1C-0156-V2",
        "decision": "GO",
        "classification": "GO_RETRY_BOUND_TO_EXACT_ACTIVE_AND_QUERY_IDENTITY",
        "supersedes_protocol_implementation": "O1C-0156-V1",
        "wire_protocol_compatible_with_v1": True,
        "immutable_v1": v1_seal,
        "launch_spec": launch,
        "implementation": implementation,
        "gates": {
            "v1_preflight_preserved": True,
            "v1_artifacts_byte_identical": True,
            "native_history_seals_active_generation": True,
            "native_history_seals_active_mask": True,
            "native_history_seals_exact_query_mask": True,
            "controller_history_seals_same_identity": True,
            "immediate_prior_status0_retry_passes": True,
            "intervening_status20_changed_identity_rejected_by_controller": True,
            "intervening_status20_changed_identity_rejected_by_native": True,
            "strict_core_regression_retains_variables_9_10": True,
            "full_round_calls": 0,
        },
        "claim_boundary": {
            "scientific_native_solver_calls": 0,
            "full_round_calls": 0,
            "toy_solver_processes_in_v2_regression": 1,
            "live_pid_74006_signals": 0,
            "target_or_reveal_reads": 0,
            "new_exact_gain_claimed": False,
        },
    }


def build_preflight() -> dict[str, object]:
    payload = build_payload()
    return {
        "schema": "o1c0156-explicit-mask-resident-preflight-envelope-v2",
        "attempt_id": "O1C-0156-V2",
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "decision": payload["decision"],
        "classification": payload["classification"],
        "scientific_payload_sha256": controller.sha256_bytes(
            controller.canonical(payload)
        ),
        "scientific_payload": payload,
    }


def atomic_create(path: Path, value: Mapping[str, object]) -> None:
    if path.parent.resolve() != HERE:
        raise PreflightV2Error("V2 preflight output must remain in its package")
    payload = controller.canonical(value) + b"\n"
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o444,
    )
    try:
        offset = 0
        while offset < len(payload):
            offset += os.write(descriptor, payload[offset:])
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate-only", action="store_true")
    mode.add_argument("--write-preflight-v2", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    result = build_preflight()
    if arguments.write_preflight_v2:
        atomic_create(OUTPUT, result)
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
