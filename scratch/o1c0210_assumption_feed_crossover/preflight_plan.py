#!/usr/bin/env python3
"""Zero-science preflight plan for a future O1C-0210 crossover arm."""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
from typing import Any
from zoneinfo import ZoneInfo

import generate_native


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE_SOURCE = (
    ROOT / "scratch/o1c0156_explicit_mask_resident/explicit_mask_resident_v2.cpp"
)
BASE_BINARY = ROOT / "scratch/o1c0156_explicit_mask_resident/explicit-mask-resident-v2"
EMBEDDED_SOURCE = (
    ROOT / "scratch/o1c0132_live_adaptive_core/cadical_live_adaptive_core_shrinker.cpp"
)
GENERATED_SOURCE = HERE / "explicit_mask_resident_crossover.cpp"
GENERATED_BINARY = HERE / "explicit-mask-resident-crossover"
UNIT_BINARY = HERE / "test-assumption-feed-crossover"
ACTUATOR_HEADER = HERE / "assumption_feed_crossover.hpp"

BASE_SOURCE_SHA256 = "8d3ae527a43c61a02e8e096048528022acb5d40b9307148ba588447b3d2d8281"
BASE_BINARY_SHA256 = "4748f08a1c90140f252b25b509a38ef95ce99afea1cec785b75a0176b16e7fb9"
EMBEDDED_SOURCE_SHA256 = (
    "c78471c0f7d7871dbea397d4386cd389a21136317706f2d8136be199af19cb2c"
)
CROSSOVER_SEQUENCE = 192
CAPSULE_GLOB = "O1C0210_ASSUMPTION_FEED_CROSSOVER_PREFLIGHT_CAPSULE_*.json"


class PreflightError(RuntimeError):
    pass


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


def artifact(path: Path) -> dict[str, Any]:
    require_regular(path, str(path))
    return {
        "path": str(path.relative_to(ROOT)),
        "sha256": sha256_path(path),
        "bytes": path.stat().st_size,
    }


def validate_generated_native() -> dict[str, Any]:
    digest = generate_native.generate(GENERATED_SOURCE, check=True)
    require_regular(GENERATED_BINARY, "isolated crossover native binary")
    require_regular(ACTUATOR_HEADER, "assumption-feed actuator header")
    source = GENERATED_SOURCE.read_text(encoding="utf-8")
    header = ACTUATOR_HEADER.read_text(encoding="utf-8")
    required_fragments = (
        "o1c0210::feed_solver_assumptions(",
        "solver_, arguments_.assumption_feed_policy, command.sequence",
        "std::span<const int>(feed_order_.variables)",
        "std::span<const int>(selector.variables)",
        "assumption_order_source",
        "assumption_order_sha256",
        "--assumption-feed-mode",
        "--assumption-crossover-sequence",
    )
    missing = [fragment for fragment in required_fragments if fragment not in source]
    if missing:
        raise PreflightError(f"generated actuator fragments are absent: {missing}")
    if "solver_.assume(literal);" in source:
        raise PreflightError(
            "legacy static direct solver.assume loop remains in generated source"
        )
    if (
        "constexpr uint64_t kFrozenCrossoverSequence = 192U;" not in header
        or "*policy.crossover_sequence != kFrozenCrossoverSequence" not in header
    ):
        raise PreflightError("native actuator does not freeze crossover at r192")
    return {
        "source": artifact(GENERATED_SOURCE),
        "binary": artifact(GENERATED_BINARY),
        "actuator_header": artifact(ACTUATOR_HEADER),
        "reproduced_source_sha256": digest,
        "base_source_sha256": BASE_SOURCE_SHA256,
    }


def validate_unit_contract() -> dict[str, Any]:
    require_regular(UNIT_BINARY, "actuator unit-test binary")
    completed = subprocess.run(
        [str(UNIT_BINARY)],
        cwd=HERE,
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    expected = (
        "PASS: natural r0..191, selector r192+, identical mask/set, "
        "solver.assume actuator, fail-closed order validation"
    )
    if completed.returncode != 0 or completed.stdout.strip() != expected:
        raise PreflightError(
            "actuator unit contract failed: "
            f"rc={completed.returncode} stdout={completed.stdout!r} "
            f"stderr={completed.stderr!r}"
        )
    return {
        "binary": artifact(UNIT_BINARY),
        "pre_crossover_last_sequence": 191,
        "crossover_first_sequence": CROSSOVER_SEQUENCE,
        "natural_default_preserved": True,
        "selector_order_reaches_solver_assume": True,
        "query_mask_and_selected_variable_set_identical": True,
        "duplicate_selector_rejected": True,
        "missing_selector_rejected": True,
        "out_of_range_selector_rejected": True,
        "non_192_crossover_rejected": True,
    }


def validate_zero_science_isolation() -> dict[str, Any]:
    require_hash(BASE_SOURCE, BASE_SOURCE_SHA256, "protected O1C-0156 V2 source")
    require_hash(BASE_BINARY, BASE_BINARY_SHA256, "protected O1C-0156 V2 binary")
    require_hash(
        EMBEDDED_SOURCE,
        EMBEDDED_SOURCE_SHA256,
        "protected embedded resident source",
    )
    for output in (GENERATED_SOURCE, GENERATED_BINARY, UNIT_BINARY):
        try:
            output.resolve().relative_to(HERE)
        except ValueError as exc:
            raise PreflightError(
                "an O1C-0210 output escapes its isolated directory"
            ) from exc
    return {
        "protected_artifacts_verified_unchanged": {
            "o1c0156_source": {
                "path": str(BASE_SOURCE.relative_to(ROOT)),
                "sha256": BASE_SOURCE_SHA256,
            },
            "o1c0156_binary": {
                "path": str(BASE_BINARY.relative_to(ROOT)),
                "sha256": BASE_BINARY_SHA256,
            },
            "embedded_resident_source": {
                "path": str(EMBEDDED_SOURCE.relative_to(ROOT)),
                "sha256": EMBEDDED_SOURCE_SHA256,
            },
        },
        "all_build_outputs_inside": str(HERE.relative_to(ROOT)),
        "private_selector_payload_read": False,
        "scientific_native_executed": False,
        "scientific_run_launched": False,
        "process_signalled_or_stopped": False,
    }


def build_plan(check: bool) -> dict[str, Any]:
    validations: dict[str, Any] | None = None
    if check:
        validations = {
            "zero_science_isolation": validate_zero_science_isolation(),
            "native_actuator": validate_generated_native(),
            "unit_contract": validate_unit_contract(),
        }
    return {
        "schema": "o1c0210-assumption-feed-crossover-preflight-plan-v1",
        "attempt_id": "O1C-0210",
        "status": "IMPLEMENTED_ZERO_SCIENCE_NOT_AUTHORIZED_TO_LAUNCH",
        "purpose": (
            "future isolated resident arm with natural assumptions for r0..191 "
            "and frozen-selector assumptions beginning at r192"
        ),
        "policy": {
            "default_mode": "natural",
            "opt_in_mode": "selector-crossover",
            "crossover_sequence": CROSSOVER_SEQUENCE,
            "pre_crossover_sequences": {"minimum": 0, "maximum": 191},
            "post_crossover_first_sequence": CROSSOVER_SEQUENCE,
            "query_mask_changes_at_crossover": False,
            "selected_variable_set_changes_at_crossover": False,
            "candidate_literals_change_at_crossover": False,
            "solver_assume_call_order_changes_at_crossover": True,
        },
        "future_arm_required_seals": [
            "new cold native PID and new CaDiCaL instance",
            "new arm-private output, command, ACK, checkpoint, and selector paths",
            "public frozen selector capture and full 256-variable order hashes",
            "natural feed-order hash",
            "generated crossover native source and binary hashes",
            "controller schemas updated for O1C-0210 header/command/receipt/footer",
            "crossover sequence fixed to 192 in the launch envelope",
            "parent clause, candidate, CNF, conflict limit, query limit, and seed",
            "no mutable research-selector or existing private live-order read",
        ],
        "future_launch_argv_delta": [
            "--assumption-feed-mode",
            "selector-crossover",
            "--assumption-crossover-sequence",
            "192",
        ],
        "authorization": {
            "launch_authorized_by_this_plan": False,
            "preflight_envelope_created": False,
            "scientific_page_consumed": False,
            "current_live_process_dependency": False,
        },
        "validations": validations,
    }


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def write_all(descriptor: int, payload: bytes) -> None:
    offset = 0
    while offset < len(payload):
        written = os.write(descriptor, payload[offset:])
        if written <= 0:
            raise PreflightError("immutable capsule write made no progress")
        offset += written


def write_capsule() -> dict[str, Any]:
    existing = sorted(HERE.glob(CAPSULE_GLOB))
    if existing:
        raise PreflightError(
            "an immutable O1C-0210 preflight capsule already exists: "
            + ", ".join(path.name for path in existing)
        )
    captured = datetime.now(ZoneInfo("Europe/Berlin")).replace(microsecond=0)
    plan = build_plan(check=True)
    payload = {
        "captured_at": captured.isoformat(),
        "classification": "ZERO_SCIENCE_IMPLEMENTATION_PREFLIGHT",
        "preflight_plan": plan,
        "scientific_run_launched": False,
        "scientific_page_consumed": False,
        "private_selector_payload_read": False,
    }
    payload_sha256 = hashlib.sha256(canonical(payload)).hexdigest()
    envelope = {
        "schema": "o1c0210-assumption-feed-crossover-preflight-capsule-v1",
        "attempt_id": "O1C-0210",
        "decision": "READY_FOR_FUTURE_ARM_SEALING_NO_LAUNCH",
        "immutable": True,
        "preflight_payload_sha256": payload_sha256,
        "preflight_payload": payload,
    }
    encoded = canonical(envelope) + b"\n"
    stamp = captured.strftime("%Y%m%dT%H%M%S%z")
    path = HERE / (f"O1C0210_ASSUMPTION_FEED_CROSSOVER_PREFLIGHT_CAPSULE_{stamp}.json")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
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
        "captured_at": captured.isoformat(),
        "decision": envelope["decision"],
        "preflight_payload_sha256": payload_sha256,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write-capsule", action="store_true")
    arguments = parser.parse_args()
    result = write_capsule() if arguments.write_capsule else build_plan(arguments.check)
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
