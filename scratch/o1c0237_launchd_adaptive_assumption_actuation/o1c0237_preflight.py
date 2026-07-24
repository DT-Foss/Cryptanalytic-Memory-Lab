#!/usr/bin/env python3
"""O1C-0237 path/identity overlay for the sealed O1C-0236 science engine."""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCE = ROOT / "scratch/o1c0236_adaptive_assumption_actuation"
if str(SOURCE) not in sys.path:
    sys.path.insert(0, str(SOURCE))

import o1c0236_preflight as _base  # noqa: E402  # pyright: ignore[reportMissingImports]


_original_validate_output_paths = _base.validate_output_paths

_base.HERE = HERE
_base.ATTEMPT_ID = "O1C-0237"
_base.DECISION = "READY_FOR_ONE_LAUNCHD_ADAPTIVE_RETRY_AFTER_RESOURCE_GATE"
_base.CAPSULE_SCHEMA = "o1c0237-launchd-adaptive-assumption-preflight-capsule-v1"
_base.CAPSULE_GLOB = "O1C0237_LAUNCHD_ADAPTIVE_PREFLIGHT_CAPSULE_*.json"
_base.CAPSULE_PREFIX = "O1C0237_LAUNCHD_ADAPTIVE_PREFLIGHT_CAPSULE"

_base.RUNTIME_DIR = HERE / "runtime"
_base.RUNTIME_SELECTOR_ORDER = _base.RUNTIME_DIR / "O1C0237_RUNTIME_SELECTOR_ORDER.txt"
_base.RUNTIME_SELECTOR_METADATA = (
    _base.RUNTIME_DIR / "O1C0237_RUNTIME_SELECTOR_METADATA.json"
)
_base.LIVE = _base.RUNTIME_DIR / "O1C0237_ADAPTIVE_ASSUMPTION_LIVE.jsonl"
_base.COMMANDS = _base.RUNTIME_DIR / "O1C0237_ADAPTIVE_ASSUMPTION_COMMANDS.jsonl"
_base.ACKS = _base.RUNTIME_DIR / "O1C0237_ADAPTIVE_ASSUMPTION_ACKS.jsonl"
_base.STDERR = _base.RUNTIME_DIR / "O1C0237_ADAPTIVE_ASSUMPTION_NATIVE_STDERR.log"
_base.CHECKPOINT = _base.RUNTIME_DIR / "O1C0237_ADAPTIVE_ASSUMPTION_CHECKPOINT.json"
_base.RESULT = _base.RUNTIME_DIR / "O1C0237_ADAPTIVE_ASSUMPTION_RESULT.json"
_base.RUN_LOCK = _base.RUNTIME_DIR / ".O1C0237_ADAPTIVE_ASSUMPTION_RUNNING"
_base.PID_MANIFEST = _base.RUNTIME_DIR / "O1C0237_ADAPTIVE_ASSUMPTION_PID.json"
_base.RESOURCE_GATE = HERE / "O1C0237_RESOURCE_GATE.json"
_base.ABORT_CAPSULE = (
    SOURCE / "O1C0236_INFRA_ABORT_CAPSULE_20260724T110552+0200.json"
)
_base.ABORT_CAPSULE_SHA256 = (
    "783d831e9f9c526c896376f18f90cc7b93bdee4462a319577a9bda662078e832"
)

_base.IMPLEMENTATION_FILES = (
    SOURCE / "adaptive_order_policy.py",
    SOURCE / "adaptive_assumption_controller.py",
    SOURCE / "o1c0236_preflight.py",
    SOURCE / "execute_o1c0236.py",
    SOURCE / "test_adaptive_order_policy.py",
    SOURCE / "test_adaptive_assumption_controller.py",
    SOURCE / "test_o1c0236_integration.py",
    HERE / "o1c0237_preflight.py",
    HERE / "execute_o1c0237.py",
    HERE / "launch_o1c0237.py",
    HERE / "test_o1c0237_launch.py",
)
_base.MUTABLE_OUTPUTS = (
    _base.RUNTIME_SELECTOR_ORDER,
    _base.RUNTIME_SELECTOR_METADATA,
    _base.LIVE,
    _base.COMMANDS,
    _base.ACKS,
    _base.STDERR,
    _base.CHECKPOINT,
    _base.RESULT,
    _base.RUN_LOCK,
    _base.PID_MANIFEST,
)
_base.controller.ATTEMPT_ID = _base.ATTEMPT_ID
_original_build_payload = _base.build_payload


def _validate_output_paths(
    paths: Sequence[Path] | None = None,
) -> dict[str, object]:
    return _original_validate_output_paths(
        _base.MUTABLE_OUTPUTS if paths is None else paths
    )


_base.validate_output_paths = _validate_output_paths


def _build_payload() -> dict[str, object]:
    _base.require_hash(
        _base.ABORT_CAPSULE,
        _base.ABORT_CAPSULE_SHA256,
        "O1C-0236 infrastructure-abort capsule",
    )
    payload = _original_build_payload()
    payload["schema"] = "o1c0237-launchd-adaptive-assumption-preflight-payload-v1"
    payload["classification"] = "ZERO_SCIENCE_IDENTICAL_RETRY_PACKAGE"
    payload["retry_provenance"] = {
        "prior_attempt_id": "O1C-0236",
        "prior_classification": "IMPLEMENTATION-DEFECT",
        "abort_capsule": _base.artifact(_base.ABORT_CAPSULE),
        "cold_restart_required": True,
        "science_engine_changed": False,
        "scientific_identity_changed": False,
        "policy_schedule_changed": False,
        "process_host_change_only": "Codex PTY to one-shot per-user launchd",
        "keepalive": False,
        "automatic_restart": False,
    }
    return payload


_base.build_payload = _build_payload


if __name__ == "__main__":
    raise SystemExit(_base.main())

sys.modules[__name__] = _base
