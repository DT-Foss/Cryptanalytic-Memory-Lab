#!/usr/bin/env python3
"""Run the bounded CPU-only O1C-0137 launch preflight."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import resource
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import torch

import train_contrast_reverse_teacher as trainer


HERE = Path(__file__).resolve().parent
SOURCE = HERE / "train_contrast_reverse_teacher.py"
README = HERE / "README.md"
DEFAULT_REPORT = HERE / "PREFLIGHT.json"
STABLE_O1C0134_CHECKPOINT = (
    HERE.parent / "o1c0134_reverse_teacher" / "run" / "checkpoints" / "first_trained.pt"
)


class PreflightError(RuntimeError):
    """The bounded O1C-0137 launch contract differs."""


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def atomic_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}."
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(canonical(value) + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        trainer.fsync_directory(path.parent)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def current_rss_bytes() -> int:
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return value if platform.system() == "Darwin" else value * 1024


def validate_schedule(group_size: int) -> dict[str, Any]:
    points = {
        str(group): trainer.teacher_forcing_ratio(group * group_size, group_size)
        for group in (0, 2, 8, 24, 48)
    }
    expected = {"0": 1.0, "2": 1.0, "8": 0.5, "24": 0.15, "48": 0.05}
    if any(
        not math.isclose(points[group], ratio, abs_tol=1e-12)
        for group, ratio in expected.items()
    ):
        raise PreflightError("teacher schedule stage values differ")
    dense = [
        trainer.teacher_forcing_ratio(group * group_size, group_size)
        for group in range(49)
    ]
    if any(left < right for left, right in zip(dense, dense[1:])):
        raise PreflightError("teacher schedule is not monotone")
    new_examples = 48 * group_size
    old_examples = 20_000 * 16
    return {
        "coordinate": "processed_examples/group_size",
        "stage_ratios": points,
        "monotone": True,
        "examples_to_ratio_0_05": new_examples,
        "hours_at_legacy_3_examples_per_second": new_examples / 3 / 3600,
        "o1c0134_examples_to_schedule_end": old_examples,
        "example_count_reduction_factor": old_examples / new_examples,
        "exact_resume_coordinate": True,
    }


def bounded_cli_smoke(temporary_root: Path) -> dict[str, Any]:
    """Exercise the real entry point through one finite CPU minibatch."""
    output_dir = temporary_root / "cli-smoke"
    command = [
        sys.executable,
        str(SOURCE),
        "--output-dir",
        str(output_dir),
        "--max-steps",
        "1",
        "--batch-size",
        "2",
        "--slot-size",
        "16",
        "--depth",
        "1",
        "--cpu",
        "--no-warm-start",
    ]
    started = time.perf_counter()
    process = subprocess.run(command, capture_output=True, text=True, check=False)
    elapsed_seconds = time.perf_counter() - started
    if process.returncode:
        detail = process.stderr.strip() or process.stdout.strip()
        raise PreflightError(f"bounded CLI smoke failed: {detail}")
    metrics_path = output_dir / "metrics.jsonl"
    checkpoint_path = output_dir / "checkpoints" / "latest.pt"
    if not metrics_path.is_file() or not checkpoint_path.is_file():
        raise PreflightError("bounded CLI smoke did not persist metrics and checkpoint")
    events = [json.loads(line) for line in metrics_path.read_text().splitlines()]
    event_names = [str(event.get("event")) for event in events]
    if event_names != ["baseline", "shutdown"]:
        raise PreflightError(f"bounded CLI smoke events differ: {event_names}")
    shutdown = events[-1]
    if (
        int(shutdown.get("next_sample_index", -1)) != 2
        or int(shutdown.get("processed_examples", -1)) != 2
    ):
        raise PreflightError("bounded CLI smoke resume coordinates differ")
    return {
        "command": command,
        "elapsed_seconds": elapsed_seconds,
        "events": event_names,
        "next_sample_index": 2,
        "processed_examples": 2,
        "checkpoint_bytes": checkpoint_path.stat().st_size,
        "passed": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument(
        "--warm-checkpoint", type=Path, default=STABLE_O1C0134_CHECKPOINT
    )
    arguments = parser.parse_args()
    warm_checkpoint = arguments.warm_checkpoint.resolve()
    if not warm_checkpoint.is_file():
        raise PreflightError(f"stable O1C-0134 checkpoint missing: {warm_checkpoint}")

    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="o1c0137-preflight-") as temporary:
        temporary_root = Path(temporary)
        binary = temporary_root / "chacha20_contrast_curriculum"
        native_build = trainer.compile_curriculum_binary(binary)
        description_process = subprocess.run(
            [str(binary), "--describe", "--uniform-fraction", "0.10"],
            capture_output=True,
            text=True,
            check=False,
        )
        if description_process.returncode or description_process.stderr.strip():
            raise PreflightError("O1C-0135 format description failed")
        description = json.loads(description_process.stdout)
        group_size = int(description["group_size"])
        if group_size != 374 or int(description["uniform_members"]) != 37:
            raise PreflightError("default O1C-0135 group layout differs")

        cpu_test = trainer.cpu_self_test(binary, warm_checkpoint, temporary_root)
        if cpu_test.get("cpu_self_test") != "passed":
            raise PreflightError("CPU self-test did not pass")
        if cpu_test.get("legacy_fast_cpu_max_abs_error") != 0.0:
            raise PreflightError("O1C-0134 optimized CPU parity is not exact")
        warm = cpu_test.get("warm_load")
        if not isinstance(warm, dict) or warm.get("model_tensors_loaded_exactly") != 57:
            raise PreflightError("strict O1C-0134 warm load did not cover 57 tensors")
        if not warm.get("optimizer_loaded"):
            raise PreflightError("O1C-0134 AdamW warm load did not pass")
        family_metrics = cpu_test["family_separated_diagnostics"]
        for family in ("single_flip", "gray", "local", "low_k", "uniform"):
            if family_metrics[f"cpu_family_{family}_rows"] != 1.0:
                raise PreflightError(f"family diagnostics missing {family}")

        schedule = validate_schedule(group_size)
        cli_smoke = bounded_cli_smoke(temporary_root)
        default_config = trainer.Config()
        default_model = trainer.ReverseTeacherModel(
            default_config.slot_size, default_config.depth
        )
        resources = trainer.resource_estimate(default_model, default_config, group_size)
        actual_peak_rss = current_rss_bytes()
        if actual_peak_rss > 2 << 30:
            raise PreflightError("bounded CPU preflight exceeded 2 GiB peak RSS")
        checkpoint_probe = next(
            (temporary_root / "resume" / "checkpoints").glob("step_*.pt")
        )
        resource_report = {
            "host": {
                "platform": platform.platform(),
                "machine": platform.machine(),
                "logical_cpus": os.cpu_count(),
                "python": platform.python_version(),
                "torch": torch.__version__,
            },
            "default_model": resources,
            "bounded_preflight_peak_rss_bytes": actual_peak_rss,
            "bounded_preflight_peak_rss_mib": actual_peak_rss / (1 << 20),
            "preflight_rss_ceiling_bytes": 2 << 30,
            "mid_group_checkpoint_bytes": checkpoint_probe.stat().st_size,
            "fast_cpu_final_rollout_keys_per_second": 2
            / cpu_test["fast_cpu_final_rollout_seconds"],
            "legacy_cpu_final_rollout_keys_per_second": 2
            / cpu_test["legacy_cpu_final_rollout_seconds"],
            "cpu_timing_ratio_fast_over_legacy": cpu_test[
                "cpu_timing_ratio_fast_over_legacy"
            ],
            "actual_mps_run_launched": False,
        }

    validation = {
        "o1c0135_format": description,
        "o1c0134_form_compatibility": {
            "checkpoint": str(warm_checkpoint),
            "checkpoint_sha256": sha256_path(warm_checkpoint),
            "strict_model_tensors": warm["model_tensors_loaded_exactly"],
            "optimizer_loaded": warm["optimizer_loaded"],
            "legacy_fast_cpu_max_abs_error": cpu_test["legacy_fast_cpu_max_abs_error"],
            "state_dict_keys_exact": cpu_test["state_dict_keys_exact"],
        },
        "strict_final_only": {
            "api_parameters": cpu_test["final_only_api_parameters"],
            "visible_bits": cpu_test["final_only_visible_bits"],
            "internal_visible_bits": cpu_test["final_only_internal_visible_bits"],
            "poison_invariance": cpu_test["final_only_poison_invariance"],
            "forbidden_gradient_path": cpu_test["final_only_forbidden_gradient_path"],
        },
        "gradient_and_objectives": {
            "complete_dense_contrast_train_step": cpu_test[
                "complete_dense_contrast_train_step"
            ],
            "contrast_shared_core_nonzero_gradient_parameters": cpu_test[
                "contrast_shared_core_nonzero_gradient_parameters"
            ],
            "component_losses": cpu_test["contrast_component_losses"],
            "family_separated_diagnostics": family_metrics,
            "one_bit_pivot_diagnostics": cpu_test["one_bit_pivot_diagnostics"],
        },
        "resume_and_boundaries": {
            "mid_group": cpu_test["mid_group_resume"],
            "group_boundary_cache": cpu_test["group_boundary_cache"],
        },
        "bounded_cli_smoke": cli_smoke,
        "teacher_schedule": schedule,
        "mps_host_index_model": cpu_test["modeled_mps_index_contract"],
        "future_exact_feedback_hook": cpu_test["exact_feedback_hook"],
        "passed": True,
    }
    report = {
        "schema": "o1c0137-contrast-reverse-teacher-preflight-v1",
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "status": "PRELAUNCH_PASS",
        "long_run_launched": False,
        "mps_probe_launched": False,
        "elapsed_seconds": time.perf_counter() - started,
        "native_build": native_build,
        "validation": validation,
        "resources": resource_report,
        "artifacts": {
            "source_sha256": sha256_path(SOURCE),
            "verifier_sha256": sha256_path(Path(__file__)),
            "readme_sha256": sha256_path(README),
            "o1c0134_source_sha256": sha256_path(trainer.O1C0134_SOURCE),
            "o1c0135_generator_sha256": sha256_path(trainer.CURRICULUM_SOURCE),
            "o1c0135_reader_sha256": sha256_path(trainer.CURRICULUM_READER_SOURCE),
        },
    }
    report["scientific_payload_sha256"] = hashlib.sha256(
        canonical(
            {
                "native_build": native_build,
                "validation": validation,
                "resources": resource_report,
                "artifacts": report["artifacts"],
            }
        )
    ).hexdigest()
    atomic_json(arguments.report, report)
    summary = {
        "status": report["status"],
        "report": str(arguments.report),
        "report_sha256": sha256_path(arguments.report),
        "strict_warm_tensors": warm["model_tensors_loaded_exactly"],
        "cpu_parity_max_abs_error": cpu_test["legacy_fast_cpu_max_abs_error"],
        "contrast_shared_grad_parameters": cpu_test[
            "contrast_shared_core_nonzero_gradient_parameters"
        ],
        "group_size": group_size,
        "schedule_end_examples": schedule["examples_to_ratio_0_05"],
        "peak_rss_mib": resource_report["bounded_preflight_peak_rss_mib"],
        "long_run_launched": False,
    }
    sys.stdout.buffer.write(canonical(summary) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
