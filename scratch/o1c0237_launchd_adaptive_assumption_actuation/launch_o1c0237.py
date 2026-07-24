#!/usr/bin/env python3
"""Resource-seal and submit the identical O1C-0237 science via launchd."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta
import json
import math
import os
from pathlib import Path
import plistlib
import re
import secrets
import subprocess
import sys
import time
from typing import Any, Mapping, Sequence, cast

import o1c0237_preflight as _target
import execute_o1c0236 as executor  # pyright: ignore[reportMissingImports]


target = cast(Any, _target)


LABEL = "org.dt-foss.o1c0237"
DOMAIN = f"gui/{os.getuid()}/{LABEL}"
LAUNCHCTL = Path("/bin/launchctl")
MEMORY_PRESSURE = Path("/usr/bin/memory_pressure")
PS = Path("/bin/ps")
SYSCTL = Path("/usr/sbin/sysctl")
CONTROLLER_STDOUT = target.HERE / "O1C0237_CONTROLLER_STDOUT.log"
CONTROLLER_STDERR = target.HERE / "O1C0237_CONTROLLER_STDERR.log"
LAUNCH_AGENT = target.HERE / "org.dt-foss.o1c0237.plist"
LAUNCH_RECEIPT = target.HERE / "O1C0237_LAUNCH_RECEIPT.json"
PROTECTED_COMMAND = "python -u src/pos_run.py --hours 40 --q 0.75"
EXPECTED_PROTECTED_NICE = 5
EXPECTED_PROTECTED_PPID = 1
GATE_VALIDITY_SECONDS = 240
STARTUP_WAIT_SECONDS = 15


class LaunchError(RuntimeError):
    """A process, resource, isolation, seal, or launchd invariant differs."""


def canonical_sha256(value: object) -> str:
    return target.sha256_bytes(target.canonical(value))


def completed(
    command: Sequence[str],
    *,
    label: str,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            list(command),
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError as exc:
        raise LaunchError(f"{label} could not execute") from exc
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise LaunchError(f"{label} failed: {detail}")
    return result


def integer_text(value: str, label: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise LaunchError(f"{label} is not an integer") from exc
    return parsed


def process_rows() -> list[dict[str, object]]:
    result = completed(
        [
            str(PS),
            "-axo",
            "pid=,ppid=,ni=,rss=,state=,etime=,command=",
        ],
        label="process snapshot",
    )
    rows: list[dict[str, object]] = []
    for line in result.stdout.splitlines():
        fields = line.strip().split(None, 6)
        if len(fields) != 7:
            continue
        pid, ppid, nice, rss_kib, state, elapsed, command = fields
        rows.append(
            {
                "pid": integer_text(pid, "process PID"),
                "ppid": integer_text(ppid, "process PPID"),
                "nice": integer_text(nice, "process nice"),
                "rss_bytes": integer_text(rss_kib, "process RSS") * 1024,
                "state": state,
                "elapsed": elapsed,
                "command": command,
            }
        )
    return rows


def process_by_pid(
    rows: Sequence[Mapping[str, object]],
    pid: int,
    label: str,
) -> Mapping[str, object]:
    matches = [row for row in rows if row.get("pid") == pid]
    if len(matches) != 1 or str(matches[0].get("state", "")).startswith("Z"):
        raise LaunchError(f"{label} PID {pid} is absent or not live")
    return matches[0]


def row_integer(row: Mapping[str, object], field: str) -> int:
    value = row.get(field)
    if isinstance(value, bool) or not isinstance(value, int):
        raise LaunchError(f"process {field} is not an integer")
    return value


def protected_process(
    rows: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    row = process_by_pid(rows, target.PROTECTED_PID, "protected")
    if (
        row.get("ppid") != EXPECTED_PROTECTED_PPID
        or row.get("nice") != EXPECTED_PROTECTED_NICE
        or row.get("command") != PROTECTED_COMMAND
    ):
        raise LaunchError("protected PID identity or scheduling contract differs")
    return {
        "pid": target.PROTECTED_PID,
        "ppid": row["ppid"],
        "nice": row["nice"],
        "rss_bytes": row["rss_bytes"],
        "state": row["state"],
        "elapsed": row["elapsed"],
        "command": row["command"],
        "required_untouched": True,
        "inspection_mode": "read-only",
    }


def native_conflicts(
    rows: Sequence[Mapping[str, object]],
) -> list[int]:
    basename = target.NATIVE_BINARY.name
    return sorted(
        row_integer(row, "pid")
        for row in rows
        if basename in str(row.get("command", ""))
    )


def controller_conflicts(
    rows: Sequence[Mapping[str, object]],
) -> list[int]:
    names = ("execute_o1c0236.py", "execute_o1c0237.py")
    return sorted(
        row_integer(row, "pid")
        for row in rows
        if any(name in str(row.get("command", "")) for name in names)
    )


def memory_pressure_free_percent() -> int:
    result = completed(
        [str(MEMORY_PRESSURE), "-Q"],
        label="memory-pressure snapshot",
    )
    prefix = "System-wide memory free percentage:"
    for line in result.stdout.splitlines():
        if not line.startswith(prefix):
            continue
        raw = line.removeprefix(prefix).strip().removesuffix("%")
        percentage = integer_text(raw, "memory-pressure percentage")
        if 0 <= percentage <= 100:
            return percentage
    raise LaunchError("memory-pressure percentage is absent")


def sysctl_integer(name: str) -> int:
    result = completed(
        [str(SYSCTL), "-n", name],
        label=f"sysctl {name}",
    )
    value = integer_text(result.stdout.strip(), name)
    if value <= 0:
        raise LaunchError(f"{name} is not positive")
    return value


def aggregate_cpu_percent() -> float:
    result = completed(
        [str(PS), "-axo", "%cpu="],
        label="CPU snapshot",
    )
    try:
        value = sum(float(row.strip()) for row in result.stdout.splitlines())
    except ValueError as exc:
        raise LaunchError("CPU snapshot is malformed") from exc
    if not math.isfinite(value) or value < 0:
        raise LaunchError("aggregate CPU percentage is invalid")
    return value


def launchd_print() -> tuple[bool, str]:
    result = completed(
        [str(LAUNCHCTL), "print", DOMAIN],
        label="launchd service lookup",
        check=False,
    )
    if result.returncode == 0:
        return True, result.stdout
    return False, result.stderr or result.stdout


def parse_launchd_pid(output: str) -> int | None:
    match = re.search(r"(?m)^\s*pid = ([0-9]+)\s*$", output)
    return int(match.group(1)) if match is not None else None


def controller_command(resource_gate: Path = target.RESOURCE_GATE) -> list[str]:
    return [
        str(Path(sys.executable).resolve()),
        "-u",
        str((target.HERE / "execute_o1c0237.py").resolve()),
        "--resource-gate",
        str(resource_gate.resolve()),
    ]


def launch_agent_payload(
    resource_gate: Path = target.RESOURCE_GATE,
) -> dict[str, object]:
    return {
        "Label": LABEL,
        "ProgramArguments": controller_command(resource_gate),
        "WorkingDirectory": str(target.ROOT.resolve()),
        "StandardOutPath": str(CONTROLLER_STDOUT.resolve()),
        "StandardErrorPath": str(CONTROLLER_STDERR.resolve()),
        "EnvironmentVariables": {
            "OMP_NUM_THREADS": "1",
            "OPENBLAS_NUM_THREADS": "1",
            "MKL_NUM_THREADS": "1",
            "VECLIB_MAXIMUM_THREADS": "1",
            "CUDA_VISIBLE_DEVICES": "-1",
            "PYTORCH_ENABLE_MPS_FALLBACK": "0",
            "O1_DISABLE_ACCELERATORS": "1",
        },
        "Nice": executor.REQUIRED_NICE,
        "ProcessType": "Background",
        "LowPriorityIO": True,
        "RunAtLoad": True,
        "KeepAlive": False,
        "LaunchOnlyOnce": True,
    }


def launch_agent_bytes(
    resource_gate: Path = target.RESOURCE_GATE,
) -> bytes:
    return plistlib.dumps(
        launch_agent_payload(resource_gate),
        fmt=plistlib.FMT_XML,
        sort_keys=True,
    )


def launchctl_command(_resource_gate: Path = target.RESOURCE_GATE) -> list[str]:
    return [
        str(LAUNCHCTL),
        "bootstrap",
        f"gui/{os.getuid()}",
        str(LAUNCH_AGENT.resolve()),
    ]


def resource_snapshot() -> dict[str, object]:
    rows = process_rows()
    protected = protected_process(rows)
    natives = native_conflicts(rows)
    controllers = controller_conflicts(rows)
    if natives or controllers:
        raise LaunchError(
            "a conflicting adaptive native/controller process is already live"
        )
    if target.RUNTIME_DIR.exists() or any(
        path.exists() or path.is_symlink() for path in target.MUTABLE_OUTPUTS
    ):
        raise LaunchError("O1C-0237 private runtime is not clear")
    legacy_runtime = target.ABORT_CAPSULE.parent / "runtime"
    if legacy_runtime.exists() or legacy_runtime.is_symlink():
        raise LaunchError("unarchived O1C-0236 runtime is present")
    logical_cpus = sysctl_integer("hw.logicalcpu")
    total_memory = sysctl_integer("hw.memsize")
    cpu_percent = aggregate_cpu_percent()
    available_cpus = max(0, logical_cpus - math.ceil(cpu_percent / 100.0))
    free_percent = memory_pressure_free_percent()
    available_memory = total_memory * free_percent // 100
    if available_cpus < 1:
        raise LaunchError("no additional logical CPU is currently available")
    if (
        free_percent < executor.MEMORY_PRESSURE_FLOOR_PERCENT
        or available_memory < executor.RSS_TARGET_BYTES
    ):
        raise LaunchError("resource headroom is below the sealed launch floor")
    return {
        "captured_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "protected_processes": [protected],
        "conflicting_scientific_native_pids": natives,
        "conflicting_adaptive_controller_pids": controllers,
        "o1c0236_runtime_paths_clear": True,
        "o1c0237_runtime_paths_clear": True,
        "same_repository": True,
        "one_additional_cpu_confirmed": True,
        "logical_cpu_count": logical_cpus,
        "aggregate_cpu_percent": cpu_percent,
        "available_logical_cpus": available_cpus,
        "memory_pressure_free_percent": free_percent,
        "physical_memory_bytes": total_memory,
        "available_memory_bytes": available_memory,
        "controller_nice": executor.REQUIRED_NICE,
        "solver_threads": 1,
        "gpu_mps_metal_enabled": False,
        "resource_wait_enabled": True,
        "rss_target_bytes": executor.RSS_TARGET_BYTES,
        "inspection_mode": "read-only",
    }


def prelaunch_check() -> tuple[Path, Mapping[str, object], dict[str, object]]:
    capsule, _envelope, payload = executor.load_preflight()
    existing_service, _service = launchd_print()
    if existing_service:
        raise LaunchError(f"launchd service already exists: {DOMAIN}")
    forbidden = (
        target.RESOURCE_GATE,
        CONTROLLER_STDOUT,
        CONTROLLER_STDERR,
        LAUNCH_AGENT,
        LAUNCH_RECEIPT,
    )
    if any(path.exists() or path.is_symlink() for path in forbidden):
        raise LaunchError("a future O1C-0237 host artifact already exists")
    snapshot = resource_snapshot()
    return capsule, payload, snapshot


def build_resource_gate(
    capsule: Path,
    payload: Mapping[str, object],
    snapshot: Mapping[str, object],
    *,
    captured_at: datetime | None = None,
    launch_nonce: str | None = None,
) -> dict[str, object]:
    captured = (captured_at or datetime.now().astimezone()).replace(microsecond=0)
    if captured.tzinfo is None:
        raise LaunchError("resource-gate capture time lacks a timezone")
    expires = captured + timedelta(seconds=GATE_VALIDITY_SECONDS)
    launch = executor.object_(payload.get("launch"), "sealed launch")
    command = launchctl_command()
    agent_bytes = launch_agent_bytes()
    nonce = launch_nonce or secrets.token_hex(32)
    if (
        len(nonce) != 64
        or nonce.lower() != nonce
        or any(character not in "0123456789abcdef" for character in nonce)
    ):
        raise LaunchError("launch nonce is not a canonical 256-bit hex value")
    return {
        "schema": executor.RESOURCE_GATE_SCHEMA,
        "attempt_id": target.ATTEMPT_ID,
        "decision": "AUTHORIZE_SINGLE_ADAPTIVE_LAUNCH",
        "authorized": True,
        "captured_at": captured.isoformat(),
        "expires_at": expires.isoformat(),
        "preflight_capsule_sha256": target.sha256_path(capsule),
        "preflight_payload_sha256": target.sha256_bytes(
            target.canonical(payload)
        ),
        "semantic_argv_sha256": launch["semantic_argv_sha256"],
        "native_binary_sha256": target.NATIVE_BINARY_SHA256,
        "control_live_sha256": target.CONTROL_LIVE_SHA256,
        "resource_gate_bypass": False,
        "launch_nonce": nonce,
        "resource_snapshot": dict(snapshot),
        "retry_provenance": {
            "prior_attempt_id": "O1C-0236",
            "abort_capsule_path": str(target.ABORT_CAPSULE.relative_to(target.ROOT)),
            "abort_capsule_sha256": target.ABORT_CAPSULE_SHA256,
            "cold_restart": True,
            "scientific_change": False,
            "process_host_change_only": True,
        },
        "launch_host": {
            "type": "per-user-launchd-launch-agent",
            "label": LABEL,
            "domain": DOMAIN,
            "keepalive": False,
            "automatic_restart": False,
            "run_at_load": True,
            "launch_only_once": True,
            "command": command,
            "command_sha256": canonical_sha256(command),
            "configuration": str(LAUNCH_AGENT.relative_to(target.ROOT)),
            "configuration_sha256": target.sha256_bytes(agent_bytes),
            "controller_stdout": str(CONTROLLER_STDOUT.relative_to(target.ROOT)),
            "controller_stderr": str(CONTROLLER_STDERR.relative_to(target.ROOT)),
        },
    }


def read_log_tail(path: Path, limit: int = 4096) -> str:
    if not path.is_file() or path.is_symlink():
        return ""
    return path.read_bytes()[-limit:].decode("utf-8", errors="replace")


def runtime_startup_snapshot(wait_seconds: int = STARTUP_WAIT_SECONDS) -> dict[str, object]:
    deadline = time.monotonic() + wait_seconds
    service_output = ""
    while time.monotonic() < deadline:
        service_exists, service_output = launchd_print()
        if service_exists:
            service_pid = parse_launchd_pid(service_output)
            if service_pid is not None:
                rows = process_rows()
                controller_row = process_by_pid(
                    rows, service_pid, "launchd controller"
                )
                if (
                    controller_row.get("nice") != executor.REQUIRED_NICE
                    or "execute_o1c0237.py"
                    not in str(controller_row.get("command", ""))
                ):
                    raise LaunchError(
                        "launchd controller identity or nice value differs"
                    )
                if target.PID_MANIFEST.exists():
                    manifest = executor.strict_canonical_json(
                        target.PID_MANIFEST,
                        "O1C-0237 PID manifest",
                    )
                    controller_pid = executor.integer(
                        manifest.get("controller_pid"), "controller PID", 1
                    )
                    native_pid = executor.integer(
                        manifest.get("native_pid"), "native PID", 1
                    )
                    if (
                        manifest.get("attempt_id") != target.ATTEMPT_ID
                        or controller_pid != service_pid
                        or manifest.get("controller_nice")
                        != executor.REQUIRED_NICE
                        or manifest.get("native_nice") != executor.REQUIRED_NICE
                        or manifest.get("single_native_pid") is not True
                        or manifest.get("solver_threads") != 1
                        or manifest.get("gpu_mps_metal_enabled") is not False
                    ):
                        raise LaunchError("O1C-0237 PID manifest contract differs")
                    native_row = process_by_pid(rows, native_pid, "O1C-0237 native")
                    conflicts = native_conflicts(rows)
                    if (
                        native_row.get("nice") != executor.REQUIRED_NICE
                        or native_row.get("rss_bytes", executor.RSS_TARGET_BYTES)
                        >= executor.RSS_TARGET_BYTES
                        or conflicts != [native_pid]
                    ):
                        raise LaunchError(
                            "native identity, priority, RSS, or singleton differs"
                        )
                    protected_process(rows)
                    return {
                        "service_registered": True,
                        "service_state": "running",
                        "service_pid": service_pid,
                        "controller_nice": controller_row["nice"],
                        "pid_manifest_present": True,
                        "native_pid": native_pid,
                        "native_nice": native_row["nice"],
                        "native_rss_bytes": native_row["rss_bytes"],
                        "single_native_pid": True,
                    }
                return {
                    "service_registered": True,
                    "service_state": "running",
                    "service_pid": service_pid,
                    "controller_nice": controller_row["nice"],
                    "pid_manifest_present": False,
                    "native_startup": "pending sealed CNF/header initialization",
                }
        time.sleep(0.25)
    stderr = read_log_tail(CONTROLLER_STDERR)
    raise LaunchError(
        "launchd did not expose a live controller within the bounded startup "
        f"window; controller stderr tail: {stderr!r}"
    )


def launch() -> dict[str, object]:
    capsule, payload, snapshot = prelaunch_check()
    gate = build_resource_gate(capsule, payload, snapshot)
    executor.atomic_create(
        target.RESOURCE_GATE,
        target.canonical(gate) + b"\n",
        0o444,
    )
    executor.validate_resource_gate(
        target.RESOURCE_GATE,
        capsule=capsule,
        payload=payload,
    )
    agent_bytes = launch_agent_bytes()
    launch_host = executor.object_(gate.get("launch_host"), "launch host")
    if target.sha256_bytes(agent_bytes) != launch_host.get("configuration_sha256"):
        raise LaunchError("launch-agent configuration hash differs")
    executor.atomic_create(LAUNCH_AGENT, agent_bytes, 0o444)
    command = launchctl_command()
    submitted = completed(command, label="launchd submit")
    startup = runtime_startup_snapshot()
    if CONTROLLER_STDERR.exists() and CONTROLLER_STDERR.stat().st_size:
        raise LaunchError(
            "controller emitted stderr during startup: "
            + read_log_tail(CONTROLLER_STDERR)
        )
    receipt = {
        "schema": "o1c0237-launchd-launch-receipt-v1",
        "attempt_id": target.ATTEMPT_ID,
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "classification": "IDENTICAL_SCIENCE_LAUNCHED_VIA_DURABLE_HOST",
        "launchd_label": LABEL,
        "launchd_domain": DOMAIN,
        "launch_command_sha256": canonical_sha256(command),
        "launch_agent_sha256": target.sha256_path(LAUNCH_AGENT),
        "launchctl_stdout": submitted.stdout,
        "launchctl_stderr": submitted.stderr,
        "preflight_capsule_sha256": target.sha256_path(capsule),
        "resource_gate_sha256": target.sha256_path(target.RESOURCE_GATE),
        "scientific_change": False,
        "cold_restart": True,
        "automatic_restart": False,
        "keepalive": False,
        "launch_only_once": True,
        "protected_pid_untouched": target.PROTECTED_PID,
        "startup": startup,
    }
    executor.atomic_create(
        LAUNCH_RECEIPT,
        target.canonical(receipt) + b"\n",
        0o444,
    )
    return receipt


def check() -> dict[str, object]:
    capsule, payload, snapshot = prelaunch_check()
    launch = executor.object_(payload.get("launch"), "sealed launch")
    return {
        "schema": "o1c0237-launchd-prelaunch-check-v1",
        "attempt_id": target.ATTEMPT_ID,
        "decision": "READY_FOR_SINGLE_LAUNCHD_SUBMIT",
        "preflight_capsule": str(capsule.relative_to(target.ROOT)),
        "preflight_capsule_sha256": target.sha256_path(capsule),
        "preflight_payload_sha256": target.sha256_bytes(
            target.canonical(payload)
        ),
        "semantic_argv_sha256": launch["semantic_argv_sha256"],
        "resource_snapshot": snapshot,
        "launch_command": launchctl_command(),
        "launch_command_sha256": canonical_sha256(launchctl_command()),
        "launch_performed": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--launch", action="store_true")
    arguments = parser.parse_args()
    result = launch() if arguments.launch else check()
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
