#!/usr/bin/env python3
"""Zero-science tests for the O1C-0237 identity and launchd host."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from typing import Any, cast

import o1c0237_preflight as _target
import execute_o1c0237 as run
import execute_o1c0236 as executor  # pyright: ignore[reportMissingImports]
import launch_o1c0237 as launcher
import test_o1c0236_integration as base_test  # pyright: ignore[reportMissingImports]


target = cast(Any, _target)


class O1C0237IdentityTests(unittest.TestCase):
    def test_private_paths_and_identical_semantic_science(self) -> None:
        self.assertEqual(target.ATTEMPT_ID, "O1C-0237")
        self.assertEqual(target.RUNTIME_DIR.parent, target.HERE)
        self.assertTrue(
            all(
                path.resolve(strict=False).is_relative_to(target.HERE.resolve())
                for path in target.MUTABLE_OUTPUTS
            )
        )
        payload = target.build_payload()
        self.assertEqual(
            payload["schema"],
            "o1c0237-launchd-adaptive-assumption-preflight-payload-v1",
        )
        retry = payload["retry_provenance"]
        if not isinstance(retry, dict):
            raise AssertionError("retry provenance is not an object")
        self.assertFalse(retry["science_engine_changed"])
        self.assertFalse(retry["scientific_identity_changed"])
        argv = target.semantic_argv()
        self.assertEqual(
            argv[argv.index("--query-limit") + 1],
            "512",
        )
        self.assertEqual(
            argv[argv.index("--assumption-crossover-sequence") + 1],
            "192",
        )
        self.assertIn(
            "scratch/o1c0237_launchd_adaptive_assumption_actuation/runtime/",
            argv[argv.index("--live-order") + 1],
        )

    def test_wrapper_uses_o1c0237_command_identity(self) -> None:
        state = base_test.new_state()
        command, encoded = run.command_payload(state, 0)
        self.assertEqual(command["command_id"], "O1C0237_M238_000")
        self.assertEqual(json.loads(encoded), command)
        self.assertEqual(command["expected_selector_order_sha256"], target.O1_ORDER_SHA256)


class ResourceGateTests(unittest.TestCase):
    def resource_snapshot(self) -> dict[str, object]:
        return {
            "captured_at": "2026-07-24T12:00:00+02:00",
            "protected_processes": [
                {
                    "pid": target.PROTECTED_PID,
                    "ppid": 1,
                    "nice": 5,
                    "rss_bytes": 500_000_000,
                    "state": "R",
                    "elapsed": "01:00:00",
                    "command": launcher.PROTECTED_COMMAND,
                    "required_untouched": True,
                    "inspection_mode": "read-only",
                }
            ],
            "conflicting_scientific_native_pids": [],
            "conflicting_adaptive_controller_pids": [],
            "o1c0236_runtime_paths_clear": True,
            "o1c0237_runtime_paths_clear": True,
            "same_repository": True,
            "one_additional_cpu_confirmed": True,
            "logical_cpu_count": 10,
            "aggregate_cpu_percent": 200.0,
            "available_logical_cpus": 8,
            "memory_pressure_free_percent": 60,
            "physical_memory_bytes": 17_179_869_184,
            "available_memory_bytes": 10_307_921_510,
            "controller_nice": executor.REQUIRED_NICE,
            "solver_threads": 1,
            "gpu_mps_metal_enabled": False,
            "resource_wait_enabled": True,
            "rss_target_bytes": executor.RSS_TARGET_BYTES,
            "inspection_mode": "read-only",
        }

    def test_gate_reconstructs_and_validates_without_launch(self) -> None:
        payload = target.build_payload()
        captured = datetime(2026, 7, 24, 10, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capsule = root / "capsule.json"
            capsule.write_bytes(b"immutable-test-capsule\n")
            gate = launcher.build_resource_gate(
                capsule,
                payload,
                self.resource_snapshot(),
                captured_at=captured,
                launch_nonce="a" * 64,
            )
            gate_path = root / "gate.json"
            gate_path.write_bytes(target.canonical(gate) + b"\n")
            gate_path.chmod(0o444)
            validated = executor.validate_resource_gate(
                gate_path,
                capsule=capsule,
                payload=payload,
                current_time=captured + timedelta(seconds=1),
            )
        self.assertEqual(validated["attempt_id"], "O1C-0237")
        self.assertEqual(validated["launch_nonce"], "a" * 64)
        host = validated["launch_host"]
        if not isinstance(host, dict):
            raise AssertionError("launch host is not an object")
        self.assertFalse(host["automatic_restart"])
        self.assertFalse(host["keepalive"])
        self.assertEqual(
            host["command_sha256"],
            launcher.canonical_sha256(host["command"]),
        )

    def test_launch_command_is_one_shot_nice_and_private(self) -> None:
        command = launcher.launchctl_command()
        self.assertEqual(
            command,
            [
                "/bin/launchctl",
                "bootstrap",
                f"gui/{launcher.os.getuid()}",
                str(launcher.LAUNCH_AGENT.resolve()),
            ],
        )
        agent = launcher.launch_agent_payload()
        self.assertEqual(agent["Nice"], 10)
        self.assertEqual(agent["ProcessType"], "Background")
        self.assertTrue(agent["RunAtLoad"])
        self.assertFalse(agent["KeepAlive"])
        self.assertTrue(agent["LaunchOnlyOnce"])
        payload = agent["ProgramArguments"]
        if not isinstance(payload, list):
            raise AssertionError("ProgramArguments is not an array")
        self.assertIn("execute_o1c0237.py", payload[-3])
        self.assertEqual(payload[-2], "--resource-gate")
        self.assertEqual(payload[-1], str(target.RESOURCE_GATE.resolve()))

    def test_launchd_pid_parser(self) -> None:
        self.assertEqual(
            launcher.parse_launchd_pid(
                "state = running\n\tpid = 12345\n\tlast exit code = (never exited)\n"
            ),
            12345,
        )
        self.assertIsNone(launcher.parse_launchd_pid("state = waiting\n"))


if __name__ == "__main__":
    unittest.main()
