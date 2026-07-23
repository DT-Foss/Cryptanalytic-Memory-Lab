#!/usr/bin/env python3
"""Focused zero-science tests for the O1C-0213 future arm."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import assumption_crossover_controller as controller
import execute_o1c0213 as executor
import o1c0213_preflight as target


def native_header() -> dict[str, object]:
    return {
        "schema": controller.HEADER_SCHEMA,
        "cadical_version": "3.0.0",
        "native_pid": 12345,
        "variables": 6_000_000,
        "key_variables": 256,
        "conflict_limit_per_query": controller.CONFLICT_LIMIT,
        "query_limit": controller.MAX_ATTEMPTS,
        "seed": controller.SEED,
        "assumption_feed_mode": "selector-crossover",
        "assumption_crossover_sequence": controller.CROSSOVER_SEQUENCE,
        "candidate_hex": controller.CANDIDATE_HEX,
        "initial_mask_hex": controller.PARENT_M240_MASK_HEX,
        "initial_width": 240,
        "active_generation": 0,
        "feed_order_sha256": controller.NATURAL_ORDER_SHA256,
        "initial_selector_generation": target.INITIAL_SELECTOR_GENERATION,
        "initial_selector_order_sha256": controller.O1_ORDER_SHA256,
        "injected_clause_sha256": controller.PARENT_M240_CLAUSE_SHA256,
        "command_schema": controller.COMMAND_SCHEMA,
        "receipt_schema": controller.RECEIPT_SCHEMA,
        "target_or_reveal_consumed": False,
        "scientific_timeout": None,
    }


def status0_receipt(
    command: dict[str, object],
    *,
    selector_generation: int,
) -> dict[str, object]:
    raw_sequence = command["sequence"]
    if isinstance(raw_sequence, bool) or not isinstance(raw_sequence, int):
        raise AssertionError("test command sequence is not an integer")
    sequence = raw_sequence
    source, order_hash = controller.expected_assumption_order(sequence)
    return {
        "schema": controller.RECEIPT_SCHEMA,
        "native_pid": 12345,
        "command_sequence": sequence,
        "command_id": command["command_id"],
        "previous_receipt_sequence": command["previous_receipt_sequence"],
        "policy_label": command["policy_label"],
        "context_label": command["context_label"],
        "phase": command["phase"],
        "attempted_count": command["attempted_count"],
        "mask_attempt_ordinal": command["mask_attempt_ordinal"],
        "retry_of_sequence": command["retry_of_sequence"],
        "parent_id": command["parent_id"],
        "child_index": command["child_index"],
        "depth": command["depth"],
        "expected_selector_generation": selector_generation,
        "expected_selector_order_sha256": controller.O1_ORDER_SHA256,
        "observed_selector_generation": selector_generation,
        "observed_selector_order_sha256": controller.O1_ORDER_SHA256,
        "selector_reload_status": "unchanged",
        "assumption_order_source": source,
        "assumption_order_sha256": order_hash,
        "assumption_count": 238,
        "active_generation_before": 0,
        "active_generation_after": 0,
        "active_mask_before_hex": controller.PARENT_M240_MASK_HEX,
        "attempted_drop_mask_hex": controller.DROP_MASK_HEX,
        "query_mask_hex": controller.QUERY_M238_MASK_HEX,
        "query_width": 238,
        "status": 0,
        "result_core_mask_hex": "00" * 32,
        "result_core_width": 0,
        "active_mask_after_hex": controller.PARENT_M240_MASK_HEX,
        "active_width_after": 240,
        "adopted_core": False,
        "delta_conflicts": controller.CONFLICT_LIMIT,
        "delta_decisions": 17,
        "delta_propagations": 101,
        "cumulative_conflicts": (sequence + 1) * controller.CONFLICT_LIMIT,
        "cumulative_decisions": (sequence + 1) * 17,
        "cumulative_propagations": (sequence + 1) * 101,
        "wall_microseconds": 1_000,
        "key_model_hex": None,
        "public_verification_required": False,
    }


class AssumptionCrossoverTests(unittest.TestCase):
    def test_header_accepts_only_exact_mode_cutoff_and_hashes(self) -> None:
        state = controller.AssumptionCrossoverController(native_header())
        self.assertEqual(state.next_sequence, 0)
        bad_values = {
            "schema": "wrong",
            "assumption_feed_mode": "natural",
            "assumption_crossover_sequence": 191,
            "feed_order_sha256": controller.O1_ORDER_SHA256,
            "initial_selector_order_sha256": controller.NATURAL_ORDER_SHA256,
            "command_schema": "wrong",
            "receipt_schema": "wrong",
            "query_limit": 511,
        }
        for field, value in bad_values.items():
            with self.subTest(field=field):
                header = native_header()
                header[field] = value
                with self.assertRaises(controller.ControllerError):
                    controller.AssumptionCrossoverController(header)

    def test_r191_is_natural_and_r192_is_selector_in_live_state_machine(self) -> None:
        state = controller.AssumptionCrossoverController(native_header())
        observed: dict[int, tuple[object, object]] = {}
        generation = target.INITIAL_SELECTOR_GENERATION
        for sequence in range(193):
            command_mapping, _payload = state.query_command(
                controller.DROP_MASK_HEX,
                command_id=f"test_{sequence}",
                policy_label="test",
                context_label="m238",
                phase="motif",
                retry_prior_status0=sequence > 0,
            )
            command = dict(command_mapping)
            receipt = status0_receipt(command, selector_generation=generation)
            state.ingest_receipt(receipt)
            observed[sequence] = (
                receipt["assumption_order_source"],
                receipt["assumption_order_sha256"],
            )
            generation += 1
            state.acknowledge_receipt(sequence, generation, controller.O1_ORDER_SHA256)
        self.assertEqual(
            observed[191], ("natural-feed", controller.NATURAL_ORDER_SHA256)
        )
        self.assertEqual(observed[192], ("selector", controller.O1_ORDER_SHA256))
        self.assertEqual(state.query_count, 193)

    def test_receipt_source_hash_and_count_fail_closed(self) -> None:
        valid = {
            "schema": controller.RECEIPT_SCHEMA,
            "command_sequence": 192,
            "query_width": 238,
            "assumption_count": 238,
            "assumption_order_source": "selector",
            "assumption_order_sha256": controller.O1_ORDER_SHA256,
        }
        self.assertEqual(
            controller.validate_receipt_actuator(valid)["assumption_count"], 238
        )
        mutations = {
            "schema": "wrong",
            "assumption_order_source": "natural-feed",
            "assumption_order_sha256": controller.NATURAL_ORDER_SHA256,
            "assumption_count": 237,
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                receipt = dict(valid)
                receipt[field] = value
                with self.assertRaises(controller.ControllerError):
                    controller.validate_receipt_actuator(receipt)
        pre = dict(valid)
        pre["command_sequence"] = 191
        with self.assertRaises(controller.ControllerError):
            controller.validate_receipt_actuator(pre)


class FrozenInputTests(unittest.TestCase):
    def test_orders_are_private_copies_and_differ_255_positions(self) -> None:
        evidence = target.validate_frozen_inputs()
        self.assertEqual(evidence["unique_variables"], 256)
        self.assertEqual(evidence["differing_positions"], 255)
        self.assertTrue(evidence["arm_private_copies_are_not_path_or_inode_aliases"])

    def test_malformed_orders_fail_closed(self) -> None:
        cases = {
            "missing": "\n".join(str(value) for value in range(1, 256)) + "\n",
            "duplicate": "\n".join(["1", *map(str, range(1, 256))]) + "\n",
            "out_of_range": "\n".join(map(str, range(2, 258))) + "\n",
        }
        with tempfile.TemporaryDirectory(prefix="o1c0213-orders-") as temporary:
            for label, text in cases.items():
                with self.subTest(label=label):
                    path = Path(temporary) / f"{label}.txt"
                    path.write_text(text, encoding="ascii")
                    expected = target.sha256_path(path)
                    with self.assertRaises(target.PreflightError):
                        target.parse_order(path, expected, label)

    def test_source_drift_fails_hash_gate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0213-drift-") as temporary:
            path = Path(temporary) / "source"
            path.write_bytes(b"tracked")
            expected = target.sha256_path(path)
            target.require_hash(path, expected, "temporary source")
            path.write_bytes(b"drifted")
            with self.assertRaises(target.PreflightError):
                target.require_hash(path, expected, "temporary source")


class PackageTests(unittest.TestCase):
    def test_scientific_identity_and_semantic_argv_are_exact(self) -> None:
        identity = target.validate_scientific_identity()
        self.assertEqual(identity["query_width"], 238)
        self.assertEqual(identity["attempted_drop_variables"], [200, 18])
        launch = target.validate_argv()
        argv = launch["semantic_argv"]
        self.assertIsInstance(argv, list)
        assert isinstance(argv, list)
        self.assertEqual(
            argv[-4:],
            [
                "--assumption-feed-mode",
                "selector-crossover",
                "--assumption-crossover-sequence",
                "192",
            ],
        )

    def test_real_native_zero_query_stop_footer_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0213-footer-") as temporary:
            root = Path(temporary)
            cnf = root / "wire-smoke.cnf"
            cnf.write_text("p cnf 256 0\n", encoding="ascii")
            order = root / "selector.txt"
            order.write_bytes(target.FROZEN_O1_ORDER.read_bytes())
            metadata = root / "selector.json"
            metadata.write_bytes(
                target.canonical(
                    {
                        "schema": "o1-256-living-core-selector-order-v1",
                        "generation": target.INITIAL_SELECTOR_GENERATION,
                        "order_sha256": target.O1_ORDER_SHA256,
                    }
                )
                + b"\n"
            )
            argv = executor.absolute_command(target.semantic_argv())
            replacements = {
                "--cnf": cnf,
                "--live-order": order,
                "--order-metadata": metadata,
            }
            for option, path in replacements.items():
                argv[argv.index(option) + 1] = str(path)
            process = subprocess.Popen(
                argv,
                cwd=target.ROOT,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                assert process.stdout is not None
                assert process.stdin is not None
                assert process.stderr is not None
                header = json.loads(process.stdout.readline())
                state = controller.AssumptionCrossoverController(header)
                reason = "zero_query_footer_smoke"
                process.stdin.write(state.stop_command(reason))
                process.stdin.flush()
                process.stdin.close()
                footer = json.loads(process.stdout.readline())
                executor.validate_footer(
                    footer,
                    native_pid=process.pid,
                    expected_queries=0,
                    expected_reason=reason,
                )
                self.assertEqual(process.wait(timeout=30), 0)
                self.assertEqual(process.stderr.read(), b"")
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=10)
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None and not stream.closed:
                        stream.close()

    def test_footer_rejects_the_retired_field_contract(self) -> None:
        valid = {
            "schema": controller.FOOTER_SCHEMA,
            "native_pid": 12345,
            "append_only": True,
            "explicit_terminal": True,
            "query_count": 7,
            "next_sequence": 8,
            "terminal_reason": "controller_stop",
            "terminal_detail": "done",
        }
        executor.validate_footer(
            valid,
            native_pid=12345,
            expected_queries=7,
            expected_reason="done",
        )
        for field, value in {
            "next_sequence": 7,
            "terminal_reason": None,
            "terminal_detail": None,
            "append_only": False,
            "explicit_terminal": False,
        }.items():
            with self.subTest(field=field):
                malformed = dict(valid)
                malformed[field] = value
                with self.assertRaises(executor.ExecutionError):
                    executor.validate_footer(
                        malformed,
                        native_pid=12345,
                        expected_queries=7,
                        expected_reason="done",
                    )

    def test_resource_wait_and_child_environment_are_bounded(self) -> None:
        with (
            mock.patch.object(
                executor, "memory_pressure_free_percent", side_effect=[19, 20]
            ),
            mock.patch.object(executor.time, "sleep") as sleep,
        ):
            self.assertEqual(executor.wait_for_resource_headroom(), 20)
            sleep.assert_called_once_with(executor.MEMORY_PRESSURE_RECHECK_SECONDS)
        environment = executor.child_environment()
        self.assertEqual(environment["OMP_NUM_THREADS"], "1")
        self.assertEqual(environment["VECLIB_MAXIMUM_THREADS"], "1")
        self.assertEqual(environment["CUDA_VISIBLE_DEVICES"], "-1")

    def test_output_paths_reject_existing_live_arm_alias(self) -> None:
        evidence = target.validate_output_paths()
        self.assertTrue(evidence["all_paths_arm_private"])
        alias = target.PROTECTED_LIVE_DIRS[1] / "new-output"
        with self.assertRaises(target.PreflightError):
            target.validate_output_paths([alias])

    def test_full_preflight_is_zero_science_and_resource_gated(self) -> None:
        payload = target.build_payload()
        self.assertEqual(payload["decision"], target.DECISION)
        self.assertEqual(payload["captured_science_calls"], 0)
        authorization = payload["authorization"]
        self.assertIsInstance(authorization, dict)
        assert isinstance(authorization, dict)
        self.assertFalse(authorization["scientific_native_executed"])
        self.assertFalse(authorization["solver_called"])
        self.assertFalse(authorization["go_envelope_created"])
        self.assertFalse(authorization["pid_file_created"])
        gate = payload["resource_gate"]
        self.assertIsInstance(gate, dict)
        assert isinstance(gate, dict)
        self.assertFalse(gate["launch_authorized"])
        self.assertFalse(gate["present_in_this_preflight_package"])
        self.assertFalse(target.RUNTIME_DIR.exists())
        self.assertFalse(target.PID_MANIFEST.exists())
        self.assertFalse(target.RESOURCE_GATE.exists())

    def test_absent_resource_gate_cannot_reach_process_spawn(self) -> None:
        fake_payload = {"launch": {"semantic_argv_sha256": "a" * 64}}
        with tempfile.TemporaryDirectory(prefix="o1c0213-no-gate-") as temporary:
            capsule = Path(temporary) / "capsule.json"
            capsule.write_bytes(b"{}\n")
            missing = Path(temporary) / "missing.json"
            with (
                mock.patch.object(
                    executor,
                    "load_preflight",
                    return_value=(capsule, {}, fake_payload),
                ),
                mock.patch.object(executor.subprocess, "Popen") as popen,
            ):
                with self.assertRaises(executor.ExecutionError):
                    executor.execute(missing)
                popen.assert_not_called()
        self.assertFalse(target.RUNTIME_DIR.exists())

    def test_resource_gate_is_fresh_bound_and_non_bypassable(self) -> None:
        observed_now = datetime(2026, 7, 23, 16, 30, tzinfo=timezone.utc)
        payload = {"launch": {"semantic_argv_sha256": "a" * 64}}
        with tempfile.TemporaryDirectory(prefix="o1c0213-gate-") as temporary:
            root = Path(temporary)
            capsule = root / "capsule.json"
            capsule.write_bytes(b"capsule\n")
            gate_path = root / "gate.json"
            gate = {
                "schema": executor.RESOURCE_GATE_SCHEMA,
                "attempt_id": target.ATTEMPT_ID,
                "decision": "AUTHORIZE_SINGLE_COLD_LAUNCH",
                "authorized": True,
                "authorized_by": "future-explicit-launch-decision",
                "captured_at": (observed_now - timedelta(seconds=30)).isoformat(),
                "expires_at": (observed_now + timedelta(seconds=90)).isoformat(),
                "launch_nonce": "b" * 64,
                "preflight_capsule_sha256": target.sha256_path(capsule),
                "preflight_payload_sha256": target.sha256_bytes(
                    target.canonical(payload)
                ),
                "semantic_argv_sha256": "a" * 64,
                "native_binary_sha256": target.NATIVE_BINARY_SHA256,
                "resource_gate_bypass": False,
                "resource_snapshot": {
                    "conflicting_scientific_native_pids": [],
                    "o1c0213_runtime_paths_clear": True,
                    "same_repository": True,
                    "available_logical_cpus": 1,
                    "available_memory_bytes": 1_073_741_824,
                    "controller_nice": executor.REQUIRED_NICE,
                    "solver_threads": 1,
                    "gpu_mps_metal_enabled": False,
                    "resource_wait_enabled": True,
                    "protected_live_arms": [
                        {
                            "attempt_id": "O1C-0167",
                            "controller_pid": 49928,
                            "native_pid": 50123,
                            "required_untouched": True,
                        }
                    ],
                },
            }

            def write_gate(value: dict[str, object]) -> None:
                gate_path.unlink(missing_ok=True)
                gate_path.write_bytes(target.canonical(value) + b"\n")
                os.chmod(gate_path, 0o444)

            write_gate(gate)
            accepted = executor.validate_resource_gate(
                gate_path,
                capsule=capsule,
                payload=payload,
                current_time=observed_now,
            )
            self.assertTrue(accepted["authorized"])
            bypass = dict(gate)
            bypass["resource_gate_bypass"] = True
            write_gate(bypass)
            with self.assertRaises(executor.ExecutionError):
                executor.validate_resource_gate(
                    gate_path,
                    capsule=capsule,
                    payload=payload,
                    current_time=observed_now,
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
