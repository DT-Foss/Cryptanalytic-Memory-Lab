#!/usr/bin/env python3
"""Focused zero-science tests for the O1C-0158 resident M242 runner."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Callable, Mapping

import execute_o1c0158 as executor
import o1c0158_preflight as target


HERE = Path(__file__).resolve().parent
TOY = HERE / "toy_explicit_mask_resident.py"


def runtime_paths(root: Path) -> executor.RuntimePaths:
    return executor.RuntimePaths(
        live=root / "LIVE.jsonl",
        commands=root / "COMMANDS.jsonl",
        acks=root / "ACKS.jsonl",
        stderr=root / "STDERR.log",
        checkpoint=root / "CHECKPOINT.json",
        result=root / "RESULT.json",
        pid_manifest=root / "PID.json",
        private_order=root / "PRIVATE_ORDER.txt",
        private_metadata=root / "PRIVATE_METADATA.json",
        run_lock=root / ".RUNNING",
    )


def jsonl(path: Path) -> list[Mapping[str, object]]:
    result: list[Mapping[str, object]] = []
    for raw in path.read_bytes().splitlines(keepends=True):
        if not raw.endswith(b"\n"):
            raise AssertionError(f"incomplete JSONL row: {path}")
        parsed = json.loads(raw)
        if not isinstance(parsed, Mapping):
            raise AssertionError(f"non-object JSONL row: {path}")
        result.append(parsed)
    return result


def run_toy(
    root: Path,
    statuses: str,
    *,
    max_attempts: int,
    sat_verifier: Callable[[object], Mapping[str, object]] | None = None,
) -> tuple[Mapping[str, object], executor.RuntimePaths, int]:
    paths = runtime_paths(root)
    executor.reserve_outputs(paths, target.FEED_ORDER.read_bytes())
    started = time.monotonic()
    with paths.stderr.open("ab", buffering=0) as stderr:
        process = subprocess.Popen(
            [sys.executable, str(TOY), statuses],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr,
        )
        verifier = sat_verifier or executor.verify_public_sat
        result = executor.drive_process(
            process,
            paths,
            semantic_argv=["toy_explicit_mask_resident.py", statuses],
            preflight_payload_sha256="0" * 64,
            started_monotonic=started,
            max_attempts=max_attempts,
            sat_verifier=verifier,
        )
        native_pid = process.pid
    if paths.stderr.read_bytes():
        raise AssertionError("toy emitted stderr")
    return result, paths, native_pid


class ResidentM242Tests(unittest.TestCase):
    def test_multiple_authorized_retries_one_pid_and_ACK_causality(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0158-retries-") as temporary:
            result, paths, native_pid = run_toy(
                Path(temporary), "0,0,20", max_attempts=8
            )
            self.assertEqual(result["status"], 20)
            self.assertEqual(
                result["classification"],
                "EXACT_STATUS20_CORE_AFTER_RESIDENT_STATUS0_RETRIES",
            )
            attempts = result["attempts"]
            self.assertIsInstance(attempts, list)
            assert isinstance(attempts, list)
            self.assertEqual([row["status"] for row in attempts], [0, 0, 20])
            self.assertEqual(
                [row["mask_attempt_ordinal"] for row in attempts], [0, 1, 2]
            )
            self.assertEqual(
                [row["retry_of_sequence"] for row in attempts], [None, 0, 1]
            )
            self.assertTrue(all(row["native_pid"] == native_pid for row in attempts))

            commands = jsonl(paths.commands)
            acks = jsonl(paths.acks)
            self.assertEqual(len(commands), 4)
            self.assertEqual(len(acks), 3)
            self.assertEqual([row["selector_generation"] for row in acks], [2, 3, 4])
            for sequence in range(1, 3):
                self.assertEqual(commands[sequence]["sequence"], sequence)
                self.assertEqual(
                    commands[sequence]["previous_receipt_sequence"], sequence - 1
                )
                self.assertEqual(
                    commands[sequence]["expected_selector_generation"], sequence + 1
                )
                self.assertEqual(acks[sequence - 1]["receipt_sequence"], sequence - 1)
                self.assertTrue(acks[sequence - 1]["ACK_fsynced_before_next_command"])

            live = jsonl(paths.live)
            header, first_receipt = live[0], live[1]
            state = target.controller.ExplicitMaskController(header)
            state.query_command(
                target.DROP_MASK_HEX,
                command_id="O1C0158_M242_000",
                policy_label="resident_same_query_compounding",
                context_label="m242_p009_p010",
                phase="motif",
            )
            state.ingest_receipt(first_receipt)
            with self.assertRaises(target.controller.ControllerError):
                state.query_command(
                    target.DROP_MASK_HEX,
                    command_id="forbidden_before_ACK",
                    policy_label="resident_same_query_compounding",
                    context_label="m242_p009_p010",
                    phase="motif",
                    retry_prior_status0=True,
                )

    def test_SAT_terminal_requires_injected_public_PASS(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0158-sat-") as temporary:
            calls: list[object] = []

            def verifier(model: object) -> Mapping[str, object]:
                calls.append(model)
                self.assertEqual(model, target.CANDIDATE_HEX)
                return {
                    "verification": "PASS",
                    "method": "toy independent public verifier",
                    "verified_blocks": 8,
                    "historical_reveal_read": False,
                }

            result, paths, _native_pid = run_toy(
                Path(temporary), "10", max_attempts=4, sat_verifier=verifier
            )
            self.assertEqual(len(calls), 1)
            self.assertEqual(result["status"], 10)
            self.assertEqual(result["classification"], "PUBLIC_8_BLOCK_KEY_RECOVERY")
            terminal = result["terminal_outcome"]
            self.assertIsInstance(terminal, Mapping)
            assert isinstance(terminal, Mapping)
            verification = terminal["independent_public_verification"]
            self.assertIsInstance(verification, Mapping)
            assert isinstance(verification, Mapping)
            self.assertEqual(verification["verification"], "PASS")
            self.assertEqual(jsonl(paths.commands)[-1]["command"], "stop")

    def test_SAT_without_public_PASS_cannot_create_recovery_result(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0158-sat-fail-") as temporary:
            root = Path(temporary)
            paths = runtime_paths(root)
            executor.reserve_outputs(paths, target.FEED_ORDER.read_bytes())
            with paths.stderr.open("ab", buffering=0) as stderr:
                process = subprocess.Popen(
                    [sys.executable, str(TOY), "10"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=stderr,
                )
                with self.assertRaises(executor.ExecutionError):
                    executor.drive_process(
                        process,
                        paths,
                        semantic_argv=["toy_explicit_mask_resident.py", "10"],
                        preflight_payload_sha256="0" * 64,
                        started_monotonic=time.monotonic(),
                        max_attempts=1,
                        sat_verifier=lambda _model: {"verification": "FAIL"},
                    )
            self.assertFalse(paths.result.exists())
            receipts = [
                row
                for row in jsonl(paths.live)
                if row.get("schema") == target.controller.RECEIPT_SCHEMA
            ]
            self.assertEqual(len(receipts), 1)
            self.assertEqual(receipts[0]["status"], 10)

    def test_128_status0_attempts_gracefully_stop_with_bounded_state(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0158-cap-") as temporary:
            statuses = ",".join("0" for _ in range(128))
            result, paths, native_pid = run_toy(
                Path(temporary), statuses, max_attempts=128
            )
            self.assertEqual(result["status"], 0)
            self.assertEqual(result["classification"], "RESIDENT_128_ATTEMPTS_STATUS0")
            self.assertEqual(len(jsonl(paths.acks)), 128)
            self.assertEqual(len(jsonl(paths.commands)), 129)
            footer = jsonl(paths.live)[-1]
            self.assertEqual(footer["query_count"], 128)
            self.assertEqual(footer["native_pid"], native_pid)
            normalizer = result["normalizer_state"]
            self.assertIsInstance(normalizer, Mapping)
            assert isinstance(normalizer, Mapping)
            self.assertEqual(normalizer["slot_count"], 64)
            self.assertEqual(normalizer["history_entries"], 0)

    def test_paid_malformed_receipt_is_fsynced_before_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0158-raw-") as temporary:
            root = Path(temporary)
            paths = runtime_paths(root)
            executor.reserve_outputs(paths, target.FEED_ORDER.read_bytes())
            with paths.stderr.open("ab", buffering=0) as stderr:
                process = subprocess.Popen(
                    [sys.executable, str(TOY), "bad"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=stderr,
                )
                with self.assertRaises(executor.ExecutionError):
                    executor.drive_process(
                        process,
                        paths,
                        semantic_argv=["toy_explicit_mask_resident.py", "bad"],
                        preflight_payload_sha256="0" * 64,
                        started_monotonic=time.monotonic(),
                        max_attempts=1,
                        sat_verifier=lambda _model: {"verification": "PASS"},
                    )
            raw = paths.live.read_bytes()
            self.assertIn(b'{"schema":"paid-but-malformed"}\n', raw)
            self.assertEqual(process.returncode, 0)

    def test_valid_paid_receipt_survives_native_crash_before_retry(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0158-crash-") as temporary:
            root = Path(temporary)
            paths = runtime_paths(root)
            executor.reserve_outputs(paths, target.FEED_ORDER.read_bytes())
            with paths.stderr.open("ab", buffering=0) as stderr:
                process = subprocess.Popen(
                    [sys.executable, str(TOY), "crash"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=stderr,
                )
                with self.assertRaises(executor.ExecutionError):
                    executor.drive_process(
                        process,
                        paths,
                        semantic_argv=["toy_explicit_mask_resident.py", "crash"],
                        preflight_payload_sha256="0" * 64,
                        started_monotonic=time.monotonic(),
                        max_attempts=2,
                        sat_verifier=lambda _model: {"verification": "PASS"},
                    )
            live = jsonl(paths.live)
            self.assertEqual(live[1]["schema"], target.controller.RECEIPT_SCHEMA)
            self.assertEqual(live[1]["status"], 0)
            self.assertEqual(live[1]["delta_conflicts"], 4096)
            self.assertEqual(process.returncode, 23)

    def test_duplicate_execution_is_refused_before_process_start(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0158-duplicate-") as temporary:
            paths = runtime_paths(Path(temporary))
            order = target.FEED_ORDER.read_bytes()
            executor.reserve_outputs(paths, order)
            with self.assertRaises(executor.ExecutionError):
                executor.reserve_outputs(paths, order)
            self.assertFalse(paths.pid_manifest.exists())

    def test_dependency_and_claim_preflight_has_zero_science_calls(self) -> None:
        payload = target.build_payload()
        claims = payload["claim_boundary"]
        self.assertIsInstance(claims, Mapping)
        assert isinstance(claims, Mapping)
        self.assertEqual(claims["scientific_native_solver_calls"], 0)
        self.assertEqual(claims["full_round_calls"], 0)
        self.assertFalse(claims["cross_query_transfer_claimed"])
        cold = payload["cold_discriminator"]
        self.assertIsInstance(cold, Mapping)
        assert isinstance(cold, Mapping)
        baseline = cold["cold_baseline_result"]
        self.assertIsInstance(baseline, Mapping)
        assert isinstance(baseline, Mapping)
        self.assertEqual(baseline["sha256"], target.BASELINE_RESULT_SHA256)
        resident = payload["resident_dependency"]
        self.assertIsInstance(resident, Mapping)
        assert isinstance(resident, Mapping)
        preflight = resident["preflight"]
        self.assertIsInstance(preflight, Mapping)
        assert isinstance(preflight, Mapping)
        self.assertEqual(preflight["sha256"], target.O1C0156_V2_PREFLIGHT_SHA256)
        launch = payload["launch"]
        self.assertIsInstance(launch, Mapping)
        assert isinstance(launch, Mapping)
        argv = launch["semantic_argv"]
        self.assertIsInstance(argv, list)
        assert isinstance(argv, list)
        self.assertEqual(
            argv[0],
            "scratch/o1c0156_explicit_mask_resident/explicit-mask-resident-v2",
        )
        self.assertEqual(os.path.commonpath([str(HERE), str(TOY)]), str(HERE))


if __name__ == "__main__":
    unittest.main(verbosity=2)
