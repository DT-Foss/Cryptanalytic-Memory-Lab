#!/usr/bin/env python3
"""Focused zero-science tests for the conditional O1C-0167 M238 runner."""

from __future__ import annotations

import json
import importlib
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Callable, Mapping
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import execute_o1c0167 as executor  # noqa: E402
import o1c0167_preflight as target  # noqa: E402


TOY = HERE / "toy_explicit_mask_resident.py"
EXPECTED_M238 = "00fcfdfffdffffffffffffffffdfffffffffffffffffffff7ffffffffeffd77f"
EXPECTED_M238_CLAUSE_SHA256 = (
    "b1d24bbe7674a4ffb44af016903d64b117c90be53caec99e7b44804da321be8a"
)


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


def toy_projection(core_mask_hex: str) -> dict[str, object]:
    if core_mask_hex != target.M238_MASK_HEX:
        raise AssertionError(f"unexpected projected core: {core_mask_hex}")
    return {
        "core_mask_hex": core_mask_hex,
        "core_width": 238,
        "direct_clause_sha256": target.M238_CLAUSE_SHA256,
        "current_attic_keys": 85_504,
        "projected_clause_keys": 262_144,
        "intersection_keys": 65_536,
        "marginal_new_keys": 196_608,
        "projected_union_keys": 282_112,
        "current_exact_clause_count": 24,
        "current_attic_complete_keys_enumerated": 85_504,
        "current_attic_full_keys_sha256": target.CURRENT_ATTIC_FULL_KEYS_SHA256,
        "method": "zero-science injected projection fixture",
    }


def synthetic_proven_parent() -> dict[str, object]:
    preflight = json.loads(target.O1C0161_PREFLIGHT.read_bytes())
    return {
        "schema": "o1c0161-resident-m240-compounding-result-v1",
        "attempt_id": "O1C-0161",
        "classification": "RESIDENT_EXACT_M240_AFTER_STATUS0_RETRIES",
        "status": 20,
        "terminal_outcome": {
            "status": 20,
            "attempt_count": 2,
            "result_core_mask_hex": target.PARENT_M240_MASK_HEX,
            "result_core_width": 240,
            "exact_projection": {
                "core_mask_hex": target.PARENT_M240_MASK_HEX,
                "core_width": 240,
                "direct_clause_sha256": target.PARENT_M240_CLAUSE_SHA256,
                "current_attic_keys": 18_944,
                "projected_clause_keys": 65_536,
                "intersection_keys": 16_384,
                "marginal_new_keys": 49_152,
                "projected_union_keys": 68_096,
            },
        },
        "resident_contract": {
            "native_pid_count": 1,
            "same_solver_instance": True,
            "one_cadical_instance": True,
            "scientific_wall_timeout_seconds": None,
        },
        "parent_exact_clause": {
            "source_attempt_id": "O1C-0158",
            "parent_mask_hex": target.EXACT_M242_MASK_HEX,
            "parent_clause_sha256": target.EXACT_M242_CLAUSE_SHA256,
        },
        "artifacts": {
            "preflight_scientific_payload_sha256": preflight[
                "scientific_payload_sha256"
            ]
        },
        "attempts": [{"status": 0}, {"status": 20}],
    }


def run_toy(
    root: Path,
    statuses: str,
    *,
    max_attempts: int,
    sat_verifier: Callable[[object], Mapping[str, object]] | None = None,
) -> tuple[Mapping[str, object], executor.RuntimePaths, int]:
    paths = runtime_paths(root)
    executor.reserve_outputs(paths, executor.frozen_selector_payload())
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
            o1c0166_recorded_pids=[process.pid + 1, process.pid + 2],
            max_attempts=max_attempts,
            sat_verifier=verifier,
        )
        native_pid = process.pid
    if paths.stderr.read_bytes():
        raise AssertionError("toy emitted stderr")
    return result, paths, native_pid


class ResidentM238Tests(unittest.TestCase):
    def test_M240_minus_200_18_identity_is_exactly_M238(self) -> None:
        self.assertEqual(target.M238_MASK_HEX, EXPECTED_M238)
        self.assertEqual(len(target.M238_MASK_HEX), 64)
        self.assertEqual(target.M238_CLAUSE_SHA256, EXPECTED_M238_CLAUSE_SHA256)
        self.assertEqual(
            target.controller.mask_difference(
                bytes.fromhex(target.PARENT_M240_MASK_HEX),
                bytes.fromhex(target.DROP_MASK_HEX),
            ).hex(),
            EXPECTED_M238,
        )
        self.assertEqual(
            target.controller.mask_width(target.M238_MASK_HEX, "M238"), 238
        )
        self.assertEqual(target.DROP_VARIABLES, (200, 18))

    def test_o1c0171_rebase_reconstructs_24_clause_85504_key_attic(self) -> None:
        projection = target.exact_projection(target.M238_MASK_HEX)
        self.assertEqual(projection["current_exact_clause_count"], 24)
        self.assertEqual(projection["current_attic_keys"], 85_504)
        self.assertEqual(
            projection["current_attic_full_keys_sha256"],
            target.CURRENT_ATTIC_FULL_KEYS_SHA256,
        )
        self.assertEqual(projection["intersection_keys"], 65_536)
        self.assertEqual(projection["marginal_new_keys"], 196_608)
        self.assertEqual(projection["projected_union_keys"], 282_112)
        self.assertEqual(
            projection["membership_fingerprints"],
            target.EXPECTED_PROJECTION_FINGERPRINTS,
        )
        commit = target.verify_o1c0171_source_commit()
        self.assertEqual(commit["abbreviated"], "2628e53")
        self.assertEqual(commit["full"], target.O1C0171_SOURCE_COMMIT_FULL)

    def test_native_header_separates_feed_and_private_selector_hashes(self) -> None:
        native_pid = 12345
        header: dict[str, object] = {
            "schema": target.controller.HEADER_SCHEMA,
            "cadical_version": "3.0.0",
            "native_pid": native_pid,
            "variables": 256,
            "key_variables": 256,
            "conflict_limit_per_query": 4096,
            "query_limit": 512,
            "seed": 0,
            "candidate_hex": target.CANDIDATE_HEX,
            "initial_mask_hex": target.PARENT_M240_MASK_HEX,
            "initial_width": 240,
            "active_generation": 0,
            "feed_order_sha256": target.FEED_ORDER_SHA256,
            "initial_selector_generation": target.INITIAL_SELECTOR_GENERATION,
            "initial_selector_order_sha256": target.FROZEN_SELECTOR_ORDER_SHA256,
            "injected_clause_sha256": target.PARENT_M240_CLAUSE_SHA256,
            "command_schema": target.controller.COMMAND_SCHEMA,
            "receipt_schema": target.controller.RECEIPT_SCHEMA,
            "target_or_reveal_consumed": False,
            "scientific_timeout": None,
        }
        executor.validate_header(header, native_pid)
        for field, wrong_hash in (
            ("feed_order_sha256", target.FROZEN_SELECTOR_ORDER_SHA256),
            ("initial_selector_order_sha256", target.FEED_ORDER_SHA256),
        ):
            with self.subTest(field=field):
                mismatched = dict(header)
                mismatched[field] = wrong_hash
                with self.assertRaisesRegex(
                    executor.ExecutionError, "native resident header contract differs"
                ):
                    executor.validate_header(mismatched, native_pid)

    def test_fresh_process_pid_claim_fails_closed_on_recorded_pid_reuse(self) -> None:
        self.assertEqual(executor.validate_fresh_process_pid(30, [10, 20]), (10, 20))
        with self.assertRaisesRegex(executor.ExecutionError, "reuses"):
            executor.validate_fresh_process_pid(20, [10, 20])
        with self.assertRaisesRegex(executor.ExecutionError, "identity differs"):
            executor.validate_fresh_process_pid(30, [10, 10])

    def test_status20_attempt0_is_direct_exact_M238(self) -> None:
        calls: list[str] = []

        def projection(core_mask_hex: str) -> dict[str, object]:
            calls.append(core_mask_hex)
            return toy_projection(core_mask_hex)

        with tempfile.TemporaryDirectory(prefix="o1c0167-direct-") as temporary:
            with mock.patch.object(target, "exact_projection", projection):
                result, paths, _native_pid = run_toy(
                    Path(temporary), "20", max_attempts=4
                )
            self.assertEqual(calls, [target.M238_MASK_HEX])
            self.assertEqual(result["status"], 20)
            self.assertEqual(
                result["classification"],
                "THIRD_PAIR_COLD_SUCCESSOR_DIRECT_EXACT_M238_OR_STRONGER_FIRST_ATTEMPT",
            )
            terminal = result["terminal_outcome"]
            self.assertIsInstance(terminal, Mapping)
            assert isinstance(terminal, Mapping)
            self.assertEqual(
                terminal["exact_projection"], toy_projection(EXPECTED_M238)
            )
            self.assertEqual(jsonl(paths.commands)[-1]["command"], "stop")

    def test_multiple_authorized_retries_one_pid_and_ACK_causality(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0167-retries-") as temporary:
            with mock.patch.object(target, "exact_projection", toy_projection):
                result, paths, native_pid = run_toy(
                    Path(temporary), "0,0,20", max_attempts=8
                )
            self.assertEqual(result["status"], 20)
            self.assertEqual(
                result["classification"],
                "THIRD_PAIR_COLD_SUCCESSOR_RESIDENT_EXACT_M238_OR_STRONGER_AFTER_STATUS0_RETRIES",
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
            self.assertTrue(
                all(row["query_mask_hex"] == EXPECTED_M238 for row in attempts)
            )

            commands = jsonl(paths.commands)
            acks = jsonl(paths.acks)
            self.assertEqual(len(commands), 4)
            self.assertEqual(len(acks), 3)
            self.assertEqual(
                [row["selector_generation"] for row in acks],
                [
                    target.INITIAL_SELECTOR_GENERATION + 1,
                    target.INITIAL_SELECTOR_GENERATION + 2,
                    target.INITIAL_SELECTOR_GENERATION + 3,
                ],
            )
            for sequence in range(1, 3):
                self.assertEqual(commands[sequence]["sequence"], sequence)
                self.assertEqual(
                    commands[sequence]["previous_receipt_sequence"], sequence - 1
                )
                self.assertEqual(
                    commands[sequence]["expected_selector_generation"],
                    target.INITIAL_SELECTOR_GENERATION + sequence,
                )
                self.assertEqual(acks[sequence - 1]["receipt_sequence"], sequence - 1)
                self.assertTrue(acks[sequence - 1]["receipt_fsynced_before_ingest"])
                self.assertTrue(acks[sequence - 1]["metadata_fsynced_before_ACK"])
                self.assertTrue(acks[sequence - 1]["ACK_fsynced_before_next_command"])

            live = jsonl(paths.live)
            header, first_receipt = live[0], live[1]
            state = target.controller.ExplicitMaskController(header)
            state.query_command(
                target.DROP_MASK_HEX,
                command_id="O1C0167_M238_000",
                policy_label="third_pair_cold_successor",
                context_label="m238_p200_p18",
                phase="motif",
            )
            state.ingest_receipt(first_receipt)
            with self.assertRaises(target.controller.ControllerError):
                state.query_command(
                    target.DROP_MASK_HEX,
                    command_id="forbidden_before_ACK",
                    policy_label="third_pair_cold_successor",
                    context_label="m238_p200_p18",
                    phase="motif",
                    retry_prior_status0=True,
                )

    def test_SAT_terminal_requires_injected_public_PASS(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0167-sat-") as temporary:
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
            self.assertEqual(
                result["classification"],
                "THIRD_PAIR_COLD_SUCCESSOR_PUBLIC_8_BLOCK_KEY_RECOVERY",
            )
            terminal = result["terminal_outcome"]
            self.assertIsInstance(terminal, Mapping)
            assert isinstance(terminal, Mapping)
            verification = terminal["independent_public_verification"]
            self.assertIsInstance(verification, Mapping)
            assert isinstance(verification, Mapping)
            self.assertEqual(verification["verification"], "PASS")
            self.assertEqual(jsonl(paths.commands)[-1]["command"], "stop")

    def test_SAT_without_public_PASS_cannot_create_recovery_result(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0167-sat-fail-") as temporary:
            root = Path(temporary)
            paths = runtime_paths(root)
            executor.reserve_outputs(paths, executor.frozen_selector_payload())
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
                        o1c0166_recorded_pids=[process.pid + 1, process.pid + 2],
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
            self.assertEqual(len(jsonl(paths.acks)), 1)

    def test_512_status0_attempts_gracefully_stop_with_bounded_state(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0167-cap-") as temporary:
            statuses = ",".join("0" for _ in range(512))
            result, paths, native_pid = run_toy(
                Path(temporary), statuses, max_attempts=512
            )
            self.assertEqual(result["status"], 0)
            self.assertEqual(
                result["classification"],
                "THIRD_PAIR_COLD_SUCCESSOR_512_ATTEMPTS_STATUS0",
            )
            self.assertEqual(len(jsonl(paths.acks)), 512)
            self.assertEqual(len(jsonl(paths.commands)), 513)
            footer = jsonl(paths.live)[-1]
            self.assertEqual(footer["query_count"], 512)
            self.assertEqual(footer["native_pid"], native_pid)
            resident = result["resident_contract"]
            self.assertIsInstance(resident, Mapping)
            assert isinstance(resident, Mapping)
            self.assertTrue(resident["fresh_process_no_retained_o1c0166_state"])
            self.assertNotIn(native_pid, resident["O1C0166_recorded_pids"])
            normalizer = result["normalizer_state"]
            self.assertIsInstance(normalizer, Mapping)
            assert isinstance(normalizer, Mapping)
            self.assertEqual(normalizer["slot_count"], 64)
            self.assertEqual(normalizer["history_entries"], 0)

    def test_paid_malformed_receipt_is_fsynced_before_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0167-raw-") as temporary:
            root = Path(temporary)
            paths = runtime_paths(root)
            executor.reserve_outputs(paths, executor.frozen_selector_payload())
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
                        o1c0166_recorded_pids=[process.pid + 1, process.pid + 2],
                        max_attempts=1,
                        sat_verifier=lambda _model: {"verification": "PASS"},
                    )
            raw = paths.live.read_bytes()
            self.assertIn(b'{"schema":"paid-but-malformed"}\n', raw)
            self.assertEqual(process.returncode, 0)

    def test_valid_paid_receipt_survives_native_crash_before_retry(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0167-crash-") as temporary:
            root = Path(temporary)
            paths = runtime_paths(root)
            executor.reserve_outputs(paths, executor.frozen_selector_payload())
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
                        o1c0166_recorded_pids=[process.pid + 1, process.pid + 2],
                        max_attempts=2,
                        sat_verifier=lambda _model: {"verification": "PASS"},
                    )
            live = jsonl(paths.live)
            self.assertEqual(live[1]["schema"], target.controller.RECEIPT_SCHEMA)
            self.assertEqual(live[1]["status"], 0)
            self.assertEqual(live[1]["delta_conflicts"], 4096)
            self.assertEqual(len(jsonl(paths.acks)), 1)
            self.assertEqual(process.returncode, 23)

    def test_duplicate_execution_is_refused_before_process_start(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0167-duplicate-") as temporary:
            paths = runtime_paths(Path(temporary))
            order = executor.frozen_selector_payload()
            executor.reserve_outputs(paths, order)
            with self.assertRaises(executor.ExecutionError):
                executor.reserve_outputs(paths, order)
            self.assertFalse(paths.pid_manifest.exists())

    def test_executor_artifact_group_rejects_repository_escape(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0167-outside-") as temporary:
            outside = Path(temporary) / "artifact.bin"
            outside.write_bytes(b"sealed\n")
            relative = os.path.relpath(outside, target.ROOT)
            payload = {
                "implementation": {
                    "escape": {
                        "path": relative,
                        "bytes": outside.stat().st_size,
                        "sha256": target.sha256_path(outside),
                    }
                }
            }
            with self.assertRaisesRegex(executor.ExecutionError, "escapes"):
                executor._validate_artifact_group(payload, "implementation")
            with self.assertRaisesRegex(target.PreflightError, "escapes"):
                target.validate_artifact_record(
                    payload["implementation"]["escape"], "escape"
                )

    def test_footer_detail_must_echo_the_durable_stop_reason(self) -> None:
        state = mock.Mock()
        state.active_generation = 0
        state.active = bytes.fromhex(target.PARENT_M240_MASK_HEX)
        footer = {
            "schema": target.controller.FOOTER_SCHEMA,
            "native_pid": 7,
            "append_only": True,
            "explicit_terminal": True,
            "terminal_reason": "controller_stop",
            "terminal_detail": "wrong_reason",
            "query_count": 1,
            "next_sequence": 2,
            "active_generation": 0,
            "final_active_mask_hex": target.PARENT_M240_MASK_HEX,
            "final_width": 240,
            "total_conflicts": 0,
            "total_decisions": 0,
            "total_propagations": 0,
            "injected_clause_sha256": target.PARENT_M240_CLAUSE_SHA256,
        }
        with self.assertRaisesRegex(executor.ExecutionError, "footer differs"):
            executor.validate_footer(
                footer,
                native_pid=7,
                attempts=1,
                expected_detail="status20_exact_M238_or_stronger_core",
                state=state,
                cumulative={"conflicts": 0, "decisions": 0, "propagations": 0},
            )

    def test_frozen_source_creates_runtime_order_and_generation_without_mutable_read(
        self,
    ) -> None:
        class PoisonMutableSelector:
            def read_bytes(self) -> bytes:
                raise AssertionError("mutable research selector was read")

        with tempfile.TemporaryDirectory(prefix="o1c0167-frozen-") as temporary:
            root = Path(temporary)
            frozen = root / "FROZEN_SOURCE.txt"
            frozen.write_bytes(b"200\n18\n")
            frozen_sha = target.sha256_path(frozen)
            paths = runtime_paths(root / "runtime")
            paths.live.parent.mkdir()
            with (
                mock.patch.object(target, "FROZEN_SELECTOR_ORDER", frozen),
                mock.patch.object(target, "FROZEN_SELECTOR_ORDER_SHA256", frozen_sha),
                mock.patch.object(target, "FEED_ORDER", PoisonMutableSelector()),
            ):
                payload = executor.frozen_selector_payload()
                executor.reserve_outputs(paths, payload)
                self.assertEqual(paths.private_order.read_bytes(), b"200\n18\n")
                metadata = json.loads(paths.private_metadata.read_bytes())
                self.assertEqual(
                    metadata,
                    {
                        "schema": target.SELECTOR_SCHEMA,
                        "generation": target.INITIAL_SELECTOR_GENERATION,
                        "order_sha256": frozen_sha,
                    },
                )

    def test_failure_result_makes_no_scientific_claim(self) -> None:
        with tempfile.TemporaryDirectory(prefix="o1c0167-failure-") as temporary:
            paths = runtime_paths(Path(temporary))
            executor.write_failure_result(
                paths,
                executor.ExecutionError("synthetic operational failure"),
                process=None,
            )
            result = json.loads(paths.result.read_bytes())
            self.assertEqual(
                result["classification"],
                "OPERATIONAL_FAILURE_NO_SCIENTIFIC_CLAIM",
            )
            self.assertIsNone(result["status"])
            claims = result["claim_boundary"]
            self.assertFalse(claims["scientific_result_claimed"])
            self.assertFalse(claims["new_exact_gain_claimed"])
            self.assertFalse(claims["key_recovery_claimed"])
            self.assertFalse(claims["cross_query_transfer_claimed"])

    def test_dependency_and_claim_preflight_has_zero_science_calls(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0167-parent-fixture-", dir=HERE
        ) as temporary:
            parent_path = Path(temporary) / "PROVEN_M240_RESULT.json"
            gate_path = Path(temporary) / "O1C0166_STATUS0_RESULT.json"
            parent_path.write_bytes(b"{}\n")
            gate_path.write_bytes(b"{}\n")
            parent_record = {
                "result": target.artifact(parent_path),
                "proof_classification": "PROVEN_EXACT_STATUS20_M240",
                "classification": "RESIDENT_EXACT_M240_AFTER_STATUS0_RETRIES",
                "attempt_count": 54,
                "terminal_status": 20,
                "parent_mask_hex": target.PARENT_M240_MASK_HEX,
                "parent_clause_sha256": target.PARENT_M240_CLAUSE_SHA256,
            }
            gate_record = {
                "result": target.artifact(gate_path),
                "preflight": target.artifact(target.O1C0166_PREFLIGHT),
                "gate_classification": (
                    "NATURAL_COLD_SUCCESSOR_512_STATUS0_THIRD_PAIR_GATE"
                ),
                "classification": "COLD_SUCCESSOR_512_ATTEMPTS_STATUS0",
                "terminal_status": 0,
                "attempt_count": 512,
                "third_pair_cold_successor_authorized": True,
                "retained_in_memory_state": False,
            }
            with (
                mock.patch.object(target, "O1C0161_RESULT", parent_path),
                mock.patch.multiple(
                    target,
                    O1C0166_RESULT=gate_path,
                    O1C0166_LIVE=gate_path,
                    O1C0166_COMMANDS=gate_path,
                    O1C0166_ACKS=gate_path,
                    O1C0166_STDERR=gate_path,
                    O1C0166_CHECKPOINT=gate_path,
                    O1C0166_PID_MANIFEST=gate_path,
                    O1C0166_PRIVATE_ORDER=gate_path,
                    O1C0166_PRIVATE_METADATA=gate_path,
                ),
                mock.patch.object(
                    target, "validate_proven_m240_parent", return_value=parent_record
                ),
                mock.patch.object(
                    target,
                    "validate_o1c0166_terminal_gate",
                    return_value=gate_record,
                ),
                mock.patch.object(target, "exact_projection", toy_projection),
            ):
                payload = target.build_payload()
        claims = payload["claim_boundary"]
        self.assertIsInstance(claims, Mapping)
        assert isinstance(claims, Mapping)
        self.assertEqual(claims["scientific_native_solver_calls"], 0)
        self.assertEqual(claims["full_round_calls"], 0)
        self.assertEqual(claims["target_or_reveal_reads"], 0)
        self.assertFalse(claims["cross_query_transfer_claimed"])
        self.assertFalse(claims["o1c0166_in_memory_state_retained"])

        direct = payload["direct_continuation"]
        self.assertIsInstance(direct, Mapping)
        assert isinstance(direct, Mapping)
        parent = direct["parent"]
        self.assertIsInstance(parent, Mapping)
        assert isinstance(parent, Mapping)
        self.assertEqual(parent["parent_mask_hex"], target.PARENT_M240_MASK_HEX)
        projection = direct["conditional_exact_M238_projection"]
        self.assertIsInstance(projection, Mapping)
        assert isinstance(projection, Mapping)
        self.assertEqual(projection["current_attic_keys"], 85_504)
        self.assertEqual(projection["projected_clause_keys"], 262_144)
        self.assertEqual(projection["intersection_keys"], 65_536)
        self.assertEqual(projection["marginal_new_keys"], 196_608)
        self.assertEqual(projection["projected_union_keys"], 282_112)
        self.assertEqual(projection["current_exact_clause_count"], 24)

        gate = payload["o1c0166_terminal_gate"]
        self.assertIsInstance(gate, Mapping)
        assert isinstance(gate, Mapping)
        self.assertFalse(gate["retained_in_memory_state"])

        selector = payload["selector"]
        self.assertIsInstance(selector, Mapping)
        assert isinstance(selector, Mapping)
        self.assertEqual(
            selector["frozen_source"],
            str(target.FROZEN_SELECTOR_ORDER.relative_to(target.ROOT)),
        )
        self.assertEqual(
            selector["initial_order_sha256"],
            target.FROZEN_SELECTOR_ORDER_SHA256,
        )
        self.assertFalse(selector["mutable_live_selector_read_at_execution"])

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
        self.assertIn(target.PARENT_M240_MASK_HEX, argv)
        self.assertIn(target.PARENT_M240_CLAUSE_SHA256, argv)
        self.assertEqual(os.path.commonpath([str(HERE), str(TOY)]), str(HERE))

    def test_absent_o1c0166_terminal_is_waiting_and_cannot_seal(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0167-waiting-", dir=HERE
        ) as temporary:
            missing = Path(temporary) / "ABSENT_O1C0166_RESULT.json"
            no_lock = Path(temporary) / "NO_RUNNING_LOCK"
            with (
                mock.patch.object(target, "O1C0166_RESULT", missing),
                mock.patch.object(target, "O1C0166_RUN_LOCK", no_lock),
                mock.patch.object(target, "exact_projection", toy_projection),
            ):
                readiness = target.conditional_readiness()
                self.assertEqual(
                    readiness["decision"],
                    "WAITING_FOR_O1C0166_NATURAL_512_STATUS0_TERMINAL",
                )
                self.assertFalse(readiness["launchable"])
                with self.assertRaises(target.ParentNotReady):
                    target.build_preflight()

    def test_live_o1c0166_lock_refuses_cold_successor(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0167-live-gate-", dir=HERE
        ) as temporary:
            lock = Path(temporary) / ".RUNNING"
            lock.write_text("live\n", encoding="ascii")
            with mock.patch.object(target, "O1C0166_RUN_LOCK", lock):
                with self.assertRaisesRegex(target.ParentNotReady, "live"):
                    target.validate_o1c0166_terminal_gate()

    def test_ambiguous_process_probe_fails_closed_as_live(self) -> None:
        ambiguous = subprocess.CompletedProcess(
            args=["/bin/ps"], returncode=2, stdout=b"", stderr=b"denied"
        )
        absent = subprocess.CompletedProcess(
            args=["/bin/ps"], returncode=1, stdout=b"", stderr=b""
        )
        with mock.patch.object(target.subprocess, "run", return_value=ambiguous):
            self.assertTrue(target.process_is_alive(123))
        with mock.patch.object(target.subprocess, "run", return_value=absent):
            self.assertFalse(target.process_is_alive(123))

    def test_o1c0166_status20_terminal_is_permanently_rejected(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0167-rejected-gate-", dir=HERE
        ) as temporary:
            root = Path(temporary)
            result = root / "RESULT.json"
            result.write_bytes(
                target.canonical(
                    {
                        "classification": (
                            "RESIDENT_EXACT_M238_OR_STRONGER_AFTER_STATUS0_RETRIES"
                        ),
                        "status": 20,
                    }
                )
                + b"\n"
            )
            no_lock = root / ".ABSENT_RUNNING_LOCK"
            with (
                mock.patch.object(target, "O1C0166_RESULT", result),
                mock.patch.object(target, "O1C0166_RUN_LOCK", no_lock),
                mock.patch.object(
                    target,
                    "validate_o1c0166_preflight",
                    return_value=({}, {}, {}),
                ),
            ):
                with self.assertRaises(target.ParentTerminalRejected):
                    target.validate_o1c0166_terminal_gate()

    def test_canonical_o1c0166_status0_terminal_authorizes_only_cold_state(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0167-valid-gate-", dir=HERE
        ) as temporary:
            root = Path(temporary)
            preflight_path = root / "PREFLIGHT.json"
            result_path = root / "RESULT.json"
            preflight_path.write_bytes(b"{}\n")
            preflight = {"scientific_payload_sha256": "b" * 64}
            sealed_payload = {"o1c0162_terminal_gate": {"result": {"sha256": "c" * 64}}}
            sealed_parent = {"sha256": "a" * 64}
            terminal = {
                "classification": "COLD_SUCCESSOR_512_ATTEMPTS_STATUS0",
                "status": 0,
                "attempt_index": 511,
                "attempt_count": 512,
                "new_exact_gain": False,
                "graceful_stop_reason": "attempt_limit_512_status0",
            }
            result = {
                "schema": "o1c0166-resident-m238-extended-result-v1",
                "attempt_id": "O1C-0166",
                "classification": "COLD_SUCCESSOR_512_ATTEMPTS_STATUS0",
                "status": 0,
                "terminal_outcome": terminal,
                "resident_contract": {
                    "native_pid": 99,
                    "native_pid_count": 1,
                    "same_solver_instance": True,
                    "one_cadical_instance": True,
                    "fresh_native_pid_relative_to_O1C0162": True,
                    "O1C0162_in_memory_state_retained": False,
                    "cold_restart_from_proven_O1C0161_M240_only": True,
                    "same_M238_query_every_attempt": True,
                    "attempted_drop_variables": [25, 235],
                    "maximum_attempts": 512,
                    "conflict_limit_per_attempt": 4096,
                    "scientific_wall_timeout_seconds": None,
                },
                "parent_exact_clause": {
                    "source_attempt_id": "O1C-0161",
                    "source_result_sha256": "a" * 64,
                    "proof_classification": "PROVEN_EXACT_STATUS20_M240",
                    "parent_mask_hex": target.PARENT_M240_MASK_HEX,
                    "parent_width": 240,
                    "parent_clause_sha256": target.PARENT_M240_CLAUSE_SHA256,
                    "injected_before_queries": True,
                },
                "cold_successor_gate": {
                    "source_attempt_id": "O1C-0162",
                    "source_result_sha256": "c" * 64,
                    "required_classification": "RESIDENT_128_ATTEMPTS_STATUS0",
                    "required_attempt_count": 128,
                    "source_status0_promoted_to_clause": False,
                    "source_in_memory_state_retained": False,
                    "fresh_native_pid": 99,
                },
                "artifacts": {
                    "preflight_scientific_payload_sha256": "b" * 64,
                },
                "claim_boundary": {
                    "target_or_reveal_consumed": False,
                    "new_exact_gain_claimed": False,
                    "key_recovery_claimed": False,
                    "same_query_resident_compounding_tested": True,
                    "alternative_coordinate_cold_successor_tested": True,
                    "O1C0162_status0_reinterpreted_as_proof": False,
                    "O1C0162_in_memory_state_retained": False,
                },
                "attempts": [{"status": 0} for _ in range(512)],
            }
            result_path.write_bytes(target.canonical(result) + b"\n")
            no_lock = root / ".ABSENT_RUNNING_LOCK"
            with (
                mock.patch.object(target, "O1C0166_RESULT", result_path),
                mock.patch.object(target, "O1C0166_PREFLIGHT", preflight_path),
                mock.patch.object(target, "O1C0166_RUN_LOCK", no_lock),
                mock.patch.object(
                    target,
                    "validate_o1c0166_preflight",
                    return_value=(preflight, sealed_payload, sealed_parent),
                ),
                mock.patch.object(
                    target,
                    "validate_o1c0166_terminal_evidence",
                    return_value={"recorded_processes_dead": True},
                ),
            ):
                gate = target.validate_o1c0166_terminal_gate()
                wrong_count = dict(result)
                wrong_count["attempts"] = list(result["attempts"])[:-1]
                result_path.write_bytes(target.canonical(wrong_count) + b"\n")
                with self.assertRaisesRegex(target.PreflightError, "contract differs"):
                    target.validate_o1c0166_terminal_gate()
            self.assertTrue(gate["third_pair_cold_successor_authorized"])
            self.assertFalse(gate["retained_in_memory_state"])

    def test_full_o1c0166_toy_terminal_artifacts_pass_gate_audit(self) -> None:
        parent_dir = target.ROOT / "scratch/o1c0166_resident_m238_extended"
        sys.path.insert(0, str(parent_dir))
        try:
            parent_target = importlib.import_module("o1c0166_preflight")
            parent_executor = importlib.import_module("execute_o1c0166")
        finally:
            sys.path.remove(str(parent_dir))
        parent_toy = parent_dir / "toy_explicit_mask_resident.py"
        preflight = json.loads(parent_target.PREFLIGHT_RESULT.read_bytes())
        validated_preflight = target.validate_o1c0166_preflight()
        payload = preflight["scientific_payload"]
        parent_sha = payload["direct_continuation"]["parent"]["result"]["sha256"]
        predecessor_sha = payload["o1c0162_terminal_gate"]["result"]["sha256"]
        statuses = ",".join("0" for _ in range(512))
        with tempfile.TemporaryDirectory(
            prefix=".o1c0167-parent-audit-", dir=HERE
        ) as temporary:
            root = Path(temporary)
            paths = parent_executor.RuntimePaths(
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
            parent_executor.reserve_outputs(
                paths, parent_executor.frozen_selector_payload()
            )
            with paths.stderr.open("ab", buffering=0) as stderr:
                process = subprocess.Popen(
                    [sys.executable, str(parent_toy), statuses],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=stderr,
                )
                parent_executor.drive_process(
                    process,
                    paths,
                    semantic_argv=parent_target.semantic_argv(),
                    preflight_payload_sha256=preflight["scientific_payload_sha256"],
                    parent_result_sha256=parent_sha,
                    o1c0162_terminal_result_sha256=predecessor_sha,
                    started_monotonic=time.monotonic(),
                    max_attempts=512,
                )
            original_result = paths.result.read_bytes()
            original_live = paths.live.read_bytes()
            original_acks = paths.acks.read_bytes()
            missing_lock = root / ".CLEANED_UP"
            with (
                mock.patch.object(target, "O1C0166_RESULT", paths.result),
                mock.patch.object(
                    target, "O1C0166_PREFLIGHT", parent_target.PREFLIGHT_RESULT
                ),
                mock.patch.object(target, "O1C0166_LIVE", paths.live),
                mock.patch.object(target, "O1C0166_COMMANDS", paths.commands),
                mock.patch.object(target, "O1C0166_ACKS", paths.acks),
                mock.patch.object(target, "O1C0166_STDERR", paths.stderr),
                mock.patch.object(target, "O1C0166_CHECKPOINT", paths.checkpoint),
                mock.patch.object(target, "O1C0166_PID_MANIFEST", paths.pid_manifest),
                mock.patch.object(target, "O1C0166_PRIVATE_ORDER", paths.private_order),
                mock.patch.object(
                    target, "O1C0166_PRIVATE_METADATA", paths.private_metadata
                ),
                mock.patch.object(target, "O1C0166_RUN_LOCK", missing_lock),
                mock.patch.object(target, "process_is_alive", return_value=False),
                mock.patch.object(
                    target,
                    "validate_o1c0166_preflight",
                    return_value=validated_preflight,
                ),
            ):
                gate = target.validate_o1c0166_terminal_gate()
                self.assertEqual(gate["attempt_count"], 512)
                self.assertFalse(gate["retained_in_memory_state"])
                evidence = gate["terminal_evidence"]
                self.assertIsInstance(evidence, Mapping)
                assert isinstance(evidence, Mapping)
                self.assertTrue(evidence["recorded_processes_dead"])

                paths.acks.write_bytes(original_acks + b" ")
                with self.assertRaisesRegex(target.PreflightError, "acks_sha256"):
                    target.validate_o1c0166_terminal_gate()
                paths.acks.write_bytes(original_acks)

                live_rows = [json.loads(raw) for raw in original_live.splitlines()]
                live_rows[-1]["terminal_detail"] = "tampered_footer"
                paths.live.write_bytes(
                    b"".join(
                        json.dumps(row, separators=(",", ":")).encode("ascii") + b"\n"
                        for row in live_rows
                    )
                )
                tampered_result = json.loads(original_result)
                tampered_result["native_footer"] = live_rows[-1]
                tampered_result["artifacts"]["live_sha256"] = target.sha256_path(
                    paths.live
                )
                paths.result.chmod(0o600)
                paths.result.write_bytes(target.canonical(tampered_result) + b"\n")
                with self.assertRaisesRegex(target.PreflightError, "graceful terminal"):
                    target.validate_o1c0166_terminal_gate()
                paths.live.write_bytes(original_live)
                paths.result.write_bytes(original_result)

    def test_invalid_parent_artifact_is_rejected_not_treated_as_proof(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0167-invalid-parent-", dir=HERE
        ) as temporary:
            invalid = Path(temporary) / "INVALID_M240_RESULT.json"
            invalid.write_bytes(b"{}\n")
            with mock.patch.object(target, "O1C0161_RESULT", invalid):
                with self.assertRaisesRegex(target.PreflightError, "O1C-0161 terminal"):
                    target.validate_proven_m240_parent()

    def test_canonical_proven_parent_is_accepted_and_dynamically_sealed(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0167-valid-parent-", dir=HERE
        ) as temporary:
            proven = Path(temporary) / "PROVEN_M240_RESULT.json"
            proven.write_bytes(target.canonical(synthetic_proven_parent()) + b"\n")
            with mock.patch.object(target, "O1C0161_RESULT", proven):
                validated = target.validate_proven_m240_parent()
            result_artifact = validated["result"]
            self.assertIsInstance(result_artifact, Mapping)
            assert isinstance(result_artifact, Mapping)
            self.assertEqual(result_artifact["sha256"], target.sha256_path(proven))
            self.assertEqual(
                validated["proof_classification"], "PROVEN_EXACT_STATUS20_M240"
            )
            self.assertEqual(validated["parent_mask_hex"], target.PARENT_M240_MASK_HEX)

    def test_executor_cannot_spawn_without_sealed_GO_preflight(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".o1c0167-no-preflight-", dir=HERE
        ) as temporary:
            missing = Path(temporary) / "ABSENT_PREFLIGHT.json"
            with (
                mock.patch.object(target, "PREFLIGHT_RESULT", missing),
                mock.patch.object(executor.subprocess, "Popen") as popen,
            ):
                with self.assertRaisesRegex(
                    executor.ExecutionError, "preflight is unavailable or invalid"
                ):
                    executor.execute()
                popen.assert_not_called()

    def test_executor_rejects_self_consistent_but_incomplete_preflight(self) -> None:
        payload: dict[str, object] = {
            "attempt_id": target.ATTEMPT_ID,
            "decision": "GO",
            "classification": "GO_THIRD_PAIR_M238_COLD_SUCCESSOR",
            "query": {
                "injected_exact_clause_mask_hex": target.PARENT_M240_MASK_HEX,
                "injected_exact_clause_sha256": target.PARENT_M240_CLAUSE_SHA256,
                "attempted_drop_variables": list(target.DROP_VARIABLES),
                "attempted_drop_mask_hex": target.DROP_MASK_HEX,
                "query_mask_hex": target.M238_MASK_HEX,
                "query_width": 238,
                "query_clause_sha256": target.M238_CLAUSE_SHA256,
                "conflict_limit_per_attempt": 4096,
                "maximum_attempts": target.MAX_ATTEMPTS,
            },
            "selector": {
                "initial_order_sha256": target.FROZEN_SELECTOR_ORDER_SHA256,
                "initial_metadata": {
                    "generation": target.INITIAL_SELECTOR_GENERATION,
                },
            },
        }
        envelope = {
            "schema": "o1c0167-resident-m238-third-pair-preflight-envelope-v1",
            "attempt_id": target.ATTEMPT_ID,
            "decision": "GO",
            "scientific_payload_sha256": target.sha256_bytes(target.canonical(payload)),
            "scientific_payload": payload,
        }
        with tempfile.TemporaryDirectory(
            prefix=".o1c0167-incomplete-preflight-", dir=HERE
        ) as temporary:
            preflight = Path(temporary) / "PREFLIGHT.json"
            preflight.write_bytes(target.canonical(envelope) + b"\n")
            with (
                mock.patch.object(target, "PREFLIGHT_RESULT", preflight),
                mock.patch.object(
                    target,
                    "build_payload",
                    return_value={**payload, "sealed_dependencies": {}},
                ),
            ):
                with self.assertRaisesRegex(
                    executor.ExecutionError, "scientific payload differs"
                ):
                    executor.load_preflight()


if __name__ == "__main__":
    unittest.main(verbosity=2)
